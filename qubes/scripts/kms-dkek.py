#!/usr/bin/env python3
"""Mint, back up and restore one OpenSC DKEK domain per opaque KMS device ID."""

import argparse
import ctypes
import fcntl
import getpass
import hashlib
import importlib.util
import itertools
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import warnings
from contextlib import ExitStack, contextmanager
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True


def load_sibling(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


offline = load_sibling("offline_keys", "offline-keys.py")
opensc = load_sibling("dkek_codec", "hsm-dkek-encode-key.py")
require = offline.require
SCHEMA = "regalia.kms-dkek/v1"
REGISTRY_SCHEMA = "regalia.kms-dkek-registry/v2"
REGISTRY_UPDATE = ".kms-dkek-update"
BTRFS_IOC_FS_INFO = 0x8400941F  # Linux _IOR(0x94, 31, struct btrfs_ioctl_fs_info_args)
FILESYSTEM_IOCTLS = {
    # Request, result size, identity offset and length in the Linux x86-64 ABI.
    b"btrfs": (BTRFS_IOC_FS_INFO, 1024, 16, 16),
    b"vfat": (0x80047213, 4, 0, 4),  # FAT_IOCTL_GET_VOLUME_ID
    b"xfs": (0x80705864, 112, 64, 16),  # XFS_IOC_FSGEOMETRY_V1
}


def hex_string(value, length):
    return isinstance(value, str) and re.fullmatch(rf"[a-f0-9]{{{length}}}", value) is not None


read_json = offline.read_dkek_json


def write_json(path, value, *, replace=False):
    """Write privately, publish atomically and sync before reporting success."""
    fd, scratch = tempfile.mkstemp(prefix=".kms-dkek-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as file:
            json.dump(value, file, sort_keys=True)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        if replace:
            os.replace(scratch, path)
        else:
            os.link(scratch, path)
    finally:
        Path(scratch).unlink(missing_ok=True)
    sync_directory(path.parent)


def sync_directory(path):
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def registry_records(registry):
    records, pending = {}, {}
    seen = {key: set() for key in ("domain", "prime", "token", "closed_devices")}
    for path in sorted(registry.glob("*.json")):
        record = read_json(path)
        fields = {"schema", "device", "domain", "prime", "threshold", "shares", "blob", "token",
                  "replacement", "retired"}
        # Older draft records have no receipt. Absence is unknown, never authorization
        # to close a verified device as unbacked.
        require(isinstance(record, dict) and fields <= record.keys() <= fields | {"backed_up"}
                and ("backed_up" not in record or type(record["backed_up"]) is bool)
                and record["schema"] == REGISTRY_SCHEMA
                and hex_string(record["device"], 32)
                and hex_string(record["domain"], 64) and hex_string(record["prime"], 16)
                and hex_string(record["blob"], 128) and hex_string(record["token"], 64)
                and (record["replacement"] is None or hex_string(record["replacement"], 64))
                and isinstance(record["retired"], list) and all(hex_string(item, 64) for item in record["retired"])
                and type(record["threshold"]) is type(record["shares"]) is int
                and 2 <= record["threshold"] <= record["shares"] <= 16 and record["shares"] >= 3,
                "invalid trusted fleet record")
        device = record["device"]
        active = path.name == f"{device}.json"
        reserving = path.name == f"{device}.mint.json"
        abandoned = path.name == f'{device}.{record["domain"][:16]}.retired.json'
        closed = path.name == f'{device}.{record["domain"][:16]}.unbacked-retired.json'
        require(active or reserving or abandoned or closed, "invalid trusted fleet record filename")
        require(active or record["replacement"] is None, "only active records can reserve a replacement")
        if closed:
            require(record.get("backed_up") is False and device not in seen["closed_devices"],
                    "invalid retired unbacked device record")
            seen["closed_devices"].add(device)
        for key in ("domain", "prime", "token"):
            values = seen[key]
            value = record[key][:16] if key == "domain" else record[key]
            require(value not in values, "shared domain, share set or token in the fleet registry")
            values.add(value)
        token_history = record["retired"] + ([record["replacement"]] if record["replacement"] else [])
        for token in token_history:
            require(token not in seen["token"], "replacement or retired token is already assigned")
            seen["token"].add(token)
        if active:
            records[device] = record
        if reserving:
            pending[device] = record
    require(not records.keys() & pending.keys(), "device has both a published record and a mint reservation")
    require(not seen["closed_devices"].intersection(records.keys() | pending.keys()),
            "retired unbacked device ID is still active or reserved")
    return records, pending, seen


def sc(reader, *args, data=b""):
    result = subprocess.run(["sc-hsm-tool", "--reader", str(reader), *args], input=data,
                            capture_output=True, check=False, timeout=180,
                            env=dict(os.environ, LC_ALL="C", TERM="dumb"))
    require(result.returncode == 0, "OpenSC operation failed; check the target and the recovery material")
    return result.stdout.decode("ascii", errors="replace")


def assert_token(reader, serial):
    result = subprocess.run(["pkcs15-tool", "--reader", str(reader), "--dump"], stdin=subprocess.DEVNULL,
                            capture_output=True, check=False, timeout=25, text=True,
                            env=dict(os.environ, LC_ALL="C"))
    serials = re.findall(r"^[ \t]*Serial number[ \t]*:[ \t]*(\S+)[ \t]*$", result.stdout, re.MULTILINE)
    require(result.returncode == 0 and serials == [serial], "reader does not identify the expected token")


def status_kcv(status):
    result = subprocess.run(["bash", "-c", '. "$1"; kcv_of -', "--", str(HERE / "ceremony-kcv.sh")],
                            input=status, capture_output=True, check=False, text=True, timeout=10)
    return result.stdout if result.returncode == 0 and hex_string(result.stdout, 16) else ""


def require_pending(status):
    require(re.findall(r"^DKEK shares[ \t]*:[ \t]*(\d+)[ \t]*$", status, re.MULTILINE) == ["1"]
            and status.splitlines().count("DKEK import pending, 1 share(s) still missing") == 1
            and "key check value" not in status.lower(),
            "target already holds a DKEK domain or is not prepared for exactly one pending share")


def require_kcv(status, record):
    check_kcv(status_kcv(status), record)


def check_kcv(kcv, record):
    require(hex_string(kcv, 16) and kcv != "0" * 16,
            "token returned an all-zero, missing or unusable DKEK KCV; activation is unverified")
    require(kcv == record["domain"][:16], "token reported a different DKEK KCV; activation is unverified")


@contextmanager
def checked_connection(reader):
    try:
        from smartcard.Exceptions import SmartcardException
        from smartcard.System import readers
        from smartcard.scard import SCARD_SHARE_EXCLUSIVE
    except ImportError:
        raise offline.Refused("bound KMS imports require python3-pyscard") from None
    try:
        devices = readers()
        require(reader < len(devices), "the selected PC/SC reader is unavailable")
        connection = devices[reader].createConnection()
        connection.connect(mode=SCARD_SHARE_EXCLUSIVE)
        try:
            yield connection
        finally:
            connection.disconnect()
    except SmartcardException:
        raise offline.Refused("OpenSC operation failed: checked card connection was lost or unavailable") from None


def card_apdu(connection, command, statuses=(0x9000,)):
    data, high, low = connection.transmit(list(command))
    require((high << 8 | low) in statuses, "checked card connection refused a SmartCard-HSM command")
    return bytes(data)


def check_connected_serial(connection, serial):
    # OpenSC derives the token serial from the first device certificate's CHR without its five-character suffix.
    cvc = load_sibling("dkek_device_cvc", "hsm-key-attestation-verify.py")
    raw = bytearray()
    for offset in range(0, 8192, 128):
        chunk = card_apdu(connection, b"\x00\xb1\x2f\x02\x04\x54\x02" + offset.to_bytes(2, "big") + b"\x80",
                          (0x9000, 0x6282))
        raw.extend(chunk)
        if len(chunk) < 128:
            break
    try:
        tag, certificate, _ = cvc.tlv(bytes(raw))
        require(tag == 0x7F21, "the checked card has no usable device certificate")
        body = cvc.field(cvc.children(certificate), 0x7F4E)
        chr_ = cvc.field(cvc.children(body), 0x5F20)
    except (ValueError, IndexError):
        raise offline.Refused("the checked card has no usable device certificate") from None
    require(len(chr_) >= 8 and chr_[:-5] == serial.encode("ascii"), "reader does not identify the expected token")


def import_domain(args, record, material, *, resume=False):
    # Status and IMPORT DKEK travel on the same exclusive PC/SC handle. A removal invalidates
    # that handle, and this path never reconnects or selects a reader again before the write.
    aid = bytes.fromhex("E82B0601040181C31F0201")
    manage_dkek = b"\x80\x52\x00\x00"
    with checked_connection(args.reader) as connection:
        _, high, low = connection.transmit(list(b"\x00\xa4\x04\x0c\x0b" + aid))
        if (high, low) != (0x90, 0):
            card_apdu(connection, b"\x00\xa4\x04\x00\x0b" + aid + b"\x00")
        check_connected_serial(connection, args.serial)
        status = card_apdu(connection, manage_dkek + b"\x00")
        require(len(status) == 10, "unexpected DKEK status from the checked card connection")
        if not (resume and status[:2] == b"\x01\x00"):
            require(status[:2] == b"\x01\x01", "target already holds a DKEK domain or is not prepared for exactly one pending share")
            card_apdu(connection, manage_dkek + b"\x20" + material + b"\x00")
            check_connected_serial(connection, args.serial)
            status = card_apdu(connection, manage_dkek + b"\x00")
        require(len(status) == 10 and status[:2] == b"\x01\x00", "token has not activated the reserved DKEK domain")
        check_kcv(status[2:].hex(), record)


def share_document(record, share):
    index, value = share
    return {"schema": SCHEMA, "device": record["device"], "domain": record["domain"],
            "prime": record["prime"], "index": index, "value": format(value, "016x")}


def collect(record, documents):
    shares = []
    for doc in documents:
        require(isinstance(doc, dict) and doc.get("schema") == SCHEMA
                and all(doc.get(key) == record[key] for key in ("device", "domain", "prime")),
                "foreign device or share set")
        index, value = doc.get("index"), doc.get("value")
        require(type(index) is int and 1 <= index <= record["shares"]
                and hex_string(value, 16) and int(value, 16) < int(record["prime"], 16),
                "malformed DKEK password share")
        shares.append((index, int(value, 16)))
    require(len({index for index, _ in shares}) == len(shares), "duplicate DKEK password share")
    return shares


def reconstruct(record, shares):
    threshold = record["threshold"]
    require(len(shares) == threshold, f"exactly {threshold} distinct shares are required")
    return opensc.reconstruct_share_password(int(record["prime"], 16), shares)


def domain_of(blob, password):
    return hashlib.sha256(decrypt_domain(blob, password)).hexdigest()


def decrypt_domain(blob, password):
    try:
        return opensc.decrypt_share(blob, password)
    except ValueError:
        raise offline.Refused("shares did not decrypt the DKEK; check the copies or mint again before deployment") from None


def verify_quorums(record, shares):
    threshold = record["threshold"]
    require(len(shares) == record["shares"], "backup needs every share")
    password = reconstruct(record, shares[:threshold])
    # Each k-subset must rebuild the same password. Also compare the interpolation from k-1
    # points to catch a reduced-degree split, independently of the restore tool's count check.
    prime = int(record["prime"], 16)
    require(opensc.reconstruct_share_password(prime, shares[:threshold - 1]) != password,
            "k-1 shares reconstructed the password")
    for subset in itertools.combinations(shares, threshold):
        require(reconstruct(record, subset) == password, "a quorum did not reconstruct the password")
    return password


def serial_digest(serial):
    return hashlib.sha256(serial.encode("ascii")).hexdigest()


def mint_reservation(args):
    return args.registry / f"{args.device}.mint.json"


def active_record(args):
    return args.registry / f"{args.device}.json"


def staged_shares(args, record):
    return args.work / f'.{args.device}.{record["domain"][:16]}.shares.json'


def updated_files(files, change):
    source, destination, record, replace = (change[key] for key in ("source", "destination", "record", "replace"))
    names = (destination,) if source is None else (source, destination)
    require(all(isinstance(name, str) and Path(name).name == name and name.endswith(".json") for name in names)
            and type(replace) is bool and replace == (destination in files)
            and (source is None or (not replace and source in files and files[source] == record)),
            "invalid staged registry write")
    updated = dict(files)
    if source is not None:
        del updated[source]
    updated[destination] = record
    return updated


def publish_registry_write(registry, change):
    source, destination = change["source"], registry / change["destination"]
    if source is None:
        write_json(destination, change["record"], replace=change["replace"])
    else:
        os.rename(registry / source, destination)
        sync_directory(registry)
    (registry / REGISTRY_UPDATE).unlink()
    sync_directory(registry)


def commit_record(args, destination, record, *, source=None, replace=False):
    files = offline.kms_registry_files(args.registry)
    change = {"source": source.name if source else None, "destination": destination.name,
              "record": record, "replace": replace}
    previous = offline.kms_registry_digest(files)
    expected = offline.kms_registry_digest(updated_files(files, change))
    # Stage the exact write on the primary before the trusted journal authorizes it.
    write_json(args.registry / REGISTRY_UPDATE, change, replace=True)
    if getattr(args, "pin_store", None):
        args.pin_store.authorize_registry_write(previous, expected)
    offline.note_kms_registry_update(args.state_dir, previous, expected)
    publish_registry_write(args.registry, change)


def require_current_registry(args, *, expected, previous):
    update, signed = offline.read_kms_registry_state(args.state_dir)
    require(update, "enroll the primary KMS DKEK registry with the direct card signer first")
    files = offline.kms_registry_files(args.registry)
    digest = offline.kms_registry_digest(files)
    intent = args.registry / REGISTRY_UPDATE
    missing_append = bool(expected and update["fingerprint"] != expected)
    if missing_append:
        require(digest == previous == update["fingerprint"] and intent.is_file(),
                "live registry journal does not match the independent publication intent")
    else:
        if digest == update["fingerprint"]:
            sync_directory(args.registry)
            return
        require(not signed and digest == update["previous"] and intent.is_file(),
                "registry differs from the trusted signing state's latest registry update")
    change = read_json(intent, private=True)
    require(isinstance(change, dict) and set(change) == {"source", "destination", "record", "replace"},
            "invalid staged registry write")
    target = expected if missing_append else update["fingerprint"]
    require(offline.kms_registry_digest(updated_files(files, change)) == target,
            "staged registry write differs from the trusted signing state")
    if missing_append:
        offline.note_kms_registry_update(args.state_dir, previous, target)
    publish_registry_write(args.registry, change)
    raise offline.Refused("completed an interrupted registry write; retry on the current primary")


def generate(args, token, seen):
    assert_token(args.reader, args.serial)
    require_pending(sc(args.reader))
    with tempfile.TemporaryDirectory(dir=args.work) as scratch:
        blob_path = Path(scratch) / "dkek.pbe"
        output = sc(args.reader, "--create-dkek-share", str(blob_path), "--pwd-shares-threshold",
                    str(args.threshold), "--pwd-shares-total", str(args.shares), data=b"\n" * (2 * args.shares + 1))
        prime, shares = opensc.parse_share_file(output)
        require(len(shares) == args.shares and 2**63 <= prime < 2**64, "invalid minted password share set")
        require({index for index, _ in shares} == set(range(1, args.shares + 1))
                and all(0 <= value < prime for _, value in shares), "invalid minted password share")
        set_prime = format(prime, "016x")
        require(set_prime not in seen["prime"], "shared DKEK share set")
        blob = blob_path.read_bytes()
    record = {"schema": REGISTRY_SCHEMA, "device": args.device, "prime": set_prime,
              "threshold": args.threshold, "shares": args.shares, "blob": blob.hex(),
              "token": token, "replacement": None, "retired": [], "backed_up": False}
    password = verify_quorums(record, shares)
    require(len(password) == 8,
            "OpenSC dropped a leading-zero password byte; mint a fresh set before activation")
    material = decrypt_domain(blob, password)
    record["domain"] = hashlib.sha256(material).hexdigest()
    require(record["domain"][:16] not in seen["domain"], "shared DKEK domain or colliding KCV")
    require(record["domain"][:16] != "0" * 16, "minted domain has an unusable KCV")
    return record, shares, material


def mint(args, records, pending, seen):
    require(args.device not in records, "device ID already has a verified domain")
    require(args.device not in seen["closed_devices"], "retired device ID cannot be minted again")
    token = serial_digest(args.serial)
    reservation = mint_reservation(args)
    record = pending.get(args.device)
    if args.resume:
        require(record is not None and record["token"] == token, "no mint reservation for this device and token")
        stage = staged_shares(args, record)
        require(stage.is_file(), "mint staging is unavailable; retire or quarantine the reserved token")
        shares = read_staging(stage, record)
        material = decrypt_domain(bytes.fromhex(record["blob"]), verify_quorums(record, shares))
        require(hashlib.sha256(material).hexdigest() == record["domain"],
                "mint staging does not reproduce the reserved domain")
    else:
        require((args.threshold, args.shares) == (4, 6), "new KMS DKEK sets must be 4-of-6")
        require(record is None, "device has a pending mint; resume or reconcile its reserved token")
        require(token not in seen["token"], "token is already assigned, reserved or retired")
        record, shares, material = generate(args, token, seen)
        # The private RAM journal can be orphaned before reservation. It cannot reach
        # backup or the card. The durable reservation comes before any token import.
        write_json(staged_shares(args, record), [share_document(record, share) for share in shares], replace=True)
        commit_record(args, reservation, record)
    import_domain(args, record, material, resume=args.resume)
    commit_record(args, active_record(args), record, source=reservation)
    print("Minted and verified one token domain. Complete its custody backup before use.")


def read_staging(path, record):
    documents = read_json(path, private=True)
    require(isinstance(documents, list), "invalid staged share set")
    return collect(record, documents)


def form_line(record, share):
    index, value = share
    return f'{record["device"]} {record["prime"]} {index} {value:016x}'


def verify_handwritten_forms(record, shares):
    try:
        with open("/dev/tty", encoding="ascii") as source, open("/dev/tty", "w", encoding="ascii") as console:
            require(source.isatty() and console.isatty(), "handwritten readback needs an offline terminal")
            for share in shares:
                console.write(f"Press Enter to display share {share[0]} for its holder's handwritten form. ")
                console.flush()
                require(source.readline(), "handwritten transcription was interrupted")
                line = form_line(record, share)
                console.write(f"Copy device ID, prime, share ID and value:\n{line}\nPress Enter to clear. ")
                console.flush()
                try:
                    require(source.readline(), "handwritten transcription was interrupted")
                finally:
                    console.write("\x1b[2J\x1b[H\x1b[3J")
                    console.flush()
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    typed = getpass.getpass("Type the four fields back from the handwritten form: ", stream=console)
                require(" ".join(typed.lower().split()) == line, "handwritten share readback differs")
    except (OSError, EOFError, getpass.GetPassWarning):
        raise offline.Refused("handwritten share readback needs an offline terminal with echo control") from None


def read_paper_forms(record):
    with open("/dev/tty", encoding="ascii") as source:
        require(source.isatty(), "paper recovery needs an offline terminal")
        lines = offline.read_hidden(source, "paper forms as DEVICE-ID PRIME SHARE-ID VALUE").splitlines()
    documents = []
    for line in lines:
        fields = line.lower().split()
        require(len(fields) == 4 and re.fullmatch(r"[0-9]{1,2}", fields[2]), "malformed paper share")
        device, prime, index, value = fields
        documents.append(dict(share_document(record, (int(index), 0)), device=device, prime=prime, value=value))
    require(len(documents) == record["threshold"], "supply exactly the required quorum of handwritten forms")
    return documents


def filesystem_type(directory):
    # Mount IDs identify the filesystem type of the opened descriptor through bind
    # mounts and overmounts. They are never used as filesystem identities.
    info = Path(f"/proc/self/fdinfo/{directory}").read_bytes()
    mount = re.search(rb"^mnt_id:[ \t]+([0-9]+)$", info, re.MULTILINE)
    if mount:
        for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
            fields = line.split()
            if fields[0] == mount[1]:
                return fields[fields.index(b"-", 6) + 1]
    raise offline.Refused("cannot identify the opened directory's filesystem")


def volume_id(directory):
    kind = filesystem_type(directory)
    if kind in (b"tmpfs", b"ramfs"):
        # RAM identities are used only for the blocked staging/registry volumes.
        return kind, os.fstat(directory).st_dev
    if kind == b"ext4":
        # Linux ext4 folds the on-disk UUID into its statfs filesystem ID.
        identity = os.fstatvfs(directory).f_fsid
        require(identity, "ext4 did not report a filesystem ID")
        return kind, identity
    require(kind in FILESYSTEM_IOCTLS, "unsupported filesystem for custody volume identification")
    # Get the backing UUID/volume ID from the filesystem. Btrfs st_dev and
    # statfs both vary by subvolume. XFS and VFAT statfs identify the block mount.
    request, size, offset, length = FILESYSTEM_IOCTLS[kind]
    info = bytearray(size)
    try:
        fcntl.ioctl(directory, request, info)
    except OSError:
        raise offline.Refused("cannot read the backing filesystem identity") from None
    identity = bytes(info[offset:offset + length])
    require(any(identity), "the opened directory has no usable filesystem identity")
    return kind, identity


def open_directory(path, stack):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    stack.callback(os.close, fd)
    return fd


def media_destinations(args, stack):
    blocked = {volume_id(open_directory(path, stack)) for path in (args.work, os.fspath(args.registry) + "/.")}
    volumes, destinations = set(), []
    for path in args.media:
        fd = open_directory(path, stack)
        status = os.fstat(fd)
        require(status.st_uid == os.geteuid() and not status.st_mode & 0o077,
                "custody directory must be owner-only (mode 0700)")
        volume = volume_id(fd)
        require(volume not in volumes, "multiple custody directories are on the same volume")
        require(volume not in blocked, "custody volumes must be separate from staging and the registry")
        require(volume[0] not in (b"tmpfs", b"ramfs"), "custody shares require persistent filesystems")
        volumes.add(volume)
        # Pin the opened directory for validation, writes and readback across mount changes.
        destinations.append(Path(f"/proc/self/fd/{fd}") / f"{args.device}.dkek-share")
    return destinations


def check_share_fd(fd):
    status = os.fstat(fd)
    require(stat.S_ISREG(status.st_mode) and status.st_uid == os.geteuid() and stat.S_IMODE(status.st_mode) == 0o600,
            "custody file must have effective mode 0600 and be owned by this user")


def write_share(path, doc):
    # Linux RENAME_NOREPLACE publishes atomically without requiring hard-link support on custody media.
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(rename is not None, "custody share publication requires Linux renameat2 support")
    at_fdcwd, noreplace = -100, 1
    data = (json.dumps(doc, sort_keys=True) + "\n").encode("ascii")
    fd, temporary = tempfile.mkstemp(prefix=".kms-dkek-share-", dir=path.parent)
    scratch = Path(temporary)
    try:
        check_share_fd(fd)
        if os.write(fd, data) != len(data):
            raise OSError("incomplete custody share write")
        os.fsync(fd)
        if rename(at_fdcwd, os.fsencode(scratch), at_fdcwd, os.fsencode(path), noreplace) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
    finally:
        os.close(fd)
        scratch.unlink(missing_ok=True)
    sync_directory(path.parent)


def sync_existing_share(path, doc):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        check_share_fd(file.fileno())
        data = file.read(16_385)
        require(len(data) <= 16_384 and json.loads(data) == doc, "custody destination already contains a different share")
        os.fsync(file.fileno())
    sync_directory(path.parent)


def backup(args, record, *, record_intent=None):
    stage = staged_shares(args, record)
    require(stage.is_file(), "no RAM staging; if no custody quorum survives, retire the unbacked token")
    shares = read_staging(stage, record)
    require(len(shares) == record["shares"] == len(args.media), "supply one custody directory per share")
    documents = [share_document(record, share) for share in shares]
    with ExitStack() as stack:
        destinations = media_destinations(args, stack)
        for path, doc in zip(destinations, documents):
            if path.exists() or path.is_symlink():
                require(read_json(path, private=True) == doc, "custody destination already contains a different share")
        if record_intent is not None:
            record_intent()
        verify_handwritten_forms(record, shares)
        for path, doc in zip(destinations, documents):
            if path.exists():
                sync_existing_share(path, doc)
            else:
                write_share(path, doc)
        readback = [read_json(path, private=True) for path in destinations]
    require(readback == documents, "custody media readback differs from the minted shares")
    password = verify_quorums(record, collect(record, readback))
    require(domain_of(bytes.fromhex(record["blob"]), password) == record["domain"],
            "reconstructed DKEK differs from the trusted device record")
    if record.get("backed_up") is not True:
        commit_record(args, active_record(args), dict(record, backed_up=True), replace=True)
    stage.unlink()
    print("Custody readback verified: every k-share quorum reconstructs and k-1 does not.")


def finish_restore(args, record, target):
    commit_record(args, active_record(args), dict(record, token=target, replacement=None,
                                                 retired=[*record["retired"], record["token"]]), replace=True)
    print("Restored the original device domain and verified its KCV on the replacement.")


def restore(args, record, seen):
    target = serial_digest(args.serial)
    require(serial_digest(args.retired_serial) == record["token"] and target != record["token"],
            "replacement must identify a different token and the current retired token")
    require(record["replacement"] in (None, target), "another replacement is already reserved")
    resume = record["replacement"] == target
    require(resume or target not in seen["token"], "replacement token is already assigned, reserved or retired")
    if args.paper:
        documents = read_paper_forms(record)
    else:
        require(len(args.share) == record["threshold"], f'exactly {record["threshold"]} distinct shares are required')
        documents = [read_json(path) for path in args.share]
    shares = collect(record, documents)
    material = decrypt_domain(bytes.fromhex(record["blob"]), reconstruct(record, shares))
    require(hashlib.sha256(material).hexdigest() == record["domain"],
            "foreign or altered DKEK domain")
    if not resume:
        assert_token(args.reader, args.serial)
        require_pending(sc(args.reader))
        commit_record(args, active_record(args), dict(record, replacement=target), replace=True)
    import_domain(args, record, material, resume=resume)
    finish_restore(args, record, target)


def reconcile(args, record, pending):
    target = serial_digest(args.serial)
    close_unbacked = args.disposition == "retire-unbacked"
    if close_unbacked:
        require(not pending and record.get("backed_up") is False and record["replacement"] is None,
                "only an active token with no verified backup and no pending replacement can be retired this way")
    reserved = record["token"] if pending or close_unbacked else record["replacement"]
    require(reserved == target, "serial does not identify this device's pending target")
    status = ""
    if args.reader is not None:
        assert_token(args.reader, args.serial)
        status = sc(args.reader)
        kcv = status_kcv(status)
        if kcv == record["domain"][:16]:
            print("The reserved target reports the expected domain.")
        elif kcv:
            print("The reserved target reports a different domain.")
        elif "DKEK import pending, 1 share(s) still missing" in status.splitlines():
            print("The reserved target reports one pending share.")
        else:
            print("The reserved target has no usable KCV. Its domain is unverified.")
    if args.disposition == "verify":
        require(not pending, "use mint --resume with the staged shares to verify a pending mint")
        require_kcv(status, record)
        finish_restore(args, record, target)
    elif close_unbacked:
        path = args.registry / f'{args.device}.{record["domain"][:16]}.unbacked-retired.json'
        commit_record(args, path, record, source=active_record(args))
        print("Closed the unbacked activation. Mint a new device ID on a different token.")
    elif pending:
        path = args.registry / f'{args.device}.{record["domain"][:16]}.retired.json'
        commit_record(args, path, record, source=mint_reservation(args))
        print("Closed the mint reservation. Its token, domain and share set are permanently reserved.")
    else:
        commit_record(args, active_record(args), dict(record, replacement=None, retired=[*record["retired"], target]),
                      replace=True)
        print("Closed the replacement reservation. The former target is permanently reserved.")


def registry_digest(registry):
    return offline.kms_registry_digest(offline.kms_registry_files(registry))


def verify_registry(args, files):
    require(hex_string(args.root_key, 64), "the independently pinned Ed25519 root must be 64 lowercase hex")
    head = args.pin_store.head()
    if head["epoch"]:
        _, tip, _ = args.pin_store.current(head, chain_path=args.chain)
        record = args.pin_store.card(read_json(args.card_record), tip["card_record"])
        args.pin_store.check_registry(files, record)
        args.pin_store.require_admission(head, tip)
        print(f"Registry fingerprint verified against the admitted chain's card record {record['sequence']}.")
        return
    require(not args.chain and args.state_dir, "pre-genesis verification needs the live --state-dir")
    lines = offline.read_signing_state(args.state_dir, args.root_key)
    require(not offline.after_genesis(lines), "adopt the independently current chain before verifying a post-genesis registry")
    record = offline.card_record_current(read_json(args.card_record), args.root_key, lines)
    update, signed = offline.latest_kms_registry_update(lines, args.root_key)
    require(not update or signed, "registry update is awaiting a new signed card record")
    digest = offline.kms_registry_digest(files)
    require(offline.card_registry_fingerprint(record) == digest and (not update or update["fingerprint"] == digest),
            "registry fingerprint differs from the current signed card ceremony record")
    print(f"Registry fingerprint verified against signed card record {record['sequence']}.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true", help="run the production environment gate after registry validation")
    steps = parser.add_subparsers(dest="step", required=True)
    for step in ("mint", "backup", "restore", "reconcile", "fingerprint", "verify-registry"):
        command = steps.add_parser(step)
        command.add_argument("--registry", required=True, type=Path, help="trusted fleet record directory")
        if step != "fingerprint":
            command.add_argument("--pin-dir", required=True, type=Path, help="independent trusted KMS publication directory")
            command.add_argument("--tool-root", help="image's pinned regalia-kms verifier tree after genesis")
            command.add_argument("--tool-digest", help="verifier tree digest from the ceremony kit")
        if step in ("fingerprint", "verify-registry"):
            if step == "verify-registry":
                command.add_argument("--card-record", required=True, type=Path)
                command.add_argument("--state-dir", type=Path, help="current trusted signing state before genesis")
                command.add_argument("--chain", type=Path, help="signed membership chain to compare with the current tip")
                command.add_argument("--root-key", required=True, help="independently pinned Ed25519 root, 64 lowercase hex")
            continue
        command.add_argument("--device", required=True, help="independently recorded opaque device ID (32 lowercase hex)")
        command.add_argument("--state-dir", required=True, type=Path, help="current trusted signing state in the offline kit")
        if step in ("mint", "backup"):
            command.add_argument("--work", required=True, type=Path, help="private RAM staging directory")
        if step != "backup":
            command.add_argument("--reader", required=step != "reconcile", type=int, help="PC/SC reader index")
            command.add_argument("--serial", required=True, help="out-of-band serial of the target token")
        if step == "mint":
            command.add_argument("--threshold", type=int, required=True)
            command.add_argument("--shares", type=int, required=True)
            command.add_argument("--resume", action="store_true", help="finish this token's existing mint reservation")
        elif step == "backup":
            command.add_argument("--media", type=Path, action="append", required=True, help="one custody directory, repeat for each share")
        elif step == "restore":
            command.add_argument("--retired-serial", required=True, help="serial of the original token, retired before restoring")
            source = command.add_mutually_exclusive_group(required=True)
            source.add_argument("--share", type=Path, action="append", help="one custody share path, repeat for the quorum")
            source.add_argument("--paper", action="store_true", help="type the quorum from the handwritten forms with echo off")
        else:
            command.add_argument("--disposition", choices=("verify", "retire", "quarantine", "retire-unbacked"),
                                 required=True, help="verify a replacement or attest retirement or quarantine")
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        if args.step not in ("fingerprint", "verify-registry"):
            require(hex_string(args.device, 32), "device ID must be 32 lowercase hex characters")
        if args.step in ("mint", "backup"):
            require(args.work.is_dir() and not args.work.stat().st_mode & 0o077,
                    "work directory must exist and be private (mode 0700)")
        if args.step in ("mint", "restore", "reconcile"):
            require((args.reader is None or args.reader >= 0) and re.fullmatch(r"[A-Za-z0-9]{1,64}", args.serial),
                    "invalid reader or target serial")
        if args.step == "reconcile":
            require((args.reader is None) == (args.disposition == "quarantine"),
                    "verification and retirement require an attached reader; quarantine is for an unavailable target")
        if args.step == "restore":
            require(re.fullmatch(r"[A-Za-z0-9]{1,64}", args.retired_serial), "invalid retired token serial")
        with ExitStack() as stack:
            if args.step != "fingerprint":
                root = args.root_key if args.step == "verify-registry" else offline.kms_signing_root(args.state_dir)
                args.pin_store = stack.enter_context(offline.locked_kms_pin_store(
                    args.pin_dir, root, args.tool_root, args.tool_digest, separate_from=(args.registry, args.state_dir)))
            if args.step in ("fingerprint", "verify-registry"):
                args.registry = stack.enter_context(offline.locked_kms_directory(args.registry, "trusted registry"))
            else:
                args.registry, args.state_dir = stack.enter_context(offline.locked_kms_context(args.registry, args.state_dir))
                head = args.pin_store.head()
                lines = offline.kms_live_state(args.state_dir, root)
                if head["epoch"]:
                    _, _, pinned = args.pin_store.current(head, allow_pending=True)
                    require(offline.effective_card_pin(lines, root, offline.card_pin_tuple(pinned)),
                            "live signing state does not match the current pinned card record")
                    if head["pending"]:
                        pending = args.pin_store.pending_bundle(head)
                        require(not (pending / "manifest-proposal.json").exists() and not any(pending.glob("card-envelope-*.json")),
                                "the registry successor is staged; finish publication before another custody operation")
                    else:
                        args.pin_store.check_registry(offline.kms_registry_files(args.registry), pinned)
                else:
                    require(not offline.after_genesis(lines),
                            "adopt the independently current chain before using a post-genesis registry")
                require_current_registry(args, expected=head["target"], previous=head["previous_registry"])
            records, pending, seen = registry_records(args.registry)
            if args.preflight:
                gate = HERE / "go-nogo.sh"
                require(os.access(gate, os.X_OK), "go-nogo.sh is unavailable; cannot run the environment gate")
                result = subprocess.run([gate, "--env-only", "--no-card-discovery"], check=False)
                require(result.returncode == 0, "preflight failed; fix the environment before continuing")
            if args.step in ("mint", "backup"):
                offline.check_place(str(args.work))
            elif args.step in ("restore", "reconcile"):
                offline.check_place("/dev/shm")
            if args.step == "fingerprint":
                print(registry_digest(args.registry))
            elif args.step == "verify-registry":
                verify_registry(args, offline.kms_registry_files(args.registry))
            elif args.step == "mint":
                mint(args, records, pending, seen)
            elif args.step == "reconcile":
                require(args.device in pending or args.device in records, "device has no entry in the registry")
                reconcile(args, pending.get(args.device) or records[args.device], args.device in pending)
            else:
                require(args.device in records, "device has no verified activation in the fleet registry")
                record = records[args.device]
                if args.step == "backup":
                    def record_intent():
                        args.pin_store.begin(args.pin_store.head(), registry_digest(args.registry))

                    backup(args, record, record_intent=record_intent)
                else:
                    restore(args, record, seen)
    except offline.Refused as error:
        print(f"kms-dkek: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.TimeoutExpired):
        # Parsing and tool exceptions can carry plaintext shares or disclose local identifiers.
        print("kms-dkek: invalid or unavailable input, storage or card tool; operation failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
