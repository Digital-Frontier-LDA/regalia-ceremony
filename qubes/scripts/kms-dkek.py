#!/usr/bin/env python3
"""Mint, back up and restore one OpenSC DKEK domain per opaque KMS device ID."""

import argparse
import fcntl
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
from contextlib import ExitStack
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
LIMIT = 16_384


def hex_string(value, length):
    return isinstance(value, str) and re.fullmatch(rf"[a-f0-9]{{{length}}}", value) is not None


def read_json(path, *, private=False):
    # A FIFO or device on custody media must not block or feed a stream of data.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        status = os.fstat(file.fileno())
        require(stat.S_ISREG(status.st_mode), "DKEK input must be a regular file")
        if private:
            require(status.st_uid == os.geteuid() and not status.st_mode & 0o077,
                    "custody share must be owner-only")
        data = file.read(LIMIT + 1)
    require(len(data) <= LIMIT, "oversized DKEK record")
    return json.loads(data)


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
    seen = {key: set() for key in ("domain", "prime", "token")}
    for path in sorted(registry.glob("*.json")):
        record = read_json(path)
        fields = {"schema", "device", "domain", "prime", "threshold", "shares", "blob", "token",
                  "replacement", "retired"}
        require(isinstance(record, dict) and record.keys() == fields and record["schema"] == REGISTRY_SCHEMA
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
        require(active or reserving or abandoned, "invalid trusted fleet record filename")
        require(active or record["replacement"] is None, "only active records can reserve a replacement")
        for key, values in seen.items():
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
    kcv = status_kcv(status)
    require(kcv, "token returned an all-zero, missing or unusable DKEK KCV; activation is unverified")
    require(kcv == record["domain"][:16], "token reported a different DKEK KCV; activation is unverified")


def import_domain(args, record, shares, *, resume=False):
    assert_token(args.reader, args.serial)
    status = sc(args.reader)
    if resume and "key check value" in status.lower():
        require_kcv(status, record)
        return
    require_pending(status)
    prime = record["prime"]
    # OpenSC prints the ID in decimal and reads it as hex. The value requires whole bytes.
    lines = [prime]
    for index, value in shares[:record["threshold"]]:
        lines.extend(("", format(index, "x"), format(value, "016x")))
    with tempfile.TemporaryDirectory(dir="/dev/shm") as scratch:
        blob_path = Path(scratch) / "dkek.pbe"
        blob_path.write_bytes(bytes.fromhex(record["blob"]))
        sc(args.reader, "--import-dkek-share", str(blob_path),
           "--pwd-shares-total", str(record["threshold"]), data=("\n".join(lines) + "\n").encode())
    assert_token(args.reader, args.serial)
    require_kcv(sc(args.reader), record)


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
    try:
        return hashlib.sha256(opensc.decrypt_share(blob, password)).hexdigest()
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


def move_record(source, destination):
    os.rename(source, destination)
    sync_directory(destination.parent)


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
              "token": token, "replacement": None, "retired": []}
    password = verify_quorums(record, shares)
    require(len(password) == 8,
            "OpenSC dropped a leading-zero password byte; mint a fresh set before activation")
    record["domain"] = domain_of(blob, password)
    require(record["domain"][:16] not in seen["domain"], "shared DKEK domain or colliding KCV")
    require(record["domain"][:16] != "0" * 16, "minted domain has an unusable KCV")
    return record, shares


def mint(args, records, pending, seen):
    require(args.device not in records, "device ID already has a verified domain")
    token = serial_digest(args.serial)
    reservation = mint_reservation(args)
    record = pending.get(args.device)
    if args.resume:
        require(record is not None and record["token"] == token, "no mint reservation for this device and token")
        stage = staged_shares(args, record)
        require(stage.is_file(), "mint staging is unavailable; retire or quarantine the reserved token")
        shares = read_staging(stage, record)
        require(domain_of(bytes.fromhex(record["blob"]), verify_quorums(record, shares)) == record["domain"],
                "mint staging does not reproduce the reserved domain")
    else:
        require(record is None, "device has a pending mint; resume or reconcile its reserved token")
        require(token not in seen["token"], "token is already assigned, reserved or retired")
        record, shares = generate(args, token, seen)
        # The private RAM journal can be orphaned before reservation. It cannot reach
        # backup or the card. The durable reservation comes before any token import.
        write_json(staged_shares(args, record), [share_document(record, share) for share in shares], replace=True)
        write_json(reservation, record)
    import_domain(args, record, shares, resume=args.resume)
    move_record(reservation, active_record(args))
    print("Minted and verified one token domain. Complete its custody backup before use.")


def read_staging(path, record):
    documents = read_json(path, private=True)
    require(isinstance(documents, list), "invalid staged share set")
    return collect(record, documents)


def volume_id(directory):
    return os.fstat(directory).st_dev


def media_destinations(args, stack):
    blocked = {args.work.stat().st_dev, args.registry.stat().st_dev}
    volumes, destinations = set(), []
    for path in args.media:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        status = os.fstat(fd)
        require(status.st_uid == os.geteuid() and not status.st_mode & 0o077,
                "custody directory must be owner-only (mode 0700)")
        volume = volume_id(fd)
        require(volume not in volumes, "multiple custody directories are on the same volume")
        require(volume not in blocked, "custody volumes must be separate from staging and the registry")
        volumes.add(volume)
        # Pin the opened directory for validation, writes and readback across mount changes.
        destinations.append(Path(f"/proc/self/fd/{fd}") / f"{args.device}.dkek-share")
    return destinations


def backup(args, record):
    stage = staged_shares(args, record)
    shares = read_staging(stage, record)
    require(len(shares) == record["shares"] == len(args.media), "supply one custody directory per share")
    documents = [share_document(record, share) for share in shares]
    with ExitStack() as stack:
        destinations = media_destinations(args, stack)
        for path, doc in zip(destinations, documents):
            if path.exists() or path.is_symlink():
                require(read_json(path, private=True) == doc, "custody destination already contains a different share")
        for path, doc in zip(destinations, documents):
            if not path.exists():
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "w", encoding="ascii") as file:
                    file.write(json.dumps(doc, sort_keys=True) + "\n")
                    file.flush()
                    os.fsync(file.fileno())
                sync_directory(path.parent)
        readback = [read_json(path, private=True) for path in destinations]
    require(readback == documents, "custody media readback differs from the minted shares")
    password = verify_quorums(record, collect(record, readback))
    require(domain_of(bytes.fromhex(record["blob"]), password) == record["domain"],
            "reconstructed DKEK differs from the trusted device record")
    stage.unlink()
    print("Custody readback verified: every k-share quorum reconstructs and k-1 does not.")


def finish_restore(args, record, target):
    write_json(active_record(args), dict(record, token=target, replacement=None,
                                         retired=[*record["retired"], record["token"]]), replace=True)
    print("Restored the original device domain and verified its KCV on the replacement.")


def restore(args, record, seen):
    target = serial_digest(args.serial)
    require(serial_digest(args.retired_serial) == record["token"] and target != record["token"],
            "replacement must identify a different token and the current retired token")
    require(record["replacement"] in (None, target), "another replacement is already reserved")
    resume = record["replacement"] == target
    require(resume or target not in seen["token"], "replacement token is already assigned, reserved or retired")
    require(len(args.share) == record["threshold"], f'exactly {record["threshold"]} distinct shares are required')
    shares = collect(record, [read_json(path) for path in args.share])
    require(domain_of(bytes.fromhex(record["blob"]), reconstruct(record, shares)) == record["domain"],
            "foreign or altered DKEK domain")
    if not resume:
        assert_token(args.reader, args.serial)
        require_pending(sc(args.reader))
        write_json(active_record(args), dict(record, replacement=target), replace=True)
    import_domain(args, record, shares, resume=resume)
    finish_restore(args, record, target)


def reconcile(args, record, pending):
    target = serial_digest(args.serial)
    reserved = record["token"] if pending else record["replacement"]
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
    elif pending:
        path = args.registry / f'{args.device}.{record["domain"][:16]}.retired.json'
        move_record(mint_reservation(args), path)
        print("Closed the mint reservation. Its token, domain and share set are permanently reserved.")
    else:
        write_json(active_record(args), dict(record, replacement=None, retired=[*record["retired"], target]),
                   replace=True)
        print("Closed the replacement reservation. The former target is permanently reserved.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    steps = parser.add_subparsers(dest="step", required=True)
    for step in ("mint", "backup", "restore", "reconcile"):
        command = steps.add_parser(step)
        command.add_argument("--registry", required=True, type=Path, help="trusted fleet record directory")
        command.add_argument("--device", required=True, help="independently recorded opaque device ID (32 lowercase hex)")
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
            command.add_argument("--share", type=Path, action="append", required=True, help="one custody share path, repeat for the quorum")
        else:
            command.add_argument("--disposition", choices=("verify", "retire", "quarantine"), required=True,
                                 help="verify an attached replacement, attest attached retirement, or attest unavailable quarantine")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        require(hex_string(args.device, 32), "device ID must be 32 lowercase hex characters")
        if args.step in ("mint", "backup"):
            require(args.work.is_dir() and not args.work.stat().st_mode & 0o077,
                    "work directory must exist and be private (mode 0700)")
            offline.check_place(str(args.work))
        else:
            offline.check_place("/dev/shm")
        if args.step != "backup":
            require((args.reader is None or args.reader >= 0) and re.fullmatch(r"[A-Za-z0-9]{1,64}", args.serial),
                    "invalid reader or target serial")
        if args.step == "reconcile":
            require((args.reader is None) == (args.disposition == "quarantine"),
                    "verify and retire require an attached reader; quarantine is for an unavailable target")
        if args.step == "restore":
            require(re.fullmatch(r"[A-Za-z0-9]{1,64}", args.retired_serial), "invalid retired token serial")
        if args.step == "mint":
            require(2 <= args.threshold <= args.shares <= 16 and args.shares >= 3,
                    "OpenSC needs at least 3 shares and a threshold between 2 and the share count")
        directory = os.open(args.registry, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            require(not os.fstat(directory).st_mode & 0o077, "trusted registry directory must be private (mode 0700)")
            fcntl.flock(directory, fcntl.LOCK_EX)
            records, pending, seen = registry_records(args.registry)
            if args.step == "mint":
                mint(args, records, pending, seen)
            elif args.step == "reconcile":
                require(args.device in pending or args.device in records, "device has no entry in the registry")
                reconcile(args, pending.get(args.device) or records[args.device], args.device in pending)
            else:
                require(args.device in records, "device has no verified activation in the fleet registry")
                record = records[args.device]
                if args.step == "backup":
                    backup(args, record)
                else:
                    restore(args, record, seen)
        finally:
            os.close(directory)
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
