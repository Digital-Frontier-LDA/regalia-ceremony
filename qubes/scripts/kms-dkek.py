#!/usr/bin/env python3
"""Mint, back up and restore one OpenSC DKEK domain per opaque KMS device ID."""

import argparse
import fcntl
import hashlib
import importlib.machinery
import itertools
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
offline = importlib.machinery.SourceFileLoader("offline_keys", str(HERE / "offline-keys.py")).load_module()
opensc = importlib.machinery.SourceFileLoader("dkek_codec", str(HERE / "hsm-dkek-encode-key.py")).load_module()
require = offline.require
SCHEMA = "regalia.kms-dkek/v1"
LIMIT = 16_384


def hex_string(value, length):
    return isinstance(value, str) and re.fullmatch(rf"[a-f0-9]{{{length}}}", value) is not None


def read_json(path):
    # A FIFO or device on custody media must not block or feed a stream of data.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        require(stat.S_ISREG(os.fstat(file.fileno()).st_mode), "DKEK input must be a regular file")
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
    records = {}
    seen = {key: set() for key in ("domain", "prime", "token")}
    for path in sorted(registry.glob("*.json")):
        record = read_json(path)
        fields = {"schema", "device", "domain", "prime", "threshold", "shares", "blob", "token", "replacement"}
        require(isinstance(record, dict) and record.keys() == fields and record["schema"] == SCHEMA
                and hex_string(record["device"], 32) and path.stem == record["device"]
                and hex_string(record["domain"], 64) and hex_string(record["prime"], 16)
                and hex_string(record["blob"], 128) and hex_string(record["token"], 64)
                and (record["replacement"] is None or hex_string(record["replacement"], 64))
                and type(record["threshold"]) is type(record["shares"]) is int
                and 2 <= record["threshold"] <= record["shares"] <= 16 and record["shares"] >= 3,
                "invalid trusted fleet record")
        for key, values in seen.items():
            value = record[key][:16] if key == "domain" else record[key]
            require(value not in values, "shared domain, share set or token in the fleet registry")
            values.add(value)
        if record["replacement"] is not None:
            require(record["replacement"] not in seen["token"], "replacement is assigned to another token")
            seen["token"].add(record["replacement"])
        records[record["device"]] = record
    return records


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
    values = re.findall(r"^DKEK key check value[ \t]*:[ \t]*([0-9a-fA-F:]+)[ \t]*$", status, re.MULTILINE)
    return values[0].replace(":", "").lower() if len(values) == 1 else ""


def require_pending(status):
    require(re.findall(r"^DKEK shares[ \t]*:[ \t]*(\d+)[ \t]*$", status, re.MULTILINE) == ["1"]
            and status.splitlines().count("DKEK import pending, 1 share(s) still missing") == 1
            and "key check value" not in status.lower(),
            "target already holds a DKEK domain or is not prepared for exactly one pending share")


def import_domain(args, record, blob_path, shares, *, resume=False):
    assert_token(args.reader, args.serial)
    status = sc(args.reader)
    want = record["domain"][:16]
    if resume and want != "0" * 16 and status_kcv(status) == want:
        return
    require_pending(status)
    prime = record["prime"]
    # OpenSC prints the ID in decimal and reads it as hex. The value requires whole bytes.
    lines = [prime]
    for index, value in shares[:record["threshold"]]:
        lines.extend(("", format(index, "x"), format(value, "016x")))
    sc(args.reader, "--import-dkek-share", str(blob_path),
       "--pwd-shares-total", str(record["threshold"]), data=("\n".join(lines) + "\n").encode())
    assert_token(args.reader, args.serial)
    require(want != "0" * 16 and status_kcv(sc(args.reader)) == want,
            "token did not report the expected DKEK KCV; leave it out of service")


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


def mint(args, records):
    require(args.device not in records, "device ID already has a domain")
    token = serial_digest(args.serial)
    require(all(token not in (record["token"], record["replacement"]) for record in records.values()),
            "token is already assigned a DKEK domain")
    assert_token(args.reader, args.serial)
    require_pending(sc(args.reader))
    stage = args.work / (args.device + ".json")
    require(not stage.exists(), "a staged share set already exists for this device")
    with tempfile.TemporaryDirectory(dir=args.work) as scratch:
        blob_path = Path(scratch) / "dkek.pbe"
        output = sc(args.reader, "--create-dkek-share", str(blob_path), "--pwd-shares-threshold",
                    str(args.threshold), "--pwd-shares-total", str(args.shares), data=b"\n" * (2 * args.shares + 1))
        prime, shares = opensc.parse_share_file(output)
        require(len(shares) == args.shares and 2**63 <= prime < 2**64, "invalid minted password share set")
        require({index for index, _ in shares} == set(range(1, args.shares + 1))
                and all(0 <= value < prime for _, value in shares),
                "invalid minted password share")
        set_prime = format(prime, "016x")
        require(all(record["prime"] != set_prime for record in records.values()), "shared DKEK share set")
        blob = blob_path.read_bytes()
        record = {"schema": SCHEMA, "device": args.device, "prime": set_prime,
                  "threshold": args.threshold, "shares": args.shares, "blob": blob.hex(),
                  "token": token, "replacement": None}
        record["domain"] = domain_of(blob, verify_quorums(record, shares))
        require(all(other["domain"][:16] != record["domain"][:16] for other in records.values()),
                "shared DKEK domain or colliding KCV")
        require(record["domain"][:16] != "0" * 16, "minted domain has an unusable KCV")
        write_json(stage, [share_document(record, share) for share in shares])
        write_json(args.registry / (args.device + ".json"), record)
        import_domain(args, record, blob_path, shares)
    print("Minted and verified one token domain. Complete its custody backup before use.")


def backup(args, record):
    stage = args.work / (args.device + ".json")
    documents = read_json(stage)
    require(isinstance(documents, list), "invalid staged share set")
    shares = collect(record, documents)
    require(len(shares) == record["shares"] == len(args.media), "supply one custody directory per share")
    directories = [path.resolve(strict=True) for path in args.media]
    require(len(set(directories)) == len(directories) and all(path.is_dir() for path in directories),
            "custody directories must be distinct")
    require(all(path not in (args.work.resolve(), args.registry.resolve()) for path in directories),
            "custody directories must be separate from staging and the registry")
    destinations = [path / (args.device + ".dkek-share") for path in directories]
    # Check every existing file before writing, so a retry can reuse a matching partial backup.
    for path, doc in zip(destinations, documents):
        if path.exists() or path.is_symlink():
            require(read_json(path) == doc, "custody destination already contains a different share")
    for path, doc in zip(destinations, documents):
        if not path.exists():
            # Use exclusive creation on removable media, including filesystems without
            # hard links. A failed transfer keeps RAM staging for a verified retry.
            with path.open("x", encoding="ascii") as file:
                file.write(json.dumps(doc, sort_keys=True) + "\n")
                file.flush()
                os.fsync(file.fileno())
            sync_directory(path.parent)
    readback = [read_json(path) for path in destinations]
    require(readback == documents, "custody media readback differs from the minted shares")
    password = verify_quorums(record, collect(record, readback))
    require(domain_of(bytes.fromhex(record["blob"]), password) == record["domain"],
            "reconstructed DKEK differs from the trusted device record")
    stage.unlink()
    print("Custody readback verified: every k-share quorum reconstructs and k-1 does not.")


def restore(args, records, record):
    target = serial_digest(args.serial)
    require(serial_digest(args.retired_serial) == record["token"] and target != record["token"],
            "replacement must identify a different token and the current retired token")
    require(record["replacement"] in (None, target), "another replacement is already reserved")
    require(all(target not in (other["token"], other["replacement"])
                for device, other in records.items() if device != args.device),
            "replacement token is assigned to another device")
    require(len(args.share) == record["threshold"], f'exactly {record["threshold"]} distinct shares are required')
    shares = collect(record, [read_json(path) for path in args.share])
    blob = bytes.fromhex(record["blob"])
    require(domain_of(blob, reconstruct(record, shares)) == record["domain"], "foreign or altered DKEK domain")
    assert_token(args.reader, args.serial)
    path = args.registry / (args.device + ".json")
    resume = record["replacement"] is not None
    if not resume:
        require_pending(sc(args.reader))
        write_json(path, dict(record, replacement=target), replace=True)
    with tempfile.TemporaryDirectory(dir="/dev/shm") as scratch:
        blob_path = Path(scratch) / "dkek.pbe"
        blob_path.write_bytes(blob)
        import_domain(args, record, blob_path, shares, resume=resume)
    write_json(path, dict(record, token=target, replacement=None), replace=True)
    print("Restored the original device domain and verified its KCV on the replacement.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    steps = parser.add_subparsers(dest="step", required=True)
    for step in ("mint", "backup", "restore"):
        command = steps.add_parser(step)
        command.add_argument("--registry", required=True, type=Path, help="trusted fleet record directory")
        command.add_argument("--device", required=True, help="independently recorded opaque device ID (32 lowercase hex)")
        if step != "restore":
            command.add_argument("--work", required=True, type=Path, help="private RAM staging directory")
        if step != "backup":
            command.add_argument("--reader", required=True, type=int, help="PC/SC reader index")
            command.add_argument("--serial", required=True, help="out-of-band serial of the target token")
        if step == "mint":
            command.add_argument("--threshold", type=int, required=True)
            command.add_argument("--shares", type=int, required=True)
        elif step == "backup":
            command.add_argument("--media", type=Path, action="append", required=True, help="one custody directory, repeat for each share")
        else:
            command.add_argument("--retired-serial", required=True, help="serial of the original token, retired before restoring")
            command.add_argument("--share", type=Path, action="append", required=True, help="one custody share path, repeat for the quorum")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        require(hex_string(args.device, 32), "device ID must be 32 lowercase hex characters")
        if args.step != "restore":
            require(args.work.is_dir() and not args.work.stat().st_mode & 0o077,
                    "work directory must exist and be private (mode 0700)")
            offline.check_place(str(args.work))
        else:
            offline.check_place("/dev/shm")
        if args.step != "backup":
            require(args.reader >= 0 and re.fullmatch(r"[A-Za-z0-9]{1,64}", args.serial), "invalid reader or target serial")
        if args.step == "restore":
            require(re.fullmatch(r"[A-Za-z0-9]{1,64}", args.retired_serial), "invalid retired token serial")
        if args.step == "mint":
            require(2 <= args.threshold <= args.shares <= 16 and args.shares >= 3,
                    "OpenSC needs at least 3 shares and a threshold between 2 and the share count")
        directory = os.open(args.registry, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            require(not os.fstat(directory).st_mode & 0o077, "trusted registry directory must be private (mode 0700)")
            fcntl.flock(directory, fcntl.LOCK_EX)
            records = registry_records(args.registry)
            if args.step == "mint":
                mint(args, records)
            else:
                require(args.device in records, "device absent from the trusted fleet registry")
                record = records[args.device]
                if args.step == "backup":
                    backup(args, record)
                else:
                    restore(args, records, record)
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
