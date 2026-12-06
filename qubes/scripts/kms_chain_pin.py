"""Durable publication of the chain pin used by KMS DKEK custody."""

import datetime
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

MAX_CHAIN = 64 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}")
HEAD = "current.json"
CHAIN = "chain.json"
CARD = "card-record.json"
REGISTRY = "registry"
PROPOSAL = "manifest-proposal.json"
ENVELOPE = "manifest-signed.json"
ADMISSION = "admission-readback.json"
# The bare-metal lease service writes this unsigned runtime document. The node,
# rather than the offline kit, judges its boot clock and authenticated readiness.
NODE_ADMISSION_FIELDS = (
    "schema", "node_id", "session_id", "boot_id", "epoch", "manifest_digest", "hsm_serials", "lease_issued_at",
    "requested_boottime_ms", "cluster_id", "state_epoch", "state_revision", "session_key", "serve_until_boottime_ms",
    "mode", "reason",
)
BOOT_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
MAX_LEASE_MS = 30_000


def manifest_digest(manifest):
    return hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def read_bytes(path, limit=MAX_CHAIN, *, sync_file=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise ValueError("publication input must be a regular file")
        data = file.read(limit + 1)
        if sync_file:
            os.fsync(file.fileno())
    if len(data) > limit:
        raise ValueError("oversized publication input")
    return data


class PinStore:
    """The trusted kit keeps this directory separately from custody copies and the live log."""

    def __init__(self, offline, directory, root, tool_root=None, tool_digest=None):
        self.offline = offline
        self.require = offline.require
        self.directory = Path(directory)
        self.root = root
        self.tool_root = tool_root
        self.tool_digest = tool_digest

    manifest_digest = staticmethod(manifest_digest)

    def require_persistent(self):
        kind = self.offline.fs_type(self.directory)
        self.require(os.environ.get("CEREMONY_SIMULATE") == "1"
                     or (kind and kind not in ("tmpfs", "ramfs", "devtmpfs")),
                     "the post-genesis publication directory needs persistent kit storage")

    def store(self, path, value, *, replace=False):
        data = self.offline.canonical(value) + b"\n"
        if not replace and os.path.lexists(path):
            self.require(read_bytes(path) == data, "publication artifact already exists with different content")
            self.offline._fsync_dir(path.parent)
            return
        prefix = self.pointer_scratch_prefix(value) if path == self.directory / HEAD else ".publish-"
        descriptor, scratch = tempfile.mkstemp(dir=path.parent, prefix=prefix)
        try:
            with os.fdopen(descriptor, "wb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
            if replace:
                os.replace(scratch, path)
            else:
                os.link(scratch, path)
        finally:
            Path(scratch).unlink(missing_ok=True)
        self.offline._fsync_dir(path.parent)
        self.require(read_bytes(path) == data, "publication artifact failed readback")

    def pointer_scratch_prefix(self, value):
        return ".publish-current-" + hashlib.sha256(self.offline.canonical(value)).hexdigest() + "-"

    def head(self):
        document = self.read_head()
        # A previous invocation may have replaced the pointer without syncing its parent.
        self.offline._fsync_dir(self.directory)
        return document

    def read_head(self):
        document = json.loads(read_bytes(self.directory / HEAD, 4096))
        if isinstance(document, dict):
            document.setdefault("previous_registry", "")
        self.offline._exact(document, ("root", "epoch", "digest", "bundle", "pending", "target", "previous_registry"),
                            "current chain evidence")
        self.require(document["root"] == self.root and type(document["epoch"]) is int and document["epoch"] >= 0,
                     "trusted publication directory belongs to another root or has an invalid epoch")
        if document["epoch"] == 0:
            self.require(all(document[key] == "" for key in ("digest", "bundle", "pending", "target", "previous_registry")),
                         "invalid pre-genesis chain evidence")
        else:
            self.require_persistent()
            self.require(isinstance(document["digest"], str) and HEX.fullmatch(document["digest"]), "invalid current tip digest")
            self.require(re.fullmatch(r"(?:adopt|advance)-[1-9][0-9]*-[0-9a-f]{64}", str(document["bundle"])),
                         "invalid current chain bundle")
            self.require(document["pending"] in ("", self.pending_name(document)), "invalid pending pin advance")
            self.require(isinstance(document["target"], str) and
                         (HEX.fullmatch(document["target"]) if document["pending"] else document["target"] == ""),
                         "invalid pending registry fingerprint")
            previous = document["previous_registry"]
            self.require(previous == "" or (document["pending"] and isinstance(previous, str) and HEX.fullmatch(previous)),
                         "invalid preceding registry fingerprint")
        return document

    def empty_head(self):
        return {"root": self.root, "epoch": 0, "digest": "", "bundle": "", "pending": "", "target": "",
                "previous_registry": ""}

    def init(self):
        self.require(not list(self.directory.iterdir()), "initialize only an empty trusted publication directory")
        self.offline._fsync_dir(self.directory.parent)
        self.store(self.directory / HEAD, self.empty_head())

    def verify_chain(self, path):
        return self.verify_chain_bytes(read_bytes(path))

    def verify_chain_bytes(self, raw):
        self.require(self.tool_root and self.tool_digest, "provide the pinned verifier's --tool-root and --tool-digest")
        self.require(self.offline.tree_digest(self.tool_root) == self.tool_digest, "KMS verifier tree does not match --tool-digest")
        # The verifier and parser judge the same bytes, regardless of changes to the caller's path.
        with tempfile.TemporaryDirectory(dir="/dev/shm", prefix="kms-chain-") as temporary:
            snapshot = Path(temporary) / CHAIN
            snapshot.write_bytes(raw)
            result = subprocess.run([self.offline.PYTHON, "-Es", "-m", "deploy.baremetal.manifest", "verify",
                                     "--root-key", self.root, "--chain", str(snapshot)], cwd=self.tool_root,
                                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=90, check=False)
        self.require(result.returncode == 0, "the pinned KMS verifier refused the membership chain")
        self.require(self.offline.tree_digest(self.tool_root) == self.tool_digest, "KMS verifier tree changed while verifying")
        chain = json.loads(raw)
        tip = chain[-1]["manifest"]
        pin = tip.get("card_record")
        self.require(pin is not None, "the verified chain has no card-record pin")
        lines = result.stdout.splitlines()
        self.require(lines == [f"chain verified: {len(chain)} envelopes, epoch {tip['epoch']}, digest {manifest_digest(tip)}",
                               f"CARD-RECORD-PIN {pin['sequence']} {pin['digest']}"],
                     "membership chain does not match the verifier's tip and card-record pin")
        return chain, tip

    def card(self, document, pin):
        record = self.offline.verify_card_record(document, self.root)
        self.require(self.offline.card_record_digest(record) == pin["digest"] and record["sequence"] == pin["sequence"],
                     "card envelope is not the verified chain's pinned record")
        return record

    def check_registry(self, files, record, *, allow_empty=False):
        fingerprint = self.offline.card_registry_fingerprint(record)
        self.require((allow_empty and fingerprint is None and not files)
                     or fingerprint == self.offline.kms_registry_digest(files),
                     "registry does not match the verified pinned card fingerprint")

    def check_admission(self, head, tip, evidence):
        digest = evidence.get("admission_sha256") if isinstance(evidence, dict) else None
        self.require(isinstance(digest, str) and HEX.fullmatch(digest) and digest != "0" * 64,
                     "confirm a live node admission file digest before replacing custody copies")
        self.offline._exact(evidence, ("node_id", "epoch", "manifest_digest", "admission_sha256"), "node admission readback")
        self.require(type(evidence["epoch"]) is int and evidence["epoch"] == head["epoch"]
                     and evidence["manifest_digest"] == head["digest"],
                     "node admission readback does not match the current epoch and digest")
        self.require(any(node["node_id"] == evidence["node_id"] and node["state"] in ("ACTIVE", "DRAINING")
                         for node in tip["nodes"]), "admission readback names a node that is not a serving node in this manifest")

    def confirm_admission(self, head, tip, typed, capture):
        fields = typed.split()
        self.require(len(fields) == 6 and fields[0] == "ADMITTED",
                     "readback must report ADMITTED followed by node ID, epoch, manifest digest, admission SHA-256 and node boottime")
        _, node, epoch, digest, admission_sha256, observed = fields
        self.require(epoch == str(head["epoch"]), "node admission readback does not match the current epoch and digest")
        evidence = {"node_id": node, "epoch": head["epoch"], "manifest_digest": digest, "admission_sha256": admission_sha256}
        self.check_admission(head, tip, evidence)
        raw = read_bytes(capture, 4096)
        self.require(hashlib.sha256(raw).hexdigest() == admission_sha256,
                     "captured file does not match the node admission file digest read back from the console")
        document = json.loads(raw)
        self.offline._exact(document, NODE_ADMISSION_FIELDS, "captured node admission file")
        self.require(document["schema"] == "regalia.admission/v4", "unsupported node admission file schema")
        self.require(type(document["epoch"]) is int and all(document[key] == evidence[key] for key in
                     ("node_id", "epoch", "manifest_digest")), "captured node admission does not match the confirmed node, epoch and digest")
        boot, session = document["boot_id"], document["session_id"]
        self.require(isinstance(boot, str) and BOOT_ID.fullmatch(boot) and isinstance(session, str) and HEX.fullmatch(session),
                     "captured node admission has no valid boot and session identity")
        self.require(re.fullmatch(r"[1-9][0-9]{0,18}", observed), "read back the node's positive boottime in milliseconds")
        at = int(observed)
        requested, until = document["requested_boottime_ms"], document["serve_until_boottime_ms"]
        mode = "single" if tip.get("topology", {}).get("profile") == "single-node" else "lease"
        self.require(type(requested) is int and type(until) is int and 0 <= requested <= at < until <= at + MAX_LEASE_MS
                     and document["mode"] == mode and document["reason"] == "",
                     "node was not admitted under a serving lease at the observed boottime")
        # A fresh console readback may replace a tuple-only receipt from an older kit.
        self.store(self.directory / head["bundle"] / ADMISSION, evidence, replace=True)

    def require_admission(self, head, tip):
        path = self.directory / head["bundle"] / ADMISSION
        self.require(path.is_file(), "node admission readback is required before replacing custody copies")
        evidence = json.loads(read_bytes(path, 4096))
        self.check_admission(head, tip, evidence)
        self.offline._fsync_dir(path.parent)

    def current(self, head, *, chain_path=None, allow_pending=False):
        self.require(not head["pending"] or allow_pending, "a pin advance is pending; verify or complete the staged successor")
        self.require(head["epoch"], "the trusted publication directory has no verified post-genesis tip")
        bundle = self.directory / head["bundle"]
        self.offline._state_dir_info(bundle)
        chain, tip = self.verify_chain(chain_path or bundle / CHAIN)
        self.require((tip["epoch"], manifest_digest(tip)) == (head["epoch"], head["digest"]),
                     "membership chain does not match the independently current tip")
        document = json.loads(read_bytes(bundle / CARD, 1 << 20))
        record = self.card(document, tip["card_record"])
        self.offline._state_dir_info(bundle / REGISTRY)
        self.check_registry(self.offline.kms_registry_files(bundle / REGISTRY), record, allow_empty=True)
        return chain, tip, record

    def snapshot_registry(self, bundle, files):
        registry = bundle / REGISTRY
        registry.mkdir(mode=0o700, exist_ok=True)
        self.offline._state_dir_info(registry)
        for name, record in files.items():
            self.require(Path(name).name == name and name.endswith(".json"), "invalid registry filename")
            self.store(registry / name, record)
        self.require(self.offline.kms_registry_files(registry) == files, "registry snapshot failed readback")
        self.offline._fsync_dir(bundle)

    def adopt(self, chain_path, card_path, registry, expected_tip, *, first=False):
        self.require_persistent()
        pointer = self.directory / HEAD
        has_pointer = os.path.lexists(pointer)
        # Same-tip adoption verifies the supplied evidence before syncing the existing pointer.
        head = self.empty_head() if first and not has_pointer else self.read_head()
        self.require(not head["pending"], "finish the staged pin advance before adopting another chain")
        chain, tip = self.verify_chain(chain_path)
        digest = manifest_digest(tip)
        self.require(expected_tip == f"{tip['epoch']}:{digest}", "membership chain does not match the independently supplied current tip")
        bundle = self.directory / f"adopt-{tip['epoch']}-{digest}"
        if first and has_pointer:
            self.require((head["epoch"], head["digest"], head["bundle"]) == (tip["epoch"], digest, bundle.name)
                         and set(self.directory.iterdir()) == {pointer, bundle},
                         "the trusted publication directory is already established with different evidence")
        self.require(tip["epoch"] >= head["epoch"], "cannot move the trusted chain tip backward")
        if head["epoch"]:
            base, old_tip, _ = self.current(head)
            self.require(chain[:len(base)] == base, "membership chain does not extend the trusted current tip")
            self.require(old_tip["card_record"] == tip["card_record"], "advance the registry pin through staged publication")
        document = json.loads(read_bytes(card_path, 1 << 20))
        record = self.card(document, tip["card_record"])
        files = self.offline.kms_registry_files(registry)
        self.check_registry(files, record, allow_empty=True)
        if first:
            # The kit directory may have just been created. Make its name
            # durable before publishing (or accepting a retry of) its first pin.
            self.offline._fsync_dir(self.directory.parent)
        if tip["epoch"] == head["epoch"]:
            if first:
                self.require(json.loads(read_bytes(bundle / CARD, 1 << 20)) == document
                             and self.offline.kms_registry_files(bundle / REGISTRY) == files,
                             "the existing first pin bundle differs from the supplied evidence")
            # An earlier invocation can have replaced the pointer without syncing its directory.
            self.offline._fsync_dir(pointer.parent)
            return tip
        if has_pointer:
            self.offline._fsync_dir(pointer.parent)
        successor = dict(head, epoch=tip["epoch"], digest=digest, bundle=bundle.name)
        abandoned = set()
        if first:
            entries = set(self.directory.iterdir())
            abandoned = entries - {bundle}
            prefix = self.pointer_scratch_prefix(successor)
            self.require(not abandoned or (bundle in entries and all(
                re.fullmatch(re.escape(prefix) + r"[a-z0-9_]{8}", path.name) for path in abandoned)),
                "initialize only an empty publication directory or retry its exact staged first pin")
            for path in abandoned:
                status = path.lstat()
                self.require(stat.S_ISREG(status.st_mode) and stat.S_IMODE(status.st_mode) == 0o600
                             and status.st_uid == os.geteuid() and status.st_nlink == 1,
                             "unsafe abandoned first-pin scratch file")
        bundle.mkdir(mode=0o700, exist_ok=True)
        self.offline._state_dir_info(bundle)
        self.store(bundle / CHAIN, chain)
        self.store(bundle / CARD, document)
        self.snapshot_registry(bundle, files)
        self.current(successor)
        for path in abandoned:
            path.unlink()
        self.store(pointer, successor, replace=True)
        return tip

    @staticmethod
    def pending_name(head):
        return f"advance-{head['epoch'] + 1}-{head['digest']}"

    def begin(self, head, fingerprint):
        """Record intent before a post-genesis change can affect custody or a card."""
        if head["epoch"] and not head["pending"]:
            pending = self.directory / self.pending_name(head)
            pending.mkdir(mode=0o700, exist_ok=True)
            self.offline._state_dir_info(pending)
            self.require(not list(pending.iterdir()), "unexpected artifacts before a new pin advance")
            self.store(self.directory / HEAD, dict(head, pending=pending.name, target=fingerprint), replace=True)

    def authorize_registry_write(self, previous, fingerprint):
        head = self.head()
        if head["epoch"]:
            self.begin(head, previous)
            head = self.head()
            self.require(head["target"] == previous, "registry differs from the publication intent")
            self.store(self.directory / HEAD, dict(head, target=fingerprint, previous_registry=previous), replace=True)

    def pending_bundle(self, head):
        self.require(head["pending"], "record pending pin-advance intent first")
        bundle = self.directory / head["pending"]
        self.offline._state_dir_info(bundle)
        return bundle

    def successor_card(self, documents, old):
        self.require(documents, "supply the signed successor card record")
        record = old
        facts = self.offline.CARD_FIELDS + ("release_key",)
        for document in documents:
            checked = self.offline.verify_card_record(document, self.root)
            self.require(checked["sequence"] == record["sequence"] + 1
                         and checked["supersedes"] == self.offline.card_record_digest(record),
                         "card successor does not continue the current pin")
            self.require(all(checked[key] == old[key] for key in facts), "pin advance cannot change card policy facts")
            record = checked
        return record

    def recover_signed_card(self, bundle, out, old, lines, registry_digest):
        """Finish staging a card the live log already names, without asking for the quorum again."""
        pin = self.offline.card_pin_tuple(old)
        if self.offline.effective_card_pin(lines, self.root, pin):
            return None
        cards = self.offline.card_lines_of(lines, self.root)
        self.require(len(cards) >= 2, "live signing state does not continue the current pinned card record")
        predecessor, last = cards[-2:]
        baseline = cards[0]
        rebuilt = (len(cards) == 3 and baseline["kind"] == self.offline.BASELINE_KIND and baseline["source"] == "chain"
                   and (baseline["sequence"], baseline["digest"]) == pin)
        self.require((predecessor["sequence"], predecessor["digest"]) == pin or rebuilt,
                     "live signing state does not continue the current pinned card record")
        sequence = pin[0] + (2 if rebuilt else 1)
        self.require(last["sequence"] == sequence, "live signing state already advanced beyond the expected card successor")
        released = Path(out) / f"card-record-{sequence}.record.json"
        pending = Path(out) / f"card-record-{sequence}.pending.json"
        paths = [path for path in (released, pending) if os.path.lexists(path)]
        self.require(len(paths) == 1, "the exact signed card successor is unavailable; recover it from the original output before retrying")
        document = json.loads(read_bytes(paths[0], 1 << 20))
        record = self.card(document, last)
        facts = self.offline.CARD_FIELDS + ("release_key",)
        self.require(record["supersedes"] == predecessor["digest"] and all(record[key] == old[key] for key in facts)
                     and self.offline.card_registry_fingerprint(record) == registry_digest,
                     "the signed card successor differs from the current card facts, predecessor or registry intent")
        if paths[0] == pending:
            os.rename(pending, released)
        self.offline._fsync_dir(out)
        self.store(bundle / f"card-envelope-{sequence}.json", document)
        return record, released

    def prepare(self, head, registry, card_paths):
        bundle = self.pending_bundle(head)
        _, tip, old = self.current(head, allow_pending=True)
        documents = [json.loads(read_bytes(path, 1 << 20)) for path in card_paths]
        record = self.successor_card(documents, old)
        files = self.offline.kms_registry_files(registry)
        self.require(self.offline.kms_registry_digest(files) == head["target"], "registry differs from the publication intent")
        self.check_registry(files, record)
        self.snapshot_registry(bundle, files)
        self.store(bundle / "card-history.json", documents)
        self.store(bundle / CARD, documents[-1])
        path = bundle / PROPOSAL
        issued_at = (json.loads(read_bytes(path))["issued_at"] if path.exists()
                     else datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.store(path, self.candidate(tip, record, issued_at))
        return path

    def candidate(self, tip, record, issued_at):
        return dict(tip, epoch=tip["epoch"] + 1, prev_digest=manifest_digest(tip), issued_at=issued_at,
                    card_record={"sequence": record["sequence"], "digest": self.offline.card_record_digest(record)})

    def staged(self, head):
        bundle = self.pending_bundle(head)
        base, tip, old = self.current(head, allow_pending=True)
        documents = json.loads(read_bytes(bundle / "card-history.json"))
        record = self.successor_card(documents, old)
        self.require(json.loads(read_bytes(bundle / CARD, 1 << 20)) == documents[-1], "staged card envelope failed readback")
        self.offline._state_dir_info(bundle / REGISTRY)
        self.check_registry(self.offline.kms_registry_files(bundle / REGISTRY), record)
        self.require(self.offline.card_registry_fingerprint(record) == head["target"], "staged card differs from the publication intent")
        candidate = json.loads(read_bytes(bundle / PROPOSAL, 1 << 20))
        self.require(candidate == self.candidate(tip, record, candidate["issued_at"]),
                     "staged proposal changes more than the card pin")
        self.offline._fsync_dir(bundle)
        return bundle, base, tip, candidate

    def publish(self, head, *, check_only=False):
        if not check_only and not head["pending"] and head["bundle"].startswith("advance-"):
            # Retrying after a failed current-pointer sync can see the published successor already current.
            self.current(head)
            return head
        bundle, base, _, candidate = self.staged(head)
        signed = json.loads(read_bytes(bundle / ENVELOPE, 1 << 20, sync_file=True))
        self.require(isinstance(signed, dict) and signed.get("manifest") == candidate,
                     "signed successor does not contain the exact staged proposal")
        path = bundle / CHAIN
        appended = [*base, signed]
        canonical = self.offline.canonical(appended)
        chain, tip = self.verify_chain_bytes(canonical)
        self.require(chain == appended and tip == candidate,
                     "signed successor does not extend the current tip with the exact staged proposal")
        # A hard stop can leave a strict prefix of the pinned signer's chain-out.
        # Preserve unexpected content, and authenticate the successor independently of this file.
        try:
            existing = read_bytes(path, sync_file=True)
        except FileNotFoundError:
            existing = None
        representations = (json.dumps(appended, sort_keys=True).encode() + b"\n", canonical + b"\n")
        rebuild = existing is None or any(data.startswith(existing) and data != existing for data in representations)
        if not rebuild and existing not in representations:
            self.require(self.verify_chain_bytes(existing)[0] == chain, "existing chain-out differs from the signed successor")
        successor = dict(head, epoch=tip["epoch"], digest=manifest_digest(tip), bundle=bundle.name, pending="",
                         target="", previous_registry="")
        if not check_only:
            # The signed artifacts are already durable. Only this atomic pointer change makes the pin current.
            if rebuild:
                self.store(path, chain, replace=existing is not None)
                self.require(self.verify_chain(path)[0] == chain, "recovered chain failed readback")
            self.offline._fsync_dir(bundle)
            self.store(self.directory / HEAD, successor, replace=True)
        return successor
