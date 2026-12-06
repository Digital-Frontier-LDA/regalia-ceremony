#!/usr/bin/env python3
"""KMS DKEK lifecycle and isolated refusal guards with synthetic SmartCard-HSM material."""

import os as _hermetic_os

_hermetic_os.environ.setdefault("PCSCLITE_CSOCK_NAME", "/nonexistent/regalia-no-pcscd.comm")
_hermetic_os.environ["PATH"] = _hermetic_os.path.join(
    _hermetic_os.path.dirname(_hermetic_os.path.abspath(__file__)), "..", "bin") + _hermetic_os.pathsep + _hermetic_os.environ["PATH"]

import errno
import hashlib
import importlib.util
import io
import json
import os
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from argparse import Namespace
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kms_dkek_test_card import smartcard_modules

EMU = Path(__file__).resolve().parents[1]
SCRIPTS = EMU.parent / "scripts"
MODEL = EMU / "bin" / "sc-hsm-tool"
DEVICE_A = "a" * 32
DEVICE_B = "b" * 32
TEST_TOKENS = ("TESTA", "TESTB", "TESTC")
PRIME = (1 << 64) - 59
PASSWORD = bytes.fromhex("20406080a0c0e0ff")
LEADING_ZERO_PASSWORD = b"\x00" + PASSWORD[1:]
DKEK = bytes(range(32))
OTHER_DKEK = DKEK[::-1]

# Independent known-answer vectors for OpenSC 0.27.1: TESTSALT, AES-256-CBC,
# EVP_BytesToKey with 10 million MD5 iterations per digest. Generated from the
# algorithm specification independently of the ceremony and model implementations.
# The short-padding plaintext ends in 15 fixture bytes and 0x01. The leading-zero
# vector uses the untrimmed eight-byte password from the create side of OpenSC.
PBE_FIXTURE = bytes.fromhex(
    "53616c7465645f5f5445535453414c54ca9c1daca27298d22777e858d0662ae9"
    "a599ab02c09c0cd1a365d3036c531380fde5ad288a9997b989a1eeb793652b3e")
OTHER_PBE_FIXTURE = bytes.fromhex(
    "53616c7465645f5f5445535453414c549de11a9adb1c27487bfa17b1bde3f963"
    "062758d26ef07139fdcbe6df704e554d7909ed4dc6d8d1987573f42a637bae44")
SHORT_PADDING_FIXTURE = bytes.fromhex(
    "53616c7465645f5f5445535453414c54ca9c1daca27298d22777e858d0662ae9"
    "a599ab02c09c0cd1a365d3036c5313806efedb4c34f08c131179aea6e941794b")
LEADING_ZERO_FIXTURE = bytes.fromhex(
    "53616c7465645f5f5445535453414c5410c132a56eb29d8931cbd3b1e3c612c1"
    "83c741af94cec792cb46c1c136532adfd1dc8cf49c0c6eaeb55e2a382e8da1df")


def fixture_shares(secret=PASSWORD, prime=PRIME):
    # A fixed cubic whose constant is the TEST password. x is printed in decimal.
    return [(x, (int.from_bytes(secret, "big") + x + 17 * x**2 + 23 * x**3) % prime)
            for x in range(1, 7)]


class KmsDkek(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location("kms_dkek", SCRIPTS / "kms-dkek.py")
        cls.kms = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.kms)
        cls.blob = PBE_FIXTURE
        cls.other_blob = OTHER_PBE_FIXTURE
        cls.short_padding_blob = SHORT_PADDING_FIXTURE
        cls.leading_zero_blob = LEADING_ZERO_FIXTURE

    def setUp(self):
        ram = tempfile.TemporaryDirectory(dir="/dev/shm")
        self.addCleanup(ram.cleanup)
        self.root = Path(ram.name)
        self.registry = self.root / "registry"
        self.state = self.root / "state"
        self.pin_dir = self.root / "publication"
        self.work = self.root / "work"
        self.bin = self.root / "bin"
        self.media = [self.root / str(index) for index in range(6)]
        self.calls = self.root / "calls"
        self.contacts = self.root / "card-contact"
        self.transcription_patch = patch.object(self.kms, "verify_handwritten_forms", autospec=True)
        self.transcription = self.transcription_patch.start()
        self.addCleanup(self.transcription_patch.stop)
        for directory in [self.registry, self.state, self.pin_dir, self.work, self.bin, *self.media]:
            directory.mkdir(mode=0o700)
        self.signing_key = Ed25519PrivateKey.from_private_bytes(b"\x42" * 32)
        self.root_key = self.signing_key.public_key().public_bytes_raw().hex()
        self.seed_signing_state(self.state)
        with self.kms.offline.locked_kms_pin_store(self.pin_dir, self.root_key) as store:
            store.init()
        self.env = dict(os.environ, CEREMONY_SIMULATE="1", CEREMONY_ALLOW_SWAP="1",
                        CEREMONY_THRESHOLD="4", CEREMONY_SHARES="6", EMU_SCHSM_OPENSC_PBE="1",
                        EMU_SCHSM_REAL="0", EMU_SCHSM_PWD_LEADING_BYTE="nonzero",
                        TEST_PYTHON=sys.executable, TEST_CARD_DRIVER=str(Path(__file__).with_name("kms_dkek_test_card.py")),
                        TEST_HSM_MODEL=str(MODEL), TEST_CALLS=str(self.calls), PATH=f"{self.bin}:{os.environ['PATH']}")
        self.production_env = {"CEREMONY_SIMULATE": "", "TEST_CARD_CONTACT": str(self.contacts)}
        self.script("python3", """
if [ "$1" = -Es ] && [ "${2##*/}" = kms-dkek.py ]; then exec "$TEST_PYTHON" -Es "$TEST_CARD_DRIVER" "$@"; fi
exec "$TEST_PYTHON" "$@"
""")
        self.script("opensc-tool", """
if [ -n "${TEST_CARD_CONTACT:-}" ]; then printf 'opensc-tool\\n' >> "$TEST_CARD_CONTACT"; fi
printf '0  Yes  SmartCard-HSM TEST reader\\n'
""")
        self.script("ykman", """
if [ -n "${TEST_CARD_CONTACT:-}" ]; then printf 'ykman\\n' >> "$TEST_CARD_CONTACT"; fi
""")
        self.script("pkcs15-tool", """
if [ -n "${TEST_CARD_CONTACT:-}" ]; then printf 'pkcs15\\n' >> "$TEST_CARD_CONTACT"; fi
printf "Serial number : %s\\n" "$TEST_TOKEN"
""")
        self.script("sc-hsm-tool", """
if [ -n "${TEST_CARD_CONTACT:-}" ]; then printf 'sc-hsm\\n' >> "$TEST_CARD_CONTACT"; fi
case "${3:-}" in
    --create-dkek-share)
        if [ -n "${TEST_MINT_SWAP_AFTER_CREATE:-}" ]; then touch "$TEST_MINT_SWAP_AFTER_CREATE"; fi
        printf 'create\\n' >> "$TEST_CALLS"
        if [ -n "${TEST_REPLAY:-}" ]; then
            cp -- "$TEST_REPLAY/blob" "$4" && cat -- "$TEST_REPLAY/capture"
            exit $?
        fi
        ;;
    --import-dkek-share)
        if [ -n "${TEST_CARD_SWAP:-}" ]; then export EMU_SCHSM_STATE="${EMU_SCHSM_STATE%/*}/$TEST_CARD_SWAP"; fi
        printf 'import\\n' >> "$TEST_CALLS"
        if [ "${TEST_IMPORT:-}" = before ]; then exit 1; fi
        if [ "${TEST_IMPORT:-}" = after ]; then "$TEST_HSM_MODEL" "$@"; exit 1; fi
        ;;
    '')
        if [ -n "${TEST_STATUS_SWAP:-}" ]; then export EMU_SCHSM_STATE="${EMU_SCHSM_STATE%/*}/$TEST_STATUS_SWAP"; fi
        ;;
esac
exec "$TEST_HSM_MODEL" "$@"
""")

    def script(self, name, content):
        path = self.bin / name
        path.write_text("#!/usr/bin/env bash\n" + content)
        path.chmod(0o700)

    def env_for(self, token, **extra):
        return dict(self.env, TEST_TOKEN=token, EMU_SCHSM_STATE=str(self.root / token)) | extra

    def prepare(self, token, *, active=False):
        subprocess.run([MODEL, "--initialize", "--dkek-shares", "1"], env=self.env_for(token),
                       check=True, stdout=subprocess.DEVNULL, timeout=10)
        if active:
            (self.root / token / "dkek.active").write_bytes(DKEK)
            (self.root / token / "card.init").write_text("label=test\ndkek_shares_required=1\nimported=1\n")

    def ceremony(self, step, device, args, token="TESTA", refusal=None, *, chain_tools=(), **extra):
        command = [SCRIPTS / "ceremony.sh", "kms-dkek", step, "--registry", self.registry]
        if step != "fingerprint":
            command.extend(("--pin-dir", self.pin_dir, *chain_tools))
        if step not in ("fingerprint", "verify-registry"):
            command.extend(("--device", device, "--state-dir", self.state))
        result = subprocess.run([*command, *args], env=self.env_for(token, **extra),
                                capture_output=True, check=False, text=True, timeout=300)
        output = result.stdout + result.stderr
        self.assertNotIn("Share value", output)
        if refusal:
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn(refusal, output)
        else:
            self.assertEqual(result.returncode, 0, output)
        return output

    def mint(self, *, device=DEVICE_A, token="TESTA", resume=False, **kwargs):
        args = ["--work", self.work, "--reader", "0", "--serial", token]
        if resume:
            args.append("--resume")
        return self.ceremony("mint", device, args, token=token, **kwargs)

    def restore(self, paths, *, token="TESTB", **kwargs):
        args = ["--reader", "0", "--serial", token, "--retired-serial", "TESTA"]
        for path in paths:
            args.extend(["--share", path])
        return self.ceremony("restore", DEVICE_A, args, token=token, **kwargs)

    def reconcile(self, disposition, *, token="TESTB", **kwargs):
        args = ["--serial", token, "--disposition", disposition]
        if disposition != "quarantine":
            args.extend(["--reader", "0"])
        return self.ceremony("reconcile", DEVICE_A, args, token=token, **kwargs)

    def record(self, *, device=DEVICE_A, token="TESTA", replacement=None, backed_up=False):
        prime, blob, domain = (PRIME, self.blob, DKEK) if device == DEVICE_A else (
            0xE28C4E2A93CCA877, self.other_blob, OTHER_DKEK)
        return {"schema": self.kms.REGISTRY_SCHEMA, "device": device, "prime": f"{prime:016x}",
                "threshold": 4, "shares": 6, "blob": blob.hex(),
                "domain": hashlib.sha256(domain).hexdigest(), "token": self.kms.serial_digest(token),
                "replacement": self.kms.serial_digest(replacement) if replacement else None,
                "retired": [], "backed_up": backed_up}

    def setup_record(self, *, pending_mint=False, **kwargs):
        record = self.record(**kwargs)
        name = f'{record["device"]}.mint.json' if pending_mint else f'{record["device"]}.json'
        self.install_record(name, record)
        return record

    def install_record(self, name, record):
        args = Namespace(registry=self.registry, state_dir=self.state)
        self.kms.commit_record(args, self.registry / name, record)

    def share_files(self, record, shares=None):
        paths = []
        for index, share in enumerate(shares or fixture_shares()):
            path = self.root / f"share-{index}"
            self.kms.write_json(path, self.kms.share_document(record, share))
            paths.append(path)
        return paths

    def replay(self, blob, *, prime=PRIME, secret=PASSWORD):
        directory = Path(tempfile.mkdtemp(dir=self.root, prefix="replay."))
        (directory / "blob").write_bytes(blob)
        (directory / "capture").write_text("".join(
            f"Prime : {prime:x}\nShare ID : {index}\nShare value : {value:016x}\n"
            for index, value in fixture_shares(secret=secret, prime=prime)))
        return str(directory)

    def snapshot(self):
        # Digests give mutation evidence without putting the fixture bytes in an assertion log.
        paths = [self.registry, self.state, self.work, *self.media, *(self.root / token for token in TEST_TOKENS)]
        result = {str(path.relative_to(self.root)): hashlib.sha256(path.read_bytes()).hexdigest()
                  for directory in paths for path in directory.rglob("*") if path.is_file()}
        if self.calls.exists():
            result["calls"] = self.calls.read_text()
        return result

    def backup_args(self):
        return Namespace(work=self.work, registry=self.registry, state_dir=self.state, device=DEVICE_A, media=self.media)

    def stage(self, record):
        path = self.kms.staged_shares(self.backup_args(), record)
        self.kms.write_json(path, [self.kms.share_document(record, share) for share in fixture_shares()])
        return path

    def volume_map(self):
        return {directory: (b"ext4", index) for index, directory in
                enumerate([self.work, self.registry, *self.media], 1)}

    def fake_volumes(self, identities=None):
        # Only the filesystem identity lookup is stubbed. All file writes, modes,
        # fsyncs and readback use the real temporary directories.
        identities = self.volume_map() if identities is None else identities
        return patch.object(self.kms, "volume_id",
                            side_effect=lambda fd: identities[Path(os.readlink(f"/proc/self/fd/{fd}"))])

    def test_round_trip_stock_fixture(self):
        self.prepare("TESTA")
        self.prepare("TESTB")
        self.stage(self.record())  # orphaned RAM journal, interrupted before durable reservation
        self.mint(TEST_REPLAY=self.replay(self.blob))
        record = json.loads((self.registry / f"{DEVICE_A}.json").read_bytes())
        self.assertEqual(record, self.record())
        self.assertTrue((self.root / "TESTA" / "dkek.active").read_bytes() == DKEK)
        with self.fake_volumes():
            self.kms.backup(self.backup_args(), record)
        self.transcription.assert_called_once_with(record, fixture_shares())
        self.assertFalse(any(self.work.iterdir()))
        self.assertTrue(json.loads((self.registry / f"{DEVICE_A}.json").read_bytes())["backed_up"])
        paths = [directory / f"{DEVICE_A}.dkek-share" for directory in self.media]
        self.assertTrue(all(path.stat().st_mode & 0o777 == 0o600 for path in paths))
        (self.root / "TESTA" / "dkek.active").unlink()
        self.restore(paths[2:])
        self.assertTrue((self.root / "TESTB" / "dkek.active").read_bytes() == DKEK)
        published = json.loads((self.registry / f"{DEVICE_A}.json").read_bytes())
        self.assertEqual(published["token"], self.kms.serial_digest("TESTB"))
        self.assertIn(self.kms.serial_digest("TESTA"), published["retired"])

    def test_distinct_paths_on_one_volume_refused_before_writes(self):
        record = self.setup_record()
        self.stage(record)
        # One custody filesystem and six distinct directories. Bypass just the unrelated
        # staging-device collision so removal of the repeated-volume guard would write.
        identities = self.volume_map()
        identities.update(dict.fromkeys(self.media, (b"ext4", 20)))
        before = self.snapshot()
        with self.fake_volumes(identities), self.assertRaises(self.kms.offline.Refused):
            self.kms.backup(self.backup_args(), record)
        self.assertEqual(self.snapshot(), before)

    def test_staging_and_registry_collisions_with_other_volumes_distinct(self):
        record = self.setup_record()
        self.stage(record)
        before = self.snapshot()
        for directory in (self.work, self.registry):
            identities = self.volume_map()
            identities[self.media[-1]] = identities[directory]
            with self.subTest(directory=directory.name), self.fake_volumes(identities), \
                    self.assertRaises(self.kms.offline.Refused):
                self.kms.backup(self.backup_args(), record)
            self.assertEqual(self.snapshot(), before)

    def test_btrfs_subvolumes_share_backing_uuid_despite_distinct_st_dev(self):
        record = self.setup_record()
        self.stage(record)
        identities = self.volume_map()
        real_fstat = os.fstat
        uuid = bytes(range(1, 17))
        observed_devices = []

        def subvolume_fstat(fd):
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            status = list(real_fstat(fd))
            if path in identities:
                status[2] = identities[path][1]
                if path in self.media[:2]:
                    observed_devices.append(status[2])
            return os.stat_result(status)

        def filesystem_type(fd):
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            return b"btrfs" if path in self.media[:2] else b"ext4"

        def fs_info(fd, request, info):
            self.assertEqual(request, self.kms.BTRFS_IOC_FS_INFO)
            self.assertEqual(len(info), 1024)
            info[16:32] = uuid
            return 0

        before = self.snapshot()
        with (
            patch.object(self.kms, "filesystem_type", side_effect=filesystem_type),
            patch.object(self.kms.os, "fstat", side_effect=subvolume_fstat),
            patch.object(self.kms.os, "fstatvfs", side_effect=lambda fd: Namespace(
                f_fsid=identities[Path(os.readlink(f"/proc/self/fd/{fd}"))][1])),
            patch.object(self.kms.fcntl, "ioctl", side_effect=fs_info) as ioctl,
            self.assertRaises(self.kms.offline.Refused),
        ):
            self.kms.backup(self.backup_args(), record)
        self.assertEqual(len(set(observed_devices)), 2)
        self.assertEqual(ioctl.call_count, 2)
        self.assertEqual(self.snapshot(), before)

    def test_persistent_volume_identity_unavailable_refuses(self):
        for kind in (b"vfat", b"xfs", b"btrfs"):
            with (
                self.subTest(kind=kind),
                patch.object(self.kms, "filesystem_type", return_value=kind),
                patch.object(self.kms.fcntl, "ioctl", side_effect=OSError),
                self.assertRaises(self.kms.offline.Refused),
            ):
                self.kms.volume_id(9)
        with (
            patch.object(self.kms, "filesystem_type", return_value=b"ext4"),
            patch.object(self.kms.os, "fstatvfs", return_value=Namespace(f_fsid=0)),
            self.assertRaises(self.kms.offline.Refused),
        ):
            self.kms.volume_id(9)

    def test_effective_file_mode_and_owner_checked_before_write_and_empty_file_removed(self):
        record = self.setup_record()
        self.stage(record)
        target = self.media[0] / f"{DEVICE_A}.dkek-share"
        real_fstat, real_unlink = os.fstat, Path.unlink
        before = self.snapshot()

        for field in ("mode", "owner"):
            empty_sizes = []

            def share_output(path):
                return path.parent == target.parent and (path == target or path.name.startswith(".kms-dkek-share-"))

            def effective_fstat(fd, field=field):
                status = list(real_fstat(fd))
                if share_output(Path(os.readlink(f"/proc/self/fd/{fd}"))):
                    if field == "mode":
                        status[0] |= 0o044
                    else:
                        status[4] = os.geteuid() + 1
                return os.stat_result(status)

            def observe_unlink(path, *args, empty_sizes=empty_sizes, **kwargs):
                if share_output(path.resolve()) and path.exists():
                    empty_sizes.append(path.stat().st_size)
                return real_unlink(path, *args, **kwargs)

            with (
                self.subTest(field=field),
                self.fake_volumes(),
                patch.object(self.kms.os, "fstat", side_effect=effective_fstat),
                patch.object(Path, "unlink", new=observe_unlink),
                self.assertRaises(self.kms.offline.Refused),
            ):
                self.kms.backup(self.backup_args(), record)
            self.assertEqual(empty_sizes, [0])
            self.assertEqual(self.snapshot(), before)

    def test_public_custody_directory_refused_before_writes(self):
        record = self.setup_record()
        self.stage(record)
        self.media[-1].chmod(0o755)
        before = self.snapshot()
        with self.fake_volumes(), self.assertRaises(self.kms.offline.Refused):
            self.kms.backup(self.backup_args(), record)
        self.assertEqual(self.snapshot(), before)

    def test_failed_media_readback_preserves_stage(self):
        record = self.setup_record()
        stage = self.stage(record)
        original = self.kms.read_json
        docs = original(stage)
        changed_indices = []

        def corrupt_readback(path, **kwargs):
            doc = original(path, **kwargs)
            if path.suffix == ".dkek-share" and doc["index"] in (1, 2):
                changed_indices.append(doc["index"])
                return docs[2 - doc["index"]]
            return doc

        before = self.snapshot()
        with self.fake_volumes(), patch.object(self.kms, "read_json", side_effect=corrupt_readback), \
                self.assertRaises(self.kms.offline.Refused):
            self.kms.backup(self.backup_args(), record)
        self.assertEqual(changed_indices, [1, 2])
        self.assertTrue(stage.is_file())
        after = self.snapshot()
        self.assertEqual({key: value for key, value in after.items() if not key.endswith(".dkek-share")}, before)
        self.assertEqual(sum(key.endswith(".dkek-share") for key in after), 6)

    def test_failed_handwritten_readback_prevents_media_writes(self):
        record = self.setup_record()
        self.stage(record)
        self.transcription.side_effect = self.kms.offline.Refused("handwritten share readback differs")
        before = self.snapshot()
        with self.fake_volumes(), self.assertRaises(self.kms.offline.Refused):
            self.kms.backup(self.backup_args(), record)
        self.transcription.assert_called_once()
        self.assertEqual(self.snapshot(), before)

    def drive_handwritten_backup(self, inputs, run_backup, *, on_display=None):
        child, terminal = pty.fork()
        if child == 0:
            status = 1
            try:
                with self.fake_volumes():
                    status = run_backup() or 0
            except Exception as error:
                print(error, file=sys.stderr, flush=True)
            finally:
                os._exit(status)
        deadline = time.monotonic() + 90
        transcript = bytearray()
        pending = bytearray()

        def read():
            remaining = max(0, deadline - time.monotonic())
            self.assertTrue(select.select([terminal], [], [], remaining)[0], "timed out waiting for the terminal")
            try:
                output = os.read(terminal, 4096)
            except OSError as error:
                if error.errno != errno.EIO:  # Linux closes a PTY master with EIO.
                    raise
                return False
            transcript.extend(output)
            pending.extend(output)
            return bool(output)

        def expect(prompt):
            while prompt not in pending:
                self.assertTrue(read(), "backup exited before prompting for handwritten input")
            del pending[:pending.index(prompt) + len(prompt)]

        try:
            for typed in inputs:
                expect(b"for its holder's handwritten form. ")
                os.write(terminal, b"\n")
                expect(b"Press Enter to clear. ")
                if on_display is not None:
                    on_display(transcript)
                os.write(terminal, b"\n")
                expect(b"Type the four fields back from the handwritten form: ")
                self.assertFalse(termios.tcgetattr(terminal)[3] & termios.ECHO)
                os.write(terminal, typed + b"\n")
            while read():
                pass
            _, status = os.waitpid(child, 0)
            child = None
            for typed in inputs:
                self.assertNotIn(typed, transcript, "typed fields leaked to the terminal")
            return os.waitstatus_to_exitcode(status), transcript
        finally:
            os.close(terminal)
            if child is not None:
                try:
                    os.kill(child, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(child, 0)

    def test_real_handwritten_readback_refuses_wrong_field_and_accepts_correct_forms(self):
        self.transcription_patch.stop()
        record = self.setup_record()
        stage = self.stage(record)
        shares = fixture_shares()
        # Extra whitespace distinguishes typed input from the displayed synthetic forms.
        forms = [self.kms.form_line(record, share).replace(" ", "  ").encode("ascii") for share in shares]
        index, value = shares[-1]
        wrong = self.kms.form_line(record, (index, value ^ 1)).encode("ascii")

        def run_backup():
            self.kms.backup(self.backup_args(), record)

        before = self.snapshot()
        status, transcript = self.drive_handwritten_backup([*forms[:-1], wrong], run_backup)
        self.assertNotEqual(status, 0)
        self.assertIn(b"handwritten share readback differs", transcript)
        self.assertEqual(self.snapshot(), before)
        material = self.signing_material()
        prior = self.sign_registry(material, self.registry)
        old_copy = self.root / "before-backup"
        shutil.copytree(self.registry, old_copy)
        status, transcript = self.drive_handwritten_backup(forms, run_backup)
        self.assertEqual(status, 0, bytes(transcript[-512:]))
        self.assertFalse(stage.exists())
        self.assertTrue(self.kms.read_json(self.registry / f"{DEVICE_A}.json")["backed_up"])
        for directory, share in zip(self.media, shares):
            self.assertEqual(self.kms.read_json(directory / f"{DEVICE_A}.dkek-share"), self.kms.share_document(record, share))
        self.verify_copy(old_copy, prior, refusal="awaiting a new signed card record")
        self.verify_copy(self.registry, self.sign_registry(material, self.registry))

    def test_paper_form_readback_uses_the_same_share_labels(self):
        record = self.record()
        shares = fixture_shares()[:4]

        class FakeTerminal(io.StringIO):
            def isatty(self):
                return True

        console = FakeTerminal()
        text = "\n".join(self.kms.form_line(record, share) for share in shares)
        with patch.object(self.kms, "open", return_value=console, create=True), \
                patch.object(self.kms.offline, "read_hidden", return_value=text) as read:
            self.assertEqual(self.kms.collect(record, self.kms.read_paper_forms(record)), shares)
        read.assert_called_once()

    def test_restore_outer_count_stops_before_reading_media(self):
        record = self.setup_record()
        before = self.snapshot()
        args = Namespace(serial="TESTB", retired_serial="TESTA", share=[None] * 3, paper=False)
        with patch.object(self.kms, "read_json") as reader, self.assertRaises(self.kms.offline.Refused):
            self.kms.restore(args, record, {"token": {record["token"]}})
        reader.assert_not_called()
        self.assertEqual(self.snapshot(), before)

    def test_restore_inner_count_stops_before_interpolation(self):
        record = self.setup_record()
        before = self.snapshot()
        with patch.object(self.kms.opensc, "reconstruct_share_password") as interpolate, \
                self.assertRaises(self.kms.offline.Refused):
            self.kms.reconstruct(record, fixture_shares()[:3])
        interpolate.assert_not_called()
        self.assertEqual(self.snapshot(), before)

    def test_active_unregistered_token_refused_before_mint(self):
        self.prepare("TESTA", active=True)
        before = self.snapshot()
        self.mint(refusal="already holds a DKEK domain")
        self.assertEqual(self.snapshot(), before)

    def test_registered_token_refused_with_other_device_id(self):
        self.setup_record()
        self.prepare("TESTA")
        before = self.snapshot()
        self.mint(device=DEVICE_B, refusal="already assigned")
        self.assertEqual(self.snapshot(), before)

    def test_new_mint_refuses_a_valid_nonstandard_ceremony_quorum(self):
        self.prepare("TESTA")
        # 3-of-5 is valid for OpenSC and the generic ceremony but not for a new KMS set.
        before = self.snapshot()
        self.mint(CEREMONY_THRESHOLD="3", CEREMONY_SHARES="5", refusal="new KMS DKEK sets must be 4-of-6")
        self.assertEqual(self.snapshot(), before)

    def test_replacement_reserved_for_its_device(self):
        record = self.setup_record(replacement="TESTB")
        self.prepare("TESTC")
        paths = self.share_files(record)
        before = self.snapshot()
        self.restore(paths[:4], token="TESTC", refusal="replacement is already reserved")
        self.assertEqual(self.snapshot(), before)

    def test_reserved_replacement_cannot_be_minted_elsewhere(self):
        self.setup_record(replacement="TESTB")
        self.prepare("TESTB")
        before = self.snapshot()
        self.mint(device=DEVICE_B, token="TESTB", refusal="already assigned")
        self.assertEqual(self.snapshot(), before)

    def test_restore_refuses_token_registered_to_another_device(self):
        record = self.setup_record()
        self.setup_record(device=DEVICE_B, token="TESTB")
        self.prepare("TESTB")
        paths = self.share_files(record)
        before = self.snapshot()
        self.restore(paths[:4], refusal="replacement token is already assigned")
        self.assertEqual(self.snapshot(), before)

    def test_restore_refuses_replacement_reserved_for_another_device(self):
        record = self.setup_record()
        self.setup_record(device=DEVICE_B, token="TESTC", replacement="TESTB")
        self.prepare("TESTB")
        paths = self.share_files(record)
        before = self.snapshot()
        self.restore(paths[:4], refusal="replacement token is already assigned")
        self.assertEqual(self.snapshot(), before)

    def test_relabelled_foreign_values_fail_before_mutation(self):
        record = self.setup_record()
        self.prepare("TESTB")
        foreign = dict(record, device=DEVICE_B, domain="b" * 64, prime="e28c4e2a93cca877")
        values = fixture_shares(secret=b"TESTBAD!", prime=int(foreign["prime"], 16))
        paths = self.share_files(foreign, shares=values)
        for path in paths:
            doc = json.loads(path.read_bytes())
            doc.update({key: record[key] for key in ("device", "domain", "prime")})
            path.write_text(json.dumps(doc))
        self.assertEqual(self.kms.collect(record, [json.loads(path.read_bytes()) for path in paths]), values)
        before = self.snapshot()
        self.restore(paths[:4], refusal="DKEK")
        self.assertEqual(self.snapshot(), before)

    def test_relabelled_values_decrypt_but_wrong_fingerprint_refuses_before_mutation(self):
        record = dict(self.record(), blob=self.other_blob.hex())
        self.install_record(f"{DEVICE_A}.json", record)
        self.prepare("TESTB")
        # The independent alternate blob decrypts with this quorum's password.
        foreign = dict(self.record(device=DEVICE_B), prime=record["prime"])
        paths = self.share_files(foreign)
        for path in paths:
            doc = json.loads(path.read_bytes())
            doc.update(device=record["device"], domain=record["domain"])
            path.write_text(json.dumps(doc))
        before = self.snapshot()
        self.restore(paths[:4], refusal="foreign or altered DKEK domain")
        self.assertEqual(self.snapshot(), before)

    def test_labelled_foreign_and_duplicate_shares_fail_before_mutation(self):
        record = self.setup_record()
        self.prepare("TESTB")
        paths = self.share_files(dict(record, device=DEVICE_B))
        before = self.snapshot()
        self.restore(paths[:4], refusal="foreign device")
        self.assertEqual(self.snapshot(), before)
        for path in paths:
            path.unlink()
        paths = self.share_files(record)
        self.restore([paths[0], *paths[:3]], refusal="duplicate")
        self.assertEqual(self.snapshot(), before)

    def test_active_replacement_refused_before_reservation(self):
        record = self.setup_record()
        paths = self.share_files(record)
        self.prepare("TESTB", active=True)
        before = self.snapshot()
        self.restore(paths[:4], refusal="already holds a DKEK domain")
        self.assertEqual(self.snapshot(), before)

    def test_duplicate_set_stops_without_a_reserved_domain(self):
        self.setup_record()
        self.prepare("TESTB")
        replay = self.replay(self.other_blob)
        before = self.snapshot()
        self.mint(device=DEVICE_B, token="TESTB", TEST_REPLAY=replay, refusal="shared DKEK share set")
        self.assertEqual(self.snapshot(), dict(before, calls="create\n"))

    def test_shared_domain_with_an_independent_set(self):
        self.setup_record()
        self.prepare("TESTB")
        # A separate 64-bit prime and polynomial with the same TEST password and blob
        # still reconstruct to the same domain. The set guard alone cannot catch it.
        replay = self.replay(self.blob, prime=0xE28C4E2A93CCA877)
        before = self.snapshot()
        self.mint(device=DEVICE_B, token="TESTB", TEST_REPLAY=replay, refusal="shared DKEK domain")
        self.assertEqual(self.snapshot(), dict(before, calls="create\n"))

    def test_verified_mint_resume_after_card_write(self):
        self.prepare("TESTA")
        self.mint(TEST_REPLAY=self.replay(self.blob), TEST_IMPORT="after", refusal="OpenSC operation failed")
        self.assertTrue((self.registry / f"{DEVICE_A}.mint.json").exists())
        self.assertFalse((self.registry / f"{DEVICE_A}.json").exists())
        self.assertTrue((self.root / "TESTA" / "dkek.active").is_file())
        self.mint(resume=True, CEREMONY_THRESHOLD="3", CEREMONY_SHARES="5")
        self.assertEqual(self.calls.read_text().splitlines(), ["create", "import"])
        self.assertFalse((self.registry / f"{DEVICE_A}.mint.json").exists())
        self.assertTrue((self.registry / f"{DEVICE_A}.json").exists())

    def test_stale_mint_reservation_never_contacts_pending_token(self):
        record = self.setup_record(pending_mint=True)
        self.stage(record)
        self.prepare("TESTA")
        stale = self.root / "stale-registry"
        shutil.copytree(self.registry, stale)
        self.reconcile("retire", token="TESTA")
        with patch.object(self, "registry", stale):
            before = self.snapshot()
            self.mint(resume=True, refusal="registry differs from the trusted signing state's latest registry update",
                      **self.production_env)
            self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.contacts.exists())

    def test_stale_restore_reservation_never_contacts_pending_replacement(self):
        record = self.setup_record(replacement="TESTB", backed_up=True)
        paths = self.share_files(record)
        self.prepare("TESTB")
        stale = self.root / "stale-registry"
        shutil.copytree(self.registry, stale)
        self.reconcile("retire", token="TESTB")
        with patch.object(self, "registry", stale):
            before = self.snapshot()
            self.restore(paths[:4], refusal="registry differs from the trusted signing state's latest registry update",
                         **self.production_env)
            self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.contacts.exists())

    def test_production_preflight_keeps_airgap_check_without_card_discovery(self):
        self.prepare("TESTA")
        self.script("ip", """
if [ "$*" = "-4 route show default" ]; then printf 'default dev test0\\n'; fi
""")
        before = self.snapshot()
        output = self.mint(refusal="a default route exists", **self.production_env)
        self.assertIn("PREFLIGHT FAILED", output)
        self.assertFalse(self.contacts.exists())
        self.assertEqual(self.snapshot(), before)

    def test_stale_backup_stops_before_transcription_and_media_writes(self):
        record = self.setup_record()
        self.stage(record)
        stale = self.root / "stale-registry"
        shutil.copytree(self.registry, stale)
        self.prepare("TESTA", active=True)
        self.reconcile("retire-unbacked", token="TESTA")
        with patch.object(self, "registry", stale):
            before = self.snapshot()
            command = ["backup", "--registry", str(stale), "--device", DEVICE_A, "--state-dir", str(self.state),
                       "--pin-dir", str(self.pin_dir),
                       "--work", str(self.work)]
            for path in self.media:
                command.extend(("--media", str(path)))
            shown = io.StringIO()
            original_umask = os.umask(0o077)
            try:
                with (self.fake_volumes(), redirect_stderr(shown),
                      patch.dict(os.environ, {"CEREMONY_ALLOW_SWAP": self.env["CEREMONY_ALLOW_SWAP"]})):
                    self.assertEqual(self.kms.main(command), 1)
            finally:
                os.umask(original_umask)
            self.assertIn("registry differs from the trusted signing state's latest registry update", shown.getvalue())
            self.transcription.assert_not_called()
            self.assertEqual(self.snapshot(), before)

    def test_interrupted_primary_rename_replays_only_the_staged_write(self):
        record = self.setup_record(pending_mint=True)
        self.stage(record)
        self.prepare("TESTA")
        pending = self.registry / f"{DEVICE_A}.mint.json"
        retired = self.registry / f'{DEVICE_A}.{record["domain"][:16]}.retired.json'
        args = Namespace(registry=self.registry, state_dir=self.state)
        with (patch.object(self.kms, "publish_registry_write", side_effect=OSError("interrupted")),
              self.assertRaisesRegex(OSError, "interrupted")):
            self.kms.commit_record(args, retired, record, source=pending)
        before = self.snapshot()
        state = self.kms.offline
        sync_directory = state._fsync_dir

        def refuse_intent_parent(path):
            if Path(path).resolve() == self.registry:
                raise OSError("registry intent parent sync interrupted")
            sync_directory(path)

        command = ["mint", "--resume", "--registry", str(self.registry), "--state-dir", str(self.state),
                   "--pin-dir", str(self.pin_dir), "--device", DEVICE_A, "--work", str(self.work), "--serial", "TESTA",
                   "--reader", "0", "--threshold", "4", "--shares", "6"]
        with (patch.dict(os.environ, self.env_for("TESTA")), patch.object(state, "_fsync_dir", side_effect=refuse_intent_parent),
              redirect_stderr(io.StringIO()) as shown):
            self.assertEqual(self.kms.main(command), 1)
            self.assertIn("unavailable input, storage or card tool", shown.getvalue())
        self.assertEqual(self.snapshot(), before)
        self.mint(resume=True, TEST_CARD_CONTACT=str(self.contacts), refusal="completed an interrupted registry write")
        self.assertFalse(pending.exists())
        self.assertEqual(self.kms.read_json(retired), record)
        self.assertFalse((self.registry / self.kms.REGISTRY_UPDATE).exists())
        self.assertFalse(self.contacts.exists())
        after = self.snapshot()
        self.assertEqual({key: value for key, value in after.items() if not key.startswith("registry/")},
                         {key: value for key, value in before.items() if not key.startswith("registry/")})

    def test_visible_journal_append_requires_file_sync_before_registry_replay(self):
        record = self.setup_record(pending_mint=True)
        pending = self.registry / f"{DEVICE_A}.mint.json"
        retired = self.registry / f'{DEVICE_A}.{record["domain"][:16]}.retired.json'
        log = self.state / self.kms.offline.SIGNING_RECORD
        previous = log.read_bytes()
        real_sync = os.fsync

        def refuse_new_log(fd):
            if Path(os.readlink(f"/proc/self/fd/{fd}")) == log and os.fstat(fd).st_size > len(previous):
                raise OSError("live journal file sync interrupted")
            real_sync(fd)

        args = Namespace(registry=self.registry, state_dir=self.state)
        command = ["mint", "--resume", "--registry", str(self.registry), "--state-dir", str(self.state),
                   "--pin-dir", str(self.pin_dir), "--device", DEVICE_A, "--work", str(self.work),
                   "--serial", "TESTA", "--reader", "0", "--threshold", "4", "--shares", "6"]
        with patch.object(os, "fsync", side_effect=refuse_new_log):
            with self.assertRaisesRegex(OSError, "live journal file sync interrupted"):
                self.kms.commit_record(args, retired, record, source=pending)
            appended = log.read_bytes()[len(previous):]
            self.assertTrue(appended.endswith(b"\n"))
            self.assertEqual(json.loads(appended)["kind"], self.kms.offline.KMS_REGISTRY_UPDATE)
            before = self.snapshot()
            umask = os.umask(0o077)
            try:
                with (patch.dict(os.environ, self.env_for("TESTA", TEST_CARD_CONTACT=str(self.contacts))),
                      redirect_stderr(io.StringIO()) as shown, redirect_stdout(io.StringIO()) as output):
                    self.assertEqual(self.kms.main(command), 1)
                    self.assertIn("unavailable input, storage or card tool", shown.getvalue())
                    self.assertEqual(output.getvalue(), "")
            finally:
                os.umask(umask)
            self.assertEqual(self.snapshot(), before)
            self.assertTrue(pending.is_file())
            self.assertFalse(retired.exists())
            self.assertFalse(self.contacts.exists())

        self.mint(resume=True, TEST_CARD_CONTACT=str(self.contacts), refusal="completed an interrupted registry write")
        self.assertEqual(log.read_bytes(), previous + appended)
        self.assertEqual(self.kms.read_json(retired), record)
        self.assertFalse(self.contacts.exists())

    def test_import_card_swap_preserves_mint_and_restore_reservations(self):
        self.prepare("TESTA")
        self.prepare("TESTB")
        self.prepare("TESTC")
        cards = {key: value for key, value in self.snapshot().items() if key.startswith(TEST_TOKENS)}
        self.mint(TEST_REPLAY=self.replay(self.blob), TEST_CARD_SWAP="TESTB", refusal="checked card connection")
        reserved = self.registry / f"{DEVICE_A}.mint.json"
        record = self.kms.read_json(reserved)
        self.assertEqual(record["token"], self.kms.serial_digest("TESTA"))
        self.assertFalse((self.registry / f"{DEVICE_A}.json").exists())
        self.assertEqual({key: value for key, value in self.snapshot().items() if key.startswith(TEST_TOKENS)}, cards)
        self.mint(resume=True)
        cards = {key: value for key, value in self.snapshot().items() if key.startswith(TEST_TOKENS)}
        self.restore(self.share_files(record)[:4], TEST_CARD_SWAP="TESTC", refusal="checked card connection")
        active = self.kms.read_json(self.registry / f"{DEVICE_A}.json")
        self.assertEqual(active, dict(record, replacement=self.kms.serial_digest("TESTB")))
        self.assertEqual({key: value for key, value in self.snapshot().items() if key.startswith(TEST_TOKENS)}, cards)

    def test_visible_registry_rename_requires_sync_before_retry_or_signing(self):
        record = self.setup_record(pending_mint=True)
        source = self.registry / f"{DEVICE_A}.mint.json"
        retired = self.registry / f'{DEVICE_A}.{record["domain"][:16]}.retired.json'
        args = Namespace(registry=self.registry, state_dir=self.state)
        material = self.signing_material()
        fsync_dir = self.kms.sync_directory

        def fail_after_rename(path):
            if retired.is_file() and Path(path).resolve() == self.registry:
                raise OSError("registry directory sync interrupted")
            fsync_dir(path)

        with patch.object(self.kms, "sync_directory", side_effect=fail_after_rename):
            with self.assertRaisesRegex(OSError, "registry directory sync interrupted"):
                self.kms.commit_record(args, retired, record, source=source)
        self.assertTrue(retired.is_file())
        self.assertFalse(source.exists())
        self.assertTrue((self.registry / self.kms.REGISTRY_UPDATE).exists())
        before = self.snapshot()
        command = ["mint", "--resume", "--device", DEVICE_A, "--registry", str(self.registry),
                   "--state-dir", str(self.state), "--pin-dir", str(self.pin_dir), "--work", str(self.work),
                   "--reader", "0", "--serial", "TESTA", "--threshold", "4", "--shares", "6"]
        old_umask = os.umask(0o077)
        try:
            with (patch.dict(os.environ, self.env_for("TESTA", TEST_CARD_CONTACT=str(self.contacts))),
                  patch.object(self.kms, "sync_directory", side_effect=fail_after_rename), redirect_stderr(io.StringIO()) as shown):
                self.assertEqual(self.kms.main(command), 1)
                self.assertIn("unavailable input, storage or card tool", shown.getvalue())
        finally:
            os.umask(old_umask)
        with patch.object(self.kms.offline, "_fsync_dir", side_effect=fail_after_rename):
            self.sign_registry(material, self.registry, refusal="registry directory sync interrupted")
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(list(Path(material[3]).iterdir()), [])
        self.assertFalse(self.contacts.exists())
        card = self.sign_registry(material, self.registry)
        self.verify_copy(self.registry, card)

    def test_existing_share_is_synced_before_backup_receipt(self):
        record = self.setup_record()
        stage = self.stage(record)
        target = self.media[0] / f"{DEVICE_A}.dkek-share"
        self.kms.write_json(target, self.kms.share_document(record, fixture_shares()[0]))
        original_fsync = os.fsync
        for failing in (target, target.parent):
            def refuse_sync(fd):
                if Path(os.readlink(f"/proc/self/fd/{fd}")) == failing:
                    raise OSError("custody sync interrupted")
                original_fsync(fd)

            with (self.subTest(failing=failing.name), self.fake_volumes(),
                  patch.object(os, "fsync", side_effect=refuse_sync),
                  self.assertRaisesRegex(OSError, "custody sync interrupted")):
                self.kms.backup(self.backup_args(), record)
            self.assertTrue(stage.is_file())
            self.assertEqual(self.kms.read_json(self.registry / f"{DEVICE_A}.json"), record)
            self.transcription.assert_not_called()

        synced = set()

        def remember_sync(fd):
            original_fsync(fd)
            synced.add(Path(os.readlink(f"/proc/self/fd/{fd}")))

        real_commit = self.kms.commit_record

        def commit(*args, **kwargs):
            self.assertTrue({target, target.parent} <= synced)
            self.assertTrue(stage.is_file())
            return real_commit(*args, **kwargs)

        with (self.fake_volumes(), patch.object(os, "fsync", side_effect=remember_sync),
              patch.object(self.kms, "commit_record", side_effect=commit)):
            self.kms.backup(self.backup_args(), record)
        self.assertFalse(stage.exists())
        self.assertTrue(self.kms.read_json(self.registry / f"{DEVICE_A}.json")["backed_up"])

    def test_replaced_share_during_transcription_is_synced_before_backup_receipt(self):
        record = self.setup_record()
        stage = self.stage(record)
        target = self.media[0] / f"{DEVICE_A}.dkek-share"
        for directory, share in zip(self.media, fixture_shares()):
            self.kms.write_json(directory / target.name, self.kms.share_document(record, share))
        original = target.read_bytes()
        before = self.snapshot()
        real_sync = os.fsync

        for failing in (target, target.parent):
            replacement_inode = None

            def replace_during_transcription(*_):
                nonlocal replacement_inode
                scratch = target.with_suffix(".replacement")
                scratch.write_bytes(original)
                scratch.chmod(0o600)
                replacement_inode = scratch.stat().st_ino
                self.assertNotEqual(replacement_inode, target.stat().st_ino)
                os.replace(scratch, target)

            def refuse_replacement_sync(fd):
                if replacement_inode is not None and Path(os.readlink(f"/proc/self/fd/{fd}")) == failing:
                    if failing == target:
                        self.assertEqual(os.fstat(fd).st_ino, replacement_inode)
                    raise OSError("final custody readback sync interrupted")
                real_sync(fd)

            self.transcription.side_effect = replace_during_transcription
            with (self.subTest(failing=failing.name), self.fake_volumes(),
                  patch.object(os, "fsync", side_effect=refuse_replacement_sync),
                  self.assertRaisesRegex(OSError, "final custody readback sync interrupted")):
                self.kms.backup(self.backup_args(), record)
            self.assertEqual(target.stat().st_ino, replacement_inode)
            self.assertEqual(self.snapshot(), before)
            self.assertTrue(stage.is_file())

        self.transcription.side_effect = None
        with self.fake_volumes():
            self.kms.backup(self.backup_args(), record)
        self.assertFalse(stage.exists())
        self.assertTrue(self.kms.read_json(self.registry / f"{DEVICE_A}.json")["backed_up"])

    def test_partial_share_write_never_publishes_final_name(self):
        record = self.setup_record()
        stage = self.stage(record)
        real_write = os.write

        def partial_write(fd, data):
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            if path.parent == self.media[1]:
                return real_write(fd, data[:len(data) // 2])
            return real_write(fd, data)

        with (self.fake_volumes(), patch.object(os, "write", side_effect=partial_write),
              self.assertRaisesRegex(OSError, "incomplete custody share write")):
            self.kms.backup(self.backup_args(), record)
        saved = self.media[0] / f"{DEVICE_A}.dkek-share"
        first_share = saved.read_bytes()
        self.assertEqual(list(self.media[1].iterdir()), [])
        self.assertTrue(stage.is_file())
        self.assertEqual(self.kms.read_json(self.registry / f"{DEVICE_A}.json"), record)
        with self.fake_volumes():
            self.kms.backup(self.backup_args(), record)
        self.assertFalse(stage.exists())
        self.assertEqual(saved.read_bytes(), first_share)
        self.assertTrue(self.kms.read_json(self.registry / f"{DEVICE_A}.json")["backed_up"])

    def test_zero_kcv_blocks_publication_and_backup(self):
        self.prepare("TESTA")
        self.mint(TEST_REPLAY=self.replay(self.blob), EMU_SCHSM_ZERO_KCV="1", refusal="all-zero")
        self.assertTrue((self.root / "TESTA" / "dkek.active").is_file())
        self.assertFalse((self.registry / f"{DEVICE_A}.json").exists())
        before = self.snapshot()
        args = ["--work", self.work]
        for path in self.media:
            args.extend(["--media", path])
        self.ceremony("backup", DEVICE_A, args, refusal="no verified activation")
        self.mint(resume=True, EMU_SCHSM_ZERO_KCV="1", refusal="all-zero")
        self.assertEqual(self.snapshot(), before)

    def test_leading_zero_password_refused_before_reservation(self):
        self.prepare("TESTA")
        before = self.snapshot()
        fixture = self.replay(self.leading_zero_blob, secret=LEADING_ZERO_PASSWORD)
        self.mint(TEST_REPLAY=fixture, refusal="leading-zero")
        self.assertEqual(self.snapshot(), dict(before, calls="create\n"))
        shares = fixture_shares(secret=LEADING_ZERO_PASSWORD)
        self.assertEqual(self.kms.opensc.reconstruct_share_password(PRIME, shares[:4]), LEADING_ZERO_PASSWORD[1:])
        result = self.stock_import(Path(fixture) / "blob", shares)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.snapshot(), dict(before, calls="create\n"))

    def stock_import(self, blob_path, shares, *, prime=PRIME):
        lines = [f"{prime:016x}"]
        for index, value in shares[:4]:
            lines.extend(("", f"{index:x}", f"{value:016x}"))
        return subprocess.run([MODEL, "--import-dkek-share", blob_path, "--pwd-shares-total", "4"],
                              input="\n".join(lines) + "\n", env=self.env_for("TESTA"),
                              capture_output=True, check=False, text=True, timeout=180)

    def test_stock_padding_can_pass_while_ceremony_refuses(self):
        self.prepare("TESTA")
        replay = self.replay(self.short_padding_blob)
        before = self.snapshot()
        self.mint(TEST_REPLAY=replay, refusal="did not decrypt")
        self.assertEqual(self.snapshot(), dict(before, calls="create\n"))
        result = self.stock_import(Path(replay) / "blob", fixture_shares())
        self.assertEqual(result.returncode, 0)
        self.assertTrue((self.root / "TESTA" / "dkek.active").read_bytes() == DKEK)

    def test_reconcile_imported_replacement_without_reimport(self):
        record = self.setup_record()
        paths = self.share_files(record)
        self.prepare("TESTB")
        self.restore(paths[:4], TEST_IMPORT="after", refusal="OpenSC operation failed")
        self.reconcile("verify")
        self.assertEqual(self.calls.read_text().splitlines(), ["import"])
        published = json.loads((self.registry / f"{DEVICE_A}.json").read_bytes())
        self.assertEqual(published["token"], self.kms.serial_digest("TESTB"))

    def test_reconcile_refuses_card_removal_between_identity_and_status(self):
        record = self.setup_record(replacement="TESTB")
        self.prepare("TESTA", active=True)
        self.prepare("TESTB")
        before = self.snapshot()
        for disposition in ("verify", "retire"):
            with self.subTest(disposition=disposition):
                self.reconcile(disposition, TEST_STATUS_SWAP="TESTA", TEST_CARD_CONTACT=str(self.contacts),
                               refusal="checked card connection")
                self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.contacts.read_text().splitlines(), ["pcsc", "pcsc"])
        self.assertEqual(self.kms.read_json(self.registry / f"{DEVICE_A}.json"), record)

    def test_mint_rechecks_the_target_after_opensc_share_creation(self):
        self.prepare("TESTA")
        self.prepare("TESTB")
        before = self.snapshot()
        self.mint(TEST_REPLAY=self.replay(self.blob), TEST_MINT_SWAP_AFTER_CREATE=str(self.root / "swap-after-create"),
                  refusal="reader does not identify the expected token")
        self.assertEqual(self.snapshot(), dict(before, calls="create\n"))

    def test_mint_and_restore_refuse_card_removal_before_reserving(self):
        self.prepare("TESTA")
        self.prepare("TESTB")
        self.prepare("TESTC")
        before = self.snapshot()
        self.mint(TEST_STATUS_SWAP="TESTC", refusal="checked card connection")
        self.assertEqual(self.snapshot(), before)
        record = self.setup_record()
        paths = self.share_files(record)
        before = self.snapshot()
        self.restore(paths[:4], TEST_STATUS_SWAP="TESTC", refusal="checked card connection")
        self.assertEqual(self.snapshot(), before)

    def test_mint_resume_refuses_card_swap_before_active_kcv(self):
        record = self.setup_record(pending_mint=True)
        self.stage(record)
        self.prepare("TESTA", active=True)
        self.prepare("TESTB", active=True)
        before = self.snapshot()
        self.mint(resume=True, TEST_STATUS_SWAP="TESTB", TEST_CARD_CONTACT=str(self.contacts),
                  refusal="checked card connection")
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.contacts.read_text().splitlines(), ["pcsc"])
        self.mint(resume=True)
        self.assertEqual(self.kms.read_json(self.registry / f"{DEVICE_A}.json"), record)
        self.assertFalse(self.calls.exists())

    def test_restore_resume_refuses_card_swap_before_active_kcv(self):
        record = self.setup_record(replacement="TESTB")
        paths = self.share_files(record)[:4]
        self.prepare("TESTB", active=True)
        self.prepare("TESTA", active=True)
        before = self.snapshot()
        self.restore(paths, TEST_STATUS_SWAP="TESTA", TEST_CARD_CONTACT=str(self.contacts),
                     refusal="checked card connection")
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.contacts.read_text().splitlines(), ["pcsc"])
        self.restore(paths)
        activated = self.kms.read_json(self.registry / f"{DEVICE_A}.json")
        self.assertEqual(activated, dict(record, token=record["replacement"], replacement=None, retired=[record["token"]]))
        self.assertFalse(self.calls.exists())

    def test_retire_unbacked_refuses_card_removal_before_closing(self):
        self.setup_record()
        self.prepare("TESTA", active=True)
        self.prepare("TESTB")
        before = self.snapshot()
        self.reconcile("retire-unbacked", token="TESTA", TEST_STATUS_SWAP="TESTB", refusal="checked card connection")
        self.assertEqual(self.snapshot(), before)

    def test_retire_pending_mint_refuses_card_removal_before_closing(self):
        self.setup_record(pending_mint=True)
        self.prepare("TESTA")
        self.prepare("TESTB")
        before = self.snapshot()
        self.reconcile("retire", token="TESTA", TEST_STATUS_SWAP="TESTB", refusal="checked card connection")
        self.assertEqual(self.snapshot(), before)

    def test_restore_syncs_visible_custody_share_before_card_contact(self):
        record = self.setup_record()
        paths = self.share_files(record)[1:4]
        path = self.media[0] / "fixture-share"
        document = self.kms.share_document(record, fixture_shares()[0])
        failure = OSError("custody parent sync interrupted")
        with patch.object(self.kms, "sync_directory", side_effect=failure), self.assertRaises(OSError):
            self.kms.write_share(path, document)
        self.assertEqual(self.kms.read_json(path), document)
        self.prepare("TESTB")
        before = self.snapshot()
        ok = self.kms.offline
        real_sync = ok._fsync_dir

        def refuse_custody_parent(directory):
            if Path(directory).resolve() == path.parent:
                raise failure
            real_sync(directory)

        command = ["restore", "--registry", str(self.registry), "--state-dir", str(self.state), "--pin-dir",
                   str(self.pin_dir), "--device", DEVICE_A, "--reader", "0", "--serial", "TESTB", "--retired-serial", "TESTA"]
        for share in [path, *paths]:
            command.extend(("--share", str(share)))
        old_umask = os.umask(0o077)
        try:
            with (patch.dict(os.environ, self.env_for("TESTB", TEST_CARD_CONTACT=str(self.contacts))),
                  patch.object(ok, "_fsync_dir", side_effect=refuse_custody_parent), redirect_stderr(io.StringIO()) as shown):
                self.assertEqual(self.kms.main(command), 1)
                self.assertIn("unavailable input, storage or card tool", shown.getvalue())
        finally:
            os.umask(old_umask)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.contacts.exists())
        self.restore([path, *paths])

    def test_ram_staging_is_synced_before_custody_use(self):
        record = self.setup_record()
        stage = self.stage(record)
        ok = self.kms.offline
        sync_directory = ok._fsync_dir

        def refuse_stage_parent(path):
            if Path(path).resolve() == stage.parent:
                raise OSError("RAM stage parent sync interrupted")
            sync_directory(path)

        before = self.snapshot()
        with (self.fake_volumes(), patch.object(ok, "_fsync_dir", side_effect=refuse_stage_parent),
              self.assertRaisesRegex(OSError, "RAM stage parent sync interrupted")):
            self.kms.backup(self.backup_args(), record)
        self.assertEqual(self.snapshot(), before)
        self.transcription.assert_not_called()

    def test_registry_readers_sync_visible_registry_and_card_names(self):
        self.setup_record()
        card = self.sign_registry(self.signing_material(), self.registry)
        ok = self.kms.offline
        real_sync = ok._fsync_dir
        common = ["--registry", str(self.registry)]
        approve = ["verify-registry", *common, "--pin-dir", str(self.pin_dir), "--card-record", str(card),
                   "--root-key", self.root_key, "--state-dir", str(self.state)]
        for directory, command in ((self.registry, ["fingerprint", *common]), (self.registry, approve), (card.parent, approve)):
            def refuse_visible_parent(path):
                if Path(path).resolve() == directory:
                    raise OSError("visible record parent sync interrupted")
                real_sync(path)

            with (patch.dict(os.environ, self.env), patch.object(ok, "_fsync_dir", side_effect=refuse_visible_parent),
                  redirect_stderr(io.StringIO()) as shown, redirect_stdout(io.StringIO()) as outcome):
                self.assertEqual(self.kms.main(command), 1)
                self.assertIn("unavailable input, storage or card tool", shown.getvalue())
                self.assertEqual(outcome.getvalue(), "")
        self.verify_copy(self.registry, card)

    def test_post_genesis_bootstrap_runbook_works_in_a_fresh_shell(self):
        guide = (EMU.parent / "recovery" / "RECOVERY-TECHNICAL.md").read_text()
        subsection = guide.split("### First publication pin for an existing post-genesis kit", 1)[1]
        block = subsection.split("```bash\n", 1)[1].split("```", 1)[0]
        setup = "python3() { printf '%s\\n' \"$@\"; }; "
        keys = ("pin_dir", "sealed_offline_keys", "tool_root", "tool_digest", "current_chain", "current_card_record",
                "registry", "independent_epoch_and_digest")
        result = subprocess.run(["bash", "-euc", setup + block], env=dict(self.env, **{key: f"test-{key}" for key in keys}),
                                capture_output=True, check=True, text=True, timeout=30)
        self.assertIn("init-post-genesis", result.stdout.splitlines())
        self.assertNotIn("--before-genesis", result.stdout.splitlines())

    def test_pre_genesis_pin_init_syncs_containing_directory(self):
        ok = self.kms.offline
        sealed, *_ = self.signing_material()
        kit = self.root / "kit"
        pin = kit / "new-pin"
        pin.mkdir(mode=0o700, parents=True)
        argv = ["kms-pin", "--pin-dir", str(pin), "--sealed", sealed, "init", "--before-genesis"]
        real_sync = ok._fsync_dir

        def refuse_kit_sync(path):
            if Path(path).resolve() == kit:
                raise OSError("publication containing directory sync interrupted")
            real_sync(path)

        with (patch.object(ok, "_fsync_dir", side_effect=refuse_kit_sync),
              redirect_stderr(io.StringIO()) as shown, redirect_stdout(io.StringIO()) as output):
            self.assertEqual(ok.main(argv), 1)
            self.assertIn("publication containing directory sync interrupted", shown.getvalue())
            self.assertEqual(output.getvalue(), "")
        self.assertEqual(list(pin.iterdir()), [])
        self.offline_command(argv)
        self.assertTrue((pin / "current.json").is_file())

    def test_state_open_refuses_state_directory_sync_with_healthy_pin(self):
        ok = self.kms.offline
        sealed, *_ = self.signing_material()
        log = self.state / ok.SIGNING_RECORD
        previous, pointer = log.read_bytes(), (self.pin_dir / "current.json").read_bytes()
        argv = ["state-open", "--sealed", sealed, "--state-dir", str(self.state),
                "--pin-dir", str(self.pin_dir), "--session", "0"]
        real_sync = ok._fsync_dir
        synced = set()

        def refuse_state_sync(path):
            directory = Path(path).resolve()
            if directory == self.state:
                raise OSError("state-open state directory sync interrupted")
            real_sync(path)
            synced.add(directory)

        with (patch.object(ok, "_fsync_dir", side_effect=refuse_state_sync),
              redirect_stderr(io.StringIO()) as shown, redirect_stdout(io.StringIO()) as output):
            self.assertEqual(ok.main(argv), 1)
            self.assertIn("state-open state directory sync interrupted", shown.getvalue())
            self.assertEqual(output.getvalue(), "")
        self.assertIn(self.pin_dir, synced)
        self.assertEqual((self.pin_dir / "current.json").read_bytes(), pointer)
        self.assertEqual(log.read_bytes(), previous)
        self.offline_command(argv)
        self.assertEqual(len(log.read_bytes().splitlines()), len(previous.splitlines()) + 1)

    def test_runbook_routes_visible_staged_envelope_to_prepare(self):
        guide = (EMU.parent / "recovery" / "RECOVERY-TECHNICAL.md").read_text()
        step = guide.split("2. Sign the next card record", 1)[1].split("\n3. After genesis", 1)[0]
        step = " ".join(step.split())
        self.assertRegex(step, r"exact `card-envelope-<sequence>\.json` in the pending bundle\. "
                               r"If it is visible, use that file as `--successor` in `kms-pin prepare`")
        self.assertIn("with the rebuild predecessor first", step)
        self.assertIn("If there is no staged file, rerun the signer with the original output directory.", step)
        self.assertIn("If both copies are missing, stop until the exact envelope can be recovered.", step)

    def test_reconcile_retired_or_unavailable_target(self):
        for disposition in ("retire", "quarantine"):
            with (
                self.subTest(disposition=disposition),
                tempfile.TemporaryDirectory(dir=self.root) as scratch,
                patch.object(self, "registry", Path(scratch)),
                patch.object(self, "state", Path(scratch) / "state"),
            ):
                self.state.mkdir(mode=0o700)
                self.seed_signing_state(self.state)
                record = self.setup_record(replacement="TESTB")
                self.prepare("TESTB")
                self.reconcile(disposition)
                published = json.loads((self.registry / f"{DEVICE_A}.json").read_bytes())
                self.assertEqual(published["token"], record["token"])
                self.assertIsNone(published["replacement"])
                self.assertIn(self.kms.serial_digest("TESTB"), published["retired"])
                before = self.snapshot()
                self.mint(device=DEVICE_B, token="TESTB", refusal="already assigned")
                self.assertEqual(self.snapshot(), before)

    def test_failed_replacement_can_be_retired_and_retried_on_a_different_token(self):
        record = self.setup_record()
        paths = self.share_files(record)
        self.prepare("TESTB")
        self.prepare("TESTC")
        self.restore(paths[:4], TEST_IMPORT="before", refusal="OpenSC operation failed")
        self.assertIn("one pending share", self.reconcile("retire"))
        self.restore(paths[:4], token="TESTC")
        published = json.loads((self.registry / f"{DEVICE_A}.json").read_bytes())
        self.assertEqual(published["token"], self.kms.serial_digest("TESTC"))
        self.assertEqual(set(published["retired"]), {self.kms.serial_digest("TESTA"), self.kms.serial_digest("TESTB")})

    def test_retire_unbacked_keeps_abandoned_replacement_reserved(self):
        record = self.setup_record()
        paths = self.share_files(record)
        self.prepare("TESTA", active=True)
        self.prepare("TESTB")
        self.restore(paths[:4], TEST_IMPORT="before", refusal="OpenSC operation failed")
        self.reconcile("retire-unbacked", token="TESTA", refusal="no verified backup")
        self.reconcile("retire")
        for path in paths:
            path.unlink()
        self.reconcile("retire-unbacked", token="TESTA")
        active, pending, reserved = self.kms.registry_records(self.registry)
        self.assertFalse(active or pending)
        self.assertEqual(reserved["closed_devices"], {DEVICE_A})
        self.assertEqual(reserved["token"], {self.kms.serial_digest("TESTA"), self.kms.serial_digest("TESTB")})
        self.assertEqual(reserved["domain"], {record["domain"][:16]})
        self.assertEqual(reserved["prime"], {record["prime"]})

    def test_unknown_backup_cannot_be_retired_as_unbacked(self):
        record = self.record()
        del record["backed_up"]
        self.install_record(f"{DEVICE_A}.json", record)
        before = self.snapshot()
        self.reconcile("retire-unbacked", token="TESTA", TEST_CARD_CONTACT=str(self.contacts), refusal="no verified backup")
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.contacts.exists())

    def test_reconcile_unavailable_mint_keeps_tombstone(self):
        self.prepare("TESTA")
        self.mint(TEST_REPLAY=self.replay(self.blob), TEST_IMPORT="before", refusal="OpenSC operation failed")
        for path in self.work.iterdir():
            path.unlink()
        self.reconcile("quarantine", token="TESTA")
        self.assertFalse((self.registry / f"{DEVICE_A}.mint.json").exists())
        self.assertEqual(len(list(self.registry.glob("*.retired.json"))), 1)
        before = self.snapshot()
        self.mint(refusal="already assigned")
        self.assertEqual(self.snapshot(), before)

    def test_retire_published_unbacked_token_after_ram_loss_then_mint_new_device(self):
        self.prepare("TESTA")
        self.prepare("TESTB")
        self.mint(TEST_REPLAY=self.replay(self.blob))
        active = self.registry / f"{DEVICE_A}.json"
        record = json.loads(active.read_bytes())
        self.assertFalse(record["backed_up"])
        for path in self.work.iterdir():
            path.unlink()
        self.work = self.root / "fresh-work"
        self.work.mkdir(mode=0o700)
        args = ["--work", self.work]
        for path in self.media:
            args.extend(["--media", path])
        before = self.snapshot()
        self.ceremony("backup", DEVICE_A, args, refusal="no RAM staging")
        self.assertEqual(self.snapshot(), before)
        self.reconcile("retire-unbacked", token="TESTA")
        self.assertFalse(active.exists())
        [tombstone] = self.registry.glob("*.unbacked-retired.json")
        self.assertEqual(json.loads(tombstone.read_bytes()), record)
        _, _, seen = self.kms.registry_records(self.registry)
        self.assertIn(record["token"], seen["token"])
        self.assertIn(record["domain"][:16], seen["domain"])
        self.assertIn(record["prime"], seen["prime"])
        before = self.snapshot()
        self.mint(token="TESTB", refusal="retired device ID")
        self.mint(device=DEVICE_B, refusal="already assigned")
        self.assertEqual(self.snapshot(), before)
        self.mint(device=DEVICE_B, token="TESTB",
                  TEST_REPLAY=self.replay(self.other_blob, prime=0xE28C4E2A93CCA877))

    def test_verified_backup_cannot_be_retired_as_unbacked(self):
        self.setup_record(backed_up=True)
        self.prepare("TESTA", active=True)
        before = self.snapshot()
        self.reconcile("retire-unbacked", token="TESTA", refusal="no verified backup")
        self.assertEqual(self.snapshot(), before)

    def seed_signing_state(self, state):
        card_record = json.loads((EMU / "tests/vectors/card-ceremony-record/valid.json").read_bytes())["record"]
        entry = {"alg": "ed25519", "key": self.root_key}
        ok = self.kms.offline
        card_record.update(root_entry=entry, root_fingerprint=ok.root_fingerprint(entry),
                           tool=ok.card_record_tool(self.kms.registry_digest(self.registry)))
        self.kms.write_json(state / ok.SIGNING_STATE, {"schema": ok.SCHEMA_SIGNING_STATE, "root": self.root_key})
        ok.append_card_record_line(state, card_record)

    def signing_material(self):
        ok = self.kms.offline
        out = self.root / "signed"
        out.mkdir(mode=0o700)
        sealed = self.root / "test-sealed.json"
        master = b"\x57" * 32
        shares, identifier = ok.split(master, 2, 3)
        with patch.object(ok, "KEYS", (("root", "ed25519"),)):
            self.kms.write_json(sealed, ok.seal(master, {"root": self.signing_key}, identifier))
        example = json.loads((EMU / "tests/vectors/card-ceremony-record/valid.json").read_bytes())["record"]
        cards = self.root / "test-cards.json"
        self.kms.write_json(cards, {field: example[field] for field in ok.CARD_FIELDS})
        release = example["release_key"]
        imports = []
        for index, serial in enumerate(release["cards"]):
            fact = self.root / f"test-release-{index}.json"
            self.kms.write_json(fact, {"schema": ok.SCHEMA_RELEASE_IMPORT, "serial": serial, "key": release["key"],
                                       "fingerprint": release["fingerprint"], "touch": "fixed", "imported": True,
                                       "attested": False})
            imports.append(str(fact))
        return str(sealed), str(cards), imports, str(out), "\n".join(shares[:2]) + "\n"

    def sign_registry(self, material, registry, *, refusal=None):
        ok = self.kms.offline
        sealed, cards, imports, out, shares = material
        shown, output = io.StringIO(), io.StringIO()

        def confirm(prompt):
            info = shown.getvalue().splitlines()
            sequence = info[0].split()[2]
            digest = next(line.split()[1] for line in info if line.startswith("  digest "))
            return f"{sequence} {digest[:8]}"

        # The hosted runner may have swap enabled. Only synthetic shares and keys
        # reach this signer, just as in the other emulator signing suites.
        command = ["card-record", "--sealed", sealed, "--pin-dir", str(self.pin_dir), "--cards", cards, "--release-import", imports[0],
                   "--release-import", imports[1], "--kms-dkek-registry", str(registry), "--state-dir",
                   str(self.state), "--out", out]
        with (redirect_stderr(shown), redirect_stdout(output),
              patch.object(sys, "stdin", io.StringIO(shares)),
              patch.object(ok.card_record, "__defaults__", (False, confirm, None)),
              patch.dict(os.environ, {"CEREMONY_ALLOW_SWAP": self.env["CEREMONY_ALLOW_SWAP"]})):
            status = ok.main(command)
        if refusal:
            self.assertEqual(status, 1)
            self.assertIn(refusal, shown.getvalue())
            self.assertEqual(output.getvalue(), "")
            return None
        self.assertEqual(status, 0, shown.getvalue())
        self.assertIn("SIGNED by the root", output.getvalue())
        sequence = int(output.getvalue().split()[2])
        return Path(out) / f"card-record-{sequence}.record.json"

    def verify_copy(self, copy, card, **kwargs):
        args = ["--card-record", card, "--state-dir", self.state, "--root-key", self.root_key]
        with patch.object(self, "registry", copy):
            self.ceremony("verify-registry", DEVICE_A, args, **kwargs)

    def assert_refresh_after_change(self, change):
        material = self.signing_material()
        prior = self.sign_registry(material, self.registry)
        old_copy = self.root / "old-recovery-copy"
        new_copy = self.root / "new-recovery-copy"
        shutil.copytree(self.registry, old_copy)
        self.verify_copy(old_copy, prior)
        change()
        self.verify_copy(old_copy, prior, refusal="awaiting a new signed card record")
        self.sign_registry(material, old_copy, refusal="must carry the latest KMS DKEK registry fingerprint")
        current = self.sign_registry(material, self.registry)
        self.verify_copy(self.registry, current)
        shutil.copytree(self.registry, new_copy)
        self.verify_copy(new_copy, current)
        self.verify_copy(old_copy, current, refusal="registry fingerprint differs")
        self.verify_copy(old_copy, prior, refusal="not the newest")

    def test_registry_fingerprint_requires_refresh_after_restore(self):
        record = self.setup_record(backed_up=True)
        self.prepare("TESTB")
        paths = self.share_files(record)
        self.assert_refresh_after_change(lambda: self.restore(paths[:4]))

    def test_registry_fingerprint_requires_refresh_after_retirement_rename(self):
        self.setup_record()
        self.prepare("TESTA", active=True)
        self.assert_refresh_after_change(lambda: self.reconcile("retire-unbacked", token="TESTA"))

    def test_registry_recovery_copy_must_match_current_signed_card_record(self):
        record = self.setup_record(backed_up=True)
        current = self.sign_registry(self.signing_material(), self.registry)
        copy = self.root / "recovery-copy"
        shutil.copytree(self.registry, copy)
        self.verify_copy(copy, current)
        self.kms.write_json(copy / f"{DEVICE_A}.json", dict(record, backed_up=False), replace=True)
        self.verify_copy(copy, current, refusal="registry fingerprint differs")

    def offline_command(self, command, *, refusal=None, shares=None, confirmation=None):
        argv = [sys.executable, "-Es", str(SCRIPTS / "offline-keys.py"), *map(str, command)]
        if confirmation is None:
            result = subprocess.run(argv, env=self.env, input=shares, capture_output=True, text=True, timeout=60, check=False)
            status, shown = result.returncode, result.stdout + result.stderr
        else:
            # The root shares travel through stdin. Only the operator's public
            # sequence/digest confirmation uses the child's controlling terminal.
            read_fd, write_fd = os.pipe()
            child, terminal = pty.fork()
            if child == 0:
                try:
                    os.close(write_fd)
                    os.dup2(read_fd, 0)
                    os.close(read_fd)
                    os.execve(sys.executable, argv, self.env)
                finally:
                    os._exit(127)
            os.close(read_fd)
            os.write(write_fd, (shares or "").encode())
            os.close(write_fd)
            deadline = time.monotonic() + 90
            transcript = bytearray()
            prompted = False
            try:
                while time.monotonic() < deadline:
                    self.assertTrue(select.select([terminal], [], [], max(0, deadline - time.monotonic()))[0],
                                    "timed out waiting for signer")
                    try:
                        chunk = os.read(terminal, 4096)
                    except OSError as error:
                        if error.errno != errno.EIO:
                            raise
                        break
                    if not chunk:
                        break
                    transcript.extend(chunk)
                    if not prompted and confirmation[0] in transcript:
                        if callable(confirmation[1]):
                            reply = confirmation[1](transcript)
                        else:
                            match = re.search(confirmation[1], transcript, re.DOTALL)
                            self.assertIsNotNone(match, "signer did not display the confirmation evidence")
                            reply = match[1] + b" " + match[2][:8]
                        os.write(terminal, reply + b"\n")
                        prompted = True
                else:
                    self.fail("signer did not finish")
                _, status = os.waitpid(child, 0)
                child = None
                status = os.waitstatus_to_exitcode(status)
                shown = transcript.decode(errors="replace")
            finally:
                os.close(terminal)
                if child is not None:
                    os.kill(child, signal.SIGKILL)
                    os.waitpid(child, 0)
        if refusal:
            self.assertNotEqual(status, 0, shown)
            self.assertIn(refusal, shown)
        else:
            self.assertEqual(status, 0, shown)
        return shown

    def test_post_genesis_pin_advance_survives_publication_boundaries(self):
        checkout = Path(os.environ.get("REGALIA_KMS_DIR", "/nonexistent"))
        vectors = checkout / "tests/vectors/membership-v5.json"
        if not vectors.is_file():
            spec = importlib.util.spec_from_file_location("emulator_deps", Path(__file__).with_name("emulator_deps.py"))
            deps = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(deps)
            deps.skip_dep(self, "the pinned regalia-kms checkout is needed for the real membership verifier")
        ok = self.kms.offline
        tools = ["--tool-root", str(checkout), "--tool-digest", ok.tree_digest(checkout)]
        # Reuse an accepted synthetic single-node genesis from the real verifier's vectors.
        cases = json.loads(vectors.read_bytes())["cases"]
        example = next(case["envelope"]["manifest"] for case in cases if case["current"] is None
                       and "accepted" in case and case["envelope"]["manifest"].get("topology", {}).get("profile") == "single-node")

        def original_keys(value):
            if isinstance(value, dict):
                return {("key" if key == "public" else key): original_keys(item) for key, item in value.items()}
            if isinstance(value, list):
                return [original_keys(item) for item in value]
            return value

        self.setup_record()
        reserved_record = self.setup_record(device=DEVICE_B, token="TESTC", pending_mint=True)
        material = self.signing_material()
        sealed, cards, imports, out, shares = material
        old_card = self.sign_registry(material, self.registry)
        old_record = self.kms.read_json(old_card)["record"]
        first = original_keys(example)
        first["card_record"] = {"sequence": old_record["sequence"], "digest": ok.card_record_digest(old_record)}
        first_digest = hashlib.sha256(json.dumps(first, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

        def manifest_envelope(manifest):
            canonical = json.dumps(manifest, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()
            signature = self.signing_key.sign(b"regalia-membership/v1\0" + canonical).hex()
            return {"manifest": manifest, "signature": {"signer": "root", "key": self.root_key, "sig": signature}}

        old_chain = self.root / "genesis.json"
        self.kms.write_json(old_chain, [manifest_envelope(first)])
        old_copy = self.root / "old-custody"
        shutil.copytree(self.registry, old_copy)
        old_log = self.root / "old-live-log"
        shutil.copytree(self.state, old_log)
        pin = ["kms-pin", "--pin-dir", self.pin_dir, "--sealed", sealed, *tools]
        chain_command = ["adopt", "--chain", old_chain, "--card-record", old_card, "--registry", self.registry, "--expect-tip"]
        self.offline_command([*pin, *chain_command, "1:" + "0" * 64], refusal="independently supplied current tip")
        with self.subTest("adopt retries the nested registry directory sync before advancing current"):
            head = self.pin_dir / "current.json"
            previous = head.read_bytes()
            snapshot = self.pin_dir / f"adopt-1-{first_digest}" / "registry"
            nested_record = snapshot / f"{DEVICE_A}.json"
            argv = list(map(str, [*pin, *chain_command, f"1:{first_digest}"]))
            fsync_dir = ok._fsync_dir

            def refuse_nested(path):
                if Path(path) == snapshot and nested_record.is_file():
                    raise OSError("nested registry directory sync interrupted")
                fsync_dir(path)

            for _ in range(2):
                with (patch.dict(os.environ, self.env), patch.object(ok, "_fsync_dir", side_effect=refuse_nested),
                      redirect_stderr(io.StringIO()) as shown):
                    self.assertEqual(ok.main(argv), 1)
                    self.assertIn("nested registry directory sync interrupted", shown.getvalue())
                self.assertEqual(head.read_bytes(), previous)
                self.assertTrue(nested_record.is_file())
            original = nested_record.read_bytes()
            nested_record.write_bytes(b"{}\n")
            self.offline_command([*pin, *chain_command, f"1:{first_digest}"], refusal="different content")
            self.assertEqual(head.read_bytes(), previous)
            nested_record.write_bytes(original)
        self.offline_command([*pin, *chain_command, f"1:{first_digest}"])

        def verify(copy, card, chain, refusal=None):
            argv = ["--card-record", card, "--root-key", self.root_key, "--chain", chain]
            with patch.object(self, "registry", copy):
                return self.ceremony("verify-registry", DEVICE_A, argv, chain_tools=tools, refusal=refusal)

        def rebuild(path, record, registry, *, chain=None, refusal=None):
            source = ["--chain", chain, *tools] if chain else ["--before-genesis"]
            return self.offline_command(["card-record", "--sealed", sealed, "--out", out,
                                         "--rebuild-from-disc", record, "--state-dir", path, "--pin-dir", self.pin_dir,
                                         "--kms-dkek-registry", registry, *source], refusal=refusal, shares=shares,
                                        confirmation=(b"Type the new sequence", rb"superseded by (\d+),.*?\bdigest ([0-9a-f]{64})")
                                        if not refusal else None)

        # Leave a simulated interrupted rebuild of the first pinned record. Later
        # present it with the newer verified chain and registry to isolate the retry guard.
        stale_state = self.root / "earlier-rebuild"
        stale_state.mkdir(mode=0o700)
        rebuild(stale_state, old_card, old_copy, chain=old_chain)
        next_sequence = old_record["sequence"] + 1
        published = Path(out) / f"card-record-{next_sequence}.record.json"
        interrupted = published.with_name(f"card-record-{next_sequence}.pending.json")
        held = self.root / "earlier-rebuild-output.json"
        published.rename(held)

        @contextmanager
        def no_log():
            saved = self.root / "removed-live-log"
            self.state.rename(saved)
            try:
                yield
            finally:
                saved.rename(self.state)

        def pending_refusals():
            with no_log():
                verify(old_copy, old_card, old_chain, refusal="pin advance is pending")
                self.offline_command([*pin, "publish"], refusal="No such file")

        with self.subTest("backup records intent before displaying the first share"):
            record = self.kms.read_json(self.registry / f"{DEVICE_A}.json")
            self.stage(record)
            self.transcription_patch.stop()
            head = self.pin_dir / "current.json"
            self.assertFalse(json.loads(head.read_bytes())["pending"])
            command = ["backup", "--registry", str(self.registry), "--state-dir", str(self.state), "--pin-dir",
                       str(self.pin_dir), "--device", DEVICE_A, "--work", str(self.work), *tools]
            for path in self.media:
                command.extend(("--media", str(path)))

            def backup():
                with patch.dict(os.environ, self.env):
                    return self.kms.main(command)

            index, value = fixture_shares()[0]

            def check_intent(transcript):
                self.assertIn(self.kms.form_line(record, (index, value)).encode("ascii"), transcript)
                self.assertTrue(json.loads(head.read_bytes())["pending"], "plaintext share displayed before durable intent")

            before = self.snapshot()
            wrong = self.kms.form_line(record, (index, value ^ 1)).encode("ascii")
            status, transcript = self.drive_handwritten_backup([wrong], backup, on_display=check_intent)
            self.assertNotEqual(status, 0)
            self.assertIn(b"handwritten share readback differs", transcript)
            self.assertEqual(self.snapshot(), before)

        self.offline_command([*pin, "intent"])
        pending_refusals()
        self.prepare("TESTA", active=True)
        active = self.registry / f"{DEVICE_A}.json"
        retired = self.registry / f'{DEVICE_A}.{self.kms.read_json(active)["domain"][:16]}.unbacked-retired.json'
        staged = self.registry / self.kms.REGISTRY_UPDATE
        log = self.state / ok.SIGNING_RECORD
        before_log = log.read_bytes()
        before_digest = self.kms.registry_digest(self.registry)
        command = ["reconcile", "--registry", str(self.registry), "--state-dir", str(self.state), "--pin-dir",
                   str(self.pin_dir), "--device", DEVICE_A, "--serial", "TESTA", "--reader", "0",
                   "--disposition", "retire-unbacked", *tools]
        old_umask = os.umask(0o077)
        try:
            with (patch.dict(os.environ, self.env_for("TESTA")), patch.dict(sys.modules, smartcard_modules()),
                  patch.object(ok, "note_kms_registry_update", side_effect=SystemExit("interrupted before live append")),
                  self.assertRaisesRegex(SystemExit, "interrupted before live append")):
                self.kms.main(command)
        finally:
            os.umask(old_umask)
        authorized = json.loads((self.pin_dir / "current.json").read_bytes())["target"]
        self.assertNotEqual(authorized, before_digest)
        self.assertEqual(self.kms.registry_digest(self.registry), before_digest)
        self.assertEqual(log.read_bytes(), before_log)
        original = self.kms.read_json(staged)
        self.kms.write_json(staged, dict(original, destination=original["destination"].replace(".json", ".other.json")),
                            replace=True)
        before = self.snapshot()
        self.reconcile("retire-unbacked", token="TESTA", chain_tools=tools, TEST_CARD_CONTACT=str(self.contacts),
                       refusal="staged registry write differs")
        self.assertEqual(self.snapshot(), before)
        self.kms.write_json(staged, original, replace=True)
        self.reconcile("retire-unbacked", token="TESTA", chain_tools=tools, TEST_CARD_CONTACT=str(self.contacts),
                       refusal="completed an interrupted registry write")
        self.assertFalse(self.contacts.exists())
        self.assertFalse(active.exists())
        self.assertFalse(staged.exists())
        self.assertEqual(self.kms.read_json(retired), original["record"])
        self.assertEqual(self.kms.registry_digest(self.registry), authorized)
        self.assertEqual(ok.kms_live_state(self.state, self.root_key)[-1]["fingerprint"], authorized)
        with patch.object(self, "registry", old_copy), patch.object(self, "state", old_log):
            before = self.snapshot()
            self.mint(resume=True, chain_tools=tools, TEST_CARD_CONTACT=str(self.contacts),
                      refusal="live registry journal does not match the independent publication intent")
            self.assertEqual(self.snapshot(), before)
            self.assertFalse(self.contacts.exists())
        def sign_card_command(output=out):
            return ["card-record", "--sealed", sealed, "--pin-dir", self.pin_dir, "--out", output,
                    "--cards", cards, "--release-import", imports[0], "--release-import", imports[1],
                    "--state-dir", self.state, "--kms-dkek-registry", self.registry, *tools]

        def sign_card(output=out):
            return self.offline_command(sign_card_command(output), shares=shares,
                                        confirmation=(b"Type the sequence", rb"CARD RECORD (\d+).*?\bdigest ([0-9a-f]{64})"))

        def sign_membership(output=out):
            return self.offline_command([*pin, "sign", "--state-dir", self.state, "--out", output, "--who", "TEST"],
                                        shares=shares, confirmation=(b"type the new epoch",
                                                                      rb"epoch \d+ -> (\d+), manifest digest ([0-9a-f]{64})"))

        next_card = published
        stage = self.pin_dir / json.loads((self.pin_dir / "current.json").read_bytes())["pending"]
        with self.subTest("checked card facts survive input replacement and released envelope resumes without signing"):
            fact_path = Path(imports[0])
            original_fact = fact_path.read_bytes()
            fsync_dir = ok._fsync_dir
            real_signer = ok.card_record

            def changed_input(*args, **kwargs):
                fact_path.write_text(json.dumps(dict(json.loads(original_fact), serial="99999999")))
                return real_signer(*args, **kwargs)

            def confirm(_):
                digest = next(line.split()[1] for line in shown.getvalue().splitlines() if line.startswith("  digest "))
                return f"{next_sequence} {digest[:8]}"

            def fail_after_release(path):
                if Path(path) == Path(out) and next_card.is_file():
                    raise OSError("interrupted after card release")
                fsync_dir(path)

            before_log = log.read_bytes()
            with (patch.dict(os.environ, self.env), patch.object(sys, "stdin", io.StringIO(shares)),
                  patch.object(ok, "_fsync_dir", side_effect=fail_after_release), redirect_stderr(io.StringIO()) as shown,
                  patch.object(real_signer, "__defaults__", (False, confirm, None)),
                  patch.object(ok, "card_record", side_effect=changed_input)):
                self.assertEqual(ok.main(list(map(str, sign_card_command()))), 1)
                self.assertIn("interrupted after card release", shown.getvalue())
            fact_path.write_bytes(original_fact)
            document = self.kms.read_json(next_card)
            self.assertEqual(document["record"]["release_key"], old_record["release_key"])
            self.assertFalse((stage / f"card-envelope-{next_sequence}.json").exists())
            released_log = log.read_bytes()
            self.assertEqual(len(released_log.splitlines()), len(before_log.splitlines()) + 1)
            missing = self.root / "held-released-successor.json"
            next_card.rename(missing)
            self.offline_command(sign_card_command(), refusal="exact signed card successor is unavailable")
            self.assertEqual(log.read_bytes(), released_log)
            missing.rename(next_card)
            envelope_path = stage / f"card-envelope-{next_sequence}.json"

            def refuse_staged_envelope_sync(path):
                if Path(path) == stage and envelope_path.is_file():
                    raise OSError("staged card envelope parent sync interrupted")
                fsync_dir(path)

            with (patch.dict(os.environ, self.env), patch.object(ok, "_fsync_dir", side_effect=refuse_staged_envelope_sync),
                  redirect_stderr(io.StringIO()) as shown):
                self.assertEqual(ok.main(list(map(str, sign_card_command()))), 1)
                self.assertIn("staged card envelope parent sync interrupted", shown.getvalue())
            self.assertEqual(self.kms.read_json(envelope_path), document)
            self.offline_command(sign_card_command(), refusal="finish the staged pin advance")
            self.assertEqual(log.read_bytes(), released_log)
        pending_refusals()
        self.assertEqual(json.loads((stage / f"card-envelope-{next_sequence}.json").read_bytes()), self.kms.read_json(next_card))

        successor_fork = self.root / "same-sequence-card.json"
        fork_record = dict(old_record, session="e" * 32)
        self.kms.write_json(successor_fork, {"record": fork_record,
                            "signature": self.signing_key.sign(ok.CARD_RECORD_DOMAIN + ok.canonical(fork_record)).hex()})
        self.offline_command([*pin, "prepare", "--registry", self.registry, "--successor", successor_fork],
                             refusal="does not continue the current pin")
        self.offline_command([*pin, "prepare", "--registry", old_copy, "--successor", next_card],
                             refusal="registry differs from the publication intent")
        # A visible staged envelope is the documented retry input after the link succeeded.
        self.offline_command([*pin, "prepare", "--registry", self.registry, "--successor", envelope_path])
        proposal = stage / "manifest-proposal.json"
        original = proposal.read_bytes()
        altered = json.loads(original)
        altered["owner_keys"] = []
        proposal.write_text(json.dumps(altered))
        self.offline_command([*pin, "sign", "--state-dir", self.state, "--out", out, "--who", "TEST"],
                             refusal="staged proposal changes more than the card pin")
        self.assertFalse((stage / "manifest-signed.json").exists())
        proposal.write_bytes(original)
        def refuse_prepared_registry_sync(path):
            if Path(path) == stage / "registry":
                raise OSError("prepared registry parent sync interrupted")
            fsync_dir(path)

        def refuse_live_signing_parent(path):
            if Path(path).resolve() == self.state:
                raise OSError("live signing parent sync interrupted")
            fsync_dir(path)

        for sync, refusal in ((refuse_prepared_registry_sync, "prepared registry parent sync interrupted"),
                              (refuse_live_signing_parent, "live signing parent sync interrupted")):
            before_log = log.read_bytes()
            with (patch.dict(os.environ, self.env), patch.object(ok, "_fsync_dir", side_effect=sync),
                  redirect_stderr(io.StringIO()) as shown):
                command = [*pin, "sign", "--state-dir", self.state, "--out", out, "--who", "TEST"]
                self.assertEqual(ok.main(list(map(str, command))), 1)
                self.assertIn(refusal, shown.getvalue())
            self.assertEqual(log.read_bytes(), before_log)
            self.assertFalse((stage / "manifest-signed.json").exists())
        sign_membership()
        actual_chain = stage / "chain.json"
        candidate = json.loads(actual_chain.read_bytes())[-1]["manifest"]
        compare = {"epoch", "prev_digest", "issued_at", "card_record"}
        self.assertEqual({key: value for key, value in candidate.items() if key not in compare},
                         {key: value for key, value in first.items() if key not in compare})

        with no_log():
            self.offline_command([*pin, "verify-pending"])
            verify(old_copy, old_card, old_chain, refusal="pin advance is pending")
            envelope = stage / "manifest-signed.json"
            original = envelope.read_bytes()
            bad_envelope = json.loads(original)
            bad_envelope["manifest"]["prev_digest"] = "0" * 64
            envelope.write_text(json.dumps(bad_envelope))
            before = (self.pin_dir / "current.json").read_bytes()
            self.offline_command([*pin, "publish"], refusal="exact staged proposal")
            self.assertEqual((self.pin_dir / "current.json").read_bytes(), before)
            envelope.write_bytes(original)
            def refuse_membership_bundle_sync(path):
                if Path(path) == stage:
                    raise OSError("membership bundle parent sync interrupted")
                fsync_dir(path)

            with (patch.dict(os.environ, self.env), patch.object(ok, "_fsync_dir", side_effect=refuse_membership_bundle_sync),
                  redirect_stderr(io.StringIO()) as shown):
                self.assertEqual(ok.main(list(map(str, [*pin, "verify-pending"]))), 1)
                self.assertIn("membership bundle parent sync interrupted", shown.getvalue())
            self.assertEqual((self.pin_dir / "current.json").read_bytes(), before)
            real_sync_file = os.fsync
            for name in ("manifest-signed.json", "chain.json"):
                def refuse_successor_file(fd):
                    if Path(os.readlink(f"/proc/self/fd/{fd}")) == stage / name:
                        raise OSError("membership successor file sync interrupted")
                    real_sync_file(fd)

                with (patch.dict(os.environ, self.env), patch.object(os, "fsync", side_effect=refuse_successor_file),
                      redirect_stderr(io.StringIO()) as shown):
                    self.assertEqual(ok.main(list(map(str, [*pin, "verify-pending"]))), 1)
                    self.assertIn("membership successor file sync interrupted", shown.getvalue())
                self.assertEqual((self.pin_dir / "current.json").read_bytes(), before)
            # Interrupt chain-out partway through the write. Verification must
            # leave the torn file intact, and publication must repair it.
            complete = actual_chain.read_bytes()
            torn = complete[:len(complete) // 2]
            actual_chain.write_bytes(torn)
            self.offline_command([*pin, "verify-pending"])
            self.assertEqual(actual_chain.read_bytes(), torn)
            self.offline_command([*pin, "publish"])
            self.assertEqual(json.loads(actual_chain.read_bytes()), json.loads(complete))
            verify(self.registry, next_card, actual_chain, refusal="node admission readback is required")
            staged_copy = self.root / "staged-custody-copy"
            shutil.copytree(stage / "registry", staged_copy)
            verify(staged_copy, next_card, actual_chain, refusal="node admission readback is required")
            verify(old_copy, old_card, old_chain, refusal="independently current tip")
            verify(old_copy, next_card, actual_chain, refusal="verified pinned card fingerprint")
            verify(self.registry, old_card, actual_chain, refusal="not the verified chain's pinned record")
            self.assertEqual(self.kms.registry_digest(old_copy), before_digest)
            legacy = dict(old_record, sequence=1, supersedes="", tool=ok.TOOL)
            legacy_card = self.root / "pre-enrollment-card.json"
            self.kms.write_json(legacy_card, {"record": legacy,
                                "signature": self.signing_key.sign(ok.CARD_RECORD_DOMAIN + ok.canonical(legacy)).hex()})
            recovery = self.root / "legacy-rebuild"
            recovery.mkdir(mode=0o700)
            rebuild_legacy = ["card-record", "--sealed", sealed, "--out", out,
                              "--rebuild-from-disc", legacy_card, "--state-dir", recovery]
            old_outputs = set(Path(out).iterdir())
            self.offline_command([*rebuild_legacy, "--before-genesis"], shares=shares,
                                 refusal="rebuild needs the independent trusted --pin-dir")
            self.offline_command([*rebuild_legacy, "--before-genesis", "--pin-dir", self.pin_dir], shares=shares,
                                 refusal="sheet-only rebuild is refused after genesis")
            self.offline_command([*rebuild_legacy, "--pin-dir", self.pin_dir, "--chain", actual_chain,
                                  "--kms-dkek-registry", self.registry, *tools], shares=shares,
                                 refusal="not the one the chain pins")
            self.assertEqual(list(recovery.iterdir()), [])
            self.assertEqual(set(Path(out).iterdir()), old_outputs)

            with self.subTest("archived pre-enrollment signing state cannot select legacy open"):
                archive = self.root / "legacy-archive"
                archive.mkdir(mode=0o700)
                self.kms.write_json(archive / ok.SIGNING_STATE, {"schema": ok.SCHEMA_SIGNING_STATE, "root": self.root_key})
                ok.append_card_record_line(archive, legacy)
                legacy_manifest = dict(first, card_record={"sequence": legacy["sequence"], "digest": ok.card_record_digest(legacy)})
                legacy_chain = self.root / "legacy-archived-chain.json"
                self.kms.write_json(legacy_chain, [manifest_envelope(legacy_manifest)])
                archive_log = archive / ok.SIGNING_RECORD
                before_archive = archive_log.read_bytes()
                command = ["state-open", "--sealed", sealed, "--state-dir", archive, "--session", "0", "--chain", legacy_chain, *tools]
                self.offline_command(command, refusal="--pin-dir")
                self.offline_command([*command, "--pin-dir", self.pin_dir], refusal="independently current tip")
                guided = self.root / "guided-restored-state"
                env = dict(self.env, CEREMONY_STATE_DIR=str(guided), STATE_FROM=str(archive), STATE_SESSION="0",
                           STATE_COMPARE="", STATE_CHAIN=str(legacy_chain), STATE_TOOL_ROOT=tools[1], STATE_TOOL_DIGEST=tools[3],
                           STATE_KMS_PIN_DIR=str(self.pin_dir), STATE_KMS_REGISTRY=str(self.registry))
                result = subprocess.run(["bash", "-c", 'source "$1" >/dev/null 2>&1; trap - EXIT INT TERM; state_restore "$2"',
                                         "--", SCRIPTS / "ceremony.sh", sealed], env=env, stdin=subprocess.DEVNULL,
                                        capture_output=True, text=True, timeout=60, check=False)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("independently current tip", result.stderr)
                self.assertFalse(guided.exists())
                self.assertEqual(archive_log.read_bytes(), before_archive)

                with self.subTest("first publication pin verifies current evidence and pre-enrollment reopen"):
                    empty_registry = self.root / "legacy-empty-registry"
                    empty_registry.mkdir(mode=0o700)
                    first_pin = self.root / "first-post-genesis-pin"
                    first_pin.mkdir(mode=0o700)
                    init = ["kms-pin", "--pin-dir", first_pin, "--sealed", sealed, *tools, "init-post-genesis"]
                    current_head = json.loads((self.pin_dir / "current.json").read_bytes())
                    init_archive = [*init, "--chain", legacy_chain, "--card-record", legacy_card, "--registry", empty_registry,
                                    "--expect-tip"]
                    self.offline_command([*init_archive, f"{current_head['epoch']}:{current_head['digest']}"],
                                         refusal="independently supplied current tip")
                    self.assertEqual(list(first_pin.iterdir()), [])
                    legacy_digest = self.kms.offline.kms_registry_digest({})
                    manifest_digest = hashlib.sha256(json.dumps(legacy_manifest, ensure_ascii=True, sort_keys=True,
                                                               separators=(",", ":")).encode()).hexdigest()
                    with self.subTest("first post-genesis pin syncs its containing directory"):
                        kit = self.root / "post-genesis-kit"
                        pin_in_kit = kit / "fresh-pin"
                        pin_in_kit.mkdir(mode=0o700, parents=True)
                        command = [pin_in_kit if arg == first_pin else arg
                                   for arg in [*init_archive, f"1:{manifest_digest}"]]
                        real_sync = ok._fsync_dir

                        def refuse_kit_sync(path):
                            if Path(path).resolve() == kit:
                                raise OSError("publication containing directory sync interrupted")
                            real_sync(path)

                        with (patch.dict(os.environ, self.env), patch.object(ok, "_fsync_dir", side_effect=refuse_kit_sync),
                              redirect_stderr(io.StringIO()) as shown, redirect_stdout(io.StringIO()) as output):
                            self.assertEqual(ok.main(list(map(str, command))), 1)
                            self.assertIn("publication containing directory sync interrupted", shown.getvalue())
                            self.assertEqual(output.getvalue(), "")
                        self.assertEqual(list(pin_in_kit.iterdir()), [])
                        self.offline_command(command)
                        self.assertEqual(json.loads((pin_in_kit / "current.json").read_bytes())["digest"], manifest_digest)
                    with self.subTest("first pin retries an abandoned pointer scratch file only for the exact bundle"):
                        stopped = self.root / "stopped-first-pin"
                        stopped.mkdir(mode=0o700)
                        exact = [stopped if arg == first_pin else arg for arg in [*init_archive, f"1:{manifest_digest}"]]
                        real_replace = os.replace

                        def stop_before_replace(source, destination):
                            if Path(destination) == stopped / "current.json":
                                os._exit(79)
                            real_replace(source, destination)

                        child = os.fork()
                        if child == 0:
                            with patch.dict(os.environ, self.env), patch.object(os, "replace", side_effect=stop_before_replace):
                                os._exit(ok.main(list(map(str, exact))))
                        _, status = os.waitpid(child, 0)
                        self.assertEqual(os.waitstatus_to_exitcode(status), 79)
                        scratch, = [entry for entry in stopped.iterdir() if entry.is_file()]
                        self.assertFalse((stopped / "current.json").exists())
                        # The scratch file can contain incomplete bytes after an abrupt stop.
                        scratch.write_bytes(b"{")
                        unrelated = stopped / ".publish-operator-fixture"
                        unrelated.write_bytes(b"keep")
                        self.offline_command(exact, refusal="exact staged first pin")
                        self.assertTrue(unrelated.is_file() and scratch.is_file())
                        unrelated.unlink()
                        foreign = [stopped if arg == first_pin else arg for arg in init]
                        self.offline_command([*foreign, "--chain", actual_chain, "--card-record", next_card,
                                              "--registry", self.registry, "--expect-tip",
                                              f"{current_head['epoch']}:{current_head['digest']}"], refusal="exact staged first pin")
                        self.assertEqual(scratch.read_bytes(), b"{")
                        self.offline_command(exact)
                        self.assertFalse(scratch.exists())
                        self.assertEqual(json.loads((stopped / "current.json").read_bytes())["digest"], manifest_digest)
                    with self.subTest("first pin and same-tip adopt retry the final pointer sync"):
                        pointer = first_pin / "current.json"
                        real_sync = ok._fsync_dir

                        def run_with_pointer_sync(argv, *, refusal=None, fail_sync=False, expect_sync=True):
                            attempts = []

                            def sync(path):
                                if Path(path) == first_pin and pointer.is_file():
                                    attempts.append(path)
                                    if fail_sync:
                                        raise OSError("interrupted after replacing current.json")
                                real_sync(path)

                            with (patch.dict(os.environ, self.env), patch.object(ok, "_fsync_dir", side_effect=sync),
                                  redirect_stderr(io.StringIO()) as shown, redirect_stdout(io.StringIO())):
                                self.assertEqual(ok.main(list(map(str, argv))), int(refusal is not None), shown.getvalue())
                            if refusal:
                                self.assertIn(refusal, shown.getvalue())
                            self.assertEqual(bool(attempts), expect_sync)

                        fault = "interrupted after replacing current.json"
                        exact = [*init_archive, f"1:{manifest_digest}"]
                        adopt_same_tip = ["adopt" if arg == "init-post-genesis" else arg for arg in exact]
                        run_with_pointer_sync(exact, refusal=fault, fail_sync=True)
                        initial_pointer = pointer.read_bytes()
                        self.assertEqual(json.loads(initial_pointer)["digest"], manifest_digest)
                        run_with_pointer_sync(exact, refusal=fault, fail_sync=True)
                        run_with_pointer_sync(adopt_same_tip, refusal=fault, fail_sync=True)
                        opening = ["state-open", "--sealed", sealed, "--state-dir", archive, "--session", "0", "--chain",
                                   legacy_chain, "--pin-dir", first_pin, *tools]
                        run_with_pointer_sync(opening, refusal=fault, fail_sync=True)
                        self.assertEqual(archive_log.read_bytes(), before_archive)
                        different = [*init, "--chain", actual_chain, "--card-record", next_card, "--registry", self.registry,
                                     "--expect-tip", f"{current_head['epoch']}:{current_head['digest']}"]
                        run_with_pointer_sync(different, refusal="already established with different evidence", expect_sync=False)
                        run_with_pointer_sync(exact)
                        run_with_pointer_sync(adopt_same_tip)
                        self.assertEqual(pointer.read_bytes(), initial_pointer)
                    self.assertEqual(self.kms.registry_digest(empty_registry), legacy_digest)
                    new_state = self.root / "pre-enrollment-rebuild"
                    new_state.mkdir(mode=0o700)
                    legacy_output = self.root / "pre-enrollment-output"
                    legacy_output.mkdir(mode=0o700)
                    self.offline_command(["card-record", "--rebuild-from-disc", legacy_card, "--sealed", sealed,
                                          "--state-dir", new_state, "--out", legacy_output, "--pin-dir", first_pin,
                                          "--chain", legacy_chain, *tools], shares=shares,
                                         confirmation=(b"Type the new sequence", rb"superseded by (\d+),.*?\bdigest ([0-9a-f]{64})"))
                    restored_log = new_state / ok.SIGNING_RECORD
                    restored = restored_log.read_bytes()
                    opening = ["state-open", "--sealed", sealed, "--state-dir", new_state, "--session", "0", "--chain",
                               legacy_chain, "--pin-dir", first_pin, *tools]
                    self.offline_command([*opening, "--kms-dkek-registry", self.registry], refusal="verified pinned card fingerprint")
                    self.assertEqual(restored_log.read_bytes(), restored)
                    self.offline_command([*opening, "--kms-dkek-registry", empty_registry])
                    self.assertEqual(len(restored_log.read_bytes().splitlines()), len(restored.splitlines()) + 1)

        fork = self.root / "same-epoch-chain.json"
        self.kms.write_json(fork, [manifest_envelope(first), manifest_envelope(dict(candidate, issued_at="2026-10-04T10:00:00Z"))])
        verify(self.registry, next_card, fork, refusal="independently current tip")
        held.rename(interrupted)
        rebuild(stale_state, old_card, self.registry, chain=actual_chain, refusal="not the one the chain pins")
        self.assertTrue(interrupted.is_file())
        interrupted.unlink()

        rebuilt = self.root / "current-rebuild"
        rebuilt.mkdir(mode=0o700)
        rebuild(rebuilt, old_card, old_copy, refusal="sheet-only rebuild is refused after genesis")
        rebuild(rebuilt, next_card, self.registry, chain=actual_chain)
        open_command = ["state-open", "--sealed", sealed, "--state-dir", rebuilt, "--session", "0", "--pin-dir",
                        self.pin_dir, "--kms-dkek-registry", self.registry, *tools]
        self.offline_command(open_command, refusal="post-genesis KMS recovery needs --chain")
        self.offline_command([*open_command, "--chain", old_chain], refusal="independently current tip")
        restored_log = rebuilt / ok.SIGNING_RECORD
        before_open = restored_log.read_bytes()
        wrong_registry = [old_copy if item == self.registry else item for item in open_command]
        self.offline_command([*wrong_registry, "--chain", actual_chain], refusal="verified pinned card fingerprint")
        self.assertEqual(restored_log.read_bytes(), before_open)
        self.offline_command([*open_command, "--chain", actual_chain])

        # A failed or stalled admission leaves custody on the previous copies.
        # An authorized correction appends a new epoch to the committed chain.
        head_path = self.pin_dir / "current.json"
        head2 = json.loads(head_path.read_bytes())
        node = candidate["nodes"][0]["node_id"]
        earlier_state = self.root / "same-registry-earlier-log"
        shutil.copytree(self.state, earlier_state)

        node_capture = self.root / "test-node-admission.json"

        def admission_capture(epoch, digest, node_id=node, verdict="ADMITTED", serve_until=125_000, observed_sha=None):
            document = {"schema": "regalia.admission/v4", "node_id": node_id, "session_id": "ab" * 32,
                        "boot_id": "01234567-89ab-4cde-8012-3456789abcde", "epoch": epoch,
                        "manifest_digest": digest, "hsm_serials": "", "lease_issued_at": "2026-10-04T10:00:00Z",
                        "requested_boottime_ms": 95_000, "cluster_id": "cd" * 8, "state_epoch": 1,
                        "state_revision": 1, "session_key": "ef" * 32, "serve_until_boottime_ms": serve_until,
                        "mode": "single", "reason": ""}
            raw = json.dumps(document).encode() + b"\n"
            node_capture.write_bytes(raw)
            digest_on_node = observed_sha or hashlib.sha256(raw).hexdigest()
            return f"{verdict} {node_id} {epoch} {digest} {digest_on_node} 100000"

        def confirm_admission(epoch, digest, *, node_id=node, verdict="ADMITTED", serve_until=125_000,
                              observed_sha=None, refusal=None):
            typed = admission_capture(epoch, digest, node_id, verdict, serve_until, observed_sha).encode("ascii")
            return self.offline_command([*pin, "confirm-admission", "--node-admission", node_capture], refusal=refusal,
                                        confirmation=(b"Type ADMITTED", lambda _: typed))

        # The published tuple is available even while this node is unadmitted.
        tuple_only = f"ADMITTED {node} {head2['epoch']} {head2['digest']}".encode("ascii")
        self.offline_command([*pin, "confirm-admission"], refusal="--node-admission",
                             confirmation=(b"Type ADMITTED", lambda _: tuple_only))
        receipt2 = self.pin_dir / head2["bundle"] / "admission-readback.json"
        self.assertFalse(receipt2.exists())
        confirm_admission(head2["epoch"], head2["digest"], serve_until=0, refusal="node was not admitted")
        self.assertFalse(receipt2.exists())
        confirm_admission(head2["epoch"], head2["digest"], serve_until=100_000, refusal="node was not admitted")
        self.assertFalse(receipt2.exists())
        confirm_admission(head2["epoch"], head2["digest"], observed_sha="01" * 32, refusal="node admission file digest")
        self.assertFalse(receipt2.exists())
        confirm_admission(head2["epoch"], head2["digest"], verdict="REFUSED", refusal="readback must report ADMITTED")
        confirm_admission(1, first_digest, refusal="does not match the current epoch and digest")
        confirm_admission(head2["epoch"], "0" * 64, refusal="does not match the current epoch and digest")
        confirm_admission(head2["epoch"], head2["digest"], node_id="unknown-test-node", refusal="not a serving node")
        self.offline_command([*pin, *chain_command, f"1:{first_digest}"], refusal="cannot move the trusted chain tip backward")
        self.assertEqual(json.loads(head_path.read_bytes()), head2)
        verify(self.registry, next_card, actual_chain, refusal="node admission readback is required")
        self.assertEqual(self.kms.registry_digest(old_copy), before_digest)

        correction_out = self.root / "correction-output"
        correction_out.mkdir(mode=0o700)
        started = time.monotonic()
        self.offline_command([*pin, "intent"])
        sign_card(correction_out)
        correction_card = correction_out / f"card-record-{next_sequence + 1}.record.json"
        self.offline_command([*pin, "prepare", "--registry", self.registry, "--successor", correction_card])
        sign_membership(correction_out)
        self.offline_command([*pin, "verify-pending"])
        real_sync = ok._fsync_dir

        def refuse_new_pointer(path):
            if Path(path) == self.pin_dir and json.loads(head_path.read_bytes())["epoch"] > head2["epoch"]:
                raise OSError("published pointer parent sync interrupted")
            real_sync(path)

        def refuse_offline(argv, sync, message, *, answer=None):
            with (patch.dict(os.environ, self.env), patch.object(ok, "_fsync_dir", side_effect=sync),
                  patch.object(ok, "_tty_ask", return_value=answer) as asked, redirect_stderr(io.StringIO()) as shown,
                  redirect_stdout(io.StringIO()) as output):
                self.assertEqual(ok.main(list(map(str, argv))), 1)
                self.assertIn(message, shown.getvalue())
                self.assertEqual(output.getvalue(), "")
            return asked

        refuse_offline([*pin, "publish"], refuse_new_pointer, "published pointer parent sync interrupted")
        head3 = json.loads(head_path.read_bytes())
        self.assertEqual(head3["epoch"], head2["epoch"] + 1)
        correction = self.pin_dir / head3["bundle"]
        correction_chain = correction / "chain.json"
        chain2 = json.loads(actual_chain.read_bytes())
        chain3 = json.loads(correction_chain.read_bytes())
        self.assertEqual(chain3[:-1], chain2)
        self.assertEqual(chain3[-1]["manifest"]["prev_digest"], head2["digest"])
        receipt3 = correction / "admission-readback.json"
        with self.subTest("admission and custody verification require durable pointer and receipt parents"):
            typed = admission_capture(head3["epoch"], head3["digest"])
            confirm = [*pin, "confirm-admission", "--node-admission", node_capture]
            refused = refuse_offline(confirm, refuse_new_pointer, "published pointer parent sync interrupted", answer=typed)
            refused.assert_not_called()
            self.assertFalse(receipt3.exists())
            self.prepare("TESTC")
            before = self.snapshot()
            retire_args = ["reconcile", "--registry", self.registry, "--pin-dir", self.pin_dir,
                           "--state-dir", self.state, "--device", DEVICE_B, "--serial", "TESTC", "--reader", "0",
                           "--disposition", "retire", *tools]
            old_umask = os.umask(0o077)
            try:
                with (patch.dict(os.environ, self.env_for("TESTC", TEST_CARD_CONTACT=str(self.contacts))),
                      patch.object(ok, "_fsync_dir", side_effect=refuse_new_pointer), redirect_stderr(io.StringIO()) as shown):
                    self.assertEqual(self.kms.main(list(map(str, retire_args))), 1)
                    self.assertIn("unavailable input, storage or card tool", shown.getvalue())
            finally:
                os.umask(old_umask)
            self.assertEqual(self.snapshot(), before)
            self.assertFalse(self.contacts.exists())

            def refuse_receipt_parent(path):
                if Path(path) == correction and receipt3.is_file():
                    raise OSError("admission receipt parent sync interrupted")
                real_sync(path)

            refuse_offline(confirm, refuse_receipt_parent, "admission receipt parent sync interrupted", answer=typed)
            receipt = receipt3.read_bytes()
            verify_args = ["verify-registry", "--registry", self.registry, "--pin-dir", self.pin_dir,
                           "--card-record", correction_card, "--root-key", self.root_key, "--chain", correction_chain, *tools]
            old_umask = os.umask(0o077)
            try:
                for sync in (refuse_new_pointer, refuse_receipt_parent):
                    with (patch.dict(os.environ, self.env), patch.object(ok, "_fsync_dir", side_effect=sync),
                          redirect_stderr(io.StringIO()) as shown, redirect_stdout(io.StringIO()) as output):
                        self.assertEqual(self.kms.main(list(map(str, verify_args))), 1)
                        self.assertIn("unavailable input, storage or card tool", shown.getvalue())
                        self.assertEqual(output.getvalue(), "")
                    self.assertEqual(receipt3.read_bytes(), receipt)
            finally:
                os.umask(old_umask)
            verify(self.registry, correction_card, correction_chain)
            self.offline_command([*pin, "publish"])
        self.kms.write_json(receipt3, {"node_id": node, "epoch": head3["epoch"], "manifest_digest": head3["digest"]}, replace=True)
        verify(self.registry, correction_card, correction_chain, refusal="live node admission file digest")
        confirm_admission(head3["epoch"], head3["digest"])
        self.assertEqual(json.loads(receipt3.read_bytes())["admission_sha256"], hashlib.sha256(node_capture.read_bytes()).hexdigest())
        verify(self.registry, correction_card, correction_chain)
        new_copy = self.root / "first-replaced-custody-copy"
        shutil.copytree(correction / "registry", new_copy)
        verify(new_copy, correction_card, correction_chain)
        preserved_copy = self.root / "preserved-old-custody"
        old_copy.rename(preserved_copy)
        new_copy.rename(old_copy)
        print(f"KMS post-genesis finalization rehearsal: {time.monotonic() - started:.3f}s (synthetic admission readback)",
              flush=True)
        verify(preserved_copy, correction_card, correction_chain, refusal="verified pinned card fingerprint")
        with self.subTest("pending custody with a valid reservation refuses a superseded pin before card contact"):
            self.offline_command([*pin, "intent"])
            head = json.loads(head_path.read_bytes())
            self.assertEqual(head["target"], self.kms.registry_digest(self.registry))
            self.prepare("TESTC")
            reservation = self.registry / f"{DEVICE_B}.mint.json"
            self.assertEqual(self.kms.read_json(reservation), reserved_record)
            options = ["--reader", "0", "--serial", "TESTC", "--disposition", "retire"]
            with patch.object(self, "state", earlier_state):
                before = self.snapshot()
                self.ceremony("reconcile", DEVICE_B, options, token="TESTC", chain_tools=tools, TEST_CARD_CONTACT=str(self.contacts),
                              refusal="live signing state does not match the current pinned card record")
                self.assertEqual(self.snapshot(), before)
            self.assertFalse(self.contacts.exists())
            self.assertEqual(json.loads(head_path.read_bytes()), head)
            output = self.ceremony("reconcile", DEVICE_B, options, token="TESTC", chain_tools=tools,
                                   TEST_CARD_CONTACT=str(self.contacts))
            self.assertIn("one pending share", output)
            self.assertEqual(self.contacts.read_text().splitlines(), ["pcsc"])
            self.assertFalse(reservation.exists())
            retired = self.registry / f'{DEVICE_B}.{reserved_record["domain"][:16]}.retired.json'
            self.assertEqual(self.kms.read_json(retired), reserved_record)


if __name__ == "__main__":
    unittest.main(verbosity=2)
