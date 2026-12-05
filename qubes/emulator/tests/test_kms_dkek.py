#!/usr/bin/env python3
"""KMS DKEK lifecycle and isolated refusal guards with synthetic SmartCard-HSM material."""

import os as _hermetic_os

_hermetic_os.environ.setdefault("PCSCLITE_CSOCK_NAME", "/nonexistent/regalia-no-pcscd.comm")
_hermetic_os.environ["PATH"] = _hermetic_os.path.join(
    _hermetic_os.path.dirname(_hermetic_os.path.abspath(__file__)), "..", "bin") + _hermetic_os.pathsep + _hermetic_os.environ["PATH"]

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch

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
        self.work = self.root / "work"
        self.bin = self.root / "bin"
        self.media = [self.root / str(index) for index in range(6)]
        self.calls = self.root / "calls"
        for directory in [self.registry, self.work, self.bin, *self.media]:
            directory.mkdir(mode=0o700)
        self.env = dict(os.environ, CEREMONY_SIMULATE="1", CEREMONY_ALLOW_SWAP="1",
                        CEREMONY_THRESHOLD="4", CEREMONY_SHARES="6", EMU_SCHSM_OPENSC_PBE="1",
                        EMU_SCHSM_REAL="0", EMU_SCHSM_PWD_LEADING_BYTE="nonzero",
                        TEST_HSM_MODEL=str(MODEL), TEST_CALLS=str(self.calls), PATH=f"{self.bin}:{os.environ['PATH']}")
        self.script("pkcs15-tool", 'printf "Serial number : %s\\n" "$TEST_TOKEN"\n')
        self.script("sc-hsm-tool", """
case "${3:-}" in
    --create-dkek-share)
        printf 'create\\n' >> "$TEST_CALLS"
        if [ -n "${TEST_REPLAY:-}" ]; then
            cp -- "$TEST_REPLAY/blob" "$4" && cat -- "$TEST_REPLAY/capture"
            exit $?
        fi
        ;;
    --import-dkek-share)
        printf 'import\\n' >> "$TEST_CALLS"
        if [ "${TEST_IMPORT:-}" = before ]; then exit 1; fi
        if [ "${TEST_IMPORT:-}" = after ]; then "$TEST_HSM_MODEL" "$@"; exit 1; fi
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

    def ceremony(self, step, device, args, token="TESTA", refusal=None, **extra):
        result = subprocess.run([SCRIPTS / "ceremony.sh", "kms-dkek", step, "--registry", self.registry,
                                 "--device", device, *args], env=self.env_for(token, **extra),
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

    def record(self, *, device=DEVICE_A, token="TESTA", replacement=None):
        prime, blob, domain = (PRIME, self.blob, DKEK) if device == DEVICE_A else (
            0xE28C4E2A93CCA877, self.other_blob, OTHER_DKEK)
        return {"schema": self.kms.REGISTRY_SCHEMA, "device": device, "prime": f"{prime:016x}",
                "threshold": 4, "shares": 6, "blob": blob.hex(),
                "domain": hashlib.sha256(domain).hexdigest(), "token": self.kms.serial_digest(token),
                "replacement": self.kms.serial_digest(replacement) if replacement else None, "retired": []}

    def setup_record(self, **kwargs):
        record = self.record(**kwargs)
        self.kms.write_json(self.registry / f'{record["device"]}.json', record)
        return record

    def share_files(self, record, shares=None):
        paths = []
        for index, share in enumerate(shares or fixture_shares()):
            path = self.root / f"share-{index}"
            self.kms.write_json(path, self.kms.share_document(record, share))
            paths.append(path)
        return paths

    def replay(self, blob, *, prime=PRIME, secret=PASSWORD):
        directory = self.root / "replay"
        directory.mkdir(mode=0o700)
        (directory / "blob").write_bytes(blob)
        (directory / "capture").write_text("".join(
            f"Prime : {prime:x}\nShare ID : {index}\nShare value : {value:016x}\n"
            for index, value in fixture_shares(secret=secret, prime=prime)))
        return str(directory)

    def snapshot(self):
        # Digests give mutation evidence without putting the fixture bytes in an assertion log.
        paths = [self.registry, self.work, *self.media, *(self.root / token for token in TEST_TOKENS)]
        result = {str(path.relative_to(self.root)): hashlib.sha256(path.read_bytes()).hexdigest()
                  for directory in paths for path in directory.rglob("*") if path.is_file()}
        if self.calls.exists():
            result["calls"] = self.calls.read_text()
        return result

    def backup_args(self):
        return Namespace(work=self.work, registry=self.registry, device=DEVICE_A, media=self.media)

    def stage(self, record):
        path = self.kms.staged_shares(self.backup_args(), record)
        self.kms.write_json(path, [self.kms.share_document(record, share) for share in fixture_shares()])
        return path

    def fake_volumes(self):
        # Only the filesystem identity lookup is stubbed. All file writes, modes,
        # fsyncs and readback use the real temporary directories.
        return patch.object(self.kms, "volume_id", side_effect=range(-1, -7, -1))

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
        self.assertFalse(any(self.work.iterdir()))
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
        before = self.snapshot()
        with patch.object(self.kms, "volume_id", return_value=-1), self.assertRaises(self.kms.offline.Refused):
            self.kms.backup(self.backup_args(), record)
        self.assertEqual(self.snapshot(), before)

    def test_shared_actual_staging_volume_rejected(self):
        record = self.setup_record()
        self.stage(record)
        before = self.snapshot()
        with self.assertRaises(self.kms.offline.Refused):
            self.kms.backup(self.backup_args(), record)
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

    def test_restore_outer_count_stops_before_reading_media(self):
        record = self.setup_record()
        before = self.snapshot()
        args = Namespace(serial="TESTB", retired_serial="TESTA", share=[None] * 3)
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
        replay = self.replay(self.blob)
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
        self.mint(resume=True)
        self.assertEqual(self.calls.read_text().splitlines(), ["create", "import"])
        self.assertFalse((self.registry / f"{DEVICE_A}.mint.json").exists())
        self.assertTrue((self.registry / f"{DEVICE_A}.json").exists())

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

    def test_reconcile_retired_or_unavailable_target(self):
        for disposition in ("retire", "quarantine"):
            with (
                self.subTest(disposition=disposition),
                tempfile.TemporaryDirectory(dir=self.root) as scratch,
                patch.object(self, "registry", Path(scratch)),
            ):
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
