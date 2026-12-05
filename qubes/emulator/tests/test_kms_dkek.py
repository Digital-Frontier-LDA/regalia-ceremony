#!/usr/bin/env python3
"""Exercise the KMS DKEK ceremony with throwaway SmartCard-HSM model tokens."""

import os as _hermetic_os  # keep real cards unreachable even when the suite runs directly

_hermetic_os.environ.setdefault("PCSCLITE_CSOCK_NAME", "/nonexistent/regalia-no-pcscd.comm")
_hermetic_os.environ["PATH"] = _hermetic_os.path.join(
    _hermetic_os.path.dirname(_hermetic_os.path.abspath(__file__)), "..", "bin") + _hermetic_os.pathsep + _hermetic_os.environ["PATH"]

import hashlib
import importlib.machinery
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

EMU = Path(__file__).resolve().parents[1]
SCRIPTS = EMU.parent / "scripts"
MODEL = EMU / "bin" / "sc-hsm-tool"
DEVICE_A = "a" * 32
DEVICE_B = "b" * 32


class KmsDkek(unittest.TestCase):
    def setUp(self):
        ram = tempfile.TemporaryDirectory(dir="/dev/shm")
        self.addCleanup(ram.cleanup)
        self.root = Path(ram.name)
        self.registry = self.root / "registry"
        self.work = self.root / "work"
        self.bin = self.root / "bin"
        self.media = [self.root / str(index) for index in range(6)]
        for directory in [self.registry, self.work, self.bin, *self.media]:
            directory.mkdir(mode=0o700)
        self.env = dict(os.environ, CEREMONY_SIMULATE="1", CEREMONY_ALLOW_SWAP="1",
                        CEREMONY_THRESHOLD="4", CEREMONY_SHARES="6", EMU_SCHSM_OPENSC_PBE="1",
                        EMU_SCHSM_REAL="0", EMU_SCHSM_PWD_LEADING_BYTE="nonzero",
                        CEREMONY_SCRIPTS=str(SCRIPTS), TEST_HSM_MODEL=str(MODEL),
                        PATH=f"{self.bin}:{os.environ['PATH']}")
        self.script("pkcs15-tool", 'printf "Serial number : %s\\n" "$TEST_TOKEN"\n')
        self.script("sc-hsm-tool", """
export EMU_SCHSM_STATE="${TEST_DEVICE_STATE:-$EMU_SCHSM_STATE}"
if [ "${3:-}" = --create-dkek-share ]; then
    if [ -n "${TEST_REPLAY:-}" ]; then
        cp -- "$TEST_REPLAY/blob" "$4" && cat -- "$TEST_REPLAY/capture"
        exit $?
    fi
    if [ -n "${TEST_CAPTURE:-}" ]; then
        "$TEST_HSM_MODEL" "$@" > "$TEST_CAPTURE/capture" || exit $?
        cp -- "$4" "$TEST_CAPTURE/blob" && cat -- "$TEST_CAPTURE/capture"
        exit $?
    fi
fi
exec "$TEST_HSM_MODEL" "$@"
""")

    def script(self, name, content):
        path = self.bin / name
        path.write_text("#!/usr/bin/env bash\n" + content)
        path.chmod(0o700)

    def env_for(self, token, **extra):
        return dict(self.env, TEST_TOKEN=token, EMU_SCHSM_STATE=str(self.root / token), **extra)

    def prepare(self, token):
        subprocess.run([MODEL, "--initialize", "--dkek-shares", "1"], env=self.env_for(token),
                       check=True, stdout=subprocess.DEVNULL, timeout=10)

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

    def mint(self, device, token, **kwargs):
        return self.ceremony("mint", device, ["--work", self.work, "--reader", "0", "--serial", token],
                             token=token, **kwargs)

    def restore(self, paths, **kwargs):
        args = ["--reader", "0", "--serial", "TESTR", "--retired-serial", "TESTA"]
        for path in paths:
            args.extend(["--share", path])
        return self.ceremony("restore", DEVICE_A, args, token="TESTR", **kwargs)

    def test_device_domains_and_recovery(self):
        for token in ("TESTA", "TESTB", "TESTR"):
            self.prepare(token)
        capture = self.root / "capture"
        capture.mkdir(mode=0o700)
        self.mint(DEVICE_A, "TESTA", TEST_CAPTURE=str(capture))
        active_a = self.root / "TESTA" / "dkek.active"
        self.assertTrue(active_a.is_file())
        self.mint(DEVICE_A, "TESTB", refusal="device ID already has a domain")
        self.mint(DEVICE_B, "TESTB", TEST_REPLAY=str(capture), refusal="shared DKEK share set")

        # Generate a different encrypted blob and share set over the same TEST DKEK.
        duplicate = self.root / "duplicate"
        duplicate.mkdir(mode=0o700)
        sys.dont_write_bytecode = True
        with patch.dict(os.environ, self.env):
            model = importlib.machinery.SourceFileLoader("schsm_model", str(MODEL)).load_module()
            random_bytes = model.secrets.token_bytes

            def repeat_domain(size):
                return active_a.read_bytes() if size == 32 else random_bytes(size)

            with patch.object(model.secrets, "token_bytes", repeat_domain), \
                    (duplicate / "capture").open("w") as stream, redirect_stdout(stream):
                model._create_password_shares(duplicate / "blob", 4, 6)
        self.mint(DEVICE_B, "TESTB", TEST_REPLAY=str(duplicate), refusal="shared DKEK domain")
        self.assertFalse((self.root / "TESTB" / "dkek.active").exists())
        self.assertFalse((self.registry / f"{DEVICE_B}.json").exists())

        self.mint(DEVICE_B, "TESTB")
        domain_a = json.loads((self.registry / f"{DEVICE_A}.json").read_bytes())["domain"]
        domain_b = json.loads((self.registry / f"{DEVICE_B}.json").read_bytes())["domain"]
        self.assertNotEqual(domain_a, domain_b)
        self.assertEqual(hashlib.sha256(active_a.read_bytes()).hexdigest(), domain_a)

        args = ["--work", self.work]
        for path in self.media:
            args.extend(["--media", path])
        for device in (DEVICE_A, DEVICE_B):
            output = self.ceremony("backup", device, args)
            self.assertIn("every k-share quorum reconstructs and k-1 does not", output)
            self.assertFalse((self.work / f"{device}.json").exists())
            for path in self.media:
                self.assertEqual((path / f"{device}.dkek-share").stat().st_mode & 0o777, 0o600)
        share_a = [path / f"{DEVICE_A}.dkek-share" for path in self.media]
        share_b = [path / f"{DEVICE_B}.dkek-share" for path in self.media]
        self.restore(share_b[:4], refusal="foreign device or share set")
        self.restore(share_a[:3], refusal="exactly 4 distinct shares")
        self.restore([share_a[0], *share_a[:3]], refusal="duplicate DKEK password share")

        # Refuse a token carrying a domain even when its serial is new to this registry.
        old = json.loads((self.registry / f"{DEVICE_A}.json").read_bytes())
        self.ceremony("mint", "c" * 32, ["--work", self.work, "--reader", "0", "--serial", "TESTNEW"],
                      token="TESTNEW", refusal="target already holds a DKEK domain",
                      TEST_DEVICE_STATE=str(active_a.parent))
        self.assertEqual(json.loads((self.registry / f"{DEVICE_A}.json").read_bytes()), old)
        self.assertFalse((self.root / "TESTR" / "dkek.active").exists())

        original = active_a.read_bytes()
        active_a.unlink()  # model the retired token being out of service before replacement
        self.restore(share_a[2:])
        restored = self.root / "TESTR" / "dkek.active"
        self.assertTrue(restored.is_file())
        self.assertTrue(restored.read_bytes() == original, "replacement domain differs")
        self.restore(share_a[2:], refusal="current retired token")


if __name__ == "__main__":
    unittest.main(verbosity=2)
