#!/usr/bin/env python3
"""offline-keys.py generate (regalia-ceremony#111, ADR-0002 D28): the four offline keys, the sealed file, the SLIP-39
share set of their master secret (k rebuild it, k-1 do not), the break-glass copy, and the record the new root signs.
Uses the real shamir-mnemonic and cryptography; age when installed (the emulator job installs age 1.3.2)."""
import os as _hermetic_os  # no real card, even run by hand (#104): no pcscd, the emulator stand-ins first
_hermetic_os.environ.setdefault("PCSCLITE_CSOCK_NAME", "/nonexistent/regalia-no-pcscd.comm")
_hermetic_os.environ["PATH"] = _hermetic_os.path.join(_hermetic_os.path.dirname(_hermetic_os.path.abspath(__file__)), "..", "bin") + _hermetic_os.pathsep + _hermetic_os.environ.get("PATH", "")
import base64
import hashlib
import importlib.machinery
import importlib.util
import itertools
import json
import os
import argparse
import re
import shutil
import subprocess
import datetime
import tempfile
import unittest
import unittest.mock

_deps_spec = importlib.util.spec_from_file_location(        # a missing dependency fails under REQUIRE_EMULATOR_DEPS=1 (#173)
    "emulator_deps", os.path.join(os.path.dirname(os.path.abspath(__file__)), "emulator_deps.py"))
deps = importlib.util.module_from_spec(_deps_spec)
_deps_spec.loader.exec_module(deps)

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "..", "scripts", "offline-keys.py")
_loader = importlib.machinery.SourceFileLoader("offline_keys", SCRIPT)
_spec = importlib.util.spec_from_loader("offline_keys", _loader)
ok = importlib.util.module_from_spec(_spec)
_loader.exec_module(ok)
HAVE_AGE = shutil.which("age") is not None and shutil.which("age-keygen") is not None


FAKE_PQ_RECIPIENT = "age1pq1" + "q" * 60
FAKE_PQ_IDENTITY = "AGE-SECRET-KEY-PQ-1" + "Q" * 60


def fake_age(argv, input=None, capture_output=True, **kw):
    """age stood in for where it is not installed: an 'age file' that is the input XORed with a constant, so the
    no-plaintext check has something real to look at; age-keygen makes a fixed post-quantum-shaped identity."""
    if argv[0] == "age-keygen":
        return subprocess.CompletedProcess(argv, 0, ("# created: now\n# public key: %s\n%s\n" % (FAKE_PQ_RECIPIENT, FAKE_PQ_IDENTITY)).encode(), b"")
    if "-d" in argv:
        body = input[len(b"age-encryption.org/v1\n"):]
        return subprocess.CompletedProcess(argv, 0, bytes(b ^ 0x5A for b in body), b"")
    sealed = b"age-encryption.org/v1\n" + bytes(b ^ 0x5A for b in input)
    if "-o" not in argv:
        return subprocess.CompletedProcess(argv, 0, sealed, b"")
    with open(argv[argv.index("-o") + 1], "wb") as f:
        f.write(sealed)
    return subprocess.CompletedProcess(argv, 0, b"", b"")


class Case(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        patcher = unittest.mock.patch.dict(os.environ, {"CEREMONY_ALLOW_NONTMPFS": "1", "CEREMONY_ALLOW_SWAP": "1"})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.out = os.path.join(self.d, "out")
        os.mkdir(self.out)
        self.identity = os.path.join(self.d, "bg.key")
        self.recipient = os.path.join(self.d, "bg.recipient")
        if HAVE_AGE:
            if subprocess.run(["age-keygen", "-pq", "-o", self.identity], capture_output=True).returncode != 0:
                subprocess.run(["age-keygen", "-o", self.identity], check=True, capture_output=True)
                patcher = unittest.mock.patch.dict(os.environ, {"CEREMONY_ALLOW_CLASSICAL_BREAKGLASS": "1", "CEREMONY_SIMULATE": "1"})   # age before 1.3
                patcher.start()
                self.addCleanup(patcher.stop)
            with open(self.recipient, "w") as f:
                f.write(subprocess.run(["age-keygen", "-y", self.identity], check=True, capture_output=True, text=True).stdout)
        else:
            with open(self.recipient, "w") as f:
                f.write("age1testrecipient0000000000000000000000000000000000000000000\n")

    def generate(self, k=4, n=6, **kw):
        run = subprocess.run if HAVE_AGE else fake_age
        return ok.generate(k, n, self.out, self.recipient, run=run, **kw)

    def path(self, name):
        return os.path.join(self.out, name)

    def shares(self):
        with open(self.path("offline-shares.txt")) as f:
            return f.read().split("\n")[:-1]

    def forms(self, lines, partial=False):
        import io
        return ok.verify_forms(self.path("offline-keys.sealed.json"), self.path("offline-shares.txt"), io.StringIO("\n".join(lines) + "\n"), partial)


class Generate(Case):
    def test_four_keys_sealed_split_backed_up_and_recorded(self):
        record = self.generate()
        for name in ok.FILES:
            self.assertTrue(os.path.exists(self.path(name)), name)
        self.assertEqual(oct(os.stat(self.path("offline-shares.txt")).st_mode & 0o777), "0o600")
        self.assertEqual(sorted(record["publics"]), ["anchor-policy", "ownerauth-recovery", "pcr-initrd", "pcr-system", "root", "secure-boot"])
        self.assertEqual({p["alg"] for n, p in record["publics"].items() if n not in ("root", "anchor-policy", "ownerauth-recovery")}, {"rsa-2048"})
        # the owner authorizations' recovery identity (regalia-kms#242): an age recipient, published; post-quantum
        self.assertEqual(record["publics"]["ownerauth-recovery"]["alg"], "age-pq")
        self.assertTrue(record["publics"]["ownerauth-recovery"]["recipient"].startswith(("age1pq1", "age1")))
        # K_A (regalia-kms#361): ECDSA P-256, its public key typed as the v4 manifest types one, and the sealed one
        from cryptography.hazmat.primitives import serialization
        self.assertEqual(record["publics"]["anchor-policy"]["alg"], "ecdsa-p256")
        entry = record["anchor_policy_entry"]
        self.assertEqual((entry["alg"], len(entry["key"]), entry["key"][:2]), ("ecdsa-p256", 130, "04"))
        spki = serialization.load_der_public_key(base64.b64decode(record["publics"]["anchor-policy"]["spki"]))
        self.assertEqual(spki.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex(), entry["key"])
        self.assertEqual(record["root_entry"]["alg"], "ed25519")
        self.assertEqual(record["root_fingerprint"], hashlib.sha256(bytes.fromhex(record["root_entry"]["key"])).hexdigest(),
                         "the fingerprint regalia-kms#360's --genesis and enrol check take")
        self.assertEqual(len(record["root_entry"]["key"]), 64)
        with open(self.path("offline-keys.sealed.json"), "rb") as f:
            sealed = json.loads(f.read())
        with open(self.path("offline-keys.sealed.json"), "rb") as f:
            self.assertEqual(record["files"]["offline-keys.sealed.json"], hashlib.sha256(f.read()).hexdigest())
        # the sealed file is public: nothing of a private key in it, the publics in the clear
        self.assertNotIn("pkcs8", json.dumps(sealed))
        self.assertEqual(sealed["publics"], record["publics"])
        # the record verifies under the root entry it names
        with open(self.path("offline-keys.record.json"), "rb") as f:
            self.assertEqual(ok.verify_record(json.loads(f.read()), ok.sealed_root(self.path("offline-keys.sealed.json")), ok.SCHEMA_RECORD)["master_id"], sealed["master_id"])

    def test_k_shares_open_the_sealed_file_and_k_minus_1_do_not(self):
        from shamir_mnemonic import combine_mnemonics
        self.generate(k=3, n=5)
        shares = self.shares()
        self.assertEqual(len(shares), 5)
        with open(self.path("offline-keys.sealed.json"), "rb") as f:
            sealed = json.loads(f.read())
        for subset in itertools.combinations(shares, 3):
            bundle = ok.unseal(combine_mnemonics(list(subset)), sealed)
            self.assertEqual(sorted(bundle["keys"]), ["anchor-policy", "ownerauth-recovery", "pcr-initrd", "pcr-system", "root", "secure-boot"])
        with self.assertRaises(Exception):
            combine_mnemonics(shares[:2])
        # every key in the bundle is the one the header names
        from cryptography.hazmat.primitives import serialization
        bundle = ok.unseal(combine_mnemonics(shares[:3]), sealed)
        for name, entry in bundle["keys"].items():
            if "identity" in entry:                 # the recovery identity opens what is sealed to its published recipient
                run = subprocess.run if HAVE_AGE else fake_age
                self.assertTrue(ok.age_round_trip(entry["identity"], sealed["publics"][name]["recipient"], run), name)
                continue
            key = serialization.load_der_private_key(base64.b64decode(entry["pkcs8"]), None)
            spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            self.assertEqual(base64.b64encode(spki).decode(), sealed["publics"][name]["spki"], name)

    def test_another_set_or_an_altered_file_is_refused(self):
        from shamir_mnemonic import combine_mnemonics
        self.generate(k=2, n=3)
        with open(self.path("offline-keys.sealed.json"), "rb") as f:
            sealed = json.loads(f.read())
        with self.assertRaisesRegex(ok.Refused, "another master secret"):
            ok.unseal(b"\x07" * 32, sealed)
        master = combine_mnemonics(self.shares()[:2])
        altered = dict(sealed, publics=dict(sealed["publics"], root=sealed["publics"]["pcr-initrd"]))
        with self.assertRaisesRegex(ok.Refused, "does not open"):
            ok.unseal(master, altered)

    @deps.needs(HAVE_AGE, "age is not installed here (the emulator job installs it)")
    def test_the_break_glass_key_opens_the_backup_and_nothing_is_in_the_clear(self):
        from shamir_mnemonic import combine_mnemonics
        self.generate(k=2, n=3)
        plain = subprocess.run(["age", "-d", "-i", self.identity, self.path("offline-keys.breakglass.age")], check=True, capture_output=True).stdout
        bundle = json.loads(plain)
        with open(self.path("offline-keys.sealed.json"), "rb") as f:
            sealed = json.loads(f.read())
        self.assertEqual(bundle, ok.unseal(combine_mnemonics(self.shares()[:2]), sealed), "the backup and the Shamir set hold the same keys")
        with open(self.path("offline-keys.breakglass.age"), "rb") as f:
            raw = f.read()
        for entry in bundle["keys"].values():
            self.assertNotIn((entry.get("identity") or entry["pkcs8"]).encode(), raw)

    def test_a_backup_that_holds_a_key_in_the_clear_is_refused(self):
        def leaky(argv, input=None, capture_output=True, **kw):
            if "-o" not in argv:                         # the recovery identity's making and proof: as usual
                return (subprocess.run if HAVE_AGE else fake_age)(argv, input=input, capture_output=capture_output, **kw)
            with open(argv[argv.index("-o") + 1], "wb") as f:
                f.write(b"age-encryption.org/v1\n" + input)
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        with self.assertRaisesRegex(ok.Refused, "holds a key in the clear"):
            ok.generate(2, 3, self.out, self.recipient, run=leaky)
        self.assertEqual(os.listdir(self.out), [], "nothing is left: no share, no sealed file, no record")

    def test_a_record_altered_or_signed_by_another_key_is_refused(self):
        self.generate(k=2, n=3)
        with open(self.path("offline-keys.record.json"), "rb") as f:
            document = json.loads(f.read())
        changed = json.loads(json.dumps(document))
        changed["record"]["threshold"] = 1
        with self.assertRaisesRegex(ok.Refused, "does not verify"):
            ok.verify_record(changed, ok.sealed_root(self.path("offline-keys.sealed.json")), ok.SCHEMA_RECORD)
        other = json.loads(json.dumps(document))
        other["record"]["root_entry"]["key"] = "00" * 32
        with self.assertRaises(ok.Refused):
            ok.verify_record(other, ok.sealed_root(self.path("offline-keys.sealed.json")), ok.SCHEMA_RECORD)

    def test_no_signing_domain_is_a_prefix_of_another(self):
        """d9's amendment on #111, widened by regalia-avz: a signature under one domain can never be read under another.
        Each is one NUL-terminated name, none begins another, and the retired one is none of them."""
        domains = {"record": ok.RECORD_DOMAIN, "ownerauth": ok.OWNERAUTH_DOMAIN, "card": ok.CARD_RECORD_DOMAIN,
                   "rebuild": ok.REBUILD_DOMAIN, "membership": ok.MEMBERSHIP_DOMAIN, "verify-entry": ok.VERIFY_ENTRY_DOMAIN,
                   "retired": ok.RETIRED_RECORD_DOMAIN}
        for name, domain in domains.items():
            self.assertTrue(domain.endswith(b"\0"), name)
            self.assertNotIn(b"\0", domain[:-1], name)
            for other, theirs in domains.items():
                if other != name:
                    self.assertFalse(theirs.startswith(domain), "%s begins %s" % (other, name))
        self.assertEqual(ok.RECORD_DOMAINS, {ok.SCHEMA_RECORD: ok.RECORD_DOMAIN, ok.SCHEMA_OWNERAUTH: ok.OWNERAUTH_DOMAIN})
        self.assertEqual(ok.RECORD_DOMAIN, ("%s\0" % ok.SCHEMA_RECORD).encode())
        self.assertEqual(ok.OWNERAUTH_DOMAIN, ("%s\0" % ok.SCHEMA_OWNERAUTH).encode())
        self.assertEqual(ok.CARD_RECORD_DOMAIN, ("%s\0" % ok.SCHEMA_CARDS).encode())

    def test_a_record_verifies_only_as_its_callers_kind_under_that_kinds_domain(self):
        """regalia-avz: verify_record takes the domain of the kind its CALLER names. A record verifies only as that kind,
        signed under that kind's domain: never under another kind's, the card record's, the rebuild's or the retired
        one, and a record claiming another kind is refused even signed under the kind it claims."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        private = ed25519.Ed25519PrivateKey.generate()
        root = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        every = (ok.RECORD_DOMAIN, ok.OWNERAUTH_DOMAIN, ok.CARD_RECORD_DOMAIN, ok.REBUILD_DOMAIN, ok.MEMBERSHIP_DOMAIN,
                 ok.RETIRED_RECORD_DOMAIN)

        def document(schema, domain):
            record = {"schema": schema, "root_entry": {"alg": "ed25519", "key": root}}
            return {"record": record, "signature": private.sign(domain + ok.canonical(record)).hex()}

        for kind, own in ok.RECORD_DOMAINS.items():
            self.assertEqual(ok.verify_record(document(kind, own), root, kind)["schema"], kind)
            self.assertEqual(ok.verify_any_record(document(kind, own), root)["schema"], kind)
            for domain in every:
                if domain != own:
                    with self.assertRaisesRegex(ok.Refused, "does not verify", msg=(kind, domain)):
                        ok.verify_record(document(kind, domain), root, kind)
                    with self.assertRaises(ok.Refused, msg=(kind, domain)):
                        ok.verify_any_record(document(kind, domain), root)
            for claimed, theirs in ok.RECORD_DOMAINS.items():
                if claimed != kind:
                    with self.assertRaisesRegex(ok.Refused, "schema must be %s" % kind, msg=(kind, claimed)):
                        ok.verify_record(document(claimed, theirs), root, kind)
        for kind in (ok.SCHEMA_CARDS, "regalia-ceremony-record/v1", None):
            with self.assertRaisesRegex(ok.Refused, "verified as one kind"):
                ok.verify_record(document(ok.SCHEMA_RECORD, ok.RECORD_DOMAIN), root, kind)

    def test_a_record_is_written_only_under_its_own_kinds_domain(self):
        """regalia-avz: write_record refuses a domain that is not the record's own kind's, so no writer can sign a
        record under another kind's domain, the card record's or the retired one."""
        from cryptography.hazmat.primitives.asymmetric import ed25519
        private = ed25519.Ed25519PrivateKey.generate()
        for kind, own in ok.RECORD_DOMAINS.items():
            for domain in (ok.RECORD_DOMAIN, ok.OWNERAUTH_DOMAIN, ok.CARD_RECORD_DOMAIN, ok.RETIRED_RECORD_DOMAIN):
                if domain != own:
                    with self.assertRaisesRegex(ok.Refused, "its own kind's domain"):
                        ok.write_record(self.d, "x", private, {"schema": kind}, domain)
            self.assertFalse(os.path.exists(os.path.join(self.d, "x.record.json")))

    def test_refusals_before_anything_is_generated(self):
        for k, n in ((1, 3), (4, 3), (2, 17)):
            with self.assertRaisesRegex(ok.Refused, "2 <= k <= n <= 16"):
                self.generate(k=k, n=n)
        with open(self.path("offline-shares.txt"), "w") as f:
            f.write("left over")
        with self.assertRaisesRegex(ok.Refused, "already exists"):
            self.generate()
        os.unlink(self.path("offline-shares.txt"))
        with unittest.mock.patch.dict(os.environ, {"CEREMONY_ALLOW_NONTMPFS": "0"}), unittest.mock.patch.object(ok, "fs_type", lambda p: "ext4"):
            with self.assertRaisesRegex(ok.Refused, "on ext4, not a RAM file system"):
                self.generate()
        with unittest.mock.patch.dict(os.environ, {"CEREMONY_ALLOW_SWAP": "0"}), unittest.mock.patch.object(ok, "swap_in_use", lambda: ["/dev/zram0"]):
            with self.assertRaisesRegex(ok.Refused, "swap is on"):
                self.generate()
        with open(self.recipient, "w") as f:
            f.write("age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n")
        with unittest.mock.patch.dict(os.environ, {"CEREMONY_ALLOW_CLASSICAL_BREAKGLASS": "0"}):
            with self.assertRaisesRegex(ok.Refused, "holds a classical age recipient: the break-glass key is post-quantum"):
                self.generate()
        with unittest.mock.patch.dict(os.environ, {"CEREMONY_ALLOW_CLASSICAL_BREAKGLASS": "1", "CEREMONY_SIMULATE": ""}):
            with self.assertRaisesRegex(ok.Refused, "CEREMONY_ALLOW_CLASSICAL_BREAKGLASS is set outside a simulation"):
                self.generate()
        with open(self.recipient, "w") as f:
            f.write("not a recipient\n")
        with self.assertRaisesRegex(ok.Refused, "does not hold an age recipient"):
            self.generate()
        self.assertEqual(os.listdir(self.out), [])

    def test_shares_rebuild_and_a_wrong_threshold_is_caught(self):
        """The split's own verification: a set whose k-1 shares rebuild the secret is refused."""
        master = bytearray(b"\x11" * 32)
        mnemonics, identifier = ok.split(master, 3, 4)
        self.assertEqual(len(mnemonics), 4)
        self.assertIsInstance(identifier, int)
        import shamir_mnemonic
        real = shamir_mnemonic.combine_mnemonics
        with unittest.mock.patch.object(shamir_mnemonic, "combine_mnemonics", lambda m, *a: bytes(master)):
            with self.assertRaisesRegex(ok.Refused, "2 shares rebuilt the master secret"):
                ok.split(master, 3, 4)
        self.assertIs(shamir_mnemonic.combine_mnemonics, real)

    def test_every_form_typed_back_is_checked_and_then_the_shares_are_shredded(self):
        """regalia-kms-d9 on #114: the copies the holders keep are proven while the shares still exist."""
        self.generate(k=2, n=3)
        shares = self.shares()
        checked, missing = self.forms(["  " + s.upper().replace(" ", "   ") + " " for s in reversed(shares)])
        self.assertEqual((checked, missing), ([0, 1, 2], []), "case and spacing as a person types them")
        self.assertFalse(os.path.exists(self.path("offline-shares.txt")), "the shares file is shredded once every form is proven")

    def test_a_form_copied_wrong_or_of_another_set_or_missing_is_refused(self):
        from shamir_mnemonic import generate_mnemonics
        self.generate(k=2, n=3)
        shares = self.shares()
        words = shares[1].split()
        slipped = " ".join(words[:5] + [words[6]] + words[6:])                  # a word copied twice, one dropped
        with self.assertRaisesRegex(ok.Refused, "not a valid SLIP-39 share"):
            self.forms([shares[0], slipped, shares[2]])
        foreign = generate_mnemonics(1, [(2, 3)], b"\x05" * 32)[0][0]
        with self.assertRaisesRegex(ok.Refused, "belongs to another set"):
            self.forms([shares[0], foreign, shares[2]])
        with self.assertRaisesRegex(ok.Refused, "forms 3 were not typed back"):
            self.forms(shares[:2])
        with self.assertRaisesRegex(ok.Refused, "typed back twice"):
            self.forms([shares[0], shares[0], shares[1]])
        self.assertTrue(os.path.exists(self.path("offline-shares.txt")), "nothing is shredded after a refusal")
        # a VALID share of another split that happens to carry this set's 15-bit identifier: its checksum and its
        # identifier pass; only the comparison with the share actually made catches it
        from shamir_mnemonic import shamir
        with open(self.path("offline-keys.record.json")) as f:
            record = json.load(f)["record"]
        ems = shamir.EncryptedMasterSecret.from_master_secret(b"\x05" * 32, b"", record["slip39_identifier"], True, 1)
        twin = shamir.split_ems(1, [(2, 3)], ems)[0][1].mnemonic()
        with self.assertRaisesRegex(ok.Refused, "form 2 typed back is not the share made for it"):
            self.forms([shares[0], twin, shares[2]])
        checked, missing = self.forms(shares[:2], partial=True)
        self.assertEqual((checked, missing), ([0, 1], [2]))

    def test_each_key_signs_for_the_public_key_published(self):
        """regalia-kms-d9 on #114: an operation proof per key, before sealing."""
        record = self.generate(k=2, n=3)
        self.assertEqual(record["operation_proof"], {n: "verified" for n, _ in ok.KEYS})
        with open(self.path("offline-keys.sealed.json"), "rb") as f:
            self.assertEqual(json.loads(f.read())["slip39_identifier"], record["slip39_identifier"])
        real = ok.publics
        def swapped(keys):
            out = real(keys)
            out["pcr-system"] = out["pcr-initrd"]
            return out
        shutil.rmtree(self.out)
        os.mkdir(self.out)
        with unittest.mock.patch.object(ok, "publics", swapped):
            with self.assertRaisesRegex(ok.Refused, "key pcr-system does not sign for the public key that would be published"):
                self.generate(k=2, n=3)
        self.assertEqual(os.listdir(self.out), [])
        # K_A, ECDSA P-256: its header names another P-256 key, and the proof refuses it
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        other = base64.b64encode(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()

        def swapped_ka(keys):
            out = real(keys)
            out["anchor-policy"] = dict(out["anchor-policy"], spki=other)
            return out
        with unittest.mock.patch.object(ok, "publics", swapped_ka):
            with self.assertRaisesRegex(ok.Refused, "key anchor-policy does not sign for the public key that would be published"):
                self.generate(k=2, n=3)
        self.assertEqual(os.listdir(self.out), [])

    def test_a_share_typed_at_a_terminal_is_not_echoed(self):
        """The end-to-end run on #111 found the shares echoed: read from a terminal, echo is off for the read."""
        import pty
        import select
        import termios
        import threading
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        stream = os.fdopen(slave, "r")
        self.addCleanup(stream.close)
        secret = "furl lily academic agency angry elder"

        def type_it():
            import time
            time.sleep(0.3)
            os.write(master, (secret + "\n").encode() + b"\x04")
        threading.Thread(target=type_it, daemon=True).start()
        got = ok.read_hidden(stream, "shares")
        self.assertEqual(got.strip(), secret)
        echoed = b""
        while select.select([master], [], [], 0.2)[0]:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            echoed += chunk
        self.assertNotIn(b"furl", echoed, "the share was echoed to the terminal")
        self.assertTrue(termios.tcgetattr(slave)[3] & termios.ECHO, "echo is restored after the read")

    def test_the_cli_takes_no_secret_on_argv(self):
        with open(SCRIPT) as f:
            text = f.read()
        for flag in ("--master", "--share", "--mnemonic", "--passphrase", "--secret", "--private-key"):
            self.assertNotIn('"%s"' % flag, text, "a secret-bearing option on the command line")


class Sign(Case):
    """A signing session: exactly k shares of THIS set on standard input; the keys handed only to regalia-kms's
    `manifest sign` (the root) or `uki.py sign` (the three boot keys), each as a sealed memfd; the session recorded first
    and signed by the root. The two tools are stood in for by a tree of their own that checks what it was given."""

    FAKE_TOOL = r'''
import fcntl, hashlib, os, sys
args = sys.argv[1:]
assert args[0] in ("sign", "approve-first", "approve", "approve-increment"), args
def val(flag):
    return args[args.index(flag) + 1]
assert os.environ.get("PATH") == "/usr/bin:/bin" and set(os.environ) <= {"PATH", "LC_ALL", "LC_CTYPE"}, sorted(os.environ)
lines = ["session " + val("--offline-session")] + ["%s %s" % (f, val(f)) for f in ("--root-key", "--state-dir") if f in args]
for flag in [a for a in args if a.endswith("key-fd")]:
    fd = int(val(flag))
    assert os.readlink("/proc/self/fd/%d" % fd).startswith("/memfd:"), "not a memfd"
    assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) & fcntl.F_SEAL_WRITE, "not sealed"
    data = b""
    while True:
        chunk = os.read(fd, 4096)
        if not chunk:
            break
        data += chunk
    assert data.startswith(b"-----BEGIN PRIVATE KEY-----"), data[:30]
    lines.append("%s %s" % (flag, hashlib.sha256(data).hexdigest()))
    if "leak" in args:
        with open(os.path.join(os.path.dirname(val("--out")), "kept.pem"), "wb") as f:
            f.write(data)
    if "leak-elsewhere" in args:
        with open(os.path.join(val("--elsewhere"), "k"), "wb") as f:
            f.write(data)
    if "touch-tree" in args:
        with open(os.path.join("deploy", "baremetal", "kept.py"), "w") as f:
            f.write("x = 1\n")
print("tool stdout")
print("tool stderr", file=sys.stderr)
if "exit3" in args:
    sys.exit(3)
if "nooutput" not in args:
    with open(val("--out"), "w") as f:
        f.write("\n".join(lines) + "\n")
'''

    def setUp(self):
        super().setUp()
        self.record = self.generate(k=3, n=5)
        self.all = self.shares()
        self.sealed = self.path("offline-keys.sealed.json")
        self.session_dir = os.path.join(self.d, "session")
        os.mkdir(self.session_dir)
        self.tree = os.path.join(self.d, "regalia-kms")
        os.makedirs(os.path.join(self.tree, "deploy", "baremetal"))
        open(os.path.join(self.tree, "deploy", "__init__.py"), "w").close()
        open(os.path.join(self.tree, "deploy", "baremetal", "__init__.py"), "w").close()
        for module in ("manifest", "uki", "anchorpolicy"):
            with open(os.path.join(self.tree, "deploy", "baremetal", module + ".py"), "w") as f:
                f.write(self.FAKE_TOOL)
        self.digest = ok.tree_digest(self.tree)
        self.state = self.state_dir(ok.root_entry_of(json.load(open(self.sealed))))
        import sys
        patcher = unittest.mock.patch.object(ok, "PYTHON", sys.executable)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.elsewhere = os.path.join(self.d, "elsewhere")          # stands in for /tmp and /dev/shm
        os.mkdir(self.elsewhere)
        patcher = unittest.mock.patch.object(ok, "SCAN_DIRS", (self.elsewhere,))
        patcher.start()
        self.addCleanup(patcher.stop)

    def state_dir(self, root):
        """A 0700 signing state directory whose marker names `root`."""
        d = tempfile.mkdtemp(dir=self.d)
        os.chmod(d, 0o700)
        with open(os.path.join(d, ok.SIGNING_STATE), "w") as f:
            json.dump({"schema": ok.SCHEMA_SIGNING_STATE, "root": root}, f)
        os.chmod(os.path.join(d, ok.SIGNING_STATE), 0o600)
        return d

    def command(self, tool, *extra, out=None, subcommand="sign"):
        import sys
        out = out or os.path.join(self.session_dir, "%s.out" % tool)
        if tool == "manifest":
            flags = ["--signer", "root", "--key-fd", "{keyfd:root}", "--root-key", "{root}", "--state-dir", "{state}"]
        elif tool == "anchorpolicy":
            flags = ["--key-fd", "{keyfd:anchor-policy}", "--root-key", "{root}", "--state-dir", "{state}"]
        else:
            flags = ["--initrd-key-fd", "{keyfd:pcr-initrd}", "--system-key-fd", "{keyfd:pcr-system}", "--secure-boot-key-fd", "{keyfd:secure-boot}"]
        return [sys.executable, "-Es", "-m", "deploy.baremetal." + tool, subcommand] + flags + ["--offline-session", "{session}", "--out", out] + list(extra)

    def sign(self, command, shares=None, outputs=None, digest=None, who="Owner", state="default"):
        import io
        self.sinks = {"stdout": io.BytesIO(), "stderr": io.BytesIO()}
        outs = outputs if outputs is not None else [command[command.index("--out") + 1]]
        return ok.sign(self.sealed, who, self.session_dir, io.StringIO("\n".join(shares or self.all[1:4]) + "\n"), command,
                       self.tree, digest or self.digest, outs, sinks=self.sinks, state_dir=self.state if state == "default" else state)

    def pem(self, name):
        from shamir_mnemonic import combine_mnemonics
        from cryptography.hazmat.primitives import serialization
        with open(self.sealed, "rb") as f:
            bundle = ok.unseal(combine_mnemonics(self.all[:3]), json.loads(f.read()))
        key = serialization.load_der_private_key(base64.b64decode(bundle["keys"][name]["pkcs8"]), None)
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

    def records(self):
        found = sorted(n for n in os.listdir(self.session_dir) if n.startswith("session-"))
        out = []
        for name in found:
            with open(os.path.join(self.session_dir, name)) as f:
                out.append(ok.verify_record(json.load(f), ok.sealed_root(self.path("offline-keys.sealed.json")), ok.SCHEMA_RECORD))
        return out

    def test_the_root_goes_only_to_manifest_sign_as_a_sealed_memfd_and_the_session_is_recorded(self):
        session, record_path = self.sign(self.command("manifest"))
        with open(os.path.join(self.session_dir, "manifest.out")) as f:
            lines = f.read().split()
        self.assertEqual(lines[:2], ["session", session["session"]], "the tool was told the session's id")
        root_hex = ok.root_entry_of(json.load(open(self.sealed)))
        self.assertEqual(lines[2:], ["--root-key", root_hex, "--state-dir", os.path.abspath(self.state),
                                     "--key-fd", hashlib.sha256(self.pem("root")).hexdigest()],
                         "{root} is this set's root, {state} the directory its marker binds; it read the root, PEM, to EOF")
        [verified] = self.records()
        self.assertEqual((verified["event"], verified["tool"], verified["keys"], verified["who"], verified["exit"], verified["share_indices"]),
                         ("sign", "manifest", ["root"], "Owner", 0, [2, 3, 4]))
        self.assertEqual(verified["root_entry"], self.record["root_entry"])
        self.assertEqual(verified["tool_digest"], self.digest)
        self.assertEqual(verified["stdout_sha256"], hashlib.sha256(b"tool stdout\n").hexdigest())
        self.assertEqual(self.sinks["stdout"].getvalue(), b"tool stdout\n", "the operator sees the tool's output")
        with open(os.path.join(self.session_dir, "manifest.out"), "rb") as f:
            self.assertEqual(list(verified["outputs"].values()), [hashlib.sha256(f.read()).hexdigest()])
        self.assertEqual(verified["key_material_found"], [])

    def test_k_a_goes_only_to_its_signer_one_entry_per_subcommand(self):
        """regalia-kms#361 C2 (#464): K_A alone, to anchorpolicy approve-first, approve or approve-increment, each its own
        entry (the record names which); {root} and {state} filled as for manifest; no other key, no other subcommand."""
        root_hex = ok.root_entry_of(json.load(open(self.sealed)))
        for subcommand, tool in (("approve-first", "anchor-first"), ("approve", "anchor-approve"), ("approve-increment", "anchor-increment")):
            out = os.path.join(self.session_dir, "%s.out" % subcommand)
            session, path = self.sign(self.command("anchorpolicy", subcommand=subcommand, out=out))
            with open(out) as f:
                self.assertEqual(f.read().split()[2:], ["--root-key", root_hex, "--state-dir", os.path.abspath(self.state),
                                                       "--key-fd", hashlib.sha256(self.pem("anchor-policy")).hexdigest()])
            with open(path) as f:
                recorded = ok.verify_record(json.load(f), ok.sealed_root(self.path("offline-keys.sealed.json")), ok.SCHEMA_RECORD)
            self.assertEqual((recorded["tool"], recorded["keys"]), (tool, ["anchor-policy"]))
        for reason, command in (
                ("--exec runs only", self.command("anchorpolicy", subcommand="sign")),
                ("not entitled to: {keyfd:root}", self.command("anchorpolicy", "{keyfd:root}", subcommand="approve")),
                ("must carry --root-key {root}", [root_hex if a == "{root}" else a for a in self.command("anchorpolicy", subcommand="approve")]),
                ("must carry --state-dir {state}", [a for a in self.command("anchorpolicy", subcommand="approve-first") if a not in ("--state-dir", "{state}")])):
            with self.subTest(reason=reason), self.assertRaisesRegex(ok.Refused, re.escape(reason)):
                self.sign(command, shares=["not a share"], outputs=[])

    def test_the_state_directory_is_the_sealed_roots_checked_before_a_share_is_read(self):
        """{state} is sign's own --state-dir, and only once its marker names THIS sealed set's root (1e, d9 on #361)."""
        command = self.command("manifest")
        loose = self.state_dir(ok.root_entry_of(json.load(open(self.sealed))))
        os.chmod(loose, 0o755)
        for state, reason in ((None, "give --state-dir"),
                              (self.state_dir("ab" * 32), "names another root than this sealed set's"),
                              (loose, "must be a directory of this user's, mode 0700"),
                              (tempfile.mkdtemp(dir=self.d), "has no regalia-signing-state.json")):
            if state and reason.startswith("has no"):
                os.chmod(state, 0o700)
            with self.subTest(reason=reason), self.assertRaisesRegex(ok.Refused, re.escape(reason)):
                self.sign(command, shares=["not a share"], state=state)       # refused before the shares are read
        self.assertEqual(self.records(), [])

    def test_the_three_boot_keys_go_together_to_uki_sign(self):
        self.sign(self.command("uki"))
        with open(os.path.join(self.session_dir, "uki.out")) as f:
            lines = f.read().splitlines()
        self.assertEqual(lines[1:], ["--initrd-key-fd %s" % hashlib.sha256(self.pem("pcr-initrd")).hexdigest(),
                                     "--system-key-fd %s" % hashlib.sha256(self.pem("pcr-system")).hexdigest(),
                                     "--secure-boot-key-fd %s" % hashlib.sha256(self.pem("secure-boot")).hexdigest()])
        self.assertEqual(self.records()[0]["keys"], ["pcr-initrd", "pcr-system", "secure-boot"])

    def test_any_other_command_or_entitlement_is_refused_before_a_share_is_read(self):
        import sys
        manifest = self.command("manifest")
        cases = [
            ("--exec runs only", ["/bin/sh", "-c", "cat /proc/self/fd/3"]),
            ("--exec runs only", [sys.executable, "-c", "pass", "-m", "deploy.baremetal.manifest", "sign"]),
            ("must carry --offline-session", [a for a in manifest if a not in ("--offline-session", "{session}")]),
            ("must carry --signer root", [("pcr-system" if a == "root" else a) for a in manifest]),
            ("must carry --root-key {root}", [("ab" * 32 if a == "{root}" else a) for a in manifest]),       # never typed
            ("must carry --state-dir {state}", [("/tmp/s" if a == "{state}" else a) for a in manifest]),
            ("not entitled to: {keyfd:root}", self.command("uki", "--extra", "{keyfd:root}")),
            ("not entitled to: {keyfd:pcr-initrd}", manifest + ["{keyfd:pcr-initrd}"]),
            # argparse's abbreviations and `=` form, the last occurrence winning (51 on regalia-kms#464)
            ("carries --sig, a prefix of --signer that argparse could take for it", manifest + ["--sig", "pcr-system"]),
            ("carries --key-f, a prefix of --key-fd that argparse could take for it", manifest + ["--key-f", "0"]),
            ("gives --key-fd with '='", manifest + ["--key-fd=0"]),
            ("gives --offline-session with '='", manifest + ["--offline-session=" + "0" * 32]),
            ("carries --offline, a prefix of --offline-session", manifest + ["--offline", "x"]),
            ("carries --system-key-f, a prefix of --system-key-fd", self.command("uki") + ["--system-key-f", "0"]),
            ("must not carry a bare --", manifest + ["--"]),
            # short options, which allow_abbrev does not touch (d9 on #136): a fabricated -s alias in each form, and -h
            ("carries -s, a short option", manifest + ["-s", "pcr-system"]),
            ("carries -spcr-system, a short option", manifest + ["-spcr-system"]),
            ("carries -h, a short option", manifest + ["-h"]),
        ]
        for reason, command in cases:
            with self.assertRaisesRegex(ok.Refused, re.escape(reason)):
                self.sign(command, shares=["not a share"], outputs=[])
        with self.assertRaisesRegex(ok.Refused, "not the tree the image's evidence names"):
            self.sign(manifest, shares=["not a share"], digest="00" * 32)
        open(os.path.join(self.session_dir, "manifest.out"), "w").close()
        with self.assertRaisesRegex(ok.Refused, "already exists"):
            self.sign(manifest, shares=["not a share"])
        self.assertEqual(self.records(), [])

    def test_the_genesis_form_of_manifest_sign_is_allowed(self):
        """regalia-kms#360: `manifest sign --genesis` (epoch 1, no chain) takes the root the same way."""
        import sys
        genesis = [sys.executable, "-Es", "-m", "deploy.baremetal.manifest", "sign", "--genesis", "--root-key", "{root}",
                   "--proposal", "p.json", "--signer", "root", "--key-fd", "{keyfd:root}", "--offline-session", "{session}",
                   "--state-dir", "{state}", "--out", "e1.json", "--chain-out", "c.json"]
        self.assertEqual(ok.check_command(genesis), ("manifest", ("root",)))

    def test_a_tools_own_options_of_a_prefix_name_are_allowed(self):
        """uki.py sign requires --initrd (the image's input) and has --system-key etc. (file keys): argparse matches each
        exactly, so the abbreviation guard lets them through; a prefix that is not one of them is still refused."""
        uki = self.command("uki")
        self.assertEqual(ok.check_command(uki + ["--initrd", "initrd.img", "--system-key", "k.pem"])[0], "uki")
        with self.assertRaisesRegex(ok.Refused, "carries --initrd-key-f, a prefix of --initrd-key-fd"):
            ok.check_command(uki + ["--initrd-key-f", "0"])

    def test_the_tree_digest_covers_every_file_under_deploy_and_refuses_links(self):
        with open(os.path.join(self.tree, "deploy", "baremetal", "regalia.service"), "w") as f:
            f.write("[Service]\n")
        self.assertNotEqual(ok.tree_digest(self.tree), self.digest, "a unit file is part of the pinned tree")
        os.symlink("/etc/passwd", os.path.join(self.tree, "deploy", "baremetal", "link"))
        with self.assertRaisesRegex(ok.Refused, "is a link"):
            ok.tree_digest(self.tree)

    def test_wrong_counts_duplicates_and_another_set_are_refused_before_anything_opens(self):
        from shamir_mnemonic import generate_mnemonics
        command = self.command("manifest")
        for shares, reason in ((self.all[:2], "2 shares given; this set needs exactly 3"), (self.all[:4], "4 shares given"),
                               ([self.all[0], self.all[0], self.all[1]], "a share was given twice"),
                               (generate_mnemonics(1, [(3, 5)], b"\x09" * 32)[0][:3], "not of the set this file was sealed under")):
            with self.assertRaisesRegex(ok.Refused, reason):
                self.sign(command, shares=shares)
        self.assertEqual(self.records(), [])
        self.assertFalse(os.path.exists(os.path.join(self.session_dir, "manifest.out")), "the tool never ran")

    def test_the_command_line_runs_a_session(self):
        """coderabbitai on #115: the CLI, not only the function. --exec's REMAINDER once overwrote the subcommand's name."""
        import contextlib
        import io
        command = self.command("manifest")
        argv = ["sign", "--sealed", self.sealed, "--who", "Owner", "--out", self.session_dir, "--tool-root", self.tree,
                "--tool-digest", self.digest, "--output", command[command.index("--out") + 1], "--state-dir", self.state, "--exec"] + command
        import types
        stdout = io.StringIO()
        fake_sys = types.SimpleNamespace(stdin=io.StringIO("\n".join(self.all[1:4]) + "\n"),
                                         stdout=types.SimpleNamespace(buffer=io.BytesIO()), stderr=io.StringIO())
        fake_sys.stderr.buffer = io.BytesIO()
        with unittest.mock.patch.object(ok, "sys", fake_sys), contextlib.redirect_stdout(stdout):
            self.assertEqual(ok.main(argv), 0, fake_sys.stderr.getvalue())
        self.assertIn("SIGNED by manifest with root (shares 2,3,4)", stdout.getvalue())
        self.assertEqual(len(self.records()), 1)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(ok.main(["tree-digest", "--root", self.tree]), 0)
        self.assertEqual(out.getvalue().strip(), self.digest)

    def test_a_failing_command_is_recorded_then_refused(self):
        with self.assertRaisesRegex(ok.Refused, "the command exited 3: the session is recorded"):
            self.sign(self.command("manifest", "exit3"))
        [record] = self.records()
        self.assertEqual(record["exit"], 3)

    def test_a_key_left_in_the_ram_directory_is_found_recorded_and_refused(self):
        with self.assertRaisesRegex(ok.Refused, "KEY MATERIAL LEFT IN .* kept.pem"):
            self.sign(self.command("uki", "leak"))
        self.assertEqual(self.records()[0]["key_material_found"], ["kept.pem"])

    def test_a_key_left_in_tmp_or_dev_shm_is_found_too(self):
        """regalia-kms-d9 on #115: the scan covers where else a tool could write, not only the session directory."""
        with self.assertRaisesRegex(ok.Refused, "KEY MATERIAL LEFT"):
            self.sign(self.command("manifest", "leak-elsewhere", "--elsewhere", self.elsewhere))
        self.assertEqual(self.records()[0]["key_material_found"], [os.path.join(self.elsewhere, "k")])

    def test_a_tree_the_command_changed_is_recorded_and_refused(self):
        with self.assertRaisesRegex(ok.Refused, "the regalia-kms tree changed while the command ran"):
            self.sign(self.command("manifest", "touch-tree"))
        record = self.records()[0]
        self.assertNotEqual(record["tool_digest_after"], record["tool_digest"])

    def test_an_output_the_command_did_not_write_is_recorded_and_refused(self):
        with self.assertRaisesRegex(ok.Refused, "the command did not write"):
            self.sign(self.command("manifest", "nooutput"))
        self.assertEqual(list(self.records()[0]["outputs"].values()), [None])

    def test_a_session_needs_a_ram_directory_and_a_name(self):
        with unittest.mock.patch.dict(os.environ, {"CEREMONY_ALLOW_NONTMPFS": "0"}), unittest.mock.patch.object(ok, "fs_type", lambda p: "ext4"):
            with self.assertRaisesRegex(ok.Refused, "not a RAM file system"):
                self.sign(self.command("manifest"))
        with self.assertRaisesRegex(ok.Refused, "--who names the person signing"):
            self.sign(self.command("manifest"), who="")

    def test_verify_forms_records_what_it_checked_signed_by_the_root(self):
        """regalia-kms-d9 on #114: with --partial, the unchecked forms are in the evidence, not only on the screen."""
        self.forms(self.all[:4], partial=True)
        records = [n for n in os.listdir(self.out) if n.startswith("forms-verified-")]
        self.assertEqual(len(records), 1)
        with open(self.path(records[0])) as f:
            record = ok.verify_record(json.load(f), ok.sealed_root(self.path("offline-keys.sealed.json")), ok.SCHEMA_RECORD)
        self.assertEqual((record["event"], record["checked"], record["not_checked"]), ("forms-verified", [1, 2, 3, 4], [5]))
        self.assertEqual(record["root_entry"], self.record["root_entry"])

HAVE_GPG = shutil.which("gpg") is not None and shutil.which("gpgconf") is not None
HAVE_SOPS = shutil.which("sops") is not None


def _load_cards_vectors():
    loader = importlib.machinery.SourceFileLoader("card_vectors", os.path.join(HERE, "vectors", "card-ceremony-record", "make.py"))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader("card_vectors", loader))
    loader.exec_module(module)
    return module


@deps.needs(HAVE_AGE and HAVE_GPG and HAVE_SOPS, "age, gpg or sops is not installed here (the emulator job has all three)")
class OwnerAuth(Case):
    """regalia-kms#242's owner authorizations, in the format #242's reader takes (agreed with regalia-kms-95): per node,
    64 hex and a newline, with gpg to the two OWNER cards' OpenPGP decryption subkeys (D30.7, the card record's
    ownerauth_recipients) and, as the recovery copy, a binary SOPS file to the D28 set's recovery identity; a check value,
    a record the root signs, and each card's proof that it opens them. Two GnuPG homes, each holding one software key
    (Ed25519 primary, cv25519 encryption subkey), stand in for the cards."""

    def setUp(self):
        super().setUp()
        self.record = self.generate(k=2, n=3)
        self.all = self.shares()
        self.sealed = self.path("offline-keys.sealed.json")
        self.oa = os.path.join(self.d, "ownerauth")
        os.mkdir(self.oa)
        self.homes = []
        exported = b""
        for i in range(2):
            home = tempfile.mkdtemp(prefix="g%d" % i)            # short: the agent's socket path has a length limit
            os.chmod(home, 0o700)
            self.addCleanup(shutil.rmtree, home, True)
            self.addCleanup(subprocess.run, ["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True)
            gpg = ["gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
            subprocess.run(gpg + ["--quick-gen-key", "Developer card %d <dev%d@example.invalid>" % (i, i), "ed25519", "sign", "never"],
                           check=True, capture_output=True)
            fpr = subprocess.run(["gpg", "--homedir", home, "--with-colons", "--list-keys"], check=True, capture_output=True,
                                 text=True).stdout.split("fpr:::::::::")[1].split(":")[0]
            subprocess.run(gpg + ["--quick-add-key", fpr, "cv25519", "encr", "never"], check=True, capture_output=True)
            exported += subprocess.run(["gpg", "--homedir", home, "--export", fpr], check=True, capture_output=True).stdout
            self.homes.append(home)
        self.yk = os.path.join(self.d, "owner-cards.gpg")
        with open(self.yk, "wb") as f:
            f.write(exported)
        self.state = os.path.join(self.d, "state")
        os.mkdir(self.state, 0o700)
        self.card_record = self.signed_card_record([self.fprs_of(h) for h in self.homes])

    @staticmethod
    def fprs_of(home):
        listing = subprocess.run(["gpg", "--homedir", home, "--with-colons", "--list-keys"], check=True, capture_output=True, text=True).stdout
        return [line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr")][:2]       # primary, subkey

    @staticmethod
    def subkey_of(home):
        return OwnerAuth.fprs_of(home)[1]

    def signed_card_record(self, cards, name="card-record.json"):
        """A full card record (the shared vectors' valid record) naming `cards` [(primary, subkey)] as the owner cards,
        signed by THIS set's root and logged as the next in the state directory (created with its marker if new)."""
        cards_vectors = _load_cards_vectors()
        sealed = json.load(open(self.sealed))
        master = ok.combine(self.all[:2], sealed)[0]
        root = ok._private_key(ok.unseal(master, sealed)["keys"]["root"])
        record = cards_vectors.valid_record()
        for i, (primary, subkey) in enumerate(cards):
            record["ownerauth_recipients"][i].update(primary=primary, subkey=subkey)
        entry = {"alg": "ed25519", "key": ok.root_entry_of(sealed)}
        marker = os.path.join(self.state, ok.SIGNING_STATE)
        lines = ok.card_lines_of(ok.read_signing_state(self.state, entry["key"]), entry["key"]) if os.path.exists(marker) else []
        record.update(root_entry=entry, root_fingerprint=ok.root_fingerprint(entry), sequence=len(lines) + 1,
                      supersedes=lines[-1]["digest"] if lines else "")
        ok.card_record_check(record)
        if not lines:
            with open(marker, "w") as f:
                json.dump({"schema": ok.SCHEMA_SIGNING_STATE, "root": entry["key"]}, f)
            os.chmod(marker, 0o600)
        ok.append_card_record_line(self.state, record)
        path = os.path.join(self.d, name)
        with open(path, "w") as f:
            json.dump({"record": record, "signature": root.sign(ok.CARD_RECORD_DOMAIN + ok.canonical(record)).hex()}, f)
        return path

    def run_oa(self, nodes=("a", "b", "c"), shares=None, run=subprocess.run, yk=None):
        import io
        return ok.ownerauth(self.sealed, list(nodes), yk or self.yk, self.card_record, self.state, self.oa,
                            io.StringIO("\n".join(shares or self.all[:2]) + "\n"), run=run)

    def summary(self, rec, shares=None):
        import io
        return ok.ownerauth_summary(rec, self.oa, self.sealed, io.StringIO("\n".join(shares or self.all[1:3]) + "\n"))

    @staticmethod
    def card(serial, inner=None):
        """`run` as gpg sees ONE card with this serial (`--card-status`); everything else as `inner` (the real run)."""
        inner = inner or subprocess.run

        def run(argv, *a, **k):
            if "--card-status" in argv:
                return subprocess.CompletedProcess(argv, 0, ("Reader ...........: Yubico YubiKey\nSerial number ....: %s\n" % serial).encode(), b"")
            return inner(argv, *a, **k)
        return run

    def gpg_decrypt(self, path, home):
        return subprocess.run(["gpg", "--homedir", home, "--batch", "--decrypt", path], check=True, capture_output=True).stdout

    def sops_decrypt(self, path):
        """The recovery copy, opened as a recovery would: the identity from k shares into a 0600 file, then sops."""
        import io
        key = os.path.join(self.d, "recovery.key")
        if not os.path.exists(key):
            ok.open_recovery_identity(self.sealed, key, io.StringIO("\n".join(self.all[1:3]) + "\n"))
        return subprocess.run(["sops", "decrypt", "--input-type", "binary", "--output-type", "binary", path], check=True, capture_output=True,
                              env=dict(os.environ, SOPS_AGE_KEY_FILE=key)).stdout

    def test_each_node_gets_a_value_any_yubikey_or_break_glass_opens_and_the_record_checks_it(self):
        import hmac
        record = self.run_oa()
        with open(os.path.join(self.oa, "ownerauth.record.json")) as f:
            verified = ok.verify_record(json.load(f), ok.sealed_root(self.path("offline-keys.sealed.json")), ok.SCHEMA_OWNERAUTH)
        self.assertEqual(verified["schema"], "regalia.ownerauth-record/v1")
        self.assertEqual(verified["root_entry"], self.record["root_entry"], "signed by the ceremony's root")
        self.assertEqual(len(record["yk_recipients"]), 2)
        self.assertFalse(os.path.exists(os.path.join(self.oa, ".gnupg-ownerauth")), "the throwaway GnuPG home is gone")
        values = set()
        for node in ("a", "b", "c"):
            yk = os.path.join(self.oa, "ownerauth-%s.yk.gpg" % node)
            bg = os.path.join(self.oa, "ownerauth-%s.bg.sops" % node)
            plains = {self.gpg_decrypt(yk, home) for home in self.homes} | {self.sops_decrypt(bg)}
            self.assertEqual(len(plains), 1, "every YubiKey and break-glass open the same value")
            plain = plains.pop()
            self.assertRegex(plain.decode(), r"^[0-9a-f]{64}\n$")
            raw = bytes.fromhex(plain.decode().strip())
            values.add(raw)
            facts = record["nodes"][node]
            self.assertEqual(facts["check"], hmac.new(raw, b"regalia-ownerauth/v1\0" + node.encode(), hashlib.sha256).hexdigest())
            for kind, path in (("yk", yk), ("bg", bg)):
                with open(path, "rb") as f:
                    data = f.read()
                self.assertEqual(facts[kind + "_sha256"], hashlib.sha256(data).hexdigest())
                self.assertNotIn(plain.strip(), data)
        self.assertEqual(len(values), 3, "each node its own value")

    def test_each_yubikey_must_prove_it_opens_every_envelope_before_the_ceremony_ends(self):
        """regalia-kms-d9 on #120: the envelopes are proven to open, per YubiKey, not assumed to."""
        self.run_oa()
        rec = os.path.join(self.oa, "ownerauth.record.json")
        with self.assertRaisesRegex(ok.Refused, "not yet proven to open every envelope"):
            self.summary(rec)
        self.assertEqual(ok.ownerauth_verify(rec, self.oa, 1000, sealed_path=self.sealed, gnupghome=self.homes[0], run=self.card(1000)), ["a", "b", "c"])
        with self.assertRaisesRegex(ok.Refused, "not yet proven"):
            self.summary(rec)          # the backup card has not opened them yet
        ok.ownerauth_verify(rec, self.oa, 1001, sealed_path=self.sealed, gnupghome=self.homes[1], run=self.card(1001))
        # the result signed by the root (regalia-kms-d9 on #120), opened from the k shares
        self.assertEqual(sorted(self.summary(rec).values()), ["1000", "1001"])
        with open(os.path.join(self.oa, "ownerauth-verified.record.json")) as f:
            signed = ok.verify_record(json.load(f), ok.sealed_root(self.path("offline-keys.sealed.json")), ok.SCHEMA_RECORD)
        self.assertEqual((signed["event"], signed["nodes"], sorted(c["serial"] for c in signed["cards"])),
                         ("ownerauth-verified", ["a", "b", "c"], ["1000", "1001"]))
        self.assertEqual(signed["root_entry"], self.record["root_entry"])
        with open(os.path.join(self.oa, ok.VERIFY_LOG), "rb") as f:
            self.assertEqual(signed["verify_log_sha256"], hashlib.sha256(f.read()).hexdigest())
        with open(os.path.join(self.oa, ok.VERIFY_LOG)) as f:
            text = f.read()
        for node in ("a", "b", "c"):
            self.assertNotIn(self.gpg_decrypt(os.path.join(self.oa, "ownerauth-%s.yk.gpg" % node), self.homes[0]).decode().strip(), text,
                             "no value reaches the log")

    def test_a_key_the_record_does_not_name_a_swapped_envelope_or_a_wrong_value_is_refused(self):
        self.run_oa(nodes=("a",))
        rec = os.path.join(self.oa, "ownerauth.record.json")
        stranger = tempfile.mkdtemp(prefix="gs")
        self.addCleanup(shutil.rmtree, stranger, True)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", stranger, "--kill", "all"], capture_output=True)
        with self.assertRaisesRegex(ok.Refused, "the card inserted is 7, not the 9 typed"):
            ok.ownerauth_verify(rec, self.oa, 9, sealed_path=self.sealed, gnupghome=stranger, run=self.card(7))
        with self.assertRaisesRegex(ok.Refused, "YubiKey 9 did NOT open: a"):
            ok.ownerauth_verify(rec, self.oa, 9, sealed_path=self.sealed, gnupghome=stranger, run=self.card(9))
        env = os.path.join(self.oa, "ownerauth-a.yk.gpg")
        value = self.gpg_decrypt(env, self.homes[0])
        argv = ["gpg", "--homedir", self.homes[0], "--batch", "--trust-model", "always", "--output", env + ".new", "--encrypt"]
        subprocess.run(["gpg", "--homedir", self.homes[0], "--batch", "--import", self.yk], check=True, capture_output=True)
        for home in self.homes:
            fpr = subprocess.run(["gpg", "--homedir", home, "--with-colons", "--list-keys"], check=True, capture_output=True,
                                 text=True).stdout.split("fpr:::::::::")[1].split(":")[0]
            argv[-1:-1] = ["--recipient", fpr]
        subprocess.run(argv, input=value, check=True, capture_output=True)
        os.replace(env + ".new", env)
        with self.assertRaisesRegex(ok.Refused, "is not the file the record names"):
            ok.ownerauth_verify(rec, self.oa, 1, sealed_path=self.sealed, gnupghome=self.homes[0], run=self.card(1))
        shutil.rmtree(self.oa)
        os.mkdir(self.oa)
        self.run_oa(nodes=("a",))
        real = subprocess.run
        with open(rec) as f:
            subkey = json.load(f)["record"]["yk_recipients"][0]["subkey"]

        def other_value(argv, *a, **k):
            if "--decrypt" in argv:
                return subprocess.CompletedProcess(argv, 0, ("ab" * 32 + "\n").encode(), ("[GNUPG:] DECRYPTION_KEY %s X u\n" % subkey).encode())
            return real(argv, *a, **k)
        with self.assertRaisesRegex(ok.Refused, "its value is not the one the record checks"):
            ok.ownerauth_verify(rec, self.oa, 1, sealed_path=self.sealed, run=self.card(1, other_value))

        def other_key(argv, *a, **k):
            if "--decrypt" in argv:
                return subprocess.CompletedProcess(argv, 0, b"", ("[GNUPG:] DECRYPTION_KEY %s X u\n" % ("F" * 40)).encode())
            return real(argv, *a, **k)
        with self.assertRaisesRegex(ok.Refused, "opened by a key the record does not name"):
            ok.ownerauth_verify(rec, self.oa, 1, sealed_path=self.sealed, run=self.card(1, other_key))

    def test_refusals_leave_nothing_half_made(self):
        from shamir_mnemonic import generate_mnemonics
        with self.assertRaisesRegex(ok.Refused, "not of the set this file was sealed under"):
            self.run_oa(shares=generate_mnemonics(1, [(2, 3)], b"\x09" * 32)[0][:2])
        for nodes in ((), ("a", "a"), ("A",)):
            with self.assertRaisesRegex(ok.Refused, "names each node once"):
                self.run_oa(nodes=nodes)
        signing_only = os.path.join(self.d, "signing-only.gpg")
        home = tempfile.mkdtemp(prefix="gn")
        self.addCleanup(shutil.rmtree, home, True)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True)
        subprocess.run(["gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key",
                        "No encryption <none@example.invalid>", "ed25519", "sign", "never"], check=True, capture_output=True)
        with open(signing_only, "wb") as f:
            f.write(subprocess.run(["gpg", "--homedir", home, "--export"], check=True, capture_output=True).stdout)
        with self.assertRaisesRegex(ok.Refused, "has 0 usable encryption subkeys"):
            self.run_oa(yk=signing_only)

        def leaky(argv, input=None, capture_output=True):
            if argv[0] == "gpg" and "--encrypt" in argv:
                with open(argv[argv.index("--output") + 1], "wb") as f:
                    f.write(b"\x85" + input)
                return subprocess.CompletedProcess(argv, 0, b"", b"")
            return subprocess.run(argv, input=input, capture_output=capture_output)
        with self.assertRaisesRegex(ok.Refused, "holds the owner authorization in the clear"):
            self.run_oa(run=leaky)
        self.assertEqual(os.listdir(self.oa), [], "no envelope, no record and no GnuPG home after a refusal")
        self.run_oa()
        with self.assertRaisesRegex(ok.Refused, "already exists"):
            self.run_oa(nodes=("a",))

    def test_only_the_owner_cards_the_card_record_names(self):
        """d9 and 1e on #451: an export of other cards (the developer cards', before D30.7) is refused by name before
        anything is encrypted; so is a card record another root signed."""
        home = tempfile.mkdtemp(prefix="go")
        self.addCleanup(shutil.rmtree, home, True)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True)
        gpg = ["gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
        subprocess.run(gpg + ["--quick-gen-key", "Other <other@example.invalid>", "ed25519", "sign", "never"], check=True, capture_output=True)
        fpr = subprocess.run(["gpg", "--homedir", home, "--with-colons", "--list-keys"], check=True, capture_output=True,
                             text=True).stdout.split("fpr:::::::::")[1].split(":")[0]
        subprocess.run(gpg + ["--quick-add-key", fpr, "cv25519", "encr", "never"], check=True, capture_output=True)
        other = os.path.join(self.d, "other.gpg")
        with open(other, "wb") as f:
            f.write(subprocess.run(["gpg", "--homedir", self.homes[0], "--export"], check=True, capture_output=True).stdout
                    + subprocess.run(["gpg", "--homedir", home, "--export"], check=True, capture_output=True).stdout)
        with self.assertRaisesRegex(ok.Refused, "the keys given \\(--yk-keys: .*\\) are not the owner cards the card record names"):
            self.run_oa(yk=other)
        self.assertEqual(os.listdir(self.oa), [], "nothing was encrypted")
        from cryptography.hazmat.primitives.asymmetric import ed25519
        forged = json.load(open(self.card_record))
        forged["signature"] = ed25519.Ed25519PrivateKey.generate().sign(ok.CARD_RECORD_DOMAIN + ok.canonical(forged["record"])).hex()
        with open(self.card_record, "w") as f:
            json.dump(forged, f)
        with self.assertRaisesRegex(ok.Refused, "the signature does not verify under the pinned root"):
            self.run_oa()

    def test_a_record_self_signed_by_another_root_is_refused_by_every_verifier(self):
        """7e, 2026-10-28: verify_record checked a record under the root_entry it names itself, so a record any key signs,
        naming that key, verified in ownerauth-verify, in --summary (where the real root then SIGNED ownerauth-verified
        over it) and in verify-record. Every verifier now takes the sealed set's root and refuses another."""
        import contextlib
        import io
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        self.run_oa(nodes=("a",))
        rec = os.path.join(self.oa, "ownerauth.record.json")
        record = json.load(open(rec))["record"]
        stranger = ed25519.Ed25519PrivateKey.generate()
        theirs = stranger.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        record["root_entry"] = {"alg": "ed25519", "key": theirs}
        record["root_fingerprint"] = ok.root_fingerprint(record["root_entry"])
        document = {"record": record, "signature": stranger.sign(ok.OWNERAUTH_DOMAIN + ok.canonical(record)).hex()}
        forged = os.path.join(self.d, "forged.record.json")
        with open(forged, "w") as f:
            json.dump(document, f)
        self.assertEqual(ok.verify_record(document, theirs, ok.SCHEMA_OWNERAUTH)["root_entry"]["key"], theirs, "its signature is valid: under its own root")
        another = "the record is signed by another root than this sealed set's"
        with self.assertRaisesRegex(ok.Refused, another):
            ok.verify_record(document, ok.sealed_root(self.sealed), ok.SCHEMA_OWNERAUTH)
        for missing in (None, "", record["root_entry"]):
            with self.assertRaisesRegex(ok.Refused, "verified under the pinned root"):
                ok.verify_record(document, missing, ok.SCHEMA_OWNERAUTH)
        with self.assertRaisesRegex(ok.Refused, another):
            ok.ownerauth_record_of(forged, self.sealed)
        with self.assertRaisesRegex(ok.Refused, another):
            ok.ownerauth_verify(forged, self.oa, 1000, sealed_path=self.sealed, gnupghome=self.homes[0], run=self.card(1000))
        self.assertFalse(os.path.exists(os.path.join(self.oa, ok.VERIFY_LOG)), "nothing was logged for it")
        with self.assertRaisesRegex(ok.Refused, another):
            self.summary(forged)
        self.assertFalse(os.path.exists(os.path.join(self.oa, "ownerauth-verified.record.json")), "the root signed nothing about it")
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ok.main(["verify-record", "--record", forged, "--sealed", self.sealed]), 1)
        self.assertIn(another, err.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ok.main(["verify-record", "--record", rec, "--sealed", self.sealed]), 0)
        self.assertIn("under the pinned root %s (the sealed set's)" % ok.sealed_root(self.sealed), out.getvalue())

    def test_only_the_newest_card_record_counts(self):
        """d9 on rc#133: after an owner-card replacement (record 2 names other cards), record 1 still verifies but would
        send every TPM password to the retired cards: refused by name."""
        first = self.card_record
        self.signed_card_record([("B" * 40, "C" * 40), ("D" * 40, "E" * 40)], name="card-record-2.json")
        with self.assertRaisesRegex(ok.Refused, "this card record is not the newest the root signed \\(sequence 1 of 2\\)"):
            self.run_oa()
        self.assertEqual(os.listdir(self.oa), [], "nothing was encrypted")

    def test_a_recovery_copy_that_is_not_sops_or_holds_the_value_is_refused(self):
        def bad_sops(kind):
            def run(argv, input=None, capture_output=True, **kw):
                if argv[0] != "sops":
                    return subprocess.run(argv, input=input, capture_output=capture_output, **kw)
                out = b"not a sops file" if kind == "garbage" else json.dumps({"data": input.decode(), "sops": {}}).encode()
                return subprocess.CompletedProcess(argv, 0, out, b"")
            return run
        for kind, reason in (("garbage", "ownerauth-a.bg.sops is not a SOPS file"),
                             ("clear", "ownerauth-a.bg.sops holds the owner authorization in the clear")):
            with self.subTest(kind=kind), self.assertRaisesRegex(ok.Refused, reason):
                self.run_oa(nodes=("a",), run=bad_sops(kind))
            self.assertEqual(os.listdir(self.oa), [], "nothing is left behind")

    def recovery_recipient(self):
        return json.load(open(self.sealed))["publics"]["ownerauth-recovery"]["recipient"]

    def test_a_recovery_copy_with_any_other_recipient_is_refused(self):
        # 7e on rc#133: whatever adds a recipient (an environment, a .sops.yaml, a sops that does more than asked), a copy of
        # every node's TPM owner authorization that someone else can open is refused, and nothing is left behind
        bg = self.recovery_recipient()
        mine = {"recipient": bg, "enc": "x"}
        def sops_writing(meta):
            def run(argv, input=None, capture_output=True, **kw):
                if argv[0] != "sops":
                    return subprocess.run(argv, input=input, capture_output=capture_output, **kw)
                return subprocess.CompletedProcess(argv, 0, json.dumps({"data": "ENC[AES256_GCM,data:x]", "sops": meta}).encode(), b"")
            return run
        for name, meta, reason in (
                ("a second age recipient", {"age": [mine, {"recipient": "age1" + "q" * 58, "enc": "y"}]}, "is encrypted to 2 age recipient"),
                ("another age recipient instead", {"age": [{"recipient": "age1" + "q" * 58, "enc": "y"}]}, "is encrypted to 1 age recipient"),
                ("no age recipient", {"age": []}, "is encrypted to 0 age recipient"),
                ("a pgp key beside it", {"age": [mine], "pgp": [{"fp": "F" * 40}]}, "also names pgp"),
                ("a cloud KMS beside it", {"age": [mine], "kms": [{"arn": "arn:x"}]}, "also names kms"),
                ("an hc_vault beside it", {"age": [mine], "hc_vault": [{"vault_address": "https://v"}]}, "also names hc_vault"),
                ("key groups beside it", {"age": [mine], "key_groups": [{"age": ["age1other"]}]}, "also names key_groups"),
                ("an hckms key beside it", {"age": [mine], "hckms": [{"key_id": "r:u"}]}, "also names hckms"),
                ("a source no sops has yet", {"age": [mine], "next_kms": [{"id": "x"}]}, "also names next_kms")):
            with self.subTest(name), self.assertRaisesRegex(ok.Refused, "ownerauth-a.bg.sops " + reason):
                self.run_oa(nodes=("a",), run=sops_writing(meta))
            self.assertEqual(os.listdir(self.oa), [], "nothing is left behind")

    def test_the_fields_sops_writes_beside_the_recipient_are_accepted(self):
        # what sops 3.13.1 writes, the scope settings, and empty sources: none of them names a recipient
        mine = {"recipient": self.recovery_recipient(), "enc": "x"}
        meta = {"age": [mine], "lastmodified": "2026-10-28T00:00:00Z", "mac": "ENC[x]", "version": "3.13.1",
                "unencrypted_suffix": "_unencrypted", "pgp": None, "kms": [], "hc_vault": ""}
        def run(argv, input=None, capture_output=True, **kw):
            if argv[0] != "sops":
                return subprocess.run(argv, input=input, capture_output=capture_output, **kw)
            return subprocess.CompletedProcess(argv, 0, json.dumps({"data": "ENC[AES256_GCM,data:x]", "sops": meta}).encode(), b"")
        self.run_oa(nodes=("a",), run=run)
        self.assertTrue(os.path.exists(os.path.join(self.oa, "ownerauth-a.bg.sops")))

    def test_sops_runs_with_path_alone_from_the_root_directory(self):
        # a stand-in sops that records what it was given and answers with a valid copy, so it is this assertion, not a
        # failing real sops, that decides whether the caller's environment and directory reach it (TEAMLEAD on #133)
        seen, mine = [], {"recipient": self.recovery_recipient(), "enc": "x"}
        def run(argv, input=None, capture_output=True, **kw):
            if argv[0] != "sops":
                return subprocess.run(argv, input=input, capture_output=capture_output, **kw)
            seen.append(kw)
            return subprocess.CompletedProcess(argv, 0, json.dumps({"data": "ENC[AES256_GCM,data:x]", "sops": {"age": [mine]}}).encode(), b"")
        hostile = {"SOPS_AGE_RECIPIENTS": "age1" + "q" * 58, "SOPS_PGP_FP": "F" * 40, "GNUPGHOME": "/elsewhere",
                   "AWS_PROFILE": "other", "SOPS_KMS_ARN": "arn:x"}
        with unittest.mock.patch.dict(os.environ, hostile):
            self.run_oa(nodes=("a",), run=run)
        self.assertEqual(len(seen), 1, "sops ran once, for the one node")
        self.assertEqual(seen[0].get("cwd"), "/", "sops runs from /, where no .sops.yaml is found")
        self.assertEqual(seen[0].get("env"), {"PATH": os.environ["PATH"]}, "sops is given PATH and nothing else")

    def test_a_sops_environment_or_configuration_adds_no_recipient(self):
        # the real sops, given every way the caller could add a recipient: the copy is still the recovery identity's alone
        key = subprocess.run(["age-keygen"], capture_output=True, text=True, check=True).stdout
        other = next(line.split(": ", 1)[1].strip() for line in key.splitlines() if line.startswith("# public key: "))
        cwd = os.path.join(self.d, "with-config")
        os.makedirs(cwd)
        with open(os.path.join(cwd, ".sops.yaml"), "w") as f:
            f.write("creation_rules:\n  - age: %s\n" % other)
        before = os.getcwd()
        os.chdir(cwd)
        self.addCleanup(os.chdir, before)
        with unittest.mock.patch.dict(os.environ, {"SOPS_AGE_RECIPIENTS": other}):
            self.run_oa(nodes=("a",))
        meta = json.load(open(os.path.join(self.oa, "ownerauth-a.bg.sops")))["sops"]
        self.assertEqual([entry["recipient"] for entry in meta["age"]], [self.recovery_recipient()])

    def test_a_set_without_the_recovery_identity_is_refused(self):
        sealed = json.load(open(self.sealed))
        del sealed["publics"]["ownerauth-recovery"]
        old = os.path.join(self.d, "old.sealed.json")
        with open(old, "w") as f:
            json.dump(sealed, f)
        import io
        with self.assertRaisesRegex(ok.Refused, "this sealed set has no ownerauth-recovery identity"):
            ok.ownerauth(old, ["a"], self.yk, self.card_record, self.state, self.oa, io.StringIO("\n".join(self.all[:2]) + "\n"))

    def test_a_rotations_current_record_is_this_roots_with_its_at(self):
        """ceremony.sh step t (#135, 95 on #137): the CURRENT record must be this sealed set's root's owner-authorization
        record, its at in the records' form (the step compares it with the laptop's clock as a string)."""
        import io, contextlib
        self.run_oa()
        rec = os.path.join(self.oa, "ownerauth.record.json")
        record = ok.ownerauth_record_of(rec, self.sealed)
        shown = io.StringIO()
        with contextlib.redirect_stdout(shown):
            self.assertEqual(ok.main(["ownerauth-current", "--record", rec, "--sealed", self.sealed]), 0)
        self.assertEqual(shown.getvalue(), "CURRENT %s a,b,c\n" % record["at"])
        sealed = json.load(open(self.sealed))
        root = ok._private_key(ok.unseal(ok.combine(self.all[:2], sealed)[0], sealed)["keys"]["root"])
        bad = dict(record, at="5 Oct 2026 10:00")
        with open(os.path.join(self.d, "bad-at.json"), "w") as f:
            json.dump({"record": bad, "signature": root.sign(ok.OWNERAUTH_DOMAIN + ok.canonical(bad)).hex()}, f)
        with self.assertRaisesRegex(ok.Refused, "the record's at is not"):
            ok.ownerauth_record_of(os.path.join(self.d, "bad-at.json"), self.sealed)

    def test_the_rehearsal_drill_without_a_tpm(self):
        """The owner decision's drill: the recovery identity from k shares into a 0600 RAM file, one node's value out of
        its .bg.sops, checked against the root-signed record's check value; the same value as another node's is
        refused; the identity file then shredded by its path."""
        import io
        self.run_oa()
        rec = os.path.join(self.oa, "ownerauth.record.json")
        value = self.sops_decrypt(os.path.join(self.oa, "ownerauth-a.bg.sops"))
        key = os.path.join(self.d, "recovery.key")
        self.assertEqual(oct(os.stat(key).st_mode & 0o777), "0o600")
        self.assertTrue(ok.ownerauth_check_value(rec, "a", io.BytesIO(value), self.sealed))
        with self.assertRaisesRegex(ok.Refused, "the value given is not node b's owner authorization"):
            ok.ownerauth_check_value(rec, "b", io.BytesIO(value), self.sealed)
        with self.assertRaisesRegex(ok.Refused, "the value given is not 64 hex and a newline"):
            ok.ownerauth_check_value(rec, "a", io.BytesIO(value.strip()), self.sealed)
        # 95 and ed on regalia-kms#447: the record must be THIS sealed set's root's, not merely self-consistent
        other = os.path.join(self.d, "other-root")
        os.mkdir(other)
        ok.generate(2, 3, other, self.recipient, run=subprocess.run if HAVE_AGE else fake_age)
        with self.assertRaisesRegex(ok.Refused, "the record is signed by another root than this sealed set's"):
            ok.ownerauth_check_value(rec, "a", io.BytesIO(value), os.path.join(other, ok.FILES[0]))
        with self.assertRaises(FileExistsError):
            ok.open_recovery_identity(self.sealed, key, io.StringIO("\n".join(self.all[1:3]) + "\n"))
        subprocess.run(["shred", "-u", "--", key], check=True)
        self.assertFalse(os.path.exists(key))

    def test_the_recovery_identity_is_checked_and_never_left_partial(self):
        """d9 on rc#133: an identity that is not its header's is refused before anything is written; a write that fails
        after the file is created leaves no file."""
        import io
        key = os.path.join(self.d, "recovery.key")

        def other_recipient(argv, input=None, capture_output=True, **kw):
            if argv[:2] == ["age-keygen", "-y"]:
                return subprocess.CompletedProcess(argv, 0, b"age1pq1" + b"z" * 60 + b"\n", b"")
            return subprocess.run(argv, input=input, capture_output=capture_output, **kw)
        with self.assertRaisesRegex(ok.Refused, "the sealed recovery identity is not the one its header publishes: nothing was written"):
            ok.open_recovery_identity(self.sealed, key, io.StringIO("\n".join(self.all[1:3]) + "\n"), run=other_recipient)
        self.assertFalse(os.path.exists(key))
        with unittest.mock.patch.object(ok.os, "fsync", side_effect=OSError("the disc is full")):
            with self.assertRaisesRegex(OSError, "the disc is full"):
                ok.open_recovery_identity(self.sealed, key, io.StringIO("\n".join(self.all[1:3]) + "\n"))
        self.assertFalse(os.path.exists(key), "no partial identity left behind")

    def test_the_record_carries_what_the_reader_and_the_proof_need(self):
        record = self.run_oa(nodes=("a",))
        self.assertEqual(sorted(record), sorted(["schema", "event", "nodes", "yk_recipients", "root_entry", "root_fingerprint", "session",
                                                 "verify_keys", "share_indices", "slip39_identifier", "master_id", "tool", "at"]))
        self.assertEqual(sorted(record["nodes"]["a"]), ["bg_sha256", "check", "yk_sha256"])
        for k in record["yk_recipients"]:
            self.assertRegex(k["primary"], r"^[0-9A-F]{40}$")
            self.assertRegex(k["subkey"], r"^[0-9A-F]{40}$")

    def test_a_log_entry_counts_only_with_the_mac_a_card_made_for_this_record(self):
        """coderabbitai on #120: a process that can write the directory, with no card and no shares, cannot add an entry
        the summary counts (and the root then signs)."""
        self.run_oa(nodes=("a",))
        rec = os.path.join(self.oa, "ownerauth.record.json")
        with open(rec) as f:
            record = json.load(f)["record"]
        self.assertEqual(sorted(record["verify_keys"]), sorted(k["subkey"] for k in record["yk_recipients"]))
        for subkey, sha in record["verify_keys"].items():
            with open(os.path.join(self.oa, ok.verify_key_file(subkey)), "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), sha)
        log = os.path.join(self.oa, ok.VERIFY_LOG)
        with open(rec, "rb") as f:
            record_sha = hashlib.sha256(f.read()).hexdigest()
        for n, k in enumerate(record["yk_recipients"]):
            forged = {"serial": str(1000 + n), "subkey": k["subkey"], "proven": ["a"], "failed": {}, "session": record["session"],
                      "record_sha256": record_sha, "at": "2026-10-04T00:00:00Z"}
            forged["mac"] = ok.entry_mac(b"\0" * 32, forged)            # a key guessed, not opened from a card
            with open(log, "a") as f:
                f.write(json.dumps(forged) + "\n")
            del forged["mac"]                                            # and one with no MAC at all
            with open(log, "a") as f:
                f.write(json.dumps(forged) + "\n")
        # a MAC under the real verify key, but over another record's file: it proves nothing about this one
        with open(self.sealed) as f:
            master = ok.combine(self.all[1:3], json.load(f))[0]
        for n, k in enumerate(record["yk_recipients"]):
            other = {"serial": str(1000 + n), "subkey": k["subkey"], "proven": ["a"], "failed": {}, "session": record["session"],
                     "record_sha256": "0" * 64, "at": "2026-10-04T00:00:00Z"}
            other["mac"] = ok.entry_mac(ok.verify_key_of(master, record["session"], k["subkey"]), other)
            with open(log, "a") as f:
                f.write(json.dumps(other) + "\n")
        with self.assertRaisesRegex(ok.Refused, "not yet proven to open every envelope"):
            self.summary(rec)
        self.assertFalse(os.path.exists(os.path.join(self.oa, "ownerauth-verified.record.json")), "nothing signed")
        for n, home in enumerate(self.homes):
            ok.ownerauth_verify(rec, self.oa, 1000 + n, sealed_path=self.sealed, gnupghome=home, run=self.card(1000 + n))
        with open(log) as f:
            real = [json.loads(line) for line in f][-3:]
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{64}", e["mac"]) for e in real))
        # a real entry edited after the card made it no longer counts
        with open(log, "w") as f:
            for e in real[:2] + [dict(real[2], serial="9999")]:
                f.write(json.dumps(e) + "\n")
        with self.assertRaisesRegex(ok.Refused, "not yet proven"):
            self.summary(rec)
        with open(log, "w") as f:
            for e in real:
                f.write(json.dumps(e) + "\n")
        self.assertEqual(sorted(self.summary(rec).values()), ["1000", "1001"])

    def test_exactly_the_two_owner_cards(self):
        """ADR-0002 D30.7: the owner authorizations go to owner-main's and owner-backup's DEC keys, no more and no fewer."""
        home = tempfile.mkdtemp(prefix="g3")
        self.addCleanup(shutil.rmtree, home, True)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True)
        gpg = ["gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
        subprocess.run(gpg + ["--quick-gen-key", "A third card <third@example.invalid>", "ed25519", "sign", "never"], check=True, capture_output=True)
        fpr = subprocess.run(["gpg", "--homedir", home, "--with-colons", "--list-keys"], check=True, capture_output=True,
                             text=True).stdout.split("fpr:::::::::")[1].split(":")[0]
        subprocess.run(gpg + ["--quick-add-key", fpr, "cv25519", "encr", "never"], check=True, capture_output=True)
        three = os.path.join(self.d, "three.gpg")
        with open(self.yk, "rb") as f, open(three, "wb") as g:
            g.write(f.read() + subprocess.run(["gpg", "--homedir", home, "--export", fpr], check=True, capture_output=True).stdout)
        one = os.path.join(self.d, "one.gpg")
        with open(one, "wb") as g:
            g.write(subprocess.run(["gpg", "--homedir", self.homes[0], "--export"], check=True, capture_output=True).stdout)
        for keys, n in ((three, 3), (one, 1)):
            with self.subTest(keys=n), self.assertRaisesRegex(ok.Refused, "--yk-keys holds %d keys: the owner authorizations go to "
                                                              "exactly the two owner cards" % n):
                self.run_oa(yk=keys)
        self.assertEqual(os.listdir(self.oa), [], "nothing written")

    def test_one_card_cannot_vouch_for_another(self):
        """regalia-kms-d9 on #120: each card opens only its own verify key, so the holder of ONE card cannot MAC an entry
        that claims another card's subkey proved the envelopes."""
        self.run_oa(nodes=("a",))
        rec = os.path.join(self.oa, "ownerauth.record.json")
        with open(rec) as f:
            record = json.load(f)["record"]
        subkeys = [k["subkey"] for k in record["yk_recipients"]]
        # card 0 cannot open card 1's verify key envelope
        with self.assertRaises(subprocess.CalledProcessError):
            self.gpg_decrypt(os.path.join(self.oa, ok.verify_key_file(subkeys[1])), self.homes[0])
        own = self.gpg_decrypt(os.path.join(self.oa, ok.verify_key_file(subkeys[0])), self.homes[0])
        key0 = bytes.fromhex(own.decode().strip())
        with open(rec, "rb") as f:
            record_sha = hashlib.sha256(f.read()).hexdigest()
        log = os.path.join(self.oa, ok.VERIFY_LOG)
        for n, home in enumerate(self.homes):
            if n != 1:
                ok.ownerauth_verify(rec, self.oa, 1000 + n, sealed_path=self.sealed, gnupghome=home, run=self.card(1000 + n))
        claim = {"serial": "1001", "subkey": subkeys[1], "proven": ["a"], "failed": {}, "session": record["session"],
                 "record_sha256": record_sha, "at": "2026-10-04T00:00:00Z"}
        claim["mac"] = ok.entry_mac(key0, claim)                         # card 0's own key, claiming card 1
        with open(log, "a") as f:
            f.write(json.dumps(claim) + "\n")
        with self.assertRaisesRegex(ok.Refused, "not yet proven to open every envelope: the YubiKeys with subkeys %s" % subkeys[1][-16:]):
            self.summary(rec)
        ok.ownerauth_verify(rec, self.oa, 1001, sealed_path=self.sealed, gnupghome=self.homes[1], run=self.card(1001))
        self.assertEqual(sorted(self.summary(rec).values()), ["1000", "1001"])

    def test_the_summary_takes_the_shares(self):
        self.run_oa(nodes=("a",))
        rec = os.path.join(self.oa, "ownerauth.record.json")
        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
            ok.main(["ownerauth-verify", "--record", rec, "--dir", self.oa, "--summary"])
        self.assertIn("the following arguments are required: --sealed", err.getvalue())

    def test_a_record_that_fails_to_write_leaves_no_envelope(self):
        """coderabbitai on #120: the record is written inside the cleanup scope, and a partial record is removed."""
        with unittest.mock.patch.object(ok.os, "fsync", side_effect=OSError("the disc is full")):
            with self.assertRaisesRegex(OSError, "the disc is full"):
                self.run_oa(nodes=("a",))
        self.assertEqual(os.listdir(self.oa), [], "no envelope, no partial record and no GnuPG home")
        self.run_oa(nodes=("a",))                                       # and a rerun is not blocked by leftovers



class StateDir(Case):
    """The state directory between sessions (24, d9, 1e, 2026-10-05): restored from the newest disc and opened with the
    sheet's session count; an older disc, a newer one beside it, a fork, a log changed under a session line and a
    chain pin it does not match are refused before anything is signed."""

    def setUp(self):
        super().setUp()
        self.record = self.generate(k=2, n=3)
        self.all = self.shares()
        self.sealed = self.path("offline-keys.sealed.json")
        self.root = ok.root_entry_of(json.load(open(self.sealed)))
        self.state = os.path.join(self.d, "state")
        os.mkdir(self.state, 0o700)
        OwnerAuth.signed_card_record(self, [("A" * 40, "B" * 40), ("C" * 40, "D" * 40)])       # card record 1, logged

    def disc(self, name):
        """The state directory burned to a disc, as a later session copies it back: a 0700 directory of 0600 files."""
        copy = os.path.join(self.d, name)
        shutil.copytree(self.state, copy)
        return copy

    def at(self, minute):
        return datetime.datetime(2026, 10, 5, 12, minute, tzinfo=datetime.timezone.utc)

    def test_each_session_opens_with_the_sheets_count_and_an_older_disc_is_refused(self):
        self.assertEqual(ok.state_status(self.state, self.sealed)[0], 0, "the first ceremony created it: session 0")
        disc0 = self.disc("disc0")
        sessions, newest = ok.state_open(self.state, self.sealed, 0, now=self.at(1))
        self.assertEqual((sessions, newest["card-record"]["sequence"]), (1, 1))
        disc1 = self.disc("disc1")
        self.assertEqual(ok.state_open(self.state, self.sealed, 1, now=self.at(2))[0], 2)
        with self.assertRaisesRegex(ok.Refused, "this disc's state is session 0, and the sheet says 1: an OLDER disc"):
            ok.state_open(disc0, self.sealed, 1)
        with self.assertRaisesRegex(ok.Refused, "this disc's state is session 1, and the sheet says 0: a disc newer than the sheet"):
            ok.state_open(disc1, self.sealed, 0)
        # the readers do not count session lines: card record 1 is still the current one
        lines = ok.read_signing_state(self.state, self.root)
        self.assertEqual([l["sequence"] for l in lines if l["kind"] == "session"], [1, 2])
        self.assertEqual([l["sequence"] for l in ok.card_lines_of(lines, self.root)], [1])

    def test_a_newer_disc_beside_it_or_a_fork_is_refused(self):
        ok.state_open(self.state, self.sealed, 0, now=self.at(1))
        disc1 = self.disc("disc1")                               # session 1's disc
        ok.state_open(self.state, self.sealed, 1, now=self.at(2))
        disc2 = self.disc("disc2")                               # session 2's disc
        copy = lambda src, name: shutil.copytree(src, os.path.join(self.d, name))
        with self.assertRaisesRegex(ok.Refused, "disc2 holds a NEWER state than this disc: restore that one"):
            ok.state_open(copy(disc1, "restore1"), self.sealed, 1, others=[disc2])
        fork = copy(disc1, "fork")                               # disc 1 opened again elsewhere, later: another session 2
        ok.state_open(fork, self.sealed, 1, now=self.at(3))
        with self.assertRaisesRegex(ok.Refused, "fork and this disc disagree on their common history: a fork"):
            ok.state_open(copy(disc2, "restore2"), self.sealed, 2, others=[fork])
        self.assertEqual(ok.state_open(copy(disc2, "restore3"), self.sealed, 2, others=[disc1])[0], 3, "an older disc beside it is fine")

    def test_after_genesis_the_chains_pin_must_be_its_newest_card_line(self):
        newest = ok.state_status(self.state, self.sealed)[1]["card-record"]
        self.assertEqual(ok.state_open(self.disc("a"), self.sealed, 0, pin=(1, newest["digest"]))[0], 1)
        with self.assertRaisesRegex(ok.Refused, "the chain pins card record 2 .* this disc's newest is 1"):
            ok.state_open(self.disc("b"), self.sealed, 0, pin=(2, "ab" * 32))

    def test_after_genesis_the_chain_is_required(self):
        """d9 on #139: once the log holds a verified manifest signature, a restore without the chain's pin is refused;
        a manifest signature that did not verify made no chain and does not count."""
        log = os.path.join(self.state, ok.SIGNING_RECORD)
        newest = ok.state_status(self.state, self.sealed)[1]["card-record"]
        line = {"kind": "manifest", "epoch": 1, "digest": "cd" * 32, "signer": "root", "key": self.root, "verified": False,
                "reason": "x", "at": 1, "genesis": True}
        with open(log, "a") as f:
            f.write(json.dumps(line, sort_keys=True) + "\n")
        self.assertEqual(ok.state_open(self.disc("unverified"), self.sealed, 0)[0], 1, "an unverified signature: no chain yet")
        with open(log, "a") as f:
            f.write(json.dumps(dict(line, verified=True, reason=""), sort_keys=True) + "\n")
        with self.assertRaisesRegex(ok.Refused, "this log holds a verified manifest signature \\(genesis has run\\): give --chain"):
            ok.state_open(self.disc("nochain"), self.sealed, 0)
        self.assertEqual(ok.state_open(self.disc("chain"), self.sealed, 0, pin=(1, newest["digest"]))[0], 1)

    def test_the_sheet_takes_the_count_only_from_a_disc_read_back_equal(self):
        """d9 on #139: state-burned compares the disc's state/ with this session's, file by file, before the sheet line."""
        ok.state_open(self.state, self.sealed, 0)
        disc = self.disc("burned")
        self.assertEqual(ok.state_burned(self.state, disc, self.sealed)[0], 1)
        with open(os.path.join(disc, ok.SIGNING_RECORD), "rb") as f:
            data = f.read()
        with open(os.path.join(disc, ok.SIGNING_RECORD), "wb") as f:
            f.write(data[:-1])                               # a disc that lost its last byte
        with self.assertRaisesRegex(ok.Refused, "the disc's signing-record.jsonl is not this session's: do NOT write the sheet"):
            ok.state_burned(self.state, disc, self.sealed)
        os.unlink(os.path.join(disc, ok.SIGNING_RECORD))
        with self.assertRaisesRegex(ok.Refused, "signing-record.jsonl is missing on the disc but present in this session"):
            ok.state_burned(self.state, disc, self.sealed)
        os.symlink(os.path.join(self.state, ok.SIGNING_RECORD), os.path.join(disc, ok.SIGNING_RECORD))
        with self.assertRaisesRegex(ok.Refused, "the disc's signing-record.jsonl is a link"):
            ok.state_burned(self.state, disc, self.sealed)

    def test_a_session_line_is_judged_like_the_rest(self):
        ok.state_open(self.state, self.sealed, 0, now=self.at(1))
        log = os.path.join(self.state, ok.SIGNING_RECORD)
        lines = open(log).read().splitlines()
        changed = [lines[0].replace('"at": "', '"at": "1') ] + lines[1:]
        for given, reason in (
                (changed, "session line 1 does not follow the log before it"),
                (lines + [lines[-1]], "the signing record's session lines are not 1..2 without a gap"),
                (lines[:-1] + [lines[-1].replace(self.root, "00" * 32)], "session line 1 names another root")):
            with self.subTest(reason=reason):
                with open(log, "w") as f:
                    f.write("\n".join(given) + "\n")
                with self.assertRaisesRegex(ok.Refused, re.escape(reason)):
                    ok.state_status(self.state, self.sealed)

    def test_lines_and_their_offsets_are_cut_by_one_rule(self):
        """Lines and session-line offsets both split at \\n only (CodeRabbit on #139). Before, the lines came from
        str.splitlines(), which also splits at \\r and U+2028: a log joined by \\r read as two lines, and a JSON string
        holding a raw U+2028 (valid JSON) was refused as torn."""
        joined = (json.dumps({"kind": "anchor-first", "node_id": "a"}) + "\r" + json.dumps({"kind": "anchor-first", "node_id": "b"}) + "\n").encode()
        with self.assertRaisesRegex(ok.Refused, "line 1 of the signing record is not JSON"):
            ok._signing_record_lines(joined)
        first = ('{"kind": "anchor-first", "note": "a\u2028b"}' + "\n").encode()
        self.assertIn("\u2028".encode(), first)                  # raw in the bytes, not escaped
        session = {"kind": ok.SESSION_KIND, "sequence": 1, "at": "2026-10-05T12:01:00Z", "prev": hashlib.sha256(first).hexdigest(),
                   "key": self.root}
        data = first + (json.dumps(session) + "\n").encode()
        lines = ok._signing_record_lines(data)
        self.assertEqual([line["kind"] for line in lines], ["anchor-first", ok.SESSION_KIND])
        self.assertEqual(ok.session_lines_of(data, lines, self.root), [session])

    def test_a_log_changed_while_it_is_opened_is_not_appended_to(self):
        real = ok._append_line
        log = os.path.join(self.state, ok.SIGNING_RECORD)

        def meanwhile(state_dir, line, follows):
            with open(log, "a") as f:                        # another writer, between the judging and the append
                f.write(json.dumps({"kind": "anchor-first", "node_id": "a"}) + "\n")
            return real(state_dir, line, follows)
        size = None
        with unittest.mock.patch.object(ok, "_append_line", side_effect=meanwhile):
            with self.assertRaisesRegex(ok.Refused, "the signing record changed while it was opened: nothing was appended"):
                ok.state_open(self.state, self.sealed, 0)
        self.assertNotIn('"session"', open(log).read())

    def test_the_sheet_lines(self):
        import contextlib, io
        out = io.StringIO()
        pin_dir = self.path("pin")
        os.mkdir(pin_dir, 0o700)
        with ok.locked_kms_pin_store(pin_dir, self.root) as pin:
            pin.init()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ok.main(["state-open", "--state-dir", self.state, "--sealed", self.sealed, "--session", "0",
                                      "--pin-dir", pin_dir]), 0)
        text = out.getvalue()
        self.assertIn("SESSION 1 opened (the disc's state was session 0)", text)
        self.assertIn("Do NOT write session 1 on the sheet yet: only after the archive's readback (ceremony.sh step w)", text)
        self.assertRegex(text, r"NEWEST card-record sequence=1 [0-9a-f]{16}")
        self.assertRegex(text, r"NEWEST session sequence=1 [0-9a-f]{16}")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ok.main(["state-status", "--state-dir", self.state, "--sealed", self.sealed]), 0)
        self.assertIn("SESSIONS 1", out.getvalue())

class UsageNamesEveryRequiredOption(unittest.TestCase):
    """#176: --sealed became required and the module's usage text kept the old commands, so a copied example failed.
    Every usage line names each required option of its subcommand, read from the parser main() builds."""

    def test_each_usage_line_names_its_subcommands_required_options(self):
        class Built(Exception):
            pass

        def capture(parser, *a, **k):
            raise Built(parser)

        with unittest.mock.patch.object(argparse.ArgumentParser, "parse_args", autospec=True, side_effect=capture):
            with self.assertRaises(Built) as got:
                ok.main([])
        sub = next(a for a in got.exception.args[0]._actions if isinstance(a, argparse._SubParsersAction))
        # an example runs from its command to the next one or a blank line: its continuation lines are part of it
        lines = re.findall(r"python3 -Es offline-keys\.py (\S+)(.*?)(?=python3 -Es offline-keys\.py |\n\s*\n)", ok.__doc__, re.S)
        self.assertIn("verify-record", {name for name, _ in lines})
        for name, rest in lines:
            required = [a.option_strings[0] for a in sub.choices[name]._actions if a.required and a.option_strings]
            for option in required:
                self.assertRegex(rest, r"(^|\s|\[|\()%s(\s|$)" % re.escape(option), "%s's usage omits %s" % (name, option))


if __name__ == "__main__":
    unittest.main()
