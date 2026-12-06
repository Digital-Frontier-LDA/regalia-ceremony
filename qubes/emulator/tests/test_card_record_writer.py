#!/usr/bin/env python3
"""offline-keys.py card-record (regalia-ceremony#111, regalia-kms#403): the writer of the root-signed card-ceremony
record. The first run creates the state directory's marker; each run continues the signing record's sequence and
supersedes chain; the record is released only after its line is logged, and a rerun after a crash finishes or
discards what the last run left. Every record it writes is judged by the consumer's own check, card_record_current."""
import os as _hermetic_os  # no real card, even run by hand (#104): no pcscd, the emulator stand-ins first
_hermetic_os.environ.setdefault("PCSCLITE_CSOCK_NAME", "/nonexistent/regalia-no-pcscd.comm")
_hermetic_os.environ["PATH"] = _hermetic_os.path.join(_hermetic_os.path.dirname(_hermetic_os.path.abspath(__file__)), "..", "bin") + _hermetic_os.pathsep + _hermetic_os.environ.get("PATH", "")
import importlib.machinery
import importlib.util
import io
import json
import re
import os
import shutil
import subprocess
import tempfile
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


ok = _load("offline_keys", os.path.join(HERE, "..", "..", "scripts", "offline-keys.py"))
make = _load("card_vectors", os.path.join(HERE, "vectors", "card-ceremony-record", "make.py"))
HAVE_AGE = shutil.which("age") is not None and shutil.which("age-keygen") is not None


def fake_age(argv, input=None, capture_output=True):
    out = argv[argv.index("-o") + 1]
    with open(out, "wb") as f:
        f.write(b"age-encryption.org/v1\n" + bytes(b ^ 0x5A for b in input))
    return subprocess.CompletedProcess(argv, 0, b"", b"")


class Writer(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        env = {"CEREMONY_ALLOW_NONTMPFS": "1", "CEREMONY_ALLOW_SWAP": "1"}
        run = subprocess.run
        recipient = os.path.join(self.d, "bg.recipient")
        if HAVE_AGE:
            ident = os.path.join(self.d, "bg.key")
            if subprocess.run(["age-keygen", "-pq", "-o", ident], capture_output=True).returncode != 0:
                subprocess.run(["age-keygen", "-o", ident], check=True, capture_output=True)
                env.update(CEREMONY_ALLOW_CLASSICAL_BREAKGLASS="1", CEREMONY_SIMULATE="1")     # age before 1.3
            with open(recipient, "w") as f:
                f.write(subprocess.run(["age-keygen", "-y", ident], check=True, capture_output=True, text=True).stdout)
        else:
            run = fake_age
            with open(recipient, "w") as f:
                f.write("age1pq1" + "q" * 60 + "\n")
        patcher = unittest.mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.gen, self.state, self.out = (os.path.join(self.d, n) for n in ("gen", "state", "out"))
        for d in (self.gen, self.state, self.out):
            os.mkdir(d, 0o700)
        ok.generate(2, 3, self.gen, recipient, run=run)
        self.sealed = os.path.join(self.gen, ok.FILES[0])
        with open(os.path.join(self.gen, ok.FILES[1])) as f:
            self.shares = [line for line in f.read().splitlines() if line.strip()]
        self.root = ok.root_entry_of(json.load(open(self.sealed)))
        record = make.valid_record()
        self.cards = os.path.join(self.d, "cards.json")
        with open(self.cards, "w") as f:
            json.dump({k: record[k] for k in ok.CARD_FIELDS}, f)
        self.imports = []
        for serial in record["release_key"]["cards"]:
            path = os.path.join(self.d, "release-import-%s.json" % serial)
            with open(path, "w") as f:
                json.dump({"schema": ok.SCHEMA_RELEASE_IMPORT, "serial": serial, "key": record["release_key"]["key"],
                           "fingerprint": record["release_key"]["fingerprint"], "touch": "fixed", "imported": True, "attested": False}, f)
            self.imports.append(path)

    def sign(self, first=False, confirm=None, imports=None, cards=None, registry_fingerprint=None):
        """One run; the operator types `confirm`, or what the screen asked for (the sequence and the digest's first
        8 hex, read back from what was shown)."""
        shown = io.StringIO()
        with unittest.mock.patch("sys.stderr", shown):
            def typed(prompt):
                text = shown.getvalue()
                sequence = text.split("CARD RECORD ")[1].split(" ")[0]
                digest = text.split("digest ")[1].split("\n")[0]
                return confirm if confirm is not None else "%s %s" % (sequence, digest[:8])
            self.asked = 0

            def counted(prompt):
                self.asked += 1
                return typed(prompt)
            record, path, self.recovered = ok.card_record(self.sealed, cards or self.cards, imports or self.imports, self.state, self.out,
                                                          io.StringIO("\n".join(self.shares[:2]) + "\n"), first=first, ask=counted,
                                                          registry_fingerprint=registry_fingerprint)
            return record, path

    def current(self, path):
        with open(path) as f:
            return ok.card_record_current(json.load(f), self.root, ok.read_signing_state(self.state, self.root))

    def test_an_import_fact_without_its_serial_key_or_fingerprint_is_refused(self):
        """A missing field was a KeyError (7e on #128): refused like every other malformed fact."""
        for field in ("serial", "key", "fingerprint"):
            with self.subTest(field=field):
                with open(self.imports[0]) as f:
                    fact = json.load(f)
                del fact[field]
                broken = os.path.join(self.d, "broken-%s.json" % field)
                with open(broken, "w") as f:
                    json.dump(fact, f)
                with self.assertRaisesRegex(ok.Refused, re.escape("does not name the card's serial, key and fingerprint")):
                    ok.release_from_imports([broken, self.imports[1]])

    def test_a_second_writer_is_refused_while_one_holds_the_log(self):
        """Two writers judging the same lines would both append (7e on #128): the second is refused, nothing written."""
        import fcntl
        self.sign(first=True)
        log = os.path.join(self.state, ok.SIGNING_RECORD)
        before = open(log, "rb").read()
        with open(log, "rb") as held:
            fcntl.flock(held.fileno(), fcntl.LOCK_EX)
            with self.assertRaisesRegex(ok.Refused, "another process is writing signing-record.jsonl: nothing was appended"):
                self.sign()
        self.assertEqual(open(log, "rb").read(), before)
        self.assertEqual(self.sign()[0]["sequence"], 2, "released, the next run appends")

    def test_generate_makes_its_directory_entries_durable(self):
        """A file's own fsync does not make its name survive a power cut (7e on #126)."""
        out = os.path.join(self.d, "gen2")
        os.mkdir(out, 0o700)
        recipient = os.path.join(self.d, "bg.recipient")
        run = subprocess.run if HAVE_AGE else fake_age
        with unittest.mock.patch.object(ok, "_fsync_dir", wraps=ok._fsync_dir) as synced:
            ok.generate(2, 3, out, recipient, run=run)
        self.assertIn(unittest.mock.call(out), synced.call_args_list)

    def test_the_first_run_makes_the_marker_and_record_one(self):
        record, path = self.sign(first=True)
        self.assertEqual((record["sequence"], record["supersedes"], os.path.basename(path)), (1, "", "card-record-1.record.json"))
        marker = os.path.join(self.state, ok.SIGNING_STATE)
        self.assertEqual(json.load(open(marker)), {"schema": ok.SCHEMA_SIGNING_STATE, "root": self.root})
        self.assertEqual(oct(os.stat(marker).st_mode & 0o777), "0o600")
        self.assertEqual(self.current(path)["sequence"], 1, "the consumer's own check accepts it")
        self.assertEqual(os.listdir(self.out), ["card-record-1.record.json"])

    def test_each_run_continues_the_log_and_supersedes_the_last(self):
        first, first_path = self.sign(first=True)
        second, second_path = self.sign()
        self.assertEqual((second["sequence"], second["supersedes"]), (2, ok.card_record_digest(first)))
        self.assertEqual(self.current(second_path)["sequence"], 2)
        with self.assertRaisesRegex(ok.Refused, "not the newest the root signed \\(sequence 1 of 2\\)"):
            self.current(first_path)

    def test_registry_fingerprint_is_in_the_signed_current_record(self):
        digest = "a" * 64
        _, path = self.sign(first=True, registry_fingerprint=digest)
        self.assertEqual(ok.card_registry_fingerprint(self.current(path)), digest)
        with open(path) as file:
            tampered = json.load(file)
        tampered["record"]["tool"] = ok.card_record_tool("b" * 64)
        with self.assertRaisesRegex(ok.Refused, "signature does not verify"):
            ok.verify_card_record(tampered, self.root)

    def test_enrolled_card_writer_refuses_to_drop_registry_fingerprint(self):
        digest = "a" * 64
        _, path = self.sign(first=True, registry_fingerprint=digest)
        log = os.path.join(self.state, ok.SIGNING_RECORD)
        with open(log, "rb") as file:
            before = file.read()
        with self.assertRaisesRegex(ok.Refused, "must carry the latest KMS DKEK registry fingerprint"):
            self.sign()
        with open(log, "rb") as file:
            self.assertEqual(file.read(), before)
        self.assertEqual(os.listdir(self.out), [os.path.basename(path)])
        self.assertEqual(self.sign(registry_fingerprint=digest)[0]["sequence"], 2)

    def test_refusals_change_nothing(self):
        with self.assertRaisesRegex(ok.Refused, "has no regalia-signing-state.json"):
            self.sign()                                          # not first, and no marker
        self.sign(first=True)
        with self.assertRaisesRegex(ok.Refused, "--first-card-record is for a state directory with no signing record"):
            self.sign(first=True)
        before = (sorted(os.listdir(self.out)), open(os.path.join(self.state, ok.SIGNING_RECORD)).read())
        with self.assertRaisesRegex(ok.Refused, "the confirmation typed is not \"2 [0-9a-f]{8}\": nothing was signed"):
            self.sign(confirm="2 00000000")
        other = os.path.join(self.d, "other.json")
        with open(other, "w") as f:
            json.dump(dict(json.load(open(self.imports[1])), key="00" * 32), f)
        with self.assertRaisesRegex(ok.Refused, "the two release cards hold different keys"):
            self.sign(imports=[self.imports[0], other])
        bench = os.path.join(self.d, "bench.json")
        cards = json.load(open(self.cards))
        cards["owner_keys"][0]["serial"] = "35718625"
        for item in cards["ownerauth_recipients"] + cards["ssh_signers"]:
            if item["serial"] == "40000001":
                item["serial"] = "35718625"
        with open(bench, "w") as f:
            json.dump(cards, f)
        with self.assertRaisesRegex(ok.Refused, "a bench YubiKey is named"):
            self.sign(cards=bench)
        self.assertEqual((sorted(os.listdir(self.out)), open(os.path.join(self.state, ok.SIGNING_RECORD)).read()), before)

    def test_a_marker_without_a_card_record_line_is_not_this_writers(self):
        with open(os.path.join(self.state, ok.SIGNING_STATE), "w") as f:
            json.dump({"schema": ok.SCHEMA_SIGNING_STATE, "root": self.root}, f)
        os.chmod(os.path.join(self.state, ok.SIGNING_STATE), 0o600)
        with open(os.path.join(self.state, ok.SIGNING_RECORD), "w") as f:
            f.write(json.dumps({"kind": "manifest", "epoch": 1}) + "\n")
        os.chmod(os.path.join(self.state, ok.SIGNING_RECORD), 0o600)
        with self.assertRaisesRegex(ok.Refused, "has a marker but no card-record line"):
            self.sign()

    def test_a_crash_before_the_line_is_discarded_and_signed_again(self):
        """The first run crashes after the marker and the pending record, before its line: a rerun with the flag
        accepts this root's marker, discards the pending record (no line names it) and signs record 1 again."""
        with unittest.mock.patch.object(ok, "append_card_record_line", side_effect=OSError("power cut")):
            with self.assertRaisesRegex(OSError, "power cut"):
                self.sign(first=True)
        self.assertEqual(os.listdir(self.out), ["card-record-1.pending.json"])
        self.assertFalse(os.path.exists(os.path.join(self.state, ok.SIGNING_RECORD)))
        record, path = self.sign(first=True)
        self.assertEqual((record["sequence"], os.listdir(self.out)), (1, ["card-record-1.record.json"]))
        self.assertEqual(self.current(path)["sequence"], 1)

    def test_the_writer_reads_the_log_as_strictly_as_the_reader(self):
        """d9 on #128: a log the reader would refuse (here, a gap) is refused before anything is asked or signed."""
        self.sign(first=True)
        self.sign()
        log = os.path.join(self.state, ok.SIGNING_RECORD)
        lines = open(log).read().splitlines()
        with open(log, "w") as f:
            f.write(lines[1] + "\n")                           # line 1 lost: 2 alone
        os.chmod(log, 0o600)
        with self.assertRaisesRegex(ok.Refused, "not 1..1 without a gap"):
            self.sign()
        self.assertEqual(self.asked, 0, "refused before the confirmation and the shares")

    def test_a_torn_or_forged_pending_record_never_strands_the_writer(self):
        """d9 on #128: a pending record no line names is deleted; one the log names but that is damaged (torn, or with a
        bad signature) is moved aside, the run refused, and the next run signs the following record superseding it."""
        record, _ = self.sign(first=True)
        torn = os.path.join(self.out, "card-record-2.pending.json")
        with open(torn, "w") as f:
            f.write('{"record": {"seq')                         # the next run's write, cut short: no line names 2
        second, _ = self.sign()
        self.assertEqual(second["sequence"], 2)
        self.assertNotIn("card-record-2.pending.json", os.listdir(self.out))
        # the log names 3, but its released file is lost and the pending copy damaged
        with unittest.mock.patch.object(ok.os, "rename", side_effect=OSError("power cut")):
            with self.assertRaises(OSError):
                self.sign()
        pending = os.path.join(self.out, "card-record-3.pending.json")
        document = json.load(open(pending))
        document["signature"] = "00" * 64                     # a bad signature: never released
        with open(pending, "w") as f:
            json.dump(document, f)
        with self.assertRaisesRegex(ok.Refused, "card record 3 is on the log but its file is damaged \\(kept as card-record-3.damaged.json\\): "
                                    "run again to sign 4, superseding it"):
            self.sign()
        self.assertIn("card-record-3.damaged.json", os.listdir(self.out))
        with open(pending, "w") as f:                           # damaged again at the same sequence: both copies kept
            f.write("{")
        with self.assertRaisesRegex(ok.Refused, "kept as card-record-3.damaged.1.json"):
            self.sign()
        self.assertEqual(json.load(open(os.path.join(self.out, "card-record-3.damaged.json")))["signature"], "00" * 64)
        fourth, path = self.sign()
        lines = [json.loads(l) for l in open(os.path.join(self.state, ok.SIGNING_RECORD))]
        self.assertEqual((fourth["sequence"], fourth["supersedes"]), (4, lines[2]["digest"]))
        self.assertEqual(self.current(path)["sequence"], 4)

    def test_a_first_run_that_logged_its_line_is_released_without_the_flag(self):
        with unittest.mock.patch.object(ok.os, "rename", side_effect=OSError("power cut")):
            with self.assertRaises(OSError):
                self.sign(first=True)
        with self.assertRaisesRegex(ok.Refused, "run again WITHOUT --first-card-record to release it"):
            self.sign(first=True)
        record, path = self.sign()
        self.assertEqual((record["sequence"], self.recovered, os.path.basename(path)), (1, True, "card-record-1.record.json"))
        self.assertEqual(self.current(path)["sequence"], 1)

    def test_a_first_run_that_crashed_with_an_empty_log_is_finished_as_the_first(self):
        """CodeRabbit on #187: _append_line creates the log (O_CREAT) before it writes the line, so a crash between the
        two leaves a zero-byte log beside the marker. Neither path took it: --first-card-record refused an existing log
        and a plain run refused a log with no line. The empty log is no history: the rerun with the flag finishes it."""
        def crash(state_dir, *args, **kwargs):
            os.close(os.open(os.path.join(state_dir, ok.SIGNING_RECORD), os.O_WRONLY | os.O_CREAT, 0o600))
            raise OSError("power cut")
        with unittest.mock.patch.object(ok, "append_card_record_line", side_effect=crash):
            with self.assertRaises(OSError):
                self.sign(first=True)
        self.assertEqual(os.path.getsize(os.path.join(self.state, ok.SIGNING_RECORD)), 0)
        with self.assertRaisesRegex(ok.Refused, "has a marker but no card-record line"):
            self.sign()
        record, path = self.sign(first=True)
        self.assertEqual((record["sequence"], os.path.basename(path)), (1, "card-record-1.record.json"))
        self.assertEqual(os.listdir(self.out), ["card-record-1.record.json"])
        self.assertEqual(self.current(path)["sequence"], 1)

    def test_a_log_that_is_not_empty_is_history_even_without_a_line(self):
        self.sign(first=True)
        log = os.path.join(self.state, ok.SIGNING_RECORD)
        for content in (b"\n", b'{"kind": "card-rec'):            # a newline, a partial line: neither is empty
            with open(log, "wb") as f:
                f.write(content)
            with self.assertRaisesRegex(ok.Refused, "--first-card-record is for a state directory with no signing record"):
                self.sign(first=True)
        os.unlink(os.path.join(self.state, ok.SIGNING_STATE))
        open(log, "wb").close()                                  # empty, but no marker beside it: not a crash this writer left
        with self.assertRaisesRegex(ok.Refused, "--first-card-record is for a state directory with no signing record"):
            self.sign(first=True)

    def test_the_two_release_imports_are_two_cards(self):
        with self.assertRaisesRegex(ok.Refused, "both --release-import files are for card 40000003"):
            self.sign(first=True, imports=[self.imports[0], self.imports[0]])

    def test_every_new_name_is_made_durable(self):
        """d9 on #128: the directories are synced after the pending file, the marker, the log line and the release."""
        synced = []
        with unittest.mock.patch.object(ok, "_fsync_dir",
                                        side_effect=lambda path: synced.append(os.path.basename(os.path.realpath(path)))):
            self.sign(first=True)
        self.assertEqual(synced, ["out", "state", "state", "out"])

    def test_a_visible_log_append_must_sync_before_envelope_release(self):
        self.sign(first=True)
        log = os.path.join(self.state, ok.SIGNING_RECORD)
        with open(log, "rb") as file:
            previous = file.read()
        real_sync = os.fsync

        def refuse_new_log(fd):
            info = os.fstat(fd)
            if os.path.samestat(info, os.stat(log)) and info.st_size > len(previous):
                raise OSError("card record log file sync interrupted")
            real_sync(fd)

        with unittest.mock.patch.object(ok.os, "fsync", side_effect=refuse_new_log):
            with self.assertRaisesRegex(OSError, "card record log file sync interrupted"):
                self.sign()
            with open(log, "rb") as file:
                complete = file.read()
            self.assertEqual(json.loads(complete[len(previous):])["sequence"], 2)
            with self.assertRaisesRegex(OSError, "card record log file sync interrupted"):
                self.sign()
            self.assertEqual(self.asked, 0)
            self.assertIn("card-record-2.pending.json", os.listdir(self.out))
            self.assertNotIn("card-record-2.record.json", os.listdir(self.out))
            with open(log, "rb") as file:
                self.assertEqual(file.read(), complete)
        record, path = self.sign()
        self.assertTrue(self.recovered)
        self.assertEqual(self.asked, 0)
        self.assertEqual(self.current(path), record)

    def test_a_crash_after_the_line_is_released_by_the_rerun(self):
        """The line is logged, the release (rename) never happened: the rerun releases exactly that record, and signs
        nothing new."""
        self.sign(first=True)
        real_rename = os.rename
        with unittest.mock.patch.object(ok.os, "rename", side_effect=OSError("power cut")):
            with self.assertRaisesRegex(OSError, "power cut"):
                self.sign()
        self.assertIn("card-record-2.pending.json", os.listdir(self.out))
        lines = open(os.path.join(self.state, ok.SIGNING_RECORD)).read().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIs(ok.os.rename, real_rename)
        sync_directory = ok._fsync_dir

        def refuse_log_parent(path):
            if os.path.realpath(path) == self.state:
                raise OSError("card signing log parent sync interrupted")
            sync_directory(path)

        with unittest.mock.patch.object(ok, "_fsync_dir", side_effect=refuse_log_parent):
            with self.assertRaisesRegex(OSError, "card signing log parent sync interrupted"):
                self.sign()
        self.assertIn("card-record-2.pending.json", os.listdir(self.out))
        self.assertNotIn("card-record-2.record.json", os.listdir(self.out))
        record, path = self.sign()
        self.assertEqual((record["sequence"], os.path.basename(path), self.recovered), (2, "card-record-2.record.json", True))
        self.assertEqual(len(open(os.path.join(self.state, ok.SIGNING_RECORD)).read().splitlines()), 2, "nothing new was logged")
        self.assertEqual(self.current(path)["sequence"], 2)


if __name__ == "__main__":
    unittest.main()
