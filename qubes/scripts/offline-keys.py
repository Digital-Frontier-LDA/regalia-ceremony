#!/usr/bin/env python3
"""offline-keys.py — the offline keys of ADR-0002 D28 (regalia#559, regalia-ceremony#111): the membership root, the
three boot-image signing keys and the anchor policy authority K_A (regalia-kms#361), generated as software keys on
the air-gapped ceremony laptop, held by one Shamir share set of their own (separate from break-glass), and backed up
to the break-glass key.

    python3 -Es offline-keys.py generate --threshold K --shares N --out DIR --breakglass-recipient FILE
    python3 -Es offline-keys.py verify-forms --sealed FILE --shares-file FILE [--partial]   (the forms typed back on stdin)
    python3 -Es offline-keys.py sign --sealed FILE --who NAME --out DIR --tool-root DIR --tool-digest HEX [--output FILE]…
                                     --exec /usr/bin/python3 -Es -m deploy.baremetal.(manifest|uki) sign …
                                          (the k shares on standard input, one per line)
    python3 -Es offline-keys.py tree-digest --root DIR
    python3 -Es offline-keys.py ownerauth --sealed FILE --nodes a,b,c --yk-keys FILE --breakglass-recipient FILE
                                   --card-record FILE --state-dir DIR --out DIR
                                          (the k shares on standard input: the root signs the record)
    python3 -Es offline-keys.py ownerauth-verify --record FILE --sealed FILE --dir DIR --yubikey-serial N [--gnupghome DIR]   (each YubiKey)
    python3 -Es offline-keys.py ownerauth-verify --record FILE --dir DIR --summary --sealed FILE   (the k shares on standard input:
                                          the entries are authenticated and the root signs ownerauth-verified.record.json)
    python3 -Es offline-keys.py card-record --sealed FILE --cards FILE --release-import FILE --release-import FILE
                                     --state-dir DIR --out DIR [--first-card-record]
    python3 -Es offline-keys.py card-record --sealed FILE --rebuild-from-disc DISC/card-record-N.record.json
                                     --pin-dir DIR --state-dir EMPTY --out DIR (--chain C --tool-root DIR --tool-digest HEX | --before-genesis)
                                          (a lost state dir; after genesis the chain bounds it, before it only the sheet)
                                          (the k shares on standard input; the confirmation from the terminal)
    python3 -Es offline-keys.py verify-record --record FILE --sealed FILE
    python3 -Es offline-keys.py genesis-check --record offline-keys.record.json --sealed FILE [--typed-anchor]
                                          (#134: as regalia-kms propose --genesis takes it; the typed K_A fingerprint on stdin)


CURRENT LIMITATIONS (2026-10-04; each item is tracked, and is removed here when it is lifted):
  * Tested on the dev qube and in CI only. Software GnuPG homes stand in for the owner cards, and nothing here has
    run on the ceremony laptop or against a real card's keys (regalia-ceremony#123).
  * Step c generates the owner cards' SIG, DEC and AUT keys (ADR-0002 D30.7) and writes $WORK/cards/owner-cards.gpg.
    ownerauth (step a) refuses to make authorizations if either that public-key export or the root-signed card record
    from step k is missing (#122).
  * Step r imports the release key (D29.2/D30) onto both release cards and supplies their import facts. D30.6 still
    requires hardware measurements before relying on the ceremony. Real-card ownerauth verification and release
    import and touch measurements remain open (#123). The touch-required release-check signature from each release
    card is still pending (#124).
  * K_A (anchor-policy, regalia-kms#361) is generated, sealed, split and backed up with the others, and its public key
    is output (ANCHOR-POLICY-ENTRY) for the genesis manifest. sign hands it only to regalia-kms's K_A signer
    (anchorpolicy approve-first, approve, approve-increment), which is in review there (regalia-kms#464): until that
    merges, the module these entries name does not exist in a released tree and K_A signs nothing. The signer's r||s
    form and low-S are its own, tested there.
  * A sealed file made before K_A (four keys) still opens, but holds no K_A, and nothing adds K_A to an existing set:
    K_A comes only with a new set (generate). No ceremony has run, so no such file is in use.
  * ceremony.sh step k runs card-record with the owner-card facts from step c and both release-card import facts
    from step r. owner-cards.py writes and checks the owner-card attestation certificates. The signed record carries
    the SHA-256 digests of their DER bytes. The writer validates the supplied facts and records the release imports as
    unattested. Before signing a new record, it checks the typed sequence and first eight hex digits of the digest.
    The operator separately compares the displayed card serials and key details with the ceremony sheet.
  * A lost state directory is rebuilt with --rebuild-from-disc (regalia-kms#406). Before genesis it is bounded only by
    the sheet's values: nothing arbitrates a fork, and a root reconstructed elsewhere could sign a later record this
    laptop never sees. After genesis the chain's card_record pin bounds it, and every reader must take that pin. The
    manifest signatures lost with the directory are evidenced by the chain and the ceremony log, not the laptop.
  * sign hands keys only to regalia-kms's manifest sign, uki.py sign and the K_A signer's three subcommands. Any other
    signing purpose needs a new allow-list entry and a reviewed change here.

THE SHAPE. SLIP-39 splits a 128- or 256-bit master secret and ssss one short line, and neither holds an RSA private
key. So, as a KMS splits its unseal key and not the keys it protects: one 256-bit OFFLINE MASTER SECRET is split
k-of-n with SLIP-39 (shamir-mnemonic, pinned), and the five keys are sealed under a key derived from it:
  * offline-keys.sealed.json      AES-256-GCM over the key bundle, under HKDF-SHA256(master, "…/v1 seal"), with the
                                  public header (each key's name, algorithm and SubjectPublicKeyInfo, and the
                                  master's id) as its additional data. Public: stored openly, like a DKEK blob (D19).
                                  Symmetric, so nothing here waits for a quantum computer.
  * offline-shares.txt            the SLIP-39 shares (0600), copied by hand onto the holders' forms (D12). Every
                                  k-subset is reconstruct-verified (all of them up to 200 combinations, else 200 drawn
                                  at random), and a (k-1)-subset must recover nothing. That proves the split, not the
                                  copies: verify-forms then takes every form typed back (each must pass SLIP-39's
                                  checksum and equal its share, and a typed-back k-subset must rebuild THIS master),
                                  and only then shreds this file (regalia-kms-d9 on #114). A copying slip is found
                                  while the shares still exist, not at the first signing session.
  * offline-keys.breakglass.age   the key bundle itself, encrypted with age to the break-glass recipient (D28.1's
                                  backup: a lost offline set never strands the fleet). The plaintext reaches age on
                                  stdin, and the file must hold none of it in the clear.
  * offline-keys.record.json      what was made (the publics, k and n, the SLIP-39 identifier, the master id, both
                                  files' SHA-256, and that each key signed a fresh challenge its published public key
                                  verifies), signed by the new root key in this same session, over
                                  RECORD_DOMAIN + its canonical bytes. No record domain can begin a membership
                                  signing input (regalia-kms: b"regalia-membership/v1\\0"), nor the reverse.

THE KEYS. root: Ed25519 (regalia-kms root-key.json takes {"alg": "ed25519", "key": "<hex>"}); pcr-initrd, pcr-system,
secure-boot: RSA-2048, the boot image's keys of regalia#554 under the labels hsm-signing-key.sh gave them.
anchor-policy (K_A): ECDSA P-256, the anchor policy authority (regalia-kms#361, ADR-0002 D28 via regalia#567). It
signs offline only: system-key policy approvals and single-use rotation-counter increments, never the initrd key.
Its public key is pinned immutably at genesis, so losing it means a new genesis: it is held, restored and tested
as the other four are.

A SIGNING SESSION (sign). The shares come on standard input, one per line, never on the command line: exactly the
set's threshold of them, each once, of the set the sealed file names (refused by its SLIP-39 identifier before they
are combined, then by its master id), or nothing is opened. Nothing signs raw bytes: a key is only ever handed to the
regalia-kms tool that checks what it signs (regalia-kms-24, -d9 and -1e on #115):
  * the root, only to `manifest sign --signer root --key-fd {keyfd:root} --offline-session {session}`, which still makes
    every check it makes for a token-held root (the chain, the transition, the measurement step, the typed confirmation);
  * the three boot keys together, only to `uki.py sign --initrd-key-fd {keyfd:pcr-initrd} --system-key-fd
    {keyfd:pcr-system} --secure-boot-key-fd {keyfd:secure-boot} --offline-session {session}`, which makes both PCR 11
    signatures and the Secure Boot signature and checks each;
  * K_A alone, only to `anchorpolicy approve-first|approve|approve-increment --key-fd {keyfd:anchor-policy}
    --offline-session {session} --root-key {root} --state-dir {state}` (regalia-kms#361), each subcommand its own
    entry: it refuses a key that is not the pinned K_A, verifies every signature before printing, prints on stdout only.
  The root's and K_A's tools also take `--root-key {root}`, filled with THIS sealed set's root (never typed), and
  `--state-dir {state}`, filled with sign's own --state-dir once that directory's marker names that root (checked
  before a share is read): the root's signing record is the one its shares opened.
  Each runs as `/usr/bin/python3 -Es -m <module> <subcommand> …` from a regalia-kms tree whose digest (every file under
  deploy/; `tree-digest` prints it) must equal --tool-digest, typed from the ceremony image's build evidence; with its
  environment cleared to PATH and LC_ALL, stdin /dev/null (manifest sign reads its confirmation from /dev/tty), and
  that tree as its working directory. Each key reaches it as a sealed memfd, its number substituted for {keyfd:NAME},
  closed after the command; never a file. {session} is a fresh 128-bit id that both tools' records and this one carry.
  The session record is written first, whatever the command did, and then any refusal: who, the keys, the command as
  typed, the tree and its digest, the exit status, the SHA-256 of its stdout and stderr (passed through to the
  operator as they come) and of every --output it was to write, any file in the RAM directory written meanwhile that
  holds a private key, there or in /tmp or /dev/shm (refused, and named), the tool tree's digest again after the
  command (refused if it changed), the share numbers used, the set's identifier and master id; signed by the
  root over RECORD_DOMAIN, as at generation. What a tool could still keep of a key is bounded by the laptop: no
  network, RAM only, no swap, and the process's end.

WHERE IT RUNS. DIR must be a RAM file system (tmpfs or ramfs) and swap must be off: the keys and the master secret
must never reach a disk. CEREMONY_ALLOW_NONTMPFS=1 and CEREMONY_ALLOW_SWAP=1 are for tests. Key material and the
master are kept in bytearrays where this code holds them, and zeroed when done; Python and the libraries it calls
may hold copies this cannot reach. So do the share mnemonics, which are Python strings until the process exits:
all n of them are the master. What bounds all of these is that the process ends, in RAM, on a laptop with no swap.
"""
import argparse
import base64
import datetime
import hashlib
import importlib.util
import itertools
import json
import os
import random
import re
import secrets
import struct
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace

SCHEMA_BUNDLE = "regalia.offline-keys/v1"
SCHEMA_SEALED = "regalia.offline-keys-sealed/v1"
SCHEMA_RECORD = "regalia.offline-keys-record/v1"
# regalia-avz: each root-signed record kind signs under its own domain, its schema NUL-terminated, so a signature of one
# kind can never verify as another, whatever a verifier's field checks. The domain shared until then is retired and
# accepted nowhere (RETIRED_RECORD_DOMAIN: tests only). A verifier takes the domain of the kind ITS CALLER names, never
# of the schema the record carries: an input that chose its domain would choose its verifier.
RETIRED_RECORD_DOMAIN = b"regalia-ceremony-record/v1\0"
RECORD_DOMAIN = b"regalia.offline-keys-record/v1\0"     # SCHEMA_RECORD's: generate, forms-verified, session, ownerauth-verified
MEMBERSHIP_DOMAIN = b"regalia-membership/v1\0"       # regalia-kms deploy/baremetal/membership.py DOMAIN
KEYS = (("root", "ed25519"), ("pcr-initrd", "rsa-2048"), ("pcr-system", "rsa-2048"), ("secure-boot", "rsa-2048"),
        ("anchor-policy", "ecdsa-p256"),     # K_A, the anchor policy authority (regalia-kms#361, ADR-0002 D28 via regalia#567)
        ("ownerauth-recovery", "age-pq"))    # the owner authorizations' SOPS recovery copy (regalia-kms#242, owner 2026-10-05)


class AgeIdentity:
    """An age identity held in the key map: `identity` (AGE-SECRET-KEY-PQ-1…, secret) and `recipient` (age1pq1…)."""

    def __init__(self, identity, recipient):
        self.identity, self.recipient = identity, recipient


def new_age_identity(run=subprocess.run):
    """age-keygen -pq (age >= 1.3: ML-KEM-768 + X25519), its output captured, never a file. A classical identity is
    made only in a simulation on an older age (CEREMONY_ALLOW_CLASSICAL_BREAKGLASS, as for the break-glass key)."""
    done = run(["age-keygen", "-pq"], capture_output=True)
    if done.returncode != 0:
        require(os.environ.get("CEREMONY_ALLOW_CLASSICAL_BREAKGLASS") == "1" and os.environ.get("CEREMONY_SIMULATE") == "1",
                "age-keygen cannot make a post-quantum identity (age >= 1.3 is needed): the recovery identity is post-quantum")
        done = run(["age-keygen"], capture_output=True)
        require(done.returncode == 0, "age-keygen did not make an identity")
    text = done.stdout.decode() if isinstance(done.stdout, bytes) else done.stdout
    identity = [line for line in text.splitlines() if line.startswith("AGE-SECRET-KEY-")]
    recipient = [line.split(":", 1)[1].strip() for line in text.splitlines() if line.startswith("# public key:")]
    require(len(identity) == 1 and len(recipient) == 1, "age-keygen's output holds no single identity and public key")
    return AgeIdentity(identity[0], breakglass_recipient(recipient[0], "the recovery identity"))
FILES = ("offline-keys.sealed.json", "offline-shares.txt", "offline-keys.breakglass.age", "offline-keys.record.json")
MAX_SUBSETS = 200
TOOL = "offline-keys.py/1"


class Refused(Exception):
    pass


def require(cond, message):
    if not cond:
        raise Refused(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def zero(buf):
    if isinstance(buf, bytearray):
        buf[:] = bytes(len(buf))


def hkdf(master, info, length=32):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(bytes(master))


def master_id(master):
    return hkdf(master, b"regalia-offline-keys/v1 id", 16).hex()


# ---- where it runs ----------------------------------------------------------------------------------

def fs_type(path):
    """The file system type of the mount that holds `path` (the longest mount point that is a prefix of it)."""
    real, best, kind = os.path.realpath(path), "", None
    with open("/proc/mounts") as f:
        for line in f:
            fields = line.split()
            if len(fields) < 3:
                continue
            point = fields[1].replace("\\040", " ")
            if (real == point or real.startswith(point.rstrip("/") + "/")) and len(point) >= len(best):
                best, kind = point, fields[2]
    return kind


def swap_in_use():
    with open("/proc/swaps") as f:
        return [line.split()[0] for line in f.read().splitlines()[1:] if line.strip()]


def check_place(out):
    kind = fs_type(out)
    require(kind in ("tmpfs", "ramfs") or os.environ.get("CEREMONY_ALLOW_NONTMPFS") == "1",
            "%s is on %s, not a RAM file system: the offline keys never touch a disk" % (out, kind))
    swaps = swap_in_use()
    require(not swaps or os.environ.get("CEREMONY_ALLOW_SWAP") == "1",
            "swap is on (%s): a page of a key could be written to it. Turn swap off (swapoff -a) first" % ", ".join(swaps))


# ---- the keys ---------------------------------------------------------------------------------------

def new_keys(run=subprocess.run):
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    keys = {}
    for name, alg in KEYS:
        if alg == "age-pq":
            keys[name] = new_age_identity(run)
        elif alg == "ed25519":
            keys[name] = ed25519.Ed25519PrivateKey.generate()
        elif alg == "ecdsa-p256":
            keys[name] = ec.generate_private_key(ec.SECP256R1())
        else:
            keys[name] = rsa.generate_private_key(65537, 2048)
    return keys


def publics(keys):
    from cryptography.hazmat.primitives import serialization
    out = {}
    for name, alg in KEYS:
        if alg == "age-pq":
            out[name] = {"alg": alg, "recipient": keys[name].recipient}
            continue
        spki = keys[name].public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        out[name] = {"alg": alg, "spki": base64.b64encode(spki).decode()}
    return out


def age_round_trip(identity, recipient, run=subprocess.run):
    """A fresh challenge encrypted to `recipient` and decrypted with `identity`, the identity handed to age through a
    memfd (never a file). True when the challenge comes back."""
    challenge = secrets.token_bytes(32)
    sealed = run(["age", "-r", recipient], input=challenge, capture_output=True)
    require(sealed.returncode == 0, "age could not encrypt to the recovery recipient")
    fd = os.memfd_create("age-identity", os.MFD_CLOEXEC)
    try:
        os.write(fd, identity.encode() + b"\n")
        os.lseek(fd, 0, os.SEEK_SET)
        opened = run(["age", "-d", "-i", "/dev/fd/%d" % fd], input=sealed.stdout, capture_output=True, pass_fds=(fd,))
    finally:
        os.close(fd)
    return opened.returncode == 0 and opened.stdout == challenge


def operation_proofs(keys, run=subprocess.run):
    """Each key signs a fresh challenge as it will be used (Ed25519 for the root; RSA PKCS#1 v1.5 with SHA-256, as
    sbsign and systemd-measure sign) and the signature must verify under the public key the sealed header will
    publish: a header that does not match its bundle is found here, not at the first kernel signing (regalia-kms-d9
    on #114). Returns {name: "verified"}."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    out, published = {}, publics(keys)
    for name, alg in KEYS:
        if alg == "age-pq":                     # the recovery identity opens what is sealed to the published recipient
            require(age_round_trip(keys[name].identity, published[name]["recipient"], run),
                    "key %s does not open what is sealed to the recipient that would be published" % name)
            out[name] = "verified"
            continue
        challenge = secrets.token_bytes(32)
        public = serialization.load_der_public_key(base64.b64decode(published[name]["spki"]))
        try:
            if alg == "ed25519":
                public.verify(keys[name].sign(challenge), challenge)
            elif alg == "ecdsa-p256":           # as a TPM PolicyAuthorize signature is made: ECDSA over SHA-256
                public.verify(keys[name].sign(challenge, ec.ECDSA(hashes.SHA256())), challenge, ec.ECDSA(hashes.SHA256()))
            else:
                public.verify(keys[name].sign(challenge, padding.PKCS1v15(), hashes.SHA256()), challenge, padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            raise Refused("key %s does not sign for the public key that would be published" % name) from None
        out[name] = "verified"
    return out


def root_fingerprint(entry):
    """The root's fingerprint as the operator types it at `manifest sign --genesis` and `enrol check`: SHA-256 of the
    raw 32-byte Ed25519 public key, 64 hex (regalia-kms#360). The record carries it, signed by that very root, so it is
    typed from the record and not read back from the tool asking for it."""
    return hashlib.sha256(bytes.fromhex(entry["key"])).hexdigest()


def anchor_policy_entry(keys):
    """K_A's public key as regalia-kms's v4 manifest types an ECDSA P-256 key: {"alg": "ecdsa-p256", "key": "04 || X || Y"},
    130 hex (membership.typed_key). The genesis manifest pins it immutably (regalia-kms#361; its field name is settled
    there), so the ceremony outputs it for propose --genesis."""
    from cryptography.hazmat.primitives import serialization
    point = keys["anchor-policy"].public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return {"alg": "ecdsa-p256", "key": point.hex()}


def anchor_fingerprint(entry):
    """K_A's fingerprint as the operator writes it on the ceremony sheet at step o and types it back at the genesis step
    (regalia-ceremony#134): SHA-256 of the 65-byte uncompressed P-256 point, 64 hex, the value regalia-kms's
    `propose --genesis` shows beside K_A."""
    return hashlib.sha256(bytes.fromhex(entry["key"])).hexdigest()


def root_entry(keys):
    from cryptography.hazmat.primitives import serialization
    raw = keys["root"].public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"alg": "ed25519", "key": raw.hex()}


def bundle_bytes(keys):
    """The key bundle, PKCS#8 each, as a bytearray (zeroed by the caller)."""
    from cryptography.hazmat.primitives import serialization
    out = {"schema": SCHEMA_BUNDLE, "keys": {}}
    for name, alg in KEYS:
        if alg == "age-pq":
            out["keys"][name] = {"alg": alg, "identity": keys[name].identity}
            continue
        der = keys[name].private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        out["keys"][name] = {"alg": alg, "pkcs8": base64.b64encode(der).decode()}
    return bytearray(canonical(out))


def seal(master, keys, identifier):
    """The sealed file. Its header names the SLIP-39 set's identifier, so a session refuses shares of another set
    by name before combining them (regalia-kms-d9 on #114)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    header = {"schema": SCHEMA_SEALED, "master_id": master_id(master), "slip39_identifier": identifier, "publics": publics(keys)}
    nonce = secrets.token_bytes(12)
    plain = bundle_bytes(keys)
    key = bytearray(hkdf(master, b"regalia-offline-keys/v1 seal"))
    try:
        ciphertext = AESGCM(bytes(key)).encrypt(nonce, bytes(plain), canonical(header))
    finally:
        zero(key)
        zero(plain)
    return dict(header, nonce=nonce.hex(), ciphertext=base64.b64encode(ciphertext).decode())


def unseal(master, sealed):
    """The key bundle (a dict of the five PKCS#8 keys) from the sealed file and a master secret, or Refused."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    require(sealed.get("schema") == SCHEMA_SEALED, "not a sealed offline-key file")
    require(master_id(master) == sealed["master_id"], "these shares rebuild another master secret than the one this file was sealed under")
    header = {k: sealed[k] for k in ("schema", "master_id", "slip39_identifier", "publics")}
    key = bytearray(hkdf(master, b"regalia-offline-keys/v1 seal"))
    try:
        plain = AESGCM(bytes(key)).decrypt(bytes.fromhex(sealed["nonce"]), base64.b64decode(sealed["ciphertext"]), canonical(header))
    except InvalidTag:
        raise Refused("the sealed file does not open under this master secret (altered, or another set)") from None
    finally:
        zero(key)
    return json.loads(plain)


# ---- the share set ----------------------------------------------------------------------------------

def split(master, threshold, shares):
    from shamir_mnemonic import combine_mnemonics, generate_mnemonics
    from shamir_mnemonic.share import Share
    mnemonics = generate_mnemonics(1, [(threshold, shares)], bytes(master))[0]
    subsets = list(itertools.combinations(range(shares), threshold))
    if len(subsets) > MAX_SUBSETS:
        subsets = random.SystemRandom().sample(subsets, MAX_SUBSETS)
    for subset in subsets:
        require(combine_mnemonics([mnemonics[i] for i in subset]) == bytes(master),
                "shares %s did not rebuild the master secret: nothing is handed out" % ",".join(str(i + 1) for i in subset))
    try:
        rebuilt = combine_mnemonics(mnemonics[:threshold - 1])
    except Exception:          # noqa: BLE001 - shamir-mnemonic refuses too few shares with its own error
        rebuilt = None
    require(rebuilt != bytes(master), "%d shares rebuilt the master secret: the threshold is not %d" % (threshold - 1, threshold))
    return mnemonics, Share.from_mnemonic(mnemonics[0]).identifier


# ---- generate ---------------------------------------------------------------------------------------

def generate(threshold, shares, out, recipient_file, now=None, run=subprocess.run):
    require(isinstance(threshold, int) and isinstance(shares, int) and 2 <= threshold <= shares <= 16,
            "the scheme is k-of-n with 2 <= k <= n <= 16 (D13)")
    require(os.path.isdir(out), "--out %s is not a directory" % out)
    for name in FILES:
        require(not os.path.lexists(os.path.join(out, name)), "%s already exists: nothing is overwritten" % os.path.join(out, name))
    check_place(out)
    with open(recipient_file) as f:
        recipient = breakglass_recipient(f.readline().strip(), recipient_file)

    keys = new_keys(run)
    proofs = operation_proofs(keys, run)
    master = bytearray(secrets.token_bytes(32))
    try:
        mnemonics, identifier = split(master, threshold, shares)
        sealed = seal(master, keys, identifier)
        mid = master_id(master)
    finally:
        zero(master)

    # the break-glass copy: the bundle on age's stdin, never in a file of ours
    plain = bundle_bytes(keys)
    tmp = os.path.join(out, ".offline-keys.breakglass.age.tmp")
    try:
        done = run(["age", "-r", recipient, "-o", tmp], input=bytes(plain), capture_output=True)
        require(done.returncode == 0, "age could not encrypt to the break-glass recipient: %s" % done.stderr.decode(errors="replace").strip()[-200:])
        with open(tmp, "rb") as f:
            written = f.read()
        require(written.startswith(b"age-encryption.org/v1"), "age wrote no age file")
        for entry in json.loads(bytes(plain))["keys"].values():
            secret = entry["identity"].encode() if "identity" in entry else None
            require(secret not in written if secret else (entry["pkcs8"].encode() not in written and base64.b64decode(entry["pkcs8"]) not in written),
                    "the break-glass file holds a key in the clear")
        os.rename(tmp, os.path.join(out, FILES[2]))
    finally:
        zero(plain)
        if os.path.lexists(tmp):
            os.unlink(tmp)

    def write(name, data, mode):
        fd = os.open(os.path.join(out, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

    write(FILES[0], canonical(sealed) + b"\n", 0o644)
    write(FILES[1], ("".join(m + "\n" for m in mnemonics)).encode(), 0o600)
    files = {}
    for name in (FILES[0], FILES[2]):
        with open(os.path.join(out, name), "rb") as f:
            files[name] = hashlib.sha256(f.read()).hexdigest()
    at = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    record = {"schema": SCHEMA_RECORD, "event": "generate", "threshold": threshold, "shares": shares,
              "slip39_identifier": identifier, "master_id": mid, "publics": sealed["publics"], "root_entry": root_entry(keys),
              "anchor_policy_entry": anchor_policy_entry(keys),
              "root_fingerprint": root_fingerprint(root_entry(keys)),
              "files": files, "operation_proof": proofs, "tool": TOOL, "at": at}
    signature = keys["root"].sign(RECORD_DOMAIN + canonical(record))      # the root, in this session (D28, 24's re-plan)
    write(FILES[3], canonical({"record": record, "signature": signature.hex()}) + b"\n", 0o644)
    _fsync_dir(out)                    # the four names (one of them renamed in) survive a power cut too (7e on #126)
    del keys
    return record


# ---- the hand-copied forms -------------------------------------------------------------------------

def normalise(mnemonic):
    return " ".join(mnemonic.lower().split())


def verify_forms(sealed_path, shares_path, stream, partial=False, now=None):
    """The forms as the holders will keep them, typed back before the shares are gone: each must be a valid SLIP-39
    share (its checksum) equal to one of the shares made, a k-subset of the typed forms must rebuild the master the
    sealed file was made under, and every form must be typed back unless `partial` (then at least k, and the record
    of it names the forms not checked). On success the shares file is overwritten with zeros and unlinked, by its exact
    path. Returns (the indices checked, the indices not checked)."""
    from shamir_mnemonic import combine_mnemonics
    from shamir_mnemonic.share import Share
    out = os.path.dirname(os.path.abspath(shares_path))
    check_place(out)                    # the keys are opened below, to sign the record of this check
    with open(sealed_path, "rb") as f:
        sealed = json.loads(f.read(1 << 20))
    require(sealed.get("schema") == SCHEMA_SEALED, "not a sealed offline-key file")
    with open(shares_path) as f:
        made = {Share.from_mnemonic(normalise(m)).index: normalise(m) for m in f.read().splitlines() if m.strip()}
    typed = {}
    for line in read_forms(stream):
        try:
            share = Share.from_mnemonic(normalise(line))
        except Exception as error:      # noqa: BLE001 - a mistyped word fails the checksum: said, never guessed at
            raise Refused("a form typed back is not a valid SLIP-39 share (%s): check that form against its share" % error) from None
        require(share.identifier == sealed["slip39_identifier"], "a form typed back belongs to another set (identifier %d)" % share.identifier)
        require(made.get(share.index) == normalise(line), "form %d typed back is not the share made for it: recopy form %d" % (share.index + 1, share.index + 1))
        require(share.index not in typed, "form %d was typed back twice" % (share.index + 1))
        typed[share.index] = normalise(line)
    threshold = Share.from_mnemonic(next(iter(made.values()))).member_threshold
    missing = sorted(set(made) - set(typed))
    require(len(typed) >= threshold, "%d forms typed back; at least %d are needed to show they open the keys" % (len(typed), threshold))
    require(partial or not missing, "forms %s were not typed back: type every form back (or --partial, which the output states)"
            % ", ".join(str(i + 1) for i in missing))
    try:
        master = bytearray(combine_mnemonics([typed[i] for i in sorted(typed)[:threshold]]))
    except Exception as error:         # noqa: BLE001 - shares that do not combine are a refusal, said by the library
        raise Refused("the forms typed back do not combine: %s" % error) from None
    try:
        require(master_id(master) == sealed["master_id"], "the forms typed back rebuild another master secret than the sealed file's")
        bundle = unseal(master, sealed)
    finally:
        zero(master)
    # the evidence keeps which forms were proven, not only the screen (regalia-kms-d9 on #114): a forms-verified
    # record, signed by the root the forms just opened
    root = _private_key(bundle["keys"]["root"])
    del bundle
    from cryptography.hazmat.primitives import serialization
    at = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    record = {"schema": SCHEMA_RECORD, "event": "forms-verified", "checked": [i + 1 for i in sorted(typed)],
              "not_checked": [i + 1 for i in missing], "slip39_identifier": sealed["slip39_identifier"], "master_id": sealed["master_id"],
              "root_entry": {"alg": "ed25519", "key": root.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()},
              "tool": TOOL, "at": at}
    write_record(out, "forms-verified-%s" % at.replace(":", ""), root, record, RECORD_DOMAIN)
    del root
    size = os.path.getsize(shares_path)
    with open(shares_path, "r+b") as f:
        f.write(bytes(size))
        f.flush()
        os.fsync(f.fileno())
    os.unlink(shares_path)
    return sorted(typed), missing


def read_hidden(stream, what):
    """All of `stream`, to its end. When it is a terminal, with echo off for the length of the read (and the operator
    told how to end it): a share typed at the console is never shown, nor left in the terminal's scrollback (found by
    the end-to-end run on #111, where the shares typed into `sign` were echoed)."""
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):
        fd = None
    if fd is None or not os.isatty(fd):
        return stream.read(1 << 16)
    import termios
    old = termios.tcgetattr(fd)
    new = list(old)
    new[3] &= ~(termios.ECHO | termios.ECHONL)
    termios.tcsetattr(fd, termios.TCSANOW, new)
    try:
        sys.stderr.write("type the %s, one per line, then Ctrl-D on an empty line (nothing is shown)\n" % what)
        sys.stderr.flush()
        return stream.read(1 << 16)
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, old)


def read_forms(stream, limit=64):
    lines = [line.strip() for line in read_hidden(stream, "forms, as written on the paper").splitlines() if line.strip()]
    require(0 < len(lines) <= limit, "no forms were typed back on standard input")
    return lines


# ---- a signing session ------------------------------------------------------------------------------

def read_shares(stream, limit=64):
    lines = [line.strip() for line in read_hidden(stream, "shares").splitlines()]
    shares = [line for line in lines if line]
    require(0 < len(shares) <= limit, "no shares were given on standard input")
    return shares


def combine(shares, sealed):
    """The master secret, as a bytearray, from exactly the set's threshold of distinct shares of the set the sealed
    file was made under. Returns (master, the share indices used, the SLIP-39 identifier)."""
    from shamir_mnemonic import combine_mnemonics
    from shamir_mnemonic.share import Share
    try:
        parsed = [Share.from_mnemonic(m) for m in shares]
    except Exception as error:           # noqa: BLE001 - a mistyped word is a refusal, said by the library
        raise Refused("a share is not a valid SLIP-39 share: %s" % error) from None
    identifiers = {p.identifier for p in parsed}
    require(len(identifiers) == 1, "the shares come from %d different sets" % len(identifiers))
    require(parsed[0].identifier == sealed["slip39_identifier"], "these shares are of set %d, not of the set this file was sealed under (%d)"
            % (parsed[0].identifier, sealed["slip39_identifier"]))
    indices = [p.index for p in parsed]
    twice = sorted({i + 1 for i in indices if indices.count(i) > 1})
    require(not twice, "a share was given twice (share %s)" % ",".join(str(i) for i in twice))
    threshold = parsed[0].member_threshold
    require(len(parsed) == threshold, "%d shares given; this set needs exactly %d: no more are taken than open it" % (len(parsed), threshold))
    try:
        master = bytearray(combine_mnemonics(shares))
    except Exception as error:           # noqa: BLE001
        raise Refused("the shares do not combine: %s" % error) from None
    if master_id(master) != sealed["master_id"]:
        zero(master)
        raise Refused("these shares rebuild another master secret than the one this file was sealed under")
    return master, sorted(i + 1 for i in indices), parsed[0].identifier     # numbered as the forms are, from 1


def _private_key(entry):
    from cryptography.hazmat.primitives import serialization
    return serialization.load_der_private_key(base64.b64decode(entry["pkcs8"]), None)


# The only commands a session runs, by the keys they take (regalia-kms-24 and -d9 on #115): the root only through
# regalia-kms's `manifest sign`, the three boot keys only through `uki.py sign`, which makes both PCR 11 signatures and
# the Secure Boot signature itself and checks each (regalia-kms-1e). Each runs from the regalia-kms tree whose digest
# the operator types from the ceremony image's build evidence. A key reaches it as an inherited, sealed memfd, its
# number where the command says {keyfd:NAME}; never a file, never a path.
PYTHON = "/usr/bin/python3"
TOOLS = {
    "manifest": {"module": "deploy.baremetal.manifest", "keys": ("root",),
                 "required": ("--signer", "root", "--key-fd", "{keyfd:root}", "--offline-session", "{session}",
                              "--root-key", "{root}", "--state-dir", "{state}")},
    "uki": {"module": "deploy.baremetal.uki", "keys": ("pcr-initrd", "pcr-system", "secure-boot"),
            "required": ("--initrd-key-fd", "{keyfd:pcr-initrd}", "--system-key-fd", "{keyfd:pcr-system}",
                         "--secure-boot-key-fd", "{keyfd:secure-boot}", "--offline-session", "{session}"),
            # uki.py sign's own options that are prefixes of a required flag: argparse matches them exactly, never as an
            # abbreviation of it, so they cannot override it (--initrd is the image's required input). Correct only while
            # each name is a real option of the tool; the tools set allow_abbrev=False (regalia-kms#466, #464), so a stale
            # entry cannot become an abbreviation (d9 on #136)
            "exact": ("--initrd", "--initrd-key", "--system-key", "--secure-boot-key")},
    # K_A's signer (regalia-kms#361 C2, #464): one entry per subcommand, so the session record names the operation the
    # key was opened for and neither can run the other. Each refuses a key that is not the pinned K_A and verifies
    # every signature, low-S, before printing; output on stdout only (agreed with regalia-kms-1e on #361)
    "anchor-first": {"module": "deploy.baremetal.anchorpolicy", "subcommand": "approve-first", "keys": ("anchor-policy",),
                     "required": ("--key-fd", "{keyfd:anchor-policy}", "--offline-session", "{session}",
                                  "--root-key", "{root}", "--state-dir", "{state}")},
    "anchor-approve": {"module": "deploy.baremetal.anchorpolicy", "subcommand": "approve", "keys": ("anchor-policy",),
                       "required": ("--key-fd", "{keyfd:anchor-policy}", "--offline-session", "{session}",
                                    "--root-key", "{root}", "--state-dir", "{state}")},
    "anchor-increment": {"module": "deploy.baremetal.anchorpolicy", "subcommand": "approve-increment", "keys": ("anchor-policy",),
                         "required": ("--key-fd", "{keyfd:anchor-policy}", "--offline-session", "{session}",
                                      "--root-key", "{root}", "--state-dir", "{state}")},
}
PRIVATE_MARKERS = (b"PRIVATE KEY-----", b"-----BEGIN OPENSSH PRIVATE KEY", b"AGE-SECRET-KEY-")
SCAN_DIRS = ("/tmp", "/dev/shm")      # beside the session's own directory: where else a tool could write (both RAM there)


def tree_digest(root):
    """The digest of a regalia-kms tree as its package build ships it: every file under deploy/ (no byte-code), sorted
    by relative path, each as "path NUL sha256 LF" (regalia-kms-1e on #115). A link anywhere in it is refused."""
    base = os.path.join(root, "deploy")
    require(os.path.isdir(base) and not os.path.islink(base), "%s has no deploy/ directory" % root)
    lines = []
    for here, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for name in dirs + files:
            require(not os.path.islink(os.path.join(here, name)), "%s is a link: the tree is not pinned through links" % os.path.join(here, name))
        for name in sorted(files):
            if name.endswith(".pyc"):
                continue
            path = os.path.join(here, name)
            with open(path, "rb") as f:
                lines.append(b"%s\0%s\n" % (os.path.relpath(path, root).encode(), hashlib.sha256(f.read()).hexdigest().encode()))
    return hashlib.sha256(b"".join(sorted(lines))).hexdigest()


def check_command(command):
    """The command, as typed: one of TOOLS, run as `/usr/bin/python3 -Es -m <module> <subcommand> …` (the subcommand
    `sign` unless the entry names another), carrying each required argument once and no placeholder it is not entitled
    to. Returns (the tool's name, the keys it takes)."""
    require(command, "--exec needs a command")
    found = [name for name, tool in TOOLS.items() if list(command[:5]) == [PYTHON, "-Es", "-m", tool["module"], tool.get("subcommand", "sign")]]
    require(found, "--exec runs only %s" % " or ".join("`%s -Es -m %s %s …`" % (PYTHON, t["module"], t.get("subcommand", "sign"))
                                                         for t in TOOLS.values()))
    tool = TOOLS[found[0]]
    rest = list(command[5:])
    pairs = list(zip(tool["required"][::2], tool["required"][1::2]))
    for flag, value in pairs:
        require(rest.count(flag) == 1 and rest.index(flag) + 1 < len(rest) and rest[rest.index(flag) + 1] == value,
                "the %s command must carry %s %s, once" % (found[0], flag, value))
    # argparse also takes a unique abbreviation (`--key-f 0`) and `--flag=value`, and the LAST occurrence wins: either
    # would override a required argument while the count above still saw it once. Refused for every tool, except a
    # tool's own option of exactly that name (its "exact" list), which argparse matches as itself; a bare `--` (the end
    # of the options) too, since it would turn the required flags after it into stray positionals.
    for a in rest:
        name = a.split("=", 1)[0]
        require(a != "--", "the %s command must not carry a bare --" % found[0])
        # a short option: argparse takes `-s x`, `-sx` and clustered flags, untouched by allow_abbrev. None of the tools
        # defines one but argparse's -h, so any single-dash token is refused (d9 on #136). That also refuses a VALUE that
        # starts with "-" ("-" for stdin, a negative number): no value here can (fds, paths, session ids), and a future
        # option that takes one is a deliberate change to this check
        require(not (a.startswith("-") and not a.startswith("--") and len(a) > 1),
                "the %s command carries %s, a short option: every argument here is a long one" % (found[0], a))
        for flag, _ in pairs:
            require(not (a.startswith("--") and name == flag and "=" in a),
                    "the %s command gives %s with '=': each required argument stands alone, once" % (found[0], flag))
            require(not (a.startswith("--") and len(name) > 2 and name != flag and flag.startswith(name)) or a in tool.get("exact", ()),
                    "the %s command carries %s, a prefix of %s that argparse could take for it, overriding it" % (found[0], name, flag))
    allowed = {value for _, value in pairs}
    stray = [a for a in rest if "{" in a and a not in allowed]
    require(not stray, "a placeholder this command is not entitled to: %s" % ", ".join(stray))
    return found[0], tool["keys"]


def _memfd(name, pem):
    """A sealed memfd holding `pem`, rewound: what the tool reads to EOF (regalia-kms-1e requires F_SEAL_WRITE)."""
    import fcntl
    fd = os.memfd_create("offline-key-" + name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        os.write(fd, bytes(pem))
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SEAL)
        os.lseek(fd, 0, os.SEEK_SET)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _tee(stream, sink, digest):
    for chunk in iter(lambda: stream.read(4096), b""):
        digest.update(chunk)
        sink.write(chunk)
        sink.flush()


def _leaks(out, since, keys_der):
    """Files written since the command started, in the session's RAM directory and in SCAN_DIRS, that hold a private
    key: a PEM marker, or the DER of a key this session opened (regalia-kms-d9 on #115). Named relative to the session
    directory when inside it, absolute otherwise."""
    found = []
    for top in (out,) + tuple(d for d in SCAN_DIRS if os.path.isdir(d)):
        found += [p for p in _leaks_under(top, since, keys_der) if p not in found]
    return sorted(os.path.relpath(p, out) if p.startswith(os.path.abspath(out) + os.sep) else p for p in found)


def _leaks_under(top, since, keys_der):
    found = []
    for here, _, files in os.walk(top):
        for name in files:
            path = os.path.abspath(os.path.join(here, name))
            try:
                if os.lstat(path).st_mtime < since:
                    continue
                with open(path, "rb") as f:
                    data = f.read(64 << 20)
            except OSError:
                continue
            if any(m in data for m in PRIVATE_MARKERS) or any(der in data for der in keys_der):
                found.append(path)
    return found


def sign(sealed_path, who, out, stream, command, tool_root, tool_digest, outputs=(), now=None, popen=subprocess.Popen,
         sinks=None, state_dir=None):
    """A signing session (see the module's docstring). Returns (the session record, its path)."""
    import threading
    require(re.fullmatch(r"[A-Za-z][A-Za-z0-9 ._-]{0,63}", who or "") is not None, "--who names the person signing (letters, digits, . _ - and spaces)")
    require(os.path.isdir(out), "--out %s is not a directory" % out)
    check_place(out)
    tool, key_names = check_command(list(command or []))
    require(re.fullmatch(r"[0-9a-f]{64}", tool_digest or "") is not None, "--tool-digest is the regalia-kms tree's SHA-256 from the image's build evidence")
    actual = tree_digest(tool_root)
    require(actual == tool_digest, "the regalia-kms tree at %s is %s, not %s: not the tree the image's evidence names" % (tool_root, actual, tool_digest))
    for path in outputs:
        require(not os.path.lexists(path), "--output %s already exists: the command's outputs are recorded, never assumed" % path)
    with open(sealed_path, "rb") as f:
        sealed = json.loads(f.read(1 << 20))
    require(sealed.get("schema") == SCHEMA_SEALED, "not a sealed offline-key file")
    # {root} and {state} are filled HERE, never typed: the root is this sealed set's (whose shares are typed), and the
    # state directory is the one whose marker names that root, checked before a share is read (1e, d9 on #361)
    root_hex = root_entry_of(sealed)
    if "{state}" in command:
        require(state_dir, "this command's signing record is the laptop's state directory: give --state-dir")
        info = os.stat(state_dir)
        require(os.path.isdir(state_dir) and info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0,
                "the state directory %s must be a directory of this user's, mode 0700" % state_dir)
        require(_signing_state_root(state_dir, info) == root_hex,
                "%s in %s names another root than this sealed set's: another laptop's or another root's directory" % (SIGNING_STATE, state_dir))
    master, indices, identifier = combine(read_shares(stream), sealed)
    try:
        bundle = unseal(master, sealed)
    finally:
        zero(master)
    from cryptography.hazmat.primitives import serialization
    root = _private_key(bundle["keys"]["root"])        # the header's: unseal's AES-GCM covers the header it came from
    pems = {n: bytearray(_private_key(bundle["keys"][n]).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                                       serialization.NoEncryption())) for n in key_names}
    ders = [entry["identity"].encode() if "identity" in entry else base64.b64decode(entry["pkcs8"]) for entry in bundle["keys"].values()]
    del bundle
    session_id = secrets.token_hex(16)
    at = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    session = {"schema": SCHEMA_RECORD, "event": "sign", "session": session_id, "keys": list(key_names), "who": who, "tool": tool,
               "command": list(command), "tool_root": os.path.abspath(tool_root), "tool_digest": tool_digest,
               "share_indices": indices, "slip39_identifier": identifier, "master_id": sealed["master_id"],
               "root_entry": {"alg": "ed25519", "key": root.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()},
               "at": at}
    fds, hashes = {}, {"stdout": hashlib.sha256(), "stderr": hashlib.sha256()}
    sinks = sinks or {"stdout": sys.stdout.buffer, "stderr": sys.stderr.buffer}
    started = time.time() - 1
    try:
        for name in key_names:
            fds[name] = _memfd(name, pems[name])
        argv = [a.replace("{session}", session_id) for a in command]
        argv = [root_hex if a == "{root}" else os.path.abspath(state_dir) if a == "{state}" else a for a in argv]
        for name, fd in fds.items():
            argv = [str(fd) if a == "{keyfd:%s}" % name else a for a in argv]
        proc = popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=tool_root,
                     env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}, pass_fds=tuple(fds.values()), close_fds=True)
        threads = [threading.Thread(target=_tee, args=(getattr(proc, k), sinks[k], hashes[k])) for k in ("stdout", "stderr")]
        for t in threads:
            t.start()
        exit_status = proc.wait()
        for t in threads:
            t.join()
    finally:
        for fd in fds.values():
            os.close(fd)
        for pem in pems.values():
            zero(pem)
    session["exit"] = exit_status
    session["stdout_sha256"], session["stderr_sha256"] = hashes["stdout"].hexdigest(), hashes["stderr"].hexdigest()
    session["outputs"] = {}
    for path in outputs:
        if os.path.isfile(path) and not os.path.islink(path):
            with open(path, "rb") as f:
                session["outputs"][os.path.abspath(path)] = hashlib.sha256(f.read()).hexdigest()
        else:
            session["outputs"][os.path.abspath(path)] = None
    session["key_material_found"] = _leaks(out, started, ders)
    try:                                 # anything the command wrote into the tree it ran from (regalia-kms-d9 on #115)
        session["tool_digest_after"] = tree_digest(tool_root)
    except Refused as refusal:
        session["tool_digest_after"] = "refused: %s" % refusal
    # recorded first, whatever happened (regalia-kms-d9 on #115): every refusal below names a record that exists
    record_path = write_record(out, "session-%s-%s" % (at.replace(":", ""), tool), root, session, RECORD_DOMAIN)
    del root
    require(exit_status == 0, "the command exited %d: the session is recorded (%s), nothing it wrote is vouched for" % (exit_status, record_path))
    require(not session["key_material_found"], "KEY MATERIAL LEFT IN %s by the command: %s. Recorded (%s); destroy those files and this RAM "
            "directory before anything leaves the laptop" % (out, ", ".join(session["key_material_found"]), record_path))
    require(session["tool_digest_after"] == tool_digest, "the regalia-kms tree changed while the command ran (%s): recorded (%s); "
            "nothing it wrote is vouched for" % (session["tool_digest_after"], record_path))
    missing = [path for path, digest in session["outputs"].items() if digest is None]
    require(not missing, "the command did not write %s: recorded (%s)" % (", ".join(missing), record_path))
    return session, record_path


# ---- the TPM owner authorizations (regalia-kms#242) -------------------------------------------------------

SCHEMA_OWNERAUTH = "regalia.ownerauth-record/v1"
OWNERAUTH_DOMAIN = b"regalia.ownerauth-record/v1\0"
OWNERAUTH_LABEL = b"regalia-ownerauth/v1\0"


def ownerauth_check(value, node_id):
    """The check value regalia-kms's owner-auth reader compares (regalia-kms-95, #242 PR C): HMAC-SHA256 keyed by the 32
    raw bytes, over the label and the node ID."""
    import hmac
    return hmac.new(bytes(value), OWNERAUTH_LABEL + node_id.encode("ascii"), hashlib.sha256).hexdigest()


def _age_recipient(path):
    with open(path) as f:
        found = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    require(len(found) == 1, "%s holds one break-glass age recipient" % path)
    return breakglass_recipient(found[0], path)


def breakglass_recipient(recipient, where):
    """The break-glass recipient: post-quantum (age1pq1…, ML-KEM-768 + X25519, as ceremony.sh makes it with age-keygen
    -pq), never a classical one, which a later quantum computer could open (coderabbitai on #120).
    CEREMONY_ALLOW_CLASSICAL_BREAKGLASS=1 is for tests on a machine whose age predates 1.3, honoured only with
    CEREMONY_SIMULATE=1 (go-nogo fails a real ceremony that has it set)."""
    require(re.fullmatch(r"age1[0-9a-z]+", recipient) is not None, "%s does not hold an age recipient" % where)
    if recipient.startswith("age1pq1"):
        return recipient
    require(os.environ.get("CEREMONY_ALLOW_CLASSICAL_BREAKGLASS") == "1",
            "%s holds a classical age recipient: the break-glass key is post-quantum (age1pq1…)" % where)
    require(os.environ.get("CEREMONY_SIMULATE") == "1",
            "CEREMONY_ALLOW_CLASSICAL_BREAKGLASS is set outside a simulation (CEREMONY_SIMULATE!=1): a real ceremony "
            "takes a post-quantum break-glass recipient only")
    return recipient


def _gpg(home, *args, run=subprocess.run, **kw):
    return run(["gpg", "--homedir", home, "--batch", "--no-tty", "--no-options", "--quiet", *args], capture_output=True, **kw)


def yubikey_recipients(keys_path, home, run=subprocess.run):
    """The owner cards' OpenPGP public keys (ADR-0002 D30.7: owner-main and owner-backup) (exported from the cards, armoured or binary), imported into `home`, a
    throwaway GnuPG home in the RAM directory: for each key its primary fingerprint and its ONE usable encryption subkey
    (cv25519 on the card's decryption slot; regalia-kms-24's choice after the 2026-10-04 bench). A key with none, or more
    than one, or expired or revoked, is refused. Returns [{"primary", "subkey"}] in the file's order."""
    done = _gpg(home, "--import", keys_path, run=run)
    require(done.returncode == 0, "gpg could not import %s: %s" % (keys_path, done.stderr.decode(errors="replace").strip()[-200:]))
    listing = _gpg(home, "--with-colons", "--fixed-list-mode", "--list-keys", run=run)
    require(listing.returncode == 0, "gpg could not list the imported keys")
    keys, current, last = [], None, None
    for line in listing.stdout.decode().splitlines():
        f = line.split(":")
        if f[0] == "pub":
            current = {"validity": f[1], "subkeys": []}
            keys.append(current)
            last = current
        elif f[0] == "sub" and current is not None:
            sub = {"validity": f[1], "caps": f[11]}
            current["subkeys"].append(sub)
            last = sub
        elif f[0] == "fpr" and last is not None:
            last["fpr"] = f[9]
    require(keys, "%s holds no OpenPGP public key" % keys_path)
    out = []
    for key in keys:
        require(key["validity"] not in ("e", "r", "d", "i"), "key %s is expired, revoked or invalid" % key.get("fpr"))
        enc = [s for s in key["subkeys"] if "e" in s["caps"] and s["validity"] not in ("e", "r", "d", "i")]
        require(len(enc) == 1, "key %s has %d usable encryption subkeys, not one (the card's decryption slot)" % (key.get("fpr"), len(enc)))
        out.append({"primary": key["fpr"], "subkey": enc[0]["fpr"]})
    require(len({k["subkey"] for k in out}) == len(out), "an encryption subkey is listed twice")
    return out


# the sops metadata that names no recipient (sops 3.13.1 writes age, lastmodified, mac, version; the rest are its
# encryption-scope settings). Any other field that is not empty is refused: an allowlist, so a recipient source sops adds
# later (hckms was one, CodeRabbit on #133) is refused without an edit here.
SOPS_NOT_RECIPIENTS = frozenset(("age", "lastmodified", "mac", "version", "mac_only_encrypted", "unencrypted_suffix",
                                 "encrypted_suffix", "unencrypted_regex", "encrypted_regex", "unencrypted_comment_regex",
                                 "encrypted_comment_regex"))


def sops_isolated():
    """sops's environment for the recovery copy: PATH alone, run from /. No SOPS_* variable, no cloud or PGP setting and no
    .sops.yaml found from the caller's directory can add a recipient (7e on rc#133); sops_recipients_only checks the result."""
    return {"env": {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}, "cwd": "/"}


def sops_recipients_only(data, recipient, path):
    """The SOPS file `data` is encrypted to the age `recipient` alone: one age entry, that recipient, and every field
    outside SOPS_NOT_RECIPIENTS absent or empty. Whatever added one (an environment, a configuration, a sops that does more than asked), a
    copy of every node's TPM owner authorization readable by anyone else is refused."""
    meta = json.loads(data).get("sops")
    require(isinstance(meta, dict), "%s is not a SOPS file" % path)
    ages = meta.get("age") or []
    named = [entry.get("recipient") if isinstance(entry, dict) else None for entry in ages] if isinstance(ages, list) else [None]
    require(named == [recipient], "%s is encrypted to %d age recipient(s) (%s), not to the recovery identity alone" % (
        path, len(named), ", ".join(str(n)[:24] for n in named)))
    others = sorted(field for field, value in meta.items() if field not in SOPS_NOT_RECIPIENTS and value not in (None, "", [], {}))
    require(not others, "%s also names %s: only the recovery identity may open it" % (path, ", ".join(others)))


def ownerauth(sealed_path, nodes, yk_keys, card_record_path, state_dir, out, stream, now=None, run=subprocess.run):
    """Each KMS host's TPM owner authorization (regalia-kms#242: set at enrolment, kept off the host): 32 random bytes per
    node, as 64 lowercase hex and a newline, encrypted with gpg to both OWNER cards' OpenPGP decryption subkeys (ADR-0002
    D30.7: the card record's ownerauth_recipients, checked against --yk-keys before anything is encrypted) in
    ownerauth-<node>.yk.gpg (the day-to-day path: either owner card decrypts), and with sops, as a binary file, to the
    D28 platform set's recovery identity ("ownerauth-recovery" in the sealed key map) in ownerauth-<node>.bg.sops (the
    recovery copy, owner decision 2026-10-05: one recovery key opened by the offline set's k shares). The plaintext
    reaches gpg and sops on stdin only, and neither file may hold it in the clear. Both files' SHA-256 and
    the check value go into ownerauth.record.json, signed by the root, which this session opens from the k shares on
    `stream` for that alone. Returns the record."""
    import shutil
    require(nodes and len(set(nodes)) == len(nodes) and all(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", n) for n in nodes),
            "--nodes names each node once, by its node ID")
    require(os.path.isdir(out), "--out %s is not a directory" % out)
    check_place(out)
    names = ["ownerauth-%s.yk.gpg" % n for n in nodes] + ["ownerauth-%s.bg.sops" % n for n in nodes] + ["ownerauth.record.json"]
    for name in names:
        require(not os.path.lexists(os.path.join(out, name)), "%s already exists: nothing is overwritten" % os.path.join(out, name))
    with open(sealed_path, "rb") as f:
        sealed_head = json.loads(f.read(1 << 20))
    require(sealed_head.get("schema") == SCHEMA_SEALED, "not a sealed offline-key file")
    require(isinstance(sealed_head["publics"].get("ownerauth-recovery"), dict),
            "this sealed set has no ownerauth-recovery identity (made before regalia-kms#242's recovery copy): generate a new set")
    bg = breakglass_recipient(sealed_head["publics"]["ownerauth-recovery"]["recipient"], "the recovery identity")
    owners = owner_card_subkeys(card_record_path, sealed_head, state_dir)
    home = os.path.join(out, ".gnupg-ownerauth")
    require(not os.path.lexists(home), "%s exists: a run before this one did not finish; remove it by that name" % home)
    os.mkdir(home, 0o700)
    try:
        yk = yubikey_recipients(yk_keys, home, run)
        require(len(yk) == 2, "--yk-keys holds %d keys: the owner authorizations go to exactly the two owner cards' decryption "
                "subkeys, owner-main and owner-backup (ADR-0002 D30.7)" % len(yk))
        # the export given is the two owner cards the root-signed card record names, not another pair's (d9, 1e on #451)
        require(sorted(k["subkey"] for k in yk) == owners, "the keys given (--yk-keys: %s) are not the owner cards the card record "
                "names (ownerauth_recipients: %s): nothing was encrypted" % (", ".join(sorted(k["subkey"][-16:] for k in yk)),
                                                                          ", ".join(o[-16:] for o in owners)))
        for k in yk:
            path = os.path.join(out, verify_key_file(k["subkey"]))
            require(not os.path.lexists(path), "%s already exists: nothing is overwritten" % path)
        with open(sealed_path, "rb") as f:
            sealed = json.loads(f.read(1 << 20))
        require(sealed.get("schema") == SCHEMA_SEALED, "not a sealed offline-key file")
        session = secrets.token_hex(16)
        master, indices, identifier = combine(read_shares(stream), sealed)
        try:
            bundle = unseal(master, sealed)
            verify_keys = {k["subkey"]: bytearray(verify_key_of(master, session, k["subkey"])) for k in yk}
        finally:
            zero(master)
        root = _private_key(bundle["keys"]["root"])
        del bundle
        from cryptography.hazmat.primitives import serialization
        entry = {"alg": "ed25519", "key": root.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()}
        written, record_nodes = [], {}

        def envelope(kind, path, value, to=None):
            """`value` (bytes, 32) as 64 hex and a newline, encrypted to path (a .yk.gpg to both owner cards, or only to
            the subkeys in `to`; a binary .bg.sops to the recovery identity); returns the file's SHA-256."""
            plain = bytearray(bytes(value).hex().encode() + b"\n")
            try:
                written.append(path)
                if kind == "yk":
                    argv = ["gpg", "--homedir", home, "--batch", "--no-tty", "--no-options", "--quiet", "--trust-model", "always",
                            "--no-auto-key-locate", "--output", path]
                    for subkey in to or [k["subkey"] for k in yk]:
                        argv += ["--recipient", subkey + "!"]
                    argv.append("--encrypt")
                else:                           # binary, so sops decrypt gives back "<64 hex>\n" exactly (95's measurement)
                    argv = ["sops", "encrypt", "--age", bg, "--input-type", "binary", "--output-type", "binary", "/dev/stdin"]
                done = run(argv, input=bytes(plain), capture_output=True, **({} if kind == "yk" else sops_isolated()))
                require(done.returncode == 0, "%s could not encrypt %s: %s" % (argv[0], path, done.stderr.decode(errors="replace").strip()[-200:]))
                if kind == "yk":
                    with open(path, "rb") as f:
                        data = f.read()
                else:
                    data = done.stdout
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
                    with os.fdopen(fd, "wb") as f:
                        f.write(data)
                        f.flush()
                        os.fsync(f.fileno())
                if kind == "yk":
                    require(data[:1] and data[0] & 0x80, "%s is not an OpenPGP file" % path)
                else:
                    try:
                        sops_ok = isinstance(json.loads(data).get("sops"), dict)
                    except ValueError:
                        sops_ok = False
                    require(sops_ok, "%s is not a SOPS file" % path)
                require(bytes(plain).strip() not in data and bytes(value) not in data, "%s holds the owner authorization in the clear" % path)
                if kind != "yk":
                    sops_recipients_only(data, bg, path)
                return hashlib.sha256(data).hexdigest()
            finally:
                zero(plain)
        try:
            for node in nodes:
                value = bytearray(secrets.token_bytes(32))
                try:
                    record_nodes[node] = {"yk_sha256": envelope("yk", os.path.join(out, "ownerauth-%s.yk.gpg" % node), value),
                                          "bg_sha256": envelope("bg", os.path.join(out, "ownerauth-%s.bg.sops" % node), value),
                                          "check": ownerauth_check(value, node)}
                finally:
                    zero(value)
            verify_sha = {subkey: envelope("yk", os.path.join(out, verify_key_file(subkey)), key, to=[subkey])
                          for subkey, key in verify_keys.items()}
            record = {"schema": SCHEMA_OWNERAUTH, "event": "ownerauth", "nodes": record_nodes, "yk_recipients": yk, "root_entry": entry,
                      "root_fingerprint": root_fingerprint(entry), "session": session, "verify_keys": verify_sha,
                      "share_indices": indices, "slip39_identifier": identifier, "master_id": sealed["master_id"], "tool": TOOL,
                      "at": (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")}
            write_record(out, "ownerauth", root, record, OWNERAUTH_DOMAIN)     # inside the cleanup: a failed record leaves no envelope behind
        except BaseException:
            for path in written:              # nothing half-made is left: every file this run wrote, by its exact name
                if os.path.lexists(path):
                    os.unlink(path)
            raise
        finally:
            for key in verify_keys.values():
                zero(key)
    finally:
        shutil.rmtree(home, ignore_errors=True)      # the throwaway GnuPG home: public keys only, by its exact path
    del root
    return record


VERIFY_LOG = "ownerauth-verify.jsonl"
# The verify keys (coderabbitai on #120): one per owner card, derived from the master for one ownerauth session and
# that card's encryption subkey, encrypted to THAT subkey only, and never written in the clear (regalia-kms-d9 on #120:
# a key shared by every card let one card vouch for another). ownerauth-verify can MAC its log entry only after its card
# opened its own envelope; the summary re-derives each card's key from the k shares and counts an entry only under the
# key of the subkey it names. Neither a writer of the directory nor another card can add an entry the summary counts.
VERIFY_ENTRY_DOMAIN = b"regalia-ownerauth-verify-entry/v1\0"


def verify_key_file(subkey):
    return "ownerauth-verify-key.%s.yk.gpg" % subkey


def verify_key_of(master, session, subkey):
    return hkdf(master, b"regalia-ownerauth-verify/v1\0" + session.encode() + b"\0" + subkey.encode())


def entry_mac(key, entry):
    import hmac
    return hmac.new(bytes(key), VERIFY_ENTRY_DOMAIN + canonical({k: v for k, v in entry.items() if k != "mac"}), hashlib.sha256).hexdigest()


SCHEMA_CARD_RECORD = "regalia.card-ceremony-record/v1"
CARD_RECORD_DOMAIN = b"regalia.card-ceremony-record/v1\0"
# the kinds verify_record and write_record take, each with its own domain (verify_card_record takes CARD_RECORD_DOMAIN)
RECORD_DOMAINS = {SCHEMA_RECORD: RECORD_DOMAIN, SCHEMA_OWNERAUTH: OWNERAUTH_DOMAIN}


def owner_card_subkeys(card_record_path, sealed, state_dir, pin=None):
    """The owner cards' decryption subkeys (ownerauth_recipients) of the NEWEST card record the root of THIS sealed set
    signed, by the laptop's signing record (card_record_current: every rule of card_record_check, then freshness; d9 on
    rc#133: after an owner-card replacement an older record still verifies, and would send every TPM password to the
    retired cards). After genesis, `pin` (the chain's card_record) decides instead. Sorted."""
    root_hex = root_entry_of(sealed)
    with open(card_record_path, "rb") as f:
        document = json.loads(f.read(1 << 20))
    record = card_record_current(document, root_hex, read_signing_state(state_dir, root_hex), pin=pin)
    return sorted(r["subkey"] for r in record["ownerauth_recipients"])


def open_recovery_identity(sealed_path, out_path, stream, run=subprocess.run):
    """The owner authorizations' recovery identity, from the k shares on `stream`, written to `out_path`: a NEW file
    (O_EXCL, 0600) on a RAM file system, for `SOPS_AGE_KEY_FILE=<it> sops decrypt …` in a recovery or the rehearsal's
    drill. The caller shreds it by its exact path afterwards. Returns the recipient it opens."""
    check_place(os.path.dirname(os.path.abspath(out_path)) or ".")
    with open(sealed_path, "rb") as f:
        sealed = json.loads(f.read(1 << 20))
    require(sealed.get("schema") == SCHEMA_SEALED and isinstance(sealed["publics"].get("ownerauth-recovery"), dict),
            "this sealed set has no ownerauth-recovery identity")
    master, _, _ = combine(read_shares(stream), sealed)
    try:
        bundle = unseal(master, sealed)
    finally:
        zero(master)
    identity = bundle["keys"]["ownerauth-recovery"]["identity"]
    del bundle
    # the identity is the one the header publishes (d9 on rc#133): a mismatch refuses here, not as a sops failure later
    derived = run(["age-keygen", "-y"], input=(identity + "\n").encode(), capture_output=True)
    require(derived.returncode == 0 and derived.stdout.decode().strip() == sealed["publics"]["ownerauth-recovery"]["recipient"],
            "the sealed recovery identity is not the one its header publishes: nothing was written")
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(identity + "\n")
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        os.unlink(out_path)                     # never a partial identity left behind (d9 on rc#133)
        raise
    return sealed["publics"]["ownerauth-recovery"]["recipient"]


def ownerauth_record_of(record_path, sealed_path):
    """An owner-authorization record signed by the root of THIS sealed set (its public header), not merely by the root
    the record names itself (ed and 95 on regalia-kms#447), its `at` in the records' form. Returns the record."""
    with open(record_path, "rb") as f:
        record = verify_record(json.loads(f.read(1 << 20)), sealed_root(sealed_path), SCHEMA_OWNERAUTH)
    require(record.get("schema") == SCHEMA_OWNERAUTH, "not an owner-authorization record")
    require(isinstance(record.get("at"), str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", record["at"]) is not None,
            "the record's at is not %Y-%m-%dT%H:%M:%SZ")
    return record


def ownerauth_check_value(record_path, node, stream, sealed_path):
    """A recovered owner authorization ("<64 hex>" and a newline on `stream`) checked against the root-signed record's
    check value for `node`, without a TPM: the rehearsal's drill, and a recovery's last step before the value is used.
    The record must be signed by the root of THIS sealed set (its public header), not merely the root the record names
    itself: a record checked under its own root_entry proves nothing about who signed it (ed and 95 on regalia-kms#447)."""
    import hmac
    record = ownerauth_record_of(record_path, sealed_path)
    require(node in record["nodes"], "the record names no node %s" % node)
    plain = bytearray(stream.buffer.read(66) if hasattr(stream, "buffer") else stream.read(66))
    try:
        require(re.fullmatch(rb"[0-9a-f]{64}\n", bytes(plain)) is not None, "the value given is not 64 hex and a newline")
        value = bytearray(bytes.fromhex(bytes(plain[:64]).decode()))
        try:
            require(hmac.compare_digest(ownerauth_check(value, node), record["nodes"][node]["check"]),
                    "the value given is not node %s's owner authorization (the record's check value differs)" % node)
        finally:
            zero(value)
    finally:
        zero(plain)
    return True


def card_serial(gnupghome=None, run=subprocess.run):
    """The serial of the card gpg reaches (`gpg --card-status`'s "Serial number" line, in the C locale): the proof names
    the card that actually opened the envelopes, not a number typed (regalia-kms-d9 on #120)."""
    argv = ["gpg"] + (["--homedir", gnupghome] if gnupghome else []) + ["--batch", "--card-status"]
    done = run(argv, capture_output=True, env=dict(os.environ, LC_ALL="C"))
    require(done.returncode == 0, "gpg reaches no card (insert ONE owner card)")
    found = re.findall(rb"^Serial number[ .]*:\s*([0-9]+)\s*$", done.stdout, re.M)
    require(len(found) == 1, "gpg --card-status shows no single serial number")
    return found[0].decode()


def ownerauth_verify(record_path, directory, serial, *, sealed_path, gnupghome=None, now=None, run=subprocess.run):
    """With ONE owner card inserted (gpg reaching it through scdaemon, in the operator's GnuPG home or
    `gnupghome`): every node's .yk.gpg is decrypted to a pipe, never shown, and must be 64 hex and a newline whose check
    value is the record's, from a file whose SHA-256 is the record's, decrypted by a subkey the record names (gpg's
    DECRYPTION_KEY status line) (regalia-kms-d9 on #120: the envelopes are proven to open, not assumed to). The result,
    good or not, is appended to DIR/ownerauth-verify.jsonl. The record must be signed by the root of the sealed set at
    `sealed_path` (its public header). Returns the nodes proven."""
    import hmac
    with open(record_path, "rb") as f:
        record = verify_record(json.loads(f.read(1 << 20)), sealed_root(sealed_path), SCHEMA_OWNERAUTH)
    require(record.get("schema") == SCHEMA_OWNERAUTH, "not an owner-authorization record")
    require(re.fullmatch(r"[0-9]{1,12}", str(serial)) is not None, "--yubikey-serial is the inserted YubiKey's serial")
    card = card_serial(gnupghome, run)
    require(str(int(card)) == str(int(serial)), "the card inserted is %s, not the %s typed" % (card, serial))
    subkeys = {k["subkey"]: k["primary"] for k in record["yk_recipients"]}
    proven, failed, used = [], {}, set()

    def open_envelope(path, sha256):
        """The 32 bytes in a .yk.gpg envelope this card opens, by a subkey the record names (a bytearray: the caller
        zeroes it)."""
        with open(path, "rb") as f:
            require(hashlib.sha256(f.read()).hexdigest() == sha256, "%s is not the file the record names" % path)
        argv = ["gpg"] + (["--homedir", gnupghome] if gnupghome else []) + ["--batch", "--status-fd", "2", "--decrypt", path]
        done = run(argv, capture_output=True)
        plain = bytearray(done.stdout)
        try:
            require(done.returncode == 0, "gpg could not open it with this YubiKey")
            keys = re.findall(rb"\[GNUPG:\] DECRYPTION_KEY ([0-9A-F]{40})", done.stderr)
            require(keys and keys[-1].decode() in subkeys, "it was opened by a key the record does not name")
            used.add(keys[-1].decode())
            require(re.fullmatch(rb"[0-9a-f]{64}\n", bytes(plain)) is not None, "it does not hold 64 hex and a newline")
            return bytearray(bytes.fromhex(bytes(plain[:64]).decode()))
        finally:
            zero(plain)
    verify_key = None
    try:
        for node, facts in sorted(record["nodes"].items()):
            try:
                value = open_envelope(os.path.join(directory, "ownerauth-%s.yk.gpg" % node), facts["yk_sha256"])
                try:
                    require(hmac.compare_digest(ownerauth_check(value, node), facts["check"]), "its value is not the one the record checks")
                finally:
                    zero(value)
                proven.append(node)
            except (Refused, OSError) as error:
                failed[node] = str(error)
        require(len(used) <= 1, "this run used more than one key (%s): insert ONE YubiKey at a time" % ", ".join(sorted(used)))
        if used:                                       # this card's own verify key, which no other card opens
            mine = next(iter(used))
            try:
                verify_key = open_envelope(os.path.join(directory, verify_key_file(mine)), record["verify_keys"][mine])
            except (Refused, OSError) as error:
                failed["verify-key"] = str(error)
            require(used == {mine}, "this run used more than one key (%s): insert ONE YubiKey at a time" % ", ".join(sorted(used)))
        else:
            failed["verify-key"] = "no envelope opened, so no card is known to open its verify key"
        with open(record_path, "rb") as f:
            record_sha = hashlib.sha256(f.read()).hexdigest()
        entry = {"serial": str(serial), "subkey": used.pop() if used else None, "proven": proven, "failed": failed,
                 "session": record["session"], "record_sha256": record_sha,
                 "at": (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")}
        if verify_key is not None:
            entry["mac"] = entry_mac(verify_key, entry)
    finally:
        zero(verify_key)
    fd = os.open(os.path.join(directory, VERIFY_LOG), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "a") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())
    require(not failed, "YubiKey %s did NOT open: %s" % (serial, "; ".join("%s (%s)" % kv for kv in sorted(failed.items()))))
    return proven


def ownerauth_summary(record_path, directory, sealed_path, stream, now=None):
    """Whether both owner cards (each encryption subkey the record names) has opened every node's envelope, by
    ownerauth-verify's log. Returns {subkey: serial}; refused, naming what is missing, otherwise. The ceremony does not
    finish without it. It takes the sealed file and the k shares on `stream`: an entry counts only if its MAC holds
    under the verify key, re-derived here from the master, which ownerauth-verify had only from a card (coderabbitai on
    #120), and only for this record's file. The result is written as ownerauth-verified.record.json, signed by the
    root: the disc carries a signed "every card opened every node's envelope", not only an appended log (regalia-kms-d9
    on #120)."""
    import hmac
    with open(record_path, "rb") as f:
        record_bytes = f.read(1 << 20)
    with open(sealed_path, "rb") as f:
        sealed = json.loads(f.read(1 << 20))
    require(sealed.get("schema") == SCHEMA_SEALED, "not a sealed offline-key file")
    record = verify_record(json.loads(record_bytes), root_entry_of(sealed), SCHEMA_OWNERAUTH)      # before the root signs anything about it
    require(record.get("schema") == SCHEMA_OWNERAUTH, "not an owner-authorization record")
    record_sha = hashlib.sha256(record_bytes).hexdigest()
    require(sealed["master_id"] == record["master_id"], "not the sealed file of this record's set")
    master, indices, identifier = combine(read_shares(stream), sealed)
    try:
        bundle = unseal(master, sealed)
        verify_keys = {k["subkey"]: bytearray(verify_key_of(master, record["session"], k["subkey"])) for k in record["yk_recipients"]}
    finally:
        zero(master)
    root = _private_key(bundle["keys"]["root"])
    del bundle
    nodes = sorted(record["nodes"])
    seen = {}
    log = os.path.join(directory, VERIFY_LOG)
    try:
        if os.path.exists(log):
            with open(log) as f:
                for line in f:
                    e = json.loads(line)
                    if (e.get("session") == record["session"] and e.get("record_sha256") == record_sha and sorted(e.get("proven", [])) == nodes
                            and not e.get("failed") and e.get("subkey") in verify_keys and isinstance(e.get("mac"), str)
                            and hmac.compare_digest(e["mac"], entry_mac(verify_keys[e["subkey"]], e))):
                        seen[e["subkey"]] = e["serial"]
    finally:
        for key in verify_keys.values():
            zero(key)
    missing = [k["subkey"] for k in record["yk_recipients"] if k["subkey"] not in seen]
    require(not missing, "not yet proven to open every envelope: the YubiKeys with subkeys %s" % ", ".join(m[-16:] for m in missing))
    with open(log, "rb") as f:
        log_sha = hashlib.sha256(f.read()).hexdigest()
    verified = {"schema": SCHEMA_RECORD, "event": "ownerauth-verified", "session": record["session"], "nodes": nodes,
                "cards": [{"subkey": k, "serial": seen[k]} for k in sorted(seen)], "ownerauth_record_sha256": record_sha,
                "verify_log_sha256": log_sha, "share_indices": indices, "slip39_identifier": identifier, "master_id": record["master_id"],
                "root_entry": record["root_entry"], "tool": TOOL,
                "at": (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    write_record(directory, "ownerauth-verified", root, verified, RECORD_DOMAIN)
    del root
    return seen


def write_record(out, stem, root, record, domain):
    """OUT/<stem>.record.json: `record` signed by the root over `domain`, its kind's (RECORD_DOMAIN or OWNERAUTH_DOMAIN:
    the caller built the record and names its kind), never overwriting. Returns the path."""
    require(RECORD_DOMAINS.get(record.get("schema")) == domain, "a record is signed under its own kind's domain")
    path = os.path.join(out, stem + ".record.json")
    signature = root.sign(domain + canonical(record))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(canonical({"record": record, "signature": signature.hex()}) + b"\n")
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        os.unlink(path)                   # the file this call created, by its exact name: never a partial record
        raise
    return path


def verify_record(document, root, kind):
    """A record of `kind` (SCHEMA_RECORD or SCHEMA_OWNERAUTH, the CALLER's: regalia-avz) and its signature under that
    kind's domain and `root`, the PINNED root (64 hex: the sealed set's public header, sealed_root), never under the root
    entry the record names itself: any key can sign a record naming itself, so that proves nothing about who signed it
    (7e, 2026-10-28; ed and 95 on regalia-kms#447). Returns the record, or Refused."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519
    require(isinstance(root, str) and re.fullmatch(r"[0-9a-f]{64}", root) is not None,
            "a record is verified under the pinned root (64 hex), never under the root it names itself")
    require(isinstance(document, dict) and set(document) == {"record", "signature"}, "not an offline-key record")
    require(kind in RECORD_DOMAINS, "a record is verified as one kind, %s or %s" % (SCHEMA_RECORD, SCHEMA_OWNERAUTH))
    record = document["record"]
    require(isinstance(record, dict) and record.get("schema") == kind, "schema must be %s" % kind)
    require(record.get("root_entry") == {"alg": "ed25519", "key": root},
            "the record is signed by another root than this sealed set's: its origin is not this ceremony's")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(root)).verify(bytes.fromhex(document["signature"]),
                                                                               RECORD_DOMAINS[kind] + canonical(record))
    except (InvalidSignature, ValueError):
        raise Refused("the record's signature does not verify under its root entry") from None
    return record


def verify_any_record(document, root):
    """The verify CLI's: the record as whichever kind verifies it, each tried as verify_record does, under its own domain.
    A record is refused unless one kind takes it whole. Returns the record, or the first kind's Refused."""
    refusals = []
    for kind in sorted(RECORD_DOMAINS):
        try:
            return verify_record(document, root, kind)
        except Refused as refused:
            refusals.append("as %s: %s" % (kind, refused))
    raise Refused("; ".join(refusals))


# ---- the genesis step's check of offline-keys.record.json (regalia-ceremony#134) -------------------------------------
# THE FORMAT CONTRACT with regalia-kms (deploy/baremetal/manifest.py offline_keys_record, on kms main since #438, 6fe15615;
# `propose --genesis` requires --offline-keys-record and reads K_A from it only). Any change to the generation record's
# format is announced to regalia-kms first (#134); test_genesis_record_contract.py pins every item below.
GENESIS_RECORD_FIELDS = ("schema", "event", "threshold", "shares", "slip39_identifier", "master_id", "publics", "root_entry",
                         "anchor_policy_entry", "root_fingerprint", "files", "operation_proof", "tool", "at")


def genesis_record(document, root):
    """The generation record `document` as regalia-kms's propose --genesis takes it, checked here first so the ceremony
    refuses a missing, forged or wrong record before any regalia-kms code runs: exactly {record, signature}, the signature
    128 hex by the PINNED root `root` (64 hex, the sealed set's header) over RECORD_DOMAIN + canonical(record); exactly the
    14 fields; event "generate"; root_fingerprint the root's; threshold <= shares, counts; at and master_id strings;
    anchor_policy_entry a typed P-256 point equal to publics["anchor-policy"]'s SPKI; operation_proof["anchor-policy"]
    "verified". Returns the record, or Refused."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    require(isinstance(document, dict) and isinstance(document.get("signature"), str)
            and re.fullmatch(r"[0-9a-f]{128}", document["signature"]) is not None, "the offline-keys record's signature is not 128 hex")
    record = verify_record(document, root, SCHEMA_RECORD)
    _exact(record, GENESIS_RECORD_FIELDS, "the offline-keys record")
    require(record["event"] == "generate", "the offline-keys record is not a generation record (event %r): genesis takes K_A "
            "from the record step o wrote, never from a forms-verified, session or ownerauth-verified one" % (record["event"],))
    require(record["root_fingerprint"] == root_fingerprint(record["root_entry"]), "the offline-keys record's root_fingerprint is not the root's")
    require(all(type(record[k]) is int for k in ("threshold", "shares")) and 1 <= record["threshold"] <= record["shares"],
            "the offline-keys record's threshold and shares are not counts with threshold <= shares")
    require(isinstance(record["at"], str) and isinstance(record["master_id"], str), "the offline-keys record's at and master_id are not strings")
    entry = record["anchor_policy_entry"]
    _exact(entry, ("alg", "key"), "the offline-keys record's anchor_policy_entry")
    require(entry["alg"] == "ecdsa-p256" and isinstance(entry["key"], str) and re.fullmatch(r"04[0-9a-f]{128}", entry["key"]) is not None,
            "the offline-keys record's anchor_policy_entry is not a typed ecdsa-p256 point (04 || X || Y, 130 hex)")
    published = record["publics"].get("anchor-policy") if isinstance(record["publics"], dict) else None
    require(isinstance(published, dict) and published.get("alg") == "ecdsa-p256" and isinstance(published.get("spki"), str),
            "the offline-keys record publishes no ecdsa-p256 anchor-policy key")
    try:
        public = serialization.load_der_public_key(base64.b64decode(published["spki"], validate=True))
        require(isinstance(public, ec.EllipticCurvePublicKey) and isinstance(public.curve, ec.SECP256R1), "")
        point = public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()
    except (ValueError, TypeError, Refused):
        raise Refused("the offline-keys record's published anchor-policy key is not a P-256 public key") from None
    require(point == entry["key"], "the offline-keys record's anchor_policy_entry is not its published anchor-policy key")
    proof = record["operation_proof"]
    require(isinstance(proof, dict) and proof.get("anchor-policy") == "verified",
            "the offline-keys record shows no generation proof for K_A (operation_proof[\"anchor-policy\"] is not \"verified\")")
    return record


def typed_anchor_matches(record, typed):
    """The typed second channel (#134): `typed`, K_A's fingerprint as the operator read it off the ceremony SHEET, equal to
    the verified record's. Compared in constant time; never shown first."""
    import hmac
    typed = (typed or "").strip().lower()
    require(re.fullmatch(r"[0-9a-f]{64}", typed) is not None, "the ANCHOR-POLICY-FINGERPRINT typed is not 64 hex: nothing was proposed")
    require(hmac.compare_digest(typed.encode(), anchor_fingerprint(record["anchor_policy_entry"]).encode()),
            "the ANCHOR-POLICY-FINGERPRINT typed from the sheet is not this record's K_A: nothing was proposed")


SCHEMA_CARDS = "regalia.card-ceremony-record/v1"
CARD_ROLES = ("owner-main", "owner-backup")     # ADR-0002 D30.7: the OWNER pair, not the developer cards
# The bench's staging YubiKeys (the memory of 2026-10-01; D28.5/D30: never a bench serial in the ceremony). One list,
# checked once in the record, so neither reader has to keep its own (regalia-kms-d9 on #121).
BENCH_YUBIKEYS = ("36345471", "36344616", "35718625")
_SERIAL = re.compile(r"[1-9][0-9]{0,9}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_FPR = re.compile(r"[0-9A-F]{40}")


def _exact(obj, keys, where):
    require(isinstance(obj, dict), "%s is not an object" % where)
    unknown, missing = sorted(set(obj) - set(keys)), sorted(set(keys) - set(obj))
    require(not unknown, "%s has an unknown field: %s" % (where, ", ".join(unknown)))
    require(not missing, "%s is missing: %s" % (where, ", ".join(missing)))


def _ascii(value, where):
    """Every string in the record is ASCII, so the bytes signed (ensure_ascii=False) are the bytes regalia-kms's
    membership.canonical (ensure_ascii=True) makes of it: one canonical form on both sides."""
    if isinstance(value, dict):
        for k, v in value.items():
            _ascii(k, where)
            _ascii(v, "%s.%s" % (where, k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _ascii(v, "%s[%d]" % (where, i))
    elif isinstance(value, str):
        require(value.isascii(), "%s is not ASCII" % where)


def ssh_ed25519_raw(line, where):
    """The raw 32-byte key of an `ssh-ed25519 <base64>` line, as 64 hex."""
    fields = line.split(" ") if isinstance(line, str) else []
    require(len(fields) == 2 and fields[0] == "ssh-ed25519", "%s is not an `ssh-ed25519 <base64>` line" % where)
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except ValueError:
        raise Refused("%s is not base64" % where) from None
    parts, at = [], 0
    while at + 4 <= len(blob) and len(parts) < 3:
        (size,) = struct.unpack(">I", blob[at:at + 4])
        parts.append(blob[at + 4:at + 4 + size])
        at += 4 + size
    require(at == len(blob) and len(parts) == 2 and parts[0] == b"ssh-ed25519" and len(parts[1]) == 32,
            "%s does not hold exactly one 32-byte Ed25519 key" % where)
    return parts[1].hex()


def card_record_check(record):
    """The card-ceremony record's rules (ADR-0002 D30, regalia-ceremony#111 step 2), as the writer enforces them and
    regalia-kms's verifier mirrors them (the vectors in qubes/emulator/tests/vectors/card-ceremony-record). Returns the
    record, or Refused naming the first rule broken."""
    _exact(record, ("schema", "event", "sequence", "supersedes", "owner_keys", "ownerauth_recipients", "ssh_signers", "release_key",
                    "session", "root_entry", "root_fingerprint", "tool", "at"), "the record")
    _ascii(record, "the record")
    require(record["schema"] == SCHEMA_CARDS and record["event"] == "card-ceremony", "schema must be %s, event card-ceremony" % SCHEMA_CARDS)
    require(isinstance(record["session"], str) and re.fullmatch(r"[0-9a-f]{32}", record["session"]) is not None, "session is 32 hex")
    # freshness (regalia-kms#403): each card record under a root is one more than the last, and names its digest
    require(isinstance(record["sequence"], int) and not isinstance(record["sequence"], bool) and record["sequence"] >= 1,
            "sequence is an integer from 1")
    if record["sequence"] == 1:
        require(record["supersedes"] == "", "the first card record (sequence 1) supersedes nothing: supersedes is \"\"")
    else:
        require(isinstance(record["supersedes"], str) and _HEX64.fullmatch(record["supersedes"]) is not None,
                "a card record after the first names the one it supersedes: the SHA-256 of its canonical bytes, 64 hex")
    require(isinstance(record["tool"], str) and record["tool"], "tool names the writer")
    require(isinstance(record["at"], str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", record["at"]) is not None,
            "at is YYYY-MM-DDTHH:MM:SSZ")
    _exact(record["root_entry"], ("alg", "key"), "root_entry")
    require(record["root_entry"]["alg"] == "ed25519" and _HEX64.fullmatch(str(record["root_entry"]["key"])), "root_entry is an Ed25519 key, 64 hex")
    require(record["root_fingerprint"] == root_fingerprint(record["root_entry"]), "root_fingerprint is not the SHA-256 of the root key")
    owners = record["owner_keys"]
    require(isinstance(owners, list) and len(owners) == 2, "owner_keys holds exactly the two owner cards' SIG keys (D30.7)")
    for i, k in enumerate(owners):
        _exact(k, ("role", "serial", "alg", "key", "attested", "attestation_sha256"), "owner_keys[%d]" % i)
        require(k["role"] in CARD_ROLES, "owner_keys[%d].role is owner-main or owner-backup" % i)
        require(isinstance(k["serial"], str) and _SERIAL.fullmatch(k["serial"]), "owner_keys[%d].serial is a decimal YubiKey serial" % i)
        require(k["alg"] == "ed25519" and isinstance(k["key"], str) and _HEX64.fullmatch(k["key"]), "owner_keys[%d] is an Ed25519 key, 64 hex" % i)
        require(k["attested"] is True, "owner_keys[%d] is not attested: an owner key is generated on its card (D5)" % i)
        # the evidence behind "attested" (d9 on #121): the SHA-256 of the DER of the SIG, DEC and AUT keys' attestation
        # certificates (all three touch-fixed under D30.7, so all three named: 1e on #400), whose files go on the disc
        # beside the record, so an auditor re-checks the claim and not only the root's word
        _exact(k["attestation_sha256"], ("sig", "dec", "aut"), "owner_keys[%d].attestation_sha256" % i)
        require(all(isinstance(v, str) and _HEX64.fullmatch(v) for v in k["attestation_sha256"].values()),
                "owner_keys[%d].attestation_sha256 gives each certificate's SHA-256, 64 hex" % i)
    require(sorted(k["role"] for k in owners) == sorted(CARD_ROLES), "owner_keys has the roles owner-main and owner-backup, once each")
    serials = {k["serial"] for k in owners}
    require(len(serials) == 2, "the two owner cards have distinct serials")
    rel = record["release_key"]
    _exact(rel, ("alg", "key", "fingerprint", "cards", "imported", "attested"), "release_key")
    require(rel["alg"] == "ed25519" and isinstance(rel["key"], str) and _HEX64.fullmatch(rel["key"]), "release_key is an Ed25519 key, 64 hex")
    require(isinstance(rel["fingerprint"], str) and _FPR.fullmatch(rel["fingerprint"]), "release_key.fingerprint is 40 upper-case hex")
    require(rel["imported"] is True and rel["attested"] is False, "the release key is imported, not attested (D29.2)")
    require(isinstance(rel["cards"], list) and len(rel["cards"]) == 2 and all(isinstance(c, str) and _SERIAL.fullmatch(c) for c in rel["cards"])
            and len(set(rel["cards"])) == 2, "release_key.cards are the two release cards' serials")
    require(not set(rel["cards"]) & serials, "a release card is also an owner card: the owner cards never hold the release key (D30.7)")
    require(rel["key"] not in {k["key"] for k in owners}, "the release key is an owner key: the release cards hold no owner key (D30.7)")
    for name, fields in (("ownerauth_recipients", ("serial", "primary", "subkey")), ("ssh_signers", ("serial", "key"))):
        items = record[name]
        require(isinstance(items, list), "%s is a list" % name)
        for i, item in enumerate(items):
            _exact(item, fields, "%s[%d]" % (name, i))
            require(isinstance(item["serial"], str) and _SERIAL.fullmatch(item["serial"]), "%s[%d].serial is a decimal YubiKey serial" % (name, i))
        require(sorted(item["serial"] for item in items) == sorted(serials), "%s has one entry for each owner card" % name)
    for i, r in enumerate(record["ownerauth_recipients"]):
        require(all(isinstance(r[f], str) and _FPR.fullmatch(r[f]) for f in ("primary", "subkey")) and r["primary"] != r["subkey"],
                "ownerauth_recipients[%d] names a primary and a different encryption subkey, 40 upper-case hex" % i)
    fprs = [r[f] for r in record["ownerauth_recipients"] for f in ("primary", "subkey")]
    require(len(set(fprs)) == len(fprs), "an ownerauth fingerprint is used twice: each owner card has its own primary and its own "
            "decryption subkey, or one card would count twice in the proof (d9 on #121)")
    require(rel["fingerprint"] not in fprs, "the release key's fingerprint is an ownerauth fingerprint: the release cards hold no "
            "owner card's key (D30.7; 7e on #121)")
    certs = [v for k in owners for v in k["attestation_sha256"].values()]
    require(len(set(certs)) == len(certs), "an attestation certificate is named twice: each key has its own")
    every_serial = sorted(serials | set(rel["cards"]))
    bench = [x for x in every_serial if x in BENCH_YUBIKEYS]
    require(not bench, "a bench YubiKey is named (%s): the ceremony never uses a bench serial (D28.5, D30)" % ", ".join(bench))
    ssh = [ssh_ed25519_raw(s["key"], "ssh_signers[%d].key" % i) for i, s in enumerate(record["ssh_signers"])]
    every = [record["root_entry"]["key"], rel["key"]] + [k["key"] for k in owners] + ssh
    require(len(set(every)) == len(every), "a key is used twice among the root, the release key, the owner keys and the SSH keys")
    return record


def card_record_digest(record):
    """A card record's digest, as `supersedes` and the signing record name it: SHA-256 of its canonical bytes (the form
    the signature covers, without its domain), 64 hex (regalia-kms#403)."""
    return hashlib.sha256(canonical(record)).hexdigest()


SIGNING_RECORD = "signing-record.jsonl"     # regalia-kms manifest.py's RECORD, in the same --state-dir
SIGNING_STATE = "regalia-signing-state.json"    # the state directory's marker, agreed with regalia-kms-1e (#403 point 7)
SCHEMA_SIGNING_STATE = "regalia.signing-state/v1"
MAX_SIGNING_RECORD = 1 << 22             # 4 MiB: a larger signing record is refused, never read in part


def _marker_for(state_dir, pinned_root):
    """The state directory's marker, checked (O_NOFOLLOW, a 0600 regular file of the directory's owner, exactly
    {schema, root}, root the pinned one). Returns the directory's stat."""
    info = _state_dir_info(state_dir)
    require(_signing_state_root(state_dir, info) == pinned_root,
            "%s names another root than the pinned one: another laptop's or another root's directory" % SIGNING_STATE)
    return info


def _signing_state_root(state_dir, info):
    """The root the state directory's marker names: O_NOFOLLOW, a regular file of the directory's owner (`info`, its
    stat), 0600, exactly {schema, root}. A missing marker is refused: an empty or foreign directory cannot be judged."""
    import stat as _stat
    try:
        fd = os.open(os.path.join(state_dir, SIGNING_STATE), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        raise Refused("%s has no %s: not a signing state directory this root's records can be judged in" % (state_dir, SIGNING_STATE)) from None
    except OSError as error:
        raise Refused("%s cannot be opened as a regular file (%s)" % (SIGNING_STATE, error)) from None
    with os.fdopen(fd, "rb") as f:
        marker_info = os.fstat(f.fileno())
        require(_stat.S_ISREG(marker_info.st_mode) and marker_info.st_uid == info.st_uid and _stat.S_IMODE(marker_info.st_mode) == 0o600,
                "%s must be a regular file of the directory's owner, mode 0600" % SIGNING_STATE)
        try:
            marker = json.loads(f.read(4096))
        except ValueError:
            raise Refused("%s is not JSON" % SIGNING_STATE) from None
    _exact(marker, ("schema", "root"), SIGNING_STATE)
    require(marker["schema"] == SCHEMA_SIGNING_STATE, "%s's schema is not %s" % (SIGNING_STATE, SCHEMA_SIGNING_STATE))
    return marker["root"]


def read_signing_state(state_dir, pinned_root, *, durable=False):
    """The card-record consumer's view of the laptop's state directory: its marker (O_NOFOLLOW, a regular file of the
    directory's owner, 0600, exactly {schema, root}, root the PINNED one; a missing marker is refused, since an empty
    or foreign directory cannot be judged) and then its signing record's lines. Returns the lines (dicts or
    whatever JSON each line holds, for card_record_current to judge)."""
    import stat as _stat
    info = _marker_for(state_dir, pinned_root)
    lines = _signing_record_lines(_signing_record_bytes(state_dir, info, durable=durable))
    baselines = [line for line in lines if isinstance(line, dict) and line.get("kind") == BASELINE_KIND]
    if baselines:                               # a rebuilt log carries the root-signed record of its rebuild (d9 on #406)
        try:
            fd = os.open(os.path.join(state_dir, REBUILD_RECORD), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            raise Refused("the signing record has a baseline but %s holds no %s as a regular file" % (state_dir, REBUILD_RECORD)) from None
        with os.fdopen(fd, "rb") as f:
            rb_info = os.fstat(f.fileno())
            require(_stat.S_ISREG(rb_info.st_mode) and rb_info.st_uid == info.st_uid and _stat.S_IMODE(rb_info.st_mode) == 0o600,
                    "%s must be a regular file of the directory's owner, mode 0600" % REBUILD_RECORD)
            rebuild = verify_rebuild_record(json.loads(f.read(1 << 20)), pinned_root)
        base = baselines[0]
        require(rebuild["baseline"] == {"sequence": base.get("sequence"), "digest": base.get("digest"), "source": base.get("source")},
                "the rebuild record does not name the signing record's baseline")
        # the record the rebuild signed is the one after the baseline, not another N+1 beside it (1e on #444)
        after = [line for line in lines if isinstance(line, dict) and line.get("kind") == "card-record"
                 and line.get("sequence") == rebuild["rebuilt"].get("sequence")]
        require(all(line.get("digest") == rebuild["rebuilt"].get("digest") for line in after),
                "the signing record's card record %s is not the one its rebuild record re-signed" % rebuild["rebuilt"].get("sequence"))
    return lines


@contextmanager
def _signing_record_reader(state_dir, info, *, durable=False):
    """The signing record's bytes as the marker's directory (`info`, its stat) holds them: never through a link, the
    owner's 0600 regular file, and whole. A link to an older copy, or a tail cut off at a line boundary, would make an
    older card record read as the newest (d9 on #126)."""
    import fcntl
    import stat as _stat
    with ExitStack() as stack:
        parent = None
        path = os.path.join(state_dir, SIGNING_RECORD)
        if durable:
            parent = os.open(state_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            stack.callback(os.close, parent)
            require(os.path.samestat(os.fstat(parent), info), "the signing state directory changed")
            path = SIGNING_RECORD
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        except FileNotFoundError:
            raise Refused("%s holds no %s" % (state_dir, SIGNING_RECORD)) from None
        except OSError as error:
            raise Refused("%s cannot be opened as a regular file (%s)" % (SIGNING_RECORD, error)) from None
        f = stack.enter_context(os.fdopen(fd, "rb"))
        if durable:
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Refused("another process is writing %s: retry the operation" % SIGNING_RECORD) from None
        log_info = os.fstat(f.fileno())
        require(_stat.S_ISREG(log_info.st_mode) and log_info.st_uid == info.st_uid and _stat.S_IMODE(log_info.st_mode) == 0o600,
                "%s must be a regular file of the directory's owner, mode 0600" % SIGNING_RECORD)
        data = f.read(MAX_SIGNING_RECORD + 1)
        if durable:
            # A complete line can still be visible after a failed append fsync.
            # Sync this open log and its directory under the same lock used by writers.
            os.fsync(f.fileno())
            _fsync_dir(f"/proc/self/fd/{parent}")
        yield data


def _signing_record_bytes(state_dir, info, *, durable=False):
    with _signing_record_reader(state_dir, info, durable=durable) as data:
        return data


def _signing_record_split(data):
    """The signing record's bytes as (offset, text) per line, split at b"\\n" only, as its writers end each line. The
    one rule for its lines and their offsets: str.splitlines() also splits at \\r, \\x85, U+2028 and others, so a session
    line's offset taken another way would hash a different prefix than the line it judges (CodeRabbit on #139)."""
    require(len(data) <= MAX_SIGNING_RECORD, "%s is larger than %d bytes: refused whole, never read in part" % (SIGNING_RECORD, MAX_SIGNING_RECORD))
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("%s is not UTF-8" % SIGNING_RECORD) from None
    pieces = data.split(b"\n")
    if pieces and pieces[-1] == b"":
        pieces.pop()                                          # the newline that ends the last line
    split, at = [], 0
    for piece in pieces:
        split.append((at, piece.decode("utf-8")))
        at += len(piece) + 1
    return split


def _signing_record_lines(data):
    """The signing record's bytes as its lines (whatever JSON each holds), by one rule for the reader and the writer:
    whole (at most MAX_SIGNING_RECORD), UTF-8, each line JSON, lines as _signing_record_split cuts them."""
    texts = [text for _, text in _signing_record_split(data)]
    lines = []
    for i, text in enumerate(texts):
        try:
            lines.append(json.loads(text))
        except ValueError:
            raise Refused("line %d of the signing record is not JSON (a torn write?)" % (i + 1)) from None
    return lines


def verify_rebuild_record(document, pinned_root):
    """The root-signed record of a rebuild (regalia-kms#406): exactly {record, signature}, schema SCHEMA_REBUILD, signed
    by the PINNED root over REBUILD_DOMAIN and the canonical record. Returns the record."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519
    require(isinstance(document, dict) and set(document) == {"record", "signature"}, "not a rebuild record: exactly record and signature")
    record = document["record"]
    _exact(record, ("schema", "event", "baseline", "disc_record_sha256", "rebuilt", "root_entry", "root_fingerprint", "session",
                    "tool", "at"), "the rebuild record")
    require(record["schema"] == SCHEMA_REBUILD and record["event"] == "card-record-rebuild", "not a rebuild record")
    _ascii(document, "the rebuild record")
    _exact(record["baseline"], ("sequence", "digest", "source"), "the rebuild record's baseline")
    _exact(record["rebuilt"], ("sequence", "digest"), "the rebuild record's rebuilt")
    require(record["root_entry"] == {"alg": "ed25519", "key": pinned_root}, "the rebuild record names another root than the pinned one")
    require(record["root_fingerprint"] == root_fingerprint(record["root_entry"]), "the rebuild record's root_fingerprint is not the root's")
    # as regalia-kms's verify_rebuild (1e's #444): every field typed, and the rebuilt record the one after the baseline
    for what in ("baseline", "rebuilt"):
        entry = record[what]
        require(isinstance(entry["sequence"], int) and not isinstance(entry["sequence"], bool) and entry["sequence"] >= 1,
                "the rebuild record's %s.sequence is not a count from 1" % what)
        require(isinstance(entry["digest"], str) and _HEX64.fullmatch(entry["digest"]) is not None,
                "the rebuild record's %s.digest is not a SHA-256 (64 lowercase hex)" % what)
    require(record["baseline"]["source"] in BASELINE_SOURCES, "the rebuild record's baseline.source is not one of chain, sheet")
    require(record["rebuilt"]["sequence"] == record["baseline"]["sequence"] + 1, "the rebuild record's rebuilt record is not the one after its baseline")
    require(isinstance(record["disc_record_sha256"], str) and _HEX64.fullmatch(record["disc_record_sha256"]) is not None,
            "the rebuild record's disc_record_sha256 is not a SHA-256 (64 lowercase hex)")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_root)).verify(bytes.fromhex(document["signature"]),
                                                                                      REBUILD_DOMAIN + canonical(record))
    except (InvalidSignature, ValueError, TypeError):
        raise Refused("the rebuild record's signature does not verify under the pinned root") from None
    return record


KMS_REGISTRY_UPDATE = "kms-dkek-registry-update"


def latest_kms_registry_update(lines, root):
    """Return the last write-ahead entry and whether a card record has covered it."""
    signed = False
    for line in reversed(lines):
        if line["kind"] in ("card-record", BASELINE_KIND):
            signed = True
        if line["kind"] == KMS_REGISTRY_UPDATE:
            _exact(line, ("kind", "key", "previous", "fingerprint"), "KMS DKEK registry journal entry")
            require(line["key"] == root and all(_HEX64.fullmatch(str(line[k])) for k in ("previous", "fingerprint")),
                    "invalid KMS DKEK registry journal entry")
            return line, signed
    return None, False


def read_kms_registry_state(state_dir):
    root = _signing_state_root(state_dir, _state_dir_info(state_dir))
    lines = kms_live_state(state_dir, root)
    require(card_lines_of(lines, root), "the KMS DKEK registry needs an established card signing state")
    return latest_kms_registry_update(lines, root)


def note_kms_registry_update(state_dir, previous, fingerprint):
    root = _signing_state_root(state_dir, _state_dir_info(state_dir))

    def follows(lines, data):
        require(card_lines_of(lines, root), "the KMS DKEK registry needs an established card signing state")
        update, _ = latest_kms_registry_update(lines, root)
        require(update and previous == update["fingerprint"],
                "registry differs from the trusted signing state's latest registry update")

    _append_line(state_dir, {"kind": KMS_REGISTRY_UPDATE, "key": root, "previous": previous,
                             "fingerprint": fingerprint}, follows, sync_parent=True)


def append_card_record_line(state_dir, record, now=None):
    """When the root signs a card record: one line in the laptop's root signing record (the file `manifest sign
    --state-dir` appends to), {kind, sequence, digest, key, at}, appended and synced as manifest.py's _append_record
    does. regalia-kms's reader (#403) requires these lines gapless from 1, chained by supersedes.

    Nothing is appended that the reader would refuse (CodeRabbit on #121): the log must be the directory owner's 0600
    regular file, and the record must continue its card-record lines, sequence M+1 superseding line M's digest (1 and
    "" on an empty log). A duplicate, a gap or a fork is refused before a byte is written. The record itself is judged
    by card_record_check, and must be the marker's root's (CodeRabbit on #121)."""
    card_record_check(record)
    line = {"kind": "card-record", "sequence": record["sequence"], "digest": card_record_digest(record),
            "key": record["root_entry"]["key"], "at": (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")}

    def follows(existing, data):
        card = card_lines_of(existing, record["root_entry"]["key"])          # a rebuilt log's baseline counts as line N
        expected = (card[-1]["sequence"] + 1, card[-1]["digest"]) if card else (1, "")
        require((record["sequence"], record["supersedes"]) == expected,
                "this card record does not follow the signing record (sequence %d superseding %s expected, got %d superseding %s): "
                "nothing was appended" % (expected[0], expected[1] or "nothing", record["sequence"], record["supersedes"] or "nothing"))
        fingerprint = card_registry_fingerprint(record)
        update, _ = latest_kms_registry_update(existing, line["key"])
        if update:
            require(fingerprint == update["fingerprint"],
                    "card record must carry the latest KMS DKEK registry fingerprint")
        elif fingerprint:
            # Enroll before publishing the card line. Later writers must retain the pin.
            return [{"kind": KMS_REGISTRY_UPDATE, "key": line["key"],
                     "previous": fingerprint, "fingerprint": fingerprint}]
    return _append_line(state_dir, line, follows)


def _append_line(state_dir, line, follows, *, sync_parent=False):
    """One line appended to the signing record and synced, after `follows` has judged the lines already there (read
    whole, by the reader's rule): the directory this user's 0700 one, the log its owner's 0600 regular file."""
    import fcntl
    import stat as _stat
    info = _state_dir_info(state_dir)
    # every line under the root the directory's marker names (CodeRabbit on #121)
    root = _signing_state_root(state_dir, info)
    require(line["key"] == root, "this %s is signed for another root than %s names: nothing was appended"
            % ({"card-record": "card record", "session": "session line"}.get(line["kind"], "baseline"), SIGNING_STATE))
    fd = os.open(os.path.join(state_dir, SIGNING_RECORD), os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        try:                                    # two writers judging the same lines would both append (7e on #128)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("another process is writing %s: nothing was appended; run one signing step at a time" % SIGNING_RECORD) from None
        log_info = os.fstat(fd)
        require(_stat.S_ISREG(log_info.st_mode) and log_info.st_uid == info.st_uid and _stat.S_IMODE(log_info.st_mode) == 0o600,
                "%s must be a regular file of the directory's owner, mode 0600: nothing was appended" % SIGNING_RECORD)
        existing, chunk = b"", True
        while chunk and len(existing) <= MAX_SIGNING_RECORD:
            chunk = os.pread(fd, MAX_SIGNING_RECORD + 1 - len(existing), len(existing))
            existing += chunk
        lines = _signing_record_lines(existing)
        require(all(old.get("key") == root for old in lines if isinstance(old, dict) and old.get("kind") in ("card-record", BASELINE_KIND)),
                "the signing record holds a card-record line of another root: nothing was appended")
        before = follows(lines, existing) or []
        data = "".join(json.dumps(item, sort_keys=True) + "\n" for item in [*before, line]).encode()
        require(len(existing) + len(data) <= MAX_SIGNING_RECORD,      # or the reader would refuse the whole log (CodeRabbit)
                "%s would pass %d bytes with this line: nothing was appended; a full log is rebuilt from the disc "
                "(--rebuild-from-disc)" % (SIGNING_RECORD, MAX_SIGNING_RECORD))
        while data:
            data = data[os.write(fd, data):]
        os.fsync(fd)
        if sync_parent:
            _fsync_dir(state_dir)
    finally:
        os.close(fd)
    return line


BASELINE_KIND = "card-record-baseline"
BASELINE_SOURCES = ("chain", "sheet")
REBUILD_RECORD = "card-record-rebuild.record.json"
SCHEMA_REBUILD = "regalia.card-record-rebuild/v1"
# its own signing domain (1e on #406): a signature over a rebuild record can never be presented as a card record's,
# even to a reader that checks less than the exact field sets do
REBUILD_DOMAIN = b"regalia-card-record-rebuild/v1\0"


def card_lines_of(signing_lines, pinned_root):
    """The signing record's card-record lines, judged as both the reader (card_record_current) and the writer
    (card_record) judge them, so the writer never extends a log the reader refuses (d9 on #128): every line an object
    with a kind; each card-record line exactly {kind, sequence (an integer), digest (64 hex), key, at}; sequences 1..M
    without a gap; every key the pinned root. Returns the card-record lines, possibly none."""
    for i, line in enumerate(signing_lines):       # every line judged by name, never skipped (d9 on #126, #403 point 6)
        require(isinstance(line, dict) and isinstance(line.get("kind"), str) and line["kind"],
                "line %d of the signing record is not an object with a kind" % (i + 1))
    card = [line for line in signing_lines if line["kind"] in ("card-record", BASELINE_KIND)]
    baselines = [i for i, line in enumerate(card) if line["kind"] == BASELINE_KIND]
    # a rebuilt log (regalia-kms#406): ONE baseline line, the first card line, standing for the history 1..N it lost
    require(len(baselines) <= 1, "the signing record holds more than one card-record-baseline line")
    require(not baselines or baselines == [0], "a card-record-baseline line is not the first card line of the signing record")
    if baselines:
        base = card[0]
        _exact(base, ("kind", "sequence", "digest", "key", "at", "source"), "the card-record-baseline line")
        require(isinstance(base["sequence"], int) and not isinstance(base["sequence"], bool) and base["sequence"] >= 1
                and isinstance(base["digest"], str) and _HEX64.fullmatch(base["digest"]) is not None and base["source"] in BASELINE_SOURCES,
                "the card-record-baseline line is malformed (sequence an integer from 1, digest 64 hex, source chain or sheet)")
        require(base["key"] == pinned_root, "the card-record-baseline line names another root than the pinned one")
    lines = card[1:] if baselines else card
    for line in lines:
        _exact(line, ("kind", "sequence", "digest", "key", "at"), "a card-record line of the signing record")
        require(isinstance(line["sequence"], int) and not isinstance(line["sequence"], bool) and isinstance(line["digest"], str)
                and _HEX64.fullmatch(line["digest"]) is not None and isinstance(line["key"], str),
                "a card-record line of the signing record is malformed (sequence an integer, digest 64 hex)")
    start = card[0]["sequence"] + 1 if baselines else 1
    require([line.get("sequence") for line in lines] == list(range(start, start + len(lines))),
            ("the signing record's card-record lines are not 1..%d without a gap" % len(lines)) if not baselines else
            ("the signing record's card-record lines are not %d..%d without a gap after its baseline" % (start, start + len(lines) - 1)))
    require(all(line.get("key") == pinned_root for line in lines), "a card-record line names another root than the pinned one")
    return card


def _fsync_dir(path):
    """The directory entry made durable: a file's own fsync does not make its name survive a power cut (d9 on #128)."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def card_record_current(document, pinned_root, signing_lines, pin=None, note=None):
    """A card record that is the NEWEST the pinned root signed (regalia-kms#403): verify_card_record, then the laptop's
    signing record's card-record lines (dicts, in file order) must run 1..M without a gap, this record must be line M
    (its sequence and digest), and its supersedes must be line M-1's digest. An older record, which still verifies, is
    refused: after a rotation it would vouch for a retired key. Returns the record."""
    record = verify_card_record(document, pinned_root)
    lines = card_lines_of(signing_lines, pinned_root)
    require(lines, "the signing record holds no card-record line: this card record cannot be shown to be the newest")
    if pin is not None:
        # after genesis the verified chain's card_record pin decides, not the laptop's log (d9 on #406): the record must
        # be the pinned one, and the log must hold it (its line, or the baseline that stands for it)
        require(isinstance(pin, (tuple, list)) and len(pin) == 2, "the pin is (sequence, digest)")
        require((record["sequence"], card_record_digest(record)) == (pin[0], pin[1]),
                "this card record is not the one the chain pins (sequence %s): only the pinned record counts after genesis" % pin[0])
        require(any((line["sequence"], line["digest"]) == (pin[0], pin[1]) for line in lines),
                "the chain's pinned card record is not in this signing record")
        return record
    newest = lines[-1]
    require(record["sequence"] == newest["sequence"] and card_record_digest(record) == newest.get("digest"),
            "this card record is not the newest the root signed (sequence %d of %d): an older one is superseded"
            % (record["sequence"], newest["sequence"]))
    if len(lines) > 1:
        require(record["supersedes"] == lines[-2].get("digest"), "this card record does not supersede the one before it in the signing record")
    elif newest["kind"] == BASELINE_KIND:
        (note or (lambda text: sys.stderr.write(text + "\n")))("supersedes not checked: history before %d rebuilt from %s"
                                                               % (newest["sequence"], newest["source"]))
    return record


def verify_card_record(document, pinned_root):
    """A card-ceremony record as regalia-kms reads it: exactly {record, signature}, signed under the PINNED root (the
    record's root_entry must name it), over CARD_RECORD_DOMAIN and the canonical record, and every rule of
    card_record_check. Returns the record, or Refused."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519
    require(isinstance(document, dict) and set(document) == {"record", "signature"}, "not a record: exactly record and signature")
    require(isinstance(document["signature"], str) and re.fullmatch(r"[0-9a-f]{128}", document["signature"]) is not None,
            "the signature is 128 hex")
    record = document["record"]
    require(isinstance(record, dict) and isinstance(record.get("root_entry"), dict) and record["root_entry"].get("key") == pinned_root,
            "the record names another root than the pinned one")
    _ascii(record, "the record")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_root)).verify(bytes.fromhex(document["signature"]),
                                                                                      CARD_RECORD_DOMAIN + canonical(record))
    except (InvalidSignature, ValueError):
        raise Refused("the signature does not verify under the pinned root") from None
    return card_record_check(record)


SCHEMA_RELEASE_IMPORT = "regalia.release-import/v1"     # developer-keys.py's facts, one per release card (#124)
CARD_FIELDS = ("owner_keys", "ownerauth_recipients", "ssh_signers")


def _tty_ask(prompt):
    with open("/dev/tty") as tty:
        sys.stderr.write(prompt)
        sys.stderr.flush()
        return tty.readline().strip()


def release_from_imports(paths):
    """The card record's release_key, from the two release cards' import facts (developer-keys.py release-import):
    one key and one fingerprint on both, imported, not attested."""
    require(isinstance(paths, list) and len(paths) == 2, "--release-import is given twice: the two release cards' facts")
    facts = []
    for path in paths:
        with open(path, "rb") as f:
            fact = json.loads(f.read(1 << 16))
        require(isinstance(fact, dict) and fact.get("schema") == SCHEMA_RELEASE_IMPORT, "%s is not a release card's import facts" % path)
        require(fact.get("imported") is True and fact.get("attested") is False and fact.get("touch") == "fixed",
                "%s does not record a key imported with a fixed touch policy" % path)
        require(all(isinstance(fact.get(k), str) for k in ("serial", "key", "fingerprint")),
                "%s does not name the card's serial, key and fingerprint (7e on #128)" % path)
        facts.append(fact)
    require(facts[0].get("serial") != facts[1].get("serial"), "both --release-import files are for card %s: give each release card's"
            % facts[0].get("serial"))
    require(facts[0]["key"] == facts[1]["key"] and facts[0]["fingerprint"] == facts[1]["fingerprint"],
            "the two release cards hold different keys: one release key goes on both")
    return {"alg": "ed25519", "key": facts[0]["key"], "fingerprint": facts[0]["fingerprint"],
            "cards": [facts[0]["serial"], facts[1]["serial"]], "imported": True, "attested": False}


def _state_dir_info(path):
    """The state directory's own stat, as the reader and the writer both require it: not a link (lstat), a directory
    of this user's, mode 0700 (7e on #121: the reader checked only the files in it)."""
    import stat as _stat
    try:
        info = os.lstat(path)
    except OSError as error:
        raise Refused("the state directory %s cannot be read (%s)" % (path, error)) from None
    require(_stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0,
            "the state directory %s must be a directory of this user's, mode 0700, not a link" % path)
    return info


def _state_dir(path):
    _state_dir_info(path)
    return path


def card_record_tool(registry_fingerprint):
    if registry_fingerprint is None:
        return TOOL
    require(_HEX64.fullmatch(registry_fingerprint), "KMS DKEK registry fingerprint must be 64 lowercase hex")
    # Record the writer's fingerprint option in its signed provenance string. The
    # v1 card-record schema is exact and already consumed by regalia-kms.
    return f"{TOOL} --kms-dkek-registry-sha256={registry_fingerprint}"


def card_registry_fingerprint(record):
    provenance = re.fullmatch(r"\S+ --kms-dkek-registry-sha256=([0-9a-f]{64})", record["tool"])
    return provenance[1] if provenance else None


@contextmanager
def locked_kms_directory(path, label):
    import fcntl
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o077,
                f"{label} directory must be owner-only (mode 0700)")
        fcntl.flock(directory, fcntl.LOCK_EX)
        # Open all records relative to the locked directory, even if its path moves.
        yield Path(f"/proc/self/fd/{directory}")
    finally:
        os.close(directory)


@contextmanager
def locked_kms_context(registry, state_dir):
    with locked_kms_directory(registry, "trusted registry") as primary:
        require(not os.path.samefile(primary, state_dir), "registry and signing state need separate directories")
        # Serialize writers even if they were launched against different copies.
        with locked_kms_directory(state_dir, "trusted signing state") as state:
            yield primary, f"{state}/."


def read_dkek_json(path, *, private=False, sync_parent=False):
    import stat
    limit = 16_384
    with ExitStack() as stack:
        parent = None
        if sync_parent:
            path = Path(path)
            parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            stack.callback(os.close, parent)
            path = path.name
        # A FIFO or device on custody media must not block or feed a stream of data.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            require(stat.S_ISREG(info.st_mode), "DKEK input must be a regular file")
            if private:
                require(info.st_uid == os.geteuid() and not info.st_mode & 0o077,
                        "custody share must be owner-only")
            data = file.read(limit + 1)
            require(len(data) <= limit, "oversized DKEK record")
            document = json.loads(data)
            if parent is not None:
                os.fsync(file.fileno())
                _fsync_dir(f"/proc/self/fd/{parent}")
            return document


def kms_registry_files(registry):
    # Registry writers sync file contents before renaming. Retry the directory sync before accepting visible entries.
    _fsync_dir(registry)
    return {path.name: read_dkek_json(path) for path in registry.glob("*.json")}


def kms_registry_digest(files):
    return hashlib.sha256(b"regalia.kms-dkek-registry/v2\0" + canonical(files)).hexdigest()


@contextmanager
def locked_kms_pin_store(directory, root, tool_root=None, tool_digest=None, *, separate_from=()):
    require(directory, "--pin-dir must name the independent trusted publication directory")
    location = Path(directory).resolve(strict=True)
    for path in separate_from:
        if path is not None:
            other = Path(path).resolve()
            require(location != other and location not in other.parents and other not in location.parents,
                    "the trusted publication directory must be separate from the registry and live signing state")
    spec = importlib.util.spec_from_file_location("kms_chain_pin", Path(__file__).with_name("kms_chain_pin.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    helpers = SimpleNamespace(require=require, canonical=canonical, _exact=_exact, _fsync_dir=_fsync_dir,
                              _state_dir_info=_state_dir_info, tree_digest=tree_digest, fs_type=fs_type, PYTHON=PYTHON,
                              verify_card_record=verify_card_record, card_record_digest=card_record_digest,
                              card_pin_tuple=card_pin_tuple, effective_card_pin=effective_card_pin, card_lines_of=card_lines_of,
                              BASELINE_KIND=BASELINE_KIND,
                              CARD_FIELDS=CARD_FIELDS, card_registry_fingerprint=card_registry_fingerprint,
                              kms_registry_digest=kms_registry_digest, kms_registry_files=kms_registry_files)
    with locked_kms_directory(directory, "trusted publication"):
        yield module.PinStore(helpers, location, root, tool_root, tool_digest)


def kms_signing_root(state_dir):
    return _signing_state_root(state_dir, _state_dir_info(state_dir))


def kms_live_state(state_dir, root):
    lines = read_signing_state(state_dir, root, durable=True)
    card_lines_of(lines, root)
    return lines


def card_pin_tuple(record):
    return record["sequence"], card_record_digest(record)


def effective_card_pin(lines, root, pin):
    cards = card_lines_of(lines, root)
    if cards and (cards[-1]["sequence"], cards[-1]["digest"]) == pin:
        return True
    # read_signing_state authenticated both the baseline and the rebuilt successor.
    # That one recovery signature preserves the chain-pinned record as the effective baseline.
    return (len(cards) == 2 and cards[0]["kind"] == BASELINE_KIND and cards[0]["source"] == "chain"
            and (cards[0]["sequence"], cards[0]["digest"]) == pin)


def load_card_facts(cards_path, release_paths):
    with open(cards_path, "rb") as file:
        cards = json.loads(file.read(1 << 20))
    _exact(cards, CARD_FIELDS, "--cards")
    return cards, release_from_imports(release_paths)


def release_card_envelope(pending, final, state_dir, out, record):
    root = record["root_entry"]["key"]
    info = _marker_for(state_dir, root)
    with _signing_record_reader(state_dir, info, durable=True) as data:
        cards = card_lines_of(_signing_record_lines(data), root)
        require(cards and (cards[-1]["sequence"], cards[-1]["digest"]) == card_pin_tuple(record),
                "the signing record changed before releasing this card envelope")
        os.rename(pending, final)
        _fsync_dir(out)


def card_record(sealed_path, cards_path, release_paths, state_dir, out, stream, first=False, ask=_tty_ask, now=None, *,
                registry_fingerprint=None, checked_facts=None):
    """Sign the next card-ceremony record with the root (the k offline shares on `stream`), as regalia-kms#403 and the
    marker agreed with regalia-kms-1e require (rc#111's writer requirements):
      * first=True (--first-card-record): the state directory holds no marker and no signing record; the marker
        {schema, root} is created (O_EXCL, O_NOFOLLOW, 0600) before the first line. manifest sign never creates one,
        so this is the first signing step of a laptop's state directory. A first run that crashed after the marker
        is finished the same way, also when its log exists EMPTY: _append_line creates the log before it writes the
        line, so a crash between the two leaves a zero-byte log beside the marker, and no line is history;
      * otherwise the directory is read through its marker (read_signing_state), must hold a card-record line, and the
        sequence and supersedes continue its log: never from OUT;
      * card_record_check, then the operator types the sequence and the record's digest, then the root signs;
      * released crash-safe: the signed record goes to OUT as card-record-<N>.pending.json, the log line is appended,
        then the file is renamed to card-record-<N>.record.json. A rerun deletes a pending file the log does not name,
        and releases one it does, before anything else.
    Returns (the record, the released path, whether it was only the last run's record released)."""
    import stat as _stat
    check_place(out)
    _state_dir(state_dir)
    with open(sealed_path, "rb") as f:
        sealed = json.loads(f.read(1 << 20))
    require(sealed.get("schema") == SCHEMA_SEALED, "not a sealed offline-key file")
    root_hex = root_entry_of(sealed)
    # a release left half-done by an earlier run: finished or discarded first, by its exact name
    pending = sorted(n for n in os.listdir(out) if re.fullmatch(r"card-record-[0-9]+\.pending\.json", n))
    require(len(pending) <= 1, "OUT holds more than one pending card record: %s" % ", ".join(pending))
    marker_path = os.path.join(state_dir, SIGNING_STATE)
    log_path = os.path.join(state_dir, SIGNING_RECORD)
    if first:
        # A first write may stop after creating the log or writing the enrollment entry.
        signing_lines = []
        can_start = not os.path.lexists(log_path)
        if not can_start and os.path.lexists(marker_path) and _stat.S_ISREG(os.lstat(log_path).st_mode):
            try:
                signing_lines = read_signing_state(state_dir, root_hex)
            except Refused:
                pass  # An unreadable or partial log is also history.
            else:
                can_start = not signing_lines or (len(signing_lines) == 1 and isinstance(signing_lines[0], dict)
                                                  and signing_lines[0].get("kind") == KMS_REGISTRY_UPDATE)
        require(can_start, "--first-card-record is for a state directory with no signing record; "
                "%s holds one. If the first run got as far as the log line, run again WITHOUT --first-card-record to release it"
                % state_dir)
        if os.path.lexists(marker_path):        # only a first run that crashed after the marker, before its line, leaves this
            _marker_for(state_dir, root_hex)
        card_lines = []
    else:
        signing_lines = read_signing_state(state_dir, root_hex)
        card_lines = card_lines_of(signing_lines, root_hex)    # as strictly as the reader
        require(card_lines, "%s has a marker but no card-record line: not a state directory this writer made" % state_dir)
    newest = card_lines[-1]["sequence"] if card_lines else 0
    for name in pending:
        path, n = os.path.join(out, name), int(name.split("-")[2].split(".")[0])
        if n != newest:                         # no line names it (the crash came before the line): never released
            os.unlink(path)
            continue
        try:                                    # the log names it: the last run crashed after the line, before release
            with open(path, "rb") as f:
                document = json.loads(f.read(1 << 20))
            record = verify_card_record(document, root_hex)
            require(record["sequence"] == n and card_record_digest(record) == card_lines[-1]["digest"], "not the record the log names")
        except (Refused, ValueError, KeyError, TypeError):
            kept, k = path.replace(".pending.json", ".damaged.json"), 0
            while os.path.lexists(kept):        # never over earlier evidence (d9 on #128)
                k += 1
                kept = path.replace(".pending.json", ".damaged.%d.json" % k)
            os.rename(path, kept)               # kept as evidence, out of the way
            _fsync_dir(out)
            raise Refused("card record %d is on the log but its file is damaged (kept as %s): run again to sign %d, superseding it"
                          % (n, os.path.basename(kept), n + 1)) from None
        final = path.replace(".pending.json", ".record.json")
        require(not os.path.lexists(final), "%s exists beside its pending copy" % final)
        release_card_envelope(path, final, state_dir, out, record)
        return record, final, True
    sequence = newest + 1
    supersedes = card_lines[-1]["digest"] if card_lines else ""
    update, _ = latest_kms_registry_update(signing_lines, root_hex)
    if update:
        require(registry_fingerprint == update["fingerprint"],
                "card record must carry the latest KMS DKEK registry fingerprint; use the current primary registry")
    cards, release = checked_facts if checked_facts is not None else load_card_facts(cards_path, release_paths)
    entry = {"alg": "ed25519", "key": root_hex}
    record = dict({k: cards[k] for k in CARD_FIELDS}, schema=SCHEMA_CARDS, event="card-ceremony", sequence=sequence, supersedes=supersedes,
                  release_key=release, session=secrets.token_hex(16), root_entry=entry,
                  root_fingerprint=root_fingerprint(entry), tool=card_record_tool(registry_fingerprint),
                  at=(now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    card_record_check(record)
    digest = card_record_digest(record)
    sys.stderr.write("CARD RECORD %d (supersedes %s)\n" % (sequence, supersedes or "nothing"))
    for k in record["owner_keys"]:
        sys.stderr.write("  owner key %-10s card %s  %s\n" % (k["role"], k["serial"], k["key"]))
    sys.stderr.write("  release key %s on cards %s\n" % (record["release_key"]["fingerprint"], ", ".join(record["release_key"]["cards"])))
    sys.stderr.write("  digest %s\n" % digest)
    sys.stderr.write("  compare the sequence with the ceremony sheet before typing it\n")
    typed = ask("Type the sequence and the digest's first 8 hex to sign: ")
    require(typed == "%d %s" % (sequence, digest[:8]), "the confirmation typed is not \"%d %s\": nothing was signed" % (sequence, digest[:8]))
    master, indices, identifier = combine(read_shares(stream), sealed)
    try:
        bundle = unseal(master, sealed)
    finally:
        zero(master)
    root = _private_key(bundle["keys"]["root"])
    del bundle
    from cryptography.hazmat.primitives import serialization
    require(root.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex() == root_hex,
            "the sealed root is not the one its header publishes")
    signed = canonical({"record": record, "signature": root.sign(CARD_RECORD_DOMAIN + canonical(record)).hex()}) + b"\n"
    del root
    pending_path = os.path.join(out, "card-record-%d.pending.json" % sequence)
    final_path = os.path.join(out, "card-record-%d.record.json" % sequence)
    require(not os.path.lexists(final_path), "%s already exists: nothing is overwritten" % final_path)
    fd = os.open(pending_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(signed)
        f.flush()
        os.fsync(f.fileno())
    _fsync_dir(out)
    if first and not os.path.lexists(marker_path):     # the marker before the first line, never over one
        fd = os.open(marker_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(canonical({"schema": SCHEMA_SIGNING_STATE, "root": root_hex}) + b"\n")
            f.flush()
            os.fsync(f.fileno())
        _fsync_dir(state_dir)
    append_card_record_line(state_dir, record, now)       # the log names it BEFORE it is released
    release_card_envelope(pending_path, final_path, state_dir, out, record)
    return record, final_path, False


def card_record_rebuild(sealed_path, disc_record, state_dir, out, stream, pin=None, ask=_tty_ask, now=None):
    """Rebuild a lost signing-state directory (regalia-kms#406, agreed with 1e and d9): into an EMPTY state directory,
    the marker, a card-record-baseline line standing for the lost history 1..N, the root-signed rebuild record, and
    N+1, the same content as the disc's record N, superseding it, released as card_record releases.
      * after genesis, `pin` = (sequence, digest) of the verified chain's newest card_record: the disc copy must be it;
      * before genesis (no pin), the sheet's sequence and 16-hex digest prefix are typed, and the copy must match them.
    The k offline shares on `stream`. Returns (the N+1 record, its released path, the baseline source)."""
    check_place(out)
    _state_dir(state_dir)
    with open(sealed_path, "rb") as f:
        sealed = json.loads(f.read(1 << 20))
    require(sealed.get("schema") == SCHEMA_SEALED, "not a sealed offline-key file")
    root_hex = root_entry_of(sealed)
    with open(disc_record, "rb") as f:
        disc_bytes = f.read(1 << 20)                # read once: these bytes are verified and hashed (d9 on #406)
    old = verify_card_record(json.loads(disc_bytes), root_hex)
    n, digest = old["sequence"], card_record_digest(old)
    if pin is not None:
        require((n, digest) == (pin[0], pin[1]), "the disc's card record %d (%s…) is not the one the chain pins (%s, %s…): a rebuild "
                "supersedes exactly the pinned record" % (n, digest[:16], pin[0], str(pin[1])[:16]))
    pending_path = os.path.join(out, "card-record-%d.pending.json" % (n + 1))
    final_path = os.path.join(out, "card-record-%d.record.json" % (n + 1))
    if os.path.lexists(os.path.join(state_dir, SIGNING_RECORD)) and os.path.lexists(pending_path):
        # a rebuild that crashed after N+1's line, before its release: the rerun releases exactly that record
        lines = card_lines_of(read_signing_state(state_dir, root_hex), root_hex)
        if [(l["kind"], l["sequence"]) for l in lines] == [(BASELINE_KIND, n), ("card-record", n + 1)] and lines[0]["digest"] == digest:
            with open(pending_path, "rb") as f:
                document = json.loads(f.read(1 << 20))
            record = verify_card_record(document, root_hex)
            require((record["sequence"], card_record_digest(record)) == (n + 1, lines[1]["digest"]),
                    "card-record-%d.pending.json is not the record the rebuilt log names: remove it and the state directory by name, and rebuild" % (n + 1))
            require(lines[0]["source"] == ("chain" if pin is not None else "sheet") and
                    card_registry_fingerprint(record) == card_registry_fingerprint(old),
                    "the interrupted rebuild has a different freshness source or registry fingerprint")
            require(not os.path.lexists(final_path), "%s exists beside its pending copy" % final_path)
            release_card_envelope(pending_path, final_path, state_dir, out, record)
            return record, final_path, lines[0]["source"]
    for name in (SIGNING_STATE, SIGNING_RECORD, REBUILD_RECORD):
        require(not os.path.lexists(os.path.join(state_dir, name)),
                "a rebuild goes into an EMPTY state directory; %s holds %s. A crashed rebuild leaves a directory nothing "
                "trusts yet: remove it by name and rebuild again" % (state_dir, name))
    require(not os.path.lexists(pending_path), "a crashed rebuild left %s in OUT: remove it by name and rebuild" % os.path.basename(pending_path))
    if pin is not None:
        source = "chain"
    else:
        sys.stderr.write("REBUILT, sheet-bounded: no chain pin (before genesis). The sheet's values are the only bound.\n")
        typed = ask("Type the sheet's newest card-record sequence and its digest's first 16 hex: ").split()
        require(len(typed) == 2 and typed[0] == str(n) and re.fullmatch(r"[0-9a-f]{16}", typed[1] or "") is not None
                and digest.startswith(typed[1]), "the disc's card record (%d, %s…) is not the sheet's newest: nothing was written"
                % (n, digest[:16]))
        source = "sheet"
    entry = {"alg": "ed25519", "key": root_hex}
    stamp = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    record = dict(old, sequence=n + 1, supersedes=digest, session=secrets.token_hex(16), at=stamp,
                  tool=card_record_tool(card_registry_fingerprint(old)))
    card_record_check(record)
    new_digest = card_record_digest(record)
    sys.stderr.write("REBUILD: card record %d (from the disc, %s-bounded) superseded by %d, the same owner keys and release key\n"
                     % (n, source, n + 1))
    sys.stderr.write("  digest %s\n  compare the sequence with the ceremony sheet before typing it\n" % new_digest)
    require(ask("Type the new sequence and the digest's first 8 hex to sign: ") == "%d %s" % (n + 1, new_digest[:8]),
            "the confirmation typed is not \"%d %s\": nothing was signed" % (n + 1, new_digest[:8]))
    master, _, _ = combine(read_shares(stream), sealed)
    try:
        bundle = unseal(master, sealed)
    finally:
        zero(master)
    root = _private_key(bundle["keys"]["root"])
    del bundle
    from cryptography.hazmat.primitives import serialization
    require(root.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex() == root_hex,
            "the sealed root is not the one its header publishes")
    disc_sha = hashlib.sha256(disc_bytes).hexdigest()
    rebuild = {"schema": SCHEMA_REBUILD, "event": "card-record-rebuild", "baseline": {"sequence": n, "digest": digest, "source": source},
               "disc_record_sha256": disc_sha, "rebuilt": {"sequence": n + 1, "digest": new_digest}, "root_entry": entry,
               "root_fingerprint": root_fingerprint(entry), "session": record["session"], "tool": TOOL, "at": stamp}
    signed_rebuild = canonical({"record": rebuild, "signature": root.sign(REBUILD_DOMAIN + canonical(rebuild)).hex()}) + b"\n"
    signed = canonical({"record": record, "signature": root.sign(CARD_RECORD_DOMAIN + canonical(record)).hex()}) + b"\n"
    del root

    def write_new(path, data, mode):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

    require(not os.path.lexists(final_path), "%s already exists: nothing is overwritten" % final_path)
    write_new(pending_path, signed, 0o644)
    _fsync_dir(out)
    write_new(os.path.join(state_dir, SIGNING_STATE), canonical({"schema": SCHEMA_SIGNING_STATE, "root": root_hex}) + b"\n", 0o600)
    write_new(os.path.join(state_dir, REBUILD_RECORD), signed_rebuild, 0o600)
    _fsync_dir(state_dir)
    # no check of its own: this function has refused a state directory that holds a signing record already
    _append_line(state_dir, {"kind": BASELINE_KIND, "sequence": n, "digest": digest, "key": root_hex, "at": stamp, "source": source}, lambda existing, data: None)
    write_new(os.path.join(out, "card-record-rebuild-%d.record.json" % n), signed_rebuild, 0o644)     # for the disc
    append_card_record_line(state_dir, record, now)       # the log names N+1 BEFORE it is released
    release_card_envelope(pending_path, final_path, state_dir, out, record)
    return record, final_path, source


def chain_pin(chain_path, root_hex, tool_root, tool_digest, run=subprocess.run):
    """The verified chain's card_record pin, computed here, never typed (d9 on #406): regalia-kms's own verifier, run
    from a tree whose digest is the one typed from the image's build evidence (as sign's tools are), with a cleared
    environment, must exit 0 and end with its CARD-RECORD-PIN line. A chain with no card_record (before v4) prints no
    such line, and is refused. `tool_digest` must be the ceremony kit's pinned value for the reviewed regalia-kms
    commit, typed from that evidence, NEVER computed from the tree it checks: otherwise it only proves the tree is
    itself (d9 on #406)."""
    require(tree_digest(tool_root) == tool_digest, "the regalia-kms tree's digest is not --tool-digest: nothing is run from it")
    done = run(["/usr/bin/python3", "-Es", "-m", "deploy.baremetal.manifest", "verify", "--chain", os.path.abspath(chain_path),
                "--root-key", root_hex], cwd=tool_root, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, stdin=subprocess.DEVNULL,
               capture_output=True, text=True)
    require(done.returncode == 0, "regalia-kms did not verify the chain under this root: %s" % (done.stderr or done.stdout).strip()[-300:])
    require(tree_digest(tool_root) == tool_digest, "the regalia-kms tree changed while it ran: its pin is not believed")
    lines = [line for line in (done.stdout or "").splitlines() if line.strip()]
    require(lines and lines[-1].startswith("CARD-RECORD-PIN "), "the verified chain carries no card_record pin (a chain before v4)")
    return parse_pin(lines[-1])


def parse_pin(text):
    """The verified chain's card_record pin: regalia-manifest verify's last line, "CARD-RECORD-PIN <seq> <64 hex>"
    (regalia-kms#438), or "SEQ:DIGEST". Anything else, including an empty pin from a chain with no card_record, is refused."""
    fields = text.replace(":", " ").split()
    if fields and fields[0] == "CARD-RECORD-PIN":
        fields = fields[1:]
    require(len(fields) == 2 and re.fullmatch(r"[1-9][0-9]*", fields[0]) is not None and _HEX64.fullmatch(fields[1]) is not None,
            "the pin is 'CARD-RECORD-PIN <sequence> <64 hex>' (regalia-manifest verify's last line) or SEQ:DIGEST; a chain "
            "that prints none has no card_record, and is refused")
    return int(fields[0]), fields[1]


# ---- the state directory between sessions (24, d9, 1e on rc#111/#297, 2026-10-05) ---------------------------------
# Every ceremony profile is non-persistent, so the laptop's state directory lives in the session's RAM ($WORK/state)
# and travels on the archive disc (state/). A later session restores it from the newest disc and OPENS it: the
# operator types the session count S from the sheet, the restored log's session lines must count exactly S (an older
# disc is refused by name, whatever kinds of lines it holds: card records, K_A approvals, authorizations), and a
# {kind: "session", sequence: S+1, at, prev: SHA-256 of the log before it, key: the root} line is appended first.
# The first ceremony creates the state: S = 0. After genesis the chain's card_record pin must also be the log's
# newest card line, a second, independent check. Other discs given are compared byte for byte: a disc whose log is
# not a prefix of the chosen one's, nor it of theirs, is a fork; a longer one is a newer disc. Both are refused.
SESSION_KIND = "session"


def session_lines_of(data, lines, root):
    """The log's session lines (`data` its bytes, `lines` their JSON), each judged: exactly {kind, sequence, at, prev,
    key}, sequences 1..S without a gap, `prev` the SHA-256 of the bytes before that line, `key` the root."""
    offsets = [offset for offset, _ in _signing_record_split(data)]
    require(len(offsets) == len(lines), "the signing record's lines are not the ones judged")
    found = []
    for line, offset in zip(lines, offsets):
        if not (isinstance(line, dict) and line.get("kind") == SESSION_KIND):
            continue
        _exact(line, ("kind", "sequence", "at", "prev", "key"), "a session line of the signing record")
        require(line["sequence"] == len(found) + 1 and not isinstance(line["sequence"], bool),
                "the signing record's session lines are not 1..%d without a gap" % (len(found) + 1))
        require(line["prev"] == hashlib.sha256(data[:offset]).hexdigest(),
                "session line %d does not follow the log before it: the log was changed under it" % line["sequence"])
        require(line["key"] == root, "session line %d names another root" % line["sequence"])
        found.append(line)
    return found


def _newest_by_kind(lines):
    newest = {}
    for line in lines:
        if isinstance(line, dict) and isinstance(line.get("kind"), str):
            newest[line["kind"]] = line
    return newest


def state_status(state_dir, sealed_path):
    """The state directory as the sheet records it: (S, the newest line of each kind). Read-only."""
    with open(sealed_path, "rb") as f:
        root = root_entry_of(json.loads(f.read(1 << 20)))
    lines = read_signing_state(state_dir, root)               # the marker, the log whole, a rebuild's record
    card_lines_of(lines, root)                                # every card line as the readers judge it
    data = _signing_record_bytes(state_dir, os.stat(state_dir))
    require(_signing_record_lines(data) == lines, "the signing record changed while it was read")
    return len(session_lines_of(data, lines, root)), _newest_by_kind(lines)


def after_genesis(lines):
    """Genesis has run when the log holds a manifest signature that verified (regalia-kms manifest.py's line: kind
    "manifest", verified true). One that did not verify made no chain, so it does not count."""
    return any(isinstance(line, dict) and line.get("kind") == "manifest" and line.get("verified") is True for line in lines)


STATE_FILES = (SIGNING_STATE, SIGNING_RECORD, REBUILD_RECORD)


def state_burned(state_dir, disc_dir, sealed_path):
    """The disc's state/ (mounted read-only) read back equal to this session's state, file by file: only then does the
    sheet take the session count, so the sheet always names a burned disc (d9 on #139). Returns (S, newest by kind)."""
    sessions, newest = state_status(state_dir, sealed_path)
    for name in STATE_FILES:
        mine, theirs = os.path.join(state_dir, name), os.path.join(disc_dir, name)
        require(os.path.lexists(mine) == os.path.lexists(theirs), "%s is %s on the disc but %s in this session: not this session's state"
                % (name, "present" if os.path.lexists(theirs) else "missing", "present" if os.path.lexists(mine) else "missing"))
        if os.path.lexists(mine):
            require(not os.path.islink(theirs), "the disc's %s is a link" % name)
            with open(mine, "rb") as a, open(theirs, "rb") as b:
                require(a.read(MAX_SIGNING_RECORD + 1) == b.read(MAX_SIGNING_RECORD + 1),
                        "the disc's %s is not this session's: do NOT write the sheet; burn the disc again" % name)
    return sessions, newest


def state_open(state_dir, sealed_path, typed, others=(), pin=None, now=None, *, allow_rebuilt_pin=False):
    """A restored state directory opened for this session: its session count must be `typed` (the sheet's), every
    other disc's log given in `others` (their state directories) a prefix of it, and, after genesis, `pin` (the
    chain's (sequence, digest)) its newest card line; then session S+1 is appended. Returns (S+1, newest by kind)."""
    with open(sealed_path, "rb") as f:
        root = root_entry_of(json.loads(f.read(1 << 20)))
    require(isinstance(typed, int) and not isinstance(typed, bool) and typed >= 0, "the sheet's session count is a whole number")
    sessions, newest = state_status(state_dir, sealed_path)
    require(sessions == typed, "this disc's state is session %d, and the sheet says %d: %s. Nothing was signed"
            % (sessions, typed, "an OLDER disc; restore the newest one" if sessions < typed else "a disc newer than the sheet; find the newer sheet"))
    data = _signing_record_bytes(state_dir, os.stat(state_dir))
    # after genesis the chain's pin is the second, independent check, for when the sheet itself is wrong: required (d9)
    require(pin is not None or not after_genesis(_signing_record_lines(data)),
            "this log holds a verified manifest signature (genesis has run): give --chain, whose card_record pin is the "
            "second check after genesis. Nothing was signed")
    for other in others:
        theirs = _signing_record_bytes(other, _marker_for(other, root))
        require(data.startswith(theirs) or theirs.startswith(data),
                "%s and this disc disagree on their common history: a fork. Nothing was signed; rebuild with --rebuild-from-disc" % other)
        require(not (theirs.startswith(data) and len(theirs) > len(data)), "%s holds a NEWER state than this disc: restore that one" % other)
    if pin is not None:
        card = [line for line in card_lines_of(_signing_record_lines(data), root)]
        matched = (effective_card_pin(_signing_record_lines(data), root, tuple(pin)) if allow_rebuilt_pin
                   else card and (card[-1]["sequence"], card[-1]["digest"]) == tuple(pin))
        require(matched,
                "the chain pins card record %d (%s…), and this disc's newest is %s: not the state the chain knows. Nothing was "
                "signed; rebuild with --rebuild-from-disc" % (pin[0], pin[1][:16], ("%d (%s…)" % (card[-1]["sequence"], card[-1]["digest"][:16])) if card else "none"))
    line = {"kind": SESSION_KIND, "sequence": sessions + 1, "key": root, "prev": hashlib.sha256(data).hexdigest(),
            "at": (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")}

    def follows(existing, current):
        require(current == data, "the signing record changed while it was opened: nothing was appended")
    _append_line(state_dir, line, follows)
    newest[SESSION_KIND] = line
    return sessions + 1, newest


def sealed_root(sealed_path):
    """The pinned root (64 hex) of the sealed offline-key file at `sealed_path`: its public header's, needing no share."""
    with open(sealed_path, "rb") as f:
        sealed = json.loads(f.read(1 << 20))
    require(isinstance(sealed, dict) and sealed.get("schema") == SCHEMA_SEALED, "not a sealed offline-key file")
    return root_entry_of(sealed)


def root_entry_of(sealed):
    """The root's raw public key, 64 hex, from the sealed file's public header."""
    from cryptography.hazmat.primitives import serialization
    spki = base64.b64decode(sealed["publics"]["root"]["spki"])
    return serialization.load_der_public_key(spki).public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def kms_pin_command(args):
    root = sealed_root(args.sealed)
    registry = getattr(args, "registry", None)
    state = getattr(args, "state_dir", None)
    with locked_kms_pin_store(args.pin_dir, root, args.tool_root, args.tool_digest, separate_from=(registry, state)) as store:
        if args.action == "init":
            store.init()
            print("Initialized the independent pre-genesis publication directory.")
            return
        if args.action in ("adopt", "init-post-genesis"):
            with locked_kms_directory(registry, "trusted registry") as locked:
                tip = store.adopt(args.chain, args.card_record, locked, args.expect_tip, first=args.action == "init-post-genesis")
            print(f"Recorded the independently confirmed current chain at epoch {tip['epoch']}.")
            return
        head = store.head()
        if args.action == "intent":
            _, _, old = store.current(head, allow_pending=True)
            store.begin(head, card_registry_fingerprint(old) or kms_registry_digest({}))
            print("Pin advance intent is durable.")
        elif args.action == "prepare":
            with locked_kms_directory(registry, "trusted registry") as locked:
                proposal = store.prepare(head, locked, args.successor)
            print(f"Verified card continuity and registry. Prepared {proposal}.")
        elif args.action == "sign":
            directory, _, tip, candidate = store.staged(head)
            require(not (directory / "manifest-signed.json").exists(), "the membership successor is already staged; verify or publish it")
            lines = kms_live_state(state, root)
            update, _ = latest_kms_registry_update(lines, root)
            latest = card_lines_of(lines, root)[-1]
            require(update and update["fingerprint"] == head["target"]
                    and {key: latest[key] for key in ("sequence", "digest")} == candidate["card_record"],
                    "live signing state does not match the staged card and registry successor")
            command = [PYTHON, "-Es", "-m", "deploy.baremetal.manifest", "sign", "--chain",
                       str(store.directory / head["bundle"] / "chain.json"), "--expected-epoch", str(tip["epoch"]),
                       "--proposal", str(directory / "manifest-proposal.json"), "--out",
                       str(directory / "manifest-signed.json"), "--chain-out", str(directory / "chain.json"),
                       "--signer", "root", "--key-fd", "{keyfd:root}", "--offline-session", "{session}",
                       "--root-key", "{root}", "--state-dir", "{state}"]
            require(kms_signing_root(state) == root, "signing state belongs to another root")
            print(f"epoch {tip['epoch']} -> {candidate['epoch']}, manifest digest {store.manifest_digest(candidate)}", flush=True)
            sign(args.sealed, args.who, args.out, sys.stdin, command, args.tool_root, args.tool_digest,
                 [str(directory / "manifest-signed.json"), str(directory / "chain.json")], state_dir=state)
            _fsync_dir(directory)
            store.publish(head, check_only=True)
            print("Signed successor staged and verified. Publish it and confirm node admission before replacing custody copies.")
        elif args.action == "confirm-admission":
            _, tip, _ = store.current(head)
            typed = _tty_ask("Type ADMITTED followed by the node ID, epoch, full manifest digest, admission file SHA-256 "
                             "and boottime in milliseconds read back from the ready node: ")
            store.confirm_admission(head, tip, typed, args.node_admission)
            print("Node admission confirmed for the current pin. Verify custody copies before replacing them.")
        else:
            successor = store.publish(head, check_only=args.action == "verify-pending")
            action = "Verified staged successor" if args.action == "verify-pending" else "Published current pin"
            print(f"{action} at epoch {successor['epoch']} with digest {successor['digest']}.")
            print(f"Chain, card envelope and registry: {store.directory / successor['bundle']}")
            if args.action == "publish":
                print("Awaiting node admission readback before custody replacement.")


def bound_kms_pin(store, chain, registry, *, allow_unenrolled=False):
    head = store.head()
    require(chain, "post-genesis KMS recovery needs --chain")
    _, _, record = store.current(head, chain_path=chain)
    if registry:
        with locked_kms_directory(registry, "trusted registry") as locked:
            store.check_registry(kms_registry_files(locked), record, allow_empty=allow_unenrolled)
    else:
        require(allow_unenrolled and card_registry_fingerprint(record) is None,
                "post-genesis KMS recovery needs --kms-dkek-registry for the pinned fingerprint")
    return card_pin_tuple(record)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--threshold", type=int, required=True)
    g.add_argument("--shares", type=int, required=True)
    g.add_argument("--out", required=True)
    g.add_argument("--breakglass-recipient", required=True, help="the file holding the break-glass age recipient (public)")
    w = sub.add_parser("verify-forms", help="the holders' forms typed back on standard input, one per line")
    w.add_argument("--sealed", required=True)
    w.add_argument("--shares-file", required=True)
    w.add_argument("--partial", action="store_true", help="at least k forms, the rest named as not checked")
    c = sub.add_parser("card-record", help="sign the next card-ceremony record with the root: the k shares on standard input")
    c.add_argument("--sealed", required=True)
    c.add_argument("--cards", help="the developer cards' facts: {owner_keys, ownerauth_recipients, ssh_signers} (not with --rebuild-from-disc)")
    c.add_argument("--release-import", action="append", default=[], help="a release card's import facts (developer-keys.py); twice")
    c.add_argument("--kms-dkek-registry", type=Path, help="current primary offline KMS DKEK registry to fingerprint and sign")
    c.add_argument("--pin-dir", type=Path, help="independent trusted publication directory, required for every rebuild")
    c.add_argument("--state-dir", required=True, help="the laptop's signing state directory, shared with manifest sign")
    c.add_argument("--out", required=True)
    c.add_argument("--first-card-record", action="store_true", help="the first: creates the state directory's marker")
    c.add_argument("--rebuild-from-disc", metavar="RECORD", help="a lost state directory (regalia-kms#406): the disc's newest card "
                   "record, re-signed as the next into an EMPTY --state-dir")
    c.add_argument("--chain", help="with --rebuild-from-disc, after genesis: the chain (from any node); its card_record pin is "
                   "computed by regalia-kms's verifier from --tool-root, never typed")
    c.add_argument("--before-genesis", action="store_true", help="use the sheet only when the independent publication directory "
                   "confirms the kit is still pre-genesis")
    c.add_argument("--tool-root", help="with --chain: the image's regalia-kms tree")
    c.add_argument("--tool-digest", help="with --chain: the ceremony kit's pinned digest for the reviewed regalia-kms commit, typed "
                   "from that evidence; never computed from the tree it checks")
    p = sub.add_parser("kms-pin", help="advance and publish the verified post-genesis KMS registry pin")
    p.add_argument("--pin-dir", required=True, type=Path)
    p.add_argument("--sealed", required=True)
    p.add_argument("--tool-root")
    p.add_argument("--tool-digest")
    actions = p.add_subparsers(dest="action", required=True)
    a = actions.add_parser("init", help="establish an empty publication directory before genesis")
    a.add_argument("--before-genesis", required=True, action="store_true")
    for action, description in (("adopt", "record an independently confirmed chain tip"),
                                ("init-post-genesis", "establish the first pin for an existing post-genesis kit")):
        a = actions.add_parser(action, help=description)
        a.add_argument("--chain", required=True, type=Path)
        a.add_argument("--expect-tip", required=True, help="independently obtained current EPOCH:DIGEST")
        a.add_argument("--card-record", required=True, type=Path)
        a.add_argument("--registry", required=True, type=Path)
    actions.add_parser("intent", help="record durable intent for the next pin advance")
    a = actions.add_parser("prepare", help="verify the successor card envelopes and stage a registry-only proposal")
    a.add_argument("--registry", required=True, type=Path)
    a.add_argument("--successor", required=True, action="append", type=Path, help="each consecutive successor envelope in order")
    a = actions.add_parser("sign", help="sign the staged proposal using the offline root quorum")
    a.add_argument("--state-dir", required=True)
    a.add_argument("--out", required=True, help="RAM directory for offline signing evidence")
    a.add_argument("--who", required=True)
    actions.add_parser("verify-pending", help="verify the exact signed successor without advancing the current pin")
    actions.add_parser("publish", help="read back and commit the exact signed successor as the current pin")
    a = actions.add_parser("confirm-admission", help="check an operator's live node admission readback for the published pin")
    a.add_argument("--node-admission", required=True, type=Path, help="private copy of the exact runtime admission file read on the node")
    s = sub.add_parser("sign", help="a signing session: the k shares on standard input, one per line")
    s.add_argument("--sealed", required=True)
    s.add_argument("--who", required=True, help="the person signing, as recorded")
    s.add_argument("--out", required=True, help="the session's RAM directory, where its record goes")
    s.add_argument("--tool-root", required=True, help="the regalia-kms tree the command runs from")
    s.add_argument("--tool-digest", required=True, help="that tree's digest, from the ceremony image's build evidence")
    s.add_argument("--output", action="append", default=[], help="a file the command must write (its SHA-256 is recorded)")
    s.add_argument("--state-dir", help="the laptop's signing state directory, for a command that takes {state}: its marker must "
                   "name this sealed set's root")
    s.add_argument("--exec", nargs=argparse.REMAINDER, dest="exec_argv", required=True,
                   help="/usr/bin/python3 -Es -m deploy.baremetal.(manifest|uki) sign …, or anchorpolicy approve-first|approve|"
                   "approve-increment …, last on the line")
    t = sub.add_parser("tree-digest", help="the digest of a regalia-kms tree, as --tool-digest takes it")
    t.add_argument("--root", required=True)
    o = sub.add_parser("ownerauth", help="each KMS host's TPM owner authorization, for regalia-kms#242: the k shares on standard input")
    o.add_argument("--sealed", required=True)
    o.add_argument("--nodes", required=True, help="the node IDs, comma-separated (a,b,c)")
    o.add_argument("--yk-keys", required=True, help="the two owner cards' OpenPGP public keys (D30.7), exported from the cards")
    o.add_argument("--card-record", required=True, help="the newest root-signed card record: --yk-keys must be its ownerauth_recipients")
    o.add_argument("--state-dir", required=True, help="the laptop's signing state directory: only its newest card record counts")
    r = sub.add_parser("open-recovery-identity", help="the owner authorizations' recovery identity into a NEW 0600 file in RAM "
                       "(the k shares on standard input); shred it by its path afterwards")
    r.add_argument("--sealed", required=True)
    r.add_argument("--out", required=True)
    q = sub.add_parser("ownerauth-check", help="a recovered owner authorization on standard input, checked against a record "
                       "THIS sealed set's root signed (not merely the root the record names)")
    q.add_argument("--record", required=True)
    q.add_argument("--node", required=True)
    q.add_argument("--sealed", required=True, help="the offline set's sealed file: its root must be the record's")
    o.add_argument("--out", required=True, help="a RAM directory for the files and the record")
    so = sub.add_parser("state-open", help="a state directory restored from the newest disc, opened for this session: the "
                        "sheet's session count typed, other discs compared, after genesis the chain's pin; session S+1 appended")
    so.add_argument("--state-dir", required=True)
    so.add_argument("--sealed", required=True)
    so.add_argument("--session", type=int, required=True, help="the sheet's newest session count, typed")
    so.add_argument("--compare", action="append", default=[], help="another disc's state directory: a fork or a newer one is refused")
    so.add_argument("--chain", help="after genesis: the chain (from any node); its card_record pin is computed by regalia-kms's verifier")
    so.add_argument("--pin-dir", required=True, type=Path, help="independent trusted KMS publication directory")
    so.add_argument("--kms-dkek-registry", type=Path, help="registry copy to compare with the current chain pin")
    so.add_argument("--tool-root", help="with --chain: the image's regalia-kms tree")
    so.add_argument("--tool-digest", help="with --chain: that tree's digest, from the image's build evidence")
    sb = sub.add_parser("state-burned", help="after the readback: the disc's state/ equal to this session's, and only then "
                        "the session count for the sheet")
    sb.add_argument("--state-dir", required=True)
    sb.add_argument("--disc", required=True, help="the burned disc's state/ directory, mounted read-only")
    sb.add_argument("--sealed", required=True)
    ss = sub.add_parser("state-status", help="the state directory's session count and newest line of each kind, for the sheet")
    ss.add_argument("--state-dir", required=True)
    ss.add_argument("--sealed", required=True)
    oc = sub.add_parser("ownerauth-current", help="a rotation's CURRENT owner-authorization record, checked as THIS sealed "
                        "set's root's: prints its at and nodes (ceremony.sh step t refuses a clock not later than that at)")
    oc.add_argument("--record", required=True)
    oc.add_argument("--sealed", required=True)
    ov = sub.add_parser("ownerauth-verify", help="with one owner card inserted: prove it opens every node's envelope")
    ov.add_argument("--record", required=True)
    ov.add_argument("--dir", required=True, help="where the envelopes are; the log is appended there")
    ov.add_argument("--gnupghome", help="the GnuPG home that reaches the inserted card (default: the operator's)")
    ov.add_argument("--yubikey-serial", help="the inserted YubiKey's serial, as ykman reports it")
    ov.add_argument("--summary", action="store_true", help="refuse unless every YubiKey has opened every envelope")
    ov.add_argument("--sealed", required=True, help="the sealed file: its public header pins the root the record must be "
                    "signed by; with --summary also the k shares on stdin, and the root signs the result")
    gc = sub.add_parser("genesis-check", help="the genesis step's check (#134): offline-keys.record.json as regalia-kms's propose "
                        "--genesis takes it, under the sealed set's root; prints ROOT-KEY, the --root-key it takes")
    gc.add_argument("--record", required=True)
    gc.add_argument("--sealed", required=True, help="the sealed file whose public header pins the root")
    gc.add_argument("--typed-anchor", action="store_true", help="also read K_A's fingerprint, typed from the ceremony sheet, "
                    "as one line on standard input, and refuse unless it is the record's")
    v = sub.add_parser("verify-record", help="a record, verified under the root of the sealed set given (never the root it names)")
    v.add_argument("--record", required=True)
    v.add_argument("--sealed", required=True, help="the sealed file whose public header pins the root")
    args = ap.parse_args(argv)
    try:
        if args.command == "generate":
            record = generate(args.threshold, args.shares, args.out, args.breakglass_recipient)
            print("ROOT-ENTRY %s" % json.dumps(record["root_entry"], sort_keys=True))
            print("ROOT-FINGERPRINT %s  (sha256 of the raw 32-byte Ed25519 key, as enrol check and manifest sign --genesis take it)"
                  % record["root_fingerprint"])
            print("ANCHOR-POLICY-ENTRY %s  (K_A, pinned in the genesis manifest: regalia-kms#361)" % json.dumps(record["anchor_policy_entry"], sort_keys=True))
            print("ANCHOR-POLICY-FINGERPRINT %s  (sha256 of K_A's 65-byte point, as propose --genesis shows it)"
                  % anchor_fingerprint(record["anchor_policy_entry"]))
            for name, pub in sorted(record["publics"].items()):
                if "recipient" in pub:
                    print("KEY %s %s recipient %s" % (name, pub["alg"], pub["recipient"]))
                else:
                    print("KEY %s %s spki-sha256 %s" % (name, pub["alg"], hashlib.sha256(base64.b64decode(pub["spki"])).hexdigest()))
            for name, digest in sorted(record["files"].items()):
                print("FILE %s sha256 %s" % (name, digest))
            print("SHARES %s: %d-of-%d, SLIP-39 identifier %d. Copy each BY HAND onto its holder's form (D12)"
                  % (os.path.join(args.out, FILES[1]), record["threshold"], record["shares"], record["slip39_identifier"]))
        elif args.command == "verify-forms":
            checked, missing = verify_forms(args.sealed, args.shares_file, sys.stdin, args.partial)
            print("FORMS VERIFIED %s: each equals its share and they open the sealed keys; the shares file is shredded"
                  % ",".join(str(i + 1) for i in checked))
            if missing:
                print("FORMS NOT CHECKED %s (--partial)" % ",".join(str(i + 1) for i in missing))
        elif args.command == "sign":
            session, path = sign(args.sealed, args.who, args.out, sys.stdin, args.exec_argv, args.tool_root, args.tool_digest, args.output,
                                 state_dir=args.state_dir)
            print("SIGNED by %s with %s (shares %s), session %s; record %s" % (session["tool"], ", ".join(session["keys"]),
                  ",".join(str(i) for i in session["share_indices"]), session["session"], path))
        elif args.command == "open-recovery-identity":
            recipient = open_recovery_identity(args.sealed, args.out, sys.stdin)
            print("RECOVERY IDENTITY for %s written to %s (0600, RAM). Use it as SOPS_AGE_KEY_FILE, then shred it: shred -u -- %s"
                  % (recipient, args.out, args.out))
        elif args.command == "ownerauth-check":
            ownerauth_check_value(args.record, args.node, sys.stdin, args.sealed)
            print("OWNERAUTH %s: the value matches the check value of a record this sealed set's root signed" % args.node)
        elif args.command in ("state-open", "state-status", "state-burned"):
            if args.command == "state-open":
                root = sealed_root(args.sealed)
                with ExitStack() as stack:
                    pin = None
                    store = stack.enter_context(locked_kms_pin_store(args.pin_dir, root, args.tool_root, args.tool_digest,
                                                                    separate_from=(args.kms_dkek_registry, args.state_dir)))
                    if store.head()["epoch"]:
                        pin = bound_kms_pin(store, args.chain, args.kms_dkek_registry, allow_unenrolled=True)
                    else:
                        require(not args.chain, "adopt the independently current chain before opening post-genesis KMS state")
                    _fsync_dir(args.state_dir)
                    sessions, newest = state_open(args.state_dir, args.sealed, args.session, args.compare, pin,
                                                  allow_rebuilt_pin=True)
                print("SESSION %d opened (the disc's state was session %d%s)" % (sessions, sessions - 1, ", matching the chain's pin" if pin else ""))
                print("Do NOT write session %d on the sheet yet: only after the archive's readback (ceremony.sh step w)" % sessions)
            elif args.command == "state-burned":
                sessions, newest = state_burned(args.state_dir, args.disc, args.sealed)
                print("STATE READ BACK from the disc, equal to this session's")
                print("WRITE ON THE SHEET AND ON THE DISC LABEL: SESSIONS %d" % sessions)
            else:
                sessions, newest = state_status(args.state_dir, args.sealed)
                print("SESSIONS %d" % sessions)
            for kind, line in sorted(newest.items()):      # for the sheet: the newest line of each kind (24 on #297)
                print("NEWEST %s %s %s" % (kind, " ".join("%s=%s" % (k, line[k]) for k in ("sequence", "epoch") if k in line),
                                           line.get("digest", line.get("prev", ""))[:16]))
        elif args.command == "ownerauth-current":
            record = ownerauth_record_of(args.record, args.sealed)
            print("CURRENT %s %s" % (record["at"], ",".join(sorted(record["nodes"]))))
        elif args.command == "ownerauth":
            record = ownerauth(args.sealed, args.nodes.split(","), args.yk_keys, args.card_record, args.state_dir, args.out, sys.stdin)
            for node, facts in sorted(record["nodes"].items()):
                print("OWNERAUTH %s yk %s bg %s check %s" % (node, facts["yk_sha256"][:16], facts["bg_sha256"][:16], facts["check"][:16]))
            print("RECORD %s (root %s)" % (os.path.join(args.out, "ownerauth.record.json"), record["root_fingerprint"]))
        elif args.command == "ownerauth-verify":
            if args.summary:
                for subkey, serial in sorted(ownerauth_summary(args.record, args.dir, args.sealed, sys.stdin).items()):
                    print("PROVEN YubiKey %s (subkey …%s) opens every node's envelope" % (serial, subkey[-16:]))
                print("OWNERAUTH ENVELOPES PROVEN for both owner cards")
            else:
                require(args.yubikey_serial, "--yubikey-serial names the inserted YubiKey")
                proven = ownerauth_verify(args.record, args.dir, args.yubikey_serial, sealed_path=args.sealed, gnupghome=args.gnupghome)
                print("YubiKey %s opens %s" % (args.yubikey_serial, ", ".join(proven)))
        elif args.command == "kms-pin":
            kms_pin_command(args)
        elif args.command == "card-record" and args.rebuild_from_disc:
            require(not args.first_card_record, "--rebuild-from-disc and --first-card-record are different first steps: one, not both")
            require(not args.cards and not args.release_import, "--rebuild-from-disc re-signs the disc's record: no --cards, no --release-import")
            pin = None
            chained = args.chain is not None or args.tool_root is not None or args.tool_digest is not None
            # the sheet-only bound cannot refuse a rollback to an older disc copy: it is taken only when asked for by name,
            # never because --chain was forgotten after genesis
            require(chained or args.before_genesis, "--rebuild-from-disc needs --chain (after genesis: the chain bounds it) or "
                    "--before-genesis (no chain exists yet: only the sheet bounds it); neither was given")
            require(not (chained and args.before_genesis), "--chain and --before-genesis are the two cases: one, not both")
            if chained:
                require(args.chain and args.tool_root and args.tool_digest, "--chain takes --tool-root and --tool-digest")
            require(args.pin_dir, "rebuild needs the independent trusted --pin-dir")
            root = sealed_root(args.sealed)
            with open(args.rebuild_from_disc, "rb") as file:
                old = verify_card_record(json.loads(file.read(1 << 20)), root)
            with locked_kms_pin_store(args.pin_dir, root, args.tool_root, args.tool_digest,
                                     separate_from=(args.kms_dkek_registry, args.state_dir)) as store:
                if store.head()["epoch"]:
                    require(not args.before_genesis, "sheet-only rebuild is refused after genesis")
                    pin = bound_kms_pin(store, args.chain, args.kms_dkek_registry, allow_unenrolled=True)
                else:
                    require(not chained, "adopt the independently current chain before rebuilding post-genesis KMS state")
                    if args.kms_dkek_registry or card_registry_fingerprint(old):
                        require(args.kms_dkek_registry, "KMS rebuild needs --kms-dkek-registry")
                        with locked_kms_directory(args.kms_dkek_registry, "trusted registry") as registry:
                            store.check_registry(kms_registry_files(registry), old)
                record, path, source = card_record_rebuild(args.sealed, args.rebuild_from_disc, args.state_dir, args.out, sys.stdin, pin)
            print("REBUILT, %s-bounded: card record %d superseded by %d (%s); the state directory %s holds the marker, the "
                  "baseline and the rebuild record" % (source, record["sequence"] - 1, record["sequence"], path, args.state_dir))
        elif args.command == "card-record":
            require(args.cards, "--cards is required")
            with ExitStack() as stack:
                fingerprint, pending, checked_facts, state = None, None, None, args.state_dir
                if args.kms_dkek_registry:
                    root = sealed_root(args.sealed)
                    store = stack.enter_context(locked_kms_pin_store(args.pin_dir, root, args.tool_root, args.tool_digest,
                                                                    separate_from=(args.kms_dkek_registry, state)))
                    registry, state = stack.enter_context(locked_kms_context(args.kms_dkek_registry, state))
                    head = store.head()
                    if head["epoch"]:
                        _, _, old = store.current(head, allow_pending=True)
                        pending = store.pending_bundle(head)
                        require(not (pending / "manifest-proposal.json").exists() and not any(pending.glob("card-envelope-*.json")),
                                "finish the staged pin advance before signing another card record")
                    elif not args.first_card_record:
                        require(not after_genesis(kms_live_state(state, root)),
                                "adopt the independently current chain before signing a post-genesis KMS card record")
                    fingerprint = kms_registry_digest(kms_registry_files(registry))
                    if pending is not None:
                        require(fingerprint == head["target"], "registry differs from the publication intent")
                        check_place(args.out)
                        previous = store.recover_signed_card(pending, args.out, old, kms_live_state(state, root), fingerprint)
                        if previous is not None:
                            record, path = previous
                            print(f"RECOVERED card record {record['sequence']} from {path}. No new signature was made.")
                            return 0
                        checked_facts = load_card_facts(args.cards, args.release_import)
                        require(checked_facts == ({key: old[key] for key in CARD_FIELDS}, old["release_key"]),
                                "pin advance cannot change card policy facts")
                record, path, recovered = card_record(args.sealed, args.cards, args.release_import, state, args.out,
                                                      sys.stdin, args.first_card_record, registry_fingerprint=fingerprint,
                                                      checked_facts=checked_facts)
                if pending is not None:
                    require(store.recover_signed_card(pending, args.out, old, kms_live_state(state, root), fingerprint) is not None,
                            "the released card is not a successor of the current pin")
            if recovered:
                print("RELEASED card record %d left by the last run (it crashed after the log line): %s. Nothing new was signed; "
                      "run again to sign the next" % (record["sequence"], path))
            else:
                print("CARD RECORD %d SIGNED by the root (%s): %s; digest %s, in %s"
                      % (record["sequence"], record["root_fingerprint"], path, card_record_digest(record),
                         os.path.join(args.state_dir, SIGNING_RECORD)))
        elif args.command == "genesis-check":
            root = sealed_root(args.sealed)
            with open(args.record, "rb") as f:
                record = genesis_record(json.loads(f.read(1 << 20)), root)
            if args.typed_anchor:
                typed_anchor_matches(record, sys.stdin.readline())
            print("VERIFIED the generation record of %s (sealed set %s, %d of %d shares), signed by the sealed set's root %s"
                  % (record["at"], record["master_id"], record["threshold"], record["shares"], root_fingerprint(record["root_entry"])))
            # regalia-kms's --root-key takes the Ed25519 root as its bare 64 hex: a typed entry there is P-256 only
            # (membership.root_entries), and the genesis root is one Ed25519 key (D28)
            print("ROOT-KEY %s" % root)
        elif args.command == "tree-digest":
            print(tree_digest(args.root))
        else:
            with open(args.record, "rb") as f:
                record = verify_any_record(json.loads(f.read(1 << 20)), sealed_root(args.sealed))
            print("VERIFIED %s at %s, under the pinned root %s (the sealed set's), fingerprint %s" % (
                record["event"], record["at"], record["root_entry"]["key"], root_fingerprint(record["root_entry"])))
    except (Refused, OSError, ValueError, KeyError) as error:
        print("offline-keys: REFUSED: %s" % error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
