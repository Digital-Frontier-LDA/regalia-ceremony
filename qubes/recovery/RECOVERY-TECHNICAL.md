# BREAK-GLASS RECOVERY — technical runbook

**Read `RECOVERY-START-HERE.txt` first if you are not technical.** This document is for the
person who will actually run the commands (a custodian, the named technical helper, or a
trusted crypto-recovery professional). It is **self-contained**: everything you need is on
this archive disc (an M-DISC or an archival AZO DVD-R) — you do **not** need the GitHub repo or any network.

> SCOPE: this recovers the custodial **wallet seeds** so funds can be moved to safety, and
> (optionally) the SOPS config vault. It is a **k-of-n** scheme: you need the shares from **any k
> of the n sealed cases**. The numbers for THIS ceremony are in `SCHEME.txt` on this disc and on the
> recovery card (4-of-6 unless they say otherwise). Below, "k" means that number.

## 0. Authorization (do not skip)
Confirm you are entitled to do this and the trigger condition is met (see the sealed
**custodian-contact sheet** in each case, and the executor named there). An unauthorized
break-glass is theft. Two-person rule: do this with a second authorized person present.

## 1. Gather ≥k of the n cases (4 of 6 by default)
Each case has a numbered holographic seal + a sealed custodian-contact sheet that names the
**executor only**, never the other holders, so one lost or coerced case does not lead to the
rest. The **executor** holds the directory of cases (who, where, which seal serial) and gathers
them: contact holders until you physically hold **k** cases. For each case, before opening,
check the seal serial against the directory / seal registry and that the seal is intact; a
broken seal or wrong serial → note it, the contents may be compromised (you may still recover,
but rotate afterward).

Each case contains: an **archive disc** (DVD: M-DISC or archival AZO DVD-R; this toolkit + ciphertext + `payload.age`), a **recovery
card**, **QR sheets** on cotton archival paper (the Tier-0 payload — see Section 3C), an
**SLE-4442 chip card** holding this case's share, and the
share material — hand-written **SLIP-39 word-shares** (on a printed form) and/or **stamped metal plates** (4-letter
UPPERCASE prefixes of the SLIP-39 words). **If the optional born-in-HSM funding path was
used** (the recovery card is stamped with the HSM-restore steps, and the disc carries
`funding-wrapped.bin` + `dkek.pbe`), the funding key's share material is instead the hand-written
**DKEK password shares** (k-of-n) — there are **no** SLIP-39 funding word-shares; recover it
with **Section 3B** below, not Section 3.

**Reading the chip card** (only if you need this case's share from it — the hand-written and metal
copies hold the same share). You need a PC/SC reader that supports SLE-4442 memory cards (e.g.
ACS ACR39U with the `libacsccid1` driver, or ACS ACR40U, validated with the stock Debian `libccid`);
ordinary chip-card readers cannot power these cards.
No PSC is needed to read. The share is plain ASCII text stored from **byte 32**; the rest of the
card after it is padded with `00` bytes, which the command strips:
```bash
( umask 077; ./sle4442-manager read --addr 32 --len 224 | xxd -r -p | tr -d '\377\000' > share.txt )
```
`share.txt` now holds the share's words. It is SECRET: keep it on the offline machine only.

## 2. Get an OFFLINE machine
Recovery must be **air-gapped** (no network) — the seeds appear in plaintext during recovery.
Two options:
- Boot a clean Linux from a USB (e.g. Tails) on a spare PC, **disconnect networking**, then
  copy this disc's `recovery-kit/` folder **and `payload.age`** (both at the disc root, side by side) to it and `cd` into `recovery-kit/` (the tools, `wheels/`, and
  `requirements.txt` all live there, so the relative commands below resolve); or
- Boot the Qubes `vault-tools` image / any offline Linux. Verify air-gap: `ip route` shows
  no default route.
Install the tools (they're standard): `apt install age opensc ssss qrencode python3-pip sops`
(`sops` is only needed for the optional Section 6 vault decrypt).
The SLIP-39 step needs two Python packages (`shamir-mnemonic` + `mnemonic`); install them
**offline from the wheels on this disc** — no network needed:
```
pip install --no-index --find-links wheels/ --require-hashes -r requirements.txt
```
The `wheels/` directory and `requirements.txt` are both on this disc (burned by the ceremony).
Only if `wheels/` is somehow missing do you need network: `pip install --require-hashes -r
requirements.txt`. (`--require-hashes` makes both paths verify every package against the
pinned SHA-256s.)

## 3. Reconstruct the wallet seeds (the important part)
From any **k** cases, collect each case's SLIP-39 word-share. If a case only has a metal
plate, expand the stamped 4-letter prefixes back to words first:
```
metal-stamp-worksheet.py --verify --in <stamped-prefixes-of-that-share>
```
Put the k full word-shares (one per line) in a file, then recover each wallet mnemonic:
```
bip39-slip39-backup.py --recover --in k-shares-funding.txt      # -> funding BIP39 mnemonic
bip39-slip39-backup.py --recover --in k-shares-derivation.txt   # -> derivation BIP39 mnemonic
```
(If a case bundles funding + derivation shares together, recover each from its k matching shares.)

> **Passphrase:** these backups use the **empty** SLIP-39 passphrase (the default), so
> `--recover` needs no passphrase. If — and only if — the custodian sheet records a
> passphrase, pass the **exact** same one with `--passphrase`. A wrong passphrase does **not**
> error: it silently yields a **different, wrong** mnemonic. Always do the Step 4 address
> check below before trusting any recovered seed.

## 3B. (HSM custody path only) Restore the born-in-HSM funding key from the DKEK backup
**Skip this section unless the disc carries `funding-wrapped.bin` + `dkek.pbe`** (i.e. the
optional Nitrokey HSM 2 funding-signer path was performed and the recovery card shows the
HSM-restore steps). In that path the funding key was **born non-exportable inside the HSM**,
so it has **no SLIP-39 word-shares and no plaintext seed** — its only backup is the
DKEK-wrapped blob on the disc plus the **k-of-n DKEK password shares** hand-written in the cases.
Section 3 (SLIP-39) does **not** apply to this funding key; the **derivation** root is still
recovered via Section 3.

You need a **fresh, blank, compatible SmartCard-HSM / Nitrokey HSM 2** (a sealed spare from
the ceremony) and the disc files `dkek.pbe` + `funding-wrapped.bin`. The key is rebuilt
**inside** the new HSM and never appears in host RAM.
```
# 1) Initialise a FRESH HSM with a DKEK domain (this WIPES that card — use a blank spare):
sc-hsm-tool --initialize --dkek-shares 1 --label 'akash-funding'
# 2) Import the DKEK share. `--pwd-shares-total <k>` (k from SCHEME.txt) is REQUIRED: without it OpenSC's
#    import_dkek_share() never enters the share-reconstruction prompt path and the import
#    cannot be driven. You will then be prompted, per share, for the PRIME, the SHARE ID,
#    and the SHARE VALUE — k of the n hand-written DKEK PASSWORD shares from ≥k cases, typed at
#    the prompt, never on the command line:
sc-hsm-tool --import-dkek-share dkek.pbe --pwd-shares-total <k>   # e.g. 4 for 4-of-6
# 3) Unwrap the funding key from the DKEK-wrapped backup into the HSM (key stays in the HSM):
sc-hsm-tool --unwrap-key funding-wrapped.bin --key-reference 1
# 4) Export the PUBLIC key (safe) so you can prove which address you now control:
pkcs11-tool --read-object --type pubkey --id 01 -o funding-pub.der
```
Then **verify before trusting** (same rule as Section 4, pubkey form): derive the akash
address from the restored public key and confirm it matches the address recorded on the
sealed custodian-contact sheet / seal registry:
```
derive-akash-address.py --der funding-pub.der     # -> akash1…  compare to the record
```
If it does not match, **STOP** — wrong card, wrong DKEK password shares, or a tampered backup;
do **not** move funds. Once it matches, the funding key lives in this HSM: **move the funds**
(Section 5) by signing with the HSM (`pkcs11-tool --login --sign` / your Cosmos signer against
this token) rather than importing a mnemonic. Keep ≥2 spare HSMs — a DKEK restore needs a
compatible device.

## 3C. Recover EVERY platform secret from the Tier-0 payload

The SLIP-39 shares reconstruct one seed. The platform needs many more secrets, and almost all
of them ROTATE — so they are deliberately NOT archived. Instead the archive holds the small set
of roots that never change, and everything else is recovered *through* them.

**The payload is on three media, any one is enough:**
  * the **QR sheets** (cotton paper) — scan every symbol, then follow `INSTRUCTIONS.txt`
    printed alongside them (join the base64 fields in index order, `base64 -d`, check sha256)
  * `payload.age` on the **archive disc**
  * (the chip cards hold a SHARE, not the payload — an SLE-4442 has only 256 bytes)

**Decrypt it with the breakglass age key** — the same key the k-of-n `ssss` shares rebuild,
so no extra threshold and nothing new to find:

The breakglass key is a **post-quantum** age key (`AGE-SECRET-KEY-PQ-1…`), which needs **age 1.3 or
later**. Many systems ship an older age that will refuse it. Use the copy on the archive disc: it is
a static binary that runs on any 64-bit (amd64) Linux.

```sh
# (in recovery-kit/, as in Section 2; payload.age is at the disc root, one level up)
( cd bin && sha256sum -c SHA256SUMS )                        # age, age-keygen, sops: all OK
# rebuild the breakglass key from any k of the n shares, straight into a file (ssss-combine writes
# the secret on stderr; typing it into a command would leave it in the shell history):
( umask 077; ssss-combine -t <k> -q 2> breakglass.key )      # then type the k shares when asked
bin/age -d -i breakglass.key ../payload.age > payload.txt
```

It contains: both wallet mnemonics, the ops age key, `API_KEY_HASH_SECRET`, and every hardware
PIN/SO-PIN/PSC/PUK. **It does NOT contain the breakglass key itself** — that key is what opens
this file, so it lives only in the Shamir shares.

**Everything else comes from the vault, not the archive.** The breakglass key decrypts
`example-service:infra/ansible/vault.sops.yaml` straight from the repository, which holds the ~45 deployment
secrets (database passwords, Keycloak, Stripe, DNS tokens, OAuth) and is always current:

```sh
SOPS_AGE_KEY_FILE=breakglass.key bin/sops decrypt example-service:infra/ansible/vault.sops.yaml
```

Cloud-provider and vendor API credentials are deliberately absent from both. They rotate, and
an archived copy would be wrong — reissue them from the provider account instead.

## 3D. KMS token DKEK mint, backup and replacement

Each KMS token gets a separate DKEK and a separate 4-of-6 OpenSC Shamir password set. Use the
same holders, in the same order, and the same approved offline media as the DKEK break-glass
set. Transcribe each share by hand and verify the handwritten readback. Keep PIN custody
separate. Use the offline ceremony environment with swap off and keep the DKEK materials off
the KMS hosts.

**Before initializing either token**, confirm it is a SmartCard-HSM with firmware that reports
the actual nonzero, eight-byte DKEK key check value (KCV) from the card after import. A firmware
version that returns all zeros, including the documented Pico HSM 6.6 case, is unsupported for
this procedure. The shared KCV parser treats zero as missing evidence. The funding recovery
drill can prove a domain by unwrapping its carrier key. This ceremony step has no equivalent
proof and will leave an import with an unusable or mismatched KCV unverified. Emulator tests
cover the OpenSC 0.27.1 protocol and these refusal cases. Production firmware qualification
is tracked in `regalia-ceremony-8xc`.

Keep the primary fleet registry in a mode-0700 directory in the offline ceremony kit.
Keep the current trusted card signing state in the kit and use it for every registry change.
Keep the trusted KMS publication directory on persistent kit storage, separate from the registry, signing state and
custody copies. Its recorded epoch and digest are the independently retained current
chain tip. Use this same directory through interruptions or signing-state loss.
Recovery copies of the whole registry, including reservations and retirements, go with each
custodian's approved break-glass media. The registry holds the
encrypted `dkek.pbe` bytes, domain fingerprints, share set parameters, backup receipts and hashed
token bindings. Keep the individual password shares on their assigned media. Obtain the device
ID (32 lowercase hex characters) and target serial from the independent private inventory.

Before the first registry operation, enroll the primary using the direct signer below
with the kit's trusted signing state. If this is the first card record, add
`--first-card-record` to establish that state. The signed writer provenance carries the
fingerprint (`--kms-dkek-registry-sha256=`). Once enrolled, use the direct signer with the
same kit state for subsequent card records.

Before genesis, create the private publication directory and initialize it once.
At genesis, obtain the current epoch and full manifest digest from the independently
verified fleet or ceremony master record. Adopt the verified chain against that evidence
before any further registry operation. Adopt later fleet epochs that preserve the same
card-record pin the same way. Keep the publication directory current. Never reinitialize
it as a way to restore an older chain or signing state.

```bash
python3 -Es ./offline-keys.py kms-pin --pin-dir "$pin_dir" --sealed "$sealed_offline_keys" init --before-genesis
pin_command=(python3 -Es ./offline-keys.py kms-pin --pin-dir "$pin_dir" --sealed "$sealed_offline_keys"
  --tool-root "$tool_root" --tool-digest "$tool_digest")
"${pin_command[@]}" adopt --chain "$current_chain" --card-record "$current_card_record" \
  --registry "$registry" --expect-tip "$independent_epoch_and_digest"
```

### First publication pin for an existing post-genesis kit

Use this procedure for a kit that reached genesis before it had a publication directory.
Take the current epoch and full manifest digest from the independently verified fleet or
ceremony master record. Obtain the chain and matching signed card envelope separately. On
the trusted kit volume create a private 0700 directory, separate from the registry and
signing state, directly inside an existing durable directory. Both initializers sync the
containing directory before establishing the pin and refuse if that sync fails. Skip the
pre-genesis initializer and the initial `adopt` above. Run this
block in a fresh shell with the trusted kit paths and observed tip set:

```bash
pin_command=(python3 -Es ./offline-keys.py kms-pin --pin-dir "$pin_dir" --sealed "$sealed_offline_keys"
  --tool-root "$tool_root" --tool-digest "$tool_digest")
"${pin_command[@]}" init-post-genesis --chain "$current_chain" --card-record "$current_card_record" \
  --registry "$registry" --expect-tip "$independent_epoch_and_digest"
```

The command verifies the current tip, pinned envelope and registry before establishing the
pin. If the final directory sync fails, repeat `init-post-genesis` with the same independently
obtained tip, chain, envelope and registry. The exact retry re-verifies the first bundle and
syncs the directory before reporting success. Same-tip `adopt` also syncs the directory, and
reopen or rebuild requires that sync before updating signing state. Different evidence cannot
overwrite an existing first pin. If a previously established directory is lost,
restore the trusted publication directory and verify it against independently retained current
tip evidence. If that directory or evidence cannot be recovered, stop before reopening or
rebuilding signing state.

If the chain already pins a card record without a registry fingerprint, use an
empty primary registry. Use `"${pin_command[@]}" intent` before signing its first successor
with that empty registry, then prepare, sign and publish the advance. Complete enrollment
before minting or recovering a KMS device.

### Finalize a registry change

Schedule a maintenance window for every post-commissioning finalization, including restore,
retirement, reconciliation and any later backup. Commissioning finalizations run before
production serving and need no window. The planned serving gap is fail-closed. From the
moment the active chain advances until the node is admitted under the new epoch and digest,
the KMS refuses key operations and returns HTTP 503 for readiness. It never serves under a stale epoch.
Staged admission in `regalia-kms-97h` (P2) is the follow-up that can relax this window.
[KMS epoch admission check](https://github.com/Digital-Frontier-LDA/regalia-kms/blob/78b7dddfdabff60c7849e5c8b4d290b74e98a0cf/internal/admission/admission.go#L529-L550)

Finish each registry change in this order.

1. Update the primary registry using the corresponding command below and
   `--state-dir "$current_signing_state"`. After genesis, also pass the pinned verifier's
   `--tool-root` and `--tool-digest`. Before card writes or custody output, the tool checks
   the registry against the trusted journal and records durable publication intent before
   committing a change. Use the same primary, publication directory and live signing state
   for retries. The tool can finish the exact staged write when the publication journal
   authorizes its predecessor and target, even if the live journal append was interrupted.
   Replay requires both the live journal file and its directory to sync successfully.
   It stops after replay and asks you to retry before any card or custody operation.
   Preserve the staged write and the live primary.
2. Sign the next card record against the updated primary and the same signing state.
   Use the command below with the current card facts and release-import records.
   Supply the signing quorum on standard input and confirm the new sequence and digest
   at the terminal. After genesis, pass the same verifier flags. The signer also retains
   the signed envelope in the durable pending bundle. If it stops after appending the
   card record, check for the exact `card-envelope-<sequence>.json` in the pending bundle.
   If it is visible, use that file as `--successor` in `kms-pin prepare`, with the rebuild
   predecessor first when required. Preparation verifies the envelope and registry and syncs
   the bundle. If there is no staged file, rerun the signer with the original output directory.
   That retry verifies and stages the exact envelope without collecting the quorum again.
   If both copies are missing, stop until the exact envelope can be recovered.
3. After genesis, prepare the pin advance and sign the next membership epoch with the
   offline root quorum. Confirm that epoch and digest at the terminal. Read back the
   signed successor, then publish the exact staged chain, envelope and registry.
   Propagate that committed chain during the window. Publication leaves finalization
   incomplete. Preserve the live state and the new chain in the ceremony evidence.
4. Verify admission on the node under the new epoch before replacing any existing custody
   copy. On the authenticated node console, take a private RAM copy of the running
   daemon's configured admission file (default `/run/regalia/admission/admission.json`).
   Inspect that capture using `python3 -Es -m deploy.baremetal.admission "$capture"`
   on the node. Require an unexpired normal or single-node admission for the intended
   node. Check that the node's authenticated `/v1/health/ready` returns HTTP 200. Reread
   live admission and confirm it is still admitted with the same node, boot ID, session,
   epoch and full `manifest_digest`. Read the node's boot clock in milliseconds using
   `python3 -Es -c 'from deploy.baremetal.admission import boottime_ms; print(boottime_ms())'`.
   If the capture has expired by that reading, take a fresh one and repeat the checks.
   Run `sha256sum "$capture"` on the node. Record the observed node, epoch, manifest
   digest, capture SHA-256, boot-clock reading, readiness result and time in private
   ceremony evidence. Transfer the unchanged capture to the offline kit in RAM via the
   established private transfer procedure. Keep its raw contents out of logs and custody
   copies, and discard the temporary capture after the tool confirms it.

   At `kms-pin confirm-admission --node-admission "$node_capture"`, enter
   `ADMITTED NODE_ID EPOCH MANIFEST_DIGEST ADMISSION_SHA256 BOOTTIME_MS` from the node
   console readback. The kit checks the capture's hash, exact node and current verified
   epoch and digest, and whether the record shows a serving lease at the observed node
   boot time. The admission record and readiness response are unsigned. The operator's
   console readback establishes their origin and binds the readiness check to the capture.
   The offline tool cannot cryptographically authenticate the node or HTTP response from
   the capture. A tuple-only receipt requires a fresh node readback. [Runtime admission and readiness](https://github.com/Digital-Frontier-LDA/regalia-kms/blob/b6ec8c3570e894c8b2e22b393bff62233f038c6f/deploy/baremetal/README.md#L239-L251)
5. Verify the updated primary against the new signed record. Verify each staged recovery
   copy against it using the same trusted signing state and independently pinned root.
   After genesis use the published chain and the independent publication directory.
   `verify-registry` refuses even a matching copy until the current tip has a confirmed
   node readback. Only then replace the recovery copies with the verified copies on the
   custodians' approved break-glass media and close finalization.

```bash
verify_tools=()                 # Before genesis.
# After genesis set verify_tools=(--tool-root "$tool_root" --tool-digest "$tool_digest").
python3 -Es ./offline-keys.py card-record --sealed "$sealed_offline_keys" --cards "$card_facts" \
  --release-import "$release_import_1" --release-import "$release_import_2" \
  --kms-dkek-registry "$registry" --state-dir "$current_signing_state" --pin-dir "$pin_dir" --out "$ram_out" \
  "${verify_tools[@]}"
```

For the post-genesis membership step, `$successor_card_record` is the record just retained
in the pending bundle. After a rebuild, pass its envelope first as an additional
`--successor` so both links from the pinned record are verified.

```bash
"${pin_command[@]}" prepare --registry "$registry" --successor "$successor_card_record"
"${pin_command[@]}" sign --state-dir "$current_signing_state" --who "$operator" --out "$ram_out"
"${pin_command[@]}" verify-pending
"${pin_command[@]}" publish
# After the live node checks in step 4:
"${pin_command[@]}" confirm-admission --node-admission "$node_capture"
```

If admission fails or stalls after publication, keep the maintenance window open and
leave the old custody copies in place. Record the failure and preserve the published
chain, card envelope and registry. Diagnose and correct the cause before trying again.
Retry from the published tip using `kms-pin intent`, sign a new card record for the
current registry and use `prepare`, `sign`, `verify-pending` and `publish` to append
the next membership epoch. The previous tip remains in the chain. Never reinstall the
older chain or reuse its admission report. Verify admission on the node for the
corrective epoch, then verify and replace the custody copies in the same order.

The hosted emulator measured **2.779 seconds**, a lower bound for the tool steps in a post-genesis corrective finalization.
This was wall-clock time from durable intent through both offline-root signing commands,
verification and publication of the new tip, synthetic admission readback, and replacement
of a test custody copy. It excluded the preceding token and registry operation, real
chain propagation, live lease acquisition and node readiness, and time for operators to
assemble the quorum or handle physical media. It did not measure the production serving gap.
[Emulator rehearsal log](https://github.com/Digital-Frontier-LDA/regalia-ceremony/actions/runs/47651699556/job/146088989979)

The staging real-TPM harness (`regalia-kms-hhs`) will measure both intervals during the
owner-approved staging cycle:

- **Total ceremony time — TO BE MEASURED** from the start of the ceremony through
  verified node re-admission in step 4.
- **Serving gap — TO BE MEASURED** from activation of the advanced chain on the node
  through restored readiness (HTTP 200 under the new epoch).

Keep the publication directory and its pending bundle through every interruption. A pending
advance blocks ordinary verification, open and rebuild. With a saved signed membership
envelope, `verify-pending` and `publish` can verify or complete only the staged successor
with the old pin still current, even if the live log is lost. Publication reconstructs a
missing chain-out or an interrupted write of that exact chain from the verified envelope,
then verifies the reconstructed file before moving the pin. If required staged artifacts
are missing and the live state is lost, stop. Do not select an older chain, recreate the
publication directory or replace the custody copies.

```bash
./ceremony.sh kms-dkek verify-registry --registry "$recovery_copy" \
  --card-record "$current_card_record" --pin-dir "$pin_dir" --root-key "$pinned_root_key" "${verify_tools[@]}"
```

Before genesis, also pass the live `--state-dir`. After genesis pass the verifier flags and
the current `--chain` if using a chain supplied separately from the publication bundle.
Verification requires the exact pinned fingerprint and refuses an older chain, even if its
signature and all associated copies are valid. After genesis it also requires the recorded
readback for that tip. A rebuilt log preserves the authenticated
chain-pinned record as its effective baseline when reopening. The rebuild record and its
immediate successor must be intact. Use the current chain, publication directory and registry
for both `offline-keys.py card-record --rebuild-from-disc` and `offline-keys.py state-open`.
Every rebuild and signing-state reopen requires the independent trusted publication directory,
including for card envelopes signed before registry enrollment. In guided restore, obtain that
directory from the trusted kit. When the verified post-genesis record has no registry fingerprint,
rebuild and reopen accept an empty directory or an omitted registry argument. Use the sheet
only when the independent directory confirms the kit is still pre-genesis. Sheet-only rebuild
and no-chain open are refused after genesis.

1. **Mint.** Prepare the fresh target under the existing hardened initialization procedure
   (`hsm-init-hardened.sh`, retry reset off and `--dkek-shares 1`). Attach only that token and
   check its reader and serial. The ceremony uses `python3-pyscard` to check the token and its
   one pending share, import, and read back the serial and KCV on one exclusive PC/SC connection.
   Removing the card invalidates that connection. It refuses registered IDs and tokens, duplicate sets and domains,
   and targets carrying an active DKEK. It rejects the OpenSC leading-zero password case before
   reserving or importing a domain. The RAM journal holds the pending shares. The registry
   reserves the device, token, domain and set before any import. Only a verified KCV publishes
   the active device record and enables backup. Keep the same private RAM directory for mint
   and backup.

   ```bash
   work=$(mktemp -d /dev/shm/kms-dkek.XXXXXX)
   ./ceremony.sh kms-dkek mint --registry "$registry" --state-dir "$current_signing_state" \
     --pin-dir "$pin_dir" --device "$device" --work "$work" --reader "$reader" --serial "$token_serial" "${verify_tools[@]}"
   ```

   If mint stops after reservation, run the same command with `--resume` and the same RAM
   directory and token. It checks the staged quorum and verifies an already-installed domain
   or completes import if the token still has one pending share. An interrupted write before
   reservation can leave a private RAM journal. It cannot authorize backup or import.

2. **Back up.** Use an owner-only directory (0700) on each approved offline custody volume.
   Pass one directory per backing filesystem in the existing custodian order. The tool records
   the required publication intent before displaying the first share. Use the offline terminal
   to copy the device ID, prime, share ID and value onto each holder's blank
   handwritten form. Type each line back from the form with echo off when prompted.
   Prepare the blank forms and keep the screen private. Each custody filesystem receives
   that holder's owner-only plaintext `<device-id>.dkek-share` file as well.

   ```bash
   ./ceremony.sh kms-dkek backup --registry "$registry" --state-dir "$current_signing_state" --pin-dir "$pin_dir" \
     --device "$device" --work "$work" \
     --media "$volume1" --media "$volume2" --media "$volume3" \
     --media "$volume4" --media "$volume5" --media "$volume6" "${verify_tools[@]}"
   ```

   The command refuses duplicate backing filesystems and overlap with the RAM or registry
   volume. Linux ext4, XFS, VFAT and Btrfs custody filesystems are supported when their
   identity and effective permissions can be verified. Btrfs subvolumes on one filesystem
   count as one volume. The command checks each opened share file's effective owner and
   mode (0600) before writing. Use physically separate approved media.

   After handwritten readback, the command syncs and reads the files back. It verifies
   reconstruction from every k-share quorum and checks that k−1 shares do not recover the
   password. It records the successful backup in the registry before removing the RAM
   staging. Retry in the same RAM session and holder order. Reconcile incomplete or
   conflicting copies in custody before retrying. Update the primary, sign and verify the
   next card record, then replace the verified recovery copies in the order above. Finish
   before putting the token into service or ending the session.

3. **Restore.** Retire the original physical token from service. Use the latest trusted
   registry and the independently recorded device ID. Prepare the replacement with exactly one
   pending share as in mint. Attach only the replacement and gather exactly k shares for that
   device. The example uses four.

   ```bash
   ./ceremony.sh kms-dkek restore --registry "$registry" --state-dir "$current_signing_state" --pin-dir "$pin_dir" --device "$device" \
     --reader "$reader" --serial "$replacement_serial" --retired-serial "$original_serial" \
     --share "$share1" --share "$share2" --share "$share3" --share "$share4" "${verify_tools[@]}"
   ```

   For recovery from handwritten forms, substitute `--paper` for the four `--share` options.
   Type the four fields from each form on one line as prompted, with terminal echo off.
   The step refuses foreign, duplicate and insufficient shares before import. It checks the
   recovered DKEK against the registry before writing to the replacement, checks the KCV on the
   token afterward, and records the replacement binding and original retirement. Sign the
   refreshed card record, verify and replace the recovery copies in the order above. If
   interrupted after reservation, retry with the same target and shares. Keep any target with
   a different or unavailable KCV out of service. User-key recovery is a separate operation.

4. **Reconcile a pending target.** For an attached replacement, run the command below with
   `verify` to check its KCV and finalize it if it already holds the correct domain. A pending
   mint needs `mint --resume` with its staged shares, even when the KCV matches.

   ```bash
   ./ceremony.sh kms-dkek reconcile --registry "$registry" --state-dir "$current_signing_state" --pin-dir "$pin_dir" --device "$device" \
     --reader "$reader" --serial "$reserved_serial" --disposition verify "${verify_tools[@]}"
   ```

   Use `--disposition retire` with the reader and reserved serial after taking an attached
   target permanently out of service. The command identifies the token and reports whether it
   sees the expected domain, a different domain, a pending share or an unverifiable state.
   Use `--disposition quarantine` with the reserved serial and omit the reader only when the
   reserved target cannot be inspected and is barred from service. If it is found, keep it
   quarantined. Either disposition permanently reserves that token's identity and releases
   the pending operation. An abandoned mint also retains its domain and share-set reservation.
   A failed replacement leaves the original domain binding available for a new replacement.
   Record the physical retirement or quarantine in the private inventory before reattempting.
   After reconciliation changes the registry, sign the refreshed card record, verify and
   replace the recovery copies in the order above.

5. **Retire an activated device after loss of its initial backup.** If the RAM staging is
   gone and a recoverable quorum survives on custody media or the handwritten forms, use
   restore. If no quorum survives, take the original token permanently out of service and
   record its retirement in the private inventory. Use its reader and independently
   recorded serial to close the unbacked attempt.

   ```bash
   ./ceremony.sh kms-dkek reconcile --registry "$registry" --state-dir "$current_signing_state" --pin-dir "$pin_dir" --device "$device" \
     --reader "$reader" --serial "$token_serial" --disposition retire-unbacked "${verify_tools[@]}"
   ```

   The command checks the attached token's identity and accepts an active binding with an
   explicit uncompleted backup receipt and no reserved replacement. A previously retired
   replacement remains permanently reserved. The retirement retains the device ID, attached
   token, domain and share set in the registry. Sign the refreshed card record, verify and
   replace the recovery copies in the order above. Mint a new device ID on a different
   token, then complete and record its backup.

## 4. Verify before trusting
Derive the akash address **from the recovered funding mnemonic** and confirm it matches the
address recorded on the sealed custodian-contact sheet / in the seal registry. Do this OFFLINE with the
shipped tool — it needs no wallet, no network, and no extra packages (pure stdlib BIP39 →
BIP32 `m/44'/118'/0'/0/0` → secp256k1):
```
# the recovered mnemonic is SECRET — pass it via a file, never on the command line:
bip39-slip39-backup.py --recover --in k-shares-funding.txt --out funding.mnemonic  # Step 3
derive-akash-address.py --mnemonic-file funding.mnemonic     # -> akash1…  compare to the record
```
(If instead you recorded/exported the funding **pubkey**, cross-check that form:
`derive-akash-address.py --der <pubkey.der>`.) If a SLIP-39 passphrase was used at Step 3,
you must pass the exact same one there — a wrong one yields a different seed whose address
will simply not match here, which is the whole point of this check.

If the address does not match the recorded one, STOP — you have the wrong shares, the wrong
passphrase, or a tampered backup. Do **not** move any funds.

## 5. Move the funds to safety (the goal)
Import the **funding** mnemonic into an Akash/Cosmos wallet (Keplr, Leap, or `akash` CLI)
on the offline machine, and send the balance to the pre-agreed safe destination address
(see the sealed contact sheet — `SAFE_DESTINATION`). The **derivation** root controls every
customer-derived address; treat it as the master and follow the estate's plan for customer
obligations. Do NOT reuse these seeds afterward — they have been exposed.

## 6. (Optional) decrypt the SOPS config vault
If you also need the service configuration: the breakglass **age** key is split the same way
(`ssss-combine -t <k>` over its k shares) → an `AGE-SECRET-KEY-PQ-1…`; then
`SOPS_AGE_KEY_FILE=breakglass.key bin/sops decrypt vault.sops.yaml` (from inside `recovery-kit/`), with the key file
written as in §3C (`ssss-combine … 2> breakglass.key`), so the key is never typed into a command. The sops
on the disc understands post-quantum age keys; an older sops may not. (A key split before this
change starts `AGE-SECRET-KEY-1…` and works the same way.)

## 6b. Keys created after the ceremony
The sealed cases hold what existed on ceremony day. Keys generated on the HSMs **later** (a release
signing key, a vault unseal key, a certificate authority) are backed up as **DKEK-wrapped blobs**, kept
in the operator's private repository and at each site, with a manifest giving each blob's sha256
and the DKEK check value (KCV). A blob is useless without the DKEK, so it was never secret. To restore
one: rebuild the DKEK from k shares (above), load it into a card, check the blob's sha256 against the
manifest, then `sc-hsm-tool --unwrap-key <blob> --key-reference <N>`.

## 6c. PINs changed after the ceremony
The payload holds the day-to-day PINs as they were on ceremony day. After any PIN change, the current
PINs are escrowed in the operator's private repository as `escrow/pins-NNNN.age`, encrypted to the
breakglass recipient, each with a `.mac` under the **escrow MAC key** (the payload's `escrow_mac_key`
line). Use the newest **verified** escrow, not the payload's PINs, and use this disc's tool, not the
repository's copy:

```sh
# the key goes straight from the payload into the verifier: never into a file of its own
rm -f /dev/shm/pins.age      # a stale copy must never be what gets decrypted
sed -n 's/^escrow_mac_key: *//p' payload.txt | python3 -Es bin/pin_escrow_mac.py select <repository checkout> /dev/shm/pins.age
case $? in
  0) bin/age -d -i breakglass.key /dev/shm/pins.age ;;               # the verified escrow
  3) echo "no escrow verifies: use the payload's PINs" ;;
  *) echo "STOP: the selection failed; fix the cause, do NOT fall back" ;;
esac
```

The escrow also holds each KMS host's **TPM lockout authorization**, as `tpm_a=`, `tpm_b=` and
`tpm_c=` lines (the payload has them as `tpm_{a,b,c}_lockout_auth`). The same rule applies: the newest
verified escrow, not the payload. It matters more here than for a PIN: typed at a host, a stale value
is a **wrong attempt**, and after one wrong attempt that TPM refuses the right value too for its
lockout-recovery time (24 hours under the KMS policy). An escrow written before these lines existed
has none; then, and only then, the payload's values are the ones to use.

The escrow holds each KMS host's **disk recovery key** too, as `luks_a=`, `luks_b=` and `luks_c=` lines
(the payload has them as `luks_{a,b,c}_recovery_key`). It is what opens a KMS host's encrypted disk
when nothing else can: all three sites down, or a host whose TPM no longer releases its disk. Type
it at that host's boot prompt **exactly as written, lower case, dashes included** (8 groups of 8
letters); without the dashes it does not open the disk. Use the newest verified escrow, not the
payload: a key is replaced after every use, and the replaced key opens nothing. Once the host is
back, replace the key again: it has now been typed at a console. In this order, because the newest
verified escrow must never hold a key that opens nothing:

1. `bin/pin-escrow.sh --new-recovery-key` on the offline machine prints one new key (never invent
   one by hand); write it on a new KMS host recovery card.
2. At the host: `recovery-key.sh --replace` (KMS repository) with the used key and the new one, then
   `--check` with the key read from the new card.
3. Only then escrow it (`bin/pin-escrow.sh`).

An escrow written before these lines existed has no `luks_` lines; then, and only then, the payload's
keys are the ones to use.

`select` searches the repository's whole git history (use a full clone) and prints the escrow it
chose. Every `SKIPPED` or `NOTE` line is an incident to record. Only exit status **3** means no
escrow verifies: then use the payload's PINs. Any other failure (a malformed key, git, a full tmpfs)
means STOP and fix it; never fall back to the payload's older PINs because of it. Shred `/dev/shm/pins.age` afterwards.

## 7. After
- **Rotate**: the seeds were exposed — generate new wallets and move funds again per the plan.
- **Log it**: record the open in the seal registry's `openings:` list (broken serial → new
  serial), re-seal opened cases with fresh holographic stickers from the reserve.
- **Wipe**: shut down the offline machine (RAM cleared); destroy any scratch files.

---
This disc also contains `RECOVERY-START-HERE.txt` (non-technical) and the self-contained
toolkit in `recovery-kit/` (the tools, `requirements.txt`, and `wheels/`), plus the encrypted
material at the disc root.
