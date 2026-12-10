#!/usr/bin/env bash
# ceremony.sh — interactive guide for the custodial-wallet key ceremonies.
# Baked into the vault-tools template at /opt/vault-ceremony/ceremony.sh.
# Run on the AIR-GAPPED Qubes vault qube (see ../README.md).
#
#   /opt/vault-ceremony/ceremony.sh
#
# DESIGN / SAFETY:
#   * Every step EXPLAINS itself, shows the exact command, and waits for you to
#     confirm before running. Nothing irreversible happens without a yes.
#   * Secrets are handled in a tmpfs workdir under /dev/shm (RAM only) and shredded
#     on exit. Secret VALUES are never echoed to the terminal — they flow
#     file -> tool -> (qrencode | printer) without printing.
#   * This orchestrates STANDARD tools (age-plugin-yubikey, sc-hsm-tool, ssss,
#     shamir, qrencode, lp). Review it before trusting it with real keys.
#   * The hardware + printer paths cannot be unit-tested; treat the first run as a
#     DRY RUN with throwaway keys.

set -uo pipefail
# ASCII RANGES. A check here that says [0-9] means ten digits, and [a-z] twenty-six letters. In a
# UTF-8 locale bash matches a bracket range by the locale's collation instead: [0-9] also takes
# full-width and Arabic-Indic digits, [a-z0-9] takes accented letters, and a negated range such as
# *[!0-9]* no longer catches them (measured: bash 5.2, glibc 2.41, en_US.UTF-8). Only the collation is
# pinned, so text stays UTF-8 and lengths are still counted in characters. LC_ALL overrides
# LC_COLLATE, so it is moved away first, into every other category it was deciding.
if [ -n "${LC_ALL:-}" ]; then
  for _lc in LANG LC_CTYPE LC_NUMERIC LC_TIME LC_MONETARY LC_MESSAGES LC_PAPER LC_NAME LC_ADDRESS \
             LC_TELEPHONE LC_MEASUREMENT LC_IDENTIFICATION; do export "$_lc=$LC_ALL"; done
  unset LC_ALL _lc
fi
export LC_COLLATE=C
# The vault-tools image keeps its pinned tools in /opt/vault-bin (sops, shamir, sle4442-manager)
# and the hash-pinned Python packages in the /opt/vault-ceremony/venv interpreter. /etc/profile.d
# puts both on PATH for LOGIN shells only; the xterm a disposable opens is not one, so add them here.
for _d in /opt/vault-bin /opt/vault-ceremony/venv/bin; do
  case ":$PATH:" in *":$_d:"*) ;; *) [ -d "$_d" ] && PATH="$_d:$PATH" ;; esac
done
unset _d

# Resolve sibling scripts relative to THIS file, not $0. $0 breaks when the wizard is
# symlinked, run through a wrapper, or sourced by a test harness — and a wizard that can't
# find derive-akash-address.py / slip39-mint.py mid-ceremony is exactly the kind of stall
# you cannot afford on the air-gapped day.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ---- process hygiene (no history, no core dumps, tight umask) ----------------
# Keep secrets out of shell history and crash dumps; default new files to 0600-ish.
unset HISTFILE 2>/dev/null || true
set +o history 2>/dev/null || true
ulimit -c 0 2>/dev/null || true
umask 077

# ---- ui helpers --------------------------------------------------------------
b()    { printf '\n\033[1m== %s ==\033[0m\n' "$1"; }
info() { printf '   %s\n' "$1"; }
warn() { printf '   \033[33m! %s\033[0m\n' "$1"; }
err()  { printf '   \033[31mFAIL %s\033[0m\n' "$1"; }
ask()  { local a; read -r -p "   $1 [y/N] " a; [ "$a" = y ] || [ "$a" = Y ]; }
pause(){ read -r -p "   press Enter to continue… " _; }
show() { printf '   \033[36m$ %s\033[0m\n' "$1"; }   # display a command, not run it
# eval IS LOAD-BEARING HERE, and shellcheck's SC2294 does not apply. Callers pass a whole shell
# COMMAND as one string, including pipelines, redirections, subshells and && chains — see the
# feed_dkek_shares | sc-hsm-tool pipelines, `ssss-split … < '$f' > '$WORK/shares.txt'`, and the
# `( cd … && find … | xargs … )` manifest line. Dropping eval would run those words as a command
# name and its arguments. The string is also what show() prints, so the operator approves exactly
# what runs.
# shellcheck disable=SC2294
run()  { show "$*"; ask "run it?" && { eval "$@"; return $?; } || { warn "skipped"; return 100; }; }
# Like run(), but ALSO tees the tool's output to $1 so a later step can parse it (the DKEK
# key check value) without hiding anything from the operator. Returns the eval's own status,
# not tee's, so a failing tool still aborts the step under `pipefail`.
run_tee() {
  local out="$1"; shift
  show "$*"
  # shellcheck disable=SC2294  # same as run(): the argument is a shell command string, not argv
  if ask "run it?"; then eval "$@" 2>&1 | tee "$out"; return "${PIPESTATUS[0]}"; fi
  warn "skipped"; return 100
}

# kcv_of() lives in ceremony-kcv.sh, sourced here, because hsm-recovery-drill.sh needs the same
# parse and a second copy of it would be free to drift.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ceremony-kcv.sh"

# THE CEREMONY'S INTERPRETER, RESOLVED ONCE — and by go-nogo.sh too, or the two disagree.
#
# Every python step here runs bare `python3`, so the interpreter is whatever PATH happens to give.
# go-nogo.sh proves `import mnemonic` and `import shamir_mnemonic` resolve BEFORE keys are in
# RAM, precisely so step 3c cannot fail mid-ceremony with the money exposed — but it proved it for
# ITS python3, which is not necessarily this one. On the air-gapped image they coincide because
# the wheels are installed system-wide. Anywhere the dependencies live in a venv they do not, and
# then preflight either green-lights a ceremony whose python cannot import the module, or refuses
# one that would have worked. A readiness check about a different interpreter than the one that
# runs is not a readiness check.
#
# prefer, not require: this script does far more than the python steps, and the preflight check is
# where a genuinely missing module must stop things.
_cp="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/tools/ceremony-python.sh"
if [ -r "$_cp" ]; then
  # shellcheck source=/dev/null
  . "$_cp"
  ceremony_python_prefer mnemonic shamir_mnemonic
fi
unset _cp


# Feed captured --create-dkek-share output to `sc-hsm-tool --import-dkek-share … --pwd-shares-total N`
# in the order OpenSC 0.27.1 reads it: the prime once, then for each share one blank line (its
# "Press <enter>"), the share ID and the share value. The same protocol hsm-recovery-drill.sh's
# feed_shares speaks. $1 = the captured output; $2… = which shares, by position. Values go down
# the pipe only, never to the screen. A share missing from the capture stops the feed, so the
# import reads EOF and refuses rather than importing from fewer shares than it was told.
feed_dkek_shares() {
  local f="$1" prime ids vals i id val; shift
  prime="$(grep -m1 -oE 'Prime *: *[0-9a-fA-F:]+' "$f" | grep -oE '[0-9a-fA-F:]+$')"
  ids="$(grep -oE 'Share ID *: *[0-9]+' "$f" | grep -oE '[0-9]+$')"
  vals="$(grep -oE 'Share value *: *[0-9a-fA-F:]+' "$f" | grep -oE '[0-9a-fA-F:]+$')"
  [ -n "$prime" ] && [ -n "$ids" ] && [ -n "$vals" ] || return 1
  printf '%s\n' "$prime"
  for i in "$@"; do
    id="$(printf '%s\n' "$ids" | sed -n "${i}p")"
    val="$(printf '%s\n' "$vals" | sed -n "${i}p")"
    [ -n "$id" ] && [ -n "$val" ] || return 1
    printf '\n%s\n%s\n' "$id" "$val"
  done
}

# Refuse to --initialize a card that already carries a funding key, and FAIL CLOSED when the
# card cannot be enumerated at all. A transient PKCS#11 read error (token not re-attached
# after qvm-usb, pcscd not ready, a CCID glitch) makes list-objects print nothing and exit
# non-zero; treating that as "blank" would let a re-init WIPE a non-exportable key that has
# no plaintext copy. Only a SUCCESSFUL listing showing no 'akash-funding' object proves the
# card is safe to erase. $1 = label for messages, $2 = the FULL pkcs11-tool invocation for the
# device under test (env prefix + binary + selector), so the probe always targets the card that
# is about to be wiped — never the default reader.
# Confirm the reader is showing the device the operator MEANT, before anything destructive.
#
# WHY AN ATR AND NOT A READER INDEX: reader numbering is assigned by the OS in attach order, so
# it silently changes when a device is re-plugged, when a hub enumerates differently, or when a
# second token is added. Every destructive step here (--initialize, the SCSH import hand-off)
# would then target the wrong card. Once a Pico HSM lives permanently on the same machine as a
# real Nitrokey — the test device and the custody device side by side — an index is not evidence
# of anything. The ATR narrows it down but is NOT a per-model fingerprint: a genuine
# SmartCard-HSM carries the ASCII string 'THSM1' — and a Pico HSM DOES TOO (measured 2026-07-29;
# correction in qubes/PICO-DRILL-RUNBOOK.md). The THSM1 default marker below therefore
# only confirms a SmartCard-HSM-PROTOCOL device; it cannot tell a Pico from a Nitrokey. Pin the
# EXACT full ATR with CEREMONY_EXPECT_ATR and cross-check the PKCS#11 token serial.
#
# $1 = human label. $2 = expected marker (default THSM1). Set CEREMONY_EXPECT_ATR to pin an
# EXACT full ATR when you want this device and not merely this model.
assert_expected_device() {
  # $3 = PC/SC reader index. WITHOUT IT THIS FINGERPRINTS THE WRONG CARD: `opensc-tool --atr` with
  # no -r reads whichever reader enumerated first, so on a bench with two tokens the guard could
  # approve device 0 while the step that follows writes to device 1. Callers that name a reader
  # must pass it here, or the check and the write are about different cards.
  local what="$1" marker="${2:-THSM1}" rdr="${3:-}" atr ascii tmo="" rsel=()
  [ -n "$rdr" ] && rsel=(-r "$rdr")
  command -v opensc-tool >/dev/null 2>&1 || { warn "opensc-tool missing — cannot fingerprint $what"; return 0; }
  # `timeout` is coreutils and is ABSENT on macOS. Calling it unconditionally made this guard
  # return an empty ATR on any non-Linux host, which — being fail-closed — aborted every step
  # that uses it. Use it when present (a wedged reader must not hang the ceremony) and fall
  # back to a plain call when not.
  command -v timeout >/dev/null 2>&1 && tmo="timeout 8"
  atr="$($tmo opensc-tool ${rsel[@]+"${rsel[@]}"} --atr 2>/dev/null | tr -d ' \n' | grep -oiE '[0-9a-f:]{20,}' | tr -d ':' | tr 'A-F' 'a-f')"
  if [ -z "$atr" ]; then
    err "no ATR from the reader — cannot confirm WHICH device is attached to $what."
    err "Refusing a destructive step against an unidentified card."
    return 1
  fi
  if [ -n "${CEREMONY_EXPECT_ATR:-}" ]; then
    if [ "$(printf '%s' "$atr" | tr 'A-F' 'a-f')" != "$(printf '%s' "$CEREMONY_EXPECT_ATR" | tr -d ': ' | tr 'A-F' 'a-f')" ]; then
      err "ATR MISMATCH for $what — this is NOT the device you pinned."
      err "  expected : $CEREMONY_EXPECT_ATR"
      err "  attached : $atr"
      err "Re-seat the intended device. Do NOT continue: the next step is destructive."
      return 1
    fi
    info "   ATR matches the pinned device ($what)."
    return 0
  fi
  ascii="$(printf '%s' "$atr" | python3 -I -c "
import sys
raw = bytes.fromhex(sys.stdin.read().strip())
print(''.join(chr(b) if 32 <= b < 127 else '.' for b in raw))
" 2>/dev/null || true)"
  if ! grep -q "$marker" <<< "$ascii"; then
    err "the card in the reader does NOT look like a SmartCard-HSM (expected '$marker' in its ATR)."
    err "  ATR   : $atr"
    err "  ASCII : $ascii"
    err "If this is a Pico HSM or another token, it is the WRONG device for $what."
    err "Refusing a destructive step against it."
    return 1
  fi
  info "   device fingerprint OK for $what (ATR carries '$marker')."
  return 0
}

assert_hsm_blank() {
  local what="$1" inv="$2" objs rc
  objs="$(eval "$inv" --list-objects --type pubkey 2>/dev/null)"; rc=$?
  if [ "$rc" -ne 0 ]; then
    err "could NOT enumerate key objects on $what (pkcs11-tool exit $rc) — refusing to"
    err "--initialize. A read error must NOT be mistaken for a blank card, or a re-init could WIPE"
    err "a non-exportable funding key that has no plaintext copy. Re-seat the token and retry."
    return 1
  fi
  if grep -qi 'akash-funding' <<< "$objs"; then
    err "a funding key labelled 'akash-funding' already exists on $what — --initialize"
    err "would DESTROY it. Use a fresh/blank HSM (or wrap-back the existing key first);"
    err "refusing to re-initialise over an existing funding key."
    return 1
  fi
  return 0
}

# ---- RAM (tmpfs) workdir, removed on exit ------------------------------------
WORK=""
RESIDUE_CANARY=""
MOUNT_BASELINE=""
# work_agents_stop: the card's session reset (an OpenPGP card keeps PW1 verified for DEC and AUT until reset or power-
# off), then the gpg-agents of the session's GnuPG homes (steps a and t) stopped: neither the host nor the card keeps a
# verified PIN after the session, whether its workdir is removed or kept (d9 on #139). No card present: nothing to reset.
work_agents_stop() {
  local h
  for h in "$WORK"/ownerauth-gnupg "$WORK"/ownerauth-rotation-gnupg; do
    [ -d "$h" ] || continue
    gpg-connect-agent --homedir "$h" "SCD RESET" /bye >/dev/null 2>&1
    gpgconf --homedir "$h" --kill all 2>/dev/null
  done
  return 0
}
cleanup() {
  [ -n "$WORK" ] && [ -d "$WORK" ] && work_agents_stop
  # NOTE: on tmpfs `shred` is not a secure overwrite (pages aren't rewritten in place);
  # the real guarantee is that tmpfs is RAM-only and the DispVM wipes memory on shutdown.
  # We still rm the files; shred only helps on the non-tmpfs fallback path.
  [ -n "$WORK" ] && [ -d "$WORK" ] || return 0
  if [ "${CEREMONY_SIMULATE:-}" != 1 ] && [ -x "$HERE/ceremony-teardown.py" ] \
     && [ -s "$RESIDUE_CANARY" ] && [ -s "$MOUNT_BASELINE" ]; then
    local report_args=()
    if [ -n "${CEREMONY_EVIDENCE_DIR:-}" ]; then
      report_args=(--report "$CEREMONY_EVIDENCE_DIR/teardown-$(date -u +%Y%m%dT%H%M%SZ)-$$.json")
    fi
    if ! python3 -Es "$HERE/ceremony-teardown.py" --workdir "$WORK" --canary "$RESIDUE_CANARY" \
      --mount-baseline "$MOUNT_BASELINE" --scan-root "${HOME:?}" --scan-root /tmp \
      --scan-root /var/tmp --scan-root /var/spool/cups "${report_args[@]}"; then
      err "teardown evidence FAILED — retain the report, power off, and treat the environment as contaminated"
      trap - EXIT INT TERM
      exit 1
    fi
  elif [ "${CEREMONY_SIMULATE:-}" = 1 ]; then
    # Simulation harnesses retain their historical cleanup behavior. On tmpfs,
    # unlink/removal is the control; shred is not claimed as physical erasure.
    find "$WORK" -type f -exec shred -u {} + 2>/dev/null
    rm -rf "$WORK"
  else
    rm -rf "$WORK"
    err "teardown prerequisites missing — cleanup is unverified; treat the environment as contaminated"
    trap - EXIT INT TERM
    exit 1
  fi
}
trap cleanup EXIT
trap 'trap - INT TERM; exit 130' INT TERM
init_work() {
  local base=""
  if [ -d /dev/shm ] && grep -qs "[[:space:]]/dev/shm[[:space:]]tmpfs[[:space:]]" /proc/mounts; then
    base=/dev/shm                                   # tmpfs (RAM) — the intended path
  elif [ "${CEREMONY_ALLOW_NONTMPFS:-}" = 1 ]; then
    base="${TMPDIR:-/tmp}"                           # off-Linux test/sim only (harnesses set this)
    warn "no tmpfs /dev/shm — using $base (NOT RAM-backed). Test/sim only."
  else
    err "/dev/shm is not a tmpfs mount — refusing to write secrets to disk."
    err "On the Qubes vault qube /dev/shm is tmpfs; run there. (Tests set CEREMONY_ALLOW_NONTMPFS=1.)"
    exit 1
  fi
  # FAIL CLOSED: if mktemp -d fails (base momentarily full/unwritable), WORK must NOT be left
  # empty. An empty WORK would make every step write '$WORK/dkek.pbe' etc. to '/dkek.pbe' on the
  # persistent on-disk ROOT FS, and cleanup()'s `[ -n "$WORK" ]` guard would then skip all
  # shredding — silently breaking both the RAM-only-workdir and shred-on-exit guarantees. There
  # is no `set -e`, so guard the assignment explicitly and refuse to run without a real workdir.
  WORK=$(mktemp -d "$base/ceremony.XXXXXX") \
    || { err "could not create RAM workdir under $base — refusing to run"; exit 1; }
  [ -n "$WORK" ] && [ -d "$WORK" ] \
    || { err "RAM workdir was not created under $base — refusing to run"; exit 1; }
  chmod 700 "$WORK"
  RESIDUE_CANARY="$WORK/.residue-canary"
  MOUNT_BASELINE="$WORK/.mount-baseline"
  if [ "${CEREMONY_SIMULATE:-}" != 1 ]; then
    head -c 32 /dev/urandom > "$RESIDUE_CANARY" \
      || { err "could not create the RAM-only residue canary"; exit 1; }
    findmnt -rn -o TARGET > "$MOUNT_BASELINE" \
      || { err "could not establish the teardown mount baseline"; exit 1; }
  fi
  info "workdir (RAM, removed on exit): $WORK"
}

# ---- stub-shadow guard -------------------------------------------------------
# The test/sim harnesses prepend a fake-bin dir of stubbed tools to PATH. If a hardware
# tool resolves to a temp dir during a REAL ceremony, that's a stub shadowing the real
# tool — abort. Harnesses/simulator set CEREMONY_SIMULATE=1 to acknowledge the stubs.
guard_no_stubs() {
  [ "${CEREMONY_SIMULATE:-}" = 1 ] && return 0
  local t p
  # tpm2_duplicate receives the path of a PIN file (step 0, pin_blob_for: regalia-kms#671)
  for t in age-plugin-yubikey sc-hsm-tool pkcs11-tool ip lp tpm2_duplicate; do
    p="$(command -v "$t" 2>/dev/null)" || continue
    case "$p" in
      /tmp/*|/private/tmp/*|/var/folders/*|*/.cache/*|*/T/tmp.*)
        err "'$t' resolves to $p — looks like a test STUB shadowing the real tool."
        err "Refusing a real ceremony with stubbed tools. (Harnesses set CEREMONY_SIMULATE=1.)"
        exit 1;;
    esac
  done
}

# ---- preflight gate ----------------------------------------------------------
require_airgap_and_tools() {
  b "Preflight"
  guard_no_stubs
  if [ -x "$HERE/go-nogo.sh" ]; then
    "$HERE/go-nogo.sh" --env-only || { err "preflight failed — fix before continuing"; exit 1; }
  else
    err "go-nogo.sh not found next to this script — refusing to expose secrets without the environment gate"
    exit 1
  fi
}

# ---- printer (a USB laser via CUPS) -------------------------------------------
PRINTER=""
AUTO_QUEUE="vault-usb"
# A fresh disposable has no print queue (/etc/cups resets with it). Offer to create one for a
# printer attached by USB: CUPS lists it with its IEEE-1284 make-and-model, and the installed
# drivers (brlaser, gutenprint, foomatic, …) are matched on that, so no model is hard-coded.
# Only usb:// devices are considered — never a network or IPP-over-USB (ipp://localhost) one.
setup_usb_queue() {
  command -v lpinfo >/dev/null 2>&1 && command -v lpadmin >/dev/null 2>&1 || return 1
  local devs uri mm model ppd
  # C locale: lpinfo's long form is translated ("Gerät: URI = …"). Only the usb backend is run
  # (the network discovery backends never start); class and scheme are still checked below.
  devs="$(sudo -n env LC_ALL=C lpinfo --include-schemes usb -l -v 2>/dev/null | awk '
      /^Device: uri = /{uri=$4; next}
      /^[ \t]+class = /{cls=$3; next}
      /^[ \t]+make-and-model = /{sub(/^[ \t]+make-and-model = /,""); if (cls=="direct" && uri ~ /^usb:\/\//) print uri "\t" $0}')"
  [ -n "$devs" ] || { info "no USB printer detected (is it attached to this qube: qvm-usb attach?)"; return 1; }
  if [ "$(wc -l <<< "$devs")" -gt 1 ]; then warn "more than one USB printer attached — using the first; detach the others to choose"; fi
  uri="$(head -1 <<< "$devs" | cut -f1)"; mm="$(head -1 <<< "$devs" | cut -f2)"
  # The URI and the driver name come from the device and the driver files; they reach lpadmin
  # as plain arguments (no eval), and must still look like what they claim to be.
  [[ "$uri" =~ ^usb://[A-Za-z0-9%/?=._\&+-]+$ ]] || { warn "odd USB printer URI — not using it"; return 1; }
  # make-and-model is the device's own IEEE-1284 text and is shown to the operator: plain
  # characters only, so a device cannot send terminal escapes to rewrite the confirm prompt.
  [[ "$mm" =~ ^[A-Za-z0-9][A-Za-z0-9\ ._+/()-]*$ ]] || { warn "odd printer make-and-model — not using it"; return 1; }
  model="${mm#* }"
  [ -n "$model" ] && [ "$model" != "$mm" ] || { warn "printer make-and-model '$mm' has no model name — create a queue by hand"; return 1; }
  # CUPS returns drivers whose make-and-model CONTAINS "$mm", best first. Keep only one that
  # names exactly this printer — "$mm" then "," / space / end — so "HL-12" never takes HL-1200's.
  ppd="$(sudo -n env LC_ALL=C lpinfo --exclude-schemes everywhere,driverless --make-and-model "$mm" -m 2>/dev/null \
        | awk -v mm="$mm" '{ name=$1; rest=substr($0, length($1)+2)
                             if (index(rest, mm) == 1) { c=substr(rest, length(mm)+1, 1)
                               if (c == "" || c == "," || c == " ") { print name; exit } } }')"
  [ -n "$ppd" ] || { warn "found '$mm' on USB, but no installed driver names it exactly — create a queue by hand (lpadmin)"; return 1; }
  [[ "$ppd" =~ ^[A-Za-z0-9:/._+-]+$ ]] || { warn "odd driver name '$ppd' — not using it"; return 1; }
  info "USB printer: $mm"
  info "     device: $uri"
  info "     driver: $ppd"
  ask "create print queue '$AUTO_QUEUE' for it (USB only, not shared)?" || return 1
  sudo -n lpadmin -p "$AUTO_QUEUE" -E -v "$uri" -m "$ppd" -o printer-is-shared=false \
    || { warn "lpadmin failed — no queue created"; return 1; }
  info "queue '$AUTO_QUEUE' created"
}

pick_printer() {
  b "Printer"
  warn "Print ONLY to a USB-attached printer with NO network and NO internal storage."
  warn "After printing, power-cycle the printer to clear its page memory. The CUPS"
  warn "spool lives in this disposable qube and dies when you power it off."
  if ! command -v lpstat >/dev/null 2>&1; then warn "CUPS (lp/lpstat) not installed; skipping print steps"; return 1; fi
  # Queue names from "printer NAME …" lines only: lpstat -p adds indented status lines.
  local names only=""; names="$(LC_ALL=C lpstat -p 2>/dev/null | awk '/^printer /{print $2}' || true)"
  if [ -z "$names" ] && setup_usb_queue; then names="$(LC_ALL=C lpstat -p 2>/dev/null | awk '/^printer /{print $2}' || true)"; fi
  info "Detected print queues:"; sed 's/^/     /' <<< "${names:-(none)}"
  if [ -n "$names" ] && [ "$(wc -l <<< "$names")" = 1 ]; then only="$names"; fi
  if [ -n "$only" ]; then
    read -r -p "   printer queue name (Enter = $only, - = skip printing): " PRINTER
    case "$PRINTER" in "") PRINTER="$only";; -) PRINTER="";; esac
  else
    read -r -p "   printer queue name (blank = skip printing): " PRINTER
  fi
  [ -n "$PRINTER" ] || { warn "no printer chosen; paper steps will only write files for you to print manually"; return 1; }
  # the queue name is later embedded in an lp command; restrict it to CUPS-legal
  # characters so it can't inject shell metacharacters.
  if ! grep -qE '^[A-Za-z0-9_-]+$' <<< "$PRINTER"; then
    warn "invalid queue name (allowed: letters, digits, _ , -); skipping printing"; PRINTER=""; return 1
  fi
  # USB-only: a network printer (socket/ipp/lpd) would send the plaintext share over the
  # wire. Require the queue's device-uri to be usb:// (or a local file/pipe for testing).
  # Anchor the parse to the "device for <queue>: " label colon, NOT the last colon on the
  # line. A greedy `s/.*: *//` strips the URI's own scheme colon too, turning
  # smb://host/path into //host/path, which the `/*` case arm below would wave through as a
  # local absolute-path device — sending the plaintext share over the wire. Matching the
  # anchored label like go-nogo.sh does preserves smb://, ipp://, usb://, etc.
  local uri; uri="$(lpstat -v "$PRINTER" 2>/dev/null | sed -E 's/^device for [^:]+: *//')"
  case "${uri:-}" in
    usb://*|""|file:*|/*|cups-pdf:*) : ;;   # usb (or local/unknown in tests) — allow
    *) warn "printer '$PRINTER' device-uri is '$uri' — NOT usb://; refusing (no network printers)."; PRINTER=""; return 1;;
  esac
  info "using printer: $PRINTER ${uri:+($uri)}"
  warn "CUPS spool advice: keep /var/spool/cups on tmpfs (DispVM does); jobs are purged after each print."
}

# ---- scan-back (webcam) ------------------------------------------------------
# Decoding the PRINTED symbol is the only proof that paper is a backup: every earlier check is on
# files that are shredded on exit. A webcam attached with `qvm-usb attach` shows up as /dev/video*.
# Returns 0 when verified, 1 when it failed, 2 when the operator skipped (no camera, or declined).
SCAN_DEVICE="${CEREMONY_SCAN_DEVICE:-/dev/video0}"
scan_back_payload() {
  local enc="$1"
  if ! command -v zbarcam >/dev/null 2>&1 || [ ! -e "$SCAN_DEVICE" ]; then
    warn "no camera at $SCAN_DEVICE — scan the printed sheet back later:"
    warn "  photograph it, then: zbarimg --raw -q photo.jpg | payload-qr.py --verify-scan payload.age --scans -"
    return 2
  fi
  ask "scan the PRINTED QR sheet back with the camera now (strongly recommended)?" || return 2
  python3 -Es "$HERE/payload-qr.py" --verify-scan "$enc" --device "$SCAN_DEVICE"
}

# Scan ONE printed share symbol back and compare it with the file it was printed from, without
# echoing either: zbarcam's output goes into a variable in this RAM-only shell, never the terminal.
scan_back_share() {
  local label="$1" secret_file="$2" got want
  command -v zbarcam >/dev/null 2>&1 && [ -e "$SCAN_DEVICE" ] || return 2
  ask "scan the PRINTED '$label' QR back with the camera now?" || return 2
  info "hold the printed '$label' QR to the camera; the window closes on the first QR read."
  got="$(timeout "${CEREMONY_SCAN_TIMEOUT:-180}" zbarcam --raw -q -1 -Sdisable -Sqrcode.enable "$SCAN_DEVICE" 2>/dev/null)" || true
  want="$(cat "$secret_file")"
  if [ -n "$got" ] && [ "$got" = "$want" ]; then
    got=""; want=""; info "   SCAN-BACK OK — the printed '$label' QR decodes to exactly the share."; return 0
  fi
  got=""; want=""
  err "SCAN-BACK FAILED for '$label' — the printed QR did not decode to the share (or nothing was read)."
  return 1
}

# ---- a Shamir share is written BY HAND (ADR-0002 D12) ----------------------------
# The printer never receives a share: it keeps pages in memory, and a share is part of the way
# to the secret. It prints a BLANK form (share-form.py: label, numbered boxes, instructions — no
# secret); the operator copies the share into it from the screen; the screen and its scrollback
# are cleared; the operator types the share back from the paper, which must match exactly.
# Returns 1 if the copy could not be verified — the share must not be sealed then.
record_share() {
  # $3 (optional): a file in the RAM workdir that each copy typed back and MATCHED is appended to, one per line,
  # so a later step can prove the paper copies themselves (offline-keys.py verify-forms) without a second typing
  local label="$1" secret_file="$2" sink="${3:-}" share kind count form typed want
  share="$(cat "$secret_file")"
  if [[ "$share" =~ ^[a-z]+([[:space:]]+[a-z]+)+$ ]]; then
    kind=words; count="$(wc -w <<< "$share")"
  else
    kind=chars; count="${#share}"
  fi
  form="$WORK/form-$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '_').ps"
  python3 -Es "$HERE/share-form.py" --label "$label" --kind "$kind" --count "$count" \
    --threshold "$(K)" --total "$(N)" -o "$form" \
    || { err "could not build the blank form for '$label'"; return 1; }
  # EVERY prompt here reads /dev/tty, never stdin: step 3 calls this inside
  # `while read … done < shares.txt`, where stdin is the shares file — a prompt reading stdin would
  # swallow the next share. A scripted run has no controlling terminal: its prompts read /dev/null
  # (so they answer "no") and the share is not shown.
  local tty=/dev/tty
  if ! { : </dev/tty; } 2>/dev/null || ! [ -t 1 ]; then tty=/dev/null; fi
  local printed=0
  if [ -n "$PRINTER" ]; then
    run "lp -d '$PRINTER' '$form'" <"$tty" && { printed=1; info "blank form for '$label' sent to $PRINTER (it holds no secret)"; }
  else
    warn "no printer set — print the blank form yourself (no secret in it): lp -d <queue> $form"
  fi
  if [ "$tty" = /dev/null ]; then
    warn "no terminal: '$label' was NOT shown or verified for hand-copying (scripted run)."
    return 0
  fi
  # The share is copied onto its printed form; without one, stop this share.
  if [ "$printed" != 1 ]; then
    local a; read -r -p "   is the blank form for '$label' printed (another way)? [y/N] " a <"$tty"
    [ "$a" = y ] || [ "$a" = Y ] || { err "no blank form for '$label' — this share was not shown; print the form and run step 3 again."; return 1; }
  fi
  warn "Make sure nobody else can see this screen, and no camera points at it."
  local tries=0
  while :; do
    read -r -p "   press Enter to SHOW '$label' for copying onto its form… " _ </dev/tty
    clear
    b "$label — copy into the form, in order"
    if [ "$kind" = words ]; then
      local i=0 w; for w in $share; do i=$((i+1)); printf '   %2d %-12s' "$i" "$w"; [ $((i % 3)) -eq 0 ] && echo; done; echo
    else
      local i; for ((i=0; i<count; i+=4)); do [ $((i % 32)) -eq 0 ] && printf '\n   %3d ' "$((i+1))"; printf '%s ' "${share:i:4}"; done; echo
    fi
    echo
    read -r -p "   written it all down? press Enter to CLEAR the screen… " _ </dev/tty
    clear; printf '\033[3J'              # the screen AND the terminal's scrollback
    info "Now type '$label' back FROM YOUR PAPER (hidden), then Enter."
    read -r -s -p "   > " typed </dev/tty; echo
    if [ "$kind" = words ]; then
      want="$(tr -s '[:space:]' ' ' <<< "$share" | sed 's/^ //; s/ $//')"
      typed="$(tr '[:upper:]' '[:lower:]' <<< "$typed" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//')"
    else
      want="$share"; typed="$(tr -d '[:space:]' <<< "$typed")"
    fi
    if [ "$typed" = "$want" ]; then
      [ -z "$sink" ] || ( umask 077; printf '%s\n' "$typed" >> "$sink" )
      typed=""; want=""; info "   '$label': your copy MATCHES. Tick 'Checked' on the form."; return 0
    fi
    typed=""; want=""; tries=$((tries+1))
    err "your copy does NOT match what was shown — find the difference on the paper."
    [ "$tries" -ge 3 ] && { err "three mismatches: '$label' is NOT verified. Do not seal it; start this share again."; return 1; }
    info "The share will be shown again so you can correct the paper."
  done
}

# print a single labelled artifact (text words + a QR PNG of the same string).
# NOTE: since ADR-0002 D12 no step passes a Shamir share here; shares go through record_share.
# arg1 = human label, arg2 = path to a file holding the secret string (one line).
print_share() {
  local label="$1" secret_file="$2"
  # Declared and assigned separately: `local x="$(…)"` makes the exit status that of `local`,
  # which always succeeds, so a failing substitution would be invisible here (SC2155).
  local slug png txt
  slug="$(printf '%s' "$label" | tr ' /' '__')"
  png="$WORK/$slug.png"
  txt="$WORK/$slug.txt"
  # -l H = 30% Reed-Solomon error correction, the HIGHEST of qrencode's four levels. qrencode
  # DEFAULTS TO L (7%), which is the wrong trade for a backup meant to outlive its operator:
  # a crease through the symbol, a coffee ring, foxing, or flaked toner over ~8% of the modules
  # makes an L-level share unreadable, and this paper copy exists precisely for the day the
  # other media are gone. H survives roughly a third of the symbol being destroyed. A SLIP-39
  # share is a few hundred bytes, far inside even a mid-version H symbol, so the capacity cost
  # buys real damage tolerance and costs nothing we need.
  qrencode -o "$png" -r "$secret_file" -s 6 -m 4 -l H       # QR from the file (no echo)
  { printf '%s\n' "$label";
    printf 'Generated on the air-gapped vault qube. Store sealed. Tamper-evident.\n\n';
    printf 'TRANSCRIBE / VERIFY (canonical form):\n\n';
    cat "$secret_file"; printf '\n\n(QR on the following page encodes the exact same string.)\n';
  } > "$txt"
  info "rendered: $txt  +  $png"
  if [ -n "$PRINTER" ]; then
    if run "lp -d '$PRINTER' '$txt'" && run "lp -d '$PRINTER' '$png'"; then
      info "sent '$label' (text + QR) to $PRINTER — waiting for it to finish printing…"
    else
      # A failed `lp` here does NOT mean nothing spooled: the two jobs are queued in sequence, so
      # the plaintext words page (txt, spooled FIRST) can already be PENDING while the QR page
      # (png, e.g. never rendered because qrencode failed) is what fails the `&&`. We must still
      # drain the queue below before purging, or the pending plaintext page is deleted unprinted.
      warn "print skipped/failed for $label — checking the spool for any page that DID queue…"
    fi
    # WAIT for any page that DID spool to actually PRINT before purging. This MUST run on BOTH
    # branches above. `lp` returns as soon as a job is SPOOLED, not when the paper emerges — and an
    # idle USB laser is asleep/warming, so a queued job sits PENDING for a while. Purging (cancel -x
    # below) before it prints would silently drop the paper/QR backup while $WORK is shredded on
    # exit — including the case where only ONE of the two jobs spooled. Poll lpstat -o until THIS
    # queue has no outstanding jobs (every page has printed), and only THEN purge. Bounded so a
    # stuck/offline printer can't hang the ceremony forever: after enough empty polls we re-prompt
    # instead of purging blind. When nothing spooled at all the queue is already empty and we fall
    # straight through to the purge (a harmless no-op).
    local _polls=0 _maxpolls="${CEREMONY_PRINT_MAXPOLLS:-150}" _poll="${CEREMONY_PRINT_POLL:-2}" _q
    # Capture lpstat into a var and test emptiness — do NOT pipe into `grep -q`. Under the
    # `set -o pipefail` at the top of this file, `grep -q` closes the pipe on its first match
    # and SIGPIPEs lpstat, so `lpstat | grep -q .` exits NON-ZERO and this loop would fall
    # straight through — purging the spool before the pages print, the very bug we're fixing.
    while _q="$(lpstat -o "$PRINTER" 2>/dev/null)"; [ -n "$_q" ]; do
      sleep "$_poll"
      _polls=$((_polls+1))
      if [ "$_polls" -ge "$_maxpolls" ]; then
        warn "printer '$PRINTER' still has queued jobs — wake/clear it and CONFIRM the '$label'"
        warn "pages printed. NOT purging the spool (plaintext) until the queue drains."
        pause; _polls=0
      fi
    done
    info "print queue drained for '$label'"
    local _sb=0; scan_back_share "$label" "$secret_file" || _sb=$?
    if [ "$_sb" = 1 ]; then
      warn "the '$label' page is NOT proven readable: reprint it before it is sealed."
      pause
    fi
    # PURGE the job DATA files from the CUPS spool so the plaintext share doesn't linger on disk.
    # Safe here: the queue has drained (all pages printed), so this deletes only COMPLETED job
    # data, never a still-pending page. `cancel -a` alone only cancels ACTIVE (queued) jobs; once
    # `lp` has finished the job is COMPLETE and CUPS keeps its rendered document
    # (/var/spool/cups/d<jobid>-NNN) under PreserveJobFiles (~1 day). Use -x to actually DELETE
    # the completed job's data — otherwise the plaintext words + QR stay readable in the spool.
    cancel -x -a "$PRINTER" 2>/dev/null || true
  else
    warn "no printer set — print these two files yourself, then shred the qube"
  fi
}

# =============================================================================
# Ceremony steps
# =============================================================================

step_yubikey_ops() {
  b "YubiKey — hardware 'ops' age/SOPS identity (PIV / P-256)"
  info "Generates an age identity ON the YubiKey; the private key never leaves it,"
  local pin_policy="${CEREMONY_YUBI_PIN_POLICY:-once}"
  local touch_policy="${CEREMONY_YUBI_TOUCH_POLICY:-never}"
  case "$pin_policy" in once|always) ;; *) err "CEREMONY_YUBI_PIN_POLICY must be once or always"; return 1 ;; esac
  # Touch is NEVER (owner, 2026-09-29): a YubiKey in a KMS sits in a remote server where nobody can
  # touch it, so it is PIN-only; the KMS manifest validator refuses any other touch policy too.
  [ "$touch_policy" = never ] || { err "CEREMONY_YUBI_TOUCH_POLICY must be never: the YubiKey runs in a remote KMS, PIN-only (ADR-0002)"; return 1; }
  info "and unattended decrypts use PIN policy $pin_policy with touch policy $touch_policy."
  command -v age-plugin-yubikey >/dev/null || { err "age-plugin-yubikey missing"; return 1; }
  # Two things age-plugin-yubikey 0.5.0 does to a factory card, measured on YubiKey 5.7.4
  # (regalia doc/drills/2026-09-23-yubikey-multi-enrollment.md):
  #   - it REFUSES the firmware-5.7 default management key (AES192): "Custom unprotected non-TDES
  #     management keys are not supported". It needs a PIN-protected TDES key.
  #   - on the default PIN it forces a new PIN AND SETS THE PUK TO IT, merging two credentials the
  #     ceremony keeps apart (regalia#28). So the PIN and a distinct PUK are set here, first.
  # Only acted on when ykman reports a real card; a stub that prints no management-key line is left alone.
  local info rc serial letter y pinv pukv pin puk used
  # THE TOKEN, BY SERIAL, AND EVERY LATER COMMAND BOUND TO IT (--device / --serial): a token swapped
  # after this point makes the commands fail instead of changing a different card.
  serial="$(ykman info 2>/dev/null | sed -n 's/^Serial number: *//p' | head -1 | tr -d ' ')"
  [[ "$serial" =~ ^[0-9]{6,10}$ ]] || { err "cannot read this YubiKey's serial (ykman info): refusing, because every change must be bound to one identified token"; return 1; }
  info="$(ykman --device "$serial" piv info 2>/dev/null)" \
    || { err "YubiKey $serial does not answer (removed or swapped?): nothing was changed"; return 1; }
  # WHICH CREDENTIAL SET. Three YubiKeys, each with its own PIN/PUK/management key from step 0
  # (yubikey_<a|b|c>_*). The same token keeps its set within a run. A new token:
  #   - takes the next free set (A, B, C) when step 0 GENERATED the sets in this run, since then
  #     no earlier run can have used them;
  #   - otherwise (the sets were loaded from a file, possibly already used in an earlier run) the
  #     operator names the set, CEREMONY_YUBIKEY_SET or at the prompt, and confirms it has never
  #     been put on another token: the wizard cannot see earlier runs.
  # The serial -> set map is written into the tier-0 payload (yubikey_<set>_serial).
  letter="${YK_SET_OF[$serial]:-}"
  used=" ${YK_SET_OF[*]} "
  if [ -z "$letter" ] && [ -n "${state_step0_done:-}" ]; then
    if [ "${state_pins_generated_this_run:-0}" = 1 ]; then
      for y in $YUBIKEYS; do case "$used" in *" $y "*) ;; *) letter="$y"; break;; esac; done
      [ -n "$letter" ] || { err "every YubiKey credential set (${YUBIKEYS// /, }) is already used this run: this is a fourth token"; return 1; }
    else
      letter="${CEREMONY_YUBIKEY_SET:-}"
      if [ -z "$letter" ]; then
        { : </dev/tty; } 2>/dev/null || { err "the credential sets were loaded from a file: name this token's set with CEREMONY_YUBIKEY_SET (a, b or c)"; return 1; }
        read -r -p "   which credential set does YubiKey $serial take (${YUBIKEYS// /, }), one NEVER put on another token? " letter </dev/tty
      fi
      letter="$(tr 'A-Z' 'a-z' <<< "$letter")"
      case " $YUBIKEYS " in *" $letter "*) ;; *) err "'$letter' is not one of the sets ${YUBIKEYS// /, }"; return 1;; esac
      case "$used" in *" $letter "*) err "set ${letter^^} is already on another token in this run"; return 1;; esac
      ask "confirm set ${letter^^} has never been put on any other YubiKey, in this run or an earlier one?" || { err "set not confirmed"; return 1; }
    fi
    YK_SET_OF[$serial]="$letter"
  fi
  pin=""; puk=""
  if [ -n "$letter" ]; then
    info "This token (serial $serial) is YubiKey ${letter^^}: write that on its label and on the PIN card row."
    pinv="yubikey_${letter}_piv_pin"; pukv="yubikey_${letter}_piv_puk"
    pin="${!pinv:-}"; puk="${!pukv:-}"
  else
    pinv="yubikey_<set>_piv_pin"; pukv="yubikey_<set>_piv_puk"   # names for messages only (no step 0)
  fi
  # The card's PIN and PUK are set to the values step 0 loaded for ESCROW (pins.env →
  # yubikey_<set>_piv_pin / _piv_puk → the tier-0 payload), never to values typed at a prompt:
  # otherwise the payload can hold a PIN this card does not answer to, discovered on recovery day.
  # The commands are shown redacted and run directly, because run() would print the PIN.
  if grep -q "Using default PIN" <<< "$info" || grep -q "Using default PUK" <<< "$info"; then
    if [ -z "$pin" ] || [ -z "$puk" ]; then
      err "This YubiKey still has a factory PIN or PUK, and step 0 has not loaded $pinv and"
      err "$pukv. Run step 0 first: the values set on the card must be the ones escrowed."
      return 1
    fi
    [ "$pin" != "$puk" ] || { err "$pinv and $pukv are equal; the ceremony keeps them apart"; return 1; }
    if grep -q "Using default PIN" <<< "$info"; then
      # Each token has its own set (regalia#17: distinct PINs per token), so a second or third
      # factory token in the same run gets set B or C, never set A again.
      show "ykman piv access change-pin -P <factory PIN> -n <$pinv from step 0>"
      ask "set the card's PIN to the escrowed value?" || { err "the factory PIN was kept, so age-plugin-yubikey would replace it with an unescrowed one"; return 1; }
      ykman --device "$serial" piv access change-pin -P 123456 -n "$pin" >/dev/null || { err "PIN change failed"; return 1; }
    fi
    if grep -q "Using default PUK" <<< "$info"; then
      show "ykman piv access change-puk -p <factory PUK> -n <$pukv from step 0>"
      ask "set the card's PUK to the escrowed value?" || { err "the factory PUK was kept"; return 1; }
      ykman --device "$serial" piv access change-puk -p 12345678 -n "$puk" >/dev/null || { err "PUK change failed"; return 1; }
    fi
  fi
  # PIN-BINDING PROOF, as for the HSM in step_payload: present the escrowed PIN to the card now,
  # while both are known. Changing the PIN to itself verifies it; a wrong value costs one try here
  # instead of one on recovery day.
  if [ -n "$pin" ] && grep -q "Management key algorithm" <<< "$info"; then
    ykman --device "$serial" piv access change-pin -P "$pin" -n "$pin" >/dev/null 2>&1 \
      || { err "PIN BINDING FAILED: the escrowed $pinv does not open this YubiKey"; return 1; }
    info "   PIN BINDING PROVEN — the escrowed $pinv opens YubiKey ${letter^^}."
  else
    warn "$pinv not loaded (step 0), or no real card: the PIN-binding proof was SKIPPED, not passed."
  fi
  pin=""; puk=""
  if grep -q "Management key algorithm" <<< "$info" && ! grep -q "protected by PIN" <<< "$info"; then
    warn "age-plugin-yubikey needs a PIN-protected TDES management key; this card's is not. It becomes a"
    warn "random key stored on the card behind the PIN, so the escrowed PIN also recovers it."
    run "ykman --device $serial piv access change-management-key -a TDES --protect"; rc=$?
    [ "$rc" = 0 ] || { err "the management key was not changed, so age-plugin-yubikey would refuse this card"; return 1; }
  fi
  # A declined step (100) is the operator's choice; a FAILED generation is not a success.
  run "age-plugin-yubikey --generate --serial $serial --pin-policy $pin_policy --touch-policy $touch_policy"; rc=$?
  [ "$rc" = 100 ] && return 0
  [ "$rc" = 0 ] || { err "age-plugin-yubikey --generate failed (exit $rc): no identity was created"; return 1; }
  warn "Copy the printed  age1yubikey1…  recipient into every repo's .sops.yaml as the"
  warn "ops recipient, then on a NETWORKED admin box run:"
  show "git ls-files '*.sops.*' | grep -vE '(^|/)\\.sops\\.yaml\$' | while read -r f; do sops updatekeys -y \"\$f\"; done"
  warn "Keep the old laptop keys.txt recipient until you've proven a decrypt with the YubiKey (PIN only), and"
  warn "register a SECOND YubiKey the same way before retiring it (loss resilience)."
}

# ---- custody manifest (regalia#28) --------------------------------------------
# OPTIONAL, AND INERT WHEN ABSENT. With CEREMONY_MANIFEST unset every function below returns at its
# first line and the menu is the one it always was. With it set, the ceremony is driven by the
# manifest at both ends:
#
#   start  `ceremony-manifest.py plan` — refuse, BEFORE any key exists, a manifest asking for
#          something this ceremony cannot honour, and print every planned provisioning step;
#   m)     generate each planned YubiKey PIV key with the policies the MANIFEST names (never typed
#          here), capture the device's own report of it as evidence, and prove the key signs with the
#          PIN (operation-proof.sh; Nitrokeys run the same script at the rack after commission-card.sh);
#   end    `ceremony-manifest.py record` — fill the bindings from the evidence and advance them to
#          qualified, or refuse by name and write nothing.
#
#   CEREMONY_MANIFEST               the custody manifest (regalia-kms format) — enables all of this
#   CEREMONY_MANIFEST_EVIDENCE_DIR  REQUIRED with it: where evidence is kept. On persistent storage,
#                                   NOT the RAM workdir, which is shredded on exit — the evidence is
#                                   public (serials, public-key digests, ykman reports) and it is the
#                                   record of the ceremony. commission-card.sh transcripts and the
#                                   Nitrokeys' operation-proof.sh records go here too.
#   CEREMONY_MANIFEST_OUT           where record writes (default: <evidence dir>/custody-manifest.qualified.json);
#                                   the input manifest is never rewritten by the wizard
#   CEREMONY_MANIFEST_SITE          restrict plan/record to one site
#   CEREMONY_MANIFEST_BACKEND       restrict plan/record to one backend, e.g. yubikey-piv when the
#                                   Nitrokeys are commissioned later at the rack
CEREMONY_MANIFEST="${CEREMONY_MANIFEST:-}"
manifest_tool(){ python3 -Es "$HERE/ceremony-manifest.py" "$@"; }
manifest_scope() {
  MANIFEST_SCOPE=()
  [ -n "${CEREMONY_MANIFEST_SITE:-}" ] && MANIFEST_SCOPE+=(--site "$CEREMONY_MANIFEST_SITE")
  [ -n "${CEREMONY_MANIFEST_BACKEND:-}" ] && MANIFEST_SCOPE+=(--backend "$CEREMONY_MANIFEST_BACKEND")
  return 0
}
manifest_out(){ printf '%s' "${CEREMONY_MANIFEST_OUT:-$CEREMONY_MANIFEST_EVIDENCE_DIR/custody-manifest.qualified.json}"; }

manifest_plan() {
  [ -n "$CEREMONY_MANIFEST" ] || return 0
  b "Custody manifest — plan (regalia#28)"
  # Both preconditions are checked HERE, at the start, and not when record runs at the end: a
  # ceremony that learns only after generating keys that it has nowhere to put the proof of them has
  # already produced keys without a record.
  [ -r "$CEREMONY_MANIFEST" ] || { err "CEREMONY_MANIFEST=$CEREMONY_MANIFEST is not readable"; return 1; }
  if [ -z "${CEREMONY_MANIFEST_EVIDENCE_DIR:-}" ]; then
    err "CEREMONY_MANIFEST is set but CEREMONY_MANIFEST_EVIDENCE_DIR is not — refusing to generate keys"
    err "with nowhere to keep the evidence that proves them. Point it at persistent storage, not /dev/shm."
    return 1
  fi
  mkdir -p "$CEREMONY_MANIFEST_EVIDENCE_DIR" || { err "cannot create $CEREMONY_MANIFEST_EVIDENCE_DIR"; return 1; }
  manifest_scope
  if ! manifest_tool plan "$CEREMONY_MANIFEST" "${MANIFEST_SCOPE[@]}"; then
    err "the manifest asks for something this ceremony cannot honour (reason above) — refusing"
    err "before any key is generated. Fix the manifest, not the ceremony."
    return 1
  fi
  info "evidence for these steps goes to $CEREMONY_MANIFEST_EVIDENCE_DIR; record runs when you quit."
}

step_manifest_yubikey() {
  b "Manifest — generate a planned YubiKey PIV key and capture its evidence"
  info "The slot, algorithm, PIN policy and touch policy come from the manifest; you choose only"
  info "WHICH token this is. The key is GENERATED ON THE TOKEN and never imported (ADR-0002 D5)."
  info "Each key is then proven with the token's PIN (a signature, or a decrypt round trip for a KEK) —"
  info "you are asked for the PIN once per key."
  local device serial steps slot alg pin touch path proof ev op
  read -r -p "   manifest device_id of the token in the reader > " device || return 1
  # The id becomes part of evidence FILE NAMES below (and an rm), so it must be one safe path
  # component: a manifest id of "../x" would otherwise reach outside the evidence directory.
  if ! [[ "$device" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || [[ "$device" == *..* ]]; then
    err "manifest device_id must be one path component of letters, digits, '.', '_' or '-'"; return 1
  fi
  read -r -p "   its serial (ykman list --serials) > " serial || return 1
  case "$serial" in ''|*[!0-9]*) err "a YubiKey serial is digits only"; return 1 ;; esac
  steps="$(manifest_tool piv-steps "$CEREMONY_MANIFEST" --device-id "$device" \
            ${CEREMONY_MANIFEST_SITE:+--site "$CEREMONY_MANIFEST_SITE"})" || { err "nothing to do for $device (reason above)"; return 1; }
  # The step list is read on fd 9, NOT stdin: operation-proof.sh below asks for the PIN on stdin, and
  # inside a `while … done <<< "$steps"` loop stdin IS the step list — the PIN prompt would read the
  # next step's line (or EOF) instead of the operator's keyboard.
  # VALIDATE THE WHOLE STEP LIST BEFORE GENERATING ANYTHING. `piv keys generate` REPLACES whatever is
  # in the slot and cannot be undone, so a step that could never be proven must be refused before the
  # first key on this token is touched — not after it, and not after an earlier slot in the same list
  # was already regenerated (review of regalia-ceremony#39).
  while IFS=$'\t' read -r -u 9 slot alg pin touch path proof; do
    [ -n "$slot" ] || continue
    case "$proof" in sign|decrypt|key-agreement) ;;
      *) err "piv-steps named no proof operation for $path — nothing was generated on $serial"; return 1;; esac
  done 9<<< "$steps"
  while IFS=$'\t' read -r -u 9 slot alg pin touch path proof; do
    [ -n "$slot" ] || continue
    info "$path: slot $slot $alg pin=$pin touch=$touch on $device (serial $serial)"
    # Evidence from an EARLIER generation of this slot describes a key about to be replaced, so it is
    # removed in the SAME confirmed action as the generation: declining keeps both the old key and its
    # evidence, a failed removal generates nothing, and a failed generation leaves no stale proof.
    run "rm -f '$CEREMONY_MANIFEST_EVIDENCE_DIR/yubikey-$device-$slot.json' '$CEREMONY_MANIFEST_EVIDENCE_DIR/opproof-yubikey-$device-$slot.json' && ykman --device '$serial' piv keys generate --algorithm '$alg' --pin-policy '$pin' --touch-policy '$touch' '$slot' '$WORK/yk-$serial-$slot.pem'" \
      || { warn "not generated — no evidence captured for $path"; continue; }
    # Everything below is READ from the token, after generation: its report (info, keys info, the key)
    # AND Yubico's attestation of that key. `record` believes the report only where the attestation,
    # signed by a genuine YubiKey, says the same (serial, policies, the key itself).
    ykman --device "$serial" info > "$WORK/yk-$serial.info" \
      && ykman --device "$serial" piv keys info "$slot" > "$WORK/yk-$serial-$slot.keys" \
      && ykman --device "$serial" piv keys export "$slot" --format DER "$WORK/yk-$serial-$slot.der" \
      || { err "could not read the key back from $serial slot $slot — no evidence for $path"; return 1; }
    # A YubiKey attests ONLY keys generated on it. A refusal here is the device itself saying this key
    # was imported, which is stronger than its Origin line: it comes from the f9 key, not from a report.
    ykman --device "$serial" piv keys attest "$slot" "$WORK/yk-$serial-$slot.att.pem" \
      && ykman --device "$serial" piv certificates export f9 "$WORK/yk-$serial.f9.pem" \
      || { err "$serial would not attest slot $slot: a YubiKey attests only keys generated on it, so this key"; \
           err "was not (ADR-0002 D5) — $path is NOT provisioned as planned"; return 1; }
    ev="$CEREMONY_MANIFEST_EVIDENCE_DIR/yubikey-$device-$slot.json"
    manifest_tool yubikey-evidence --device-id "$device" --slot "$slot" --info "$WORK/yk-$serial.info" \
      --keys-info "$WORK/yk-$serial-$slot.keys" --public-key "$WORK/yk-$serial-$slot.der" \
      --attestation "$WORK/yk-$serial-$slot.att.pem" --f9 "$WORK/yk-$serial.f9.pem" --out "$ev" \
      || { err "the token's own report was refused (reason above) — $path is NOT provisioned as planned"; return 1; }
    # THE OPERATION PROOF (regalia#28 criterion 3), while the token is still in the reader. Everything
    # above is the token's REPORT of the key; this is the key WORKING, with the PIN the operator types
    # (into operation-proof.sh, echo off — the wizard never sees it). $proof is the operation the
    # manifest's proof class needs, from piv-steps: `sign` for a signing key (a signature record
    # re-verifies), `decrypt` for an RSA KEK (a live RSA-OAEP round trip, attested now and NOT
    # re-verifiable later — the ceiling for a decrypt key). record refuses the binding without it.
    # Not behind run(): typing the PIN is the operator's consent, and a skipped proof is not a choice
    # this step offers — it only leaves the binding unqualifiable.
    op="$CEREMONY_MANIFEST_EVIDENCE_DIR/opproof-yubikey-$device-$slot.json"
    show "operation-proof.sh --operation '$proof' --backend yubikey-piv --serial '$serial' --object-id '$slot' --device-id '$device' --out '$op'"
    "$HERE/operation-proof.sh" --operation "$proof" --backend yubikey-piv --serial "$serial" --object-id "$slot" \
        --device-id "$device" --out "$op" \
      || { err "no operation proof for $path (reason above) — record will refuse it. Re-run the command shown"; \
           err "once the cause is fixed — if it was a wrong PIN, that attempt already spent one of the token's retries."; return 1; }
  done 9<<< "$steps"
}

manifest_record() {
  [ -n "$CEREMONY_MANIFEST" ] || return 0
  b "Custody manifest — record (regalia#28)"
  local out f evidence=()
  out="$(manifest_out)"
  for f in "$CEREMONY_MANIFEST_EVIDENCE_DIR"/*.json "$CEREMONY_MANIFEST_EVIDENCE_DIR"/*.txt; do
    [ -f "$f" ] || continue
    [ "$(realpath "$f")" = "$(realpath -m "$out")" ] && continue
    evidence+=("$f")
  done
  if [ "${#evidence[@]}" -eq 0 ]; then
    err "no evidence in $CEREMONY_MANIFEST_EVIDENCE_DIR — nothing planned was proven; the manifest is unchanged"
    return 1
  fi
  manifest_scope
  if ! manifest_tool record "$CEREMONY_MANIFEST" --evidence "${evidence[@]}" "${MANIFEST_SCOPE[@]}" --out "$out"; then
    err "record REFUSED (reason above) — nothing was written. The evidence is kept in"
    err "$CEREMONY_MANIFEST_EVIDENCE_DIR; resolve the named binding and re-run ceremony-manifest.py record."
    return 1
  fi
  info "qualified manifest: $out — review it, then commit it to regalia-kms."
}

# ---- HSM initialisation: hardened (ADR-0002 D15) -----------------------------------------------------
# `sc-hsm-tool --initialize` leaves RESET RETRY COUNTER on: the SO-PIN alone then sets a new user PIN
# and uses every key, and the card records nothing (measured on a Nitrokey, DENK0404144, 2026-09-29,
# regalia#11). A real card is therefore initialised with hsm-init-hardened.sh --rrc off (the same
# command is refused, 6D00) and --retries 10 (a 10-digit PIN with a 10-try counter, PLAN.md 1.3),
# with the PINs step 0 generated, passed in its environment and never on argv. The card must identify
# itself as a Nitrokey (EF 2F02 carries DENK…): a Pico never holds a real key, and an unidentified
# card is not erased. Under the emulator (CEREMONY_SIMULATE=1, stubbed tools) there is no applet to
# send the raw APDUs to, so the modelled sc-hsm-tool --initialize runs instead, as documented in
# qubes/emulator/bin/sc-hsm-tool; hsm-init-hardened.sh has its own byte-exact test.
#   init_hsm <what> <reader index or ""> <user-PIN var> <SO-PIN var> [emulator env prefix] [default reader]
# Under the emulator the command is exactly the one this step always ran (no --reader when none given).
HSM_INIT_RETRIES=10
init_hsm() {
  local what="$1" reader="$2" upin="${!3:-}" sopin="${!4:-}" envp="${5:-}" dflt="${6:-}" chr serial rc
  if [ "${CEREMONY_SIMULATE:-}" = 1 ]; then
    local cmd="sc-hsm-tool${reader:+ --reader $reader} --initialize --dkek-shares 1 --label 'akash-funding'"
    run "${envp:+$envp }$cmd"; return
  fi
  reader="${reader:-$dflt}"
  if [ "${state_step0_done:-0}" != 1 ] || [ -z "$upin" ] || [ -z "$sopin" ]; then
    err "$what is initialised with the PINs step 0 generated: run step 0 first."; return 1
  fi
  [[ "$reader" =~ ^[0-9]+$ ]] || { err "no PC/SC reader index for $what (got '$reader'): refusing to guess which card to erase."; return 1; }
  chr="$(bash "$HERE/hsm-devaut-read.sh" --reader "$reader" 2>/dev/null | sed -n 's/^DEVAUT_CHR=//p' | head -1)"
  serial="$(grep -oE 'DENK[0-9]{7}' <<< "$chr" | head -1)"
  if [ -z "$serial" ]; then
    err "reader $reader does not identify as a Nitrokey HSM (EF 2F02: '${chr:-unreadable}')."
    err "Refusing to erase it: an unidentified card, or a Pico (which never holds a real key)."; return 1
  fi
  info "$what: reader $reader holds $serial."
  show "HSM_SO_PIN=<from step 0> HSM_USER_PIN=<from step 0> hsm-init-hardened.sh --reader $reader --expect-serial $serial --rrc off --retries $HSM_INIT_RETRIES --dkek-shares 1 --label akash-funding"
  ask "ERASE $serial and initialise it (PIN reset by SO-PIN disabled, $HSM_INIT_RETRIES tries)?" || { warn "skipped"; return 100; }
  HSM_SO_PIN="$sopin" HSM_USER_PIN="$upin" bash "$HERE/hsm-init-hardened.sh" --reader "$reader" --expect-serial "$serial" \
    --rrc off --retries "$HSM_INIT_RETRIES" --dkek-shares 1 --label akash-funding; rc=$?
  upin=""; sopin=""
  return $rc
}

# ---- Per-device KMS DKEKs (owner ruling (e)/D3) ----------------------------------------
# A separate entry point so a KMS DKEK session never opens the funding or PIN workflow.
step_kms_dkek() (
  local step="${1:-}" scheme=() preflight=()
  case "$step" in
    ""|-h|--help)
      python3 -Es "$HERE/kms-dkek.py" --help
      return
      ;;
    mint)
      check_scheme || return 1
      scheme=(--threshold "$(K)" --shares "$(N)")
      ;;
    backup|restore|reconcile|fingerprint|verify-registry) ;;
    *) err "choose a kms-dkek step using --help"; return 1;;
  esac
  if [ "${2:-}" != --help ] && [ "${2:-}" != -h ] && [ "${CEREMONY_SIMULATE:-}" != 1 ]; then
    unset CEREMONY_ALLOW_NONTMPFS CEREMONY_ALLOW_SWAP
    guard_no_stubs
    preflight=(--preflight)
  fi
  shift
  python3 -Es "$HERE/kms-dkek.py" "${preflight[@]}" "$step" "$@" "${scheme[@]}"
)

step_hsm_funding() {
  b "Nitrokey HSM 2 — cold funding wallet (secp256k1, DKEK threshold backup)"
  # ── UNSUPPORTED PATH — OFF BY DEFAULT ───────────────────────────────────────────────────
  # This generates the funding key INSIDE the HSM, non-exportable. That conflicts with the
  # custody principle this ceremony now follows: every secret must be reconstructible from the
  # 4-of-6 Shamir shares alone, with no dependency on any hardware or vendor. A born-in-HSM key
  # is recoverable ONLY via its DKEK-wrapped blob restored onto a COMPATIBLE SmartCard-HSM. If
  # SmartCard-HSMs stop being available — vendor exit, an import ban, a firmware line ending —
  # four correct shares reconstruct nothing.
  #
  # IMPORT IS NOT AVAILABLE — verified, do not go looking for it. The obvious alternative would
  # be to derive the key from the seed and import it, keeping the seed authoritative while the
  # HSM protects the key in operation. OpenSC cannot do that:
  #   * sc-hsm-tool has NO import flag at all — its only key-movement options are --wrap-key and
  #     --unwrap-key (run `sc-hsm-tool` with no args to see the full option list).
  #   * pkcs15init's sc_hsm_store_key() is a stub returning SC_ERROR_NOT_SUPPORTED
  #     (OpenSC 0.27.1 src/pkcs15init/pkcs15-sc-hsm.c:122-127), so `pkcs11-tool --write-object
  #     --type privkey` fails against this card.
  #   * --unwrap-key only consumes a blob whose inner format the CARD FIRMWARE defines; OpenSC
  #     passes it through opaquely (card-sc-hsm.c SC_CARDCTL_SC_HSM_UNWRAP_KEY), so a blob
  #     cannot be constructed offline from a seed-derived key with open tooling.
  # The CARD ITSELF, however, DOES accept an imported key — Nitrokey documents it: "You can
  # import existing keys onto the Nitrokey HSM … by converting keys from a PKCS#12 container to
  # a suitable, importable format." That format is the DKEK-wrapped blob --unwrap-key consumes;
  # what OpenSC lacks is the ability to BUILD one, not the ability to send it. CardContact's
  # Smart Card Shell (OpenSCDP) is the documented tool that does the conversion.
  #
  # UNVERIFIED, AND IT MATTERS: nobody here has yet confirmed that path works for secp256k1, nor
  # what it costs (Smart Card Shell is Java — a new dependency on the air-gapped vault image).
  # If it DOES work, the supported design becomes: mint the seed, split it 4-of-6, derive the
  # key, import it — the HSM protects the key in operation while the seed stays authoritative,
  # and losing every device costs an import rather than the funds. Until someone proves that on
  # real hardware, this gate stays shut, because a born-in-HSM key is NOT reconstructible from
  # the shares and that is the one property the custody model will not trade away.
  #
  # Kept, not deleted: two suites exercise this code and it remains correct for anyone who
  # deliberately wants never-in-plaintext signing and accepts that the ONLY recovery is a DKEK
  # blob plus a compatible SmartCard-HSM.
  if [ "${CEREMONY_ALLOW_BORN_IN_HSM:-0}" != 1 ]; then
    err "born-in-HSM key generation is UNSUPPORTED under the current custody model."
    err "A key generated in the HSM is NOT reconstructible from the $(K)-of-$(N) Shamir shares — its"
    err "only backup is the DKEK blob, which needs a compatible SmartCard-HSM to restore onto."
    err "Use step 3 option (c): mint the seed from mixed entropy and split it $(K)-of-$(N)."
    err "NOTE: OpenSC cannot IMPORT a key into this card (sc_hsm_store_key returns"
    err "SC_ERROR_NOT_SUPPORTED; there is no import flag). The CARD does accept an imported key"
    err "as a DKEK-wrapped blob — Nitrokey documents converting a PKCS#12 key to that format —"
    err "but building the blob needs CardContact's Smart Card Shell, and nobody has yet proven"
    err "that path for secp256k1. Prove it and the seed-derived key can live in the HSM."
    err "To run this path anyway (you accept a hardware-dependent recovery): re-run with"
    err "CEREMONY_ALLOW_BORN_IN_HSM=1"
    return 1
  fi
  warn "RUNNING THE UNSUPPORTED born-in-HSM PATH (CEREMONY_ALLOW_BORN_IN_HSM=1)."
  warn "The key produced here is recoverable ONLY from its DKEK backup onto a compatible"
  warn "SmartCard-HSM — NOT from the $(K)-of-$(N) Shamir shares."
  warn "OPTION B (chosen): the funding seed's recovery is its Shamir/metal/DVD backup"
  warn "(step 3 option c), NOT this HSM. This step is the OPTIONAL hardware-signer path"
  warn "(born-in-HSM + DKEK). Losing/breaking the HSM is survivable from the seed backup."
  warn "Skip this step unless you specifically want never-in-plaintext HSM signing — and if"
  warn "you do, keep a spare SmartCard-HSM — a DKEK restore needs a compatible device, and this"
  warn "key has no other recovery. (Under the SUPPORTED seed-authoritative model no spare is"
  warn "needed for recovery at all: 4 shares rebuild the seed and new hardware can be bought"
  warn "whenever it arrives. Spares there are convenience, not custody.)"
  command -v sc-hsm-tool >/dev/null || { err "sc-hsm-tool (OpenSC) missing"; return 1; }
  command -v pkcs11-tool >/dev/null || { err "pkcs11-tool (OpenSC) missing"; return 1; }
  # Each step below is a PREREQUISITE for the next: the funding key is born non-exportable
  # INSIDE the HSM, so its ONLY recoverable backup is the DKEK-wrapped blob (step 5). If the
  # DKEK share / init / import is skipped or fails, we MUST abort BEFORE generating the key —
  # otherwise we'd create a key on the device that can never be backed up (wrap would fail,
  # but the key would already exist). `run` returns non-zero on failure and 100 on a skip,
  # so check every prerequisite and stop the whole sequence on the first one that didn't run.
  # THE 4-of-6 BELOW IS AN OPTION-A REQUIREMENT ONLY. It exists because a born-in-HSM key is
  # non-exportable, so its DKEK-wrapped blob is the ONLY backup and the DKEK password therefore
  # carries the same weight as a seed.
  #
  # Under OPTION B — the chosen, seed-authoritative model — none of that holds. The key is
  # imported FROM the seed, the seed is already 4-of-6 on metal, and the DKEK is nothing but a
  # transport wrapper for unwrapKey. PROVEN ON HARDWARE 2026-07-31: a card was wiped, given a
  # completely unrelated DKEK (kcv A18E58706FDF611C), re-imported from the same seed, and produced
  # the SAME address. Losing a DKEK under Option B costs nothing — re-initialise and re-import.
  # See emulator/tests/test-day2-replaceability.sh.
  #
  # So on Option B: do NOT escrow these shares and do NOT archive dkek.pbe. You would be taking
  # custody of key-equivalent material — PIN + DKEK exports every key on the token, see
  # doc/HSM-THREAT-MODEL.md — in exchange for nothing.
  check_scheme || return 1
  info "1) Create a DKEK share whose password is split $(K)-of-$(N) (OPTION A ONLY — see above):"
  # Teed into the RAM-only workdir (umask 077) because step 2 feeds the shares straight back into
  # the import (#464). The capture holds all six shares, so it never leaves $WORK: the M-DISC
  # stage copies an allowlist and refuses any *share*.txt, and the workdir is shredded on exit.
  # A key check value from an earlier attempt names THAT attempt's DKEK: gone before a new one exists, and
  # written again only after this one's import (coderabbitai on #112).
  rm -f "$WORK/dkek.kcv"
  run_tee "$WORK/dkek-shares.txt" "sc-hsm-tool --create-dkek-share '$WORK/dkek.pbe' --pwd-shares-threshold $(K) --pwd-shares-total $(N)" \
    || { rm -f "$WORK/dkek-shares.txt"; \
         err "DKEK share creation was skipped or failed — aborting the HSM step."; \
         err "A born-in-HSM funding key has NO recoverable backup without a DKEK."; return 1; }
  if [ "$(grep -cE 'Share ID *: *[0-9]+' "$WORK/dkek-shares.txt" 2>/dev/null)" != "$(N)" ]; then
    err "the $(N) DKEK password shares were not captured, so step 2 cannot test them. Nothing is on"
    err "the card yet. Do not hand out these shares; re-run this step."
    rm -f "$WORK/dkek.pbe" "$WORK/dkek-shares.txt"
    return 1
  fi
  warn "OPTION A: record each password share with a custodian; dkek.pbe is password-protected,"
  warn "so copy it to the archive disc freely."
  warn "OPTION B: do NEITHER. Destroy dkek.pbe with the rest of the ceremony scratch — the seed"
  warn "is the backup, and a DKEK that no longer exists can never end up beside a PIN."
  info "2) Initialise the HSM with one DKEK share and import it (DESTROYS existing keys):"
  # GUARD: --initialize WIPES the device. If a funding key already lives on this HSM (e.g. you
  # re-selected this step from the menu), re-initialising would DESTROY a non-exportable key
  # that has no plaintext copy. assert_hsm_blank probes for the public-key object (listable
  # without a PIN) and fails CLOSED on an unreadable card — see its definition above.
  assert_expected_device "the funding HSM" || return 1
  assert_hsm_blank "this device" "pkcs11-tool" || return 1
  init_hsm "the funding HSM (A)" "${HSM_READER:-}" hsm_a_user_pin hsm_a_so_pin "" 0 \
    || { err "HSM initialisation was skipped or failed — aborting before key generation."; \
         err "No DKEK domain means the funding key would have no recoverable backup."; return 1; }
  # THE SHARE ROUND TRIP (#464). Import through the share path, exactly as a recovery does:
  # shares 1-4 from the capture, fed to --pwd-shares-total 4. Without that flag OpenSC asks for a
  # typed password instead, and the generated password is never shown to anyone.
  #
  # This import is also the ceremony-day test of the shares. OpenSC 0.27.1 rebuilds the password
  # as BN_bn2bin(secret), which drops a leading zero byte, so 1 share file in 128 can never be
  # opened from its own correct shares (#460). Found at a recovery, that is the DKEK lost. Found
  # here, it is a re-mint, and no key has been generated yet.
  #
  # There is no creation-time KCV to hold this against: --create-dkek-share prints none, and the
  # only way to get one would be --print-dkek-share, which puts the raw share on the screen. So
  # the REFUSAL is the gate. The KCV check that remains is step 6's card A against card B, and a
  # Pico reports an all-zero KCV that kcv_of rejects, so on a Pico bench the refusal is the only
  # half of this round trip that can be proven.
  #
  # Tee this import too: its key check value identifies the DKEK domain for step 6.
  local import_rc=0
  run_tee "$WORK/kcv-a.log" "feed_dkek_shares '$WORK/dkek-shares.txt' $(seq -s ' ' 1 "$(K)") | sc-hsm-tool --import-dkek-share '$WORK/dkek.pbe' --pwd-shares-total $(K)" \
    || import_rc=$?
  if [ "$import_rc" = 100 ]; then
    err "DKEK import was skipped — aborting before key generation."
    err "Generating the funding key now would leave it with NO recoverable DKEK backup."
    return 1
  elif [ "$import_rc" != 0 ]; then
    err "DKEK SHARE ROUND TRIP FAILED — dkek.pbe did not import from its own shares 1-4."
    err "If the output above says 'Error decrypting DKEK share', this share file cannot be opened"
    err "from its correct shares, today or at any recovery: OpenSC drops a leading zero byte from"
    err "the rebuilt password, which happens to 1 share file in 128 (#460)."
    err "No key has been generated. RE-MINT NOW, before anyone leaves the room:"
    err "  * every custodian destroys the share they just wrote down — it opens nothing;"
    err "  * re-run this step from 1): a new share file, $(N) new shares, the card re-initialised."
    rm -f "$WORK/dkek.pbe" "$WORK/dkek-shares.txt"
    return 1
  fi
  # The domain's key check value, kept as dkek.kcv: public, burned with the disc and committed beside
  # breakglass.recipient. It is the identity of this ceremony's DKEK domain (the funding HSM's, and
  # step 9's import), which the token ceremony (regalia-ceremony#111) proves its own three domains are
  # not. A card that reports no value (a Pico: all zeros, which kcv_of rejects) leaves no file, and the
  # real archive step then refuses the disc.
  rm -f "$WORK/dkek.kcv"
  local domain_kcv; domain_kcv="$(kcv_of "$WORK/kcv-a.log" || true)"
  if [ -n "$domain_kcv" ]; then
    printf '%s\n' "$domain_kcv" > "$WORK/dkek.kcv"
    info "   DKEK key check value of this ceremony's domain: $domain_kcv (kept as dkek.kcv, public)"
  else
    warn "the card reported no DKEK key check value: dkek.kcv is not written, and a real ceremony's archive step refuses the disc"
  fi
  info "3) Generate the funding key ON the device (non-exportable), secp256k1:"
  run "pkcs11-tool --login --keypairgen --key-type EC:secp256k1 --label akash-funding --id 01" \
    || { err "funding key generation was skipped or failed — aborting the HSM step."; return 1; }
  info "4) Export the PUBLIC key (safe) and derive the akash funding address:"
  run "pkcs11-tool --read-object --type pubkey --id 01 -o '$WORK/funding-pub.der'" \
    || { err "public-key export was skipped or failed — cannot prove key control; aborting."; return 1; }
  if [ ! -s "$WORK/funding-pub.der" ]; then
    err "no public key exported — cannot derive or prove the funding address; aborting."; return 1
  fi
  # PROOF OF CONTROL — do NOT trust the exported pubkey on its own. An exported public key is
  # NOT evidence the device holds the matching PRIVATE key: a faulty keygen, the WRONG --id
  # object, or hostile firmware can hand back a pubkey whose private key the HSM does not have.
  # Deriving + funding that address loses the money forever (unspendable). So sign a FRESH
  # random digest on the HSM with the funding key and verify it against the EXPORTED pubkey.
  # Only the holder of the matching private key can produce a signature that verifies.
  info "   proving the HSM controls the matching private key (sign a random digest, then verify)…"
  head -c 32 /dev/urandom > "$WORK/kat.digest" && chmod 600 "$WORK/kat.digest"
  local proven=0
  if run "pkcs11-tool --login --sign --id 01 -m ECDSA -i '$WORK/kat.digest' -o '$WORK/kat.sig'" \
     && [ -s "$WORK/kat.sig" ] \
     && python3 -Es "$HERE/verify-hsm-control.py" --der "$WORK/funding-pub.der" \
          --digest "$WORK/kat.digest" --sig "$WORK/kat.sig" >/dev/null 2>&1; then
    proven=1
  fi
  rm -f "$WORK/kat.digest" "$WORK/kat.sig" 2>/dev/null
  if [ "$proven" != 1 ]; then
    err "KEYPAIR-CONTROL PROOF FAILED — the HSM did not produce a signature over a random digest"
    err "that verifies against the exported pubkey (id 01). The exported public key may NOT match"
    err "a private key this device holds (faulty keygen / wrong object / bad firmware)."
    err "Refusing to record a funding address: money sent there could be UNSPENDABLE. Do NOT fund."
    return 1
  fi
  info "   keypair-control proof PASSED — the HSM holds the private key for this public key."
  local addr; addr=$(python3 -Es "$HERE/derive-akash-address.py" --der "$WORK/funding-pub.der" 2>/dev/null || true)
  if [ -z "$addr" ]; then
    err "address derivation failed after a passing key-control proof — derive manually and DO NOT"
    err "fund until you have an address: derive-akash-address.py --der funding-pub.der"
    return 1
  fi
  # The ADDRESS is public and now provably signable by the HSM — but it is NOT yet safe to fund.
  # The key is born non-exportable, so its ONLY recoverable copy is the DKEK-wrapped backup we are
  # about to make. We do NOT declare the address fundable until that backup is WRAPPED *and* proven
  # to RESTORE (steps 5-6). A wrap that returns 0 but cannot be unwrapped = money lost when the
  # primary HSM later dies.
  info "Derived funding address (NOT yet fundable — pending backup wrap + restore-verify): $addr"
  info "5) Back up the (wrapped) private key for disaster recovery — encrypted under the DKEK:"
  run "sc-hsm-tool --wrap-key '$WORK/funding-wrapped.bin' --key-reference 1" \
    || { err "wrap-backup was skipped or failed — the funding key EXISTS on the HSM but has NO"; \
         err "recoverable backup yet. Do NOT fund this address until the DKEK wrap succeeds."; return 1; }
  if [ ! -s "$WORK/funding-wrapped.bin" ]; then
    err "the wrap produced an EMPTY backup blob — do NOT fund; the funding key has no usable backup."
    return 1
  fi
  warn "OPTION A: store funding-wrapped.bin + dkek.pbe on the archive disc; the $(K)-of-$(N) shares are the secret."
  warn "OPTION B: this blob is a convenience, not the backup — the seed is. Do not escrow the DKEK."
  # RESTORE-VERIFY — a wrapped blob you have never unwrapped is NOT a backup. `--wrap-key` can
  # return 0 yet leave an UNRESTORABLE blob (a truncated write, faulty EEPROM/firmware, a DKEK a
  # restore won't rebuild, or the wrong key-reference object). The funding key is non-exportable with
  # no plaintext copy, so if this ONE backup can't restore, the money is unrecoverable the day the
  # primary HSM dies. Every OTHER backup path (ssss, SLIP-39) reconstruct-verifies before it is
  # trusted; this catastrophic one must too. Prove it: unwrap the backup into a SCRATCH key slot
  # (key-reference 2) under the SAME DKEK that a restore uses (the one imported from dkek.pbe), read
  # the restored public key, and require it to byte-match funding-pub.der. Do this on a sealed SPARE
  # HSM if you have one inserted; otherwise the scratch slot on this card proves the blob + DKEK
  # reconstruct the exact funding key. Refuse to record the address as fundable until this passes.
  info "6) RESTORE-VERIFY the wrapped backup (mandatory before the address is fundable):"
  # TWO-DEVICE PATH. A same-card unwrap into a scratch slot proves the blob decrypts under a DKEK
  # that is ALREADY RESIDENT on this card — it cannot prove a genuine disaster recovery, where a
  # DIFFERENT device must rebuild the same DKEK from dkek.pbe before the blob means anything. When
  # a second blank SmartCard-HSM is present, do the restore-verify ON IT: that exercises the real
  # recovery path end-to-end AND leaves the second device provisioned as the off-site failover
  # clone in the same operation. Falls back to the same-card scratch slot when only one token is in.
  #
  # Device selection: on real hardware each token is its own PC/SC reader (sc-hsm-tool --reader N,
  # pkcs11-tool --slot N). Under the ceremony emulator a "device" is its own state directory, so the
  # harness sets HSM_B_ENV=EMU_SCHSM_STATE=… and addresses it that way; leave reader/slot off then.
  #
  # The clone path is EXPLICIT OPT-IN: the operator must name which reader/slot holds the blank
  # device (HSM_B_READER / HSM_B_SLOT, or HSM_B_ENV under the emulator). Defaulting to "reader 1"
  # and asking would risk pointing --initialize at the PRIMARY card and wiping the key we just
  # generated; making the operator state the target removes that whole class of mistake.
  # ---- SUPERSEDED BY THE RATIFIED PLAN (PLAN.md 3.2, decision D1) ------------------------------
  # This path rebuilds the SAME DKEK domain on device B from dkek.pbe. That was the right shape
  # under OPTION A (key born on-card, wrapped blob the only backup). Two ratified decisions have
  # since made it the wrong one for production:
  #
  #   OPTION B (seed-authoritative)  each device imports FROM THE SEED under its OWN local DKEK and
  #                                  reaches the same address — PROVEN on hardware 2026-07-31. No
  #                                  shared domain is needed, so nothing has to travel.
  #   DECISION D1 (ship keyless)     the device leaves the ceremony with its DKEK and NO KEY; the
  #                                  wrapped blob follows over the network.
  #
  # Cloning moves a DKEK SHARE between two datacenters, and PIN + DKEK together export every key on
  # a token. It trades away the exact property the custody model is built on, for a convenience that
  # Option B does not need.
  #
  # KEPT, NOT DELETED, because it remains the correct procedure for an Option-A fleet and this
  # toolkit is meant to serve both. It is gated: production use requires an explicit acknowledgement.
  if [ -n "${HSM_B_READER:-}${HSM_B_SLOT:-}${HSM_B_ENV:-}" ] \
     && [ "${CEREMONY_MODE:-dev}" = "prod" ] && [ "${CEREMONY_ALLOW_CLONE_PATH:-0}" != 1 ]; then
    err "The two-device CLONE path is superseded for this fleet (PLAN.md 3.2 / decision D1)."
    err "It rebuilds the SAME DKEK domain on device B, which means a DKEK share travels between"
    err "sites — and PIN + DKEK together export every key on a token."
    err "Under Option B each device imports from the SEED under its OWN DKEK and reaches the same"
    err "address, so nothing needs to travel. Provision the second device independently instead."
    err "If you are deliberately running an OPTION A fleet, re-run with CEREMONY_ALLOW_CLONE_PATH=1."
    return 1
  fi

  local b_env="${HSM_B_ENV:-}" b_sc="" b_p11="" kcv_a kcv_b cloned=0
  # VALIDATE BEFORE USE. All three of these are interpolated into command strings that run()
  # and assert_hsm_blank() execute with eval, and this step --initialize's (WIPES) whichever
  # device they select. A stray quote, space or metacharacter from a mis-paste could retarget
  # the command or inject one, so constrain each to the shape it is actually allowed to have:
  # reader/slot are numeric selectors, and HSM_B_ENV is a single NAME=VALUE env assignment.
  case "${HSM_B_READER:-}" in
    ""|*[!0-9]*) [ -z "${HSM_B_READER:-}" ] || {
        err "HSM_B_READER must be a number (got: '${HSM_B_READER}'). Refusing — this value"
        err "selects which device gets WIPED."; return 1; };;
  esac
  case "${HSM_B_SLOT:-}" in
    ""|*[!0-9]*) [ -z "${HSM_B_SLOT:-}" ] || {
        err "HSM_B_SLOT must be a number (got: '${HSM_B_SLOT}'). Refusing — this value"
        err "selects which device gets WIPED."; return 1; };;
  esac
  if [ -n "$b_env" ]; then
    case "$b_env" in
      *[!A-Za-z0-9_=/.:-]*|*' '*|!*|'='*)
        err "HSM_B_ENV must be a single NAME=VALUE assignment using [A-Za-z0-9_=/.:-]"
        err "(got: '$b_env'). Refusing: it is executed inside a command string, and this step"
        err "WIPES the device it selects."; return 1;;
      *=*) : ;;
      *) err "HSM_B_ENV must contain '=' (a NAME=VALUE assignment); got: '$b_env'"; return 1;;
    esac
  fi
  [ -n "${HSM_B_READER:-}" ] && b_sc="--reader $HSM_B_READER"
  [ -n "${HSM_B_SLOT:-}" ]   && b_p11="--slot $HSM_B_SLOT"
  if [ -z "$b_env$b_sc$b_p11" ]; then
    info "   (to clone onto a second device instead, re-run with HSM_B_READER=<n> HSM_B_SLOT=<n>"
    info "    set to the blank token's reader/slot — that proves the real cross-device restore.)"
  fi
  if [ -n "$b_env$b_sc$b_p11" ] && ask "clone onto the SECOND, BLANK SmartCard-HSM at ${b_sc:-$b_env}?"; then
    warn "The second device will be INITIALISED (wiped), given the SAME DKEK domain, and the"
    warn "wrapped backup unwrapped INTO it. It becomes a full working clone that signs on its"
    warn "OWN PIN — seal it at a DIFFERENT site than the primary (e.g. SiteB vs SiteA)."
    # SAFETY: never --initialize a device that already holds a funding key. If the reader/slot
    # selector is wrong this would otherwise WIPE the primary card we just generated the key on.
    assert_hsm_blank "the SECOND HSM (${b_sc:-$b_env})" "$b_env pkcs11-tool $b_p11" || return 1
    init_hsm "the SECOND HSM (B)" "${HSM_B_READER:-}" hsm_b_user_pin hsm_b_so_pin "$b_env" \
      || { err "second-HSM initialisation was skipped or failed — no clone was made. The primary key"; \
           err "and its wrapped backup are untouched; re-run this step with the spare inserted."; return 1; }
    # The LAST k shares, not the first k: the clone is rebuilt by a second custodian quorum, from the same
    # capture, through the same --pwd-shares-total path a recovery uses.
    run_tee "$WORK/kcv-b.log" "feed_dkek_shares '$WORK/dkek-shares.txt' $(seq -s ' ' "$(( $(N) - $(K) + 1 ))" "$(N)") | $b_env sc-hsm-tool $b_sc --import-dkek-share '$WORK/dkek.pbe' --pwd-shares-total $(K)" \
      || { err "DKEK import onto the second HSM was skipped or failed — it cannot receive the"; \
           err "clone. Do NOT treat it as a backup device."; return 1; }
    # KCV EQUALITY — two SmartCard-HSMs hold the same DKEK iff their key check values match.
    # This is an EARLY, unambiguous check; the unwrap + pubkey byte-compare below is the real
    # gate (a wrong DKEK cannot unwrap at all), so a KCV we cannot parse warns rather than blocks.
    kcv_a="$(kcv_of "$WORK/kcv-a.log" || true)"
    kcv_b="$(kcv_of "$WORK/kcv-b.log" || true)"
    if [ -n "$kcv_a" ] && [ -n "$kcv_b" ]; then
      if [ "$kcv_a" != "$kcv_b" ]; then
        err "DKEK MISMATCH — the two devices do NOT share a DKEK domain (key check values"
        err "$kcv_a vs $kcv_b). The second card could never restore this backup. Do NOT fund"
        err "$addr; re-initialise the second device from the SAME dkek.pbe and retry."
        return 1
      fi
      info "   DKEK key check values match on both devices ($kcv_a) — same domain confirmed."
    else
      warn "could not parse a DKEK key check value from both devices — skipping the early"
      warn "domain check. The unwrap + restored-pubkey comparison below still gates funding."
    fi
    run "$b_env sc-hsm-tool $b_sc --unwrap-key '$WORK/funding-wrapped.bin' --key-reference 1" \
      || { err "RESTORE-VERIFY FAILED — the second HSM could NOT unwrap the backup under its DKEK."; \
           err "The backup is UNRESTORABLE on a fresh device (corrupt blob, or a DKEK a restore"; \
           err "cannot rebuild). Do NOT fund $addr; REDO the backup before funding."; return 1; }
    run "$b_env pkcs11-tool $b_p11 --read-object --type pubkey --id 01 -o '$WORK/funding-restored-pub.der'" \
      || { err "RESTORE-VERIFY FAILED — could not read the restored public key from the SECOND"; \
           err "HSM. The clone is unproven; do NOT fund $addr."; return 1; }
    cloned=1
  else
    warn "no second device — falling back to a SAME-CARD scratch unwrap. This proves the blob"
    warn "decrypts under the DKEK already on this card; it does NOT prove a fresh device can"
    warn "rebuild that DKEK from dkek.pbe. Re-run with a spare inserted before funding for real."
    run "sc-hsm-tool --unwrap-key '$WORK/funding-wrapped.bin' --key-reference 2" \
      || { err "RESTORE-VERIFY FAILED — the wrapped backup could NOT be unwrapped under the DKEK. It is"; \
           err "UNRESTORABLE (truncated/corrupt blob, or a DKEK a restore cannot rebuild). Do NOT fund"; \
           err "$addr. Investigate the DKEK/wrap and REDO the backup before funding."; return 1; }
    run "pkcs11-tool --read-object --type pubkey --id 02 -o '$WORK/funding-restored-pub.der'" \
      || { err "RESTORE-VERIFY FAILED — could not read the restored public key from the unwrapped"; \
           err "backup. The restore is unproven; do NOT fund $addr."; return 1; }
  fi
  if [ ! -s "$WORK/funding-restored-pub.der" ] || ! cmp -s "$WORK/funding-pub.der" "$WORK/funding-restored-pub.der"; then
    err "RESTORE-VERIFY FAILED — the public key restored from the wrapped backup does NOT byte-match"
    err "the funding pubkey. The backup would NOT reconstruct the funding key (wrong key-reference"
    err "object, or a mismatched DKEK). Do NOT fund $addr; redo the born-in-HSM key + backup."
    rm -f "$WORK/funding-restored-pub.der" 2>/dev/null
    return 1
  fi
  rm -f "$WORK/funding-restored-pub.der" 2>/dev/null
  # Both imports are done; the shares are on paper now and nothing reads the capture again.
  rm -f "$WORK/dkek-shares.txt"
  info "   restore-verify OK — the wrapped backup unwraps to the EXACT funding key under the DKEK."
  if [ "$cloned" = 1 ]; then
    info "   CLONE PROVEN on the second device — it holds the same funding key at key-reference 1."
    warn "You now have TWO independently usable devices: either one can sign alone, under its OWN"
    warn "PIN. Set a DIFFERENT User PIN on each and seal them at different sites — separate PINs are"
    warn "the only dual-control this token gives you (OpenSC cannot drive its m-of-n public-key auth)."
    warn "Do NOT pre-initialise the remaining SPARE. A blank spare forces a real restore (dkek.pbe +"
    warn "$(K)-of-$(N) custodian shares); a spare already holding the DKEK lets anyone with it and the"
    warn "wrapped blob rebuild the key with NO custodian threshold involved."
  else
    warn "The restore-verify left a scratch copy of the key at key-reference 2 on this card; delete it"
    warn "before sealing:  pkcs11-tool --login --delete-object --type privkey --id 02"
  fi
  warn "Real restore = fresh HSM, then: sc-hsm-tool --import-dkek-share dkek.pbe --pwd-shares-total $(K)"
  warn "(without --pwd-shares-total OpenSC never enters the share prompt path; it asks prime +"
  warn "share-ID + share-value per share, $(K) of $(N) custodians), then sc-hsm-tool --unwrap-key. The key"
  warn "is rebuilt INSIDE the HSM and never appears in host RAM."
  info "7) Backup PROVEN to restore. The funding address is now safe to record and fund:"
  info "FUNDING ADDRESS (public, key-control PROVEN + backup RESTORE-VERIFIED — record + fund): $addr"
}

step_entropy_seed() {
  b "Generate a NEW wallet seed from dice + HSM + OS randomness"
  info "Three independent sources are mixed (XOR): your DICE, the HSM's hardware RNG (Nitrokey or Pico) and"
  info "/dev/urandom. The result is at least as unpredictable as the best of them, so no single"
  info "flawed or backdoored source decides the seed. Dice are always required on top of the HSM."
  local f="$WORK/secret.in"
  local staged="$WORK/secret.in.new"
  if [ -s "$f" ]; then
    warn "$f already holds a secret."
    ask "REPLACE it with a newly generated seed?" || return 0
  fi
  local d="$WORK/dice.hex" h="$WORK/hsm.bin" o="$WORK/os.bin" m="$WORK/mixed.hex"
  # shellcheck disable=SC2064
  trap "rm -f '$d' '$h' '$o' '$m' '$staged' '$WORK/seed.err'" RETURN

  info "1/3  DICE — 50 values from fair six-sided dice (50 x 2.585 = 129 bits; mixed with the HSM"
  info "     and the OS, so 128 bits is the target). Throw 2 dice at a time: 25 throws."
  info "     For each throw type both values, left die first (e.g. 5 2), press Enter; repeat until the"
  info "     counter reaches 50. Typing is hidden. A mistyped line is discarded whole — just retype it."
  python3 -Es "$HERE/dice-entropy.py" --out "$d" || { err "dice entropy not collected — no seed generated."; return 1; }

  info "2/3  HSM — 32 bytes from the Nitrokey HSM / Pico HSM hardware random generator (no PIN)."
  # Direct PC/SC (SELECT + GET CHALLENGE), not pkcs11-tool: OpenSC enumeration wedged a Pico HSM
  # on the bench while the direct commands answered on both devices (2026-09-25).
  local hout
  if ! hout="$(timeout 60 python3 -Es "$HERE/hsm-random.py" --out "$h" 2>&1)" || [ "$(wc -c < "$h" 2>/dev/null)" != 32 ]; then
    printf '%s\n' "$hout" | sed 's/^/     /' >&2
    err "no random bytes from an HSM — attach the Nitrokey HSM or Pico HSM with 'qvm-usb attach'"
    err "and run this step again. The seed is never generated without them (dice + HSM, both required)."
    return 1
  fi
  info "     $hout"

  info "3/3  OPERATING SYSTEM — 32 bytes from /dev/urandom."
  head -c 32 /dev/urandom > "$o" && chmod 600 "$o"

  python3 -Es "$HERE/entropy-mix.py" --out "$m" "$d" "$h" "$o" \
    || { err "mixing refused the sources (identical or empty) — no seed generated."; return 1; }
  if ! python3 -Es "$HERE/bip39-slip39-backup.py" --from-entropy --in "$m" --out "$staged" 2>"$WORK/seed.err"; then
    sed 's/^/     /' "$WORK/seed.err" >&2; err "could not encode the mixed entropy as a mnemonic."; return 1
  fi
  chmod 600 "$staged" && mv -f "$staged" "$f" || { err "could not install the new mnemonic; the existing seed was preserved."; return 1; }
  chmod 600 "$f"
  info "NEW 24-word wallet seed written to $f (RAM only; never shown). Fingerprint:"
  info "     $(sha256sum < "$f" | cut -c1-16)"
  info "Next: step 3, option c — split it into $(K)-of-$(N) SLIP-39 shares and record its funding address."
}

# THE BREAKGLASS KEY IS BORN HERE (owner, 2026-09-30). Splitting a key generated elsewhere means
# trusting that no other copy exists; one earlier breakglass key already outlived its escrow. A key
# generated in this RAM workdir exists only here and in its shares. It is a post-quantum hybrid age
# key (ML-KEM-768 + X25519, age >= 1.3): the DKEK is AES-256 and Shamir is information-theoretic,
# so this was the one ceremony root a future quantum computer could break, and replacing it later
# would mean a new split, which means a new ceremony. Only the public recipient leaves this machine.
gen_breakglass() {
  local id="$WORK/breakglass.key" rcp="$WORK/breakglass.recipient"
  if [ -s "$WORK/secret.in" ]; then
    err "$WORK/secret.in already holds a secret; refusing to overwrite it. Remove it first if it is"
    err "a leftover, or choose a to split what is there."
    return 1
  fi
  # Probe with a throwaway key captured in memory (age-keygen -o refuses any existing path, /dev/null
  # included); it is discarded unread.
  if ! grep -q '^AGE-SECRET-KEY-PQ-1' <<< "$(age-keygen -pq 2>/dev/null)"; then
    err "age-keygen cannot make a post-quantum key here (needs age >= 1.3; this image ships 1.3.2"
    err "in /opt/vault-bin). Rebuild the template; do not fall back to a classical key."
    return 1
  fi
  # Never silently replace a key made earlier in this session: its shares may already be on paper.
  if [ -e "$id" ] || [ -e "$rcp" ]; then
    err "a breakglass key was already generated in this session ($id); refusing to make another."
    err "Its shares may already be written down. Use that key (choose a), or start a fresh ceremony."
    return 1
  fi
  ( umask 077; age-keygen -pq -o "$id" 2>/dev/null ) || { err "age-keygen -pq failed"; rm -f "$id"; return 1; }
  # ssss splits one line with no trailing newline: the identity line alone.
  ( umask 077; grep '^AGE-SECRET-KEY-PQ-1' "$id" | tr -d '\n' > "$WORK/secret.in" )
  age-keygen -y "$id" > "$rcp" 2>/dev/null
  if [ ! -s "$WORK/secret.in" ] || ! grep -q '^age1pq1[0-9a-z]*$' "$rcp"; then
    err "the new key or its recipient is malformed; nothing is split."
    rm -f "$id" "$rcp" "$WORK/secret.in"; return 1
  fi
  BREAKGLASS_RECIPIENT="$(cat "$rcp")"; export BREAKGLASS_RECIPIENT
  info "New post-quantum breakglass key generated in RAM (never printed, never on disk)."
  info "Its PUBLIC recipient (${#BREAKGLASS_RECIPIENT} characters, age1pq1…) is in $rcp:"
  info "it goes into .sops.yaml (the SOPS re-key PR) and onto the archive disc. It is not secret."
  info "WRITE ON THE PIN CARD, in its 'Breakglass recipient' boxes, the first 16 hex of its sha256:"
  info "     $(sha256sum < "$rcp" | cut -c1-16)"
  info "Every later PIN escrow checks the repository's copy of the recipient against that value."
}

step_shamir() {
  check_scheme || return 1
  b "Shamir split a recovery root ($(K)-of-$(N))"
  # DETERMINISTIC MINT: neutralize any ambient SLIP-39 passphrase (a dry-run leftover, or one set
  # in the vault-qube profile) BEFORE minting. slip39-mint.py / bip39-slip39-backup.py resolve
  # SLIP39_PASSPHRASE from env with highest priority; an unnoticed value would silently bind the
  # funding-seed shares to an UNRECORDED passphrase (reconstruct-verify still passes — it uses the
  # same pw). At clean-shell disaster recovery the empty default yields a DIFFERENT seed -> address
  # != the recorded anchor -> STOP, and the sole Option-B backup is unrecoverable. A set-once
  # custodial backup must use the empty default; unset it so the ceremony is reproducible.
  unset SLIP39_PASSPHRASE 2>/dev/null || true
  local unverified=""
  # DETERMINISTIC ANCHOR: neutralize any ambient BIP39_PASSPHRASE (25th-word) the same way.
  # Option c splits the raw mnemonic (bip39-slip39-backup.py ignores BIP39 passphrases), but
  # the recovery anchor below runs derive-akash-address.py, which reads BIP39_PASSPHRASE with
  # highest priority. A stray value would record the seed+passphrase address instead of the
  # real empty-passphrase funding address -> at clean-shell recovery the good shares derive the
  # TRUE address != the recorded anchor -> the operator STOPs and distrusts a valid backup.
  unset BIP39_PASSPHRASE 2>/dev/null || true
  info "Use this for the BREAKGLASS age key or the DERIVATION root mnemonic."
  local f="$WORK/secret.in"
  echo
  info "g) GENERATE a new post-quantum BREAKGLASS age key here, then split it with ssss"
  info "   (recommended: it exists only in this RAM workdir and in the shares, never anywhere else)"
  info "a) ssss  — an existing ASCII age key string in $f (AGE-SECRET-KEY-…)"
  info "b) SLIP-0039 shamir — MINT a fresh master secret + word shares"
  info "c) BIP39 WALLET mnemonic -> SLIP-39 shares  (the funding / derivation seed;"
  info "   Option B — exact round-trip, recoverable with NO HSM; shares -> metal plates)"
  read -r -p "   choose g, a, b or c: " which
  if [ "$which" = g ]; then
    gen_breakglass || return 1
    which=a
  elif [ "$which" = a ] || [ "$which" = c ]; then
    # a and c split a secret that must already be in the RAM workdir (never typed at a prompt).
    if [ ! -s "$f" ]; then
      warn "no $f found. Put the secret in that file first (don't type it at a prompt)."
      info "For a quick DRY RUN with a throwaway value:"
      show "printf 'TEST-do-not-use' > '$f'"
      ask "create a throwaway test secret now?" && printf 'TEST-do-not-use-%s' "$RANDOM" > "$f"
      [ -s "$f" ] || { warn "no secret to split"; return 0; }
    fi
  fi
  case "$which" in
    a)
      # ssss splits a SINGLE line up to ~128 bytes. A multi-line or oversized secret would be
      # SILENTLY truncated — you'd distribute shares of the wrong thing. Refuse and redirect.
      local nbytes nlines; nbytes=$(wc -c < "$f" | tr -d ' '); nlines=$(grep -c '' "$f")
      if [ "$nlines" -gt 1 ]; then
        err "secret in secret.in is multi-line; ssss splits a single line only."
        err "Use option c (SLIP-39) for a seed/mnemonic or any multi-line secret."; return 0
      fi
      if [ "$nbytes" -gt 128 ]; then
        err "secret is ${nbytes} bytes; ssss handles ~128 max. Use option c (SLIP-39)."; return 0
      fi
      run "ssss-split -t $(K) -n $(N) -q < '$f' > '$WORK/shares.txt'" || return 0
      # RECONSTRUCT-VERIFY *before* distributing — an unverified split is not a backup. Recover
      # from a 4-subset and compare in-shell (no value is ever printed; ssss-combine emits the
      # secret on stderr and appends a newline, which $(...) strips).
      # Two different quorums must rebuild it: the first k shares and the last k shares.
      if [ "$(head -n "$(K)" "$WORK/shares.txt" | ssss-combine -t "$(K)" -q 2>&1)" = "$(cat "$f")" ] \
         && [ "$(tail -n "$(K)" "$WORK/shares.txt" | ssss-combine -t "$(K)" -q 2>&1)" = "$(cat "$f")" ]; then
        info "reconstruct-verify OK: any $(K) of the $(N) shares rebuild the EXACT secret."
      else
        err "RECONSTRUCT-VERIFY FAILED — 4 shares did NOT rebuild the secret; refusing to distribute."
        err "(A trailing newline in secret.in is dropped by ssss — recreate it with no trailing newline.)"
        rm -f "$WORK/shares.txt"; return 1
      fi
      info "$(N) shares written + verified. Copy each BY HAND onto its printed blank form (ADR-0002 D12):"
      local i=0; while IFS= read -r line; do i=$((i+1)); printf '%s' "$line" > "$WORK/sh$i"; record_share "Breakglass age key — Shamir share $i of $(N) (need $(K))" "$WORK/sh$i" || unverified="$unverified $i"; done < "$WORK/shares.txt"
      ;;
    b)
      warn "MINTS a NEW master secret (recoverable ONLY from these shares; verify + distribute)."
      # Use slip39-mint.py, NOT 'shamir create': the CLI prints the master secret to stdout
      # (it would land in the shares file) and does no reconstruct-verify. The minter never
      # emits the master secret and proves every k-of-n subset recovers before writing.
      show "slip39-mint.py --threshold $(K) --shares $(N) --out slip39.txt"
      if python3 -Es "$HERE/slip39-mint.py" --threshold "$(K)" --shares "$(N)" --out "$WORK/slip39.txt" 2>"$WORK/mint.err"; then
        info "Minted + reconstruct-verified (every $(K)-of-$(N) subset recovers). Copy each share BY HAND onto its form:"
      else
        err "mint/verify FAILED — refusing to distribute:"; sed 's/^/     /' "$WORK/mint.err" >&2; rm -f "$WORK/slip39.txt"; return 1
      fi
      # A SLIP-39 share is a line of >=16 space-separated lowercase words (header has #/digits).
      local n=0; while IFS= read -r line; do
        if [[ "$line" =~ ^[a-z]+([[:space:]][a-z]+){15,}$ ]]; then
          n=$((n+1)); printf '%s' "$line" > "$WORK/w$n"; record_share "SLIP-0039 share $n of $(N) (need $(K))" "$WORK/w$n" || unverified="$unverified $n"
        fi
      done < "$WORK/slip39.txt"
      ;;
    c)
      # Option B: back up an EXISTING BIP39 wallet mnemonic (funding/derivation) as SLIP-39
      # word-shares. Exact round-trip; recover with NO HSM. secret.in must hold the mnemonic.
      show "bip39-slip39-backup.py --in secret.in --threshold $(K) --shares $(N) -> SLIP-39 shares"
      # Surface the tool's stderr to the operator (do NOT swallow it): if a passphrase is somehow
      # still in effect it WARNS that recovery requires the EXACT passphrase — that safeguard must
      # reach the operator, not vanish into /dev/null. Mirror option b (capture then echo).
      if python3 -Es "$HERE/bip39-slip39-backup.py" --in "$f" --threshold "$(K)" --shares "$(N)" --out "$WORK/slip39.txt" 2>"$WORK/bkp.err"; then
        [ -s "$WORK/bkp.err" ] && sed 's/^/     /' "$WORK/bkp.err" >&2
        info "BIP39 mnemonic split into $(N) SLIP-39 word-shares (any $(K) recover the EXACT mnemonic)."
        local n=0; while IFS= read -r line; do
          if [[ "$line" =~ ^[a-z]+([[:space:]][a-z]+){15,}$ ]]; then
            n=$((n+1)); printf '%s' "$line" > "$WORK/w$n"; record_share "Wallet seed — SLIP-0039 share $n of $(N) (need $(K))" "$WORK/w$n" || unverified="$unverified $n"
          fi
        done < "$WORK/slip39.txt"
        info "Stamp each share to metal: metal-stamp-worksheet.py --in <share>. Recover the"
        info "mnemonic with: bip39-slip39-backup.py --recover  (then sops edit the vault / re-import to HSM)."
        # RECORD THE RECOVERY ANCHOR. The shares back up the seed, but recovery integrity
        # (RECOVERY-TECHNICAL.md Step 4 / recovery-card step 6: "recovered addr == funding addr on
        # the sealed sheet, else STOP") needs the funding ADDRESS recorded NOW. Without it a
        # wrong-share / wrong-passphrase / tampered recovery cannot be caught before funds move.
        # The address is PUBLIC; derive it from the source mnemonic file (never printed) and show it.
        local caddr; caddr=$(python3 -Es "$HERE/derive-akash-address.py" --mnemonic-file "$f" 2>/dev/null || true)
        if [ -n "$caddr" ]; then
          info "FUNDING ADDRESS (public; derived from this seed at m/44'/118'/0'/0/0): $caddr"
          warn "RECORD this address on the sealed custodian-contact sheet / seal registry NOW. It is"
          warn "the recovery integrity anchor: at recovery, derive-akash-address.py must reproduce THIS"
          warn "address or you STOP (wrong shares/passphrase/tamper) before moving any funds."
        else
          warn "could not auto-derive the funding address (need python3). Before sealing, run"
          warn "derive-akash-address.py --mnemonic-file <seed> and RECORD the akash1… address on the"
          warn "sealed sheet — recovery has no integrity anchor without it."
        fi
      else
        [ -s "$WORK/bkp.err" ] && sed 's/^/     /' "$WORK/bkp.err" >&2
        warn "split failed — secret.in must be a valid BIP39 mnemonic; need python3 + mnemonic + shamir-mnemonic."
      fi
      ;;
    *) warn "no choice made";;
  esac
  if [ -n "$unverified" ]; then
    err "share(s)$unverified were NOT verified against their handwritten copy. Do not seal them;"
    err "run this step again for a fresh, fully verified set."
  fi
  warn "Distribute the $(N) shares across media × geography × people, at most $(( $(N) - $(K) )) per region. No"
  warn "single share leaks; any $(K) reconstruct; you may lose up to $(( $(N) - $(K) ))."
}

# ── Dev default PIN guard ───────────────────────────────────────────────────────
# The Pico HSM ships FROM THE FACTORY as a blank device — there is no "default" PIN baked in
# by the firmware. The values shipped in the tier-0 payload template are dev fixtures the pico-
# hsm-tool docs use as the *example* for --initialize. They are NOT security. They are a
# footgun: a real operator who forgets to change them ships the docs' example PIN to a token that
# holds real funds, and that happens because the wizard's template made those strings the obvious
# "fill in to continue" values.
#
# Two-mode design. CEREMONY_MODE=prod (default) REFUSES to start the tier-0 payload step while
# any of the PIN fields (PIN_FIELDS) still holds a recognised dev default. CEREMONY_MODE=dev (only for
# the Pico HSM devops path) opts OUT of the guard and warns loudly. The mode is itself logged
# and the wizard's first prompt asks the operator to type the mode explicitly, so the answer is
# not "whatever the env happened to be".
#
# Recognised dev defaults that trip the guard in PROD:
#   648219                          — pico-hsm-tool --pin example value
#   3537363231383830                — pico-hsm-tool --so-pin example value
#   the literal strings "CHANGEME" / "TODO" / "FILL_IN"  — common placeholder escapes
#   empty string                                          — silent failure mode
# Note: the regex matches the literals only; the empty case is checked separately, because
# putting "|" with an empty alternation at the end is POSIX-correct but breaks under legacy
# grep implementations (macOS Homebrew's grep is ugrep, which rejects it).
# The YubiKey factory PIN, PUK and management key are defaults too: step_yubikey_ops changes a card TO
# the escrowed value, so an escrowed factory value leaves the factory credential on the card.
DEV_DEFAULT_PINS_REGEX='^(648219|3537363231383830|123456|12345678|010203040506070801020304050607080102030405060708|CHANGEME|TODO|FILL_IN)$'

# Source the mode. main() asks the operator to confirm it interactively, so the env value is a
# default, not a bypass. Record whether it arrived FROM THE ENVIRONMENT before the default is
# applied: once the default lands, CEREMONY_MODE is always non-empty and the distinction is
# unrecoverable. main() uses this to decide whether prompting is appropriate at all.
CEREMONY_MODE_EXPLICIT=0

# ---- the Shamir scheme: k-of-n, a PARAMETER (owner, 2026-09-29) ------------------------------------
# Default 4-of-6. Any 2 <= k <= n <= 16 (SLIP-39 allows at most 16 shares in a group); k = 1 is not
# Shamir (any share IS the secret). Every split, form, card and count in the ceremony reads these two.
CEREMONY_THRESHOLD="${CEREMONY_THRESHOLD:-4}"
CEREMONY_SHARES="${CEREMONY_SHARES:-6}"
check_scheme() {
  local k="$CEREMONY_THRESHOLD" n="$CEREMONY_SHARES"
  # Each on its own: checked together, "4" + "" looks like a number, and a later [ -gt "" ] fails
  # silently, which accepted an empty share count (caught by the test).
  [[ "$k" =~ ^[0-9]+$ ]] && [[ "$n" =~ ^[0-9]+$ ]] \
    || { err "CEREMONY_THRESHOLD='$k' and CEREMONY_SHARES='$n' must be whole numbers"; return 1; }
  if [ "$k" -lt 2 ] || [ "$k" -gt "$n" ] || [ "$n" -gt 16 ]; then
    err "the scheme ${k}-of-${n} is not allowed: need 2 <= threshold <= shares <= 16"; return 1
  fi
  [ "$k" -lt "$n" ] || warn "${k}-of-${n}: every share is needed; losing ONE share loses the secret."
  return 0
}
K() { printf '%s' "$CEREMONY_THRESHOLD"; }
N() { printf '%s' "$CEREMONY_SHARES"; }
[ -n "${CEREMONY_MODE:-}" ] && CEREMONY_MODE_EXPLICIT=1
CEREMONY_MODE="${CEREMONY_MODE:-prod}"

# Fail-closed: any tier-0 payload step using a default PIN aborts with a named error. This is
# the production-mode guard. Dev mode (CEREMONY_MODE=dev) opts out, but the wizard still warns
# on every step so the operator must consciously type past the warning.
fail_ceremony_default_pin() {
  local what="$1" value="$2"
  if [ "$CEREMONY_MODE" = "dev" ]; then
    # Only a value that IS a dev default is worth the warning, and the value itself is never
    # printed: this used to echo every field, real PINs included, into the terminal and the capture.
    if [ -z "$value" ] || grep -qE "$DEV_DEFAULT_PINS_REGEX" <<< "$value"; then
      warn "DEV MODE — $what is unset or holds a dev default. Confirm this is a SCRATCH device."
    fi
    return 0
  fi
  if [ -z "$value" ] || grep -qE "$DEV_DEFAULT_PINS_REGEX" <<< "$value"; then
    err "PROD GUARD: $what is unset or holds a recognised dev default."
    err "Refusing to produce a tier-0 payload while a PIN could be the docs' example."
    err "Edit the file, set a real value you have written down elsewhere, and re-run."
    err "If you are intentionally on a SCRATCH device, set CEREMONY_MODE=dev and re-run."
    return 1
  fi
  return 0
}

# =============================================================================
# Step 0 — set HSM PINs from a file BEFORE any HSM-credentialed step runs.
#
# Why this is step 0: the worst footgun in the ceremony isn't the ceremony itself — it's the
# transition from "demo on the Pico" to "real on the Nitrokey", where the operator forgets to
# change the dev defaults. Forcing PIN setup as step 0 makes the operator pass through the
# defaults ONCE, on a fresh screen, before any other step can run. The wizard refuses step 7
# (step_payload) if this step has not been completed.
# =============================================================================
# CREDENTIAL SEPARATION (regalia#28 criterion 1; the rules are qubes/CREDENTIAL-SEPARATION.md).
# The dev-default guard above catches a docs example. It says nothing about two fields holding the
# SAME value — card A's user PIN reused on card B, a user PIN equal to its own SO PIN, a YubiKey PIN
# equal to its PUK. Each of those turns one disclosure into two, and the payload would engrave it on
# metal. So every credential step 0 loads must be distinct, and each must have the shape its device
# accepts: a value the card will refuse at initialisation is found here, before anything is written.
# PROD refuses; DEV warns, because the dev fixtures repeat on purpose. Values are never printed.
check_credential_separation() {
  # Byte semantics: a YubiKey takes at most 8 BYTES, and in a UTF-8 locale [[:print:]]{6,8} counts
  # characters. Under C, multibyte input is not [[:print:]] at all, so it is refused outright.
  local LC_ALL=C
  local problems="" k v other ov
  local fields="$PIN_FIELDS"
  for k in $fields; do
    # A field the file omits is a problem, not a skip: a file of comments would otherwise pass.
    v="${!k:-}"; [ -n "$v" ] || { problems="$problems|$k: missing from the PIN file"; continue; }
    case "$k" in
      hsm_?_user_pin)  [[ "$v" =~ ^[0-9]{10,15}$ ]] || problems="$problems|$k: a production HSM user PIN is 10-15 digits (a 10-try counter needs a 10-digit PIN; ADR-0002 D15)" ;;
      hsm_?_so_pin)    [[ "$v" =~ ^[0-9A-Fa-f]{16}$ ]] || problems="$problems|$k: a SmartCard-HSM SO PIN is exactly 16 hex digits" ;;
      yubikey_?_piv_pin|yubikey_?_piv_puk) [[ "$v" =~ ^[[:print:]]{6,8}$ ]] || problems="$problems|$k: a YubiKey PIV PIN or PUK is 6-8 characters" ;;
      yubikey_?_mgmt_key) [[ "$v" =~ ^[0-9A-Fa-f]{48}$|^[0-9A-Fa-f]{32}$|^[0-9A-Fa-f]{64}$ ]] || problems="$problems|$k: a PIV management key is 32, 48 or 64 hex digits" ;;
      escrow_mac_key) [[ "$v" =~ ^[0-9A-Fa-f]{32}$ ]] || problems="$problems|$k: the escrow MAC key is exactly 32 hex digits (128 bits)" ;;
      tpm_?_lockout_auth) [[ "$v" =~ ^[[:graph:]]{16,32}$ ]] || problems="$problems|$k: a TPM lockout authorization is 16-32 printable characters with no space (what the KMS host's tpm-lockout.sh accepts)" ;;
      luks_?_recovery_key) [[ "$v" =~ ^([cbdefghijklnrtuv]{8}-){7}[cbdefghijklnrtuv]{8}$ ]] || problems="$problems|$k: a disk recovery key is 8 groups of 8 letters from cbdefghijklnrtuv with a dash between groups, lower case (what the KMS host's recovery-key.sh accepts)" ;;
    esac
    for other in $fields; do
      [[ "$other" > "$k" ]] || continue
      ov="${!other:-}"
      [ -n "$ov" ] && [ "${v,,}" = "${ov,,}" ] && problems="$problems|$k and $other hold the same value"
    done
  done
  [ -z "$problems" ] && { info "Credential separation: every loaded credential is distinct and well-formed."; return 0; }
  local line
  if [ "$CEREMONY_MODE" = "dev" ]; then
    warn "DEV MODE — credential separation would REFUSE this file in PROD:"
    while IFS= read -r line; do [ -n "$line" ] && warn "  - $line"; done <<< "${problems//|/$'\n'}"
    return 0
  fi
  err "CREDENTIAL SEPARATION: refusing the PIN file (values not shown):"
  while IFS= read -r line; do [ -n "$line" ] && err "  - $line"; done <<< "${problems//|/$'\n'}"
  err "Every PIN, SO PIN, PUK and management key must be its own value (qubes/CREDENTIAL-SEPARATION.md)."
  return 1
}

# ---- step 0: generated credentials (owner, 2026-09-29; ADR-0002) --------------------------------
# Mainstream practice (ykman `--generate`, HSM vendors' ceremony guides): GENERATE what nobody types
# day to day, and let people choose what they type often. From the OS CSPRNG (python `secrets`):
# PINs sit behind a 3-try lock, so they need no dice; the dice protect the wallet seed.
#   always generated, never shown: HSM SO-PINs (16 hex), YubiKey PUK (8 digits), management key
#     (48 hex). They exist for recovery and reach only the age-encrypted tier-0 payload, which any
#     4 of the 6 shares open.
#   always generated, shown once and typed back: the escrow MAC key (32 hex) and each KMS host's TPM
#     lockout authorization (20 characters). People need them later, so they go on paper as well as
#     into the payload.
#   generated by default, or typed: the day-to-day PINs (every HSM user PIN and YubiKey PIN). A
#     generated one is shown ONCE on the terminal, written down by hand (ADR-0002 D12), then the
#     screen is cleared and it is typed back from the paper.
# Three HSMs (ADR-0002 D17: two operational + a spare, or three operational; either way three
# credential sets) and three YubiKeys. Every list of credentials in this file comes from these two.
HSMS="a b c"
# YubiKeys: three as well (owner, 2026-09-29: 2 operational + a spare, or 3 operational), each with
# its OWN PIN, PUK and management key. step_yubikey_ops gives each physical token (by serial) the
# next free set, A then B then C.
YUBIKEYS="a b c"
declare -gA YK_SET_OF=()   # YubiKey serial -> its credential set letter, for this run
PIN_FIELDS="$(for h in $HSMS; do printf 'hsm_%s_user_pin hsm_%s_so_pin ' "$h" "$h"; done
  for y in $YUBIKEYS; do printf 'yubikey_%s_piv_pin yubikey_%s_piv_puk yubikey_%s_mgmt_key ' "$y" "$y" "$y"; done)"
PIN_FIELDS="${PIN_FIELDS% }"
# The escrow MAC key (128 bits): authenticates every later PIN escrow file (the private tracker's
# escrow/, written by escrow/pin-escrow.sh after a PIN change). It rides in the tier-0 payload with the
# PINs, so recovery has it from k shares, and it is shown once for the PIN card, so the owner has it at
# every escrow. Always generated, never chosen. Its check value goes to the archive disc.
PIN_FIELDS="$PIN_FIELDS escrow_mac_key"
# Each KMS host's TPM lockout authorization (regalia-ceremony#92; regalia-kms
# deploy/baremetal/tpm-lockout.sh): the value that changes that TPM's dictionary-attack settings or
# clears its failed-try counter. One per host, always generated, never chosen. It rides in the tier-0
# payload with the PINs and is carried forward by every later escrow (escrow/pin-escrow.sh); it is
# shown once for the KMS HOST CARD, because it reaches the host by being typed at its console.
# ONE WRONG ATTEMPT at a host blocks that TPM's lockout hierarchy for its recovery time (a day under
# the KMS policy), the right value included: it is read from paper or escrow, never guessed.
KMS_HOSTS="a b c"
TPM_AUTHS="$(for t in $KMS_HOSTS; do printf 'tpm_%s_lockout_auth ' "$t"; done)"
TPM_AUTHS="${TPM_AUTHS% }"
PIN_FIELDS="$PIN_FIELDS $TPM_AUTHS"
# Each KMS host's DISK RECOVERY KEY (regalia-kms#77; regalia-kms deploy/baremetal/recovery-key.sh): a
# LUKS2 keyslot of its own that opens that host's encrypted root with no TPM and no peer, after a
# total outage. One per host, always generated, never chosen, in systemd's recovery-key format: 256
# bits as 8 groups of 8 letters with a dash between groups. THE DASHES ARE PART OF THE KEY. It rides
# in the tier-0 payload and is carried forward by every later escrow, like the lockout
# authorizations; it is shown once for the KMS HOST RECOVERY CARD, because it reaches the host by
# being typed at its console. Unlike everything else here, this one value is enough for a host's
# disk by itself: its card is sealed and kept apart from the servers and from the other cards.
LUKS_KEYS="$(for t in $KMS_HOSTS; do printf 'luks_%s_recovery_key ' "$t"; done)"
LUKS_KEYS="${LUKS_KEYS% }"
PIN_FIELDS="$PIN_FIELDS $LUKS_KEYS"
DAY_PINS="$(for h in $HSMS; do printf 'hsm_%s_user_pin ' "$h"; done; for y in $YUBIKEYS; do printf 'yubikey_%s_piv_pin ' "$y"; done)"
DAY_PINS="${DAY_PINS% }"
gen_secret() {   # $1 = digits:N | hex:N | paper:N | recovery:256
  # paper: N characters a person copies by hand and types on another machine, exactly. Upper-case
  # letters and digits without the pairs that read alike on paper (0/O, 1/I/L): 31 symbols, so 20 of
  # them carry 99 bits.
  # recovery: a disk recovery key as systemd-cryptenroll writes one: 256 random bits, each half-byte
  # as one letter of "cbdefghijklnrtuv" (letters that sit on the same keys of a QWERTY, QWERTZ and
  # AZERTY keyboard: it is typed at a boot prompt), in 8 groups of 8 with a dash between groups.
  # -I (isolated): the current directory and PYTHONPATH are not on the module path, so a secrets.py
  # lying beside the ceremony cannot be what generates every PIN and key.
  python3 -I -c 'import secrets,sys
kind,n=sys.argv[1].split(":"); n=int(n)
if kind=="digits": print("".join(secrets.choice("0123456789") for _ in range(n)))
elif kind=="paper": print("".join(secrets.choice("ABCDEFGHJKMNPQRSTUVWXYZ23456789") for _ in range(n)))
elif kind=="recovery":
    if n!=256: sys.exit("a recovery key is 256 bits")
    letters="".join("cbdefghijklnrtuv"[b>>4]+"cbdefghijklnrtuv"[b&15] for b in secrets.token_bytes(32))
    print("-".join(letters[i:i+8] for i in range(0,64,8)))
else: print(secrets.token_hex(n//2).upper())' "$1"
}

# Show one generated day-to-day PIN on the terminal, clear it, and require it typed back from the
# paper (three tries). Reads and writes /dev/tty only. Returns 1 if the copy was not verified.
#   show_day_pin <name> <value> [where it is written, default "your PIN card"] [exact] [what it is made of]
# "exact": letter case counts. A hex key or a digit PIN means the same in either case, so by default
# case is ignored; a TPM lockout authorization does not. Typed at the host in the wrong case it is a
# WRONG value, and there one wrong attempt costs a day, so a copy that matches only when case is
# ignored must be caught here, where it costs nothing. The fifth argument says what the value is made
# of, for the hint given when only the letter case is wrong ("CAPITALS and digits" by default).
# A dash is an ordinary character here: a disk recovery key is shown with its dashes and must be
# typed with them, because at the host the dashes are part of the key.
show_day_pin() {
  local name="$1" value="$2" where="${3:-your PIN card}" exact="${4:-}" made_of="${5:-CAPITALS and digits}" typed tries=0
  while :; do
    read -r -p "   press Enter to SHOW the $name for copying onto $where… " _ </dev/tty
    clear
    b "$name — write it down by hand"
    printf '\n      %s\n\n' "$value" >/dev/tty
    read -r -p "   written down? press Enter to CLEAR the screen… " _ </dev/tty
    clear; printf '\033[3J' >/dev/tty
    read -r -s -p "   type the $name back FROM YOUR PAPER (hidden): " typed </dev/tty; echo
    # Spaces never count: a long value is easier to copy in groups. Letter case does not count
    # either, unless "exact" was asked for.
    typed="${typed//[[:space:]]/}"
    if [ "$exact" = exact ]; then
      [ "$typed" = "$value" ] && { typed=""; info "   $name: your copy MATCHES."; return 0; }
      [ "${typed^^}" = "${value^^}" ] && err "your copy has the right characters in the wrong letter case: this value is $made_of, and it must be written and typed exactly so."
    else
      [ "${typed^^}" = "${value^^}" ] && { typed=""; info "   $name: your copy MATCHES."; return 0; }
    fi
    typed=""; tries=$((tries+1))
    err "your copy of the $name does NOT match."
    [ "$tries" -ge 3 ] && { err "three mismatches: the $name is NOT verified."; return 1; }
  done
}

# Why a PIN the operator chose is refused (empty when it is acceptable). A chosen PIN is meant to be
# memorable (owner, 2026-10-01); these are the memorable PINs an attacker tries first, and a card
# allows only 10 tries. NIST SP 800-63B: refuse repetitive and sequential values; here also dates,
# since a birthday or anniversary is guessable by anyone who knows the owner.
weak_pin_reason() {
  # The PIN reaches Python on file descriptor 3, never as an argument: argv is readable by any local
  # process (/proc/<pid>/cmdline). The reason printed never repeats any digit of the PIN.
  python3 -I -c '
import datetime, os
p = os.read(3, 64).decode().strip()
def date_ok(d, m, y):
    try:
        datetime.date(y, m, d)
        return 1900 <= y <= 2099
    except ValueError:
        return False
def has_date(s):
    for i in range(len(s) - 7):
        w = s[i:i+8]
        dd, mm, yyyy = int(w[0:2]), int(w[2:4]), int(w[4:8])
        if date_ok(dd, mm, yyyy) or date_ok(int(w[6:8]), int(w[4:6]), int(w[0:4])) or date_ok(mm, dd, yyyy):
            return True
    return False
if len(set(p)) == 1:
    print("it is one digit repeated")
elif all((int(p[i+1]) - int(p[i])) % 10 == 1 for i in range(len(p) - 1)) or \
     all((int(p[i]) - int(p[i+1])) % 10 == 1 for i in range(len(p) - 1)):
    print("it is a run of consecutive digits")
elif any(p == (p[:k] * len(p))[:len(p)] for k in range(2, len(p) // 2 + 1)):
    print("it repeats a short pattern")
elif len(set(p)) <= 2:
    print("it uses only two different digits")
elif has_date(p):
    print("it contains a date: a birthday or anniversary is the first thing someone who knows you tries")
' 3<<< "$1"
}

# Wrap one HSM user PIN to a KMS host's TPM import key (ADR-0002 D21; regalia-kms
# seal-hsm-pin.sh --init-import-key / --from-blob; regalia-kms PIN-IMPORT-DESIGN.md). The PIN arrives
# on file descriptor 3, never argv.
# The public key is authenticated first: the operator TYPES the start of the fingerprint they copied
# by hand at the host's console, and a mismatch refuses (a substituted key would receive the PIN).
#   pin_blob_for <public-key.pem> <typed fingerprint prefix> <out.blob>   3< <(printf '%s' "$pin")
# (printf, not a here-string: a here-string appends a newline, and the blob must hold exactly the PIN)
#
# Since regalia-kms#671 the import key is an ECC P-256 storage key (the DL360's SLB9665 has no RSA-3072),
# and the blob is a TPM2 DUPLICATION of a sealed object holding the PIN, made here offline with no TPM
# (tpm2_duplicate --tcti none), which the host's TPM takes with TPM2_Import. About 128-bit security
# (P-256, AES-128, SHA-256). Format v2:
#   "regalia-pin-blob v2 tpm2-import nist-p256 sha256=<the key's fingerprint>\n"
#   TPM2B_PUBLIC | TPM2B_PRIVATE | TPM2B_ENCRYPTED_SECRET      (tpm2_duplicate's -u, -r, -s)
# The fingerprint covers the key's POINT only, so the rest of the parent's public area (the template,
# which decides the outer wrap's cipher) is never read from the medium: it is rebuilt here from the
# template below and the verified point. It must stay the one seal-hsm-pin.sh --init-import-key creates.
# The DER SubjectPublicKeyInfo of an uncompressed P-256 point: these 26 bytes, 04, X (32), Y (32).
PIN_IMPORT_P256_SPKI_PREFIX=3059301306072a8648ce3d020106082a8648ce3d030107034200
# TPM2B_PUBLIC up to the point: size 90, type ECC, nameAlg SHA-256, attributes
# fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|restricted|decrypt (0x00030472), empty
# authPolicy, AES-128-CFB, scheme NULL, curve NIST P-256, kdf NULL.
PIN_IMPORT_PARENT_TEMPLATE=005a0023000b000304720000000600800043001000030010
pin_blob_for() {
  local src="$1" typed="$2" out="$3" fp pub hex d rc errout line
  # A refusal must leave NO blob: an earlier attempt's file at the same name could be copied to the
  # wrong host as if it were this one.
  rm -f "$out"
  # The PIN file and the key copy go in the RAM workdir and nowhere else: no fallback to /tmp (a disk,
  # perhaps, and not what cleanup() removes).
  [ -n "${WORK:-}" ] && [ -d "$WORK" ] && [ ! -L "$WORK" ] \
    || { err "the RAM workdir (WORK) is not set up: refusing to write a PIN anywhere else. Nothing was encrypted."; return 1; }
  [ -r "$src" ] || { err "cannot read the public key $src"; return 1; }
  command -v tpm2_duplicate >/dev/null 2>&1 \
    || { err "tpm2_duplicate (tpm2-tools) is required to wrap a PIN to a host's TPM; it runs with no TPM (--tcti none)"; return 1; }
  # Read the key ONCE into the RAM workdir, as canonical DER, and use only that copy: a file or
  # symlink on removable media could change between the fingerprint check and the wrapping.
  pub="$(mktemp "$WORK/import-pub.XXXXXX")" || return 1
  openssl pkey -pubin -in "$src" -outform der -out "$pub" 2>/dev/null || { err "$src is not a public key"; rm -f "$pub"; return 1; }
  fp="$(sha256sum < "$pub" | cut -d' ' -f1)"
  [ -s "$pub" ] || { err "$src is not a public key"; rm -f "$pub"; return 1; }
  typed="$(tr 'A-F' 'a-f' <<< "${typed//[[:space:]:]/}")"
  [[ "$typed" =~ ^[0-9a-f]{16,64}$ ]] || { err "type at least the first 16 hex characters of the fingerprint you wrote down"; rm -f "$pub"; return 1; }
  [ "${fp:0:${#typed}}" = "$typed" ] || { err "fingerprint MISMATCH: this public key is not the one you recorded at the host. Nothing was encrypted."; rm -f "$pub"; return 1; }
  hex="$(od -An -tx1 -v "$pub" | tr -d ' \n')"
  rm -f "$pub"
  if [ "${#hex}" != 182 ] || [ "${hex:0:54}" != "${PIN_IMPORT_P256_SPKI_PREFIX}04" ]; then
    err "$src is not an ECC P-256 public key. A host's import key made before regalia-kms#671 is RSA-3072:"
    err "  re-run seal-hsm-pin.sh --init-import-key --replace-import-key on that host (a new fingerprint), or type its PIN there. Nothing was encrypted."
    return 1
  fi
  d="$(mktemp -d "$WORK/pin-blob.XXXXXX")" || return 1
  chmod 700 "$d"
  printf '%b' "$(sed 's/../\\x&/g' <<< "${PIN_IMPORT_PARENT_TEMPLATE}0020${hex:54:64}0020${hex:118:64}")" > "$d/parent"
  # tpm2_duplicate seeks its input, so the PIN is a 0600 file in the RAM workdir (where pins.env
  # already is), removed as soon as the tool returns
  if ! (umask 077; cat <&3 > "$d/pin"); then
    err "the PIN could not be read for $src. Nothing was encrypted."; rm -rf "$d"; return 1
  fi
  # Exactly one line of 6-16 ASCII digits, no newline: a SmartCard-HSM user PIN (6-16) or a YubiKey PIV
  # PIN (6-8), as seal-hsm-pin.sh accepts them. Checked in the file, so the PIN reaches no argv.
  if [ ! -s "$d/pin" ] || [ "$(wc -l < "$d/pin" | tr -d ' ')" != 0 ] || ! LC_ALL=C grep -Eqx '[0-9]{6,16}' "$d/pin"; then
    err "the PIN for $src is empty or not 6-16 digits (no newline). Nothing was encrypted."; rm -rf "$d"; return 1
  fi
  # TSS2_LOG at trace would have the TSS log marshalled buffers (the sealed PIN, in hex) to stderr or to
  # TSS2_LOGFILE, which the whole-PIN filter below would not catch: neither reaches the tool
  errout="$(env -u TSS2_LOG -u TSS2_LOGFILE tpm2_duplicate --tcti none -U "$d/parent" -G keyedhash -k "$d/pin" -a 'userwithauth|noda' \
    -u "$d/obj.pub" -r "$d/obj.dpriv" -s "$d/obj.seed" 2>&1 >/dev/null)"; rc=$?
  # What the tool said is shown only on failure, and with every line that holds the PIN removed (the
  # patterns come from the PIN file itself, never argv): it can then reach no terminal or log.
  # Matching the whole PIN is enough: tpm2_duplicate only seals the -k file and has no path that prints
  # it, so this is a backstop against a verbatim echo, and a 4-digit-substring rule would drop ordinary
  # diagnostics (response codes, offsets) while still missing an encoded copy (hex, base64).
  errout="$(LC_ALL=C grep -v -F -f "$d/pin" <<< "$errout" || true)"
  rm -f "$d/pin"
  if [ "$rc" != 0 ]; then
    err "wrapping to $src failed (tpm2_duplicate exit $rc):"
    while IFS= read -r line; do [ -n "$line" ] && err "  tpm2_duplicate: $line"; done <<< "$errout"
    rm -rf "$d"; return 1
  fi
  { printf 'regalia-pin-blob v2 tpm2-import nist-p256 sha256=%s\n' "$fp"; cat "$d/obj.pub" "$d/obj.dpriv" "$d/obj.seed"; } > "$out" \
    || { err "cannot write $out"; rm -rf "$d"; rm -f "$out"; return 1; }
  rm -rf "$d"
  [ -s "$out" ] || { err "empty blob"; rm -f "$out"; return 1; }
}

# Offer, at the end of step 0 (after the PINs are loaded, from either source: generated, chosen or the
# hand-edited file), to write each HSM's PIN as a TPM import blob for its KMS host. Optional:
# a host commissioned later gets its PIN typed from the PIN card instead (seal-hsm-pin.sh fallback).
offer_pin_blobs() {
  local -n _vals="$1"; local tty=/dev/tty a pub typed dir="$WORK/pin-blobs" dev label field file
  read -r -p "   Write PINs as encrypted blobs for KMS hosts already commissioned (TPM import)? [y/N] " a <"$tty"
  [ "$a" = y ] || [ "$a" = Y ] || return 0
  mkdir -p "$dir"
  # Every HSM user PIN and every YubiKey PIV PIN the KMS uses unattended; each one goes to the host
  # that will hold that device (regalia-kms seal-hsm-pin.sh --from-blob, with --serial or --yubikey).
  for dev in $(for h in $HSMS; do printf 'hsm:%s ' "$h"; done; for y in $YUBIKEYS; do printf 'yubikey:%s ' "$y"; done); do
    case "$dev" in
      hsm:*)     label="HSM $(tr a-z A-Z <<< "${dev#hsm:}")";         field="hsm_${dev#hsm:}_user_pin";     file="pin-hsm_${dev#hsm:}.blob" ;;
      yubikey:*) label="YubiKey $(tr a-z A-Z <<< "${dev#yubikey:}")"; field="yubikey_${dev#yubikey:}_piv_pin"; file="pin-yubikey_${dev#yubikey:}.blob" ;;
    esac
    read -r -p "   public key file of the host for $label (empty to skip): " pub <"$tty"
    [ -n "$pub" ] || continue
    read -r -p "   first 16+ hex of its fingerprint, from your handwritten note: " typed <"$tty"
    if pin_blob_for "$pub" "$typed" "$dir/$file" 3< <(printf '%s' "${_vals[$field]}"); then
      info "   $dir/$file written: copy it to that host (any medium; only its TPM can open it), then"
      info "   sudo deploy/seal-hsm-pin.sh --id … $([ "${dev%%:*}" = yubikey ] && echo '--yubikey <serial>' || echo '--serial <serial>') --pcrs … --from-blob $file"
    else
      warn "   no blob for $label: seal its PIN at the host from the PIN card instead."
    fi
  done
}

# sle4442-manager is a Python program started through its "#!" line, so nothing on its command line
# says how Python is to run: PYTHONPATH and the user's site-packages would reach a process that holds a
# share and the card's PSC. It is therefore started through its own interpreter with -Es (no PYTHON*
# variables, no user site-packages). A stand-in that is not Python (the test suites' model) runs as is.
#   sle4442_command   prints the command words to run it (for a command line built as text)
#   sle4442 <args>    runs it
sle4442_command() {
  local tool first interp word
  tool="$(command -v sle4442-manager)" || { printf 'sle4442-manager'; return 1; }
  IFS= read -r first < "$tool" || first=""
  interp=""
  if [ "${first:0:2}" = '#!' ]; then
    # The words of the "#!" line. Through env (with or without -S), the interpreter is the word after
    # it. It counts as Python only if its NAME is python, python3 or python3.N: a shell whose path or
    # arguments merely contain those letters must not be handed -Es.
    local -a words; read -r -a words <<< "${first:2}"
    set -- "${words[@]}"
    case "${1:-}" in */env|env) shift; [ "${1:-}" = -S ] && shift;; esac
    word="${1:-}"
    [[ "${word##*/}" =~ ^python(3(\.[0-9]+)?)?$ ]] && interp="$word"
  fi
  if [ -n "$interp" ]; then printf '%q -Es %q' "$interp" "$tool"; else printf '%q' "$tool"; fi
}
sle4442() { local cmd; cmd="$(sle4442_command)" || return 127; eval "$cmd \"\$@\""; }

# The tier-0 payload's credential lines: one "name: value" per field of PIN_FIELDS, from the variables
# step 0 loaded. A function so that a test can call it with known values and see every field come out.
payload_pin_lines() { local k; for k in $PIN_FIELDS; do printf '%s: %s\n' "$k" "${!k-}"; done; }

# Write $WORK/pins.env from generated values (and, if the operator chooses, typed day-to-day PINs).
generate_pins() {
  local pfile="$1" tty=/dev/tty k v v2 typed_day=0
  if ! { : </dev/tty; } 2>/dev/null; then
    err "generating credentials needs a terminal: the day-to-day PINs must be shown and copied by hand."
    return 1
  fi
  local -A val
  local h; for h in $HSMS; do val[hsm_${h}_so_pin]="$(gen_secret hex:16)"; done
  val[escrow_mac_key]="$(gen_secret hex:32)"
  local t; for t in $KMS_HOSTS; do val[tpm_${t}_lockout_auth]="$(gen_secret paper:20)"; val[luks_${t}_recovery_key]="$(gen_secret recovery:256)"; done
  local y; for y in $YUBIKEYS; do
    val[yubikey_${y}_piv_puk]="$(gen_secret digits:8)"; val[yubikey_${y}_mgmt_key]="$(gen_secret hex:48)"
  done
  info "Generated: every HSM SO-PIN and every YubiKey PUK and management key. They are NOT shown: they go"
  info "only into the encrypted tier-0 payload (any $(K) of the $(N) shares open it)."
  info "Generated too, and shown once each at the end of this step: the escrow MAC key, each KMS"
  info "host's TPM lockout authorization, and each KMS host's disk recovery key."
  info "Day-to-day PINs (every HSM and every YubiKey): GENERATED (random, shown once for the PIN card),"
  info "or CHOSEN by you, typed hidden. A chosen PIN must be 10-15 digits for an HSM and 8 for a YubiKey,"
  info "different on every device, and not guessable: no repeated digit, run, short pattern or date."
  local a; read -r -p "   type the $(wc -w <<< "$DAY_PINS") day-to-day PINs (every HSM and every YubiKey) yourself instead of generating them? [y/N] " a <"$tty"
  if [ "$a" = y ] || [ "$a" = Y ]; then
    typed_day=1
    local why other dup
    for k in $DAY_PINS; do
      while :; do
        read -r -s -p "   $k (hidden): " v <"$tty"; echo
        read -r -s -p "   $k again: " v2 <"$tty"; echo
        [ "$v" = "$v2" ] || { err "the two entries differ — again."; continue; }
        case "$k" in
          hsm_?_user_pin) [[ "$v" =~ ^[0-9]{10,15}$ ]] || { err "an HSM user PIN is 10-15 digits (10 tries need 10 digits) — again."; continue; } ;;
          yubikey_?_piv_pin) [[ "$v" =~ ^[0-9]{8}$ ]] || { err "a YubiKey PIN is 8 digits — again."; continue; } ;;
        esac
        why="$(weak_pin_reason "$v")"
        [ -z "$why" ] || { err "that PIN is refused: $why — choose another."; continue; }
        # Each device has its own PIN (REQUIREMENTS A6): one site's PIN must not open another's card.
        dup=""; for other in "${!val[@]}"; do
          case "$other" in *_user_pin|*_piv_pin) [ "${val[$other]}" = "$v" ] && dup="$other";; esac
        done
        [ -z "$dup" ] || { err "that PIN is already used for another device; every device needs its own — again."; continue; }
        val[$k]="$v"; break
      done
    done
    v=""; v2=""; why=""
  else
    # HSM user PINs: 10 digits, for the production 10-try counter (ADR-0002 D15, PLAN.md 1.3). A
    # YubiKey PIN is at most 8 characters.
    for h in $HSMS; do val[hsm_${h}_user_pin]="$(gen_secret digits:10)"; done
    for y in $YUBIKEYS; do val[yubikey_${y}_piv_pin]="$(gen_secret digits:8)"; done
  fi
  ( umask 077
    { echo "# generated by ceremony.sh step 0 ($(date -u +%FT%TZ)); RAM-only workdir; never echoed"
      for k in $PIN_FIELDS; do
        printf '%s=%s\n' "$k" "${val[$k]}"
      done; } > "$pfile" )
  # The paper PIN card (ADR-0002 D16), in both modes: a blank form with a row per device, filled in
  # by hand. The printer sees only the blank form, never a PIN. A chosen PIN still goes on the card:
  # an HSM's user PIN cannot be reset (PIN reset is disabled, D15), so a forgotten one costs a key
  # restore from the k-of-n shares.
  local card="$WORK/pin-card.ps"
  if python3 -Es "$HERE/pin-card-form.py" -o "$card" --hsms "$(tr ' ' ',' <<< "$HSMS")" --yubikeys "$(tr ' ' ',' <<< "$YUBIKEYS")" \
       --hosts "$(tr ' ' ',' <<< "$KMS_HOSTS")"; then
    if [ -n "${PRINTER:-}" ]; then
      run "lp -d '$PRINTER' '$card'" <"$tty" && info "blank PIN card sent to $PRINTER (it holds no PIN)"
    else
      warn "no printer set — print the blank PIN card yourself (no PIN in it): lp -d <queue> $card"
    fi
  else
    warn "could not build the blank PIN card; use a plain sheet, one line per device"
  fi
  if [ "$typed_day" = 1 ]; then
    warn "Write the PINs you chose on the PIN card too, then seal it in its envelope: an HSM user PIN"
    warn "cannot be reset, and a forgotten one costs a key restore from the k-of-n shares."
  else
    warn "Next: each day-to-day PIN is shown ONCE. Write it on your PIN card by hand. Make sure nobody"
    warn "else can see this screen, and no camera points at it."
    for k in $DAY_PINS; do show_day_pin "$k" "${val[$k]}" || { rm -f "$pfile"; err "no PIN file kept — run step 0 again."; return 1; }; done
  fi
  # In both modes: the escrow MAC key is generated, and the PIN card is where the owner keeps it.
  warn "The escrow MAC key is shown ONCE: write it on the PIN card's ESCROW MAC KEY row (32 hex). Every"
  warn "later PIN escrow asks for it; without it, a PIN change can only be escrowed by a new ceremony."
  show_day_pin escrow_mac_key "${val[escrow_mac_key]}" || { rm -f "$pfile"; err "no PIN file kept — run step 0 again."; return 1; }
  # In both modes too: each KMS host's TPM lockout authorization, for the second page of the card.
  warn "Each KMS host's TPM lockout authorization is shown ONCE: write it on the KMS HOST CARD (page 2),"
  warn "20 characters, capitals and digits. It is typed at that host's console when its TPM is"
  warn "commissioned (regalia-kms tpm-lockout.sh --set). Copy it EXACTLY: at the host, ONE wrong attempt"
  warn "blocks that TPM's lockout hierarchy for a day, the right value included."
  for k in $TPM_AUTHS; do show_day_pin "$k" "${val[$k]}" "the KMS HOST CARD (page 2)" exact || { rm -f "$pfile"; err "no PIN file kept — run step 0 again."; return 1; }; done
  # And each KMS host's disk recovery key, for the third page: a card of its own, sealed apart.
  warn "Each KMS host's DISK RECOVERY KEY is shown ONCE: write it on the KMS HOST RECOVERY CARD (page 3),"
  warn "8 groups of 8 lower-case letters. THE DASHES ARE PART OF THE KEY: type them back, and type them"
  warn "at the host. It opens that host's disk BY ITSELF, with no TPM and no other site: seal this page"
  warn "in its own envelope, apart from the servers and from the other cards."
  for k in $LUKS_KEYS; do show_day_pin "$k" "${val[$k]}" "the KMS HOST RECOVERY CARD (page 3)" exact "lower-case letters and dashes" || { rm -f "$pfile"; err "no PIN file kept — run step 0 again."; return 1; }; done
  for k in "${!val[@]}"; do val[$k]=""; done
  info "PIN file written (0600, RAM-only workdir)."
}

step_set_pins() {
  b "Step 0 — set HSM PIN defaults from a file"
  info "Mode: $CEREMONY_MODE"
  info "Tier-0 payload has $(wc -w <<< "$PIN_FIELDS") PIN fields. In DEV mode they hold the pico-hsm-tool docs'"
  info "example values. In PROD mode the ceremony refuses to start the tier-0 payload step while"
  info "any of them still holds a recognised dev default, so this step loads fresh values from a"
  info "file. The file is RAM-only (workdir on tmpfs); no PIN is read from disk after the wizard"
  info "exits. The mode is logged, and the gate below is the production version of the guard."
  local pfile="$WORK/pins.env"
  if [ ! -s "$pfile" ]; then
    # read -p prints its prompt on stderr, so the no-terminal case is tested first, not silenced.
    local how=e
    if { : </dev/tty; } 2>/dev/null; then
      read -r -p "   (g) generate the credentials (recommended)  or  (e) type them all into a file by hand? [g/e] " how </dev/tty
    fi
    if [ "$how" != e ] && [ "$how" != E ]; then
      generate_pins "$pfile" || return 1
      state_pins_generated_this_run=1
    fi
  fi
  if [ ! -s "$pfile" ]; then
    cat > "$pfile" <<'EOF'
# HSM PIN defaults — one line per field, format: KEY=value
# Pin file is read once at step 0; the wizard consumes it and never echoes the values.
# Pin fields the tier-0 payload step reads:
#   hsm_{a,b,c}_user_pin, hsm_{a,b,c}_so_pin,
#   yubikey_{a,b,c}_piv_pin, yubikey_{a,b,c}_piv_puk, yubikey_{a,b,c}_mgmt_key,
#   escrow_mac_key (32 hex: generate it with `openssl rand -hex 16`, write it on the PIN card's
#   ESCROW MAC KEY rows; it authenticates every later PIN escrow),
#   tpm_{a,b,c}_lockout_auth (each KMS host's TPM lockout authorization: 16-32 printable characters,
#   no space; write each on the KMS HOST CARD. At the host, one wrong attempt blocks it for a day),
#   luks_{a,b,c}_recovery_key (each KMS host's disk recovery key, in systemd's format: 8 groups of 8
#   letters from cbdefghijklnrtuv with a dash between groups, lower case; write each on the KMS HOST
#   RECOVERY CARD. It opens that host's disk by itself. NEVER invent one by hand: the host enrols it
#   on the assumption of 256 random bits. Generate each with: escrow/pin-escrow.sh --new-recovery-key)
# HSM user PINs are 10-15 digits (a 10-try counter), SO-PINs exactly 16 hex digits.
  #
  # DEVICES A, B AND C ARE THE THREE PRODUCTION NITROKEYS (ADR-0002 D17). The staging Pico is NOT
  # one of them and stays out of this file: staging holds only throwaway keys, so its PINs need no
  # k-of-n custody, and a Pico NEVER holds a real key. Provision it in its own run. (PLAN.md 3.4)
# Edit in place. The wizard reads it but never echoes the values.
EOF
    chmod 600 "$pfile"
    show "\${EDITOR:-nano} '$pfile'"
    ask "open the editor?" && "${EDITOR:-nano}" "$pfile"
  fi
  [ -s "$pfile" ] || { err "PIN file is empty — aborting before any PIN-credentialed step."; return 1; }

  # Source the file into the workdir vars. The vars are local to this fn — they do not leak into
  # the app tier or any subprocess beyond the tier-0 payload step.
  failing_keys=""
  while IFS='=' read -r k v; do
    # Only the names in PIN_FIELDS are ever assigned (the eval is over a known name, never input).
    case " $PIN_FIELDS " in
      *" $k "*)
        fail_ceremony_default_pin "$k" "$v" || failing_keys="$failing_keys $k"
        eval "$k=\$v"
        ;;
    esac
  done < "$pfile"
  if [ -n "$failing_keys" ]; then
    err "One or more PIN fields failed the dev-default guard. Aborting:"
    for k in $failing_keys; do err "  - $k"; done
    return 1
  fi
  check_credential_separation || return 1
  # The escrow MAC key's check value (not secret) for the archive disc: escrow/pin-escrow.sh compares
  # the key typed from the PIN card with it, so a mistyped key cannot produce an escrow file that
  # recovery would then reject. The key reaches Python on standard input, never argv.
  python3 -Es "$HERE/escrow/pin_escrow_mac.py" kcv <<< "${escrow_mac_key:-}" > "$WORK/escrow-mac.kcv" 2>/dev/null \
    || { rm -f "$WORK/escrow-mac.kcv"; err "cannot compute the escrow MAC key's check value"; return 1; }
  # TPM import blobs, from whichever source the PINs came (needs a terminal: every key is
  # authenticated by a typed fingerprint).
  if { : </dev/tty; } 2>/dev/null; then
    local -A loaded=()
    for k in $DAY_PINS; do loaded[$k]="${!k}"; done
    offer_pin_blobs loaded
    for k in "${!loaded[@]}"; do loaded[$k]=""; done
  fi
  # Mark steps 7 (and 9, which loads the keys into a serializer) as "needs step 0 first".
  state_step0_done=1
  info "PIN file loaded. Tier-0 payload steps will use these values, not the template."
  info "The file is removed when the workdir is shredded on exit."
}

step_payload() {
  # Step-0 gate — refuse to start the tier-0 payload unless the operator has loaded real PINs
  # via the menu's step 0. In PROD mode step 0's default-PIN guard already failed-fast on the
  # dev fixtures; this catches the DEV-mode case where the operator is intentionally running with
  # defaults but never actually filled a real values file. The same flag is set by step_set_pins
  # so either mode flips the gate.
  if [ "${state_step0_done:-0}" != 1 ]; then
    err "This step requires PIN defaults loaded from a file. Run step 0 (set HSM PINs) first."
    err "It is a fast, fail-closed step that produces zero secrets and only protects step 7 from"
    err "shipping the docs' example PINs to a token that holds real funds."
    return 1
  fi
  b "Tier-0 recovery payload — encrypt, then emit archival QR codes"
  # WHAT THIS IS FOR: the Shamir shares reconstruct ONE secret. The platform needs many, and
  # most of them ROTATE — vault.sops.yaml holds ~45 and the workflows ~59. Stamping those onto
  # metal and sealed discs would guarantee a stale archive that hands a future recoverer dead
  # credentials. So this payload carries ONLY the roots that never rotate, and everything else
  # is recovered THROUGH them: the breakglass age key decrypts vault.sops.yaml straight from
  # git, so those 45 stay current without ever being archived.
  #
  # NO NEW KEY, NO CIRCULARITY: the payload is encrypted TO the breakglass age RECIPIENT, whose
  # SECRET key step_shamir already splits 4-of-6. One threshold opens both the vault and this
  # payload. The payload therefore must NOT contain the breakglass secret key itself — that is
  # what the Shamir shares are for, and a copy in here would be a key locked inside its own box.
  info "Contents (non-rotating roots only — everything else recovers through the age key):"
  info "  both wallet mnemonics · ops age key · API_KEY_HASH_SECRET"
  info "  HSM User/SO PINs (per device) · SLE-4442 PSC · YubiKey PIV PIN/PUK/mgmt key"
  warn "Do NOT put the BREAKGLASS age secret key in here — it is the key that OPENS this file."
  warn "Do NOT put rotating credentials in here — they will be wrong within months and a"
  warn "recoverer cannot tell a stale value from a live one."

  local recip="${BREAKGLASS_RECIPIENT:-}"
  # The key generated in step 3 (option g) left its public recipient in the RAM workdir.
  [ -z "$recip" ] && [ -s "$WORK/breakglass.recipient" ] && recip="$(cat "$WORK/breakglass.recipient")"
  if [ -z "$recip" ]; then
    # The RECIPIENT is a public key — safe to read at the terminal, unlike anything else here.
    read -r -p "   breakglass age RECIPIENT (age1…): " recip
  fi
  # Validate STRICTLY, not just the prefix. $recip is interpolated into a command string that
  # run() executes with eval; a value containing a quote or shell metacharacter would break the
  # quoting and could inject. A real age recipient is bech32: age1 + [0-9a-z] only, so anything
  # outside that alphabet is either a paste accident or an attack, and both must stop here.
  # ORDER MATTERS: diagnose the most specific mistake first. A pasted SECRET key is the
  # dangerous, plausible slip and deserves its own explicit warning; falling through to the
  # generic bech32 message would technically still refuse, but would lose the one instruction
  # the operator most needs to see.
  case "$recip" in
    AGE-SECRET-KEY-1*|age-secret-key-1*|AGE-SECRET-KEY-PQ-1*|age-secret-key-pq-1*)
       err "that is not an age recipient (must start with 'age1'). If you pasted a SECRET key"
       err "(AGE-SECRET-KEY-1… or AGE-SECRET-KEY-PQ-1…) STOP: encrypting to a secret key is not possible, and the secret"
       err "key must never be typed at a terminal that may be recorded."; return 1;;
    age1*[!0-9a-z]*|*[!0-9a-z]*)
       err "that is not an age recipient: it contains characters outside bech32 ([0-9a-z])."
       err "Refusing: this value is executed inside a quoted command string, so whitespace,"
       err "quotes or shell metacharacters could break quoting or inject a command."
       return 1;;
    age1*) : ;;
    *) err "that is not an age recipient (must start with 'age1'). If you pasted a SECRET key"
       err "(AGE-SECRET-KEY-1… or AGE-SECRET-KEY-PQ-1…) STOP: encrypting to a secret key is not possible, and the secret"
       err "key must never be typed at a terminal that may be recorded."; return 1;;
  esac

  local plain="$WORK/payload.txt" enc="$WORK/payload.age" qrdir="$WORK/payload-qr"
  if [ ! -s "$plain" ]; then
    # Template with EMPTY values: the operator fills it in the editor, inside the RAM workdir,
    # so no value ever reaches argv, the shell history, or this script's output. The PIN
    # PIN fields are PRE-FILLED from step 0 (the operator's PIN file) so the operator does NOT
    # edit those lines — they are the dev-default footgun, and shipping them to a real Nitrokey by
    # accident is the failure mode this whole step prevents. The operator edits only the four
    # recovery-root lines.
    cat > "$plain" <<TPL
# EXAMPLE SERVICE — TIER-0 RECOVERY ROOTS
# Fill in the four values below. Delete any line you are not using. NEVER add the breakglass
# age SECRET key (it is what decrypts this file) or any credential that rotates.
# The HSM PIN fields below are pre-populated from step 0; do NOT edit them.
derivation_wallet_mnemonic_v2:
funding_wallet_mnemonic_v2:
ops_age_key:
API_KEY_HASH_SECRET:
$(payload_pin_lines)
$(for y in $YUBIKEYS; do s=""; for k in "${!YK_SET_OF[@]}"; do [ "${YK_SET_OF[$k]}" = "$y" ] && s="$k"; done; printf 'yubikey_%s_serial: %s\n' "$y" "$s"; done)
sle4442_psc:
TPL
    chmod 600 "$plain"
    info "Template written to $plain (RAM only). The $(wc -w <<< "$PIN_FIELDS") PIN fields are pre-populated"
    info "from step 0. Fill in the four recovery-root lines above the PIN block:"
    info "  derivation_wallet_mnemonic_v2, funding_wallet_mnemonic_v2, ops_age_key, API_KEY_HASH_SECRET"
    show "\${EDITOR:-nano} '$plain'"
    ask "open the editor?" && "${EDITOR:-nano}" "$plain"
  fi
  [ -s "$plain" ] || { err "payload is empty — nothing to archive."; return 1; }

  # FAIL CLOSED on an unfilled template. A payload of bare labels with no values encrypts and
  # prints perfectly, and the mistake only surfaces at recovery when it is far too late.
  if ! grep -qE '^[a-zA-Z_0-9]+:[[:space:]]*[^[:space:]]' "$plain"; then
    err "no filled-in values found in $plain — every line is still an empty label."
    err "Refusing to archive an empty payload that would look valid until recovery day."
    return 1
  fi
  # Refuse the one value that must never be in here. A breakglass secret key inside a file
  # encrypted TO that same key is unrecoverable by construction.
  # The generated breakglass key itself is never allowed in, whatever the override says: it is the
  # key that opens this file. PAYLOAD_ALLOW_AGE_SECRET only skips the question about a DIFFERENT key.
  # The pattern comes from a file descriptor (-f), never argv: the identity must not show in ps.
  if [ -s "$WORK/breakglass.key" ] && grep -qFf <(grep '^AGE-SECRET-KEY' "$WORK/breakglass.key") "$plain"; then
    err "the BREAKGLASS secret key is in the payload: it would be locked inside the file it opens. Remove it."
    return 1
  fi
  if grep -qE 'AGE-SECRET-KEY-(PQ-)?1' "$plain" && [ "${PAYLOAD_ALLOW_AGE_SECRET:-0}" != 1 ]; then
    warn "an age secret key (AGE-SECRET-KEY-1… or AGE-SECRET-KEY-PQ-1…) is present in the payload."
    warn "If that is the BREAKGLASS key, STOP — it would be locked inside the file it opens."
    warn "If it is the OPS key (a different key), that is intended and safe."
    ask "is it the OPS key (NOT breakglass)?" || { err "aborting — remove the breakglass key."; return 1; }
  fi

  run "age -a -r '$recip' -o '$enc' '$plain'" \
    || { err "encryption failed or was skipped — nothing was archived."; return 1; }
  [ -s "$enc" ] || { err "age produced an empty file — do NOT proceed."; return 1; }

  run "python3 -Es '$HERE/payload-qr.py' --split '$enc' --outdir '$qrdir' --threshold $(K) --shares $(N)" \
    || { err "QR emission failed — the payload has no paper copy."; return 1; }

  # ROUND-TRIP PROOF. An encrypted payload nobody has ever decrypted is not a backup. If the
  # operator has the breakglass identity to hand (dry run, or the reconstructed key during a
  # drill), prove the whole chain rebuilds the exact plaintext before anything is printed.
  if [ -s "$WORK/breakglass.key" ]; then
    info "Verifying the full chain: QR chunks -> payload.age -> decrypt -> original…"
    if python3 -Es "$HERE/payload-qr.py" --join "$qrdir/chunks.txt" --out "$WORK/rebuilt.age" >/dev/null 2>&1 \
       && age -d -i "$WORK/breakglass.key" "$WORK/rebuilt.age" > "$WORK/rebuilt.txt" 2>/dev/null \
       && cmp -s "$plain" "$WORK/rebuilt.txt"; then
      info "   ROUND-TRIP PROVEN — the QR codes rebuild and decrypt to the exact payload."
      rm -f "$WORK/rebuilt.age" "$WORK/rebuilt.txt"
    else
      err "ROUND-TRIP FAILED — the emitted QR codes did NOT rebuild+decrypt to the payload."
      err "Do NOT print or distribute these sheets. Investigate before proceeding."
      rm -f "$WORK/rebuilt.age" "$WORK/rebuilt.txt"
      return 1
    fi
  else
    warn "no $WORK/breakglass.key present — emitted WITHOUT a decrypt round-trip proof."
    warn "Before trusting these sheets, prove one: reconstruct the key from 4 shares, then"
    warn "  payload-qr.py --join payload-qr/chunks.txt --out r.age && age -d -i key r.age"
  fi

  info "QR symbols + INSTRUCTIONS.txt are in $qrdir"
  warn "PRINT the symbols AND INSTRUCTIONS.txt on archival (cotton rag) stock with the LASER"
  warn "printer — toner is fused plastic, inkjet dye fades and runs. Store the sheets FLAT:"
  warn "toner cracks along a fold, and a fold through a symbol is the realistic failure mode."
  warn "The archive disc gets payload.age itself (step 4); the chip cards get a SHARE, not this"
  warn "payload — an SLE-4442 holds 256 bytes and this file is several times that."
  if [ -n "$PRINTER" ] && ask "print the QR sheet (INSTRUCTIONS.txt + every symbol) to $PRINTER now?"; then
    run "lp -d '$PRINTER' '$qrdir/INSTRUCTIONS.txt' '$qrdir'/qr-*.png" \
      || warn "printing failed — print $qrdir/INSTRUCTIONS.txt and $qrdir/qr-*.png yourself"
  fi
  # SCAN-BACK: the checks above prove the PNG files; the sheet is what survives. A printer that
  # scales, crops or drops a page produces paper that looks right and rebuilds nothing.
  local _sb=0; scan_back_payload "$enc" || _sb=$?
  case "$_sb" in
    0) info "   the PRINTED sheet rebuilds payload.age byte-for-byte." ;;
    2) warn "the printed sheet was NOT scanned back; it is unproven until it is." ;;
    *) err "the printed sheet does NOT rebuild payload.age — reprint and scan again before relying on it."; return 1 ;;
  esac
  info "Payload archived. $enc will be shredded with the workdir on exit."
}

# Read the user-PIN retry counter from sc-hsm-tool's info block. Returns "?" when it cannot be
# determined — deliberately NOT 0 or 3, because a guessed counter in an error message is worse than
# an honest unknown. NOTE (PLAN.md 1.3): the true default is UNRECONCILED — Nitrokey's factsheet
# says the device locks after 15 attempts, OpenSC documents 3. This reads what the card reports.
hsm_pin_tries_left() {
  local out n
  out="$(perl -e 'alarm 20; exec @ARGV' -- sc-hsm-tool 2>/dev/null)" || { echo "?"; return 0; }
  n="$(printf '%s' "$out" | grep -oiE 'user PIN tries left[^0-9]*[0-9]+' | grep -oE '[0-9]+$' | head -1)"
  # The fallback lives HERE, not at the call sites: a caller that forgets `|| echo "?"` would
  # otherwise print an empty string into an error message, which reads as "0 tries left".
  [ -n "$n" ] && echo "$n" || echo "?"
}

# shellcheck disable=SC2120  # the parameter is OPTIONAL (the mnemonic file, defaulted to $WORK/funding.mnemonic); the menu calls this with none, which is the intended path
step_hsm_import() {
  b "Import the seed-derived funding key into the HSM (supported custody path)"
  # THE POINT: the key is derived FROM the seed that lives 4-of-6 on metal, so the HSM protects
  # it in operation without ever becoming part of the recovery path. Lose every device and the
  # cost is an import, not the funds — which is the property born-in-HSM cannot give.
  #
  # OpenSC CANNOT do this import (sc_hsm_store_key is a stub returning SC_ERROR_NOT_SUPPORTED,
  # and Nitrokey state pkcs15-init is unsupported on this card). The documented path is a
  # PKCS#12 container imported under a DKEK via CardContact's Smart Card Shell:
  #   docs.nitrokey.com/nitrokeys/features/hsm/import-keys-certs
  # So this step builds and verifies the container, then hands off to scsh. The card-side import
  # is driven by the operator; everything either side of it is checked here.
  #
  # PROVEN ON A PICO, NOT ON A NITROKEY — and the gate stays shut for that reason, not the old one.
  #
  # The previous text here said secp256k1 import was "not yet proven on hardware". That is no
  # longer true: it was proven on 2026-07-29 on a Pico HSM (firmware 6.6), and the long-standing
  # SW=6400 turned out to be a zero-valued DKEK in our own hsm-auto-import.js rather than a card or
  # curve limitation (#573). Leaving the old wording in place was actively harmful: an operator who
  # read "not proven on hardware", repeated the Pico drill, and saw it pass would reasonably
  # conclude the gate's condition was satisfied — and open it for REAL custody on the strength of a
  # different device's firmware.
  #
  # The Pico is an open-source reimplementation. The Nitrokey HSM 2 runs NXP firmware: a separate
  # implementation of the same spec, which is exactly the kind of difference that has already
  # bitten us once here (the ATR/THSM1 check we believed distinguished the two devices does not).
  # So the remaining condition is narrow and specific: repeat the drill on a SCRATCH Nitrokey.
  if [ "${CEREMONY_ALLOW_HSM_IMPORT:-0}" != 1 ]; then
    err "HSM key import is proven on a PICO (2026-07-29) but NOT on a Nitrokey — gate is shut."
    err "The Nitrokey runs different (NXP) firmware; a Pico pass does not carry over to it."
    err "Prove it on a SCRATCH Nitrokey with a THROWAWAY key (no funds): derive a scratch"
    err "mnemonic, build a container, import it via scsh, then confirm the card reports the SAME"
    err "address. When THAT passes, re-run with CEREMONY_ALLOW_HSM_IMPORT=1."
    return 1
  fi

  command -v openssl >/dev/null || { err "openssl missing — cannot build the PKCS#12 container"; return 1; }
  local mfile="${1:-$WORK/funding.mnemonic}"
  if [ ! -s "$mfile" ]; then
    err "no mnemonic at $mfile. Run step 3 option (c) first, or place the recovered mnemonic"
    err "there. It is read from a FILE, never argv — argv leaks to ps and shell history."
    return 1
  fi

  # Container password: random, generated here, never typed and never shown. It protects the
  # PKCS#12 only between this step and the import, and both live in the RAM workdir.
  local pwfile="$WORK/p12.pw" p12="$WORK/funding.p12"
  [ -s "$pwfile" ] || { head -c 24 /dev/urandom | base64 | tr -d '\n=/+' > "$pwfile"; chmod 600 "$pwfile"; }

  local derived
  derived="$(python3 -Es "$HERE/seed-to-pkcs12.py" --mnemonic-file "$mfile" \
               --password-file "$pwfile" --out "$p12" 2>&1 | tee /dev/stderr \
               | grep -oE 'akash1[a-z0-9]+' | head -1)"
  [ -s "$p12" ] || { err "no PKCS#12 container was produced — aborting."; return 1; }
  [ -n "$derived" ] || { err "could not determine the derived address — aborting before import."; return 1; }
  info "Derived funding address: $derived"

  # THE PROCEDURE IS DESTRUCTIVE. Nitrokey's documented import flow includes "Initialize device"
  # to establish the DKEK domain, and they state plainly that the target must be treated as
  # scratch because its contents are ERASED. An operator who points this step at an in-service
  # card — the off-site clone, say — destroys a working key by following the instructions. The
  # guard probes the device ABOUT to be wiped and fails closed if it cannot enumerate it, so an
  # unreadable card is never mistaken for an empty one.
  warn "The documented SCSH import procedure INITIALISES (ERASES) the target device — Nitrokey:"
  warn "\"ensure nothing on the used Nitrokey HSM 2 is needed, it will be erased during the"
  warn "procedure\". Use a SCRATCH device, never one already in service."
  # ONE LABEL AND ONE DEVICE, DECIDED HERE AND USED EVERYWHERE BELOW. The import, the blank
  # check, the ATR fingerprint, the read-back and the sign proof must all name the same key on the
  # same card. A custom HSM_KEY_LABEL that reached only the importer would import successfully and
  # then fail both proofs against the literal 'akash-funding'; a non-default HSM_SLOT that reached
  # only the importer would write to one card while the guards inspected another — which is the
  # hazard test-fleet-device-selection.sh exists for, arriving from the other direction.
  local klabel="${HSM_KEY_LABEL:-akash-funding}"
  local reader="${HSM_READER:-0}"
  local p11sel=()
  [ -n "${HSM_SLOT:-}" ] && p11sel=(--slot "$HSM_SLOT")
  assert_expected_device "the import target" THSM1 "$reader" || return 1
  assert_hsm_blank "the import target" "pkcs11-tool ${p11sel[*]}" || {
    err "Refusing to import: the target already holds a funding key and the procedure would ERASE it."
    return 1
  }
  warn "The device must hold a DKEK domain — the SmartCard-HSM supports ONLY encrypted import."
  warn "Under this custody model the DKEK is just transport: losing it costs a re-import from"
  warn "the seed, not the funds."

  # THE IMPORT IS DRIVEN HERE NOW, WITH NO JVM (regalia#486). This step used to print
  # "scsh3gui # Key Manager -> Import from PKCS#12" and hand the card-side work to an operator
  # driving a Java GUI — which is why the ceremony image was expected to carry a JRE and an
  # unsigned vendor zip on the machine that mints keys. hsm-import-key-nojvm.sh does the same two
  # APDUs directly (UNWRAP KEY, then the PKCS#15 description) and writes the certificate with
  # pkcs11-tool, so nothing Java-shaped is needed on this host at all.
  #
  # The DKEK's password is RECONSTRUCTED from the share file, never typed: --create-dkek-share
  # --pwd-shares-threshold/-total generates it, splits it, and prints only the shares. Verified on
  # DENK0404144 (2026-09-21): a password rebuilt from shares 2,4,5,6 produced the same key check
  # value the card reported after being fed shares 1,2,3,4 — EDE4B653C8280D28.
  # HSM_IMPORTER exists so the emulator suite can model the import the way it already models the
  # card, and — more to the point — so it can ASSERT the import was attempted. Before this step
  # drove the import, test-hsm-import-step.sh could not tell whether one had happened at all; it
  # placed a key on a modelled card out of band and checked the proofs. A seam that is only a
  # default is not a weakening: an operator who can set this variable can edit this file.
  local importer="${HSM_IMPORTER:-$HERE/hsm-import-key-nojvm.sh}"
  if [ ! -r "$importer" ]; then
    err "hsm-import-key-nojvm.sh is missing next to this script — cannot import without it."
    err "Do NOT fall back to Smart Card Shell here: this image is not built to carry a JRE."
    return 1
  fi
  local shares="$WORK/dkek-shares.txt" pbe="$WORK/dkek.pbe" pinf="$WORK/hsm-user.pin"
  for f in "$pbe" "$shares"; do
    [ -s "$f" ] || { err "no $f — run the DKEK step first; the import has nothing to wrap under."; return 1; }
  done
  # The user PIN reaches the importer as a FILE, never argv: argv leaks to ps and shell history.
  [ -s "$pinf" ] || { ( umask 077; printf '%s' "${HSM_USER_PIN:-}" > "$pinf" ); }
  [ -s "$pinf" ] || { err "no HSM user PIN available for the import (set HSM_USER_PIN)"; return 1; }
  info "Importing the container onto the card (no Smart Card Shell, no JRE)…"
  if ! "$importer" --p12 "$p12" --pw-file "$pwfile" --id "${HSM_KEY_ID:-1}" \
        --label "$klabel" \
        --dkek "$pbe" --dkek-shares "$shares" \
        ${HSM_DKEK_SHARES_USE:+--dkek-shares-use "$HSM_DKEK_SHARES_USE"} \
        --pin-file "$pinf" --reader "$reader" ${HSM_SLOT:+--slot "$HSM_SLOT"}; then
    err "the import failed — see the status words above. The card was NOT left with a usable key."
    return 1
  fi
  info "Nitrokey's own post-import check lists the object; this step then proves it cryptographically:"
  show "pkcs15-tool -D"

  # ADDRESS-MATCH PROOF — the whole reason this step exists. An import that lands a DIFFERENT
  # key produces a DIFFERENT address; funding that address loses the money to a key nobody can
  # reconstruct. The card's own public key is the authority, so read it back and compare.
  info "Verifying the CARD now holds the seed's key…"
  run "pkcs11-tool ${p11sel[*]} --read-object --type pubkey --label '$klabel' -o '$WORK/imported-pub.der'" \
    || { err "could not read the imported public key from the card — import unproven."; return 1; }
  [ -s "$WORK/imported-pub.der" ] || { err "empty public key read from the card — do NOT fund."; return 1; }
  local oncard
  oncard="$(python3 -Es "$HERE/derive-akash-address.py" --der "$WORK/imported-pub.der" 2>/dev/null || true)"
  if [ -z "$oncard" ]; then
    err "could not derive an address from the card's public key — import unproven; do NOT fund."
    return 1
  fi
  if [ "$oncard" != "$derived" ]; then
    err "ADDRESS MISMATCH — the card holds a DIFFERENT key than the seed derives."
    err "  seed derives : $derived"
    err "  card reports : $oncard"
    err "Funding either address risks losing the money to a key you cannot reconstruct."
    err "Delete the imported object and investigate before doing anything else. Do NOT fund."
    return 1
  fi
  info "   ADDRESS MATCH — the card holds exactly the key the seed derives ($oncard)."

  # SIGN-AND-VERIFY — an address match proves the PUBLIC key arrived; it does not prove the card
  # can USE the private half. A faulty import can leave an object that reads back correctly and
  # cannot sign. Same reasoning as the born-in-HSM keypair-control proof.
  info "Proving the card can SIGN with the imported key…"
  head -c 32 /dev/urandom > "$WORK/imp.digest" && chmod 600 "$WORK/imp.digest"
  local proven=0
  if run "pkcs11-tool ${p11sel[*]} --login --sign --label '$klabel' -m ECDSA -i '$WORK/imp.digest' -o '$WORK/imp.sig'" \
     && [ -s "$WORK/imp.sig" ] \
     && python3 -Es "$HERE/verify-hsm-control.py" --der "$WORK/imported-pub.der" \
          --digest "$WORK/imp.digest" --sig "$WORK/imp.sig" >/dev/null 2>&1; then
    proven=1
  fi
  rm -f "$WORK/imp.digest" "$WORK/imp.sig" 2>/dev/null
  if [ "$proven" != 1 ]; then
    err "SIGN PROOF FAILED — the card did not produce a verifiable signature with the imported"
    err "key. The object exists but is unusable; do NOT fund $derived until this passes."
    return 1
  fi
  info "   SIGN PROOF PASSED — the card controls the imported private key."

  # ---- PIN-BINDING PROOF (PLAN.md 3.1) --------------------------------------------------------
  # THE GAP THIS CLOSES. Two PIN values exist and NOTHING connected them:
  #   escrow: pins.env -> hsm_a_user_pin -> the tier-0 payload -> 4-of-6 metal shares
  #   card:   whatever the operator typed into Smart Card Shell during initialisation
  # fail_ceremony_default_pin() guards the ESCROW value only. So a ceremony could pass every guard,
  # engrave a strong PIN onto metal, and rack a card that answers to something else entirely.
  #
  # The failure is silent and DELAYED BY YEARS. A custodian recovers the payload, reads the PIN,
  # presents it to the card — and it is wrong. They now have two attempts left, no idea why, and no
  # way to derive the real value. The seed still recovers the KEY, but the deployed card is bricked
  # by its own escrow.
  #
  # So: present the escrowed PIN NOW, while the operator is standing here and both values are
  # known. This is a POSITIVE control — it proves the escrowed secret opens this card, which is a
  # different claim from "a PIN was written down".
  #
  # ON THE COST OF BEING WRONG: a failed attempt consumes one of the card's tries. That is the
  # point. Spending one attempt here, with the operator present and the correct value recoverable,
  # is strictly better than spending one years from now with no context. A SUCCESSFUL
  # authentication resets the counter, so the correct case costs nothing.
  if [ -n "${hsm_a_user_pin:-}" ]; then
    info "Proving the ESCROWED PIN actually opens this card…"
    local tries_before; tries_before="$(hsm_pin_tries_left 2>/dev/null || echo "?")"
    if REGALIA_P11_PIN="$hsm_a_user_pin" pkcs11-tool --login --pin env:REGALIA_P11_PIN --list-objects >/dev/null 2>&1; then
      info "   PIN BINDING PROVEN — the PIN going onto metal is the PIN this card answers to."
    else
      local tries_after; tries_after="$(hsm_pin_tries_left 2>/dev/null || echo "?")"
      err "PIN BINDING FAILED — the escrowed PIN does NOT open this card."
      err "  escrowed as : hsm_a_user_pin (already destined for the tier-0 payload and metal)"
      err "  card answers : something else — whatever was typed during scsh initialisation"
      err "  PIN tries    : $tries_before -> $tries_after (one attempt was consumed proving this)"
      err ""
      err "FIX IT NOW, while both values are still known. Either change the card PIN to the"
      err "escrowed value, or correct pins.env and re-run step 0 so the escrow matches the card."
      err "Do NOT proceed: engraving a PIN that does not open the card produces a device that is"
      err "bricked by its own backup, and nobody discovers it until recovery day."
      return 1
    fi
  else
    warn "hsm_a_user_pin is unset — the PIN-BINDING PROOF was SKIPPED, not passed."
    warn "Run step 0 first. Without it, nothing has checked that the PIN you are about to escrow"
    warn "is the PIN this card answers to, and that mismatch surfaces only at recovery."
  fi

  info "IMPORT COMPLETE AND PROVEN. Address: $derived"
  warn "Shred the container and its password now — they are a plaintext copy of the funding key:"
  show "shred -u '$p12' '$pwfile'"
  warn "(They are in the RAM workdir and go on exit, but do not leave them lying there mid-ceremony.)"
}

# shellcheck disable=SC2120  # the parameter is OPTIONAL (the share to write, defaulted to empty and prompted for); the menu calls this with none, which is the intended path
step_chipcard() {
  b "Write a SLIP-39 share to an SLE-4442 chip card"
  # WHY A SHARE AND NOT THE PAYLOAD: an SLE-4442 has 256 bytes of main memory. A realistic
  # encrypted Tier-0 payload is ~1.4 KB — it does not fit, by more than 5x. The card carries
  # ONE share (~140 bytes), the same thing the metal plate carries; the payload lives on the
  # M-DISC and the paper QR sheets. This is a hardware limit, not a preference.
  #
  # THE IRREVERSIBLE RISK: the PSC error counter allows THREE wrong attempts, then the card is
  # permanently locked and can never store or return anything. A write spends an attempt if the
  # PSC is wrong, so check how many are left BEFORE spending one — the same reasoning as the
  # HSM PIN-retry gate, for a card with no unblock path at all.
  command -v sle4442-manager >/dev/null || { err "sle4442-manager not on PATH"; return 1; }

  local share="${1:-}"
  if [ -z "$share" ]; then
    info "Available share files in the workdir:"
    ls -1 "$WORK"/w[0-9]* 2>/dev/null | sed 's/^/     /' || info "     (none — run step 3 first)"
    read -r -p "   path to the share file to store: " share
  fi
  [ -s "$share" ] || { err "share file '$share' is missing or empty"; return 1; }

  local nbytes; nbytes=$(wc -c < "$share" | tr -d ' ')
  # 224, not 256: bytes 0..31 are the card's factory area (its reset header and manufacturer
  # data, usually write-protected), so the share is stored from byte 32.
  if [ "$nbytes" -gt 224 ]; then
    err "that file is $nbytes bytes; an SLE-4442 holds 224 writable bytes (256 minus its 32-byte"
    err "factory area). A share fits (~140 B) — an encrypted payload does not. Put the payload on"
    err "the archive disc and the QR sheets instead."
    return 1
  fi
  info "share is $nbytes bytes — fits in the card's 224 writable bytes (from byte 32)."

  # PSC off-argv, always: a PSC on the command line lands in ps, /proc/<pid>/cmdline and the
  # shell history, and it is the only thing standing between a found card and its share.
  local pscfile="$WORK/sle4442.psc"
  if [ ! -s "$pscfile" ]; then
    warn "No $pscfile found. Write the card's PSC there (no trailing newline), e.g.:"
    show "printf 'FFFFFF' > '$pscfile' && chmod 600 '$pscfile'"
    warn "The PSC guards WRITES only: an SLE-4442 can always be READ, so whoever holds this card"
    warn "holds the share, exactly like the paper and metal copies — its protection is the sealed"
    warn "case. FFFFFF is the FACTORY PSC: change it so the share cannot be overwritten or erased."
    ask "continue with the PSC file as-is?" || return 1
    [ -s "$pscfile" ] || { err "no PSC file — refusing to guess (a wrong guess burns one of three attempts)."; return 1; }
  fi

  # NEAR-LOCK GATE. `info` prints the error counter and deliberately does NOT print memory
  # contents, so it is safe to run and show. Two attempts left is already a warning; one means
  # a single slip destroys the card and whatever it holds.
  local infout attempts
  # On failure show the manager's own last line (which reader, mute card, no SLE-4442 found).
  # Safe to print: `info` never outputs card memory.
  infout="$(sle4442 info 2>&1)" || {
    err "could not read the card: $(printf '%s\n' "$infout" | tail -1)"
    err "Is it inserted chip-up and is pcscd running? With several readers attached, set"
    err "SLE4442_READER to a substring of the chip-card reader's name."
    return 1; }
  printf '%s\n' "$infout" | sed 's/^/     /'
  attempts="$(printf '%s\n' "$infout" | grep -oE '\(([0-9]+) PSC attempts left\)' | grep -oE '[0-9]+' | head -1)"
  case "${attempts:-}" in
    ''|*[!0-9]*) warn "could not read the PSC attempt counter — confirm it manually before writing.";;
    0) err "this card is LOCKED (0 PSC attempts left). It can never store or return data. Use another card."; return 1;;
    1) err "only ONE PSC attempt left — a single wrong PSC permanently destroys this card and any"
       err "share on it. Use a fresh card, or verify the PSC on a scratch card first."; return 1;;
    2) warn "only 2 PSC attempts left — enter carefully; 3 wrong in total locks the card forever.";;
    *) info "PSC attempts left: $attempts";;
  esac

  # `store` verify-reads the bytes back and compares INTERNALLY, failing loudly on a mismatch,
  # and never echoes the payload. Do NOT follow this with `sle4442-manager read` to "confirm" —
  # that subcommand PRINTS the stored bytes, which would put the share on the terminal.
  # env -u: an ambient SLE4442_PSC / SLE4442_NEW_PSC would take precedence over the files (resolve_psc),
  # and the step would then record a PSC the card was not given.
  run "env -u SLE4442_PSC -u SLE4442_NEW_PSC $(sle4442_command) store --addr 32 --text-file '$share' --psc-file '$pscfile'" \
    || { err "store failed or was skipped — the card does NOT hold the share."; \
         err "If the PSC was wrong, one of the three attempts has been spent."; return 1; }
  info "Share stored AND verify-read back by the card (a write that ACKs but does not persist"
  info "is caught there — the status word alone is never treated as success)."
  # FFFFFF is the factory PSC: anyone holding the card could overwrite or erase the share. Change it
  # when a new PSC is ready (the same value as the payload's sle4442_psc line, so recovery has it).
  # Normalize as resolve_psc() does (whitespace stripped, case ignored): " ffffff " IS the factory PSC.
  local cur_psc; cur_psc="$(tr -d '[:space:]' < "$pscfile" | tr 'a-f' 'A-F')"
  if [ "$cur_psc" != FFFFFF ]; then
    info "This card was written with a non-factory PSC; it keeps it."
  elif [ -s "$WORK/sle4442.newpsc" ]; then
    run "env -u SLE4442_PSC -u SLE4442_NEW_PSC $(sle4442_command) change-psc --psc-file '$pscfile' --new-psc-file '$WORK/sle4442.newpsc'" \
      || { err "the PSC change failed or was skipped: this card may still have the factory PSC. Run"
           err "'sle4442-manager info' before anything else; do not seal it as commissioned."; return 1; }
    # The verified PSC is now this card's current one: a later run against the same card must not
    # present the factory PSC and spend an attempt. (A fresh card needs FFFFFF put back explicitly.)
    ( umask 077; cp "$WORK/sle4442.newpsc" "$pscfile" ) \
      || { err "the card now has the NEW PSC, but $pscfile could not be updated and still says FFFFFF."
           err "Do NOT retry with the factory PSC: put the content of $WORK/sle4442.newpsc in $pscfile first."; return 1; }
    info "PSC changed and verified in a fresh session; $pscfile now holds it (the payload's sle4442_psc must too)."
    info "For the next FRESH card, put FFFFFF back in $pscfile first (a fresh card still has the factory PSC)."
  else
    warn "The card still has the factory PSC. To change it (recommended), put a new 6-hex PSC in"
    warn "$WORK/sle4442.newpsc (also in the payload's sle4442_psc line) and run:"
    show "sle4442-manager change-psc --psc-file '$pscfile' --new-psc-file '$WORK/sle4442.newpsc'"
  fi
  warn "Seal this card with its case. Do NOT run 'sle4442-manager read' to double-check: that"
  warn "prints the share to the terminal. The store already proved the bytes are on the card."
}

# ---- Offline keys (ADR-0002 D28, regalia-ceremony#111) ---------------------------------------------------------
# The membership root and the three boot-image keys, generated here as software keys (offline-keys.py generate): one
# master secret split $(K)-of-$(N) with SLIP-39, a set of its own beside break-glass; the keys sealed under it; a copy
# encrypted to the break-glass recipient (made by step 3, option g, in this session). Each share is copied BY HAND
# and typed back (record_share); the copies typed back are then proven together against the sealed file
# (offline-keys.py verify-forms), which writes a root-signed record and shreds the shares file. Re-running this step
# resumes at the shares when the keys were already generated in this session.
# D19: a backup that is ciphertext is stored openly and redundantly, never on one medium (regalia-kms-d9 on #117).
offline_commit_list() {
  local f
  warn "COMMIT after the ceremony, beside the DKEK blobs (the private repo's hsm-backups/offline/, with MANIFEST.yaml),"
  warn "and keep a copy at each datacenter, so the offline keys never depend on the archive disc alone:"
  for f in "$WORK"/offline/offline-keys.sealed.json "$WORK"/offline/offline-keys.breakglass.age "$WORK"/offline/*.record.json; do
    [ -f "$f" ] && warn "     $(basename "$f")  sha256 $(sha256sum < "$f" | cut -c1-64)"
  done
  return 0
}

step_offline_keys() {
  check_scheme || return 1
  b "Offline keys — the membership root, the 3 boot-image keys and K_A, Shamir $(K)-of-$(N) (ADR-0002 D28)"
  local dir="$WORK/offline" rcp="$WORK/breakglass.recipient" typed="$WORK/offline-typed.txt" unverified="" i line
  if [ ! -e "$dir/offline-keys.sealed.json" ]; then
    [ -s "$rcp" ] || { err "no break-glass recipient in this session ($rcp): make the break-glass key first (step 3, option g)."; return 1; }
    [ ! -e "$dir" ] || { err "$dir holds a partial generation: remove it (rm -r -- '$dir') and run this step again."; return 1; }
    ( umask 077; mkdir "$dir" ) || return 1
    python3 -Es "$HERE/offline-keys.py" generate --threshold "$(K)" --shares "$(N)" --out "$dir" --breakglass-recipient "$rcp" \
      || { err "the offline keys were NOT generated (reason above)."; return 1; }
    warn "ROOT-ENTRY above is the membership root's pin for regalia-kms root-key.json; it goes on the disc in the record."
    warn "ANCHOR-POLICY-ENTRY above is K_A's public key, the genesis manifest's anchor_policy_key (regalia-kms#361): genesis"
    warn "(step g) takes it from this session's signed record, offline-keys.record.json, never typed."
    if [ "${CEREMONY_GENESIS_TYPED_ANCHOR_CHECK:-1}" != 0 ]; then
      warn "WRITE ANCHOR-POLICY-FINGERPRINT (above, 64 hex) BY HAND on the ceremony sheet too: genesis (step g) asks for it"
      warn "typed, from that sheet, as a second channel beside the record (CEREMONY_GENESIS_TYPED_ANCHOR_CHECK=1, #134)."
    fi
    warn "WRITE ROOT-FINGERPRINT (above, 64 hex) BY HAND on the ceremony sheet: the first manifest's signing"
    warn "(manifest sign --genesis) and every host's enrol check ask for it typed, from that sheet, never from a screen."
  fi
  [ -s "$dir/offline-shares.txt" ] || { info "the offline keys' forms were already proven in this session."; return 0; }
  rm -f "$typed"
  i=0
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    i=$((i+1)); ( umask 077; printf '%s' "$line" > "$WORK/osh$i" )
    record_share "Offline keys — SLIP-39 share $i of $(N) (need $(K))" "$WORK/osh$i" "$typed" || unverified="$unverified $i"
    shred -u "$WORK/osh$i" 2>/dev/null || rm -f "$WORK/osh$i"
  done < "$dir/offline-shares.txt"
  if [ -n "$unverified" ]; then
    rm -f "$typed"
    err "forms$unverified were not verified: run this step again (the keys are kept; only the forms are redone)."
    return 1
  fi
  if ! python3 -Es "$HERE/offline-keys.py" verify-forms --sealed "$dir/offline-keys.sealed.json" --shares-file "$dir/offline-shares.txt" < "$typed"; then
    shred -u "$typed" 2>/dev/null || rm -f "$typed"
    err "the copies typed back do NOT open the sealed keys (reason above): the forms are not proven. Run this step again."
    return 1
  fi
  shred -u "$typed" 2>/dev/null || rm -f "$typed"
  info "offline keys done: the forms are proven and the shares file is shredded. The disc (step 4) carries $dir's"
  info "sealed file, break-glass copy and records; the shares exist only on the holders' forms."
  offline_commit_list
}

# ---- the laptop's signing state directory (24, d9, 1e, 2026-10-05) ---------------------------------------------------
# Every ceremony profile is non-persistent (CEREMONY-PROFILES.md), so the root's signing state (the marker, the signing
# record, a rebuild's record) lives in this session's RAM, $WORK/state, and travels on the archive disc (state/). The
# first ceremony creates it (the card record's writer makes the marker): session 0. A later session restores it from
# the NEWEST disc and opens it with offline-keys.py state-open: the sheet's session count typed (an older disc is
# refused by name), other discs compared (a newer one or a fork refused), after genesis the chain's pin checked, and
# session S+1 recorded first. The archive stages it, and the sheet and the disc label take the new count.
state_dir() {
  if [ "${CEREMONY_SIMULATE:-}" = 1 ] && [ -n "${CEREMONY_STATE_DIR:-}" ]; then printf '%s' "$CEREMONY_STATE_DIR"; else printf '%s' "$WORK/state"; fi
}
state_ask() { # state_ask PROMPT SIMULATION_VARIABLE: the operator's answer (a simulation's variable instead)
  local v="$2"
  if [ "${CEREMONY_SIMULATE:-}" = 1 ] && [ -n "${!v+x}" ]; then printf '%s' "${!v}"; return; fi
  local answer; read -r -p "   $1: " answer; printf '%s' "$answer"
}
# state_restore SEALED: this session's state directory restored from the newest disc and opened, unless it is already
state_restore() {
  local sealed="$1" sd src typed others chain tool_root tool_digest pin_dir registry f args=()
  sd="$(state_dir)"
  if [ -e "$sd/regalia-signing-state.json" ]; then info "the signing state is already open in this session ($sd)."; return 0; fi
  [ ! -e "$sd" ] || { err "$sd exists without its marker: remove it (rm -r -- '$sd') and restore again."; return 1; }
  info "Restore the root's signing state from the NEWEST archive disc (its state/ directory, mounted read-only)."
  src="$(state_ask "the disc's state directory (e.g. /mnt/state)" STATE_FROM)"
  [ -n "$src" ] && [ -d "$src" ] && [ ! -L "$src" ] && [ -f "$src/regalia-signing-state.json" ] && [ -f "$src/signing-record.jsonl" ] \
    || { err "'$src' is not a disc's state directory (a directory, not a link, with regalia-signing-state.json and signing-record.jsonl)."; return 1; }
  typed="$(state_ask "the SHEET's newest state session count (a number; 0 after the first ceremony)" STATE_SESSION)"
  case "$typed" in ''|*[!0-9]*) err "the session count is a number from the sheet: nothing was restored."; return 1;; esac
  others="$(state_ask "other discs' state directories to compare, separated by spaces (blank if none)" STATE_COMPARE)"
  chain="$(state_ask "after genesis, the chain file (blank before genesis)" STATE_CHAIN)"
  ( umask 077; mkdir "$sd" ) || return 1
  for f in regalia-signing-state.json signing-record.jsonl card-record-rebuild.record.json; do
    [ -f "$src/$f" ] || continue
    [ ! -L "$src/$f" ] || { err "$src/$f is a link: nothing was restored."; rm -rf -- "$sd"; return 1; }
    ( umask 077; cp -- "$src/$f" "$sd/$f" && chmod 600 "$sd/$f" ) || { rm -rf -- "$sd"; return 1; }
  done
  for f in $others; do args+=(--compare "$f"); done
  if [ -n "$chain" ]; then
    tool_root="$(state_ask "the image's regalia-kms tree" STATE_TOOL_ROOT)"
    tool_digest="$(state_ask "that tree's digest, from the image's build evidence" STATE_TOOL_DIGEST)"
    args+=(--chain "$chain" --tool-root "$tool_root" --tool-digest "$tool_digest")
    registry="$(state_ask "the registry directory to check against the pinned card record (blank if unenrolled)" STATE_KMS_REGISTRY)"
    [ -z "$registry" ] || args+=(--kms-dkek-registry "$registry")
  fi
  pin_dir="$(state_ask "the trusted kit's KMS publication directory" STATE_KMS_PIN_DIR)"
  [ -n "$pin_dir" ] || { err "the independent publication directory is required to open signing state"; rm -rf -- "$sd"; return 1; }
  args+=(--pin-dir "$pin_dir")
  python3 -Es "$HERE/offline-keys.py" state-open --state-dir "$sd" --sealed "$sealed" --session "$typed" ${args[@]+"${args[@]}"} \
    || { err "the signing state was NOT opened (reason above): nothing is restored, nothing was signed."; rm -rf -- "$sd"; return 1; }
  warn "Compare the NEWEST lines above with the sheet before going on."
}
# state_commit_note SEALED: what the sheet and the disc label take, at the archive
state_commit_note() {
  local sd; sd="$(state_dir)"
  [ -e "$sd/regalia-signing-state.json" ] || return 0
  info "the signing state is staged in state/ (its newest lines below):"
  python3 -Es "$HERE/offline-keys.py" state-status --state-dir "$sd" --sealed "$1" | sed 's/^/     /'
  warn "Do NOT write the session count on the sheet yet: after the disc's readback, run step w with its state/ mounted."
  warn "COMMIT it too (hsm-backups/state/): $(cd "$sd" && ls | tr '\n' ' ')"
}
# step w: after the archive's readback, the disc's state/ compared with this session's; only then the sheet's count.
# So the sheet always names a burned, read-back disc, and a session that fails before its burn strands nothing (d9)
step_state_readback() {
  b "The disc's signing state, read back: what the sheet and the disc label take"
  local sd disc sealed
  sd="$(state_dir)"
  [ -e "$sd/regalia-signing-state.json" ] || { info "no signing state in this session: nothing for the sheet."; return 0; }
  sealed="$WORK/offline/offline-keys.sealed.json"; [ -s "$sealed" ] || sealed="$WORK/rotation/offline-keys.sealed.json"
  disc="$(state_ask "the BURNED disc's state directory, mounted read-only (e.g. /mnt/state)" STATE_READBACK)"
  [ -n "$disc" ] && [ -d "$disc" ] && [ ! -L "$disc" ] || { err "'$disc' is not the disc's state directory: nothing for the sheet."; return 1; }
  python3 -Es "$HERE/offline-keys.py" state-burned --state-dir "$sd" --disc "$disc" --sealed "$sealed" \
    || { err "the disc's state is NOT this session's (reason above): do NOT write the sheet; burn the disc again."; return 1; }
  sha256sum < "$sd/signing-record.jsonl" | cut -c1-64 > "$WORK/.state-burned"
}
# menu_input_ended: the menu's input ended (a closed terminal, an exhausted pipe), so no one can answer. With a signing
# state not yet burned and read back, the workdir is KEPT (no shred) and the script exits non-zero, so an operator who
# comes back can still burn it; an abandoned RAM workdir dies with the qube anyway (d9 on #139). Otherwise it returns.
menu_input_ended() {
  state_may_leave noask </dev/null >/dev/null 2>&1 && return 0     # never CEREMONY_SIMULATE: it also moves state_dir (7e on #139)
  err "input ended with the root's signing state NOT burned and read back (step w): the workdir is KEPT, not shredded ($WORK)."
  err "Burn the archive disc and run step w from a new menu on this workdir, or power the qube off to discard it."
  work_agents_stop                        # what cleanup does besides removing the workdir; its evidence comes at the real quit
  trap - EXIT INT TERM
  exit 3
}
# state_may_leave [noask]: quitting shreds the workdir; a signing state changed since its last read-back burn would be
# lost with it, so leaving then takes a typed "LEAVE WITHOUT BURNING" (d9 on #139). With noask (the menu's input has
# ended: no one to type it), such a state is a refusal without the question.
state_may_leave() {
  local sd now burned answer
  sd="$(state_dir)"
  [ -f "$sd/signing-record.jsonl" ] || return 0
  now="$(sha256sum < "$sd/signing-record.jsonl" | cut -c1-64)"
  burned="$(cat "$WORK/.state-burned" 2>/dev/null)"
  [ "$now" = "$burned" ] && return 0
  [ "${1:-}" = noask ] && return 1
  err "the root's signing state changed since its last burn was read back (step w): quitting shreds it with the workdir."
  answer="$(state_ask "burn the archive disc and run step w first; or type LEAVE WITHOUT BURNING" STATE_LEAVE)"
  [ "$answer" = "LEAVE WITHOUT BURNING" ] && { warn "leaving without a burned state: the sheet keeps its last count."; return 0; }
  return 1
}

# ---- step a: the KMS hosts' TPM owner authorizations (regalia-kms#242, regalia-ceremony#122) -------------------------
# Per node, 32 random bytes encrypted to BOTH owner cards' OpenPGP decryption keys (ADR-0002 D30.7, the card record's
# ownerauth_recipients) and, as the recovery copy, to the D28 set's recovery identity in a binary SOPS file; the record
# signed by the root (the offline set's k shares, typed hidden). Each owner card then
# proves it opens every node's envelope (ownerauth-verify), and the root signs that both did (--summary). The disc
# waits for that proof (step_archive). The shares are read from the terminal itself, so their echo is off; a
# simulation reads them from OA_SHARES_FROM instead (honoured only with CEREMONY_SIMULATE=1).
oa_shares_in() {
  if [ "${CEREMONY_SIMULATE:-}" = 1 ] && [ -n "${OA_SHARES_FROM:-}" ]; then printf '%s' "$OA_SHARES_FROM"; else printf '/dev/tty'; fi
}
# oa_card_record: the session's newest card record ($WORK/cards/card-record-N.record.json, the highest N), or nothing.
oa_card_record() {
  local f n best="" top=0
  for f in "$WORK"/cards/card-record-*.record.json; do
    [ -e "$f" ] || continue
    n="${f##*/card-record-}"; n="${n%.record.json}"
    case "$n" in ''|*[!0-9]*) continue;; esac
    [ "$n" -gt "$top" ] && { top="$n"; best="$f"; }
  done
  printf '%s' "$best"
}
# oa_insert_card N: the operator inserts owner card N (and only it) and types its serial; sets OA_SERIAL.
oa_insert_card() {
  warn "Insert owner card $1 of 2 ALONE (remove any other YubiKey), then type its serial (printed on the card)."
  read -r -p "   serial of owner card $1: " OA_SERIAL
}
ownerauth_commit_list() { # [DIR [WHERE]]: the set in DIR (default step a's), to be committed under WHERE
  local f dir="${1:-$WORK/ownerauth}" where="${2:-hsm-backups/ownerauth/}"
  warn "COMMIT after the ceremony, beside the offline keys ($where): the envelopes and records below."
  for f in "$dir"/ownerauth-*.yk.gpg "$dir"/ownerauth-*.bg.sops "$dir"/*.record.json "$dir"/ownerauth-verify.jsonl; do
    [ -f "$f" ] && warn "     $(basename "$f")  sha256 $(sha256sum < "$f" | cut -c1-64)"
  done
  return 0
}

step_ownerauth() {
  b "Owner authorizations — each KMS host's TPM owner auth, to both OWNER cards, and its SOPS recovery copy (regalia-kms#242)"
  local sealed="$WORK/offline/offline-keys.sealed.json"
  [ -n "${WORK:-}" ] && [ -d "$WORK" ] || { err "no session workdir: nothing is made (or removed) outside it."; return 1; }
  [ -s "$sealed" ] || { err "no offline keys in this session ($sealed): run step o first (the root signs these records)."; return 1; }
  ownerauth_make "$WORK/ownerauth" "$sealed" "$WORK/ownerauth-gnupg" || return 1
  ownerauth_commit_list
}

# ownerauth_make DIR SEALED HOME: the owner authorizations made into DIR under the sealed set SEALED, and both owner
# cards' proof (GnuPG home HOME), signed by the root. Step a and the rotation run (step t) share it.
# oa_nodes: the KMS hosts whose owner authorizations steps a and t make, as offline-keys.py --nodes takes them (a
# simulation may name others in OA_NODES). Step t refuses a rotation whose set is not the current record's (#137).
oa_nodes() {
  local nodes="a,b,c"
  [ "${CEREMONY_SIMULATE:-}" = 1 ] && nodes="${OA_NODES:-$nodes}"
  printf '%s' "$nodes"
}
ownerauth_make() {
  local dir="$1" sealed="$2" home="$3" card keys="$WORK/cards/owner-cards.gpg" nodes n
  nodes="$(oa_nodes)"
  # the three KMS hosts (ADR-0002 D17) and the session's own exported keys; a simulation may name others (3e on #130)
  if [ "${CEREMONY_SIMULATE:-}" = 1 ]; then keys="${OA_OWNER_KEYS:-$keys}"; fi
  [ -s "$keys" ] || { err "no owner cards' public keys ($keys): the owner cards' step exports them (ADR-0002 D30.7, #111 step 2)."; return 1; }
  # the root-signed card record names the two owner cards: ownerauth refuses an export that is not theirs (d9, 1e on #451)
  card="$(oa_card_record)"
  [ -n "$card" ] || { err "no card record in this session ($WORK/cards/card-record-N.record.json): sign it first (step k)."; return 1; }
  # only the NEWEST card record the root signed counts (d9 on rc#133), by the laptop's signing state directory
  [ -d "$(state_dir)" ] \
    || { err "no signing state directory in this session ($(state_dir)): the card record makes it, or a later session restores it from the disc. Nothing was made."; return 1; }
  if [ ! -e "$dir/ownerauth.record.json" ]; then
    [ ! -e "$dir" ] || { err "$dir holds a partial run: remove it (rm -r -- '$dir') and run this step again."; return 1; }
    ( umask 077; mkdir "$dir" ) || return 1
    info "type $(K) shares of the OFFLINE keys' set (the root signs the record), then Ctrl-D:"
    python3 -Es "$HERE/offline-keys.py" ownerauth --sealed "$sealed" --nodes "$nodes" --yk-keys "$keys" \
        --card-record "$card" --state-dir "$(state_dir)" --out "$dir" < "$(oa_shares_in)" \
      || { err "the owner authorizations were NOT made (reason above); nothing is kept."; rm -rf -- "$dir"; return 1; }
  fi
  [ -e "$dir/ownerauth-verified.record.json" ] && { info "both owner cards were already proven in this session."; return 0; }
  # the cards' public keys in a GnuPG home of this session's own, so gpg reaches each card through its stubs
  if [ ! -d "$home" ]; then
    ( umask 077; mkdir "$home" ) || return 1
    gpg --homedir "$home" --batch --quiet --import "$keys" 2>/dev/null || { err "the owner cards' keys did not import into $home."; return 1; }
  fi
  for n in 1 2; do
    oa_insert_card "$n"
    case "$OA_SERIAL" in ''|*[!0-9]*) err "a card's serial is digits: nothing was checked."; return 1;; esac
    # the card's stubs, for the decryption key; a card gpg cannot see is said as such, not as a failed decryption
    gpg --homedir "$home" --batch --card-status >/dev/null 2>&1 \
      || { err "gpg cannot see a card: is owner card $n inserted, and is pcscd running? Nothing was checked."; return 1; }
    python3 -Es "$HERE/offline-keys.py" ownerauth-verify --record "$dir/ownerauth.record.json" --dir "$dir" --sealed "$sealed" \
        --yubikey-serial "$OA_SERIAL" --gnupghome "$home" \
      || { err "owner card $n ($OA_SERIAL) did NOT open every envelope (reason above): run this step again with it."; return 1; }
  done
  info "type $(K) shares of the OFFLINE keys' set again (the root signs that both cards opened every envelope), then Ctrl-D:"
  python3 -Es "$HERE/offline-keys.py" ownerauth-verify --record "$dir/ownerauth.record.json" --dir "$dir" --summary \
      --sealed "$sealed" < "$(oa_shares_in)" \
    || { err "the proof is not complete (reason above): run this step again."; return 1; }
  info "owner authorizations done: both owner cards open every node's envelope, signed by the root."
  warn "REMOVE the owner card now: it stays PIN-verified until it is removed or reset (d9 on #139)."
}

# ---- step t: owner-authorization ROTATION for KMS hosts already enrolled (regalia-ceremony#135) ----------------------
# A later session, after the first ceremony: fresh values for every node, made exactly as step a makes them, to the
# owner cards the NEWEST card record names (so a retired or lost card is cut out), under the sealed set the first
# ceremony archived (its disc, or hsm-backups/offline/). That file is authenticated by the shares opening it: AES-GCM
# covers its header, so an altered copy is refused there. Its copy lives in $WORK/rotation, never in $WORK/offline, so
# this session is not taken for one that made the offline keys. Each node then runs regalia-kms's
# `enrol ownerauth --rotate-from <its current record> --record <this one>`, which refuses a record not newer than the
# current one (agreed with regalia-kms-95). The drill opens the new recovery copies; the disc waits for both.
oa_rotate_sealed_in() {
  if [ "${CEREMONY_SIMULATE:-}" = 1 ] && [ -n "${OA_ROTATE_SEALED:-}" ]; then printf '%s' "$OA_ROTATE_SEALED"; return; fi
  read -r -p "   the archived offline-keys.sealed.json (the disc mounted read-only, e.g. /mnt/offline/offline-keys.sealed.json): " OA_ROTATE_PATH
  printf '%s' "$OA_ROTATE_PATH"
}
oa_rotate_current_in() {
  if [ "${CEREMONY_SIMULATE:-}" = 1 ] && [ -n "${OA_ROTATE_CURRENT:-}" ]; then printf '%s' "$OA_ROTATE_CURRENT"; return; fi
  read -r -p "   the nodes' CURRENT ownerauth.record.json (the newest archived set, from hsm-backups/ownerauth/): " OA_ROTATE_PATH
  printf '%s' "$OA_ROTATE_PATH"
}
# oa_utc_now: this laptop's clock, in the records' form (a stand-in in the tests)
oa_utc_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
step_ownerauth_rotate() {
  b "Owner-authorization ROTATION — new TPM owner auths for the enrolled KMS hosts, to the current owner cards (#135)"
  local dir="$WORK/ownerauth-rotation" sealed="$WORK/rotation/offline-keys.sealed.json" src
  [ -n "${WORK:-}" ] && [ -d "$WORK" ] || { err "no session workdir: nothing is made (or removed) outside it."; return 1; }
  [ ! -e "$WORK/offline/offline-keys.sealed.json" ] \
    || { err "this session made the offline keys (step o): step a makes their owner authorizations; a rotation is a later session."; return 1; }
  if [ ! -s "$sealed" ]; then
    src="$(oa_rotate_sealed_in)"
    [ -n "$src" ] && [ -f "$src" ] && [ ! -L "$src" ] || { err "'$src' is not the archived sealed file (a regular file, not a link): nothing was made."; return 1; }
    ( umask 077; mkdir -p "$WORK/rotation" && cp -- "$src" "$sealed" ) || { err "the sealed file could not be copied into $WORK/rotation."; return 1; }
  fi
  # the root's signing state, restored from the newest disc and opened for this session, before anything is made
  [ -e "$dir/ownerauth.record.json" ] || state_restore "$sealed" || return 1
  # the set it replaces, checked as this root's, and this laptop's clock strictly after it, BEFORE the root signs: each
  # node refuses a record not newer than its current one, so a clock set behind is caught here, not at the nodes (95)
  if [ ! -e "$dir/ownerauth.record.json" ]; then
    if [ ! -s "$WORK/rotation/current.record.json" ]; then
      src="$(oa_rotate_current_in)"
      [ -n "$src" ] && [ -f "$src" ] && [ ! -L "$src" ] || { err "'$src' is not the current record (a regular file, not a link): nothing was made."; return 1; }
      ( umask 077; cp -- "$src" "$WORK/rotation/current.record.json" ) || { err "the current record could not be copied into $WORK/rotation."; return 1; }
    fi
    local current now
    current="$(python3 -Es "$HERE/offline-keys.py" ownerauth-current --record "$WORK/rotation/current.record.json" --sealed "$sealed")" \
      || { rm -f -- "$WORK/rotation/current.record.json"; err "the current record is not this root's owner-authorization record (reason above): nothing was made."; return 1; }
    # a rotation makes a new value for every host the current record names, and for no other: a host left out keeps a
    # value the new set no longer holds, and one added gets a value no node of the current set was enrolled with
    local current_nodes want
    current_nodes="${current##* }"; want="$(oa_nodes | tr ',' '\n' | sort | paste -sd, -)"
    [ "$current_nodes" = "$want" ] \
      || { err "this rotation is for the hosts $want, but the current record names $current_nodes: a rotation renews exactly the enrolled hosts. Nothing was made."; return 1; }
    current="${current#CURRENT }"; current="${current%% *}"; now="$(oa_utc_now)"
    [[ "$now" > "$current" ]] \
      || { err "this laptop's clock ($now) is not later than the current record's ($current): every node would refuse the new record. Set the clock; nothing was made."; return 1; }
  fi
  ownerauth_make "$dir" "$sealed" "$WORK/ownerauth-rotation-gnupg" || return 1
  if [ ! -e "$dir/drill-passed" ]; then
    ownerauth_drill "$dir" "$sealed" || { err "the new recovery copies did NOT pass the drill: this rotation is not to be used or burned."; return 1; }
    : > "$dir/drill-passed"
  fi
  info "rotation made and proven. On EACH node <n>, from a copy of both sets, the CURRENT value first and then the NEW one on stdin"
  info "(regalia-kms#456; the owner card decrypts each envelope):"
  # isolation-exempt: printed for the operator to run ON A NODE, where -m finds the package from /usr/lib/regalia-kms (as the units' WorkingDirectory)
  show "cd /usr/lib/regalia-kms && (gpg --decrypt <current set>/ownerauth-<n>.yk.gpg; gpg --decrypt ownerauth-<n>.yk.gpg) | sudo python3 -Es -m deploy.baremetal.enrol ownerauth --rotate-from <current set>/ownerauth.record.json --record ownerauth.record.json --node-id <n> --root-key <root>"
  info "A node set or checked before regalia-kms#456 knows no current record: once, before its rotation, with the CURRENT value on stdin:"
  # isolation-exempt: printed for the operator to run ON A NODE, where -m finds the package from /usr/lib/regalia-kms (as the units' WorkingDirectory)
  show "cd /usr/lib/regalia-kms && gpg --decrypt <current set>/ownerauth-<n>.yk.gpg | sudo python3 -Es -m deploy.baremetal.enrol ownerauth --check --adopt --record <current set>/ownerauth.record.json --node-id <n> --root-key <root>"
  ownerauth_commit_list "$dir" "hsm-backups/ownerauth/rotation-$(oa_record_at "$dir")/, beside the set it replaces, never over it"
}
# oa_record_at DIR: the root-signed record's `at`, as the rotation's directory name (colons left out)
oa_record_at() {
  python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["record"]["at"].replace(":", ""))' "$1/ownerauth.record.json"
}

# ---- step r: the release key (ADR-0002 D29.2, D30; regalia-ceremony#124) ----------------------------------------------
# The developers' Shamir set (D29.4: D13's K-of-N by default, the same holders as every set) seals the release key;
# its forms are copied and typed back as step o's are; then the key is imported onto both release-specialist cards
# (developer-keys.py release-import: touch FIXED before the key, read back, the key deleted from a card that fails).
# The two cards' facts are what card-record --release-import takes. The disc waits for both.
# release_import_card N SERIAL: the import onto release card N, its shares and PINs from the terminal (a test
# stands in for the card here; developer-keys.py itself has no test switch).
release_import_card() {
  python3 -Es "$HERE/developer-keys.py" release-import --sealed "$WORK/developers/developers.sealed.json" --yubikey-serial "$2" \
      --out "$WORK/cards" < /dev/tty
}
rk_facts() { # rk_facts match|stale: the release-import facts in $WORK/cards that are (or are not) of THIS developers' set
  # A fact names its set (master_id, slip39_identifier) and its key; a set regenerated with old facts left behind must not
  # count them, or the step skips a card and the disc accepts.
  python3 -I -c '
import glob, json, os, sys
mode, work = sys.argv[1], sys.argv[2]
try:
    with open(os.path.join(work, "developers", "developers.sealed.json")) as f:
        sealed = json.load(f)
    want = (sealed["master_id"], sealed["slip39_identifier"], sealed["publics"]["release"]["key"])
except (OSError, ValueError, KeyError, TypeError):
    want = None
for p in sorted(glob.glob(os.path.join(work, "cards", "release-import-*.json"))):
    try:
        with open(p) as f:
            fact = json.load(f)
        ok = want is not None and (fact["master_id"], fact["slip39_identifier"], fact["key"]) == want
    except (OSError, ValueError, KeyError, TypeError):
        ok = False
    if ok == (mode == "match"):
        print(p)
' "$1" "$WORK"
}
rk_imported() { # how many release cards hold THIS developers' set (facts of another set do not count)
  rk_facts match | grep -c . || true
}
rk_insert_card() {
  warn "Insert release card $1 of 2 ALONE (remove any other YubiKey), then type its serial (printed on the card)."
  read -r -p "   serial of release card $1: " RK_SERIAL
}
release_commit_list() {
  local f
  warn "COMMIT after the ceremony, beside the offline keys (hsm-backups/developers/): the developers' sealed set and records."
  for f in "$WORK"/developers/developers.sealed.json "$WORK"/developers/developers.breakglass.age "$WORK"/developers/*.record.json \
           "$WORK"/cards/release-import-*.json; do
    [ -f "$f" ] && warn "     $(basename "$f")  sha256 $(sha256sum < "$f" | cut -c1-64)"
  done
  return 0
}

step_release_key() {
  check_scheme || return 1
  b "Release key — the developers' set, Shamir $(K)-of-$(N), imported onto both release cards (ADR-0002 D29.2, D30)"
  local dir="$WORK/developers" rcp="$WORK/breakglass.recipient" typed="$WORK/developers-typed.txt" unverified="" i line n done_cards=0 stale
  [ -n "${WORK:-}" ] && [ -d "$WORK" ] || { err "no session workdir: nothing is made outside it."; return 1; }
  if [ ! -e "$dir/developers.sealed.json" ]; then
    [ -s "$rcp" ] || { err "no break-glass recipient in this session ($rcp): make the break-glass key first (step 3, option g)."; return 1; }
    [ ! -e "$dir" ] || { err "$dir holds a partial generation: remove it (rm -r -- '$dir') and run this step again."; return 1; }
    ( umask 077; mkdir "$dir" ) || return 1
    python3 -Es "$HERE/developer-keys.py" generate --threshold "$(K)" --shares "$(N)" --out "$dir" --breakglass-recipient "$rcp" \
      || { err "the developers' set was NOT generated (reason above)."; return 1; }
    warn "WRITE the release key's FINGERPRINT (above) BY HAND on the ceremony sheet: the card record and every release check name it."
  fi
  if [ -s "$dir/developers-shares.txt" ]; then
    rm -f "$typed"
    i=0
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      i=$((i+1)); ( umask 077; printf '%s' "$line" > "$WORK/dsh$i" )
      record_share "Developers' set — SLIP-39 share $i of $(N) (need $(K))" "$WORK/dsh$i" "$typed" || unverified="$unverified $i"
      shred -u "$WORK/dsh$i" 2>/dev/null || rm -f "$WORK/dsh$i"
    done < "$dir/developers-shares.txt"
    if [ -n "$unverified" ]; then
      rm -f "$typed"
      err "forms$unverified were not verified: run this step again (the set is kept; only the forms are redone)."
      return 1
    fi
    if ! python3 -Es "$HERE/developer-keys.py" verify-forms --sealed "$dir/developers.sealed.json" --shares-file "$dir/developers-shares.txt" < "$typed"; then
      shred -u "$typed" 2>/dev/null || rm -f "$typed"
      err "the copies typed back do NOT open the developers' set (reason above): run this step again."
      return 1
    fi
    shred -u "$typed" 2>/dev/null || rm -f "$typed"
  fi
  ( umask 077; mkdir -p "$WORK/cards" ) || return 1
  stale="$(rk_facts stale)"
  if [ -n "$stale" ]; then
    err "these release-import facts are not of this developers' set (another set's, or unreadable): remove them, then run this step again:"
    printf '%s\n' "$stale" | sed 's/^/     /' >&2
    return 1
  fi
  for n in 1 2; do
    if [ "$(rk_imported)" -ge "$n" ]; then continue; fi
    rk_insert_card "$n"
    case "$RK_SERIAL" in ''|*[!0-9]*) err "a card's serial is digits: nothing was imported."; return 1;; esac
    [ ! -e "$WORK/cards/release-import-$RK_SERIAL.json" ] || { err "release card $RK_SERIAL is already imported: insert the OTHER release card."; return 1; }
    info "type $(K) shares of the DEVELOPERS' set, then Ctrl-D; then the card's PINs when asked:"
    release_import_card "$n" "$RK_SERIAL" || { err "release card $n ($RK_SERIAL) was NOT imported (reason above): fix that card, then run this step again."; return 1; }
  done
  done_cards="$(rk_imported)"
  [ "$done_cards" -eq 2 ] || { err "$done_cards release cards imported; both are needed."; return 1; }
  info "release key done: both release cards hold it (touch fixed, not attested); their facts are in $WORK/cards for card-record."
  release_commit_list
}

# ---- step c: the owner cards (ADR-0002 D30.7; regalia-ceremony#111 step 2) --------------------------------------------
# owner-main, then owner-backup: each card's keys generated ON it, its certificate built from them, the card written back
# with touch fixed on SIG, DEC and AUT, and every slot attested (owner-cards.py enroll, proven on staging 35718625 on
# 2026-10-05). Then both cards joined into cards.json (card-record's --cards) and owner-cards.gpg (what step a imports).
# owner_card_enroll ROLE SERIAL: the enrolment of one card, its PINs from the terminal (a test stands in for the card here;
# owner-cards.py itself has no test switch).
owner_card_enroll() {
  python3 -Es "$HERE/owner-cards.py" enroll --role "$1" --yubikey-serial "$2" --name "$OC_NAME" --email "$OC_EMAIL" \
      --breakglass-recipient "$WORK/breakglass.recipient" --out "$WORK/cards" < /dev/tty
}
oc_enrolled() { # oc_enrolled ROLE: the serial of the card this session enrolled in ROLE, or nothing
  local f
  for f in "$WORK"/cards/owner-card-*.json; do
    [ -e "$f" ] || continue
    python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("role") == sys.argv[2] else 1)' "$f" "$1" \
      && { f="${f##*/owner-card-}"; printf '%s' "${f%.json}"; return 0; }
  done
  return 0
}
oc_insert_card() {
  warn "Insert the $1 card ALONE: unplug every other YubiKey, Nitrokey and card reader (owner-cards refuses any), then type its serial."
  read -r -p "   serial of the $1 card: " OC_SERIAL
}
# oc_files: each FINISHED owner card's files (a card's facts .json is written last, and a failed card's outputs are
# removed), by their exact names, then cards.json and owner-cards.gpg: never a glob that a partial card could match (d9)
oc_files() {
  local facts serial base x
  for facts in "$WORK"/cards/owner-card-*.json; do
    [ -f "$facts" ] || continue
    serial="${facts##*/owner-card-}"; serial="${serial%.json}"
    case "$serial" in ''|*[!0-9]*) continue;; esac
    base="$WORK/cards/owner-card-$serial"
    for x in .json .gpg .rev.age .att.der .sig.attest.der .dec.attest.der .aut.attest.der; do printf '%s\n' "$base$x"; done
  done
  printf '%s\n' "$WORK/cards/cards.json" "$WORK/cards/owner-cards.gpg"
}
owner_cards_commit_list() {
  local f
  warn "COMMIT after the ceremony (hsm-backups/cards/): both owner cards' certificates, attestations and facts."
  while IFS= read -r f; do
    [ -f "$f" ] && warn "     $(basename "$f")  sha256 $(sha256sum < "$f" | cut -c1-64)"
  done < <(oc_files)
  return 0
}

step_owner_cards() {
  b "Owner cards — owner-main and owner-backup: keys generated on each card, touch fixed, attested (ADR-0002 D30.7)"
  local role serial main backup
  [ -n "${WORK:-}" ] && [ -d "$WORK" ] || { err "no session workdir: nothing is made outside it."; return 1; }
  [ -s "$WORK/breakglass.recipient" ] || { err "no break-glass recipient in this session: make the break-glass key first (step 3, option g); each card's revocation certificate is sealed to it."; return 1; }
  ( umask 077; mkdir -p "$WORK/cards" ) || return 1
  if [ -z "${OC_NAME:-}" ]; then read -r -p "   the owner's name on both certificates: " OC_NAME; fi
  if [ -z "${OC_EMAIL:-}" ]; then read -r -p "   the owner's e-mail on both certificates: " OC_EMAIL; fi
  [ -n "$OC_NAME" ] && [ -n "$OC_EMAIL" ] || { err "the certificates need a name and an e-mail: nothing was made."; return 1; }
  for role in owner-main owner-backup; do
    [ -n "$(oc_enrolled "$role")" ] && { info "the $role card ($(oc_enrolled "$role")) is already enrolled in this session."; continue; }
    oc_insert_card "$role"
    serial="$OC_SERIAL"
    case "$serial" in ''|*[!0-9]*) err "a card's serial is digits: nothing was enrolled."; return 1;; esac
    [ ! -e "$WORK/cards/owner-card-$serial.json" ] || { err "card $serial is already enrolled as the other owner card: insert the $role card."; return 1; }
    info "the card's admin PIN, then its user PIN, when asked; touch the card when it blinks:"
    owner_card_enroll "$role" "$serial" || { err "the $role card ($serial) was NOT enrolled (reason above)."; return 1; }
    warn "REMOVE the $role card now, and WRITE its primary fingerprint (above) on the ceremony sheet."
  done
  main="$(oc_enrolled owner-main)"; backup="$(oc_enrolled owner-backup)"
  if [ ! -e "$WORK/cards/cards.json" ]; then
    python3 -Es "$HERE/owner-cards.py" cards --main "$WORK/cards/owner-card-$main.json" --backup "$WORK/cards/owner-card-$backup.json" \
        --out "$WORK/cards" || { err "the two owner cards could NOT be joined (reason above)."; return 1; }
  fi
  info "owner cards done: cards.json (for card-record) and owner-cards.gpg (for step a) are in $WORK/cards."
  owner_cards_commit_list
}

# ---- step k: the card record (regalia-ceremony#111, regalia-ceremony-oo0; regalia-kms#403, #408) ----------------------
# The root signs what steps c and r made: the owner cards' facts (cards.json) and both release cards' import facts, as
# the next card-ceremony record in $WORK/cards (card-record-N.record.json), logged in the laptop's signing state
# directory before it is released (offline-keys.py card-record). The FIRST card record ever also creates that
# directory's marker (--first-card-record): the operator says so by typing FIRST, since a later session that forgot to
# restore its state from the newest disc must never start a second history (a fork). A later session restores it here
# (state_restore) and signs the next record, superseding the last. Steps a and g (genesis) read the newest record.
# card_record_sign SEALED STATE [--first-card-record]: the writer, the k shares on stdin; its confirmation (the sequence
# and the digest's first 8 hex) typed at the terminal (a test stands in for the terminal here; offline-keys.py itself
# has no test switch).
card_record_sign() {
  local sealed="$1" sd="$2" fact1="" fact2=""
  shift 2
  { read -r fact1; read -r fact2; } < <(rk_facts match)
  python3 -Es "$HERE/offline-keys.py" card-record --sealed "$sealed" --cards "$WORK/cards/cards.json" \
      --release-import "$fact1" --release-import "$fact2" --state-dir "$sd" --out "$WORK/cards" \
      "$@" < "$(oa_shares_in)"
}
card_record_sealed() { # the sealed set the root signs from: step o's in this session, else a later session's archived copy
  if [ -s "$WORK/offline/offline-keys.sealed.json" ]; then printf '%s' "$WORK/offline/offline-keys.sealed.json"
  elif [ -s "$WORK/rotation/offline-keys.sealed.json" ]; then printf '%s' "$WORK/rotation/offline-keys.sealed.json"; fi
}
step_card_record() {
  b "Card record — the root signs the owner cards' and the release cards' facts (regalia-ceremony#111; regalia-kms#403)"
  local sealed sd answer before after first=()
  [ -n "${WORK:-}" ] && [ -d "$WORK" ] || { err "no session workdir: nothing is made outside it."; return 1; }
  sealed="$(card_record_sealed)"
  [ -n "$sealed" ] || { err "no offline keys in this session ($WORK/offline/offline-keys.sealed.json): run step o first (the root signs this record)."; return 1; }
  [ -s "$WORK/cards/cards.json" ] || { err "no owner cards' facts ($WORK/cards/cards.json): run step c first (both owner cards)."; return 1; }
  [ "$(rk_imported)" -eq 2 ] || { err "$(rk_imported) release cards hold this developers' set ($WORK/cards/release-import-*.json): run step r first (both release cards)."; return 1; }
  [ -z "$(rk_facts stale)" ] || { err "release-import facts of another set are in $WORK/cards: step r names them; remove them first."; return 1; }
  sd="$(state_dir)"
  if [ ! -e "$sd/signing-record.jsonl" ] && [ ! -e "$sd/regalia-signing-state.json" ]; then
    warn "this session has no signing state ($sd). If an archive disc carries a state/ directory, this is NOT the first card"
    warn "record: it is restored from the NEWEST disc first. Only the very first card record of this root starts a new one."
    answer="$(state_ask "type FIRST if no disc carries a state/ directory yet, or RESTORE to restore it from the newest disc" CARD_RECORD_FIRST)"
    case "$answer" in
      FIRST)
        [ -e "$sd" ] || ( umask 077; mkdir "$sd" ) || return 1
        first=(--first-card-record);;
      RESTORE)
        state_restore "$sealed" || return 1;;
      *) err "neither FIRST nor RESTORE was typed: nothing was signed."; return 1;;
    esac
  elif [ ! -s "$sd/signing-record.jsonl" ]; then
    # a first run that stopped after the marker, before its line (no log, or the empty one a crash between the log's
    # creation and its first line leaves): the writer finishes it as the first, and refuses a log that is not empty
    first=(--first-card-record)
  fi
  before="$(oa_card_record)"
  info "the record below names the owner cards and the release cards: compare each serial and key with the ceremony sheet."
  info "type $(K) shares of the OFFLINE keys' set (the root signs the record), then Ctrl-D; then the sequence and the digest's first 8 hex:"
  card_record_sign "$sealed" "$sd" ${first[@]+"${first[@]}"} \
    || { err "the card record was NOT signed (reason above). Fix it, then run this step again: a run that stopped half-way is finished or discarded by the next."; return 1; }
  after="$(oa_card_record)"
  [ -n "$after" ] && [ "$after" != "$before" ] || { err "no new card record was released in $WORK/cards: nothing was signed."; return 1; }
  python3 -Es "$HERE/offline-keys.py" state-status --state-dir "$sd" --sealed "$sealed" | sed 's/^/     /'
  warn "WRITE the card record's SEQUENCE and DIGEST (above) BY HAND on the ceremony sheet: genesis (step g) asks you to check both."
  warn "COMMIT after the ceremony (hsm-backups/cards/): $(basename "$after")  sha256 $(sha256sum < "$after" | cut -c1-64)"
}

# ---- step g: the genesis manifest, proposed (regalia-ceremony#134, regalia-htl; regalia-kms#361, #438) ---------------
# regalia-kms's `manifest propose --genesis` writes epoch 1 UNSIGNED, taking K_A from this session's offline-keys.record.json
# (--offline-keys-record) and nowhere else, the owner's keys from the newest card record (--card-record, step k) and the
# laptop's signing state (--state-dir). Before any regalia-kms code runs, this step refuses a missing record, one the
# sealed set's root did not sign, or one that is not the generation record kms takes (offline-keys.py genesis-check: the
# format contract of #134, pinned by test_genesis_record_contract.py). The image's regalia-kms tree is run only once its
# digest equals the one the ceremony kit pins (typed, as state_restore takes it). `manifest sign --genesis` comes after,
# through offline-keys.py sign (the k shares), and is shown, not run, here.
#
# THE TYPED SECOND CHANNEL (#134; the owner's decision is PENDING, recommendation: keep). With
# CEREMONY_GENESIS_TYPED_ANCHOR_CHECK=1 (the default) the operator also types K_A's ANCHOR-POLICY-FINGERPRINT from the
# ceremony SHEET (written by hand at step o), never shown here first, and the step refuses unless it is the verified
# record's. 0 drops that channel (the signed record alone then names K_A), loudly; any other value is refused.
genesis_typed_anchor_check() {
  case "${CEREMONY_GENESIS_TYPED_ANCHOR_CHECK:-1}" in
    1) return 0;;
    0) return 1;;
    *) return 2;;
  esac
}
genesis_tool_ok() { # genesis_tool_ok ROOT DIGEST: the image's regalia-kms tree, by the digest the kit pins
  local root="$1" digest="$2" got
  [ -n "$root" ] && [ -d "$root" ] && [ ! -L "$root" ] && [ -f "$root/deploy/baremetal/manifest.py" ] \
    || { err "'$root' is not a regalia-kms tree (no deploy/baremetal/manifest.py): nothing was proposed."; return 1; }
  case "$digest" in *[!0-9a-f]*|'') err "the tree's digest is 64 lowercase hex, from the image's build evidence: nothing was proposed."; return 1;; esac
  got="$(python3 -Es "$HERE/offline-keys.py" tree-digest --root "$root")" || { err "the tree's digest could not be computed: nothing was proposed."; return 1; }
  [ "$got" = "$digest" ] || { err "the regalia-kms tree's digest is $got, not the kit's $digest: it is not the reviewed tree. Nothing was proposed."; return 1; }
}
genesis_propose() { # genesis_propose TOOL_ROOT ARGS...: regalia-kms's propose --genesis from its tree (the operator types at the console)
  # -I, and the digest-checked tree is the ONLY directory added to the module path (never the working directory): as
  # `python3 -m deploy.baremetal.manifest` run from that tree, without what -m would also take from the cwd
  local root="$1"; shift
  python3 -I -c 'import runpy, sys; sys.path.insert(0, sys.argv[1]); sys.argv = [sys.argv[0]] + sys.argv[2:]; runpy.run_module("deploy.baremetal.manifest", run_name="__main__", alter_sys=True)' \
      "$root" propose --genesis "$@"
}
step_genesis() {
  b "Genesis — epoch 1 proposed by regalia-kms, K_A from this session's offline-keys record (regalia-ceremony#134; regalia-kms#361)"
  local dir="$WORK/genesis" record="$WORK/offline/offline-keys.record.json" sealed="$WORK/offline/offline-keys.sealed.json"
  local typed_check card sd root_key tool_root tool_digest topology owner_wg_pub measurements system_pub nodes node n=0 args=() typed out rc
  [ -n "${WORK:-}" ] && [ -d "$WORK" ] || { err "no session workdir: nothing is made outside it."; return 1; }
  genesis_typed_anchor_check; typed_check=$?
  [ "$typed_check" -ne 2 ] || { err "CEREMONY_GENESIS_TYPED_ANCHOR_CHECK is 1 (the typed second channel, the default) or 0, not '${CEREMONY_GENESIS_TYPED_ANCHOR_CHECK}': nothing was proposed."; return 1; }
  [ -s "$sealed" ] || { err "no offline keys in this session ($sealed): genesis takes K_A from the session that generated it (step o)."; return 1; }
  [ -e "$record" ] || { err "no offline-keys generation record ($record): step o writes it. Genesis takes K_A from it only: nothing was proposed."; return 1; }
  [ -f "$record" ] && [ ! -L "$record" ] || { err "$record is not a plain file: nothing was proposed."; return 1; }
  card="$(oa_card_record)"
  [ -n "$card" ] || { err "no card record in this session ($WORK/cards/card-record-N.record.json): sign it first (step k)."; return 1; }
  sd="$(state_dir)"
  [ -f "$sd/regalia-signing-state.json" ] || { err "no signing state in this session ($sd): step k makes it (or restores it). Nothing was proposed."; return 1; }
  [ ! -e "$dir/genesis.unsigned.json" ] || { err "$dir/genesis.unsigned.json exists: nothing is overwritten (remove it to propose again)."; return 1; }
  if [ "$typed_check" -eq 0 ]; then
    info "K_A's fingerprint is typed from the ceremony SHEET (the ANCHOR-POLICY-FINGERPRINT written at step o), not from a screen."
    typed="$(state_ask "type the ANCHOR-POLICY-FINGERPRINT from the ceremony sheet (64 hex)" GENESIS_TYPED_ANCHOR)"
    root_key="$(printf '%s\n' "$typed" | python3 -Es "$HERE/offline-keys.py" genesis-check --record "$record" --sealed "$sealed" --typed-anchor)" \
      || { err "the offline-keys record was REFUSED (reason above): nothing was proposed."; return 1; }
  else
    warn "CEREMONY_GENESIS_TYPED_ANCHOR_CHECK=0: the typed second channel for K_A is OFF (the owner's decision on #134 is pending)."
    warn "K_A is then named by the root-signed record alone; the ceremony log records that this run skipped the typed check."
    root_key="$(python3 -Es "$HERE/offline-keys.py" genesis-check --record "$record" --sealed "$sealed" </dev/null)" \
      || { err "the offline-keys record was REFUSED (reason above): nothing was proposed."; return 1; }
  fi
  printf '%s\n' "$root_key" | grep -v '^ROOT-KEY ' | sed 's/^/   /'
  root_key="$(printf '%s\n' "$root_key" | sed -n 's/^ROOT-KEY //p')"
  [ "${#root_key}" -eq 64 ] && [ -n "${root_key##*[!0-9a-f]*}" ] || { err "the record's check named no root (64 hex): nothing was proposed."; return 1; }
  tool_root="$(state_ask "the image's regalia-kms tree (e.g. /usr/lib/regalia-kms)" GENESIS_TOOL_ROOT)"
  tool_digest="$(state_ask "that tree's digest, from the image's build evidence (64 hex)" GENESIS_TOOL_DIGEST)"
  genesis_tool_ok "$tool_root" "$tool_digest" || return 1
  topology="$(state_ask "the genesis topology (single-node or multi-node)" GENESIS_TOPOLOGY)"
  case "$topology" in
    single-node|multi-node) args=(--topology "$topology");;
    *) err "choose single-node or multi-node: nothing was proposed."; return 1;;
  esac
  if [ "$topology" = single-node ]; then
    owner_wg_pub="$(state_ask "the owner's boot-mesh WireGuard public key (64 lowercase hex)" GENESIS_OWNER_WG_PUB)"
    [[ "$owner_wg_pub" =~ ^[0-9a-f]{64}$ ]] || { err "the owner WireGuard public key must be 64 lowercase hex: nothing was proposed."; return 1; }
    args+=(--owner-wg-pub "$owner_wg_pub")
  fi
  measurements="$(state_ask "the measurements document epoch 1 commits to" GENESIS_MEASUREMENTS)"
  system_pub="$(state_ask "the root's own copy of the system-phase PCR key's public half (PEM)" GENESIS_SYSTEM_PUB)"
  nodes="$(state_ask "the enrolment directory: one directory per node, each with bundle.json, keep.json and activation.json" GENESIS_NODES)"
  for f in "$measurements" "$system_pub"; do
    [ -n "$f" ] && [ -f "$f" ] && [ ! -L "$f" ] || { err "'$f' is not a plain file: nothing was proposed."; return 1; }
  done
  [ -n "$nodes" ] && [ -d "$nodes" ] && [ ! -L "$nodes" ] || { err "'$nodes' is not a directory: nothing was proposed."; return 1; }
  for node in "$nodes"/*/; do
    node="${node%/}"
    [ -d "$node" ] && [ ! -L "$node" ] || continue
    for f in bundle.json keep.json activation.json; do
      [ -f "$node/$f" ] && [ ! -L "$node/$f" ] || { err "$node has no $f (enrol init, challenge and activate write the three): nothing was proposed."; return 1; }
    done
    args+=(--node "$node/bundle.json" "$node/keep.json" "$node/activation.json"); n=$((n+1))
  done
  [ "$n" -gt 0 ] || { err "no node in '$nodes': nothing was proposed."; return 1; }
  [ -e "$dir" ] || ( umask 077; mkdir "$dir" ) || return 1
  out="$dir/genesis.unsigned.json"
  info "Review the genesis topology: $topology"
  if [ "$topology" = single-node ]; then
    info "Review the owner WireGuard public key (hex): $owner_wg_pub"
  fi
  info "regalia-kms checks every node, the card record and the offline-keys record, then shows epoch 1: read every field,"
  info "check the card record's sequence and digest against the sheet, then type the two owner cards' serials, as printed ON THE CARDS."
  genesis_propose "$tool_root" --root-key "$root_key" --offline-keys-record "$record" --card-record "$card" --state-dir "$sd" \
      --measurements "$measurements" --system-pub "$system_pub" "${args[@]}" --out "$out"
  rc=$?
  [ "$rc" -eq 0 ] && [ -s "$out" ] || { err "regalia-kms did NOT propose the genesis manifest (reason above): nothing to sign."; return 1; }
  info "genesis proposed, UNSIGNED: $out  sha256 $(sha256sum < "$out" | cut -c1-64)"
  warn "NEXT, on this laptop: the offline root signs it, the fingerprint typed from the sheet (k shares on stdin):"
  # isolation-exempt: displayed, not run here; offline-keys.py sign's --exec takes exactly /usr/bin/python3 -Es -m (check_command)
  show "python3 -Es $HERE/offline-keys.py sign --sealed $sealed --who '<NAME>' --out $dir --tool-root $tool_root --tool-digest $tool_digest --state-dir $sd --output $dir/genesis.signed.json --exec /usr/bin/python3 -Es -m deploy.baremetal.manifest sign --genesis --proposal $out --out $dir/genesis.signed.json --signer root --key-fd '{keyfd:root}' --offline-session '{session}' --root-key '{root}' --state-dir '{state}'"
}

step_archive() {
  b "Archive disc (burn, then read every file back and checksum it)"
  info "One writer is enough (ADR-0002 D9): burn, push the tray shut, read the disc back and"
  info "check every file against the manifest. If a second drive is attached it is used for the"
  info "readback instead, which also catches a disc only the burning drive can read."
  warn "Archival disc (ADR-0002 D10): a Verbatim AZO archival DVD-R, which any DVD-R-capable writer burns,"
  warn "or an M-DISC, which needs a writer on the M-DISC compatibility list. 4.7 GB either way —"
  warn "far more than any key/shares need. SD cards / USB flash are NOT archival (charge leaks"
  warn "over years) — use the archive disc + paper only."
  # Stage a DEDICATED burn directory so the disc carries ONLY non-secret / encrypted
  # artifacts — NEVER the plaintext Shamir shares (w*, slip39.txt, secret.in, shares.txt,
  # sh*) or their print_share() text/QR (*.txt / *.png) that step 3 leaves loose in $WORK.
  # Those shares live ONLY on paper/metal; burning $WORK wholesale would permanently commit
  # the plaintext secret to archival media. We copy an explicit allowlist into $burn and
  # burn $burn — not $WORK.
  local burn="$WORK/mdisc"; rm -rf "$burn"; mkdir -p "$burn"
  # Stage the SELF-CONTAINED recovery kit so each M-DISC carries the runbooks + toolkit
  # (a recoverer must not need the repo or a network). Best-effort across image/repo layouts.
  local sdir; sdir="$HERE"; local kit="$burn/recovery-kit"; mkdir -p "$kit"
  cp -r "$sdir/recovery" "$kit/" 2>/dev/null || cp -r "$sdir/../recovery" "$kit/" 2>/dev/null || true
  cp "$sdir"/*.py "$sdir"/*.sh "$kit/" 2>/dev/null || true
  # sle4442-manager has no extension, so the globs above miss it; a recoverer reading a share off
  # a chip card needs it as much as the rest of the toolkit.
  cp "$sdir/sle4442-manager" "$kit/" 2>/dev/null || true
  # The breakglass key is post-quantum (age >= 1.3), and most distributions still ship an older age,
  # so the disc carries the image's own static age, age-keygen and sops with their SHA-256 sums. A
  # recoverer on a clean amd64 Linux machine runs them from bin/, without a network.
  # All three or nothing: a disc with a valid checksum but a missing binary cannot do the recovery
  # the runbook promises. The real ceremony refuses; a simulated one (no /opt/vault-bin) only warns.
  # Without the KCV a later PIN escrow cannot check its key (pin-escrow.sh refuses to run), so a disc
  # without it, or with a malformed one, is refused like a disc without the escrow tools.
  if ! grep -qxE '[0-9a-f]{16}' "$WORK/escrow-mac.kcv" 2>/dev/null; then
    if [ "${CEREMONY_SIMULATE:-}" = 1 ]; then
      warn "simulated run: no valid escrow-mac.kcv from step 0; the real ceremony refuses this disc."
    else
      err "escrow-mac.kcv (step 0) is missing or malformed: later PIN escrows could not check their key."
      err "Run step 0 again in this session; nothing was burned."
      return 1
    fi
  fi
  # The DKEK domain's key check value (the DKEK step): the token ceremony needs it to prove its domains
  # are not this one. A ceremony that made a DKEK (dkek.pbe exists) and has no valid value is refused.
  if [ -e "$WORK/dkek.pbe" ] && ! grep -qxE '[0-9a-f]{16}' "$WORK/dkek.kcv" 2>/dev/null; then
    if [ "${CEREMONY_SIMULATE:-}" = 1 ]; then
      warn "simulated run: no valid dkek.kcv from the DKEK step; the real ceremony refuses this disc."
    else
      err "dkek.kcv (the DKEK step) is missing or malformed: this ceremony's DKEK domain would have no recorded identity."
      err "Read the card's key check value (sc-hsm-tool) and re-run the DKEK step's import; nothing was burned."
      return 1
    fi
  fi
  # The offline keys' shares are on paper only: a shares file still in the workdir means step o never proved the
  # forms, and the disc waits for that (ADR-0002 D28).
  if [ -e "$WORK/offline/offline-shares.txt" ]; then
    if [ "${CEREMONY_SIMULATE:-}" = 1 ]; then
      warn "simulated run: the offline keys' forms were not proven (offline-shares.txt is still here); the real ceremony refuses this disc."
    else
      err "the offline keys' forms were not proven: $WORK/offline/offline-shares.txt is still here. Finish step o; nothing was burned."
      return 1
    fi
  fi
  # The owner cards (step c, D30.7): one card enrolled means both, joined, before a real burn
  if ls "$WORK"/cards/owner-card-*.json >/dev/null 2>&1 && [ ! -e "$WORK/cards/cards.json" ]; then
    if [ "${CEREMONY_SIMULATE:-}" = 1 ]; then
      warn "simulated run: the owner cards are not both enrolled and joined; the real ceremony refuses this disc."
    else
      err "the owner cards are not finished (one card enrolled, or not joined). Finish step c; nothing was burned."
      return 1
    fi
  fi
  # The release key (step r, D29.2): a developers' set made means both release cards must hold it and its forms be proven.
  if [ -e "$WORK/developers/developers.sealed.json" ] \
     && { [ -e "$WORK/developers/developers-shares.txt" ] || [ "$(rk_imported)" -ne 2 ] || [ -n "$(rk_facts stale)" ]; }; then
    if [ "${CEREMONY_SIMULATE:-}" = 1 ]; then
      warn "simulated run: the release key is not on both release cards with its forms proven; the real ceremony refuses this disc."
    else
      err "the release key is not finished (its forms unproven, not on both release cards, or another set's facts in cards/). Finish step r; nothing was burned."
      return 1
    fi
  fi
  # The owner authorizations (step a, regalia-kms#242): a ceremony that made the offline keys (step o) makes the KMS
  # platform, and no host enrols under v4 without its owner auth set. So, once the offline keys exist, the disc waits
  # for step a's root-signed proof that both owner cards open every node's envelope, whether step a was skipped,
  # failed and cleaned up, or left unproven (d9 on #130). A ceremony without the offline keys is not held to it.
  if { [ -e "$WORK/offline/offline-keys.sealed.json" ] || [ -e "$WORK/ownerauth/ownerauth.record.json" ]; } \
     && [ ! -e "$WORK/ownerauth/ownerauth-verified.record.json" ]; then
    if [ "${CEREMONY_SIMULATE:-}" = 1 ]; then
      warn "simulated run: the owner authorizations are not proven by both owner cards; the real ceremony refuses this disc."
    else
      err "the owner authorizations are not proven by both owner cards (no ownerauth-verified.record.json; step a skipped, failed or unfinished). Run step a; nothing was burned."
      err "step a needs the owner cards' exported keys and the card record, so the owner cards (step c), the release cards (step r) and the card record (step k) come before this disc."
      return 1
    fi
  fi
  # a rotation (step t): the disc waits for both owner cards' proof and the drill of the new recovery copies (#135)
  if [ -e "$WORK/ownerauth-rotation" ] && { [ ! -e "$WORK/ownerauth-rotation/ownerauth-verified.record.json" ] || [ ! -e "$WORK/ownerauth-rotation/drill-passed" ]; }; then
    if [ "${CEREMONY_SIMULATE:-}" = 1 ]; then
      warn "simulated run: the rotation is not proven by both owner cards and the drill; the real ceremony refuses this disc."
    else
      err "the rotation is not proven by both owner cards and its drill (step t unfinished). Run step t; nothing was burned."
      return 1
    fi
  fi
  mkdir -p "$kit/bin"
  local t staged=0
  for t in age age-keygen sops; do
    [ -x "/opt/vault-bin/$t" ] && cp "/opt/vault-bin/$t" "$kit/bin/" 2>/dev/null && staged=$((staged+1))
  done
  # The PIN escrow tools ride with them, under the same SHA256SUMS: after the ceremony, escrowing a PIN
  # change and choosing the escrow file at recovery both run THESE copies, never a repository's, which
  # anyone with write access to it could alter (escrow/pin-escrow.sh).
  local escrow_tools=0
  for t in pin-escrow.sh pin_escrow_mac.py; do
    [ -s "$sdir/escrow/$t" ] && cp "$sdir/escrow/$t" "$kit/bin/" 2>/dev/null && escrow_tools=$((escrow_tools+1))
  done
  if [ "$escrow_tools" != 2 ]; then
    rm -rf "${kit:?}/bin"
    err "the PIN escrow tools (escrow/pin-escrow.sh, escrow/pin_escrow_mac.py) are missing next to this script:"
    err "the disc could not escrow or select later PINs. Nothing was burned."
    return 1
  fi
  if [ "$staged" = 3 ]; then
    ( cd "$kit/bin" && sha256sum -- * > SHA256SUMS )
    info "Staged age, age-keygen, sops (static amd64) and the PIN escrow tools for the archive disc: recovery-kit/bin/."
  elif [ "${CEREMONY_SIMULATE:-}" = 1 ]; then
    rm -rf "${kit:?}/bin"
    warn "simulated run: /opt/vault-bin has $staged of age, age-keygen, sops; the real ceremony refuses this."
  else
    rm -rf "${kit:?}/bin"
    err "only $staged of age, age-keygen and sops are in /opt/vault-bin: the disc could not do an offline"
    err "post-quantum recovery. Rebuild the template; nothing was burned."
    return 1
  fi
  cp "$sdir/requirements.txt" "$kit/" 2>/dev/null || cp "$sdir/../requirements.txt" "$kit/" 2>/dev/null || true
  # SCHEME.txt: THIS ceremony's k and n, which the recovery documents refer to instead of assuming
  # 4-of-6 (the scheme is a parameter, ADR-0002 D13).
  printf 'SCHEME: %s-of-%s\nYou need the shares from any %s of the %s sealed cases.\nThe breakglass ssss key: ssss-combine -t %s\nSLIP-39 and DKEK password shares: any %s.\n' \
    "$(K)" "$(N)" "$(K)" "$(N)" "$(K)" "$(K)" > "$kit/SCHEME.txt"
  # Stage the HASH-PINNED wheels (shamir-mnemonic + mnemonic + their deps) so the
  # CLEAN-MACHINE / Tails recovery path RECOVERY-TECHNICAL.md endorses works with NO network:
  #   pip install --no-index --find-links wheels/ --require-hashes -r requirements.txt
  # The SLIP-39 tools `import shamir_mnemonic`/`mnemonic`, whose only documented install needs
  # PyPI — without these wheels on the disc, an air-gapped recoverer cannot reconstruct the
  # seeds, defeating the self-contained M-DISC claim. The wheels are baked into the vault-tools
  # image at build time (salt/vault-tools.sls). Best-effort across image/repo layouts; an
  # operator can override the source with CEREMONY_WHEELS_DIR. Wheels are non-secret.
  local wsrc
  for wsrc in "${CEREMONY_WHEELS_DIR:-}" "$sdir/wheels" "$sdir/../wheels" /opt/vault-ceremony/wheels; do
    [ -n "$wsrc" ] && [ -d "$wsrc" ] && ls "$wsrc"/*.whl >/dev/null 2>&1 \
      && { mkdir -p "$kit/wheels" && cp "$wsrc"/*.whl "$kit/wheels/" 2>/dev/null; break; }
  done
  if ls "$kit"/wheels/*.whl >/dev/null 2>&1; then
    info "Staged offline-recovery wheels for the archive disc (pip install --no-index --find-links wheels/)."
  else
    warn "No wheels/ staged — the CLEAN-MACHINE (Tails) recovery path will need network for the"
    warn "shamir-mnemonic/mnemonic packages. Bake wheels into the image (vault-tools.sls) or set"
    warn "CEREMONY_WHEELS_DIR to a 'pip download --require-hashes -r requirements.txt -d <dir>' tree."
  fi
  # The ENCRYPTED / public artifacts that ARE meant for the disc: the password-protected
  # DKEK share, the DKEK-wrapped private key, and the public funding pubkey. Each is safe at
  # rest on its own (the 4-of-6 DKEK password — held by custodians — is the real secret).
  # payload.age is the Tier-0 recovery payload — ciphertext under the breakglass age recipient,
  # whose secret key is the 4-of-6 Shamir split. Safe at rest exactly like the DKEK artifacts.
  # Its QR symbols are deliberately NOT burned: those are the PAPER representation of the same
  # bytes, and the stray-artifact guard below refuses every *.png precisely so a plaintext share
  # QR can never reach archival media. The disc carries the payload itself; paper carries the
  # symbols. Nothing needs the guard relaxed.
  # breakglass.recipient is the PUBLIC half of the breakglass key (step 3, option g): the SOPS re-key
  # (df-cicd sops-breakglass.yml) and any later encryption to it need it, and it is not secret.
  # escrow-mac.kcv is the escrow MAC key's check value (step 0): not secret, committed with
  # breakglass.recipient to the private tracker's escrow/ after the ceremony.
  # dkek.kcv is the DKEK domain's key check value: public, committed with them (regalia-ceremony#111).
  local art; for art in dkek.pbe dkek.kcv funding-wrapped.bin funding-pub.der payload.age breakglass.recipient escrow-mac.kcv; do
    [ -e "$WORK/$art" ] && cp "$WORK/$art" "$burn/" 2>/dev/null || true
  done
  # The offline keys (step o, ADR-0002 D28): their sealed file and break-glass copy are ciphertext, their records
  # public; all four go on the disc, in offline/ (their shares are on paper only, checked above).
  if [ -d "$WORK/offline" ]; then
    mkdir -p "$burn/offline"
    for art in "$WORK"/offline/offline-keys.sealed.json "$WORK"/offline/offline-keys.breakglass.age "$WORK"/offline/*.record.json; do
      [ -f "$art" ] && cp "$art" "$burn/offline/"
    done
  fi
  [ -d "$WORK/offline" ] && offline_commit_list
  # the owner cards (step c): certificates, attestations and facts public, each revocation sealed to the break-glass key
  if ls "$WORK"/cards/owner-card-*.json >/dev/null 2>&1; then
    mkdir -p "$burn/cards"
    while IFS= read -r art; do
      [ -f "$art" ] && cp "$art" "$burn/cards/"
    done < <(oc_files)
    owner_cards_commit_list
  fi
  # the card records (step k) and any rebuild record: root-signed, public, and what --rebuild-from-disc reads back
  # (DISC/cards/card-record-N.record.json) after the workdir is gone. A pending one (*.pending.json) never goes.
  for art in "$WORK"/cards/card-record-*.record.json; do
    [ -f "$art" ] || continue
    mkdir -p "$burn/cards" && cp "$art" "$burn/cards/"
  done
  # the developers' set (step r): its sealed file and break-glass copy are ciphertext, its record and the cards' facts public
  if [ -d "$WORK/developers" ]; then
    mkdir -p "$burn/developers"
    for art in "$WORK"/developers/developers.sealed.json "$WORK"/developers/developers.breakglass.age "$WORK"/developers/*.record.json \
               "$WORK"/cards/release-import-*.json; do
      [ -f "$art" ] && cp "$art" "$burn/developers/"
    done
    release_commit_list
  fi
  # the owner authorizations (step a): envelopes are ciphertext, records and the verify log public
  if [ -d "$WORK/ownerauth" ]; then
    mkdir -p "$burn/ownerauth"
    for art in "$WORK"/ownerauth/ownerauth-*.yk.gpg "$WORK"/ownerauth/ownerauth-*.bg.sops "$WORK"/ownerauth/*.record.json \
               "$WORK"/ownerauth/ownerauth-verify.jsonl "$WORK"/ownerauth/ownerauth-verify-key.*.yk.gpg; do
      [ -f "$art" ] && cp "$art" "$burn/ownerauth/"
    done
    ownerauth_commit_list
  fi
  if [ -e "$(state_dir)/regalia-signing-state.json" ]; then
    mkdir -p "$burn/state"
    for art in "$(state_dir)"/regalia-signing-state.json "$(state_dir)"/signing-record.jsonl "$(state_dir)"/card-record-rebuild.record.json; do
      [ -f "$art" ] && cp "$art" "$burn/state/"
    done
    state_commit_note "$( [ -s "$WORK/offline/offline-keys.sealed.json" ] && echo "$WORK/offline/offline-keys.sealed.json" || echo "$WORK/rotation/offline-keys.sealed.json")"
  fi
  if [ -d "$WORK/ownerauth-rotation" ]; then
    mkdir -p "$burn/ownerauth-rotation"
    for art in "$WORK"/ownerauth-rotation/ownerauth-*.yk.gpg "$WORK"/ownerauth-rotation/ownerauth-*.bg.sops "$WORK"/ownerauth-rotation/*.record.json \
               "$WORK"/ownerauth-rotation/ownerauth-verify.jsonl "$WORK"/ownerauth-rotation/ownerauth-verify-key.*.yk.gpg; do
      [ -f "$art" ] && cp "$art" "$burn/ownerauth-rotation/"
    done
    ownerauth_commit_list "$WORK/ownerauth-rotation" "hsm-backups/ownerauth/rotation-$(oa_record_at "$WORK/ownerauth-rotation")/"
  fi
  if [ -e "$kit/recovery" ] || ls "$kit"/*.py >/dev/null 2>&1; then
    info "Staged recovery kit for the archive disc (RECOVERY-START-HERE.txt + RECOVERY-TECHNICAL.md + toolkit): $kit"
  else
    warn "recovery kit not found next to the script — manually add recovery/ + scripts to the archive disc."
  fi
  # SAFETY NET: refuse to burn if any plaintext-share artifact slipped into the burn tree.
  # The allowlist copy above should never stage one; this catches a future regression before
  # it reaches irreversible media.
  # payload.txt is the PLAINTEXT Tier-0 payload — both wallet mnemonics and every hardware PIN
  # in one file, the single highest-value artifact the ceremony ever holds. The allowlist above
  # stages only payload.age, so it should never appear here; this catches the regression that
  # would otherwise commit it to write-once media.
  local stray; stray="$(find "$burn" -type f \( -name 'w[0-9]*' -o -name 'sh[0-9]*' \
      -o -name 'slip39*.txt' -o -name 'secret.in' -o -name 'shares.txt' \
      -o -name 'payload.txt' -o -name 'mixed.hex' -o -name 'dice*.hex' \
      -o -name '*share*.txt' -o -name '*.png' \) 2>/dev/null | head -1)"
  if [ -n "$stray" ]; then
    err "plaintext share artifact staged for the burn: $stray"
    err "Shares belong on paper/metal ONLY — refusing to commit a secret to archival media."
    return 1
  fi
  warn "Also burn the SEALED custodian-contact sheet's content is NOT on the disc — it is the"
  warn "printed sheet sealed in each case (your chosen model). Keep it sealed, not on the archive disc."
  info "Typical (review paths/devices first):"
  # Burn and verify drives. Two USB drives are /dev/sr0 + /dev/sr1. With ONE USB writer and a
  # laptop's internal bay drive, the bay belongs to dom0 and reaches this qube read-only through
  # `qvm-block`, as /dev/xvdX: set CEREMONY_VERIFY_DEV to that node. It can read, never burn.
  local bdev="${CEREMONY_BURN_DEV:-/dev/sr0}" vdev="${CEREMONY_VERIFY_DEV:-}"
  if [ -z "$vdev" ]; then
    # Any other attached optical drive, else the burning drive itself (ADR-0002 D9).
    local d
    for d in /dev/sr[0-9]*; do
      if [ -b "$d" ] && [ "$d" != "$bdev" ]; then vdev="$d"; break; fi
    done
    vdev="${vdev:-$bdev}"
  fi
  # -dvd-compat CLOSES a DVD-R/DVD+R: an open (appendable) disc reads badly in some drives, and an
  # archive disc is written once. Proven on a Verbatim AZO DVD-R, 2026-09-25: status "complete".
  show "growisofs -dvd-compat -Z $bdev -R -J '$burn'     # burn on drive A ($bdev), and close the disc"
  info "A slim USB writer ejects its tray after the burn and cannot pull it back: push it shut"
  info "(or move the disc to drive B) and wait for the drive to settle before the readback."
  case "$vdev" in
    "$bdev") info "Readback on the same drive: push the tray shut and wait for it to settle first." ;;
    /dev/sr*) : ;;
    *) info "Verify drive $vdev is a block-attached drive. Move the disc into it, then in dom0:"
       show "qvm-block attach --ro <this-qube> dom0:sr0      # the internal bay drive, READ-ONLY"
       info "and check which node appeared here (lsblk) — it must be $vdev." ;;
  esac
  show "mount -o ro $vdev /mnt && ( cd /mnt && sha256sum -c manifest.sha256 )   # verify FROM the disc ($vdev), not the source tree"
  show "d=\$(mktemp -d) && xorriso -osirrox on -indev $vdev -extract / \"\$d\" && ( cd \"\$d\" && sha256sum -c manifest.sha256 )   # same check without a kernel mount"
  info "Generate a checksum manifest of what you burn first (recurses into recovery-kit/):"
  run "( cd '$burn' && find . -type f ! -name manifest.sha256 -print0 | xargs -0 sha256sum > manifest.sha256 ) && cat '$burn/manifest.sha256'"
}

# The owner authorizations' recovery drill (owner decision 2026-10-05, regalia-kms#242): the recovery identity opened
# from k shares of the offline set into a 0600 file in the RAM workdir, one node's recovery copy decrypted with sops and
# checked against the root-signed record's check value (no TPM), and the identity file shredded by its exact path.
ownerauth_drill() { # [DIR SEALED]: step a's set by default; the rotation's (step t) when named
  local dir="${1:-$WORK/ownerauth}" sealed="${2:-$WORK/offline/offline-keys.sealed.json}" key="$WORK/ownerauth-recovery.key" nodes
  [ -e "$dir/ownerauth.record.json" ] || { info "no owner authorizations in this session: no owner-auth drill."; return 0; }
  [ ! -e "$key" ] || { err "$key exists: a drill before this one did not finish; shred it (shred -u -- '$key') first."; return 1; }
  nodes="$(python3 -I -c 'import json,sys; print(" ".join(sorted(json.load(open(sys.argv[1]))["record"]["nodes"])))' "$dir/ownerauth.record.json")" \
    || { err "the owner-authorization record cannot be read."; return 1; }
  # in a subshell: its EXIT trap removes the identity on every path out (a failed open or decrypt, Ctrl-C), and the
  # session's own traps are left as they were (d9 on rc#133)
  # No trap survives SIGKILL or a power cut: the identity is then left on the RAM file system only, and the next
  # drill refuses to start until it is shredded by hand (the check above).
  (
    trap 'shred -u -- "$key" 2>/dev/null || rm -f -- "$key"' EXIT
    trap 'exit 130' INT TERM
    rc=0
    info "Owner-auth recovery drill: type $(K) shares of the OFFLINE keys' set, then Ctrl-D:"
    python3 -Es "$HERE/offline-keys.py" open-recovery-identity --sealed "$sealed" --out "$key" \
        < "$(oa_shares_in)" >/dev/null || { err "the recovery identity was NOT opened (reason above)."; exit 1; }
    for node in $nodes; do
      if SOPS_AGE_KEY_FILE="$key" sops decrypt --input-type binary --output-type binary "$dir/ownerauth-$node.bg.sops" \
           | python3 -Es "$HERE/offline-keys.py" ownerauth-check --record "$dir/ownerauth.record.json" --node "$node" \
               --sealed "$sealed" >/dev/null; then
        info "owner-auth drill: node $node's recovery copy opens and matches the record the root signed."
      else
        err "owner-auth drill FAILED for node $node: its recovery copy does not give the recorded value (reason above)."; rc=1
      fi
    done
    exit "$rc"
  )
  local rc=$?
  [ ! -e "$key" ] || { err "the recovery identity file $key could not be removed: remove it by hand NOW."; return 1; }
  [ "$rc" = 0 ] && info "owner-auth drill passed for every node ($nodes)."
  return "$rc"
}

step_drill() {
  b "Recovery drill (do this BEFORE relying on any share set)"
  ownerauth_drill || return 1
  info "Reconstruct from exactly k shares on THIS air-gapped qube, prove it works, re-seal."
  info "ssss:        feed any $(K) of the $(N) share lines to:   ssss-combine -t $(K) -q"
  info "SLIP-0039:   shamir recover   (paste any $(K) word-shares)"
  info "age/HSM:     decrypt a sops file to /dev/null with the recovered key, or unwrap into a"
  info "             spare HSM and sign a test message. Then shred this qube."
  warn "An untested share set is not a backup. Re-drill after any redistribution."
}

step_recovery_card() {
  b "Break-glass recovery instruction card (DVD-case sized — NO secrets)"
  info "Prints the recovery PROCEDURE (how to reconstruct from the shares + archive disc)."
  info "Cut along the dashed line; it fits inside a DVD keep-case beside the archive disc."
  local ps="$WORK/recovery-card.ps" cid serial hsm_flag=""
  read -r -p "   case id for this case (e.g. DF-BG-01, blank=none): " cid
  read -r -p "   holographic sticker serial on this case (blank=none): " serial
  # FUNDING CUSTODY MODEL — decides whether the card prints the DKEK/unwrap restore (funding key
  # born non-exportable in the Nitrokey HSM, backed up ONLY as the DKEK-wrapped blob + dkek.pbe +
  # 4-of-6 password shares, NO SLIP-39 funding shares) or the default SLIP-39 funding-seed recovery.
  #
  # DO NOT infer this from $WORK/funding-wrapped.bin alone: $WORK is per-session tmpfs that
  # cleanup() shreds on exit, so printing this card in a SEPARATE session from step_hsm_funding
  # (or after a crash) finds no artifact and would silently emit the SEED card — sending a
  # born-in-HSM recoverer to a nonexistent funding-shares.txt / funding.mnemonic instead of the
  # sc-hsm-tool --unwrap-key restore, stranding recovery of the real custodial funds. Ask the
  # operator EXPLICITLY; a detected artifact only pre-selects the default. When the model is
  # undetermined, REFUSE to guess rather than defaulting to the seed variant.
  local detected=""
  if [ -s "$WORK/funding-wrapped.bin" ]; then
    detected=hsm
    info "HSM funding artifact detected this session (funding-wrapped.bin)."
  fi
  local model=""
  while :; do
    local ans=""
    if [ -n "$detected" ]; then
      read -r -p "   Funding custody model — hsm=born-in-HSM DKEK-restore, seed=SLIP-39 recovery [hsm/seed, Enter=$detected]: " ans || true
      ans="${ans:-$detected}"
    elif ! read -r -p "   Funding custody model — was the funding key BORN IN THE HSM (DKEK-restore) or SEED-backed (SLIP-39)? [hsm/seed]: " ans; then
      warn "no funding-custody model given — refusing to guess (a wrong card strands recovery)."
      warn "Re-run step 6 and answer 'hsm' (born-in-HSM) or 'seed' (SLIP-39 funding seed)."
      return 0
    fi
    case "$ans" in
      hsm|HSM|h|H)   model=hsm;  hsm_flag="--hsm-funding"; break;;
      seed|SEED|s|S) model=seed; hsm_flag="";             break;;
      *) warn "answer 'hsm' (funding key born in the HSM) or 'seed' (SLIP-39 funding seed) — this selects the recovery procedure printed on the card.";;
    esac
  done
  if [ "$model" = hsm ]; then
    info "card will carry the DKEK-import / sc-hsm-tool --unwrap-key restore procedure."
  else
    info "card will carry the default SLIP-39 funding-seed recovery procedure."
  fi
  show "make-recovery-card.py -o recovery-card.ps --case-id '$cid' --seal-serial '$serial' --threshold $(K) --shares $(N) $hsm_flag"
  if python3 -Es "$HERE/make-recovery-card.py" -o "$ps" --date "$(date +%F)" --case-id "$cid" --seal-serial "$serial" \
       --threshold "$(K)" --shares "$(N)" $hsm_flag >/dev/null 2>&1; then
    info "card written: $ps"
  else
    warn "card generation failed (need python3 + make-recovery-card.py)"; return 0
  fi
  if [ -n "$PRINTER" ]; then
    run "lp -d '$PRINTER' '$ps'" && info "sent recovery card to $PRINTER (cut along the dashed line)" || warn "print skipped"
  else
    warn "no printer set — print it yourself: lp -d <queue> $ps"
  fi
  # THE OUTER LABEL (owner, 2026-09-29): the release rules on the OUTSIDE of the case, so a holder can
  # check them, and refuse, without breaking the seal. It says nothing about what is inside, and the
  # distress answer itself is never printed: only what to do when it is given.
  local label="$WORK/case-label.ps"
  if python3 -Es "$HERE/case-label.py" -o "$label"; then
    if [ -n "$PRINTER" ]; then
      run "lp -d '$PRINTER' '$label'" && info "sent the outer case label to $PRINTER: write the case ID and seal serial on it, stick it OUTSIDE the case" || warn "label print skipped"
    else
      warn "no printer set — print the outer case label yourself: lp -d <queue> $label"
    fi
  else
    warn "could not build the outer case label"
  fi
}

# =============================================================================
main() {
  b "Custodial-wallet key ceremony — interactive guide"
  warn "Run this on the AIR-GAPPED vault qube only. Real keys = no undo. First run = dry run."
  check_scheme || return 1
  info "Shamir scheme: any $(K) of $(N) shares recover each secret (set CEREMONY_THRESHOLD and"
  info "CEREMONY_SHARES before starting to change it; every split, form and card follows it)."
  # MODE — the operator must type it explicitly. Default is prod (safe); typing prod again is
  # the no-op confirmation; typing dev opts OUT of the dev-default PIN guard. The mode is logged
  # so the audit trail records which mode the ceremony ran in.
  # Ask for the mode ONLY when there is a human at a terminal and the mode was not already
  # decided in the environment.
  #
  # REGRESSION GUARD: this prompt originally ran unconditionally and called `read`. Anything
  # driving main() through a pipe — the dress rehearsal does exactly that, feeding the printer
  # name then menu choices — had its FIRST line eaten by this prompt, which then saw an invalid
  # mode and returned before the menu ever rendered. A prompt must never consume stdin that was
  # not meant for it.
  if [ "${CEREMONY_MODE_EXPLICIT:-0}" = 1 ]; then
    info "CEREMONY_MODE=$CEREMONY_MODE (set in the environment; not prompting)"
  elif [ ! -t 0 ]; then
    info "CEREMONY_MODE=$CEREMONY_MODE (stdin is not a terminal; not prompting)"
  else
    printf '\n  MODE — type prod (default, fail-closed on dev-default PINs) or dev (Pico HSM devops path)\n'
    read -r -p "   mode [prod]> " mode_choice
    case "$mode_choice" in
      ""|"prod"|"p") CEREMONY_MODE="prod" ;;
      "dev"|"d") CEREMONY_MODE="dev" ;;
      *) err "unknown mode '$mode_choice' — expected prod or dev"; return 1 ;;
    esac
  fi
  info "CEREMONY_MODE=$CEREMONY_MODE (this is logged)"
  require_airgap_and_tools
  init_work
  manifest_plan || return 1
  pick_printer || true
  while true; do
    b "Choose a step"
    cat <<MENU
   0) Set HSM PIN defaults from a file (PROD: required before step 7; DEV: optional, warns)
   1) YubiKey  — hardware ops age/SOPS identity
   2) Nitrokey HSM 2 — cold funding key + DKEK $(K)-of-$(N) backup
   e) Entropy: generate a NEW wallet seed from dice + HSM (Nitrokey/Pico) + OS randomness (then step 3 c)
   3) Shamir split a recovery root (breakglass age key / mnemonic) + print shares
   4) Archive disc — AZO DVD-R or M-DISC (burn + readback verify)
   7) Tier-0 recovery payload -> encrypt + archival QR codes
   8) Write a SLIP-39 share to an SLE-4442 chip card
   9) Import the seed-derived funding key into the HSM (supported custody path)
   5) Recovery drill
   6) Print break-glass recovery instruction card (DVD-case sized)
   o) Offline keys: the membership root, the 3 boot-image keys and K_A, Shamir $(K)-of-$(N) (ADR-0002 D28; after 3 g)
   a) Owner authorizations: each KMS host's TPM owner auth, to both owner cards + its SOPS recovery copy (after o, card record)
   c) Owner cards: owner-main and owner-backup, keys generated on each, touch fixed, attested (D30.7; after 3 g)
   r) Release key: the developers' set, imported onto both release cards (D29.2, D30; after 3 g)
   k) Card record: the root signs the owner and release cards' facts (#111; after o, c and r; before a)
   g) Genesis: epoch 1 proposed by regalia-kms, K_A from the offline-keys record (#134; after k and the nodes' enrolment)
   t) Owner-auth rotation: new owner auths for enrolled hosts, from the archived sealed set (a later session; card record)
   w) After the archive's readback: the disc's signing state checked, then what the sheet and the disc label take
MENU
    [ -n "$CEREMONY_MANIFEST" ] && printf '   m) Manifest: generate a planned YubiKey PIV key + capture its evidence and operation proof\n'
    printf '   q) quit (workdir is shredded)\n'
    # Break on EOF (Ctrl-D, or an exhausted piped stdin) so the menu never spins forever on
    # empty reads — a non-interactive run must terminate, not hang.
    read -r -p "   > " choice || { menu_input_ended; break; }
    case "$choice" in
      0) step_set_pins;;
      1) step_yubikey_ops;;
      2) step_hsm_funding;;
      e|E) step_entropy_seed;;
      3) step_shamir;;
      4) step_archive;;
      5) step_drill;;
      6) step_recovery_card;;
      7) step_payload;;
      8) step_chipcard;;
      9) step_hsm_import;;
      o|O) step_offline_keys;;
      a|A) step_ownerauth;;
      c|C) step_owner_cards;;
      r|R) step_release_key;;
      k|K) step_card_record;;
      g|G) step_genesis;;
      t|T) step_ownerauth_rotate;;
      w|W) step_state_readback;;
      m|M) if [ -n "$CEREMONY_MANIFEST" ]; then step_manifest_yubikey; else warn "pick 1-9 or q"; fi;;
      q|Q) state_may_leave && break;;
      *) warn "pick 1-9 or q";;
    esac
    pause
  done
  manifest_record || return 1
  b "Done — workdir shredded on exit. Seal your media, clear the printer memory, power off the qube."
  info "Before funding, compare the funding address character by character in THREE places: the one"
  info "you wrote on paper, the one this vault derived when the seed was split (step 3), and the one"
  info "the recovery drill re-derives from exactly $(K) shares (derive-akash-address.py). Fund only if"
  info "all three are identical: that proves the shares control the address you will send to. An"
  info "explorer lookup or a test deposit proves only that the address exists, not who controls it."
}

# Run the wizard only when executed directly; sourcing (e.g. the test harness)
# loads the functions without starting the interactive menu.
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  if [ "${1:-}" = kms-dkek ]; then
    shift
    step_kms_dkek "$@"
  else
    main "$@"
  fi
fi
