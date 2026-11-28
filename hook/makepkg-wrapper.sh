#!/bin/bash
# Scan AUR PKGBUILDs with traur before makepkg builds them.
#
# Install as /usr/local/bin/makepkg (it shadows /usr/bin/makepkg in PATH).
# Only fires inside an AUR helper's build cache, so local builds are untouched.
#
# Why this exists: the ALPM hook is PreTransaction, which runs after makepkg has
# already executed build(). A payload in build() has run by then. Scanning here
# happens before the build starts.
#
# Security & compatibility invariants:
#  - NEVER `source PKGBUILD` before traur scans it (a top-level payload in
#    PKGBUILD would execute before scanning!). Package name is extracted purely
#    statically from .SRCINFO, PKGBUILD text, or directory basename.
#  - Pass pure metadata/query passes straight through so we never corrupt the
#    stdout yay/paru parses (#19), while still scanning `--nobuild`/`-o` (which
#    executes `prepare()`!).
#  - Read the verdict from --json so a failed scan is never treated as trusted.

set -o pipefail

TRAUR_BIN="${TRAUR_BIN:-traur}"
REAL_MAKEPKG="${TRAUR_REAL_MAKEPKG:-/usr/bin/makepkg}"

if [[ -t 2 ]]; then
    ALL_OFF="$(tput sgr0)"; BOLD="$(tput bold)"; GREEN="${BOLD}$(tput setaf 2)"; YELLOW="${BOLD}$(tput setaf 3)"; RED="${BOLD}$(tput setaf 1)"
else
    ALL_OFF=""; BOLD=""; GREEN=""; YELLOW=""; RED=""
fi
tmsg()  { printf '%s==>%s%s %s%s\n' "$GREEN"  "$ALL_OFF" "$BOLD" "$1" "$ALL_OFF" >&2; }
twarn() { printf '%s==> WARNING:%s%s %s%s\n' "$YELLOW" "$ALL_OFF" "$BOLD" "$1" "$ALL_OFF" >&2; }
terr()  { printf '%s==> ERROR:%s%s %s%s\n' "$RED" "$ALL_OFF" "$BOLD" "$1" "$ALL_OFF" >&2; }

# Commands always passed straight through. Metadata/query invocations must not
# be intercepted or have their stdout disturbed. Note: `--nobuild`/`-o` is NOT
# skipped because it executes `prepare()`.
for arg in "$@"; do
    case "$arg" in
        --printsrcinfo|--packagelist|--verifysource|--allsource|-S|--source|--geninteg|-g|--help|-h|--version|-V)
            exec "$REAL_MAKEPKG" "$@";;
    esac
done

[[ -f PKGBUILD ]] || exec "$REAL_MAKEPKG" "$@"

# Only scan inside an AUR helper's build directory (unless overridden for testing).
if [[ -z "${TRAUR_WRAPPER_FORCE_SCAN:-}" ]]; then
    yay_cache="${XDG_CACHE_HOME:-$HOME/.cache}/yay"
    paru_cache="${XDG_CACHE_HOME:-$HOME/.cache}/paru"
    pikaur_cache="${XDG_CACHE_HOME:-$HOME/.cache}/pikaur"
    trizen_cache="${XDG_CACHE_HOME:-$HOME/.cache}/trizen"
    case "$PWD/" in
        "$yay_cache/"*|"$paru_cache/"*|"$pikaur_cache/"*|"$trizen_cache/"*) ;;
        *) exec "$REAL_MAKEPKG" "$@";;
    esac
fi

# Extract package name PURELY STATICALLY — NEVER `source PKGBUILD` before scanning!
resolve_pkgbase_static() {
    local name=""
    if [[ -f .SRCINFO ]]; then
        name=$(sed -nE 's/^[[:space:]]*pkgbase[[:space:]]*=[[:space:]]*([^[:space:]#]+).*/\1/p' .SRCINFO | head -1)
        if [[ -z "$name" ]]; then
            name=$(sed -nE 's/^[[:space:]]*pkgname[[:space:]]*=[[:space:]]*([^[:space:]#]+).*/\1/p' .SRCINFO | head -1)
        fi
    fi
    if [[ -z "$name" ]]; then
        name=$(sed -nE "s/^[[:space:]]*pkgbase[[:space:]]*=[[:space:]]*['\"]?([A-Za-z0-9@._+-]+)['\"]?.*/\1/p" PKGBUILD | head -1)
    fi
    if [[ -z "$name" ]]; then
        name=$(sed -nE "s/^[[:space:]]*pkgname[[:space:]]*=[[:space:]]*\(?[[:space:]]*['\"]?([A-Za-z0-9@._+-]+)['\"]?.*/\1/p" PKGBUILD | head -1)
    fi
    if [[ -z "$name" ]]; then
        name=$(basename "$PWD")
    fi
    printf '%s' "$name"
}

pkgbase=$(resolve_pkgbase_static)
[[ -n "$pkgbase" ]] || pkgbase="local"

tmsg "traur: scanning $pkgbase before build..."
# Scan the whole directory once: PKGBUILD, .install, committed source=() files,
# companion scripts/patches, ELF binaries, and .SRCINFO consistency.
# stdout from traur stays captured so yay/paru parsing is never disturbed.
scan_json=$("$TRAUR_BIN" scan --dir "$PWD" --json 2>/dev/null)

tier=$(printf '%s\n' "$scan_json" | sed -n 's/.*"tier"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
score=$(printf '%s\n' "$scan_json" | sed -n 's/.*"score"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' | head -1)
reason=$(printf '%s\n' "$scan_json" | sed -n 's/.*"reason"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
gate=$(printf '%s\n' "$scan_json" | sed -n 's/.*"override_gate_fired"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)

tmsg "traur: $pkgbase — ${tier:-no verdict} (trust: ${score:-?}/100)"
if [[ -n "$gate" ]]; then
    terr "Override gate fired: $gate"
fi

# When flagged (non-Trusted), print the human-readable breakdown to stderr so
# the user can see WHY before answering the prompt.
if [[ "$tier" != "Trusted" && -n "$tier" ]]; then
    "$TRAUR_BIN" scan --dir "$PWD" >/dev/null || true
fi

prompt_tty() {
    local prompt="$1"
    if [[ -n "${TRAUR_WRAPPER_NONINTERACTIVE:-}" || ! -r /dev/tty || ! -w /dev/tty ]]; then
        return 1
    fi
    # Drain any stale buffered keystrokes (e.g. stray arrow keys pressed during
    # a prior package's build) so they don't corrupt the next [y/N] response.
    while IFS= read -r -t 0.01 -n 1 _ < /dev/tty 2>/dev/null; do :; done
    printf '%s' "$prompt" >/dev/tty
    IFS= read -r reply < /dev/tty || return 1
    reply="${reply#"${reply%%[![:space:]]*}"}"
    reply="${reply%"${reply##*[![:space:]]}"}"
    return 0
}

case "$tier" in
    Trusted)
        exec "$REAL_MAKEPKG" "$@";;
    Ok|Sketchy)
        if prompt_tty "${YELLOW}==>${ALL_OFF} ${pkgbase} is ${tier}. Continue? [Y/n] "; then
            [[ "$reply" =~ ^[Nn]([Oo])?$ ]] && { tmsg "aborted"; exit 1; }
        else
            twarn "non-interactive session; aborting ${tier} build of $pkgbase"
            exit 1
        fi
        ;;
    Suspicious|Malicious)
        terr "$pkgbase is $tier — blocking build!"
        if prompt_tty "${YELLOW}==> WARNING:${ALL_OFF} Continue anyway? [y/N] "; then
            [[ "$reply" =~ ^[Yy]([Ee][Ss])?$ ]] || { tmsg "aborted"; exit 1; }
        else
            tmsg "aborted"
            exit 1
        fi
        ;;
    Unknown)
        twarn "traur could not conclude for $pkgbase${reason:+: $reason}"
        twarn "This is not a verdict; the package was neither verified nor found suspicious."
        if prompt_tty "${YELLOW}==> WARNING:${ALL_OFF} Continue without a verdict? [y/N] "; then
            [[ "$reply" =~ ^[Yy]([Ee][Ss])?$ ]] || { tmsg "aborted"; exit 1; }
        else
            tmsg "aborted"
            exit 1
        fi
        ;;
    *)
        twarn "traur could not determine a verdict for $pkgbase"
        if prompt_tty "${YELLOW}==> WARNING:${ALL_OFF} Continue without a scan? [y/N] "; then
            [[ "$reply" =~ ^[Yy]([Ee][Ss])?$ ]] || { tmsg "aborted"; exit 1; }
        else
            tmsg "aborted"
            exit 1
        fi
        ;;
esac

exec "$REAL_MAKEPKG" "$@"
