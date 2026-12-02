#!/bin/bash
# Static gate: every shell script parses, and the Python compiles.
# Run:  bash tests/test_syntax.sh
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fail=0

echo "== bash -n (syntax) =="
while IFS= read -r -d '' f; do
    if bash -n "$f" 2>/dev/null; then echo "  ok: ${f#"$ROOT"/}"; else echo "  FAIL: ${f#"$ROOT"/}"; fail=1; fi
done < <(find "$ROOT" -name '*.sh' -not -path '*/.git/*' -print0)

echo "== shellcheck (if available) =="
if command -v shellcheck >/dev/null; then
    while IFS= read -r -d '' f; do
        # -S warning: gate on warnings and errors; "info" findings are style notes
        # (the `A && B || C` test idiom and deliberately literal single quotes in
        # mock scripts), not bugs. -e SC1091: don't follow sourced /etc files that
        # don't exist off-target.
        if shellcheck -S warning -e SC1091 "$f"; then echo "  ok: ${f#"$ROOT"/}"; else echo "  FAIL: ${f#"$ROOT"/}"; fail=1; fi
    done < <(find "$ROOT" -name '*.sh' -not -path '*/.git/*' -print0)
else
    echo "  (shellcheck not installed — skipped)"
fi

echo "== python compile =="
if python3 -m py_compile "$ROOT/webadmin/webadmin.py"; then echo "  ok: webadmin/webadmin.py"; else echo "  FAIL: webadmin"; fail=1; fi

echo "== no 'cmd | grep -q' in pipefail scripts (SIGPIPE false-negative) =="
# Every deployed script runs under `set -o pipefail`, where `cmd | grep -q PAT`
# is a correctness bug: grep -q exits on the first match, the writer gets
# SIGPIPE, and pipefail turns that into a non-zero pipeline — so a MATCH can be
# reported as a MISS. It is racy (depends on whether the writer had flushed),
# so it passes in tests with small mock output and fails on a real device.
# This bit us for real: have_route() reported "no default route" on a router
# that plainly had one, and the watchdog re-ran DHCP every 60s. Capture into a
# variable and pattern-match instead.
for f in "$ROOT"/scripts/rpi-router-*.sh "$ROOT"/scripts/update-app-whitelists.sh "$ROOT"/install.sh; do
    [ -e "$f" ] || continue
    # Strip comments before matching so the explanatory notes don't trip this.
    if grep -vE '^\s*#' "$f" | grep -qE '\|\s*grep\s+-[a-zA-Z]*q'; then
        echo "  FAIL: ${f#"$ROOT"/} uses '| grep -q' under pipefail"
        grep -nvE '^\s*#' "$f" | grep -E '\|\s*grep\s+-[a-zA-Z]*q' | sed 's/^/        /'
        fail=1
    else
        echo "  ok: ${f#"$ROOT"/}"
    fi
done

echo "== systemd unit placeholders are all substituted by install.sh =="
# The radio units ship with __AP_IF__/__INET_IF__/__*_BIN__ placeholders so the
# interface names keep coming from router.conf. A placeholder that install.sh
# doesn't substitute produces a unit that fails at runtime on the Pi but looks
# fine in review — so assert every placeholder has a matching sed expression.
for unit in "$ROOT"/systemd/*.service "$ROOT"/systemd/*.timer; do
    [ -e "$unit" ] || continue
    while IFS= read -r ph; do
        if grep -q -- "s[|/]${ph}[|/]" "$ROOT/install.sh"; then
            echo "  ok: ${ph} substituted for $(basename "$unit")"
        else
            echo "  FAIL: ${ph} in $(basename "$unit") is never substituted by install.sh"
            fail=1
        fi
    done < <(grep -oE '__[A-Z0-9_]+__' "$unit" | sort -u)
done

echo "== systemd units have the sections they need =="
for unit in "$ROOT"/systemd/*.service; do
    [ -e "$unit" ] || continue
    if grep -q '^\[Unit\]' "$unit" && grep -q '^\[Service\]' "$unit"; then
        echo "  ok: $(basename "$unit") has [Unit] and [Service]"
    else
        echo "  FAIL: $(basename "$unit") is missing [Unit] or [Service]"; fail=1
    fi
done
for unit in "$ROOT"/systemd/*.timer; do
    [ -e "$unit" ] || continue
    if grep -q '^\[Timer\]' "$unit"; then echo "  ok: $(basename "$unit") has [Timer]"
    else echo "  FAIL: $(basename "$unit") is missing [Timer]"; fail=1; fi
done

echo "== ExecStart paths are absolute (systemd requires it) =="
while IFS= read -r line; do
    val="${line#*=}"; val="${val#-}"           # strip Exec*= and any '-' prefix
    case "$val" in
        /*|__*) echo "  ok: ${val%% *}" ;;
        *) echo "  FAIL: non-absolute Exec path: $val"; fail=1 ;;
    esac
done < <(grep -hE '^Exec(Start|StartPre|StartPost|Stop)=' "$ROOT"/systemd/*.service 2>/dev/null)

echo "== hotspot boot-path invariants =="
# A phone that joins the moment the SSID appears after a power cycle must find a
# working AP: radio awake (no power-save), the address Pi-hole serves DHCP on,
# and Pi-hole already running. Each was missing on the deployed device.
HU="$ROOT/systemd/rpi-router-hostapd.service"
check() {  # check <description> <command...>
    local desc="$1"; shift
    if "$@" >/dev/null 2>&1; then echo "  ok: $desc"; else echo "  FAIL: $desc"; fail=1; fi
}
not() { ! "$@"; }
check "hotspot unit starts after pihole-FTL"          grep -qE '^After=.*pihole-FTL\.service' "$HU"
check "hotspot unit is NOT ordered after rpi-router (boot deadlock)" \
      not grep -qE '^(After|PartOf|Requires|BindsTo)=.*rpi-router\.service' "$HU"
check "hotspot unit waits for its interface"          grep -qE '^ExecStartPre=.*ip link show __AP_IF__' "$HU"
check "hotspot unit resets the interface first"   grep -qE '^ExecStartPre=.*ip link set __AP_IF__ down' "$HU"
check "hotspot unit turns power-save off first"       grep -qE '^ExecStartPre=.*iw dev __AP_IF__ set power_save off' "$HU"
check "hotspot unit sets the AP address first"        grep -qE '^ExecStartPre=.*ip addr replace __AP_IP__/24 dev __AP_IF__' "$HU"
pre_last=$(grep -nE '^ExecStartPre=' "$HU" | tail -1 | cut -d: -f1)
start_ln=$(grep -nE '^ExecStart=' "$HU" | head -1 | cut -d: -f1)
check "the preconditions run before hostapd"          test "${pre_last:-0}" -lt "${start_ln:-0}"
check "install.sh masks dhcpcd"                       grep -qE '^\s*systemctl mask dhcpcd' "$ROOT/install.sh"
check "install.sh re-asserts the AP address after dhcpcd stops" \
      grep -qE 'ip addr replace "\$\{AP_IP\}/24" dev "\$AP_IF"' "$ROOT/install.sh"
check "journal files are small (a power cut strands one)" grep -qE '^SystemMaxFileSize=2M' "$ROOT/install.sh"
check "install.sh enables brcmfmac leave-reason logging"  grep -qE '^options brcmfmac debug=' "$ROOT/install.sh"

echo "== docs: relative links resolve =="
while IFS= read -r -d '' md; do
    dir=$(dirname "$md")
    while IFS= read -r link; do
        target="${link%%#*}"                       # drop any #anchor
        [ -n "$target" ] || continue               # pure in-page anchor
        case "$target" in http*|mailto:*) continue ;; esac
        if [ -e "$dir/$target" ]; then :; else echo "  FAIL: ${md#"$ROOT"/} -> $link"; fail=1; fi
    done < <(grep -oE '\]\([^)]+\)' "$md" | sed -E 's/^\]\(([^) ]+).*$/\1/')
done < <(find "$ROOT" -name '*.md' -not -path '*/.git/*' -print0)
echo "  (done)"

echo "== repo hygiene: nothing secret-bearing is tracked =="
if command -v git >/dev/null && git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
    bad=$(git -C "$ROOT" ls-files | grep -E '(^|/)(router\.conf|webadmin\.conf)$|\.(img|pem|key)$' || true)
    if [ -n "$bad" ]; then echo "  FAIL: tracked secret-bearing file(s): $bad"; fail=1; else echo "  ok: no live config, key or image is tracked"; fi
else
    echo "  (not a git checkout — skipped)"
fi

echo
[ "$fail" -eq 0 ] && echo "STATIC CHECKS PASSED" || echo "STATIC CHECKS FAILED"
exit "$fail"
