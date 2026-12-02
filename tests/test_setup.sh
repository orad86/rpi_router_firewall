#!/bin/bash
# Behavioural test for rpi-router-setup.sh — the boot/apply entrypoint.
#
# Every external command is mocked, so the bring-up DECISIONS are exercised
# without root, radios, or a netfilter stack.
#
# The case this suite exists for: the script is re-run on every web-admin save
# and every `systemctl restart rpi-router`, and it used to tear the AP down
# unconditionally — pkill + link down + flush + restart — deauthenticating every
# connected phone. A phone deauthed mid-handshake reports "incorrect password",
# which is exactly what users complained about. It must now restart hostapd ONLY
# when the generated config actually changed or the unit is not running.
#
# Run:  bash tests/test_setup.sh
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SETUP="$HERE/../scripts/rpi-router-setup.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

MOCKBIN="$TMP/bin"; mkdir -p "$MOCKBIN"
export CALLS="$TMP/calls.log"
OUT="$TMP/out.log"
: > "$CALLS"

make_mock() { printf '#!/bin/bash\n%s\n' "$2" > "$MOCKBIN/$1"; chmod +x "$MOCKBIN/$1"; }

# --- mocked world ----------------------------------------------------------
make_mock id 'if [ "${1:-}" = "-u" ]; then echo "${MOCK_UID:-0}"; else /usr/bin/id "$@"; fi'
# sleep is a no-op: the real script sleeps ~1s per radio handover, and this
# suite must run in milliseconds.
make_mock sleep 'exit 0'
make_mock ip      'echo "ip $*" >> "$CALLS"; exit 0'
make_mock pkill   'echo "pkill $*" >> "$CALLS"; exit 0'
make_mock rfkill  'echo "rfkill $*" >> "$CALLS"; exit 0'
make_mock iw      'echo "iw $*" >> "$CALLS"; exit 0'
make_mock sysctl  'echo "sysctl $*" >> "$CALLS"; exit 0'
make_mock dig     'echo "dig $*" >> "$CALLS"; echo "1.2.3.4"; exit 0'
make_mock ipset   'echo "ipset $*" >> "$CALLS"
if [ "${1:-} ${2:-}" = "list -n" ]; then echo "app_whatsapp"; exit 0; fi
if [ "${1:-}" = "-t" ] && [ "${2:-}" = "list" ]; then
  echo "Name: ${3:-}"; echo "Number of entries: ${MOCK_SET_COUNT:-5}"; exit 0
fi
exit 0'

# systemctl: `is-active <unit>` is the QUERY the idempotence decision rests on,
# so it answers from MOCK state rather than always succeeding. Like the real
# systemctl, the non-quiet form prints the state and exits non-zero for anything
# but "active" — including "activating", which the setup script must treat as up.
make_mock systemctl 'echo "systemctl $*" >> "$CALLS"
case "$*" in
  *"is-active --quiet rpi-router-hostapd.service") [ "${MOCK_HOSTAPD_ACTIVE:-0}" = 1 ] && exit 0 || exit 3 ;;
  "is-active rpi-router-hostapd.service")
      if [ "${MOCK_HOSTAPD_ACTIVE:-0}" = 1 ]; then echo active; exit 0; fi
      echo "${MOCK_HOSTAPD_STATE:-inactive}"; exit 3 ;;
  *"is-active --quiet rpi-router-wpa.service")     [ "${MOCK_WPA_ACTIVE:-1}" = 1 ] && exit 0 || exit 3 ;;
  "is-active "*) echo active; exit 0 ;;
  "list-unit-files pihole-FTL.service --no-legend") echo "pihole-FTL.service enabled"; exit 0 ;;
esac
exit 0'

export PATH="$MOCKBIN:$PATH"

# --- stub config + the scripts the setup drives ----------------------------
export RPI_ROUTER_CONF="$TMP/router.conf"
export RPI_ROUTER_HOSTAPD_CONF="$TMP/hostapd-wlan0.conf"
export RPI_ROUTER_WPA_CONF="$TMP/wpa-wlan1.conf"
export RPI_ROUTER_FIREWALL="$TMP/firewall.sh"
export RPI_ROUTER_UPDATER="$TMP/updater.sh"
export RPI_ROUTER_HEALTHCHECK="$TMP/healthcheck.sh"
printf '#!/bin/bash\necho "FIREWALL $*" >> "$CALLS"\n'    > "$RPI_ROUTER_FIREWALL"
printf '#!/bin/bash\necho "UPDATER-RAN" >> "$CALLS"\n'    > "$RPI_ROUTER_UPDATER"
printf '#!/bin/bash\necho "HEALTHCHECK $*" >> "$CALLS"\n' > "$RPI_ROUTER_HEALTHCHECK"
chmod +x "$RPI_ROUTER_FIREWALL" "$RPI_ROUTER_UPDATER" "$RPI_ROUTER_HEALTHCHECK"

write_conf() {  # write_conf [extra lines...]
    cat > "$RPI_ROUTER_CONF" <<EOF
AP_IF="wlan0"
INET_IF="wlan1"
AP_IP="192.168.50.1"
COUNTRY="US"
AP_SSID="Example-Hotspot"
AP_PASS="${MOCK_AP_PASS:-correct horse battery}"
HOTSPOT_SSID="Starlink"
HOTSPOT_PASS="${MOCK_UP_PASS:-upstreampass}"
EOF
    for extra in "$@"; do echo "$extra" >> "$RPI_ROUTER_CONF"; done
}

fail=0
assert()     { if grep -qF -- "$2" "$CALLS"; then echo "  ok: $1"; else echo "  FAIL: $1 (missing: $2)"; fail=1; fi; }
assert_not() { if grep -qF -- "$2" "$CALLS"; then echo "  FAIL: $1 (unexpected: $2)"; fail=1; else echo "  ok: $1"; fi; }
assert_conf() {
    if grep -qF -- "$2" "$RPI_ROUTER_HOSTAPD_CONF"; then echo "  ok: $1"
    else echo "  FAIL: $1 (missing from hostapd conf: $2)"; fail=1; fi
}
assert_conf_not() {
    if grep -qF -- "$2" "$RPI_ROUTER_HOSTAPD_CONF"; then echo "  FAIL: $1 (unexpected: $2)"; fail=1
    else echo "  ok: $1"; fi
}
assert_out() { if grep -qF -- "$2" "$OUT"; then echo "  ok: $1"; else echo "  FAIL: $1 (missing from output: $2)"; fail=1; fi; }

run_setup() { : > "$CALLS"; bash "$SETUP" > "$OUT" 2>&1; }

# ===========================================================================
echo "== first run: writes the config and starts the AP =="
rm -f "$RPI_ROUTER_HOSTAPD_CONF"; write_conf
export MOCK_HOSTAPD_ACTIVE=0
run_setup

assert_conf "sets the channel"                  "channel=6"
assert_conf "opens a control socket"            "ctrl_interface=/var/run/hostapd"
assert_conf "raises the inactivity limit"       "ap_max_inactivity=1800"
assert_conf "is patient with EAPOL retries"     "wpa_pairwise_update_count=8"
assert_conf "pins the group rekey interval"     "wpa_group_rekey=86400"
assert_conf "does not kick on low ack"          "disassoc_low_ack=0"
# Handshake-level evidence: without these the journal cannot tell a lost EAPOL
# frame from a genuinely wrong passphrase. syslog off = no duplicate lines.
assert_conf "logs 802.11 + WPA to stdout"       "logger_stdout=9"
assert_conf "at debug level (the handshake)"    "logger_stdout_level=1"
assert_conf "does not log everything twice"     "logger_syslog=0"
assert_conf "uses WPA2 by default"              "wpa=2"
# The passphrase must land byte-for-byte, spaces included: bash `source` plus an
# unquoted heredoc are two expansion stages, and a mangled PSK locks everyone out.
assert_conf "writes the passphrase verbatim"    "wpa_passphrase=correct horse battery"
# GNU stat first: on Linux `stat -f` means "filesystem status" and prints junk
# without failing, while macOS rejects `-c` and falls through to the BSD form.
perms=$(stat -c '%a' "$RPI_ROUTER_HOSTAPD_CONF" 2>/dev/null || stat -f '%Lp' "$RPI_ROUTER_HOSTAPD_CONF" 2>/dev/null)
[ "$perms" = "600" ] && echo "  ok: hostapd config is mode 600" \
                     || { echo "  FAIL: hostapd config is mode $perms, expected 600"; fail=1; }
# No temp file may survive: a stale .new would be read by nothing but confuses
# anyone debugging the box.
[ -e "$RPI_ROUTER_HOSTAPD_CONF.new" ] && { echo "  FAIL: left a .new temp file behind"; fail=1; } \
                                      || echo "  ok: no temp file left behind"

assert "starts the AP unit"          "systemctl restart --no-block rpi-router-hostapd.service"
assert "clears any start-limit hit"  "systemctl reset-failed rpi-router-hostapd.service"
# Order matters: pkill before `systemctl stop` lets Restart=always respawn the
# process we just killed, so the AP is started two or three times in ~10s.
stop_line=$(grep -n "systemctl stop rpi-router-hostapd.service" "$CALLS" | head -1 | cut -d: -f1)
kill_line=$(grep -n "pkill -x hostapd" "$CALLS" | head -1 | cut -d: -f1)
if [ -n "$stop_line" ] && [ -n "$kill_line" ] && [ "$stop_line" -lt "$kill_line" ]; then
    echo "  ok: stops the unit before pkill (Restart=always cannot race)"
else
    echo "  FAIL: pkill is not preceded by systemctl stop (stop=$stop_line kill=$kill_line)"; fail=1
fi
assert "applies the firewall"        "FIREWALL apply"
# brcmfmac turns power-save ON for the AP radio by itself; a sleeping AP misses
# client EAPOL frames, which the phone reports as a wrong password.
assert "disables power-save on the AP radio" "iw dev wlan0 set power_save off"

echo "== re-run with an unchanged config: the hotspot is LEFT ALONE =="
# The reported bug: a web-admin save (or any restart) dropped every client even
# when nothing about the AP had changed.
export MOCK_HOSTAPD_ACTIVE=1
run_setup
assert_not "does not stop the AP unit"      "systemctl stop rpi-router-hostapd.service"
assert_not "does not restart the AP unit"   "systemctl restart --no-block rpi-router-hostapd.service"
assert_not "does not kill hostapd"          "pkill -x hostapd"
assert_not "does not bounce the interface"  "ip link set wlan0 down"
assert_not "does not flush the AP address"  "ip addr flush dev wlan0"
assert     "still asserts the AP address"   "ip addr replace 192.168.50.1/24 dev wlan0"
assert     "still clears AP power-save"     "iw dev wlan0 set power_save off"
assert_out "says why it left the AP up"     "leaving the hotspot up"
# The rest of the bring-up must still happen — this is not a fast path.
assert "still applies the firewall"         "FIREWALL apply"
assert "still runs the whitelist updater"   "UPDATER-RAN"
fw_applies=$(grep -c "FIREWALL apply" "$CALLS")
[ "$fw_applies" -ge 2 ] && echo "  ok: firewall still applied twice (early + after ipsets)" \
                        || { echo "  FAIL: firewall applied $fw_applies times, expected 2"; fail=1; }

echo "== changing only the upstream password leaves the hotspot up =="
MOCK_UP_PASS="a-new-upstream-pass" write_conf
run_setup
assert_not "hotspot is not restarted"     "systemctl restart --no-block rpi-router-hostapd.service"
assert     "the supplicant IS restarted"  "systemctl restart --no-block rpi-router-wpa.service"

echo "== changing the hotspot password DOES restart the AP =="
MOCK_AP_PASS="a-new-hotspot-pass" MOCK_UP_PASS="a-new-upstream-pass" write_conf
run_setup
assert     "restarts the AP unit"      "systemctl restart --no-block rpi-router-hostapd.service"
assert_conf "writes the new passphrase" "wpa_passphrase=a-new-hotspot-pass"
assert_out "says why it restarted"     "config changed"

echo "== hostapd died while its config is unchanged =="
# Nothing changed, but the unit is down: that is the one case where this script
# must start it (the watchdog handles the steady-state equivalent).
export MOCK_HOSTAPD_ACTIVE=0
run_setup
assert     "starts the dead AP unit"   "systemctl restart --no-block rpi-router-hostapd.service"
assert_out "says why it restarted"     "unit is not active"
export MOCK_HOSTAPD_ACTIVE=1

echo "== hostapd still starting (activating) is left to finish =="
# At boot the hotspot unit and this script both start right after pihole-FTL, so
# the hotspot unit can still be in its ExecStartPre here. That must read as "up":
# tearing it down mid-start is a restart nobody asked for. The same state covers
# a crashed hostapd inside its RestartSec, which systemd is already restarting.
export MOCK_HOSTAPD_ACTIVE=0 MOCK_HOSTAPD_STATE=activating
run_setup
assert_not "does not stop the starting unit"   "systemctl stop rpi-router-hostapd.service"
assert_not "does not restart it"               "systemctl restart --no-block rpi-router-hostapd.service"
assert_not "does not flush the AP address"     "ip addr flush dev wlan0"
assert_out "says it is leaving it alone"       "is activating — leaving the hotspot up"
export MOCK_HOSTAPD_STATE=failed
run_setup
assert     "a FAILED unit is still restarted"  "systemctl restart --no-block rpi-router-hostapd.service"
assert_out "and names the state"               "state: failed"
unset MOCK_HOSTAPD_STATE
export MOCK_HOSTAPD_ACTIVE=1

echo "== AP_CHANNEL is honoured =="
MOCK_AP_PASS="a-new-hotspot-pass" MOCK_UP_PASS="a-new-upstream-pass" write_conf 'AP_CHANNEL="11"'
run_setup
assert_conf "uses the configured channel" "channel=11"
assert      "restarts the AP for it"      "systemctl restart --no-block rpi-router-hostapd.service"

echo "== a nonsense AP_CHANNEL falls back to 6 =="
MOCK_AP_PASS="a-new-hotspot-pass" MOCK_UP_PASS="a-new-upstream-pass" write_conf 'AP_CHANNEL="99"'
run_setup
assert_conf "falls back to channel 6" "channel=6"
assert_out  "warns about the value"   "AP_CHANNEL=99"

echo "== AP_OPEN=1 broadcasts an open network =="
MOCK_AP_PASS="a-new-hotspot-pass" MOCK_UP_PASS="a-new-upstream-pass" write_conf 'AP_OPEN="1"'
run_setup
assert_conf     "disables WPA"                    "wpa=0"
assert_conf_not "writes no passphrase"            "wpa_passphrase"
assert_conf_not "writes no key management"        "wpa_key_mgmt"
assert_out      "says the hotspot is open"        "hotspot is OPEN"

echo "== turning protection back on restores WPA2 =="
MOCK_AP_PASS="a-new-hotspot-pass" MOCK_UP_PASS="a-new-upstream-pass" write_conf 'AP_OPEN="0"'
run_setup
assert_conf "restores WPA2"                    "wpa=2"
assert_conf "restores the kept passphrase"     "wpa_passphrase=a-new-hotspot-pass"

echo "== non-root is refused =="
: > "$CALLS"; MOCK_UID=1000 bash "$SETUP" > "$OUT" 2>&1
assert_out "refuses to run as non-root" "must run as root"

echo
[ "$fail" -eq 0 ] && echo "ALL SETUP TESTS PASSED" || echo "SETUP TESTS FAILED"
exit "$fail"
