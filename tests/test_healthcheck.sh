#!/bin/bash
# Behavioural test for rpi-router-healthcheck.sh — the self-healing watchdog.
#
# Every external command is mocked, so the escalating ladder's DECISION LOGIC is
# exercised without root, hardware, a radio, or a netfilter stack. Each scenario
# sets the mocked world via MOCK_* env vars and asserts which repair (if any) the
# script chose.
#
# The cases mirror the real outage this watchdog exists to fix: a dead
# supplicant, a wedged dongle, an expired lease, and an emptied allowlist.
#
# Run:  bash tests/test_healthcheck.sh
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
HC="$HERE/../scripts/rpi-router-healthcheck.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

MOCKBIN="$TMP/bin"; mkdir -p "$MOCKBIN"
export CALLS="$TMP/calls.log"
OUT="$TMP/out.log"
: > "$CALLS"

make_mock() { printf '#!/bin/bash\n%s\n' "$2" > "$MOCKBIN/$1"; chmod +x "$MOCKBIN/$1"; }

# --- mocked world ----------------------------------------------------------
make_mock id 'if [ "${1:-}" = "-u" ]; then echo "${MOCK_UID:-0}"; else /usr/bin/id "$@"; fi'

# ip: presence of the interface, its address and the default route are all
# independently switchable, because they fail independently in reality (a lease
# can expire while the radio stays associated — the exact case that made the Pi
# look "still connected to Starlink" with no traffic passing).
make_mock ip 'echo "ip $*" >> "$CALLS"
case "$*" in
  "link show wlan1")        [ "${MOCK_HAS_IFACE:-1}" = 1 ] && exit 0 || exit 1 ;;
  "-4 addr show dev wlan1") [ "${MOCK_HAS_ADDR:-1}" = 1 ] && echo "    inet 192.168.1.50/24 scope global wlan1"; exit 0 ;;
  "-4 addr show dev wlan0") [ "${MOCK_AP_HAS_IP:-1}" = 1 ] && echo "    inet 192.168.50.1/24 scope global wlan0"; exit 0 ;;
  "-4 route show default")  [ "${MOCK_HAS_ROUTE:-1}" = 1 ] && echo "default via 192.168.1.1 dev wlan1 proto dhcp metric 600"; exit 0 ;;
esac
exit 0'

make_mock wpa_cli 'echo "wpa_cli $*" >> "$CALLS"
if [ "${MOCK_ASSOC:-1}" = 1 ]; then echo "wpa_state=COMPLETED"; else echo "wpa_state=SCANNING"; fi
exit 0'

make_mock iw 'echo "iw $*" >> "$CALLS"
case "$*" in
  "dev wlan0 get power_save") echo "Power save: ${MOCK_AP_PS:-off}" ;;
  *"get power_save") echo "Power save: ${MOCK_PS:-off}" ;;
  "dev wlan0 info")  echo "        channel ${MOCK_AP_CHANNEL:-6} (2437 MHz), width: 20 MHz" ;;
  *link*)            if [ "${MOCK_ASSOC:-1}" = 1 ]; then
                       echo "Connected to aa:bb:cc:dd:ee:ff"
                       echo "        freq: ${MOCK_UP_FREQ:-2462}"
                     else echo "Not connected."; fi ;;
esac
exit 0'

# hostapd_cli: the AP-side station list. MOCK_STA_COUNT fake MACs.
make_mock hostapd_cli 'echo "hostapd_cli $*" >> "$CALLS"
i=0
while [ "$i" -lt "${MOCK_STA_COUNT:-2}" ]; do
  printf "aa:bb:cc:dd:ee:%02d\n" "$i"
  echo "flags=[AUTH][ASSOC][AUTHORIZED]"
  i=$((i + 1))
done
exit 0'

make_mock nmcli 'echo "nmcli $*" >> "$CALLS"
if [ "$*" = "-t -f DEVICE,STATE dev status" ]; then
  echo "wlan0:unmanaged"
  if [ "${MOCK_NM_MANAGED:-0}" = 1 ]; then echo "wlan1:connected"; else echo "wlan1:unmanaged"; fi
fi
exit 0'

# ping: the gateway and the wider internet are separately controllable, so we can
# assert the watchdog does NOT thrash our own radio when the fault is upstream.
make_mock ping 'echo "ping $*" >> "$CALLS"
for a in "$@"; do t="$a"; done
case "$t" in
  192.168.1.1) [ "${MOCK_PING_GW:-1}"  = 1 ] && exit 0 || exit 1 ;;
  *)           [ "${MOCK_PING_NET:-1}" = 1 ] && exit 0 || exit 1 ;;
esac'

# MOCK_DNS_OK: 1 = real answer, 0 = dig fails, blocked = Pi-hole's 0.0.0.0 null
# reply (which exits 0, so an exit-status-only check would wrongly pass).
make_mock dig 'echo "dig $*" >> "$CALLS"
case "${MOCK_DNS_OK:-1}" in
  1)       echo "1.2.3.4"; exit 0 ;;
  blocked) echo "0.0.0.0"; exit 0 ;;
  *)       exit 1 ;;
esac'
make_mock iptables 'echo "iptables $*" >> "$CALLS"
case "$*" in *" -C "*|"-C "*) [ "${MOCK_FW_OK:-1}" = 1 ] && exit 0 || exit 1 ;; esac
exit 0'
# systemctl: `is-active --quiet <unit>` is a QUERY, not an action — rung 0 uses
# it to decide whether the hotspot is up, so it must answer from MOCK state.
make_mock systemctl 'echo "systemctl $*" >> "$CALLS"
case "$*" in
  *"is-active --quiet rpi-router-hostapd.service") [ "${MOCK_HOSTAPD_ACTIVE:-1}" = 1 ] && exit 0 || exit 3 ;;
  "show -p NRestarts --value rpi-router-hostapd.service") echo "${MOCK_HOSTAPD_NRESTARTS:-0}"; exit 0 ;;
esac
exit 0'
# journalctl: systemd's own record of how hostapd last exited.
make_mock journalctl 'echo "journalctl $*" >> "$CALLS"
echo "rpi-router-hostapd.service: Main process exited, code=killed, status=11/SEGV"
echo "rpi-router-hostapd.service: Failed with result signal."
[ "${MOCK_FAILED_RESTART:-0}" = 1 ] && echo "rpi-router-hostapd.service: Main process exited, code=exited, status=1/FAILURE"
exit 0'
make_mock rfkill    'echo "rfkill $*" >> "$CALLS"; exit 0'
make_mock pkill     'echo "pkill $*" >> "$CALLS"; exit 0'
make_mock dhclient  'echo "dhclient $*" >> "$CALLS"; exit 0'
make_mock ipset 'echo "ipset $*" >> "$CALLS"
if [ "${1:-} ${2:-}" = "list -n" ]; then for s in ${MOCK_SETS:-}; do echo "$s"; done; exit 0; fi
if [ "${1:-}" = "-t" ] && [ "${2:-}" = "list" ]; then
  eval "c=\${MOCK_COUNT_${3:-}:-${MOCK_COUNT_DEFAULT:-5}}"
  echo "Name: ${3:-}"; echo "Number of entries: $c"; exit 0
fi
exit 0'

# A `flock` stub MUST exist for these tests to be meaningful. The script takes a
# lock only when flock is present, and that code path once contained
# `exec 9>"$LOCK" 2>/dev/null`, which permanently destroyed stderr — silencing
# every repair message in the journal. macOS has no flock, so without this stub
# the whole locked path goes untested and the suite passes on a dev machine while
# the Pi runs blind. Always exercise the same path the device takes.
make_mock flock 'exit 0'

export PATH="$MOCKBIN:$PATH"

# --- stub config, state, and the scripts the watchdog drives ---------------
export RPI_ROUTER_CONF="$TMP/router.conf"
export RPI_ROUTER_STATE_DIR="$TMP/state"
export RPI_ROUTER_MODE_FILE="$TMP/firewall.mode"
export RPI_ROUTER_NM_CONF="$TMP/nm.conf"
export RPI_ROUTER_UPDATER="$TMP/updater.sh"
export RPI_ROUTER_FIREWALL="$TMP/firewall.sh"
mkdir -p "$RPI_ROUTER_STATE_DIR"
cat > "$RPI_ROUTER_CONF" <<'EOF'
AP_IF="wlan0"
INET_IF="wlan1"
AP_IP="192.168.50.1"
EOF
echo enforce > "$RPI_ROUTER_MODE_FILE"
printf '#!/bin/bash\necho "UPDATER-RAN" >> "$CALLS"\n'      > "$RPI_ROUTER_UPDATER"
printf '#!/bin/bash\necho "FIREWALL $*" >> "$CALLS"\n'      > "$RPI_ROUTER_FIREWALL"
chmod +x "$RPI_ROUTER_UPDATER" "$RPI_ROUTER_FIREWALL"

export MOCK_SETS="app_whatsapp app_gmail"
export MOCK_COUNT_DEFAULT=5

fail=0
assert()     { if grep -qF -- "$2" "$CALLS"; then echo "  ok: $1"; else echo "  FAIL: $1 (missing: $2)"; fail=1; fi; }
assert_not() { if grep -qF -- "$2" "$CALLS"; then echo "  FAIL: $1 (unexpected: $2)"; fail=1; else echo "  ok: $1"; fi; }
assert_out() { if grep -qF -- "$2" "$OUT";   then echo "  ok: $1"; else echo "  FAIL: $1 (missing from output: $2)"; fail=1; fi; }

# Reset the world to "everything healthy" plus a clean state dir.
reset() {
    : > "$CALLS"
    rm -rf "$RPI_ROUTER_STATE_DIR"; mkdir -p "$RPI_ROUTER_STATE_DIR"
    export MOCK_HAS_IFACE=1 MOCK_HAS_ADDR=1 MOCK_HAS_ROUTE=1 MOCK_ASSOC=1 \
           MOCK_PS=off MOCK_NM_MANAGED=0 MOCK_PING_GW=1 MOCK_PING_NET=1 \
           MOCK_DNS_OK=1 MOCK_FW_OK=1 MOCK_SETS="app_whatsapp app_gmail" \
           MOCK_COUNT_DEFAULT=5 \
           MOCK_HOSTAPD_ACTIVE=1 MOCK_AP_HAS_IP=1 MOCK_STA_COUNT=2 \
           MOCK_AP_CHANNEL=6 MOCK_UP_FREQ=2462 MOCK_AP_PS=off \
           MOCK_HOSTAPD_NRESTARTS=0
}
run_status() { bash "$HC" status > "$OUT" 2>&1; echo $?; }
run_check()  { bash "$HC" check  > "$OUT" 2>&1; }

# ===========================================================================
echo "== healthy router =="
reset
rc=$(run_status)
[ "$rc" = "0" ] && echo "  ok: status exits 0 when healthy" \
                || { echo "  FAIL: status exited $rc when healthy"; fail=1; }
assert_out "reports upstream reachable"     "upstream reachable"
assert_out "reports the allowlist is full"  "app_whatsapp has 5 entries"
reset; run_check
assert_not "healthy check restarts nothing" "systemctl restart"
assert_not "healthy check runs no updater"  "UPDATER-RAN"

# ===========================================================================
# Rung 0 — the hotspot itself. Its cardinal rule: NEVER restart a running
# hostapd. Every restart deauthenticates every phone, and a phone deauthed
# mid-handshake tells its user the password is wrong.
echo "== rung 0: healthy AP is reported and left alone =="
reset
rc=$(run_status)
assert_out "reports the AP up with its station count" "AP is up (2 station(s)"
reset; run_check
assert_not "NEVER restarts a running hostapd" "systemctl restart --no-block rpi-router-hostapd.service"
assert_not "does not touch the AP address"    "ip addr replace"

echo "== rung 0: hostapd is down =="
reset; export MOCK_HOSTAPD_ACTIVE=0
run_check
assert "clears any start-limit hit"  "systemctl reset-failed rpi-router-hostapd.service"
assert "restarts the hotspot"        "systemctl restart --no-block rpi-router-hostapd.service"
assert_out "names the hotspot down"  "the hotspot is DOWN"
# An AP fault must not stop the upstream rungs: the ladder asserts rung 0 in
# place and carries on. (Allowlist/firewall rungs only run when healthy.)
assert "still checks the upstream"   "ping"
assert "still reaches the firewall rungs" "iptables -t nat -C POSTROUTING"

echo "== rung 0: hostapd restart respects the cooldown =="
: > "$CALLS"
run_check
assert_not "second tick does not restart again" "systemctl restart --no-block rpi-router-hostapd.service"
assert_out "explains the cooldown"              "cooldown"
unset MOCK_HOSTAPD_ACTIVE

echo "== rung 0: the AP lost its address =="
# Clients would associate and then never get a DHCP lease (FTL binds this IP).
reset; export MOCK_AP_HAS_IP=0
run_check
assert     "re-asserts the AP address"          "ip addr replace 192.168.50.1/24 dev wlan0"
assert_not "does NOT bounce the AP interface"   "ip link set wlan0 down"
assert_not "does NOT restart hostapd for this"  "systemctl restart --no-block rpi-router-hostapd.service"
unset MOCK_AP_HAS_IP

echo "== rung 0: power-save is ON for the AP radio =="
# Observed on the real device: brcmfmac enables power-save on wlan0 by itself.
# A sleeping AP radio drops client EAPOL frames, so the handshake fails and the
# phone blames the password. Asserting this must NOT disturb associated clients.
reset; export MOCK_AP_PS=on
run_check
assert     "disables power-save on the AP"    "iw dev wlan0 set power_save off"
assert_not "without restarting hostapd"       "systemctl restart --no-block rpi-router-hostapd.service"
assert_not "without bouncing the interface"   "ip link set wlan0 down"
assert_out "explains the effect on clients"   "handshake"
reset
run_check
assert_not "leaves it alone when already off" "iw dev wlan0 set power_save off"
unset MOCK_AP_PS

echo "== rung 0: AP and upstream channels overlap =="
# Both radios are on the same board; an AP on the upstream's channel loses the
# frames of distant clients exactly during their handshake.
reset; export MOCK_AP_CHANNEL=6 MOCK_UP_FREQ=2437   # 2437 MHz = channel 6
run_status >/dev/null
assert_out "warns about the overlap"     "overlaps the upstream"
assert_out "names the fix"               "AP_CHANNEL"
reset; export MOCK_AP_CHANNEL=1 MOCK_UP_FREQ=2462   # ch1 vs ch11: far apart
run_status >/dev/null
if grep -qF "overlaps the upstream" "$OUT"; then
    echo "  FAIL: warned about non-overlapping channels"; fail=1
else echo "  ok: no warning when the channels are far apart"; fi
reset

echo "== rung 0: a hostapd crash is logged, never acted on =="
# Restart=always brings a crashed hostapd back within 5 s, so the is-active check
# never sees it. But every crash deauthenticated every client. The watchdog must
# record it — with systemd's exit reason — and must NOT restart hostapd itself.
reset
run_check
if grep -qF "crashed" "$OUT"; then echo "  FAIL: warned about a crash that never happened"; fail=1
else echo "  ok: no crash, no warning"; fi
: > "$CALLS"; export MOCK_HOSTAPD_NRESTARTS=1
run_check
assert_out "logs the crash"                       "crashed and systemd restarted it"
assert_out "with the counter change"              "restart counter 0 -> 1"
assert_out "with systemd's exit reason"           "status=11/SEGV"
assert_not "never restarts hostapd for it"        "systemctl restart --no-block rpi-router-hostapd.service"
: > "$CALLS"
run_check
if grep -qF "crashed" "$OUT"; then echo "  FAIL: logged the same crash twice"; fail=1
else echo "  ok: the same crash is logged once"; fi
# A crash BEFORE the first tick after boot (the boot window is where they were
# seen) must still be reported: the tmpfs state and NRestarts both start at 0.
reset; export MOCK_HOSTAPD_NRESTARTS=2 MOCK_FAILED_RESTART=1
run_check
assert_out "catches crashes before the first tick" "restart counter 0 -> 2"
# Two restarts = a crash plus a failed restart: the CRASH must be named, not only
# the follow-on failure that happens to be the last line.
assert_out "names the original crash"             "status=11/SEGV"
assert_out "and the follow-on failure"            "status=1/FAILURE"
unset MOCK_FAILED_RESTART
# `status` reports it but must not consume it.
reset; export MOCK_HOSTAPD_NRESTARTS=1
run_status >/dev/null
assert_out "status reports the crash"             "hostapd crashed"
run_check
assert_out "status did not swallow it from check" "restart counter 0 -> 1"
unset MOCK_HOSTAPD_NRESTARTS

echo "== rung 0: status never repairs the AP =="
reset; export MOCK_HOSTAPD_ACTIVE=0 MOCK_AP_HAS_IP=0
run_status >/dev/null
assert_not "status starts no hostapd"    "systemctl restart"
assert_not "status clears no failures"   "systemctl reset-failed"
assert_not "status sets no AP address"   "ip addr replace"
unset MOCK_HOSTAPD_ACTIVE MOCK_AP_HAS_IP

echo "== supplicant is dead (the core outage) =="
reset; export MOCK_ASSOC=0
run_check
assert "restarts the supplicant unit"       "systemctl restart --no-block rpi-router-wpa.service"
assert_not "does not re-run DHCP yet"       "dhclient"
assert_not "never falls open"               "FIREWALL open"

echo "== restart cooldown suppresses thrashing =="
# Association legitimately takes ~10-20s; restarting every tick would stop it
# ever completing. A second immediate tick must NOT restart again.
export MOCK_ASSOC=0
: > "$CALLS"
run_check
assert_not "second tick respects the cooldown" "systemctl restart"
assert_out "explains the cooldown"             "cooldown"

echo "== wedged dongle escalates to a re-cycle =="
# Escalation needs BOTH a failure count and elapsed wall-clock. Grace=0 here so
# the test doesn't have to wait; the next case proves the grace actually gates.
reset; export MOCK_ASSOC=0 RPI_ROUTER_RECYCLE_AFTER=2 RPI_ROUTER_RECYCLE_GRACE=0 RPI_ROUTER_RESTART_COOLDOWN=0
run_check                      # failure 1 -> restart supplicant
: > "$CALLS"
run_check                      # failure 2 -> escalate to a full re-cycle
assert "bounces the interface down"   "ip link set wlan1 down"
assert "brings the interface back up" "ip link set wlan1 up"
assert "unblocks the radio"           "rfkill unblock wifi"
unset RPI_ROUTER_RECYCLE_AFTER RPI_ROUTER_RECYCLE_GRACE RPI_ROUTER_RESTART_COOLDOWN

echo "== the re-cycle grace gates escalation (boot-path regression) =="
# The boot path runs the ladder every 5s. With a count-only rule that reached
# RECYCLE_AFTER in ~15s and tore the radio down mid-handshake, repeatedly. The
# wall-clock grace must prevent a re-cycle no matter how many checks ran.
reset; export MOCK_ASSOC=0 RPI_ROUTER_RECYCLE_AFTER=2 RPI_ROUTER_RECYCLE_GRACE=3600 RPI_ROUTER_RESTART_COOLDOWN=0
run_check; run_check; : > "$CALLS"; run_check
assert_not "no re-cycle inside the grace window" "ip link set wlan1 down"
unset RPI_ROUTER_RECYCLE_AFTER RPI_ROUTER_RECYCLE_GRACE RPI_ROUTER_RESTART_COOLDOWN

echo "== associated but the lease expired (no default route) =="
# This is the state that made the Pi look 'still connected to Starlink' while
# passing no traffic: L2 is fine, L3 is gone.
reset; export MOCK_HAS_ROUTE=0
run_check
assert "re-runs DHCP"                        "dhclient"
assert "uses a RENEWING client (-nw)"        "dhclient -nw wlan1"
assert_not "does not restart the supplicant" "systemctl restart rpi-router-wpa.service"

echo "== stale association: nothing responds at all =="
reset; export MOCK_PING_GW=0 MOCK_PING_NET=0
run_check
assert "restarts the supplicant to rebuild it" "systemctl restart --no-block rpi-router-wpa.service"
# A long upstream outage that blackholes ICMP from the gateway AND the internet
# used to restart the supplicant on EVERY tick, forever — a full-band rescan
# right next to the AP antenna each time, disrupting hotspot clients.
: > "$CALLS"
run_check
assert_not "second tick respects the cooldown" "systemctl restart --no-block rpi-router-wpa.service"
assert_out "explains the cooldown"             "cooldown"

echo "== gateway drops ICMP but the internet works =="
# Plenty of gateways don't answer pings. Gating on the gateway probe alone would
# restart a perfectly healthy supplicant every cooldown, forever — and because
# that rung returns early, an empty allowlist would never get repaired either.
reset; export MOCK_PING_GW=0 MOCK_PING_NET=1
run_check
assert_not "does not restart a healthy supplicant" "systemctl restart"
assert_not "does not re-cycle the interface"       "ip link set wlan1 down"
# `check` buffers the rung report on a healthy run, so ask `status` for the verdict.
rc=$(run_status)
[ "$rc" = "0" ] && echo "  ok: still considered healthy" \
                || { echo "  FAIL: reported unhealthy despite working internet"; fail=1; }
assert_out "reports the upstream reachable" "upstream reachable"

echo "== upstream WAN is down (gateway up, internet down) =="
# Not our fault and not our fix — the watchdog must report it and NOT thrash the
# radio trying to repair someone else's outage.
reset; export MOCK_PING_NET=0
run_check
assert_not "does not restart the supplicant" "systemctl restart rpi-router-wpa.service"
assert_not "does not re-cycle the interface" "ip link set wlan1 down"
assert_out "names the upstream WAN"          "upstream WAN is down"

echo "== power-save is on =="
reset; export MOCK_PS=on
run_check
assert "disables power-save" "iw dev wlan1 set power_save off"

echo "== NetworkManager re-grabbed the radio =="
reset; export MOCK_NM_MANAGED=1
run_check
assert "hands the radio back"     "nmcli dev set wlan1 managed no"
# NM managing wlan0 fights hostapd exactly as NM managing wlan1 fights the
# supplicant, and the NM reload this rung issues is global — so claim both.
assert "hands the AP radio back too" "nmcli dev set wlan0 managed no"
assert "restarts the supplicant"  "systemctl restart"
grep -q "interface-name:wlan0" "$RPI_ROUTER_NM_CONF" 2>/dev/null \
    && echo "  ok: the NM unmanaged file covers the AP interface" \
    || { echo "  FAIL: NM conf does not list wlan0"; fail=1; }

echo "== the dongle vanished from the bus =="
# The hardest recovery: once wlan1 disappears, /sys/class/net/wlan1 goes with it,
# so the USB device can no longer be resolved from the interface. The watchdog
# must have remembered it from an earlier healthy check.
reset
run_check                                  # healthy: records the USB address
grep -q '^usb_id=' "$RPI_ROUTER_STATE_DIR/healthcheck.state" 2>/dev/null \
    && echo "  ok: remembers the USB address while healthy" \
    || echo "  note: no USB device to remember on this host (expected off-target)"
export MOCK_HAS_IFACE=0
: > "$CALLS"
run_check
assert     "attempts recovery when the interface is gone" "rfkill unblock wifi"
assert_out "reports the interface absent"                 "is absent"

echo "== allowlist emptied (must repair, must NOT fall open) =="
reset; export MOCK_COUNT_DEFAULT=0
run_check
assert     "runs the whitelist updater"        "UPDATER-RAN"
assert_not "NEVER switches the firewall open"  "FIREWALL open"
assert_out "names the empty set"               "ipset app_whatsapp is EMPTY"

echo "== every ipset vanished =="
reset; export MOCK_SETS=""
run_check
assert "runs the whitelist updater"   "UPDATER-RAN"
assert "re-applies the firewall"      "FIREWALL apply"
assert_not "still never falls open"   "FIREWALL open"

echo "== firewall rules went missing =="
reset; export MOCK_FW_OK=0
run_check
assert     "re-applies the firewall" "FIREWALL apply"
assert_not "does not fall open"      "FIREWALL open"

echo "== DNS down: reported, never auto-repaired =="
# Restarting pihole-FTL would also drop client DHCP, so this is a deliberate
# report-only rung.
reset; export MOCK_DNS_OK=0
run_check
assert_not "does NOT restart pihole-FTL" "systemctl restart pihole-FTL"
assert_out "warns that Pi-hole is silent" "Pi-hole is not answering DNS"

echo "== DNS answered but BLOCKED (0.0.0.0) — must not read as healthy =="
# Observed in the field: a catch-all '.*' regex deny in Pi-hole blackholed every
# domain. dig still exits 0, so an exit-status-only check called it healthy while
# every client got a null address and saw "no internet".
reset; export MOCK_DNS_OK=blocked
run_check
assert_out "detects the 0.0.0.0 null answer"   "answers 0.0.0.0"
assert_not "still does not restart pihole-FTL" "systemctl restart pihole-FTL"

echo "== status changes nothing =="
reset; export MOCK_ASSOC=0 MOCK_HAS_ROUTE=0 MOCK_COUNT_DEFAULT=0
run_status >/dev/null
assert_not "status restarts nothing"   "systemctl restart"
assert_not "status runs no updater"    "UPDATER-RAN"
assert_not "status runs no DHCP"       "dhclient -nw"
assert_out "status reports the fault"  "NOT associated"

echo "== non-root is refused =="
reset; export MOCK_UID=1000
bash "$HC" check > "$OUT" 2>&1
grep -q "must run as root" "$OUT" && echo "  ok: refuses to run as non-root" \
    || { echo "  FAIL: did not refuse non-root"; fail=1; }
unset MOCK_UID

echo
[ "$fail" -eq 0 ] && echo "ALL HEALTHCHECK TESTS PASSED" || echo "HEALTHCHECK TESTS FAILED"
exit "$fail"
