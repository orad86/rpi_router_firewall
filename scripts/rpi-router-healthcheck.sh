#!/bin/bash
# ============================================================================
# rpi-router-healthcheck.sh — self-healing watchdog for the router
# ----------------------------------------------------------------------------
# Installed to /usr/local/sbin/rpi-router-healthcheck.sh, run every 60s by
# rpi-router-healthcheck.timer, and called directly by rpi-router-setup.sh at
# boot (`wait`) so boot and steady-state share ONE recovery code path.
#
# WHY this exists
#   The router used to configure the upstream link exactly once, at boot, with
#   no supervision and no retry. Any of the following left the hotspot happily
#   broadcasting while clients had zero internet, permanently, until a human
#   rebooted:
#     - the USB dongle enumerated later than the old 20s wait  -> upstream skipped
#     - wpa_supplicant died or gave up                          -> never restarted
#     - the DHCP lease expired (udhcpc -q leaves no daemon)     -> route lost
#     - the upstream AP rebooted                                -> no re-DHCP
#     - the app_* ipsets came up empty                          -> everything DROPped
#   None of these were detectable from `systemctl status rpi-router`, which
#   reported success in every one of them.
#
# HOW it works — an escalating ladder. Rungs 1-6 are a dependency chain: the
# first one that fails is repaired and the run STOPS, because everything below
# it is meaningless until that layer is healthy. The next tick re-checks. Rungs
# 7-9 only run once the upstream is confirmed working. Rung 0 is the exception:
# the AP is independent of the upstream, so it is asserted in place and never
# stops the run in either direction.
#
#   0. the hotspot is up (hostapd active, AP address present) -> start hostapd
#      ONLY if it is down; log every crash systemd restarted it from; warn if
#      the AP and upstream channels overlap
#   1. interface exists, radio unblocked, power-save off
#   2. NetworkManager has not re-grabbed the interface
#   3. associated to the upstream          -> restart the supplicant unit
#      ...still failing after N ticks      -> re-cycle the interface / USB dongle
#   4. has an IPv4 address and a default route -> re-run DHCP
#   5. upstream actually reachable (ping, never DNS)
#   6. --- upstream healthy below this line ---
#   7. DNS resolves                        -> LOG ONLY, never restarts pihole-FTL
#   8. every app_* ipset is non-empty      -> re-run the whitelist updater
#   9. the expected iptables rules exist   -> re-apply the firewall
#
# DELIBERATELY NOT DONE (operator decisions):
#   - Never falls open. An empty allowlist keeps FORWARD DROP and is repaired in
#     place; the whitelist guarantee always holds, even during an outage.
#   - Never restarts pihole-FTL (rung 7 logs only).
#   - Never reboots the Pi.
#   - Never restarts a RUNNING hostapd, and never changes the AP channel. Both
#     deauthenticate every connected client, and a phone deauthed during its
#     4-way handshake tells the user the password is wrong.
#
# Subcommands:
#   check           one pass of the ladder, repairing as needed (timer default)
#   status          report every rung's verdict, repair nothing (exit 1 if unhealthy)
#   wait [seconds]  loop `check` until the upstream is healthy or the timeout
#                   expires (used by rpi-router-setup.sh at boot)
#   dhcp            force a DHCP re-acquisition on the upstream interface
# ============================================================================

set -uo pipefail

# Paths/knobs are env-overridable so the logic can be unit-tested off-target.
CONF="${RPI_ROUTER_CONF:-/etc/rpi-router/router.conf}"
STATE_DIR="${RPI_ROUTER_STATE_DIR:-/run/rpi-router}"
STATE_FILE="$STATE_DIR/healthcheck.state"
# Serialises healthcheck ticks against each other. NOTE this is a different lock
# from the whitelist updater's (/run/rpi-router-whitelists.lock) — the updater
# guards itself, so if a cron run is already in flight our call to it exits
# immediately rather than duplicating the work.
LOCK_FILE="${RPI_ROUTER_LOCK:-$STATE_DIR/healthcheck.lock}"
UPDATER="${RPI_ROUTER_UPDATER:-/usr/local/bin/update-app-whitelists.sh}"
FIREWALL="${RPI_ROUTER_FIREWALL:-/usr/local/sbin/rpi-router-firewall.sh}"
MODE_FILE="${RPI_ROUTER_MODE_FILE:-/etc/rpi-router/firewall.mode}"
NM_CONF="${RPI_ROUTER_NM_CONF:-/etc/NetworkManager/conf.d/99-rpi-router-unmanaged.conf}"
WPA_UNIT="${RPI_ROUTER_WPA_UNIT:-rpi-router-wpa.service}"
HOSTAPD_UNIT="${RPI_ROUTER_HOSTAPD_UNIT:-rpi-router-hostapd.service}"
# hostapd's control socket directory (generated into the AP config by
# rpi-router-setup.sh). Without it there is no way to see the station list.
HOSTAPD_CTRL="${RPI_ROUTER_HOSTAPD_CTRL:-/var/run/hostapd}"

# Reachability is probed by IP, never by name — a DNS outage must not be
# misdiagnosed as a dead upstream link.
PING_TARGET="${RPI_ROUTER_PING_TARGET:-1.1.1.1}"
# Domain used to prove DNS actually works. Must be one this router is supposed to
# allow, so that a Pi-hole rule wrongly blocking it shows up as the fault it is.
# Deliberately a SUBDOMAIN: Pi-hole allow-regexes of the form `^.*\.example\.com$`
# match subdomains but not the apex, so probing the apex gives a false failure.
DNS_PROBE="${RPI_ROUTER_DNS_PROBE:-web.whatsapp.com}"
# Consecutive association failures before escalating from "restart the
# supplicant" to "re-cycle the interface / USB dongle".
RECYCLE_AFTER="${RPI_ROUTER_RECYCLE_AFTER:-3}"
# ...but ALSO not before this many seconds of continuous failure. The count alone
# is not safe: the boot path (`wait`) runs the ladder every 5s, so a pure counter
# would escalate to a dongle re-cycle ~15s in and tear the radio down in the
# middle of a 4-way handshake, over and over. Escalation needs wall-clock too.
RECYCLE_GRACE="${RPI_ROUTER_RECYCLE_GRACE:-180}"
# Don't restart the supplicant more often than this (seconds); association can
# legitimately take ~10-20s and restarting mid-handshake would loop forever.
RESTART_COOLDOWN="${RPI_ROUTER_RESTART_COOLDOWN:-90}"

# log() goes to STDERR so that repair actions always reach the journal, even when
# the caller suppresses the rung-by-rung report on stdout (see cmd_check).
log()  { echo "[$(date '+%Y-%m-%d %H:%M:%S')] rpi-router-healthcheck: $*" >&2; }
die()  { log "FATAL: $*"; exit 1; }

[ "$(id -u)" -eq 0 ] || die "must run as root (use: sudo $0 <check|status|wait|dhcp>)"
[ -r "$CONF" ] || die "missing config $CONF"
# shellcheck disable=SC1090
. "$CONF"
: "${AP_IF:?}" "${INET_IF:?}"
# Needed by rung 0 to re-assert the AP address; defaulted so an older
# router.conf without it still works.
AP_IP="${AP_IP:-192.168.50.1}"

mkdir -p "$STATE_DIR" 2>/dev/null || true

# --- tiny key=value state store (on tmpfs; resets every boot, which is right:
#     consecutive-failure counters should not survive a reboot) ---------------
state_get() {
    [ -r "$STATE_FILE" ] || { echo "${2:-0}"; return; }
    local v; v=$(grep -E "^$1=" "$STATE_FILE" 2>/dev/null | tail -1 | cut -d= -f2-)
    [ -n "$v" ] && echo "$v" || echo "${2:-0}"
}
state_set() {
    local tmp="$STATE_FILE.tmp.$$"
    { grep -vE "^$1=" "$STATE_FILE" 2>/dev/null; echo "$1=$2"; } > "$tmp" 2>/dev/null \
        && mv -f "$tmp" "$STATE_FILE" 2>/dev/null || rm -f "$tmp" 2>/dev/null
}
now() { date +%s; }

# REPORT=1 (the `status` subcommand) makes every repair a no-op so the ladder
# can be inspected without changing anything.
REPORT=0
UNHEALTHY=0
report() {  # report <ok|BAD|warn> <message>
    case "$1" in
        ok)   echo "  [ ok ] $2" ;;
        warn) echo "  [warn] $2" ;;
        *)    echo "  [FAIL] $2"; UNHEALTHY=1 ;;
    esac
}
# Wraps a repair: skipped entirely in report mode, logged otherwise.
repair() {
    if [ "$REPORT" -eq 1 ]; then echo "         would repair: $*"; return 0; fi
    log "REPAIR: $*"
    return 0
}

# ---------------------------------------------------------------------------
# DHCP — one implementation, used by boot, by the ladder, and by `dhcp`.
#
# The old inline version in rpi-router-setup.sh picked whichever client existed
# and used flags that leave NO resident daemon (`udhcpc -q` quits after the
# lease; `dhcpcd -n` is merely "notify an existing daemon" and silently no-ops
# on a NetworkManager box). The lease then expired and was never renewed, while
# wpa_supplicant kept the radio associated — which is exactly why the Pi looked
# "still connected to Starlink" with no traffic passing.
#
# Every branch below leaves a RENEWING daemon, and any previous client for this
# interface is killed first so repeated runs cannot stack two racing clients.
# ---------------------------------------------------------------------------
run_dhcp() {
    if [ "$REPORT" -eq 1 ]; then echo "         would run DHCP on $INET_IF"; return 0; fi
    log "requesting DHCP lease on $INET_IF..."
    pkill -f "dhclient.*$INET_IF" 2>/dev/null || true
    pkill -f "udhcpc.*$INET_IF"   2>/dev/null || true
    if command -v dhclient >/dev/null 2>&1; then
        # -nw: daemonize immediately; the lease and its renewals continue in bg.
        dhclient -nw "$INET_IF" 2>/dev/null || log "WARN: dhclient failed on $INET_IF"
    elif command -v dhcpcd >/dev/null 2>&1; then
        # -b: background after starting. NOT -n (that only pokes a running one).
        dhcpcd -b "$INET_IF" 2>/dev/null || log "WARN: dhcpcd failed on $INET_IF"
    elif command -v udhcpc >/dev/null 2>&1; then
        # -b: background after obtaining a lease. NOT -q (that would exit and
        # leave nothing to renew).
        udhcpc -i "$INET_IF" -b 2>/dev/null || log "WARN: udhcpc failed on $INET_IF"
    else
        log "WARN: no DHCP client installed — cannot obtain an upstream lease"
        return 1
    fi
}

# --- individual probes (pure: no side effects, echo nothing) ----------------
#
# NONE of these use `cmd | grep -q`. Under `set -o pipefail` that construct is
# actively wrong: grep -q exits the moment it matches, the writer gets SIGPIPE,
# and pipefail propagates that failure — so a MATCH can report as a FAILURE.
# It is also racy (it depends on whether the writer had already flushed), which
# is why it appeared to work for small outputs and failed for larger ones.
# Observed in the field: have_route() reported "no default route" on a router
# whose default route was plainly there, and the watchdog re-ran DHCP every
# tick. Capture into a variable and pattern-match instead.
have_iface()  { ip link show "$INET_IF" >/dev/null 2>&1; }

have_addr() {
    local out; out=$(ip -4 addr show dev "$INET_IF" 2>/dev/null) || return 1
    case "$out" in *"inet "*) return 0 ;; *) return 1 ;; esac
}

have_route() {
    local out; out=$(ip -4 route show default 2>/dev/null) || return 1
    case "$out" in *"dev $INET_IF"*) return 0 ;; *) return 1 ;; esac
}

gateway_ip() {
    local out; out=$(ip -4 route show default 2>/dev/null) || return 0
    printf '%s\n' "$out" | awk -v d="dev $INET_IF" 'index($0, d) {print $3; exit}'
}

associated() {
    local out
    # Prefer wpa_cli (authoritative about the handshake, not just the carrier).
    if command -v wpa_cli >/dev/null 2>&1; then
        out=$(wpa_cli -i "$INET_IF" status 2>/dev/null)
        case "$out" in *"wpa_state=COMPLETED"*) return 0 ;; esac
        # wpa_cli present but not answering -> fall through to the link check
        # rather than declaring failure, so a missing ctrl socket alone doesn't
        # trigger a restart loop.
    fi
    if command -v iw >/dev/null 2>&1; then
        out=$(iw dev "$INET_IF" link 2>/dev/null)
        case "$out" in *"Connected to"*) return 0 ;; esac
    fi
    return 1
}

# power_save_on [iface] — defaults to the upstream for backwards compatibility.
power_save_on() {
    command -v iw >/dev/null 2>&1 || return 1
    local ifc="${1:-$INET_IF}" out
    out=$(iw dev "$ifc" get power_save 2>/dev/null) || return 1
    case "$out" in *"ower save: on"*) return 0 ;; *) return 1 ;; esac
}

nm_manages_iface() {
    command -v nmcli >/dev/null 2>&1 || return 1
    local out st
    out=$(nmcli -t -f DEVICE,STATE dev status 2>/dev/null) || return 1
    st=$(printf '%s\n' "$out" | awk -F: -v d="$INET_IF" '$1==d {print $2; exit}')
    # Absent from nmcli entirely is NOT "managed" — don't fight a phantom.
    [ -n "$st" ] && [ "$st" != "unmanaged" ]
}

ping_ok() {  # ping_ok <target>
    ping -c 1 -W 2 -I "$INET_IF" "$1" >/dev/null 2>&1
}

# --- AP-side probes (rung 0) ------------------------------------------------
hostapd_active() { systemctl is-active --quiet "$HOSTAPD_UNIT" 2>/dev/null; }

# How many times systemd has auto-restarted hostapd (Restart=always) since the
# unit was loaded, i.e. since boot. Empty if unknown.
hostapd_restarts() {
    local n; n=$(systemctl show -p NRestarts --value "$HOSTAPD_UNIT" 2>/dev/null)
    case "$n" in ''|*[!0-9]*) return 0 ;; esac
    echo "$n"
}

# systemd's own record of the last N hostapd exits ("Main process exited,
# code=killed, status=11/SEGV"), oldest first. All of them, not just the last:
# a crash can be followed by a failed restart, and the last line would then name
# the follow-on failure instead of the crash. Empty if the journal has none.
hostapd_exits() {  # hostapd_exits <count>
    local out
    out=$(journalctl -u "$HOSTAPD_UNIT" -n 200 --no-pager -o cat 2>/dev/null) || return 0
    printf '%s\n' "$out" | grep -F 'Main process exited' | tail -n "${1:-1}"
}

ap_has_ip() {
    local out; out=$(ip -4 addr show dev "$AP_IF" 2>/dev/null) || return 1
    case "$out" in *"inet $AP_IP/"*) return 0 ;; *) return 1 ;; esac
}

# Associated stations, via hostapd's control socket. Empty when hostapd_cli or
# the socket is missing (an older generated config has no ctrl_interface).
ap_station_count() {
    command -v hostapd_cli >/dev/null 2>&1 || return 0
    local out
    out=$(hostapd_cli -p "$HOSTAPD_CTRL" -i "$AP_IF" all_sta 2>/dev/null) || return 0
    printf '%s\n' "$out" | grep -cE '^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$' 2>/dev/null || true
}

# 2.4GHz channel currently in use on each radio, or empty.
ap_channel() {
    command -v iw >/dev/null 2>&1 || return 0
    local out; out=$(iw dev "$AP_IF" info 2>/dev/null) || return 0
    printf '%s\n' "$out" | awk '/channel [0-9]+/ {for(i=1;i<NF;i++) if($i=="channel"){print $(i+1); exit}}'
}

upstream_channel() {
    command -v iw >/dev/null 2>&1 || return 0
    local out freq; out=$(iw dev "$INET_IF" link 2>/dev/null) || return 0
    freq=$(printf '%s\n' "$out" | awk '/freq:/ {print $2; exit}')
    case "$freq" in
        ''|*[!0-9]*) return 0 ;;
    esac
    # 2.4GHz only: channel n is 2407 + 5n (ch14 excepted, not used here).
    [ "$freq" -ge 2412 ] && [ "$freq" -le 2472 ] || return 0
    echo $(( (freq - 2407) / 5 ))
}

# Number of entries in an ipset. An ipset that EXISTS but is EMPTY is the
# blackhole case the old firewall counted as success, so the count — not mere
# existence — is what matters.
ipset_count() {
    ipset -t list "$1" 2>/dev/null \
        | awk -F': *' '/^Number of entries:/ {print $2; exit}'
}
app_sets() { ipset list -n 2>/dev/null | grep '^app_' || true; }

# ---------------------------------------------------------------------------
# Re-cycle the upstream radio. Escalation for a wedged USB dongle that stays
# unassociated across several ticks: bounce the link, and if it sits on USB,
# unbind/rebind its driver to force a full re-enumeration.
# ---------------------------------------------------------------------------

# Record the USB address of the upstream dongle WHILE THE INTERFACE EXISTS.
# Without this, the most important recovery case is impossible: when the dongle
# drops off the bus, /sys/class/net/$INET_IF disappears with it, so there is
# nothing left to resolve the USB device from — and a re-cycle could never
# rebind the very device that vanished.
remember_usb_device() {
    local devlink drv usbid
    devlink=$(readlink -f "/sys/class/net/$INET_IF/device" 2>/dev/null) || return 0
    [ -n "$devlink" ] || return 0
    case "$devlink" in *"/usb"*) ;; *) return 0 ;; esac   # onboard SDIO radio: skip
    usbid=$(basename "$devlink" 2>/dev/null)
    drv=$(readlink -f "$devlink/driver" 2>/dev/null) || return 0
    drv=$(basename "$drv" 2>/dev/null)
    [ -n "$drv" ] && [ -n "$usbid" ] || return 0
    state_set usb_id "$usbid"
    state_set usb_driver "$drv"
}

recycle_interface() {
    if [ "$REPORT" -eq 1 ]; then echo "         would re-cycle $INET_IF (link bounce + USB rebind)"; return 0; fi
    log "re-cycling $INET_IF (link bounce)..."
    rfkill unblock wifi 2>/dev/null || true
    ip link set "$INET_IF" down 2>/dev/null || true
    sleep 2
    ip link set "$INET_IF" up 2>/dev/null || true

    # Prefer the live device; fall back to the last-known address so a dongle
    # that has fallen off the bus entirely can still be rebound.
    local devlink drv usbid
    devlink=$(readlink -f "/sys/class/net/$INET_IF/device" 2>/dev/null)
    if [ -n "$devlink" ] && [ -e "$devlink" ]; then
        case "$devlink" in
            *"/usb"*)
                usbid=$(basename "$devlink" 2>/dev/null)
                drv=$(basename "$(readlink -f "$devlink/driver" 2>/dev/null)" 2>/dev/null)
                ;;
        esac
    fi
    [ -n "${usbid:-}" ] || usbid=$(state_get usb_id "")
    [ -n "${drv:-}" ]   || drv=$(state_get usb_driver "")

    if [ -z "$usbid" ] || [ -z "$drv" ] || [ ! -d "/sys/bus/usb/drivers/$drv" ]; then
        log "no known USB device for $INET_IF; link bounce only"
        systemctl restart --no-block "$WPA_UNIT" 2>/dev/null || true
        return 0
    fi

    log "re-binding USB device $usbid on driver $drv..."
    echo "$usbid" > "/sys/bus/usb/drivers/$drv/unbind" 2>/dev/null || true
    sleep 3
    echo "$usbid" > "/sys/bus/usb/drivers/$drv/bind"   2>/dev/null || true
    sleep 3
    systemctl restart --no-block "$WPA_UNIT" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# The ladder. Returns 0 if it reached the end healthy, 1 if it stopped to repair
# (or found a problem, in report mode).
# ---------------------------------------------------------------------------
ladder() {
    # --- 0. the hotspot itself ----------------------------------------------
    #
    # Asserted IN PLACE and never returning: an AP fault must not stop the
    # upstream rungs from running, and an upstream fault must not hide the AP.
    # Until this rung existed, a hostapd unit that hit its start limit stayed
    # `failed` forever while the watchdog happily reported the upstream healthy.
    #
    # The ONE thing this rung may never do is restart a RUNNING hostapd: every
    # restart deauthenticates every connected phone, and a phone deauthed mid
    # handshake reports "incorrect password". Repair only a unit that is down.
    if ! hostapd_active; then
        report BAD "$HOSTAPD_UNIT is not active — the hotspot is DOWN"
        # Logged unconditionally: this rung does NOT fail the ladder, so on a
        # router whose upstream is fine the buffered report is discarded and
        # a dead hotspot would never reach the journal. (Same reason as rung 7.)
        log "WARNING: $HOSTAPD_UNIT is not active — the hotspot is DOWN and no"
        log "         client can associate. Check: systemctl status $HOSTAPD_UNIT"
        local hlast helapsed
        hlast=$(state_get last_hostapd_restart 0)
        helapsed=$(( $(now) - hlast ))
        if [ "$helapsed" -lt "$RESTART_COOLDOWN" ]; then
            report warn "hotspot restarted ${helapsed}s ago; waiting out the ${RESTART_COOLDOWN}s cooldown"
            log "         restarted ${helapsed}s ago; waiting out the ${RESTART_COOLDOWN}s cooldown"
        else
            repair "restarting $HOSTAPD_UNIT"
            if [ "$REPORT" -eq 0 ]; then
                state_set last_hostapd_restart "$(now)"
                # Clear a start-limit hit, or the unit refuses to start at all.
                systemctl reset-failed "$HOSTAPD_UNIT" 2>/dev/null || true
                systemctl restart --no-block "$HOSTAPD_UNIT" 2>/dev/null \
                    || log "WARN: could not restart $HOSTAPD_UNIT"
            fi
        fi
    elif ! ap_has_ip; then
        # Clients would associate and then get no DHCP (FTL binds this address).
        report BAD "$AP_IF is missing $AP_IP — clients cannot get a lease"
        log "WARNING: $AP_IF has lost $AP_IP — associated clients cannot get a"
        log "         DHCP lease (Pi-hole FTL binds that address)."
        repair "re-asserting $AP_IP on $AP_IF"
        # `addr replace`, not down/flush/add: repairing the address must not
        # knock the associated clients off.
        [ "$REPORT" -eq 1 ] || ip addr replace "${AP_IP}/24" dev "$AP_IF" 2>/dev/null || true
    else
        local stations; stations=$(ap_station_count)
        if [ -n "$stations" ]; then
            report ok "$AP_IF AP is up ($stations station(s) associated)"
        else
            report ok "$AP_IF AP is up"
        fi
    fi

    # A hostapd that CRASHED is invisible to the check above: Restart=always
    # brings it back within 5 s, so by the next tick it is active again. But
    # every crash deauthenticated every client, and a phone caught mid-handshake
    # reported "incorrect password". The deployed device's admin log showed four
    # such crashes within minutes of boot, and by the time anyone looked the
    # journal had rotated away their cause. Log each one, with systemd's exit
    # reason, so the next one is diagnosable. Report-only: a RUNNING hostapd is
    # never restarted here.
    local nrestarts prev_restarts
    nrestarts=$(hostapd_restarts)
    if [ -n "$nrestarts" ]; then
        # The state store is on tmpfs and NRestarts counts from boot, so both
        # start at 0 together: a crash before the first tick is still caught.
        prev_restarts=$(state_get hostapd_nrestarts 0)
        if [ "$nrestarts" -gt "$prev_restarts" ] 2>/dev/null; then
            local why; why=$(hostapd_exits "$((nrestarts - prev_restarts))")
            report warn "hostapd crashed and was restarted by systemd ($((nrestarts - prev_restarts)) time(s) since the last check) — every client was dropped"
            log "WARNING: $HOSTAPD_UNIT crashed and systemd restarted it"
            log "         (restart counter $prev_restarts -> $nrestarts). Every associated client was deauthenticated."
            if [ -n "$why" ]; then
                while IFS= read -r line; do log "         exit: $line"; done <<< "$why"
            fi
        fi
        # A manual `systemctl restart` can reset the counter; just follow it.
        [ "$REPORT" -eq 1 ] || state_set hostapd_nrestarts "$nrestarts"
    fi

    # Power-save on the AP radio, asserted in place (it never disturbs an
    # associated client). The Pi Zero W's brcmfmac driver turns this ON by
    # itself — verified on the deployed device — and a sleeping AP radio misses
    # frames, including a client's EAPOL handshake replies. That turns an
    # ordinary reconnect into a failed handshake, which the phone reports as a
    # wrong password. Nothing else in this project ever cleared it for the AP:
    # the supplicant unit's ExecStartPost only covers the upstream interface.
    if power_save_on "$AP_IF"; then
        report warn "power-save is ON for $AP_IF — the AP sleeps through client handshake frames"
        log "WARNING: power-save was ON for $AP_IF; disabling it (causes failed client handshakes)"
        [ "$REPORT" -eq 1 ] || iw dev "$AP_IF" set power_save off 2>/dev/null || true
    fi

    # Channel overlap with the upstream radio, REPORT ONLY. Both radios sit on
    # the same board; an AP on (or next to) the upstream's channel loses frames
    # exactly when a distant phone is completing its handshake. Never fixed
    # automatically — changing the channel disconnects every client.
    local apch upch
    apch=$(ap_channel); upch=$(upstream_channel)
    if [ -n "$apch" ] && [ -n "$upch" ]; then
        local diff=$(( apch - upch ))
        [ "$diff" -lt 0 ] && diff=$(( -diff ))
        if [ "$diff" -lt 5 ]; then
            report warn "AP channel $apch overlaps the upstream's channel $upch on the adjacent radio"
            report warn "  set AP_CHANNEL=1 or 11 in router.conf (whichever is farther) and restart rpi-router"
        fi
    fi

    # --- 1. interface present, radio unblocked, power-save off --------------
    if ! have_iface; then
        report BAD "$INET_IF is absent (dongle not enumerated)"
        repair "unblocking radio and re-cycling $INET_IF"
        # Gated on REPORT: `status` must not mutate anything, including rfkill.
        [ "$REPORT" -eq 1 ] || rfkill unblock wifi 2>/dev/null || true
        recycle_interface
        return 1
    fi
    report ok "$INET_IF present"

    # Asserted in place rather than halting the ladder: it is cheap, idempotent,
    # and must be re-applied every time the interface comes back.
    if power_save_on; then
        report warn "power-save is ON for $INET_IF (a known cause of dongle deauths)"
        repair "disabling power-save on $INET_IF"
        [ "$REPORT" -eq 1 ] || iw dev "$INET_IF" set power_save off 2>/dev/null || true
    fi

    # --- 2. NetworkManager must not own this radio --------------------------
    if nm_manages_iface; then
        report BAD "NetworkManager has re-grabbed $INET_IF (it fights the supplicant)"
        repair "re-asserting NetworkManager unmanaged for $INET_IF"
        if [ "$REPORT" -eq 0 ]; then
            # Rewrite when the file is missing OR does not cover both radios: a
            # conf that lists only the upstream leaves NM free to grab the AP
            # interface on its next reload, which is a total hotspot outage.
            local nm_current=""
            [ -e "$NM_CONF" ] && nm_current=$(cat "$NM_CONF" 2>/dev/null)
            case "$nm_current" in
                *"interface-name:$AP_IF"*) ;;
                *)  mkdir -p "$(dirname "$NM_CONF")" 2>/dev/null || true
                    printf '[keyfile]\nunmanaged-devices=interface-name:%s;interface-name:%s\n' \
                        "$AP_IF" "$INET_IF" > "$NM_CONF" 2>/dev/null || true ;;
            esac
            # Hand back BOTH radios: NM managing wlan0 fights hostapd exactly as
            # NM managing wlan1 fights the supplicant.
            nmcli dev set "$AP_IF" managed no 2>/dev/null || true
            nmcli dev set "$INET_IF" managed no 2>/dev/null || true
            # --no-block throughout: this can run from inside the boot unit via
            # `wait`, where a blocking systemctl job may never be scheduled.
            systemctl reload --no-block NetworkManager 2>/dev/null || true
            state_set last_wpa_restart "$(now)"
            systemctl restart --no-block "$WPA_UNIT" 2>/dev/null || true
        fi
        return 1
    fi

    # --- 3/4. associated? ---------------------------------------------------
    if ! associated; then
        local fails since down_for last elapsed
        fails=$(state_get assoc_fails 0)
        fails=$((fails + 1))
        since=$(state_get assoc_fail_since 0)
        [ "$since" -gt 0 ] 2>/dev/null || since=$(now)
        down_for=$(( $(now) - since ))
        if [ "$REPORT" -eq 0 ]; then
            state_set assoc_fails "$fails"
            state_set assoc_fail_since "$since"
        fi
        report BAD "$INET_IF is NOT associated to the upstream (${fails} checks, down ${down_for}s)"

        # Escalate to a re-cycle only when BOTH the count and the wall-clock
        # grace are exceeded — see the RECYCLE_GRACE comment at the top.
        if [ "$fails" -ge "$RECYCLE_AFTER" ] && [ "$down_for" -ge "$RECYCLE_GRACE" ]; then
            repair "escalating to a full interface re-cycle (down ${down_for}s)"
            recycle_interface
            if [ "$REPORT" -eq 0 ]; then
                state_set assoc_fails 0
                state_set assoc_fail_since "$(now)"
                state_set last_wpa_restart "$(now)"
            fi
            return 1
        fi

        # Rate-limit: association legitimately takes ~10-20s, and restarting the
        # supplicant mid-handshake would prevent it from ever completing.
        last=$(state_get last_wpa_restart 0)
        elapsed=$(( $(now) - last ))
        if [ "$elapsed" -lt "$RESTART_COOLDOWN" ]; then
            report warn "supplicant restarted ${elapsed}s ago; waiting out the ${RESTART_COOLDOWN}s cooldown"
            return 1
        fi
        repair "restarting $WPA_UNIT"
        if [ "$REPORT" -eq 0 ]; then
            state_set last_wpa_restart "$(now)"
            systemctl restart --no-block "$WPA_UNIT" 2>/dev/null \
                || log "WARN: could not restart $WPA_UNIT (is it installed?)"
        fi
        return 1
    fi
    report ok "$INET_IF associated to the upstream"
    if [ "$REPORT" -eq 0 ]; then
        state_set assoc_fails 0
        state_set assoc_fail_since 0
        # Remember how to re-cycle this dongle while we still can: once the
        # interface disappears, /sys/class/net/$INET_IF is gone and the USB
        # device can no longer be resolved from it.
        remember_usb_device
    fi

    # --- 5. address + default route -----------------------------------------
    if ! have_addr || ! have_route; then
        report BAD "$INET_IF has no IPv4 address and/or no default route (lease expired?)"
        repair "re-running DHCP on $INET_IF"
        run_dhcp
        return 1
    fi
    report ok "$INET_IF has an address and a default route"

    # --- 6. upstream actually reachable (by IP; never DNS) ------------------
    # Order matters: test the INTERNET first. Plenty of gateways drop ICMP echo,
    # and gating on the gateway probe alone would restart a perfectly healthy
    # supplicant every cooldown forever — while rungs 7-9 (allowlist, firewall)
    # never ran, so a genuinely empty allowlist would go unrepaired the whole time.
    local gw; gw=$(gateway_ip)
    if ping_ok "$PING_TARGET"; then
        report ok "upstream reachable ($PING_TARGET responds via $INET_IF)"
    elif [ -n "$gw" ] && ping_ok "$gw"; then
        # Our link is fine; the fault is beyond the gateway (Starlink WAN down).
        # Restarting our supplicant cannot fix that, so report and stop rather
        # than thrashing a working radio.
        report BAD "gateway $gw is reachable but $PING_TARGET is not — upstream WAN is down (not ours to fix)"
        return 1
    else
        report BAD "neither $PING_TARGET nor the gateway (${gw:-none}) responds — the association is stale"
        # Same cooldown as rung 3. Without it, an upstream that blackholes ICMP
        # from both the gateway and the internet (a long Starlink outage while
        # the local lease still renews) restarted the supplicant on EVERY 60s
        # tick, forever — a full-band rescan next to the AP antenna each time.
        local slast selapsed
        slast=$(state_get last_wpa_restart 0)
        selapsed=$(( $(now) - slast ))
        if [ "$selapsed" -lt "$RESTART_COOLDOWN" ]; then
            report warn "supplicant restarted ${selapsed}s ago; waiting out the ${RESTART_COOLDOWN}s cooldown"
            return 1
        fi
        repair "restarting $WPA_UNIT to rebuild a stale association"
        if [ "$REPORT" -eq 0 ]; then
            state_set last_wpa_restart "$(now)"
            systemctl restart --no-block "$WPA_UNIT" 2>/dev/null || true
        fi
        return 1
    fi

    # ======== upstream is healthy from here ========

    # --- 7. DNS: report only, never restart pihole-FTL ----------------------
    #
    # Check the ANSWER, not just dig's exit status. Pi-hole answers blocked
    # domains with 0.0.0.0 and exit code 0, so an exit-status-only test reports
    # healthy while every client gets a null address and sees "no internet".
    # (Observed in the field: a catch-all `.*` regex deny was blackholing every
    # domain, and an exit-status check called that fine.)
    if command -v dig >/dev/null 2>&1; then
        local dns_answer
        dns_answer=$(dig +short +time=2 +tries=1 @127.0.0.1 "$DNS_PROBE" A 2>/dev/null \
            | grep -Eo '^([0-9]{1,3}\.){3}[0-9]{1,3}$' | head -1)
        if [ -n "$dns_answer" ] && [ "$dns_answer" != "0.0.0.0" ]; then
            report ok "DNS resolves via Pi-hole ($DNS_PROBE -> $dns_answer)"
        elif [ "$dns_answer" = "0.0.0.0" ]; then
            report warn "Pi-hole is BLOCKING $DNS_PROBE (answers 0.0.0.0) — clients see 'no internet'."
            report warn "  Check Pi-hole's blocklists/regex: pihole -q $DNS_PROBE"
            log "WARNING: Pi-hole answers 0.0.0.0 for $DNS_PROBE — it is blocking a domain"
            log "         this router is supposed to allow. The allowlist cannot fill from"
            log "         a null answer, so clients will have no internet. Check the Pi-hole"
            log "         deny/allow regexes (a catch-all '.*' deny needs matching allows)."
        else
            # Deliberately not repaired: restarting FTL also drops client DHCP.
            report warn "Pi-hole is not answering DNS — clients will see 'no internet'."
            report warn "  not auto-repaired by design; check: systemctl status pihole-FTL"
            # Also log unconditionally: this rung does not fail the ladder, so
            # without this the warning would be buffered away on an otherwise
            # healthy run and never reach the journal — while clients sit with
            # no working DNS.
            log "WARNING: Pi-hole is not answering DNS on 127.0.0.1 — clients will"
            log "         see 'no internet' even though the upstream link is fine."
            log "         Not auto-repaired by design (an FTL restart also drops"
            log "         client DHCP). Check: systemctl status pihole-FTL"
        fi
    fi

    # --- 8. allowlist must be non-empty (never fall open) -------------------
    local sets empty=0 total=0 n
    sets=$(app_sets)
    if [ -z "$sets" ]; then
        report BAD "no app_* ipsets exist at all — every client is being DROPped"
        repair "running the whitelist updater, then re-applying the firewall"
        if [ "$REPORT" -eq 0 ]; then
            [ -x "$UPDATER" ] && "$UPDATER" >/dev/null 2>&1
            # Rules are built per-set at apply time, so newly created sets need a
            # re-apply before they are referenced by any ACCEPT rule.
            [ -x "$FIREWALL" ] && "$FIREWALL" apply >/dev/null 2>&1
        fi
        return 1
    fi
    for s in $sets; do
        total=$((total + 1))
        n=$(ipset_count "$s")
        [ -n "$n" ] || n=0
        if [ "$n" -eq 0 ]; then
            empty=$((empty + 1))
            report BAD "ipset $s is EMPTY — its traffic is being DROPped"
        else
            report ok "ipset $s has $n entries"
        fi
    done
    if [ "$empty" -gt 0 ]; then
        # NOTE: we do NOT fall open here. The whitelist guarantee holds even
        # during an outage; we repair the allowlist in place instead.
        repair "refilling $empty/$total empty allowlist set(s) (staying in enforce mode)"
        [ "$REPORT" -eq 1 ] || { [ -x "$UPDATER" ] && "$UPDATER" >/dev/null 2>&1; }
        return 1
    fi

    # --- 9. the firewall rules are actually installed -----------------------
    local mode; mode=$(cat "$MODE_FILE" 2>/dev/null || echo enforce)
    if ! iptables -t nat -C POSTROUTING -o "$INET_IF" -j MASQUERADE 2>/dev/null; then
        report BAD "NAT MASQUERADE rule is missing — nothing can egress"
        repair "re-applying the firewall ($mode)"
        [ "$REPORT" -eq 1 ] || { [ -x "$FIREWALL" ] && "$FIREWALL" apply >/dev/null 2>&1; }
        return 1
    fi
    if [ "$mode" = "enforce" ]; then
        for s in $sets; do
            if ! iptables -C FORWARD -i "$AP_IF" -o "$INET_IF" \
                    -m set --match-set "$s" dst -j ACCEPT 2>/dev/null; then
                report BAD "allowlist rule for $s is missing from FORWARD"
                repair "re-applying the firewall (enforce)"
                [ "$REPORT" -eq 1 ] || { [ -x "$FIREWALL" ] && "$FIREWALL" apply >/dev/null 2>&1; }
                return 1
            fi
        done
        # Both transports: enforce() installs a UDP *and* a TCP redirect, and
        # checking only one would let the other go missing undetected.
        for proto in udp tcp; do
            if ! iptables -t nat -C PREROUTING -i "$AP_IF" -p "$proto" --dport 53 \
                    -j REDIRECT --to-ports 53 2>/dev/null; then
                report BAD "the forced-DNS REDIRECT ($proto) is missing — clients can bypass Pi-hole"
                repair "re-applying the firewall (enforce)"
                [ "$REPORT" -eq 1 ] || { [ -x "$FIREWALL" ] && "$FIREWALL" apply >/dev/null 2>&1; }
                return 1
            fi
        done
    fi
    report ok "firewall rules present (mode: $mode)"

    return 0
}

# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------
cmd_check() {
    # Serialise concurrent ticks (a slow run must not overlap the next one).
    #
    # NOTE the redirection here is deliberately NOT `exec 9>"$LOCK_FILE" 2>/dev/null`:
    # `exec` with no command applies its redirections to the shell PERMANENTLY,
    # so that `2>` would silently destroy stderr for the rest of the run — and
    # every log() line, including all REPAIR messages, goes to stderr. The
    # watchdog would then bounce radios and rebind USB devices with an entirely
    # empty journal.
    if command -v flock >/dev/null 2>&1; then
        if exec 9>"$LOCK_FILE"; then
            flock -n 9 || { log "another healthcheck run holds the lock; skipping"; return 0; }
        else
            log "WARN: could not open $LOCK_FILE; continuing without a lock"
        fi
    fi
    # Buffer the rung-by-rung report: a healthy router must not write nine lines
    # to the journal every 60s, but an unhealthy one must say exactly which rung
    # failed. Repair actions go to stderr via log() and are never suppressed.
    local buf rc
    buf="$STATE_DIR/last-report.txt"
    # If the state dir is unwritable the redirection itself fails and `ladder`
    # would never run at all — reporting UNHEALTHY forever without having
    # checked anything. Fall back to a temp file, then to no buffering.
    : > "$buf" 2>/dev/null || buf="$(mktemp 2>/dev/null || echo /dev/stdout)"
    # Only stdout (the rung-by-rung report) is buffered. stderr carries log() —
    # every REPAIR line and every unconditional warning — and MUST pass straight
    # through to the journal, or repairs would happen invisibly.
    ladder > "$buf"
    rc=$?
    if [ "$rc" -eq 0 ]; then
        # Only log transitions, so a healthy router stays quiet in the journal.
        [ "$(state_get healthy 0)" = "1" ] || log "upstream healthy (recovered or first check)"
        state_set healthy 1
    else
        state_set healthy 0
        log "UNHEALTHY — rung detail follows:"
        sed 's/^/  /' "$buf" >&2 2>/dev/null
    fi
    return 0   # never fail the timer unit; the next tick retries
}

cmd_status() {
    REPORT=1
    echo "rpi-router health — $(date '+%Y-%m-%d %H:%M:%S')"
    echo "  AP=$AP_IF  upstream=$INET_IF"
    ladder
    echo
    if [ "$UNHEALTHY" -eq 0 ]; then echo "RESULT: healthy"; else echo "RESULT: UNHEALTHY"; fi
    return "$UNHEALTHY"
}

cmd_wait() {
    local timeout="${1:-90}" deadline
    deadline=$(( $(now) + timeout ))
    log "waiting up to ${timeout}s for the upstream to come up..."
    # The caller (rpi-router-setup.sh) has just started the supplicant unit.
    # Seed the cooldown so the ladder below doesn't immediately restart it again
    # and abort an association that is still in progress — a 4-way handshake can
    # take 10-20s, and restarting mid-handshake prevents it ever completing.
    state_set last_wpa_restart "$(now)"
    while [ "$(now)" -lt "$deadline" ]; do
        if associated && have_addr && have_route; then
            log "upstream is up: $(ip -4 -brief addr show "$INET_IF" 2>/dev/null), default via $(gateway_ip)"
            return 0
        fi
        # Suppress the rung report but NOT stderr: boot-time repairs must still
        # be recorded in the journal.
        ladder >/dev/null
        sleep 5
    done
    log "WARN: upstream did not come up within ${timeout}s — the watchdog timer will keep retrying"
    return 1
}

case "${1:-check}" in
    check)  cmd_check ;;
    status) cmd_status ;;
    wait)   cmd_wait "${2:-90}" ;;
    dhcp)   run_dhcp ;;
    *)      die "usage: $0 <check|status|wait [seconds]|dhcp>" ;;
esac
