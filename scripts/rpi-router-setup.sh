#!/bin/bash
# ============================================================================
# rpi-router-setup.sh — boot entrypoint for the Pi Zero router/firewall
# ----------------------------------------------------------------------------
# Installed to /usr/local/sbin/rpi-router-setup.sh and run by the systemd
# oneshot unit rpi-router.service (Type=oneshot) at every boot, and again by
# the web admin (via `systemctl restart rpi-router.service`) when credentials
# change.
#
# This ONE script owns the full bring-up sequence, in order:
#   1. source the single-source-of-truth config (/etc/rpi-router/router.conf)
#   2. bring up wlan0 as the AP  (static IP + generated hostapd config)  <- "hotspot"
#   3. bring up wlan1 as the upstream client (generated wpa config)      <- "Starlink"
#   4. enable IP forwarding, then hand ALL iptables to the firewall script
#      (NAT + default-DROP destination allowlist + forced DNS + VPN blocks)
#
# WHY a single oneshot instead of the packaged services:
#   The packaged hostapd.service used to auto-start at boot from the stale
#   /etc/hostapd/hostapd.conf (an OPEN "ghost" SSID) ~30s before the real AP
#   came up. install.sh masks hostapd + dnsmasq so nothing races this script.
#   DNS + DHCP are owned by Pi-hole FTL (not a separate dnsmasq).
#
# WHAT THIS SCRIPT NO LONGER DOES (and why)
#   It used to `hostapd -B` and `wpa_supplicant -B` directly, then fire DHCP
#   once and never look again. That produced the intermittent outage this
#   project was rebuilt to fix: the hotspot stayed up while the upstream link
#   was gone permanently, with `systemctl status rpi-router` still reporting
#   success. Concretely, the old flow could:
#     - skip upstream setup ENTIRELY if the USB dongle took >20s to enumerate;
#     - leave a dead wpa_supplicant unsupervised, with nothing to restart it;
#     - leave no renewing DHCP client, so the lease expired and the route went
#       away while the radio stayed associated;
#     - build the allowlist before Pi-hole was restarted, so every lookup failed
#       and the app_* ipsets came up EMPTY -> 100% of client traffic DROPped.
#
#   The daemons are now supervised systemd units (rpi-router-hostapd.service,
#   rpi-router-wpa.service, both Restart=always) and all upstream L3 work —
#   DHCP, route, recovery — belongs to rpi-router-healthcheck.sh, which runs
#   every 60s. Boot calls that same script, so there is ONE recovery code path
#   instead of a boot-only version that nothing ever re-runs.
# ============================================================================

set -uo pipefail

# Paths are env-overridable so the bring-up logic can be unit-tested off-target
# (tests/test_setup.sh), exactly like rpi-router-healthcheck.sh.
CONF="${RPI_ROUTER_CONF:-/etc/rpi-router/router.conf}"
FIREWALL="${RPI_ROUTER_FIREWALL:-/usr/local/sbin/rpi-router-firewall.sh}"
UPDATER="${RPI_ROUTER_UPDATER:-/usr/local/bin/update-app-whitelists.sh}"
HEALTHCHECK="${RPI_ROUTER_HEALTHCHECK:-/usr/local/sbin/rpi-router-healthcheck.sh}"

# Supervised radio units (Restart=always) — see systemd/rpi-router-*.service.
HOSTAPD_UNIT="rpi-router-hostapd.service"
WPA_UNIT="rpi-router-wpa.service"

# How long boot waits for the upstream before handing over to the watchdog.
# Exceeding this is NOT fatal: the AP still comes up and the 60s watchdog keeps
# retrying, which is the whole point of the redesign.
UPSTREAM_WAIT="${UPSTREAM_WAIT:-90}"

# log()/die() are repeated in each script on purpose: every script is installed
# on its own and runs standalone, so a shared library would be a deploy dependency.
log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] rpi-router-setup: $*"; }
die() { log "FATAL: $*"; exit 1; }

# Start a unit from inside our own unit's ExecStart.
#
# ALWAYS --no-block. A blocking `systemctl start` issued from within a running
# unit waits on systemd's job engine, which cannot always run that job while our
# own start job is live — the script would hang until TimeoutStartSec and be
# SIGTERMed, leaving the rest of the bring-up (firewall included) undone. We
# poll for readiness ourselves instead.
start_unit() {  # start_unit <unit> [seconds]
    local unit="$1" wait="${2:-20}" i
    systemctl restart --no-block "$unit" 2>/dev/null || true
    for ((i = 0; i < wait; i++)); do
        systemctl is-active --quiet "$unit" && { log "  $unit is active"; return 0; }
        sleep 1
    done
    log "  WARN: $unit is not active after ${wait}s (state: $(systemctl is-active "$unit" 2>/dev/null || echo unknown))"
    return 1
}

# Must run as root (systemd runs us as root; manual runs need sudo).
[ "$(id -u)" -eq 0 ] || die "must run as root (use: sudo $0)"

# --- 1. Load the single source of truth -------------------------------------
[ -r "$CONF" ] || die "missing config $CONF (run install.sh first)"
# shellcheck disable=SC1090
. "$CONF"
# Fail loudly if any required key is unset/empty.
: "${AP_IF:?}" "${INET_IF:?}" "${AP_IP:?}" "${COUNTRY:?}"
: "${AP_SSID:?}" "${AP_PASS:?}" "${HOTSPOT_SSID:?}" "${HOTSPOT_PASS:?}"

# Optional keys — defaulted here so an existing router.conf needs no migration.
#
# AP_CHANNEL: the 2.4GHz channel the hotspot broadcasts on. It used to be
# hardcoded to 6, with no way to move it. Both radios sit on the same board
# centimetres apart, and the upstream dongle carries every client's traffic and
# re-scans the whole band on each supplicant restart — so an AP pinned to the
# upstream's channel gets its receive side stepped on exactly when a distant
# phone is trying to complete a 4-way handshake. The watchdog's `status` warns
# when the two overlap; moving the AP is a deliberate human choice (it drops
# every client), never automatic.
AP_CHANNEL="${AP_CHANNEL:-6}"
case "$AP_CHANNEL" in
    ''|*[!0-9]*) log "WARN: AP_CHANNEL='$AP_CHANNEL' is not a number; using 6"; AP_CHANNEL=6 ;;
    *) if [ "$AP_CHANNEL" -lt 1 ] || [ "$AP_CHANNEL" -gt 13 ]; then
           log "WARN: AP_CHANNEL=$AP_CHANNEL is outside 1-13; using 6"
           AP_CHANNEL=6
       fi ;;
esac
# AP_OPEN=1 broadcasts the hotspot with NO Wi-Fi password. AP_PASS is kept in the
# config and used again the moment this goes back to 0. The IP-layer allowlist
# still applies to every client either way — see docs/SECURITY.md.
AP_OPEN="${AP_OPEN:-0}"

HOSTAPD_CONF="${RPI_ROUTER_HOSTAPD_CONF:-/etc/hostapd/hostapd-${AP_IF}.conf}"
WPA_CONF="${RPI_ROUTER_WPA_CONF:-/etc/wpa_supplicant/wpa_supplicant-${INET_IF}.conf}"

# --- 0. Radios on -----------------------------------------------------------
# Fresh images soft-block Wi-Fi until the regdomain is set; unblock defensively.
rfkill unblock wifi 2>/dev/null || true
command -v iw >/dev/null && iw reg set "$COUNTRY" 2>/dev/null || true

# NOTE: there is deliberately NO "wait for $INET_IF to appear" gate here any
# more. The old 20s loop was a race: when the USB dongle enumerated late, the
# entire upstream block below was skipped for the whole uptime and the Pi ran as
# an AP with no internet until somebody rebooted. The supplicant unit now waits
# for the interface itself (ExecStartPre), and the watchdog re-cycles the dongle
# if it never shows up, so a slow dongle costs seconds instead of an outage.

# --- 2. wlan0 → Access Point ("hotspot") ------------------------------------
log "Configuring $AP_IF as AP (SSID=$AP_SSID, channel $AP_CHANNEL)..."

# Build the security block. AP_OPEN=1 is a deliberate admin choice (web admin or
# router.conf); the default is WPA2.
if [ "$AP_OPEN" = "1" ]; then
    log "  hotspot is OPEN (no Wi-Fi password) — clients are still allowlist-restricted"
    ap_security="wpa=0"
else
    # NOTE: wpa_passphrase uses $AP_PASS (the pre-2025 script hardcoded a literal
    # passphrase, so AP_PASS edits did nothing — this is the fix that makes the
    # web admin's password field work).
    #
    # wpa_pairwise_update_count / wpa_group_update_count (hostapd default 4):
    #   hostapd retries EAPOL msg 1/4 at 0.1s then 1s steps and DEAUTHENTICATES
    #   the station after ~3s if its replies are lost. A phone that is deauthed
    #   mid-handshake reports "incorrect password" — it cannot tell an aborted
    #   handshake from a wrong key. 8 gives a weak-signal phone ~7s, still inside
    #   its own ~10s association timeout. This is the reported-bug fix.
    # wpa_group_rekey (hostapd default 600 on older builds, 86400 for CCMP since
    #   2.10): pin it, so behaviour does not silently change with the packaged
    #   hostapd version. A 10-minute GTK rekey is the classic "everyone drops
    #   every ten minutes" on flaky clients.
    ap_security="wpa=2
wpa_passphrase=$AP_PASS
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_pairwise_update_count=8
wpa_group_update_count=8
wpa_group_rekey=86400"
fi

# Write to a temp file first: whether this config CHANGED is what decides if the
# hotspot has to be torn down at all (see below).
#
# ctrl_interface: without it hostapd has no control socket, so `hostapd_cli` is
#   unusable on the device — no station list, no way to see why a client left.
#   The watchdog and the web admin both read it.
# ap_max_inactivity (hostapd default 300): before kicking an idle station hostapd
#   polls it with a null frame. The Pi Zero W's brcmfmac driver cannot deliver
#   that poll, so the poll can never be answered and EVERY phone silent for 5
#   minutes is disassociated and deauthed — each kick forcing a fresh handshake,
#   which is what users experience as random drops + "wrong password".
# disassoc_low_ack=0: a no-op on brcmfmac, but explicit so a future mac80211 AP
#   dongle does not start kicking weak-signal phones on transmission failures.
# logger_* — the evidence for the next "incorrect password" report:
#   logger_stdout=9 (IEEE 802.11 + WPA modules) at logger_stdout_level=1 (debug)
#   adds the 4-way handshake itself to the journal: "sending 1/4 msg",
#   "received EAPOL-Key frame (2/4 Pairwise)", "EAPOL-Key timeout",
#   "PTKSTART: Retry limit 8 reached", "invalid MIC in msg 2/4". Without these the
#   journal only says a phone associated and left, which cannot tell a lost frame
#   from a genuinely wrong passphrase (only "invalid MIC" is a wrong password).
#   About eight lines per join. logger_syslog=0 stops hostapd ALSO writing every
#   line through syslog: under systemd both copies landed in the journal, so each
#   event appeared twice. stdout reaches the journal first, so nothing is lost.
umask 077
cat > "$HOSTAPD_CONF.new" <<EOF
interface=$AP_IF
driver=nl80211
ssid=$AP_SSID
hw_mode=g
channel=$AP_CHANNEL
wmm_enabled=1
macaddr_acl=0
auth_algs=1
ignore_broadcast_ssid=0
ctrl_interface=/var/run/hostapd
ctrl_interface_group=0
logger_syslog=0
logger_stdout=9
logger_stdout_level=1
ap_max_inactivity=1800
disassoc_low_ack=0
$ap_security
country_code=$COUNTRY
EOF
umask 022

# Restart the AP only when something that matters actually changed.
#
# WHY: this script is re-run by every web admin save (even one that only touches
# the upstream credentials) and by any `systemctl restart rpi-router`. It used to
# unconditionally pkill + down + flush + restart hostapd, which deauthenticates
# every connected phone. Worse, the old `pkill -x hostapd` ran while the unit was
# still active, so Restart=always respawned it 5s later mid-flush and the AP was
# started 2-3 times in ~10s, burning StartLimitBurst. Clients reconnecting into
# that window fail their handshake and are told the password is wrong.
#
# "activating" counts as running. The hotspot unit is ordered after pihole-FTL,
# and so is this one, so at boot the two start together: the hotspot unit may
# still be in its ExecStartPre (waiting for the interface, turning power-save off)
# when this check runs. Treating that as "down" would stop it mid-start and run
# the down/flush dance below for no reason. The same state covers a hostapd that
# crashed and is inside its 5 s RestartSec — systemd is already restarting it.
ap_restart=0
ap_reason=""
hostapd_state=$(systemctl is-active "$HOSTAPD_UNIT" 2>/dev/null || true)
[ -n "$hostapd_state" ] || hostapd_state="unknown"
if ! cmp -s "$HOSTAPD_CONF.new" "$HOSTAPD_CONF" 2>/dev/null; then
    ap_restart=1; ap_reason="config changed"
else
    case "$hostapd_state" in
        active|activating|reloading) ;;
        *) ap_restart=1; ap_reason="unit is not active (state: $hostapd_state)" ;;
    esac
fi
mv -f "$HOSTAPD_CONF.new" "$HOSTAPD_CONF" || die "could not write $HOSTAPD_CONF"

# Always assert the AP address, never disturbing clients: `addr replace` is a
# no-op when it is already set, unlike the down/flush/add dance below. This also
# covers the boot case where the ENABLED hostapd unit is already running from the
# previous boot's (identical) config before this script gives wlan0 an address.
ip addr replace "${AP_IP}/24" dev "$AP_IF" || die "could not assign $AP_IP to $AP_IF"
ip link set "$AP_IF" up || die "could not bring up $AP_IF"

# Power-save on the AP radio makes hostapd miss frames — including a client's
# EAPOL handshake replies, which turns a reconnect into the "wrong password"
# the users reported. The Pi Zero W's brcmfmac driver enables it by itself
# (confirmed on the deployed device: `brcmf_cfg80211_set_power_mgmt: power save
# enabled` at boot), and the supplicant unit's ExecStartPost only ever cleared
# it for the UPSTREAM interface. Safe to assert with clients associated.
command -v iw >/dev/null && iw dev "$AP_IF" set power_save off 2>/dev/null \
    || true

if [ "$ap_restart" -eq 1 ]; then
    log "Restarting $HOSTAPD_UNIT ($ap_reason)..."
    # Stop the unit BEFORE pkill, otherwise Restart=always races us to respawn
    # the process we are about to kill. The pkill then clears any legacy
    # `hostapd -B` left over from the pre-supervision layout, which would
    # otherwise hold the radio and make the unit fail 'device or resource busy'.
    systemctl stop "$HOSTAPD_UNIT" 2>/dev/null || true
    pkill -x hostapd 2>/dev/null || true
    sleep 1
    # A full re-cycle of the interface, only on the path that is already
    # dropping clients.
    ip link set "$AP_IF" down 2>/dev/null || true
    ip addr flush dev "$AP_IF" 2>/dev/null || true
    ip addr add "${AP_IP}/24" dev "$AP_IF" || die "could not assign $AP_IP to $AP_IF"
    ip link set "$AP_IF" up || die "could not bring up $AP_IF"
    # Clear a previous start-limit hit, or the unit refuses to start at all.
    systemctl reset-failed "$HOSTAPD_UNIT" 2>/dev/null || true
    start_unit "$HOSTAPD_UNIT" 20 || log "WARN: the hotspot may not be broadcasting"
else
    log "AP config unchanged and $HOSTAPD_UNIT is $hostapd_state — leaving the hotspot up"
fi

# --- 2b. Firewall FIRST, before anything can route --------------------------
# ip_forward is persisted by install.sh (/etc/sysctl.d/99-rpi-router.conf), so
# forwarding is already enabled the moment the AP comes up. Everything after
# this point can take minutes (upstream association, DHCP, DNS, whitelist
# resolution), and a client associating during that window would forward with
# policy ACCEPT, no DNS redirect and no VPN blocks. Apply the policy now; it is
# re-applied further down once the allowlist ipsets are populated.
sysctl -wq net.ipv4.ip_forward=1 || true
if [ -x "$FIREWALL" ]; then
    log "Applying firewall early (closes the pre-upstream window)..."
    "$FIREWALL" apply || log "WARN: early firewall apply failed; will retry after setup"
else
    die "missing $FIREWALL"
fi

# --- 3. wlan1 → upstream client ("Starlink") --------------------------------
# Only the CONFIG is written here; the connection itself is owned by the
# supervised supplicant unit, and the address/route by the healthcheck. This is
# unconditional now — if $INET_IF is missing the unit waits for it rather than
# the whole upstream being skipped, which is what used to strand the router.
log "Writing upstream config for $INET_IF (SSID=$HOTSPOT_SSID)..."
umask 077
cat > "$WPA_CONF" <<EOF
ctrl_interface=DIR=/var/run/wpa_supplicant GROUP=netdev
update_config=1
country=$COUNTRY

network={
    ssid="$HOTSPOT_SSID"
    psk="$HOTSPOT_PASS"
    key_mgmt=WPA-PSK
    # Required for a hidden upstream SSID; harmless otherwise.
    scan_ssid=1
}
EOF
umask 022

# Stop first (see the hostapd note above), then clear any legacy unsupervised
# supplicant and its stale control socket.
systemctl stop "$WPA_UNIT" 2>/dev/null || true
pkill -f "wpa_supplicant.*$INET_IF" 2>/dev/null || true
rm -f "/var/run/wpa_supplicant/$INET_IF" 2>/dev/null || true
sleep 1

log "Starting $WPA_UNIT (supervised, Restart=always)..."
start_unit "$WPA_UNIT" 15 || log "WARN: $WPA_UNIT not up yet; the watchdog will keep retrying"

# Wait for association + DHCP + a default route via the SAME code path the
# watchdog uses. A timeout here is a warning, not a failure: the AP is already
# up and the 60s timer keeps working on it.
if [ -x "$HEALTHCHECK" ]; then
    "$HEALTHCHECK" wait "$UPSTREAM_WAIT" || true
else
    log "WARN: missing $HEALTHCHECK — no upstream supervision (run install.sh)"
fi

# --- 4. DNS, then the allowlist, then the firewall again --------------------
# Pi-hole FTL owns DNS + DHCP for $AP_IF. Restart it so it (re)binds to the
# freshly-assigned AP IP and picks up the generated ipset= directives.
#
# ORDER MATTERS — this MUST come before the whitelist updater. It used to be the
# very last step, so the updater resolved its domains against the FTL instance
# that systemd had started before $AP_IF even had an address. Every lookup
# failed, the app_* ipsets were created EMPTY, and the firewall then installed
# allowlist rules that matched nothing: hotspot up, clients connected, 100% of
# forwarded traffic silently DROPped.
#
# --no-block: our unit is ordered After=pihole-FTL.service, so a blocking
# restart can wait on a job systemd won't run while our own start job is live.
# We poll for readiness below instead.
ftl_unit=$(systemctl list-unit-files pihole-FTL.service --no-legend 2>/dev/null || true)
if [ -n "$ftl_unit" ]; then
    log "Restarting pihole-FTL (DNS/DHCP)..."
    systemctl restart --no-block pihole-FTL || log "WARN: pihole-FTL restart failed"
    # Wait for it to actually answer before resolving the whitelist through it.
    for _ in $(seq 1 20); do
        dig +short +time=1 +tries=1 @127.0.0.1 whatsapp.com >/dev/null 2>&1 && break
        sleep 1
    done
fi

# Populate the app_* ipsets BEFORE the firewall references them. Retry a few
# times: at boot the upstream may still be settling, and an empty allowlist is a
# total client blackout, so it is worth a few seconds to avoid starting there.
if [ -x "$UPDATER" ]; then
    log "Populating whitelist ipsets..."
    for attempt in 1 2 3; do
        "$UPDATER" || log "WARN: whitelist updater returned non-zero (attempt $attempt)"
        # Stop as soon as at least one set actually holds entries.
        filled=0
        for s in $(ipset list -n 2>/dev/null | grep '^app_'); do
            n=$(ipset -t list "$s" 2>/dev/null | awk -F': *' '/^Number of entries:/{print $2; exit}')
            [ -n "$n" ] || n=0
            [ "$n" -gt 0 ] 2>/dev/null && filled=$((filled + 1))
        done
        [ "$filled" -gt 0 ] && break
        # Don't burn 5s of boot after the final attempt.
        [ "$attempt" -eq 3 ] && break
        log "allowlist still empty; retrying in 5s (attempt $attempt/3)..."
        sleep 5
    done
fi

# Re-apply with the populated ipsets. enforce() builds one ACCEPT rule per set at
# apply time, so sets created by the updater above are only referenced now.
if [ -x "$FIREWALL" ]; then
    log "Applying firewall (enforced allowlist)..."
    "$FIREWALL" apply || die "firewall apply failed"
else
    die "missing $FIREWALL"
fi

# --- 5. Report what actually happened ---------------------------------------
# The old script logged none of this, so every failure mode above looked
# identical to success in `systemctl status rpi-router`.
log "--- state after setup ---"
log "  $AP_IF   : $(ip -4 -brief addr show "$AP_IF" 2>/dev/null | tr -s ' ' || echo 'absent')"
log "  $INET_IF : $(ip -4 -brief addr show "$INET_IF" 2>/dev/null | tr -s ' ' || echo 'absent')"
log "  default  : $(ip -4 route show default 2>/dev/null | head -1 || echo 'NONE')"
for s in $(ipset list -n 2>/dev/null | grep '^app_'); do
    log "  ipset $s: $(ipset -t list "$s" 2>/dev/null | awk -F': *' '/^Number of entries:/{print $2; exit}') entries"
done

# NOTE: captured into a variable rather than `| grep -q`. Under `set -o pipefail`
# grep -q exits on first match, the writer gets SIGPIPE, and the pipeline reports
# failure — so a match can read as a miss. See the probes in the healthcheck.
default_route=$(ip -4 route show default 2>/dev/null || true)
if [ "$default_route" != "${default_route#*dev "$INET_IF"}" ]; then
    log "Setup complete. AP '$AP_SSID' on $AP_IF; upstream '$HOTSPOT_SSID' on $INET_IF."
else
    # Not fatal: the AP is serving clients and the 60s watchdog owns recovery.
    log "Setup complete WITHOUT an upstream default route on $INET_IF."
    log "  The hotspot is up; rpi-router-healthcheck.timer will keep retrying."
    log "  Inspect with: sudo $HEALTHCHECK status"
fi
