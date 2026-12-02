#!/bin/bash
# ============================================================================
# update-app-whitelists.sh — resolve whitelist domains into the app_* ipsets
# ----------------------------------------------------------------------------
# Installed to /usr/local/bin/update-app-whitelists.sh. Run by
# rpi-router-setup.sh at boot, by rpi-router-healthcheck.sh whenever a set is
# found empty, and by cron (see install.sh) to keep the destination-IP allowlist
# fresh as CDN IPs rotate.
#
# For each /etc/app-whitelists/<app>.list it (re)creates an ipset app_<app>
# (hash:ip with a TTL) and adds the current A-record IPs of every domain.
#
# Resolution goes THROUGH Pi-hole (@127.0.0.1) so the IPs we allow are the same
# ones clients receive (client DNS is forced to Pi-hole by the firewall). If
# Pi-hole isn't answering, fall back to the system resolver.
#
# TIMEOUTS ARE MANDATORY HERE. The per-domain lookups used to run with dig's
# defaults (5s x 3 tries = up to 15s each). With ~28 domains and dead DNS a
# single run could take ~7 minutes, which is longer than rpi-router.service's
# start timeout — so systemd would SIGTERM the boot script *before* it ever
# applied the firewall. Every lookup is now bounded.
# ============================================================================

set -uo pipefail

BASE_DIR="${RPI_ROUTER_WHITELIST_DIR:-/etc/app-whitelists}"
TIMEOUT="${RPI_ROUTER_IPSET_TTL:-86400}"   # entries expire after 24h if a domain stops resolving
RESOLVER="127.0.0.1"                       # Pi-hole FTL
LOCK_FILE="${RPI_ROUTER_UPDATER_LOCK:-/run/rpi-router-whitelists.lock}"
DIG_OPTS="+short +time=2 +tries=1"         # bounded: ~2s worst case per domain

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] update-app-whitelists: $*"; }

# Serialise: the boot script, the 60s watchdog and the 15-min cron job can all
# call this, and concurrent runs would duplicate every lookup for no benefit.
# NOTE: no `2>/dev/null` on the exec — `exec` with only redirections applies
# them to the shell PERMANENTLY, so that would silently discard stderr for the
# whole run (including every dig/ipset error).
if command -v flock >/dev/null 2>&1; then
    if exec 9>"$LOCK_FILE"; then
        flock -n 9 || { log "another run is in progress; skipping"; exit 0; }
    else
        log "WARN: could not open $LOCK_FILE; continuing without a lock"
    fi
fi

# Pick a working resolver once.
if ! dig +short +time=2 +tries=1 "@${RESOLVER}" whatsapp.com >/dev/null 2>&1; then
    log "Pi-hole (@${RESOLVER}) is not answering; falling back to the system resolver"
    RESOLVER=""        # empty -> use system default resolver
fi
resolve() {
    if [ -n "$RESOLVER" ]; then
        # shellcheck disable=SC2086
        dig $DIG_OPTS "@${RESOLVER}" "$1" A 2>/dev/null
    else
        # shellcheck disable=SC2086
        dig $DIG_OPTS "$1" A 2>/dev/null
    fi
}

total_added=0
for list in "$BASE_DIR"/*.list; do
    [ -e "$list" ] || continue
    APP=$(basename "$list" .list)
    SET_NAME="app_${APP}"
    ipset create "$SET_NAME" hash:ip timeout "$TIMEOUT" -exist
    # Note: we ADD without flushing, so live entries survive a transient DNS
    # failure and expire naturally via the TTL — avoids briefly emptying the
    # allowlist (which would cut users off) on every run.
    added=0
    while read -r domain; do
        domain="${domain%%#*}"                    # strip inline comments
        domain="$(echo "$domain" | tr -d '[:space:]')"
        [ -z "$domain" ] && continue
        for ip in $(resolve "$domain" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}'); do
            [ -n "$ip" ] || continue
            ipset add "$SET_NAME" "$ip" timeout "$TIMEOUT" -exist 2>/dev/null && added=$((added + 1))
        done
    done < "$list"

    # Report the resulting size. An EMPTY set is a total blackout for that app
    # (the firewall's ACCEPT rule can never match), so it must be loud rather
    # than silent — this is the condition the outage used to hide behind.
    count=$(ipset -t list "$SET_NAME" 2>/dev/null | awk -F': *' '/^Number of entries:/ {print $2; exit}')
    [ -n "$count" ] || count=0
    if [ "$count" -gt 0 ] 2>/dev/null; then
        log "$SET_NAME: $count entries ($added resolved this run)"
    else
        log "WARNING: $SET_NAME is EMPTY — all $APP traffic will be DROPped."
        log "         Usually means DNS or the upstream link is down."
    fi
    total_added=$((total_added + added))
done

[ "$total_added" -eq 0 ] && log "WARNING: no IPs resolved at all this run"
exit 0
