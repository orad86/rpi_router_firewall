#!/bin/bash
# ============================================================================
# rpi-router-firewall.sh — all iptables policy for the router, in one place
# ----------------------------------------------------------------------------
# Installed to /usr/local/sbin/rpi-router-firewall.sh. Called by
# rpi-router-setup.sh on every boot, and by an admin for emergency rollback.
#
# Subcommands:
#   enforce   Locked-down mode (DEFAULT). FORWARD policy DROP; clients may only
#             reach IPs in the app_* ipsets (the whitelist), all DNS is forced
#             through Pi-hole, and VPN protocols/ports + DoT are blocked. This
#             is what closes the VPN / direct-IP / DoH / alt-DNS bypass.
#   open      Permissive rollback. Restores the original open forwarding so real
#             users keep working while the allowlist is tuned. Persists (see
#             the mode file) so a reboot stays open until you re-enforce.
#   apply     Read the mode file (default: enforce) and apply that mode. This is
#             what the boot service calls.
#   status    Print the current mode and FORWARD counters.
#
# WHY no /etc/iptables/rules.v4 write: the enforce rules reference ipsets that
# don't exist that early in boot, so persisting them would make an early
# netfilter-persistent restore fail. Instead the boot oneshot is authoritative
# and re-applies these rules every boot (after creating the ipsets), and it
# starts the AP itself — so no client can route before this runs. The mode file
# below is what makes an `open` rollback survive a reboot.
# ============================================================================

set -uo pipefail

# Paths are env-overridable so the logic can be unit-tested off-target.
CONF="${RPI_ROUTER_CONF:-/etc/rpi-router/router.conf}"
MODE_FILE="${RPI_ROUTER_MODE_FILE:-/etc/rpi-router/firewall.mode}"
SNAPSHOT="${RPI_ROUTER_SNAPSHOT:-/etc/rpi-router/rules.applied.snapshot}"

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] rpi-router-firewall: $*"; }
die() { log "FATAL: $*"; exit 1; }

[ "$(id -u)" -eq 0 ] || die "must run as root (use: sudo $0 <enforce|open|apply|status>)"
[ -r "$CONF" ] || die "missing config $CONF"
# shellcheck disable=SC1090
. "$CONF"
: "${AP_IF:?}" "${INET_IF:?}" "${AP_IP:?}"

# VPN protocols/ports blocked outright (belt-and-suspenders on top of the
# default-DROP allowlist — catches VPNs even to an allowlisted IP).
VPN_UDP="500,4500,1701,51820,1194"   # IKE/IPSec, L2TP, WireGuard, OpenVPN-UDP
VPN_TCP="1723,1194"                  # PPTP, OpenVPN-TCP

# The web admin's friendly address (http://router.lan). See admin_url().
ADMIN_VIP="${ADMIN_VIP:-192.0.2.1}"

flush_all() {
    iptables -F
    iptables -t nat -F
    iptables -t mangle -F 2>/dev/null || true
    # Drop any leftover custom chains from older revisions of this project.
    iptables -X AP_FILTER 2>/dev/null || true
    # IPv6: flush too so enforce/open fully own the v6 policy as well.
    ip6tables -F 2>/dev/null || true
    ip6tables -t nat -F 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# INPUT: what may talk to the Pi itself (as opposed to FORWARD, which is what
# clients may reach through it). Applied in BOTH modes: "open" relaxes the client
# allowlist, not who may reach the router's own SSH, Pi-hole UI and web admin.
#
# The policy stays ACCEPT so a mistake here can never lock the owner out of an
# interface this script knows nothing about (USB gadget, Ethernet). Each radio
# gets its own explicit allow-list ending in a DROP:
#   upstream (INET_IF, untrusted: a hotel, a neighbour, a phone hotspot):
#       replies to what the Pi started, DHCP, ping. SSH only if SSH_FROM_UPSTREAM=1
#       (default 0), plus mDNS so "<hostname>.local" resolves in that case.
#   hotspot (AP_IF, restricted clients): DNS, DHCP, Pi-hole's web UI (80), the
#       admin (8088), ping. SSH unless ADMIN_SSH_FROM_AP=0 (default 1).
# IPv6 is only filtered on the upstream side; hotspot clients get IPv4 only.
# ---------------------------------------------------------------------------
SSH_FROM_UPSTREAM="${SSH_FROM_UPSTREAM:-0}"
ADMIN_SSH_FROM_AP="${ADMIN_SSH_FROM_AP:-1}"

input_rules() {
    iptables -A INPUT -i lo -j ACCEPT
    iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

    iptables -A INPUT -i "$INET_IF" -p udp --dport 68 -j ACCEPT          # DHCP offers/renewals
    iptables -A INPUT -i "$INET_IF" -p icmp -j ACCEPT
    if [ "$SSH_FROM_UPSTREAM" = 1 ]; then
        iptables -A INPUT -i "$INET_IF" -p tcp --dport 22 -j ACCEPT
        iptables -A INPUT -i "$INET_IF" -p udp --dport 5353 -j ACCEPT    # mDNS name lookups
    fi
    iptables -A INPUT -i "$INET_IF" -j DROP

    iptables -A INPUT -i "$AP_IF" -p udp -m multiport --dports 53,67 -j ACCEPT
    iptables -A INPUT -i "$AP_IF" -p tcp -m multiport --dports 53,80,8088 -j ACCEPT
    iptables -A INPUT -i "$AP_IF" -p icmp -j ACCEPT
    [ "$ADMIN_SSH_FROM_AP" = 0 ] || iptables -A INPUT -i "$AP_IF" -p tcp --dport 22 -j ACCEPT
    iptables -A INPUT -i "$AP_IF" -j DROP

    ip6tables -A INPUT -i lo -j ACCEPT 2>/dev/null || true
    ip6tables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
    ip6tables -A INPUT -i "$INET_IF" -p ipv6-icmp -j ACCEPT 2>/dev/null || true   # neighbour discovery
    ip6tables -A INPUT -i "$INET_IF" -p udp --dport 546 -j ACCEPT 2>/dev/null || true  # DHCPv6
    ip6tables -A INPUT -i "$INET_IF" -j DROP 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# http://router.lan -> the web admin, with no IP or port to type.
#
# Pi-hole answers ADMIN_HOST with ADMIN_VIP (TEST-NET-1 by default: reserved,
# never routed anywhere). Being off-subnet, a phone sends that request to its
# gateway — this Pi — where port 80 is DNATed to the admin on AP_IP:8088.
# Port 80 on the AP IP itself is taken by Pi-hole's own web UI, and giving
# wlan0 a second address would touch the AP bring-up path; this needs neither.
#
# Everything else aimed at the VIP is REJECTed, not dropped: a browser that
# first tries https:// (HTTPS-First / auto-upgrade) gets an instant reset and
# falls back to http:// instead of hanging until it times out. These go FIRST
# in FORWARD, ahead of open mode's blanket ACCEPT. Both match only on AP_IF,
# so the upstream side still cannot reach the admin.
# ---------------------------------------------------------------------------
admin_url() {
    iptables -t nat -A PREROUTING -i "$AP_IF" -d "$ADMIN_VIP" -p tcp --dport 80 \
        -j DNAT --to-destination "$AP_IP:8088"
    iptables -A FORWARD -i "$AP_IF" -d "$ADMIN_VIP" -p tcp -j REJECT --reject-with tcp-reset
    iptables -A FORWARD -i "$AP_IF" -d "$ADMIN_VIP" -j REJECT
}

# ---------------------------------------------------------------------------
# ENFORCE — the real whitelist. Default-DROP forwarding + destination allowlist.
# ---------------------------------------------------------------------------
enforce() {
    log "Applying ENFORCE mode (default-DROP allowlist)..."
    flush_all

    iptables -P INPUT ACCEPT      # keep the Pi reachable (SSH/DNS/DHCP/web admin)
    iptables -P OUTPUT ACCEPT
    iptables -P FORWARD DROP      # <<< client routed traffic is denied by default

    # IPv6 is an open bypass: the allowlist is IPv4-only, so deny all v6
    # forwarding outright (clients get IPv4 + Pi-hole DNS, which is enough).
    ip6tables -P FORWARD DROP 2>/dev/null || true

    input_rules
    admin_url

    # --- NAT: share the upstream connection ---
    iptables -t nat -A POSTROUTING -o "$INET_IF" -j MASQUERADE

    # --- Force ALL client DNS through Pi-hole (defeat hardcoded resolvers) ---
    # Any :53 query from the AP is redirected to Pi-hole on this host.
    iptables -t nat -A PREROUTING -i "$AP_IF" -p udp --dport 53 -j REDIRECT --to-ports 53
    iptables -t nat -A PREROUTING -i "$AP_IF" -p tcp --dport 53 -j REDIRECT --to-ports 53

    # --- FORWARD chain (evaluated top-to-bottom, policy DROP catches the rest) ---
    # Return traffic for connections the client already opened.
    iptables -A FORWARD -i "$INET_IF" -o "$AP_IF" -m state --state ESTABLISHED,RELATED -j ACCEPT

    # Block VPN transports and DNS-over-TLS BEFORE the allowlist, so they die
    # even if aimed at an allowlisted IP.
    iptables -A FORWARD -i "$AP_IF" -p esp -j DROP                                   # IPSec ESP (proto 50)
    iptables -A FORWARD -i "$AP_IF" -p gre -j DROP                                   # PPTP GRE (proto 47)
    iptables -A FORWARD -i "$AP_IF" -p udp -m multiport --dports "$VPN_UDP" -j DROP
    iptables -A FORWARD -i "$AP_IF" -p tcp -m multiport --dports "$VPN_TCP" -j DROP
    iptables -A FORWARD -i "$AP_IF" -p tcp --dport 853 -j DROP                       # DoT
    iptables -A FORWARD -i "$AP_IF" -p udp --dport 853 -j DROP                       # DoT/QUIC

    # Destination-IP allowlist: permit forwarding ONLY to IPs in the app_* ipsets.
    #
    # We count ENTRIES, not sets. An ipset that exists but is EMPTY installs an
    # ACCEPT rule that can never match, so every client packet falls through to
    # the DROP below — a total blackout that the old code reported as success
    # ("ENFORCE applied (2 allowlist set(s) active)") because it only counted
    # whether the sets existed. That is the state the boot race used to leave
    # behind, and the reason a second reboot was sometimes needed.
    local sets found=0 populated=0 n
    sets=$(ipset list -n 2>/dev/null | grep '^app_' || true)
    for s in $sets; do
        iptables -A FORWARD -i "$AP_IF" -o "$INET_IF" -m set --match-set "$s" dst -j ACCEPT
        found=$((found + 1))
        n=$(ipset -t list "$s" 2>/dev/null | awk -F': *' '/^Number of entries:/ {print $2; exit}')
        [ -n "$n" ] || n=0
        if [ "$n" -gt 0 ] 2>/dev/null; then
            populated=$((populated + 1))
        else
            log "WARNING: ipset $s exists but is EMPTY — traffic for it will be DROPped"
        fi
    done

    if [ "$found" -eq 0 ] || [ "$populated" -eq 0 ]; then
        # NOTE: we stay CLOSED on purpose. Falling open here would silently drop
        # the whitelist guarantee at exactly the moment nobody is watching. The
        # allowlist is repaired in place instead — by the boot retry loop in
        # rpi-router-setup.sh and by rpi-router-healthcheck.sh every 60s.
        log "WARNING: the allowlist is EMPTY ($found set(s), $populated populated)."
        log "         Clients will have NO internet until it refills."
        log "         Staying in ENFORCE (never auto-falls-open) — repairing via:"
        log "           sudo /usr/local/bin/update-app-whitelists.sh"
        log "         Check DNS/upstream: sudo /usr/local/sbin/rpi-router-healthcheck.sh status"
        log "         Deliberate rollback (removes the whitelist): $0 open"
    fi

    # Make the final deny explicit (visible counter; easy to add logging later).
    iptables -A FORWARD -i "$AP_IF" -o "$INET_IF" -j DROP

    echo "enforce" > "$MODE_FILE"
    iptables-save > "$SNAPSHOT" 2>/dev/null || true
    log "ENFORCE applied ($populated/$found allowlist set(s) populated)."
}

# ---------------------------------------------------------------------------
# OPEN — permissive rollback (the original working behavior).
# ---------------------------------------------------------------------------
open() {
    log "Applying OPEN mode (permissive rollback)..."
    flush_all

    iptables -P INPUT ACCEPT
    iptables -P OUTPUT ACCEPT
    iptables -P FORWARD ACCEPT
    ip6tables -P FORWARD ACCEPT 2>/dev/null || true

    input_rules
    admin_url
    iptables -t nat -A POSTROUTING -o "$INET_IF" -j MASQUERADE
    iptables -A FORWARD -i "$AP_IF" -o "$INET_IF" -j ACCEPT
    iptables -A FORWARD -i "$INET_IF" -o "$AP_IF" -m state --state ESTABLISHED,RELATED -j ACCEPT

    echo "open" > "$MODE_FILE"
    iptables-save > "$SNAPSHOT" 2>/dev/null || true
    log "OPEN applied. Filtering is now DNS-only (Pi-hole). Re-enable with: $0 enforce"
}

status() {
    local mode; mode=$(cat "$MODE_FILE" 2>/dev/null || echo "unknown")
    echo "Firewall mode: $mode"
    echo "--- FORWARD (with counters) ---"
    iptables -L FORWARD -v -n
    echo "--- allowlist ipsets (entry counts, not just existence) ---"
    local sets n; sets=$(ipset list -n 2>/dev/null | grep '^app_' || true)
    if [ -z "$sets" ]; then
        echo "(none) — clients have NO internet"
    else
        for s in $sets; do
            n=$(ipset -t list "$s" 2>/dev/null | awk -F': *' '/^Number of entries:/ {print $2; exit}')
            [ -n "$n" ] || n=0
            [ "$n" -gt 0 ] 2>/dev/null && echo "  $s: $n entries" \
                                       || echo "  $s: EMPTY — its traffic is being DROPped"
        done
    fi
}

case "${1:-apply}" in
    enforce) enforce ;;
    open)    open ;;
    status)  status ;;
    apply)
        mode=$(cat "$MODE_FILE" 2>/dev/null || echo "enforce")
        # NOT `[ "$mode" = open ] && open || enforce`: if open() ever returned
        # non-zero that would fall through and run enforce() straight after,
        # silently flipping the mode the operator just asked for.
        if [ "$mode" = "open" ]; then open; else enforce; fi
        ;;
    *) die "usage: $0 <enforce|open|apply|status>" ;;
esac
