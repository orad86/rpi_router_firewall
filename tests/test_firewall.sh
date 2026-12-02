#!/bin/bash
# Integration test for rpi-router-firewall.sh with mocked iptables/ipset.
# Verifies the ENFORCE ruleset actually denies-by-default and allowlists, and
# that OPEN rolls back — without needing root or a real netfilter stack.
#
# Run:  bash tests/test_firewall.sh
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
FW="$HERE/../scripts/rpi-router-firewall.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

MOCKBIN="$TMP/bin"; mkdir -p "$MOCKBIN"
export CALLS="$TMP/calls.log"
: > "$CALLS"

# --- mock commands ---------------------------------------------------------
make_mock() { printf '#!/bin/bash\n%s\n' "$2" > "$MOCKBIN/$1"; chmod +x "$MOCKBIN/$1"; }
make_mock iptables      'echo "iptables $*" >> "$CALLS"'
make_mock ip6tables     'echo "ip6tables $*" >> "$CALLS"'
make_mock iptables-save 'echo "iptables-save $*" >> "$CALLS"'
make_mock id            '[ "$1" = "-u" ] && echo 0 || /usr/bin/id "$@"'
# The ipset mock is driven by env vars so tests can simulate the state that
# caused the outage: a set that EXISTS but is EMPTY.
#   MOCK_SETS          - space-separated set names reported by `ipset list -n`
#   MOCK_COUNT_<set>   - entry count reported by `ipset -t list <set>`
#   MOCK_COUNT_DEFAULT - fallback count
make_mock ipset 'echo "ipset $*" >> "$CALLS"
if [ "${1:-} ${2:-}" = "list -n" ]; then
    for s in ${MOCK_SETS:-}; do echo "$s"; done
    exit 0
fi
if [ "${1:-}" = "-t" ] && [ "${2:-}" = "list" ]; then
    eval "c=\${MOCK_COUNT_${3:-}:-${MOCK_COUNT_DEFAULT:-5}}"
    echo "Name: ${3:-}"
    echo "Type: hash:ip"
    echo "Number of entries: $c"
    exit 0
fi
true'
export PATH="$MOCKBIN:$PATH"
export MOCK_SETS="app_whatsapp app_gmail"
export MOCK_COUNT_DEFAULT=5

# --- stub config + state ---------------------------------------------------
export RPI_ROUTER_CONF="$TMP/router.conf"
export RPI_ROUTER_MODE_FILE="$TMP/firewall.mode"
export RPI_ROUTER_SNAPSHOT="$TMP/snapshot"
cat > "$RPI_ROUTER_CONF" <<'EOF'
AP_IF="wlan0"
INET_IF="wlan1"
AP_IP="192.168.50.1"
EOF

fail=0
OUT="$TMP/out.log"
assert()     { if grep -qF -- "$2" "$CALLS"; then echo "  ok: $1"; else echo "  FAIL: $1 (missing: $2)"; fail=1; fi; }
assert_not() { if grep -qF -- "$2" "$CALLS"; then echo "  FAIL: $1 (unexpected: $2)"; fail=1; else echo "  ok: $1"; fi; }
# Assertions against the script's own log output (the operator-facing warnings).
assert_out()     { if grep -qF -- "$2" "$OUT"; then echo "  ok: $1"; else echo "  FAIL: $1 (missing from output: $2)"; fail=1; fi; }
assert_out_not() { if grep -qF -- "$2" "$OUT"; then echo "  FAIL: $1 (unexpected in output: $2)"; fail=1; else echo "  ok: $1"; fi; }

# ===== ENFORCE =====
echo "== enforce =="
: > "$CALLS"
bash "$FW" enforce >/dev/null 2>&1 || { echo "  FAIL: enforce exited non-zero"; fail=1; }
assert "FORWARD default policy is DROP"        "-P FORWARD DROP"
assert "IPv6 forwarding denied"                "ip6tables -P FORWARD DROP"
assert "NAT masquerade on upstream"            "-t nat -A POSTROUTING -o wlan1 -j MASQUERADE"
assert "DNS forced to Pi-hole (udp redirect)"  "-t nat -A PREROUTING -i wlan0 -p udp --dport 53 -j REDIRECT"
assert "DNS forced to Pi-hole (tcp redirect)"  "-t nat -A PREROUTING -i wlan0 -p tcp --dport 53 -j REDIRECT"
assert "IPSec ESP dropped"                     "-A FORWARD -i wlan0 -p esp -j DROP"
assert "PPTP GRE dropped"                      "-A FORWARD -i wlan0 -p gre -j DROP"
assert "WireGuard/IKE/OpenVPN UDP dropped"     "--dports 500,4500,1701,51820,1194 -j DROP"
assert "OpenVPN/PPTP TCP dropped"              "--dports 1723,1194 -j DROP"
assert "DoT (853/tcp) dropped"                 "-p tcp --dport 853 -j DROP"
assert "allowlist accepts app_whatsapp dst"    "--match-set app_whatsapp dst -j ACCEPT"
assert "allowlist accepts app_gmail dst"       "--match-set app_gmail dst -j ACCEPT"
assert "explicit final DROP from AP"           "-A FORWARD -i wlan0 -o wlan1 -j DROP"
assert "http://router.lan -> admin (DNAT)"     "-t nat -A PREROUTING -i wlan0 -d 192.0.2.1 -p tcp --dport 80 -j DNAT --to-destination 192.168.50.1:8088"
assert "https to the admin VIP reset fast"     "-A FORWARD -i wlan0 -d 192.0.2.1 -p tcp -j REJECT --reject-with tcp-reset"
assert "anything else to the VIP rejected"     "-A FORWARD -i wlan0 -d 192.0.2.1 -j REJECT"
assert_not "admin VIP never reachable upstream" "-i wlan1 -d 192.0.2.1"
# INPUT: what may talk to the Pi itself. Policy stays ACCEPT (never locks out an
# interface the script does not know); each radio ends in an explicit DROP.
assert     "INPUT policy stays ACCEPT (no lockout)"    "-P INPUT ACCEPT"
assert     "upstream: replies to the Pi accepted"      "-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT"
assert     "upstream: DHCP replies accepted"           "-A INPUT -i wlan1 -p udp --dport 68 -j ACCEPT"
assert     "upstream: everything else dropped"         "-A INPUT -i wlan1 -j DROP"
assert_not "upstream: SSH closed by default"           "-A INPUT -i wlan1 -p tcp --dport 22"
assert_not "upstream: mDNS closed by default"          "-A INPUT -i wlan1 -p udp --dport 5353"
assert     "hotspot: DNS + DHCP allowed"               "-A INPUT -i wlan0 -p udp -m multiport --dports 53,67 -j ACCEPT"
assert     "hotspot: Pi-hole UI + admin allowed"       "-A INPUT -i wlan0 -p tcp -m multiport --dports 53,80,8088 -j ACCEPT"
assert     "hotspot: SSH allowed by default"           "-A INPUT -i wlan0 -p tcp --dport 22 -j ACCEPT"
assert     "hotspot: everything else dropped"          "-A INPUT -i wlan0 -j DROP"
assert     "IPv6 upstream input dropped"               "ip6tables -A INPUT -i wlan1 -j DROP"
assert     "IPv6 neighbour discovery kept"             "ip6tables -A INPUT -i wlan1 -p ipv6-icmp -j ACCEPT"
# Order: the DROP for an interface must come after its allows.
a=$(grep -n -- "-A INPUT -i wlan1 -p udp --dport 68" "$CALLS" | head -1 | cut -d: -f1)
d=$(grep -n -- "-A INPUT -i wlan1 -j DROP" "$CALLS" | head -1 | cut -d: -f1)
if [ -n "$a" ] && [ -n "$d" ] && [ "$a" -lt "$d" ]; then echo "  ok: upstream allows precede its DROP"; else echo "  FAIL: INPUT order (allow=$a drop=$d)"; fail=1; fi
[ "$(cat "$RPI_ROUTER_MODE_FILE")" = "enforce" ] && echo "  ok: mode file = enforce" || { echo "  FAIL: mode file"; fail=1; }

# ===== OPEN =====
echo "== open =="
: > "$CALLS"
bash "$FW" open >/dev/null 2>&1 || { echo "  FAIL: open exited non-zero"; fail=1; }
assert "FORWARD policy ACCEPT"                 "-P FORWARD ACCEPT"
assert "open forward wlan0->wlan1"             "-A FORWARD -i wlan0 -o wlan1 -j ACCEPT"
assert_not "no default DROP in open mode"      "-P FORWARD DROP"
assert "open: http://router.lan still works"   "-d 192.0.2.1 -p tcp --dport 80 -j DNAT --to-destination 192.168.50.1:8088"
# Order matters in open mode: the VIP REJECT must precede the blanket ACCEPT,
# or the request is forwarded upstream and an https attempt hangs.
rej=$(grep -n -- "-d 192.0.2.1 -p tcp -j REJECT" "$CALLS" | head -1 | cut -d: -f1)
acc=$(grep -n -- "-A FORWARD -i wlan0 -o wlan1 -j ACCEPT" "$CALLS" | head -1 | cut -d: -f1)
if [ -n "$rej" ] && [ -n "$acc" ] && [ "$rej" -lt "$acc" ]; then
    echo "  ok: VIP REJECT precedes the open-mode ACCEPT"
else
    echo "  FAIL: VIP REJECT must come before the open-mode ACCEPT (rej=$rej acc=$acc)"; fail=1
fi
[ "$(cat "$RPI_ROUTER_MODE_FILE")" = "open" ] && echo "  ok: mode file = open" || { echo "  FAIL: mode file"; fail=1; }

assert "open mode filters INPUT too"            "-A INPUT -i wlan1 -j DROP"
assert "open mode keeps the admin reachable"   "-A INPUT -i wlan0 -p tcp -m multiport --dports 53,80,8088 -j ACCEPT"

# ===== SSH switches =====
echo "== SSH_FROM_UPSTREAM / ADMIN_SSH_FROM_AP =="
printf 'SSH_FROM_UPSTREAM="1"\nADMIN_SSH_FROM_AP="0"\n' >> "$RPI_ROUTER_CONF"; : > "$CALLS"
bash "$FW" enforce >/dev/null 2>&1
assert     "upstream SSH opens on request"        "-A INPUT -i wlan1 -p tcp --dport 22 -j ACCEPT"
assert     "upstream mDNS opens with it"          "-A INPUT -i wlan1 -p udp --dport 5353 -j ACCEPT"
assert_not "hotspot SSH can be closed"            "-A INPUT -i wlan0 -p tcp --dport 22"
sed -i.bak -e '/^SSH_FROM_UPSTREAM=/d' -e '/^ADMIN_SSH_FROM_AP=/d' "$RPI_ROUTER_CONF"

# ===== the admin VIP is configurable =====
echo "== ADMIN_VIP override =="
echo 'ADMIN_VIP="198.51.100.7"' >> "$RPI_ROUTER_CONF"; : > "$CALLS"
bash "$FW" enforce >/dev/null 2>&1
assert "DNAT follows ADMIN_VIP"                "-d 198.51.100.7 -p tcp --dport 80 -j DNAT --to-destination 192.168.50.1:8088"
sed -i.bak '/^ADMIN_VIP=/d' "$RPI_ROUTER_CONF"

# ===== APPLY dispatches on mode file =====
echo "== apply (reads mode file) =="
echo enforce > "$RPI_ROUTER_MODE_FILE"; : > "$CALLS"
bash "$FW" apply >/dev/null 2>&1
assert "apply+enforce -> default DROP"          "-P FORWARD DROP"
echo open > "$RPI_ROUTER_MODE_FILE"; : > "$CALLS"
bash "$FW" apply >/dev/null 2>&1
assert "apply+open -> policy ACCEPT"            "-P FORWARD ACCEPT"

# ===== REGRESSION: an EXISTING but EMPTY ipset is a total blackout ==========
# This is the bug behind the reported outage. The old code counted sets that
# EXIST, so two empty sets were reported as "2 allowlist set(s) active" while
# FORWARD policy DROP silently discarded 100% of client traffic. It must now be
# detected, reported — and must still NOT fall open.
echo "== empty-allowlist detection (regression) =="

echo "-- all sets populated --"
: > "$CALLS"; export MOCK_SETS="app_whatsapp app_gmail" MOCK_COUNT_DEFAULT=5
bash "$FW" enforce > "$OUT" 2>&1
assert_out     "reports populated counts"          "2/2 allowlist set(s) populated"
assert_out_not "no spurious empty warning"         "is EMPTY"

echo "-- one set empty --"
: > "$CALLS"; export MOCK_SETS="app_whatsapp app_gmail" MOCK_COUNT_DEFAULT=5 MOCK_COUNT_app_gmail=0
bash "$FW" enforce > "$OUT" 2>&1
assert_out "warns about the empty set by name"     "ipset app_gmail exists but is EMPTY"
assert_out "reports 1 of 2 populated"              "1/2 allowlist set(s) populated"
assert     "still installs the ACCEPT rule"        "--match-set app_gmail dst -j ACCEPT"
assert     "STILL default-DROP (no fail-open)"     "-P FORWARD DROP"
unset MOCK_COUNT_app_gmail

echo "-- every set empty (the outage state) --"
: > "$CALLS"; export MOCK_SETS="app_whatsapp app_gmail" MOCK_COUNT_DEFAULT=0
bash "$FW" enforce > "$OUT" 2>&1
assert_out "warns the whole allowlist is empty"    "the allowlist is EMPTY"
assert_out "says clients have no internet"         "Clients will have NO internet"
assert_out "states it stays closed"                "Staying in ENFORCE (never auto-falls-open)"
assert     "STILL default-DROP (no fail-open)"     "-P FORWARD DROP"
assert_not "did NOT switch to permissive forward"  "-P FORWARD ACCEPT"
assert     "final explicit DROP still present"     "-A FORWARD -i wlan0 -o wlan1 -j DROP"
[ "$(cat "$RPI_ROUTER_MODE_FILE")" = "enforce" ] \
    && echo "  ok: mode file still 'enforce'" \
    || { echo "  FAIL: mode file changed on empty allowlist"; fail=1; }

echo "-- no sets exist at all --"
: > "$CALLS"; export MOCK_SETS="" MOCK_COUNT_DEFAULT=0
bash "$FW" enforce > "$OUT" 2>&1
assert_out "warns the allowlist is empty"          "the allowlist is EMPTY"
assert     "STILL default-DROP (no fail-open)"     "-P FORWARD DROP"

# Restore defaults for any later cases.
export MOCK_SETS="app_whatsapp app_gmail" MOCK_COUNT_DEFAULT=5

# ===== status reports entry counts, not mere existence =====================
echo "== status =="
bash "$FW" status > "$OUT" 2>&1
assert_out "status shows entry counts"             "app_whatsapp: 5 entries"
export MOCK_COUNT_DEFAULT=0
bash "$FW" status > "$OUT" 2>&1
assert_out "status flags an empty set"             "app_whatsapp: EMPTY"
export MOCK_COUNT_DEFAULT=5

echo
if [ "$fail" -eq 0 ]; then echo "ALL FIREWALL TESTS PASSED"; else echo "FIREWALL TESTS FAILED"; fi
exit "$fail"
