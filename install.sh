#!/bin/bash
# ============================================================================
# install.sh — one-time, idempotent installer/migrator for the Pi Zero router
# ----------------------------------------------------------------------------
# Run on the Pi:  sudo ./install.sh   (then: sudo reboot)
#
# It is safe to re-run. It:
#   1. installs required packages
#   2. deploys the scripts / web admin / systemd units / whitelist lists
#   3. creates the single-source-of-truth config, migrating any live on-device
#      Wi-Fi credentials into it (so real users keep working)
#   4. KILLS THE GHOST NETWORK: masks the packaged hostapd/dnsmasq, removes the
#      stale open /etc/hostapd/hostapd.conf, and drops the 30s @reboot cron
#   5. cleans up the accumulated boot cruft (broken ap_filter.service, the
#      rc.local iptables restore, NM fighting wlan1, a legacy dhcpcd running
#      on both radios)
#   6. enables rpi-router.service + rpi-router-web.service for boot
#
# Nothing here is destructive without first making a timestamped backup under
# /etc/rpi-router/backups/.
# ============================================================================

set -uo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
ETC=/etc/rpi-router
BACKUP="$ETC/backups/$(date +%Y%m%d-%H%M%S 2>/dev/null || echo manual)"
CONF="$ETC/router.conf"
WEBCONF="$ETC/webadmin.conf"

log()  { echo -e "[install] $*"; }
warn() { echo -e "[install] WARN: $*" >&2; }
die()  { echo -e "[install] FATAL: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root: sudo ./install.sh"
mkdir -p "$ETC" "$BACKUP" /etc/app-whitelists /opt/rpi-router
chmod 700 "$ETC"   # holds the Wi-Fi passwords and the admin hash

backup() { [ -e "$1" ] && cp -a "$1" "$BACKUP/" 2>/dev/null && log "backed up $1"; return 0; }

# --- 1. Packages ------------------------------------------------------------
if [ "${SKIP_APT:-0}" != "1" ]; then
    log "Installing packages (set SKIP_APT=1 to skip)..."
    apt-get update -qq || warn "apt-get update failed (continuing)"
    # bind9-dnsutils provides `dig` on trixie; iptables + ipset for the firewall;
    # hostapd for the AP. Pi-hole (FTL) is assumed already installed.
    # iw + rfkill: needed to disable dongle power-save and unblock the radios.
    # wpasupplicant: provides wpa_supplicant AND wpa_cli (the healthcheck uses
    # wpa_cli to tell "associated" from "merely carrier-up").
    # isc-dhcp-client: the only one of the three DHCP clients that reliably
    # leaves a RENEWING daemon behind (see run_dhcp in the healthcheck).
    apt-get install -y -qq hostapd dnsmasq ipset iptables bind9-dnsutils \
        iptables-persistent isc-dhcp-client wpasupplicant iw rfkill 2>/dev/null \
        || warn "some packages failed to install — verify manually"
fi

# --- 2. Deploy code ---------------------------------------------------------
log "Deploying scripts, web admin, whitelist lists, systemd units..."
install -m 0755 "$SRC/scripts/rpi-router-setup.sh"       /usr/local/sbin/rpi-router-setup.sh
install -m 0755 "$SRC/scripts/rpi-router-firewall.sh"    /usr/local/sbin/rpi-router-firewall.sh
install -m 0755 "$SRC/scripts/rpi-router-healthcheck.sh" /usr/local/sbin/rpi-router-healthcheck.sh
install -m 0755 "$SRC/scripts/update-app-whitelists.sh"  /usr/local/bin/update-app-whitelists.sh
install -m 0755 "$SRC/webadmin/webadmin.py"              /opt/rpi-router/webadmin.py
install -m 0644 "$SRC/VERSION"                           /opt/rpi-router/VERSION   # shown on the admin Status page

for f in "$SRC"/config/app-whitelists/*.list; do
    [ -e "$f" ] && install -m 0644 "$f" "/etc/app-whitelists/$(basename "$f")"
done

install -m 0644 "$SRC/systemd/rpi-router.service"             /etc/systemd/system/rpi-router.service
install -m 0644 "$SRC/systemd/rpi-router-web.service"         /etc/systemd/system/rpi-router-web.service
install -m 0644 "$SRC/systemd/rpi-router-healthcheck.service" /etc/systemd/system/rpi-router-healthcheck.service
install -m 0644 "$SRC/systemd/rpi-router-healthcheck.timer"   /etc/systemd/system/rpi-router-healthcheck.timer

# --- 3. Config (SSOT) with credential migration -----------------------------
if [ ! -f "$CONF" ]; then
    log "Creating $CONF (migrating any live credentials)..."
    # Pull current values off the device so we don't disrupt real users.
    mig_ap_ssid=$(grep -oP '^\s*ssid=\K.*'            /etc/hostapd/hostapd-wlan0.conf 2>/dev/null | head -1)
    mig_ap_pass=$(grep -oP '^\s*wpa_passphrase=\K.*'  /etc/hostapd/hostapd-wlan0.conf 2>/dev/null | head -1)
    mig_up_ssid=$(grep -oP '^\s*ssid="\K[^"]*'        /etc/wpa_supplicant/wpa_supplicant-wlan1.conf 2>/dev/null | head -1)
    mig_up_pass=$(grep -oP '^\s*psk="\K[^"]*'         /etc/wpa_supplicant/wpa_supplicant-wlan1.conf 2>/dev/null | head -1)

    # Start from the tracked template, then substitute migrated values (python
    # avoids sed-escaping pitfalls with special chars in passwords).
    cp "$SRC/config/router.conf.example" "$CONF"
    AP_SSID_V="$mig_ap_ssid" AP_PASS_V="$mig_ap_pass" \
    UP_SSID_V="$mig_up_ssid" UP_PASS_V="$mig_up_pass" \
    python3 - "$CONF" <<'PY'
import os, sys
path = sys.argv[1]
subs = {
    "AP_SSID":      os.environ.get("AP_SSID_V", ""),
    "AP_PASS":      os.environ.get("AP_PASS_V", ""),
    "HOTSPOT_SSID": os.environ.get("UP_SSID_V", ""),
    "HOTSPOT_PASS": os.environ.get("UP_PASS_V", ""),
}
out = []
for line in open(path):
    s = line.lstrip()
    key = s.split("=", 1)[0].strip() if ("=" in s and not s.startswith("#")) else None
    if key in subs and subs[key]:
        indent = line[: len(line) - len(s)]
        out.append(f'{indent}{key}="{subs[key]}"\n')
    else:
        out.append(line)
open(path, "w").writelines(out)
PY
    chmod 600 "$CONF"
    log "  -> $CONF created. Review it; placeholders remain for anything not migrated."
else
    log "$CONF already exists — leaving credentials untouched."
fi

# Load config for interface names used below.
# shellcheck disable=SC1090
. "$CONF"
: "${AP_IF:=wlan0}" "${INET_IF:=wlan1}" "${AP_IP:=192.168.50.1}"
# These three are substituted into unit files with sed and into iptables rules,
# so refuse anything that is not a plausible interface name / IPv4 address.
iface_re='^[A-Za-z0-9_.-]{1,15}$'
ipv4_re='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
[[ $AP_IF =~ $iface_re && $INET_IF =~ $iface_re ]] || die "AP_IF/INET_IF in $CONF are not valid interface names"
[[ $AP_IP =~ $ipv4_re ]] || die "AP_IP in $CONF is not an IPv4 address"

# --- 2b. Supervised radio units (templated on the configured interfaces) -----
# These replace the old `hostapd -B` / `wpa_supplicant -B` calls. Unsupervised
# daemons were the core of the reported outage: when wpa_supplicant died there
# was nothing to restart it, so the AP kept broadcasting while the upstream link
# stayed down permanently. Restart=always makes that self-healing.
#
# The unit files ship with __AP_IF__/__INET_IF__/__AP_IP__ placeholders so the
# interface names and the AP address keep coming from router.conf (the SSOT)
# rather than being hardcoded.
log "Deploying supervised radio units for AP=$AP_IF upstream=$INET_IF..."
# systemd requires ABSOLUTE paths in ExecStart, and these binaries move between
# /sbin and /usr/sbin across releases — so resolve them here instead of guessing.
HOSTAPD_BIN=$(command -v hostapd 2>/dev/null || echo /usr/sbin/hostapd)
WPA_BIN=$(command -v wpa_supplicant 2>/dev/null || echo /usr/sbin/wpa_supplicant)
[ -x "$HOSTAPD_BIN" ] || warn "hostapd binary not found at $HOSTAPD_BIN — the AP will not start"
[ -x "$WPA_BIN" ]     || warn "wpa_supplicant not found at $WPA_BIN — the upstream will not connect"
for u in rpi-router-hostapd rpi-router-wpa; do
    sed -e "s/__AP_IF__/$AP_IF/g" \
        -e "s/__INET_IF__/$INET_IF/g" \
        -e "s|__AP_IP__|$AP_IP|g" \
        -e "s|__HOSTAPD_BIN__|$HOSTAPD_BIN|g" \
        -e "s|__WPA_BIN__|$WPA_BIN|g" \
        "$SRC/systemd/$u.service" > "/etc/systemd/system/$u.service" \
        || warn "could not install $u.service"
    chmod 0644 "/etc/systemd/system/$u.service" 2>/dev/null || true
done

# --- 4. Admin password ------------------------------------------------------
gen_hash() {  # $1 = plaintext -> stdout "sha256$iters$salt$hash"
    python3 - "$1" <<'PY'
import hashlib, os, sys
pw = sys.argv[1].encode(); salt = os.urandom(16); it = 200000
print(f"sha256${it}${salt.hex()}${hashlib.pbkdf2_hmac('sha256', pw, salt, it).hex()}")
PY
}
if [ ! -f "$WEBCONF" ]; then
    if [ -n "${ADMIN_PASSWORD:-}" ]; then
        pw="$ADMIN_PASSWORD"
    elif [ -t 0 ]; then
        read -rsp "Set web admin password for user 'admin': " pw; echo
    else
        pw=$(python3 -c "import secrets;print(secrets.token_urlsafe(12))")
        # Printed once, here, because there is no other way to tell you. It is
        # stored only as a salted hash. Change it by re-running with a new one.
        log "No TTY/ADMIN_PASSWORD — generated a random admin password:"
        log "    admin / $pw"
    fi
    { echo "ADMIN_USER=admin"; echo "ADMIN_PBKDF2=$(gen_hash "$pw")"; } > "$WEBCONF"
    chmod 600 "$WEBCONF"
    log "Web admin credentials written to $WEBCONF"
else
    log "$WEBCONF exists — keeping current admin password."
fi

# --- 5. KILL THE GHOST + boot-cruft cleanup ---------------------------------
# ============================================================================
# Migrating older installs. Everything from here to the services section is
# idempotent and only acts on leftovers of earlier layouts (a stock hostapd
# config, dhcpcd, hand-written dnsmasq files, an @reboot cron line). A fresh
# Raspberry Pi OS install passes through it without changes.
# ============================================================================
log "Removing the ghost network + legacy boot cruft..."

# (a) The packaged hostapd/dnsmasq must never auto-start (the open "ghost" SSID).
systemctl disable --now hostapd dnsmasq 2>/dev/null || true
systemctl mask hostapd dnsmasq 2>/dev/null || true
# Remove the stale default config the ghost came from.
backup /etc/hostapd/hostapd.conf
rm -f /etc/hostapd/hostapd.conf

# (a2) dhcpcd must not run. NetworkManager is the network stack on trixie, the
#      watchdog owns the upstream lease (dhclient), and the AP address is set by
#      the hotspot unit and the setup script. But Raspberry Pi OS leaves the
#      dhcpcd service ENABLED, and an older /etc/dhcpcd.conf still carries a
#      static `interface wlan0` block from the legacy design. Found on the
#      deployed device: dhcpcd ran on BOTH radios, added IPv4LL and IPv6 default
#      routes on wlan1, tore routes down on every carrier blip, raced dhclient
#      for the same upstream lease and segfaulted when it lost.
#      The binary stays installed: run_dhcp() in the healthcheck still falls
#      back to it on a box without dhclient.
#      Only disabled + masked HERE. Stopping a running dhcpcd can drop the
#      upstream address (and an SSH session riding on it), so that happens in
#      section 8 with the other network-disruptive step.
dhcpcd_unit=$(systemctl list-unit-files dhcpcd.service --no-legend 2>/dev/null || true)
if [ -n "$dhcpcd_unit" ]; then
    backup /etc/dhcpcd.conf
    systemctl disable dhcpcd 2>/dev/null || true
    systemctl mask dhcpcd 2>/dev/null || true
    log "  disabled + masked dhcpcd (it fought the watchdog's DHCP client)"
fi

# (b) Drop the "@reboot sleep 30 && setup_ap_pihole.sh" line (replaced by the unit).
# Captured, not `| grep -q`: under `set -o pipefail` grep -q exits on match and
# SIGPIPEs the writer, so a match can report as a failure.
pi_crontab=$(crontab -u pi -l 2>/dev/null || true)
if [ -n "$pi_crontab" ]; then
    backup <(crontab -u pi -l 2>/dev/null) 2>/dev/null || true
    crontab -u pi -l 2>/dev/null | grep -vE 'setup_ap(_pihole)?\.sh' | crontab -u pi - || true
    log "  cleaned pi crontab"
fi

# (b2) Legacy /etc/dnsmasq.d/ap.conf from older, superseded setups.
#      It duplicates the dhcp-range Pi-hole already serves (02-pihole-dhcp.conf)
#      AND carries `port=0`, which disables the DNS server outright. It is inert
#      only while Pi-hole has misc.etc_dnsmasq_d=false; the moment that is
#      enabled (which section 6b wants to do, for resolve-time ipsets) it would
#      take DNS down for every hotspot client. Retire it.
if [ -f /etc/dnsmasq.d/ap.conf ]; then
    if grep -qE '^\s*(port\s*=\s*0|dhcp-range)' /etc/dnsmasq.d/ap.conf 2>/dev/null; then
        backup /etc/dnsmasq.d/ap.conf
        rm -f /etc/dnsmasq.d/ap.conf
        log "  removed legacy /etc/dnsmasq.d/ap.conf (port=0 + duplicate dhcp-range)"
        log "    a copy is in $BACKUP/"
    fi
fi

# (b3) Legacy /etc/dnsmasq.d/02-pihole-dhcp.conf duplicating Pi-hole's own DHCP.
#      Pi-hole v6 serves DHCP natively from pihole.toml ([dhcp] active = true)
#      and generates its own dhcp-range into /etc/pihole/dnsmasq.conf. This file
#      is a leftover that says the same thing again. While etc_dnsmasq_d is off
#      it is inert — but it is precisely what blocks us from turning that on, and
#      turning it on is what makes the allowlist track CDN hostnames instead of a
#      fixed list (WhatsApp media/calls use per-edge names like
#      media-sof1-1.cdn.whatsapp.net that no static list can enumerate).
#
#      Only retire it when Pi-hole really is serving DHCP itself, so we can never
#      remove the thing that hands out client addresses.
if [ -f /etc/dnsmasq.d/02-pihole-dhcp.conf ] && [ -f /etc/pihole/pihole.toml ]; then
    dhcp_native=$(awk '/^\[dhcp\]/{d=1} d && /^[[:space:]]*active[[:space:]]*=[[:space:]]*true/{print "yes"; exit}' \
                      /etc/pihole/pihole.toml 2>/dev/null || true)
    if [ "$dhcp_native" = "yes" ]; then
        backup /etc/dnsmasq.d/02-pihole-dhcp.conf
        rm -f /etc/dnsmasq.d/02-pihole-dhcp.conf
        log "  removed legacy /etc/dnsmasq.d/02-pihole-dhcp.conf (Pi-hole serves DHCP natively)"
        log "    a copy is in $BACKUP/"
    else
        warn "/etc/dnsmasq.d/02-pihole-dhcp.conf exists but Pi-hole's [dhcp] is not active."
        warn "  Leaving it alone — it may be what is actually serving client DHCP."
    fi
fi

# (c) Broken/legacy systemd units.
for u in ap_filter.service setup_ap.service; do
    systemctl disable --now "$u" 2>/dev/null || true
    [ -f "/etc/systemd/system/$u" ] && { backup "/etc/systemd/system/$u"; rm -f "/etc/systemd/system/$u"; }
done

# (d) Neutralize the rc.local iptables-restore (netfilter-persistent + our
#     firewall own the rules now).
if [ -f /etc/rc.local ] && grep -q 'iptables-restore' /etc/rc.local; then
    backup /etc/rc.local
    sed -i 's|^\(\s*\)\(iptables-restore.*\)|\1# disabled by rpi-router install: \2|' /etc/rc.local
    log "  neutralized rc.local iptables-restore"
fi

# (e) Write the NetworkManager "unmanaged" config for BOTH radios. We only
#     WRITE it here; the `systemctl reload NetworkManager` that applies it is
#     deferred to the very end (it can briefly drop wlan1, and we must not risk
#     interrupting the install before services are enabled).
NMCONF=/etc/NetworkManager/conf.d/99-rpi-router-unmanaged.conf
backup /etc/NetworkManager/conf.d/unmanage-wlan0.conf
rm -f /etc/NetworkManager/conf.d/unmanage-wlan0.conf     # superseded to avoid dup keys
cat > "$NMCONF" <<EOF
[keyfile]
unmanaged-devices=interface-name:${AP_IF};interface-name:${INET_IF}
EOF

# (f) Persist IP forwarding.
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-rpi-router.conf
sysctl -wq net.ipv4.ip_forward=1 2>/dev/null || true

# --- 6. Whitelist refresh cron ---------------------------------------------
cat > /etc/cron.d/rpi-router-whitelists <<'EOF'
# Refresh the destination-IP allowlist every 15 minutes (CDN IPs rotate).
# NOTE: this is only a periodic top-up. The authoritative, gap-free population
# path is the resolve-time ipset= directive installed below, which adds the
# exact IP a client was just told to use.
*/15 * * * * root /usr/local/bin/update-app-whitelists.sh >/dev/null 2>&1
EOF
chmod 0644 /etc/cron.d/rpi-router-whitelists

# --- 6b. Resolve-time ipset population (dnsmasq/FTL `ipset=`) ---------------
# The scripts have always CLAIMED this existed ("dnsmasq/FTL keeps them fresh at
# resolve time") but it was never actually implemented — the allowlist was only
# ever a 15-minute dig poll. WhatsApp/Meta and Google hand out different A
# records per query with short TTLs, so the IP a client is told to connect to is
# routinely one the poll never saw, producing drifting, apparently-random
# breakage. This directive closes that gap: FTL adds every IP it answers with to
# the matching app_* set at the moment it answers.
DNSMASQ_D=/etc/dnsmasq.d
IPSET_SNIPPET="$DNSMASQ_D/05-rpi-router-ipsets.conf"
if [ -d "$DNSMASQ_D" ]; then
    backup "$IPSET_SNIPPET"
    {
        echo "# Generated by rpi-router install.sh — do not edit by hand."
        echo "# Adds every resolved IP for these domains to the matching app_* ipset,"
        echo "# so the firewall allowlist can never drift behind CDN IP rotation."
        for f in "$SRC"/config/app-whitelists/*.list; do
            [ -e "$f" ] || continue
            app=$(basename "$f" .list)
            # dnsmasq syntax: ipset=/domain1/domain2/.../setname
            # NOTE `tr -d '[:blank:]'` (space+tab), NOT '[:space:]' — the latter
            # also deletes NEWLINES, collapsing every domain into one giant bogus
            # name like "gmail.commail.google.comgoogle.com". That silently
            # disables resolve-time population, and once the mashed-together name
            # exceeds ~253 bytes dnsmasq rejects the line and pihole-FTL refuses
            # to start at all — taking DNS and client DHCP down with it.
            domains=$(grep -vE '^\s*(#|$)' "$f" | tr -d '[:blank:]' | paste -sd'/' -)
            [ -n "$domains" ] && echo "ipset=/${domains}/app_${app}"
        done
    } > "$IPSET_SNIPPET"
    chmod 0644 "$IPSET_SNIPPET"
    log "  wrote $IPSET_SNIPPET"

    # The admin's friendly name: Pi-hole answers ADMIN_HOST with ADMIN_VIP, and
    # rpi-router-firewall.sh sends port 80 on that address to the admin (see
    # admin_url there). host-record is A-only, so AAAA gets an empty answer, not
    # a forward upstream. Validated: the value lands in a dnsmasq config file,
    # and one bad line there stops pihole-FTL starting (DNS + client DHCP down).
    ADMIN_SNIPPET="$DNSMASQ_D/06-rpi-router-admin.conf"
    ADMIN_HOST="${ADMIN_HOST:-router.lan}"
    ADMIN_VIP="${ADMIN_VIP:-192.0.2.1}"
    # [[ =~ ]], not `printf | grep -q`: under pipefail an early-exiting grep can
    # SIGPIPE the printf and turn a match into a failure.
    admin_host_re='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$'
    admin_vip_re='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
    if [[ $ADMIN_HOST =~ $admin_host_re ]] && [[ $ADMIN_VIP =~ $admin_vip_re ]]; then
        backup "$ADMIN_SNIPPET"
        {
            echo "# Generated by rpi-router install.sh — do not edit by hand."
            echo "# http://$ADMIN_HOST opens the web admin (see rpi-router-firewall.sh admin_url)."
            echo "host-record=$ADMIN_HOST,$ADMIN_VIP"
        } > "$ADMIN_SNIPPET"
        chmod 0644 "$ADMIN_SNIPPET"
        log "  wrote $ADMIN_SNIPPET (http://$ADMIN_HOST -> web admin)"

        # The record alone is not enough: this Pi-hole denies EVERY name by
        # regex (`.*`) and allows only the apps, and FTL decides blocking
        # before dnsmasq answers from local records — so without an exact
        # allow entry the name resolves to 0.0.0.0. Written to gravity.db
        # directly because the v6 `pihole allow` CLI needs the web API, which
        # is not reachable on this box. Upsert, so a disabled entry is
        # re-enabled; `tr_domainlist_add` puts it in the default group.
        # `pihole reloadlists` only signals FTL: no restart, no DHCP drop.
        GRAVITY_DB=/etc/pihole/gravity.db
        if command -v pihole-FTL >/dev/null 2>&1 && [ -f "$GRAVITY_DB" ]; then
            if pihole-FTL sqlite3 "$GRAVITY_DB" \
                "INSERT INTO domainlist (type, domain, comment) VALUES (0, '$ADMIN_HOST', 'web admin address - rpi-router')
                 ON CONFLICT(domain, type) DO UPDATE SET enabled = 1;" >/dev/null 2>&1; then
                log "  allowed $ADMIN_HOST in Pi-hole (exact allow)"
                pihole reloadlists >/dev/null 2>&1 || warn "pihole reloadlists failed — the allow entry applies on the next FTL restart"
            else
                warn "could not add $ADMIN_HOST to Pi-hole's allowlist — it may resolve to 0.0.0.0."
                warn "  Add it as an exact allow in the Pi-hole admin, or use http://$AP_IP:8088."
            fi
        fi
    else
        warn "ADMIN_HOST='$ADMIN_HOST' / ADMIN_VIP='$ADMIN_VIP' is not a valid name/IPv4 —"
        warn "  not writing $ADMIN_SNIPPET. The admin stays at http://$AP_IP:8088."
    fi

    # Pi-hole v6 ignores /etc/dnsmasq.d unless misc.etc_dnsmasq_d is switched on.
    #
    # DANGER: switching it on makes FTL read EVERY file in that directory. A
    # leftover from an older setup can therefore take DNS down for
    # the whole hotspot the moment we flip this. The one that actually bit us:
    #   /etc/dnsmasq.d/ap.conf containing `port=0`  -> disables the DNS server.
    # So scan for directives that would break FTL and refuse to enable if any
    # are present. A missing resolve-time optimisation is a small loss; killing
    # DNS and client DHCP is a total outage.
    # Anything here that FTL would also get from pihole.toml is a conflict: a
    # duplicate dhcp-range or interface= can stop FTL starting outright, and on
    # this box FTL serves DNS *and* client DHCP, so that is a total outage.
    conflicts=""
    for f in "$DNSMASQ_D"/*.conf; do
        [ -e "$f" ] || continue
        [ "$f" = "$IPSET_SNIPPET" ] && continue
        grep -qE '^\s*port\s*=\s*0'   "$f" 2>/dev/null && conflicts="$conflicts $(basename "$f")[port=0-disables-DNS]"
        grep -qE '^\s*bind-interfaces' "$f" 2>/dev/null && conflicts="$conflicts $(basename "$f")[bind-interfaces]"
        grep -qE '^\s*dhcp-range'      "$f" 2>/dev/null && conflicts="$conflicts $(basename "$f")[duplicate-dhcp-range]"
        grep -qE '^\s*interface\s*='   "$f" 2>/dev/null && conflicts="$conflicts $(basename "$f")[interface=]"
    done

    if [ -n "$conflicts" ]; then
        warn "NOT enabling misc.etc_dnsmasq_d — conflicting files in $DNSMASQ_D:"
        for c in $conflicts; do warn "    $c"; done
        warn "  Enabling it with these present would break Pi-hole DNS/DHCP."
        warn "  Remove or fix them, then run: sudo pihole-FTL --config misc.etc_dnsmasq_d true"
        warn "  Until then the allowlist is filled by the 15-min cron poll only"
        warn "  (still functional, just blind to per-query CDN IP rotation)."
    elif command -v pihole-FTL >/dev/null 2>&1; then
        if pihole-FTL --config misc.etc_dnsmasq_d true >/dev/null 2>&1; then
            log "  enabled Pi-hole misc.etc_dnsmasq_d (reads /etc/dnsmasq.d)"
        else
            warn "could not enable misc.etc_dnsmasq_d automatically."
            warn "  If this is Pi-hole v6, run: sudo pihole-FTL --config misc.etc_dnsmasq_d true"
            warn "  Without it, $IPSET_SNIPPET is ignored and the allowlist"
            warn "  falls back to the 15-minute cron poll only (still functional)."
        fi
    fi
else
    warn "$DNSMASQ_D does not exist — skipping resolve-time ipset population."
    warn "  The 15-minute cron poll remains the only allowlist source."
fi

# --- 6c. Persistent journal -------------------------------------------------
# The web admin's Wi-Fi log reads hostapd's events out of the journal. By
# default Raspberry Pi OS keeps the journal in a tmpfs, so every reboot erases
# the record — and "it disconnected last night" is exactly the report that
# arrives the next morning.
#
# The size cap is what makes this safe on an SD card: journald rotates within
# the budget instead of growing without bound. hostapd's own volume is tiny
# (a few lines per client event).
#
# The FILE size matters more than the total. journald grows each file in 8 MiB
# steps up to SystemMaxFileSize, and a power cut strands the active file (it is
# renamed *.journal~ at the next boot) with all of that space still allocated.
# Users fix this router by pulling the plug, so with 8M files every power cycle
# burned 8 MB of the 64 MB budget whatever it held: the deployed device kept one
# day of history, and the record of four hostapd crashes was gone before anyone
# looked. 2M files cost 2 MB per power cut, and 192M keeps weeks at this volume.
log "Making the systemd journal persistent (192M cap, 2M files) for the Wi-Fi event log..."
mkdir -p /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/rpi-router.conf <<'EOF'
# Installed by rpi-router install.sh — keeps the hostapd Wi-Fi event log across
# reboots for the web admin's /events page. The cap bounds SD-card wear.
# Small files on purpose: every power cut strands one file's allocation.
[Journal]
Storage=persistent
SystemMaxUse=192M
SystemMaxFileSize=2M
Compress=yes
EOF
mkdir -p /var/log/journal
systemd-tmpfiles --create --prefix /var/log/journal >/dev/null 2>&1 || true
if systemctl restart systemd-journald >/dev/null 2>&1; then
    journalctl --flush >/dev/null 2>&1 || true
    log "  journal storage: $(journalctl --disk-usage 2>/dev/null || echo unknown)"
else
    warn "could not restart systemd-journald — the Wi-Fi log will reset on reboot"
fi

# --- 6d. Log WHY the AP radio drops a client --------------------------------
# On the Pi Zero W the onboard radio (brcmfmac) is a FullMAC chip: its firmware
# handles association and disassociation, and hostapd is only told "this station
# is gone" — with no reason code. So hostapd's log cannot tell a phone that left
# by itself from one the firmware kicked. The driver receives the firmware's
# event name and reason code and prints them at its CONN debug level (0x8000),
# which Raspberry Pi kernels are built with (CONFIG_BRCMDBG=y). It logs one line
# per station event, at kernel debug level:
#     brcmf_notify_connect_status_ap event DISASSOC_IND (12), reason 8
# DISASSOC_IND / DEAUTH_IND = the phone left; DEAUTH = the firmware kicked it.
# The modprobe option covers boot; the sysfs write applies it now.
BRCM_DEBUG=0x8000
if [ -d /sys/module/brcmfmac ] || modinfo brcmfmac >/dev/null 2>&1; then
    cat > /etc/modprobe.d/rpi-router-brcmfmac.conf <<EOF
# Installed by rpi-router install.sh — log the firmware's reason for every AP
# client leave (kernel debug level). See docs/TROUBLESHOOTING.md.
options brcmfmac debug=$BRCM_DEBUG
EOF
    if [ -w /sys/module/brcmfmac/parameters/debug ]; then
        echo "$BRCM_DEBUG" > /sys/module/brcmfmac/parameters/debug 2>/dev/null \
            && log "  brcmfmac now logs AP client leave reasons" \
            || warn "could not set brcmfmac debug now; it applies from the next boot"
    else
        log "  brcmfmac leave-reason logging applies from the next boot"
    fi
fi

# --- 7. Enable services (BEFORE any network-disruptive step) ----------------
systemctl daemon-reload
systemctl enable rpi-router.service rpi-router-web.service >/dev/null 2>&1 || true
# The supervised radios and the watchdog timer. The timer is what turns every
# failure mode in this project from "permanent until someone reboots" into
# "repaired within ~60 seconds".
systemctl enable rpi-router-hostapd.service rpi-router-wpa.service >/dev/null 2>&1 \
    || warn "could not enable the supervised radio units"
systemctl enable rpi-router-healthcheck.timer >/dev/null 2>&1 \
    || warn "could not enable rpi-router-healthcheck.timer — there will be NO self-healing"

# The admin UI is a long-running Python process: replacing webadmin.py on disk
# does NOT change the module already loaded in memory. Without this, an upgrade
# silently kept serving the OLD UI until someone rebooted — which is exactly
# what happened on the first deployment of the client/Wi-Fi-log pages: the file
# was new, the served pages were not.
#
# Safe to do unconditionally: this unit serves only the admin UI. It touches no
# radio and no firewall rule, so no client loses connectivity.
if systemctl is-active --quiet rpi-router-web.service 2>/dev/null; then
    log "Restarting the admin UI so the new webadmin.py is actually served..."
    systemctl restart rpi-router-web.service 2>/dev/null \
        || warn "could not restart rpi-router-web.service — it may still serve the old UI"
fi

# --- 8. Apply the NetworkManager change LAST --------------------------------
# This can briefly drop wlan1 (and an SSH session riding on it). Everything is
# already installed and enabled by now, so even if this interrupts the run, a
# reboot brings the box up cleanly.
#
# This used to be `nohup systemctl reload NetworkManager &` — fire-and-forget and
# never verified, so an NM that kept managing wlan1 (and therefore kept fighting
# our supplicant for the radio) went unnoticed. Now we apply it synchronously
# with a bounded timeout and CHECK the result.
# Stop a dhcpcd that is still running (masked above, so it cannot come back).
if systemctl is-active --quiet dhcpcd 2>/dev/null; then
    log "Stopping dhcpcd ($INET_IF may lose its address until the watchdog re-leases it)..."
    systemctl stop dhcpcd 2>/dev/null || warn "could not stop dhcpcd"
fi
# dhcpcd deletes the addresses it configured when it stops — including the
# legacy static AP address. Put it straight back; `addr replace` does not disturb
# associated clients, and it is a no-op when the address is already there. The
# upstream lease is re-acquired by the watchdog within one 60 s tick.
ip addr replace "${AP_IP}/24" dev "$AP_IF" 2>/dev/null || true

log "Applying NetworkManager unmanaged config ($INET_IF may blip briefly)..."
if command -v nmcli >/dev/null 2>&1; then
    timeout 30 systemctl reload NetworkManager >/dev/null 2>&1 \
        || warn "NetworkManager reload failed or timed out"
    # Belt-and-braces: explicitly hand both radios over, then verify.
    for i in "$AP_IF" "$INET_IF"; do
        nmcli dev set "$i" managed no >/dev/null 2>&1 || true
    done
    sleep 2
    for i in "$AP_IF" "$INET_IF"; do
        st=$(nmcli -t -f DEVICE,STATE dev status 2>/dev/null | awk -F: -v d="$i" '$1==d {print $2}')
        if [ -z "$st" ]; then
            # Absent from nmcli entirely — usually the USB dongle hasn't
            # enumerated yet. Reporting "unmanaged" here would be a false OK.
            log "  $i is not present in nmcli output (not enumerated yet?)"
        elif [ "$st" != "unmanaged" ]; then
            warn "$i is still '$st' under NetworkManager (expected 'unmanaged')."
            warn "  NM will fight the supplicant for this radio. Check $NMCONF,"
            warn "  then: sudo systemctl restart NetworkManager"
        else
            log "  $i is unmanaged by NetworkManager"
        fi
    done
else
    log "  nmcli not present — assuming NetworkManager is not in use"
fi

log ""
log "Done. Review $CONF, then apply with either:"
log "    sudo reboot                       # full clean boot (recommended)"
log "    sudo systemctl start rpi-router.service rpi-router-web.service   # apply now"
log ""
log "Web admin will be at http://${ADMIN_HOST:-router.lan} (or http://${AP_IP:-192.168.50.1}:8088), user 'admin'."
log "The firewall starts in ENFORCE mode. If real apps break, roll back with:"
log "    sudo /usr/local/sbin/rpi-router-firewall.sh open"
log ""
log "Self-healing is now active:"
log "    rpi-router-hostapd.service / rpi-router-wpa.service   supervised, Restart=always"
log "    rpi-router-healthcheck.timer                          checks + repairs every 60s"
log "Inspect connectivity at any time with:"
log "    sudo /usr/local/sbin/rpi-router-healthcheck.sh status"
log "    journalctl -u rpi-router-healthcheck -f"
