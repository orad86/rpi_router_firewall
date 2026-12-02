# Architecture

## 1. Overview

The system is a **single-box Wi-Fi router/firewall** built from stock Linux
networking tools orchestrated by a few shell scripts, one systemd oneshot, and a
tiny Python web admin. It has three jobs:

1. **Route** — share an upstream Wi-Fi connection to client devices via NAT.
2. **Filter** — allow clients to reach only whitelisted apps (WhatsApp, Gmail).
3. **Enforce** — prevent bypass of that filter (VPN, DoH, alt-DNS, direct IP).

**Not included / out of scope:** IPv6 client routing (deliberately denied — the
allowlist is IPv4-only), captive-portal auth, per-client policies, HTTPS on the
admin UI.

## 2. Runtime components

| Component | Role | Provided by |
|---|---|---|
| `hostapd` | Broadcasts the AP on `wlan0` (WPA2) | package, supervised by `rpi-router-hostapd.service` |
| `wpa_supplicant` | Joins the upstream Wi-Fi on `wlan1` | package, supervised by `rpi-router-wpa.service` |
| **Pi-hole FTL** | DNS resolver **and** DHCP server for the AP subnet | Pi-hole (pre-installed) |
| `iptables` + `ipset` | NAT + enforced destination allowlist | firewall script |
| `rpi-router.service` | Oneshot that runs the whole bring-up at boot | this repo |
| `rpi-router-healthcheck.timer` | Checks + repairs connectivity every 60s | this repo |
| `webadmin.py` | Admin UI: status dashboard (reads the watchdog's verdict), the 2 Wi-Fi credentials, the open/WPA2 switch, connected clients, Wi-Fi event log | this repo |
| DHCP client (`dhclient`) | Upstream lease **and its renewals** on `wlan1` | package, driven by the healthcheck |

> **Important:** the packaged `hostapd.service` and `dnsmasq.service` are
> **masked** by `install.sh`. They are never used; this repo ships its own
> supervised units under different names, and Pi-hole FTL (a dnsmasq fork) owns
> DNS+DHCP. Masking is what removes the boot-time ghost network (§5).
> `dhcpcd.service` is masked too: Raspberry Pi OS leaves it enabled, and on the
> deployed device it ran on both radios, raced the watchdog's `dhclient` for the
> upstream lease and segfaulted when it lost.

> **Supervision matters.** Both radio daemons run in the **foreground** under
> systemd with `Restart=always`. They were previously started `-B`
> (fire-and-forget): when `wpa_supplicant` died, nothing restarted it, so the AP
> kept broadcasting while the upstream link was gone until someone rebooted.
> Ongoing L3 state on `wlan1` — address, default route, lease renewal — belongs
> to `rpi-router-healthcheck.sh`, not to the boot script.

### The generated AP config

`rpi-router-setup.sh` writes `/etc/hostapd/hostapd-wlan0.conf` from the SSOT. Most
of it is ordinary WPA2-PSK/CCMP on 2.4 GHz; these directives are deliberate and
should not be dropped:

| Directive | Why |
|---|---|
| `ctrl_interface=/var/run/hostapd` | Without it hostapd has no control socket and `hostapd_cli` cannot run at all — no station list, no way to see why a client left. The watchdog reads it for the station count. |
| `ap_max_inactivity=1800` | Before kicking an idle station hostapd polls it with a null frame. The Pi Zero W's `brcmfmac` driver cannot deliver that poll, so it is never answered and the default 300 s disassociated **every** phone that went quiet for five minutes — each kick forcing a fresh handshake. |
| `wpa_pairwise_update_count=8`, `wpa_group_update_count=8` | The default 4 deauthenticates a station after ~3 s of lost EAPOL replies. A phone deauthed mid-handshake reports "incorrect password". 8 gives a weak-signal client ~7 s, still inside its own association timeout. |
| `wpa_group_rekey=86400` | Pinned so behaviour does not change with the packaged hostapd version (older builds defaulted to 600 s, the classic "everyone drops every ten minutes"). |
| `disassoc_low_ack=0` | A no-op on `brcmfmac`, explicit so a future mac80211 AP dongle does not start kicking weak-signal phones. |
| `channel=$AP_CHANNEL` | Was hardcoded to 6. Both radios share one board, so the AP must be movable away from the upstream's channel. |
| `logger_stdout=9`, `logger_stdout_level=1` | Puts the 4-way handshake itself in the journal (`sending 1/4 msg`, `received EAPOL-Key frame (2/4 Pairwise)`, `EAPOL-Key timeout`, `PTKSTART: Retry limit 8 reached`, `invalid MIC in msg 2/4`). Without it the log only says a phone associated and left, which cannot tell a lost frame from a wrong passphrase. About eight lines per join. |
| `logger_syslog=0` | hostapd also wrote every line through syslog, and under systemd both copies reached the journal, so every event appeared twice. The stdout copy arrives first. |

The onboard radio's driver (`brcmfmac`) is FullMAC: the firmware handles
association, and hostapd is told only that a station is gone, never why. So
`install.sh` also sets `options brcmfmac debug=0x8000`
(`/etc/modprobe.d/rpi-router-brcmfmac.conf`), which makes the driver log the
firmware's event and reason code for every client leave at kernel debug level:
`DISASSOC_IND`/`DEAUTH_IND` mean the phone left, `DEAUTH` means the firmware
kicked it.

Separately, **power-save on the AP radio** is cleared before the first beacon,
by the hotspot unit's `ExecStartPre`, and re-asserted by the setup script and the
watchdog. The Pi Zero W's `brcmfmac` driver enables it on `wlan0` by itself, and a
sleeping AP radio misses client EAPOL frames, so a join fails the handshake and
the phone blames the password. The setup script used to clear it only ~30 s
after the SSID was already on the air. Clearing it does not disturb associated
clients.

The AP is restarted **only** when this generated file differs from the one on
disk or the unit is neither running nor starting (`activating` counts as
running). Any restart deauthenticates every client, so the boot script, the web
admin and the watchdog all treat it as a last resort. A hostapd *crash* is
restarted by systemd (`Restart=always`); the watchdog logs each one with
systemd's exit reason, and the web admin shows it on the Wi-Fi log.

## 3. Interfaces & addressing

| Interface | Mode | Managed by | Address |
|---|---|---|---|
| `wlan0` | AP ("hotspot") | **NetworkManager: unmanaged** | static `192.168.50.1/24` |
| `wlan1` | client ("Starlink") | **NetworkManager: unmanaged** | DHCP from upstream |

Both interfaces are marked *unmanaged* in NetworkManager
(`/etc/NetworkManager/conf.d/99-rpi-router-unmanaged.conf`) so NM does not fight
the setup script for them. AP clients get `192.168.50.10–50` leases from Pi-hole
FTL, with `192.168.50.1` pushed as their gateway and DNS.

## 4. Boot sequence (data flow)

```
power on
  │
  ├─ netfilter-persistent restores the saved ruleset (~45 s)
  ├─ brcmfmac loads; wlan0 appears (~60 s)
  ├─ NetworkManager starts (wlan0/wlan1 left unmanaged)
  ├─ pihole-FTL starts (DNS + DHCP)                         (~100 s)
  │
  ├─ rpi-router-hostapd.service  (enabled; After=pihole-FTL)
  │     ExecStartPre: wait for wlan0 → link down → power-save off → AP address
  │     then hostapd → SSID on the air, DHCP already answering
  │
  └─ rpi-router.service  (Type=oneshot, After=network-online + pihole-FTL)
        │  runs /usr/local/sbin/rpi-router-setup.sh:
        │   1. source /etc/rpi-router/router.conf            (SSOT)
        │   2. rfkill unblock; iw reg set $COUNTRY
        │   3. wlan0: assert IP + write hostapd conf; the unit above is
        │      already active/activating → left alone (restarted only if
        │      the config changed or the unit is down)
        │   4. wlan1: write wpa_supplicant conf
        │      └─ start rpi-router-wpa.service     (Restart=always)
        │         (its ExecStartPre waits for the dongle; ExecStartPost
        │          disables power-save)
        │   5. rpi-router-healthcheck.sh wait  → association + DHCP + default
        │                                         route, bounded; not fatal
        │   6. sysctl ip_forward=1
        │   7. restart pihole-FTL          → binds to the fresh AP IP  ◀── BEFORE
        │   8. update-app-whitelists.sh    → populate app_* ipsets (retried)
        │   9. rpi-router-firewall.sh apply → NAT + enforced allowlist
        │  10. log address / default route / ipset entry counts
        │
        ├─ rpi-router-healthcheck.timer   → every 60s from here on
        └─ rpi-router-web.service starts the admin UI (After=rpi-router)
```

Measured on the deployed Pi Zero W before this ordering: the SSID appeared at
~77 s, power-save was cleared at ~105 s, DHCP started at ~101 s, and the
allowlist was populated at ~165 s; `systemd-analyze` reported 2 min 52 s. A
phone that joined in the first half-minute after the SSID appeared found a
sleeping radio and no DHCP. The hotspot unit now waits for FTL and clears
power-save before hostapd starts, so the SSID appears only once a join can
complete. The window between the SSID appearing and the allowlist filling
(roughly a minute) still exists: clients get an address but no internet.

**Unfiltered window.** `ip_forward` is on from early boot (`sysctl.d`) and the
ruleset netfilter-persistent restores is an old one with `FORWARD ACCEPT`, so
until the setup script's early `firewall apply` there is no allowlist. With the
hotspot unit ordered after FTL that gap is about a second or two, against ~5 s
before; closing it fully means saving an enforce ruleset for netfilter-persistent.

Three orderings above are load-bearing:

- **The hotspot unit starts after pihole-FTL and asserts its preconditions in
  `ExecStartPre`.** It must NOT be ordered `After=`/`PartOf=rpi-router.service`
  (that deadlocks the boot script, see the unit's comments). Because both start
  right after FTL, the setup script treats `activating` as running.

- **Pi-hole is restarted *before* the whitelist updater (7 before 8).** It used
  to be the last step, so the updater resolved against the FTL instance that
  started before `wlan0` had an address. Every lookup failed, the `app_*` ipsets
  were created **empty**, and the firewall then installed allowlist rules that
  could never match — hotspot up, clients connected, all traffic DROPped.
- **Nothing gates on the dongle existing.** The old script waited 20s for
  `wlan1` and, if it lost that race, skipped upstream setup for the entire
  uptime. The supplicant unit waits for the interface itself instead.

### Failure handling

Step 5 timing out is a **warning, not a failure**: the AP is already serving
clients, and `rpi-router-healthcheck.timer` owns recovery from that point. The
setup script logs the acquired address, default route and ipset entry counts so
a failed boot is distinguishable from a good one — previously every failure mode
left the unit reporting `active (exited)` with no usable detail.

See [OPERATIONS](OPERATIONS.md#connectivity-health-and-self-repair) for the
watchdog's repair ladder.

## 5. The ghost-network bug (fixed)

**Symptom:** for ~30 s after boot an *open* SSID (from a stock config) appeared, then the
real WPA2 SSID replaced it.

**Root cause:** two independent things brought up an AP at boot:
- the packaged `hostapd.service` was **enabled**, reading `DAEMON_CONF`
  (`/etc/hostapd/hostapd.conf`, a stock `wpa=0` leftover) → the ghost; and
- an older `@reboot` crontab line started
  the *real* AP 30 seconds later, from a **different** config
  (`/etc/hostapd/hostapd-wlan0.conf`).

**Fix (in `install.sh` + `rpi-router.service`):**
- `systemctl disable --now hostapd dnsmasq` then **mask** them — nothing can
  auto-start an AP;
- delete the stale `/etc/hostapd/hostapd.conf`;
- remove the 30 s crontab line;
- the oneshot brings up the correct SSID promptly, with `Conflicts=hostapd.service`
  as a further guard.

Result: only the intended SSID ever broadcasts, at boot and after.

## 6. Firewall model

`rpi-router-firewall.sh` is the single owner of all iptables state. Two modes,
persisted in `/etc/rpi-router/firewall.mode` so the choice survives reboot:

**`enforce`** (default):
- `FORWARD` policy **DROP** (IPv4) and `ip6tables FORWARD DROP` (deny all v6).
- `nat POSTROUTING … MASQUERADE` on the upstream.
- `nat PREROUTING … REDIRECT` of all client `:53` to Pi-hole (forced DNS).
- Drop VPN transports (ESP, GRE, IKE 500/4500, L2TP 1701, WireGuard 51820,
  OpenVPN 1194, PPTP 1723) and DoT (853).
- `ESTABLISHED,RELATED` return traffic accepted.
- For each `app_*` ipset: accept forwarding to member IPs (`--match-set … dst`).
- Everything else falls through to the DROP policy.

**`open`** (rollback): `FORWARD` ACCEPT + MASQUERADE — the original behavior,
filtering by DNS only.

The allowlist IPs come from `update-app-whitelists.sh`, which resolves each
domain in `/etc/app-whitelists/*.list` **through Pi-hole** (so the allowed IPs
match what clients receive) into `app_<name>` ipsets with a 24 h TTL. A cron job
refreshes them every 15 minutes.

## 7. Configuration flow (single source of truth)

```
config/router.conf.example  ──install──▶  /etc/rpi-router/router.conf (600)
                                              ▲            │
                              web admin writes│            │sourced at boot
                                              │            ▼
                                        webadmin.py    rpi-router-setup.sh
```

The four editable keys (`AP_SSID`, `AP_PASS`, `HOTSPOT_SSID`, `HOTSPOT_PASS`)
have exactly one definition. The old script hardcoded them (and even hardcoded
the hostapd passphrase literally, so `AP_PASS` edits did nothing — fixed here).

`AP_CHANNEL` (default `6`) and `AP_OPEN` (default `0`) are optional and read from
the same file, so an existing `router.conf` needs no migration. Anything outside
1–13 falls back to channel 6 with a warning in the setup log. `AP_OPEN=1` swaps
the WPA2 block of the generated hostapd config for `wpa=0`; `AP_PASS` stays in
the file and is used again as soon as it returns to `0`.

### What the web admin reads (all read-only)

| Source | Used for |
|---|---|
| `hostapd_cli all_sta` via `/var/run/hostapd` | the live station list: connected time, signal, bytes, idle |
| Pi-hole's `dhcp.leases` | the hostname and IP behind each MAC |
| `journalctl -u rpi-router-hostapd` | the Wi-Fi event log; a station that associates and leaves without completing its key handshake is flagged, because that is what a phone reports as a wrong password |

`install.sh` makes the journal persistent (`/etc/systemd/journald.conf.d/rpi-router.conf`,
192 MB cap, **2 MB files**) so that history outlives a reboot. The file size is
the part that matters: journald allocates each file up to its maximum size, and
a power cut strands the active file with that allocation (it reappears as
`*.journal~`). Users fix this router by pulling the plug, and with 8 MB files the
64 MB cap held about one day — the evidence of four hostapd crashes was gone
before anyone looked. No client *traffic* is captured — this is association
metadata only.

**The journal's clock is wrong for the first minute or two of every boot.** The
Pi has no real-time clock: it boots with the last saved time and jumps when NTP
syncs over the upstream. `journalctl --list-boots` can therefore show a boot
"lasting" days, and the web admin, which lists events in journal order, can show
a `hotspot started` row with a time *earlier* than the events below it — that row
is the next boot, not a restart.

## 8. External dependencies

- **Pi-hole / FTL** — DNS + DHCP; must be installed and listening (`LISTENING=all`).
- **NetworkManager** — present on trixie; configured to ignore both radios.
- **Packages** — `hostapd`, `ipset`, `iptables`, `bind9-dnsutils` (`dig`),
  `isc-dhcp-client` (or `dhcpcd`/`udhcpc` fallback). Installed by `install.sh`.
  The `dhcpcd` *service* is masked; only its binary is kept as that fallback.
- **Python 3** — stdlib only; no third-party packages.
