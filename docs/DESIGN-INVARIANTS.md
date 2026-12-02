# Design invariants

The rules this project is built on, and **why** each exists. Read this before
changing the boot path, the hotspot path or the firewall: every item below is a
real outage or user-facing bug that was fixed once and must not come back.
Reflects the reference deployment (a Pi Zero W), not an idealized design.

## What this is

A Raspberry Pi Zero W acting as a restricted Wi-Fi router: it joins an upstream
Wi-Fi ("Starlink") on `wlan1`, broadcasts an AP ("hotspot") on `wlan0`, and
restricts hotspot clients to whitelisted apps (WhatsApp, Gmail) — enforcing the
whitelist at the IP layer so VPN/DoH/direct-IP bypasses are blocked.

Full docs: [README.md](../README.md) and [docs/](./) (ARCHITECTURE, OPERATIONS,
SECURITY, TROUBLESHOOTING). Tests: [tests/](../tests/).

## Deployed environment (ground truth)

- **OS:** Raspberry Pi OS **13 "trixie"** (Debian 13), kernel 6.12, armv6l.
- **Network stack:** **NetworkManager** is active. Both radios are marked
  *unmanaged* so the scripts own them. The **dhcpcd service is masked** by
  `install.sh`: Raspberry Pi OS leaves it enabled, and on the device it ran on
  both radios, raced the watchdog's `dhclient` for the upstream lease and
  segfaulted. Only its binary is kept, as `run_dhcp()`'s last fallback.
- **No real-time clock.** Each boot starts from the last saved time and jumps
  when NTP syncs over the upstream, so journal timestamps around a boot are
  wrong and `--list-boots` can show a boot "lasting" days. Read journal *order*.
- **Users power-cycle the Pi** when the hotspot misbehaves (every retained boot
  ended in a power cut). Boot-window behaviour and journal retention are
  therefore user-facing, not edge cases. Boot to "clients have internet" is
  ~3 min on the Pi Zero W.
- **DNS + DHCP:** **Pi-hole FTL** does both for the AP subnet. There is **no
  separate `dnsmasq`** instance (the packaged `dnsmasq.service` is masked).
- **Python:** 3.13, standard library only (no Flask/pip).
- **Interfaces:** `wlan0` = AP ("hotspot"), `wlan1` = upstream client ("Starlink").
  AP is `192.168.50.1/24`, DHCP `192.168.50.10–50`. Country is set by `COUNTRY` in `router.conf` (example: `US`).

## Terminology (used everywhere)

- **"Starlink"** = the *upstream* Wi-Fi the Pi joins for internet (`wlan1`,
  `HOTSPOT_SSID`/`HOTSPOT_PASS`).
- **"Hotspot"** = the Wi-Fi the Pi *broadcasts* for clients (`wlan0`,
  `AP_SSID`/`AP_PASS`).

## Architecture in one paragraph

A single systemd **oneshot** `rpi-router.service` runs `rpi-router-setup.sh` at
boot: source the config, assign the AP IP, generate the hostapd + wpa_supplicant
configs, then hand the radios to two **supervised** units
(`rpi-router-hostapd.service`, `rpi-router-wpa.service`, both `Restart=always`),
enable NAT, and hand all iptables to `rpi-router-firewall.sh`. The packaged
`hostapd`/`dnsmasq` services are **masked** (this is what killed the boot "ghost
network"). Pi-hole FTL provides DNS+DHCP. `rpi-router-healthcheck.timer` runs a
self-repairing health ladder every 60s and owns all upstream L3 state (DHCP,
default route, recovery). A tiny stdlib web admin edits the two Wi-Fi
credentials and shows a read-only status dashboard. See
[docs/ARCHITECTURE.md](ARCHITECTURE.md).

## Self-healing (why it exists — read before touching the boot path)

The router used to configure the upstream **once**, at boot, unsupervised. Any of
these left the hotspot broadcasting with zero internet, permanently, until a
human rebooted — while `systemctl status rpi-router` still reported success:

- the USB dongle enumerated after the old 20s wait → upstream skipped entirely
- `wpa_supplicant -B` died → nothing restarted it (hostapd kept running)
- the DHCP lease expired (`udhcpc -q` leaves no daemon) → route lost while the
  radio stayed *associated*, so the Pi looked "still connected to Starlink"
- the `app_*` ipsets came up **empty** → the firewall counted sets that *exist*
  rather than entries, logged success, and DROPped 100% of client traffic

Invariants to preserve:

- **Never fail open.** An empty allowlist stays `FORWARD DROP` and is repaired in
  place. `open` mode is a deliberate human action only.
- **Never auto-restart `pihole-FTL`** (it also serves client DHCP) and **never
  auto-reboot**.
- Reachability is probed **by IP, never DNS** — a DNS outage must not be
  misdiagnosed as a dead link.
- Boot and steady-state share **one** recovery path: `rpi-router-setup.sh` calls
  `rpi-router-healthcheck.sh wait` rather than duplicating DHCP/route logic.
- **Every `systemctl start/restart/reload` issued from inside a unit's
  `ExecStart` must use `--no-block`**, and the radio units must NOT declare
  `After=`/`PartOf=rpi-router.service`. A blocking call on a unit ordered after
  its own caller deadlocks against systemd's job engine until `TimeoutStartSec`,
  which would kill the boot script before the firewall is ever applied.
- **Never `exec 9>"$LOCK" 2>/dev/null`.** `exec` with only redirections applies
  them to the shell permanently, and `log()` writes to stderr — that one
  redirect silently blanks the entire journal while the watchdog bounces radios.
- The firewall is applied **twice** at boot: once immediately after the AP is up
  (forwarding is already enabled by `sysctl.d`, so the window must not be left
  unfiltered) and again once the ipsets are populated. The ruleset
  netfilter-persistent restores earlier is an old `FORWARD ACCEPT` one, so a
  gap of a second or two remains between the SSID appearing and that first apply.

## The AP is not a thing you restart (read before touching the hotspot path)

Every hostapd restart deauthenticates every connected phone, and a phone deauthed
during its 4-way handshake tells its user **"incorrect password"** — it cannot
tell an aborted handshake from a wrong key. That symptom was a real user-facing
bug, caused by the boot script tearing the AP down on every re-run. Invariants:

- `rpi-router-setup.sh` restarts `rpi-router-hostapd.service` **only** when the
  hostapd config it generates differs from the one on disk, or the unit is not
  active. It writes to `$HOSTAPD_CONF.new`, compares with `cmp -s`, then moves it
  into place. The AP address is asserted with `ip addr replace` (harmless to
  clients), and the down/flush/add dance happens only on the restart path.
- Never `pkill -x hostapd` before `systemctl stop` — `Restart=always` respawns
  the process mid-flush and the AP gets started 2-3 times in ~10 s, burning
  `StartLimitBurst`.
- The watchdog may **start a hostapd that is down** (clearing a start-limit hit
  with `reset-failed` first) but must **never restart a running one**. It logs
  every hostapd *crash* (a rise in the unit's `NRestarts`, with systemd's
  "Main process exited" line) and does nothing else about it.
- **The SSID must appear only when a join can complete.**
  `rpi-router-hostapd.service` is `After=pihole-FTL.service` (DHCP answers from
  the first beacon) and its `ExecStartPre` waits for the interface, takes it
  down (after an unclean hostapd exit the firmware keeps the old AP and the next
  start fails "Could not set channel"), turns power-save off and sets the AP
  address *before* hostapd starts. Because
  `rpi-router.service` also starts right after FTL, the setup script treats the
  hotspot unit's `activating` state as running; restarting it there would be a
  restart nobody asked for. Never add an ordering from the hotspot unit to
  `rpi-router.service` to "fix" that race (deadlock, see above).
- **Power-save must be OFF on BOTH radios.** `brcmfmac` enables it on the AP
  interface by itself; a sleeping AP radio drops client EAPOL frames and the
  handshake fails. The setup script and watchdog rung 0 both assert it, which is
  safe while clients are associated. Only `wlan1` was covered before.
- The AP channel is never changed automatically; `AP_CHANNEL` is a human choice
  and `healthcheck.sh status` only *warns* when it overlaps the upstream's.
- Generated directives that exist for a reason and must not be dropped:
  `ctrl_interface` (without it `hostapd_cli` cannot run at all),
  `ap_max_inactivity=1800` (brcmfmac cannot answer hostapd's inactivity poll, so
  the 300 s default kicks every idle phone), `wpa_pairwise_update_count=8` /
  `wpa_group_update_count=8` (the default 4 deauths after ~3 s of lost EAPOL),
  `wpa_group_rekey=86400`, and `logger_stdout=9` / `logger_stdout_level=1` /
  `logger_syslog=0` (the 4-way handshake in the journal, once — the only way to
  tell a lost frame from a wrong password). See [docs/ARCHITECTURE.md](ARCHITECTURE.md).
- **hostapd cannot see why a client left.** brcmfmac is FullMAC: the firmware
  handles disconnections and reports only "station gone". The reason lives in
  the kernel log (`options brcmfmac debug=0x8000`, written by `install.sh`):
  `journalctl -k | grep brcmf_notify_connect_status_ap`.

## Repository layout

| Path | Purpose |
|---|---|
| `install.sh` | One-time idempotent installer/migrator (run on the Pi) |
| `scripts/rpi-router-setup.sh` | Boot entrypoint → `/usr/local/sbin/` |
| `scripts/rpi-router-firewall.sh` | All iptables: `enforce`/`open`/`apply`/`status` → `/usr/local/sbin/` |
| `scripts/rpi-router-healthcheck.sh` | Watchdog: `check`/`status`/`wait`/`dhcp` → `/usr/local/sbin/` |
| `scripts/update-app-whitelists.sh` | Domains → `app_*` ipsets → `/usr/local/bin/` |
| `webadmin/webadmin.py` | Admin UI (status `/` + clients + Wi-Fi log + settings `/settings`) → `/opt/rpi-router/` |
| `systemd/rpi-router*.service` | Boot oneshot, supervised radios, web, healthcheck → `/etc/systemd/system/` |
| `systemd/rpi-router-healthcheck.timer` | 60s watchdog tick → `/etc/systemd/system/` |
| `config/router.conf.example` | SSOT template → `/etc/rpi-router/router.conf` |
| `config/app-whitelists/*.list` | Allowed domains → `/etc/app-whitelists/` |
| `tests/` | `bash tests/run_all.sh` |
| `docs/` | Architecture / operations / security / troubleshooting |

## Runtime file paths (on the Pi)

| Path | Purpose |
|---|---|
| `/etc/rpi-router/router.conf` | Single source of truth (600, root) — the 4 editable creds + `AP_CHANNEL` + `AP_OPEN` (+ optional `ADMIN_HOST`/`ADMIN_VIP`, `SSH_FROM_UPSTREAM`, `ADMIN_SSH_FROM_AP`) |
| `/var/run/hostapd` | hostapd control socket — the station list (`hostapd_cli all_sta`) |
| `/etc/pihole/dhcp.leases` | Client hostname/IP per MAC (read by the web admin) |
| `/etc/systemd/journald.conf.d/rpi-router.conf` | Persistent journal, 192M cap, **2M files** — keeps the Wi-Fi event log across reboots. Each power cut strands one whole file, so the file size, not the cap, sets how much history survives |
| `/etc/modprobe.d/rpi-router-brcmfmac.conf` | `brcmfmac debug=0x8000`: kernel log line with the firmware's event and reason for every AP client leave |
| `/etc/rpi-router/webadmin.conf` | Admin PBKDF2 hash (600) |
| `/opt/rpi-router/VERSION` | Repo version, shown on the admin Status page |
| `/etc/dnsmasq.d/06-rpi-router-admin.conf` | Generated `host-record=router.lan,192.0.2.1` (the admin's friendly name; read when FTL starts) |
| `/run/rpi-router/last-report.txt` | The watchdog's last rung-by-rung report (read by the admin Status page) |
| `/etc/rpi-router/firewall.mode` | `enforce` or `open` (persists the mode) |
| `/etc/rpi-router/backups/` | Timestamped backups made by `install.sh` |
| `/etc/hostapd/hostapd-wlan0.conf` | Generated AP config |
| `/etc/wpa_supplicant/wpa_supplicant-wlan1.conf` | Generated upstream config |
| `/etc/app-whitelists/*.list` | Per-app allowed domains |
| `/etc/NetworkManager/conf.d/99-rpi-router-unmanaged.conf` | Marks wlan0+wlan1 unmanaged |
| `/etc/dnsmasq.d/05-rpi-router-ipsets.conf` | Generated `ipset=` directives (resolve-time allowlist) |
| `/run/rpi-router/healthcheck.state` | Watchdog counters (tmpfs — resets each boot, by design) |

## Firewall model

`rpi-router-firewall.sh` owns iptables. Two modes (persisted in the mode file):
- **`enforce`** (default): `FORWARD` policy DROP (v4 and v6); MASQUERADE; force
  all client DNS to Pi-hole (`REDIRECT :53`); drop VPN transports + DoT; accept
  only destinations in the `app_*` ipsets. This blocks VPN/DoH/direct-IP.
- **`open`**: permissive rollback (original behavior, DNS-only filtering). Use
  `sudo rpi-router-firewall.sh open` if real apps break, `enforce` to re-enable.

Both modes also filter **`INPUT`** (what may talk to the Pi itself): the policy
stays ACCEPT so a mistake can never lock the owner out of an interface the script
does not know, and each radio gets an explicit allow-list ending in a DROP. The
upstream side is closed except replies, DHCP and ping (SSH and mDNS only with
`SSH_FROM_UPSTREAM=1`); the hotspot side allows DNS, DHCP, Pi-hole (80), the admin
(8088), ping, and SSH unless `ADMIN_SSH_FROM_AP=0`. `open` mode relaxes the client
allowlist, **never** this.

Allowlist IPs reach the `app_*` ipsets by two paths:

1. **Resolve time** — `/etc/dnsmasq.d/05-rpi-router-ipsets.conf` (generated by
   `install.sh` from the `.list` files) makes Pi-hole add every IP it answers
   with to the matching set. This is what keeps the allowlist from drifting
   behind per-query CDN rotation. Pi-hole v6 needs `misc.etc_dnsmasq_d` enabled.
2. **Polling** — `update-app-whitelists.sh` (resolves through Pi-hole, 24 h TTL),
   run at boot, by cron every 15 min, and by the watchdog whenever a set is empty.

`enforce()` counts **entries, not sets**: an ipset that exists but is empty is a
total blackout, and the old code reported that as success.

## Working conventions

- **Never commit real Wi-Fi credentials.** Only `config/router.conf.example`
  (placeholders) is tracked; `.gitignore` blocks `router.conf`/`webadmin.conf`.
- **`AP_OPEN=1` (no Wi-Fi password) is a deliberate admin action, never a
  default and never a fallback.** The IP allowlist still applies, but an open
  network exposes clients to each other and the admin's Basic auth to anyone in
  range — the UI must keep warning while it is on. See `docs/SECURITY.md`.
- **The admin UI's status/client/log views are read-only and metadata-only.** They
  read hostapd's control socket, Pi-hole's leases, the journal and the watchdog's
  tmpfs state. Do not add packet capture or per-site history there, and do not
  add restart/reboot/firewall buttons: the AP-restart and never-fail-open
  invariants above apply to the UI too. The Status page *reads* the watchdog's
  verdict and never runs the ladder (the ladder pings and repairs).
- **The admin UI uses one fixed theme**: the "sectional chart" design tokens,
  inlined in `webadmin.py`'s `CSS`. Do not change the token values (only
  `--accent*`/`--type-*` may diverge), and use no raw hex outside the `:root`
  block (a test enforces it).
  Fonts are the tokens' system fallbacks, because hotspot clients cannot reach a
  webfont CDN through the allowlist. It is light only and phone-first: tables
  collapse into labelled cards under 40rem through `data-label`, so build every
  table with `table()`.
- **The config is the single source of truth** — edit `router.conf` (or use the
  web admin), never hardcode credentials in scripts.
- **Test before pushing:** `bash tests/run_all.sh` (no root/hardware needed).
- The device may drift from the repo — when in doubt, SSH in and check
  (`systemctl`, `iptables -S`, `ipset list -n`) before assuming.

## Ports / protocols reference

- **Hotspot subnet:** `192.168.50.0/24`, gateway/DNS `192.168.50.1`.
- **Hotspot radio:** 2.4 GHz, `AP_CHANNEL` (default 6), WPA2-PSK/CCMP;
  hostapd control socket at `/var/run/hostapd`.
- **Web admin:** `http://router.lan` or `192.168.50.1:8088` (AP-side only).
  `router.lan` (`ADMIN_HOST`) → Pi-hole `host-record` → `192.0.2.1` (`ADMIN_VIP`,
  TEST-NET-1, never routed) → the phone's gateway → `nat PREROUTING` DNAT
  `-i wlan0 -d 192.0.2.1 --dport 80` → `192.168.50.1:8088`. Port 80 on the AP IP
  belongs to Pi-hole's web UI, and a second `wlan0` address would touch the AP
  bring-up path, so do not "simplify" this into either. The name also needs an
  exact allow in Pi-hole (it regex-denies `.*`); `install.sh` writes one into
  `gravity.db`, because `pihole allow` needs the web API, which this box can't
  reach.
- **Blocked VPN transports:** ESP(50), GRE(47), IKE 500/4500, L2TP 1701,
  WireGuard 51820, OpenVPN 1194, PPTP 1723; DoT 853.
