# Raspberry Pi Router / Firewall

[![CI](https://github.com/orad86/rpi_router_firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/orad86/rpi_router_firewall/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Raspberry Pi OS 13](https://img.shields.io/badge/Raspberry%20Pi%20OS-13%20%22trixie%22-c51a4a)
![Python: stdlib only](https://img.shields.io/badge/python-stdlib%20only-3776ab)

**A Raspberry Pi that turns any Wi-Fi into a restricted hotspot.** It joins an
upstream Wi-Fi network, broadcasts its own access point, and lets connected
devices reach **only the apps you approve** (WhatsApp and Gmail out of the box).
The allowlist is enforced at the IP layer, so VPNs, DNS-over-HTTPS and
direct-IP connections are blocked too. It repairs itself, and comes with a
phone-friendly admin page.

<p align="center">
  <img src="docs/images/status-desktop.png" alt="The Status page of the web admin: upstream link, hotspot, firewall and watchdog checks, all healthy" width="640">
</p>

> Screenshots are generated from invented data (`tools/demo_server.py`); no real
> network, device or address appears in them.

## Why this exists

DNS filtering is advisory: a VPN, a hard-coded resolver, DoH or a bare IP address
walks straight around it. This project enforces the allowlist where it cannot be
skipped, in the firewall, and then keeps the whole chain alive without a human,
because a router that silently loses its internet at 2 a.m. is worse than none.

## Features

- **IP-layer allowlist.** Forwarding is default-DROP; clients can reach only IPs
  that Pi-hole resolved for the allowed apps. A VPN to any other address dies,
  even on port 443.
- **Bypass blocking.** All client DNS is forced through Pi-hole; DoT is dropped;
  IPsec, GRE, WireGuard, OpenVPN, L2TP and PPTP transports are dropped before the
  allowlist is even consulted.
- **Self-healing.** Every radio runs as a supervised `Restart=always` unit and a
  60-second watchdog walks the whole upstream chain (association, address, route,
  reachability, allowlist, firewall rules), repairing the first broken link. It
  never fails open, never restarts Pi-hole, and never reboots.
- **Phone-first web admin.** Status dashboard, connected clients, a per-device
  Wi-Fi log that tells a *wrong password* from a *lost handshake*, and settings.
  Standard library only, no pip, no framework.
- **Hardened by default.** The Pi's own services are closed to the upstream
  network, the admin is CSRF-protected and sandboxed, and the config is
  single-source-of-truth with `600` permissions. See
  [docs/SECURITY.md](docs/SECURITY.md).
- **Tested without hardware.** `bash tests/run_all.sh` runs ~100 tests against
  mocked `iptables`, `ipset`, `hostapd` and friends. No root, no Pi.

## How it works

```mermaid
flowchart TB
    net(["Upstream Wi-Fi<br/>(any network you can join)"])
    subgraph pi["Raspberry Pi"]
        direction TB
        w1["wlan1 · client<br/>wpa_supplicant + DHCP"]
        core["iptables: NAT + allowlist<br/>Pi-hole FTL: DNS + DHCP<br/>watchdog: repairs every 60 s"]
        w0["wlan0 · access point<br/>hostapd"]
        w1 --> core --> w0
    end
    net --> w1
    w0 --> clients(["Client devices<br/>192.168.50.0/24"])
```

> **Terminology.** The UI and docs say **"Starlink"** for the *upstream* Wi-Fi the
> Pi joins for internet (`wlan1`); it is only a label, and any network works.
> **"Hotspot"** is the Wi-Fi the Pi *broadcasts* for clients (`wlan0`).

## Requirements

| | |
|---|---|
| **Board** | Raspberry Pi Zero W (the reference device); other Pis with two Wi-Fi interfaces should work |
| **Second radio** | A USB Wi-Fi dongle. The built-in radio cannot be an access point and a client at once |
| **OS** | Raspberry Pi OS 13 "trixie" (Debian 13), kernel 6.x |
| **Software** | [Pi-hole](https://pi-hole.net) v6 already installed (it provides DNS and DHCP); Python 3.13 (preinstalled) |
| **Network** | An upstream Wi-Fi you may join, and SSH access to the Pi |

On a Pi Zero W expect **about three minutes** from power-on until clients have
internet.

## Quick start

On a fresh Raspberry Pi OS Lite with Pi-hole installed and the dongle plugged in:

```bash
git clone https://github.com/orad86/rpi_router_firewall.git
cd rpi_router_firewall
sudo ./install.sh                         # deploys everything; asks for an admin password
sudo nano /etc/rpi-router/router.conf     # set COUNTRY and the two Wi-Fi names/passwords
sudo reboot
```

After the reboot, a phone sees the hotspot (`AP_SSID`), gets a `192.168.50.x`
address, and can reach only the allowed apps. `install.sh` is idempotent: it
backs up whatever it changes under `/etc/rpi-router/backups/` and is safe to
re-run.

> **Set `COUNTRY`** in `router.conf` to your ISO country code (for example `US`,
> `GB`, `DE`). It selects the legal Wi-Fi channels and power for your region.

## Web admin

Four tabs, designed for a phone. It is bound to the hotspot address only, so
open it from a device **connected to the hotspot**: **`http://router.lan`** (type
the `http://` the first time) or `http://192.168.50.1:8088`. Log in as `admin`
with the password you set in `install.sh`.

<table>
  <tr>
    <td align="center"><b>Status</b><br/><img src="docs/images/status-phone.png" alt="Status page on a phone" width="220"></td>
    <td align="center"><b>Clients</b><br/><img src="docs/images/clients-phone.png" alt="Connected clients on a phone" width="220"></td>
    <td align="center"><b>Wi-Fi log</b><br/><img src="docs/images/wifi-log-phone.png" alt="Per-device Wi-Fi event log on a phone" width="220"></td>
    <td align="center"><b>Settings</b><br/><img src="docs/images/settings-phone.png" alt="Settings page on a phone" width="220"></td>
  </tr>
</table>

- **Status**: is it working, and if not, which part? The watchdog's verdict and
  checks, the upstream link, the hotspot, the firewall mode and allowlist sizes,
  recent repairs. Read-only. Look here *before* power-cycling the Pi; the watchdog
  fixes most faults within a minute or two.
- **Clients**: who is connected now, with signal, data and idle time.
- **Wi-Fi log**: every connect, disconnect and deauthentication per device. A phone
  tells its owner "incorrect password" for *every* failed handshake; the log says
  whether the password really was wrong or the replies were lost to signal.
- **Settings**: both Wi-Fi names and passwords, and an *open network* switch (read
  [the security notes](docs/SECURITY.md#open-hotspot-mode) before using it).

To change the admin password: `sudo rm /etc/rpi-router/webadmin.conf && sudo ./install.sh`.
If the page will not open, see
[troubleshooting](docs/TROUBLESHOOTING.md#web-admin-unreachable).

## Choosing what is allowed

Each app is a list of domains in `config/app-whitelists/*.list`, installed to
`/etc/app-whitelists/`. Add a file (say `telegram.list`), re-run `install.sh`, and
it becomes an allowlist set automatically. Apps with many rotating CDN addresses
(video calls especially) may need their lists broadened; see
[OPERATIONS](docs/OPERATIONS.md#whitelist-management).

If a legitimate app breaks, roll back to DNS-only filtering instantly, and
re-enforce when you are done:

```bash
sudo /usr/local/sbin/rpi-router-firewall.sh open       # permissive rollback
sudo /usr/local/sbin/rpi-router-firewall.sh enforce    # back to the allowlist
sudo /usr/local/sbin/rpi-router-firewall.sh status     # mode + counters
sudo /usr/local/sbin/rpi-router-healthcheck.sh status  # what is healthy
```

## Security

The short version, in full at [docs/SECURITY.md](docs/SECURITY.md):

- Clients are restricted by destination IP, not only by DNS, which is what stops VPNs.
- The Pi's own SSH, Pi-hole and admin ports are closed to the upstream network by
  default (`SSH_FROM_UPSTREAM`, `ADMIN_SSH_FROM_AP` in `router.conf`).
- The admin uses HTTP Basic over plain HTTP on a private network. Anyone who can
  watch the hotspot's traffic can read that login, which is why an *open* hotspot
  is a deliberate, loudly-flagged choice.
- The residual gaps (an allowlisted CDN used as a relay, say) are listed honestly
  in the security document.

**This is not a certified security appliance and comes with no warranty.** It is a
practical allowlist for a small private network. Found a vulnerability? See
[SECURITY.md](SECURITY.md) for how to report it privately.

## Documentation

| | |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, data flow, the boot sequence |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Install, admin tasks, whitelist tuning, rollback |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, enforcement, residual risks |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Symptoms and fixes |
| [docs/DESIGN-INVARIANTS.md](docs/DESIGN-INVARIANTS.md) | The rules the design depends on, and the outage behind each. **Read before changing the boot, hotspot or firewall paths** |
| [tests/README.md](tests/README.md) | How the mocked test suite works |

## Repository layout

| Path | Purpose |
|---|---|
| `install.sh` | Idempotent installer and migrator (run on the Pi) |
| `scripts/rpi-router-setup.sh` | Boot entrypoint: brings up the AP, upstream and firewall |
| `scripts/rpi-router-firewall.sh` | All iptables policy: `enforce`, `open`, `apply`, `status` |
| `scripts/rpi-router-healthcheck.sh` | Self-healing watchdog: `check`, `status`, `wait`, `dhcp` |
| `scripts/update-app-whitelists.sh` | Resolves allowlist domains into `app_*` ipsets |
| `webadmin/webadmin.py` | The admin UI (standard library only) |
| `systemd/` | Boot oneshot, supervised hostapd and wpa units, watchdog timer, web unit |
| `config/` | `router.conf.example` and the per-app domain lists |
| `tests/` | `bash tests/run_all.sh`: no root or hardware needed |
| `tools/` | `demo_server.py` and `screenshots.sh`: regenerate the README images from fake data |

## Roadmap

- Answer phones' connectivity probes so they stop flagging the hotspot "No Internet"
  and leaving during upstream blips.
- Save an `enforce` ruleset for `netfilter-persistent`, closing the one-to-two
  second unfiltered gap at boot.
- Optional self-signed TLS for the web admin.

Ideas and bug reports are welcome as [issues](https://github.com/orad86/rpi_router_firewall/issues).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) first (it is short), then
[docs/DESIGN-INVARIANTS.md](docs/DESIGN-INVARIANTS.md). Run `bash tests/run_all.sh`
before opening a pull request. Please follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE) © 2026 Orad Eldar. Use at your own risk.
