# Operations Runbook

Day-to-day operation, admin tasks, and recovery for the Pi router.

## Install / upgrade

```bash
cd rpi_router_firewall
git pull                     # for an upgrade
sudo ./install.sh            # idempotent; re-run any time
sudo reboot                  # or: sudo systemctl start rpi-router.service rpi-router-web.service
```

### Reaching the Pi over SSH

The firewall closes the Pi's own ports to the **upstream** network by default,
because that network is not yours to trust. So SSH works from a device on the
**hotspot** (`ssh pi@192.168.50.1`), but not from the upstream side. To manage
the Pi from the upstream network instead, set this in `/etc/rpi-router/router.conf`
and re-apply (`sudo rpi-router-firewall.sh apply`):

```bash
SSH_FROM_UPSTREAM="1"      # also opens mDNS, so <hostname>.local resolves there
ADMIN_SSH_FROM_AP="0"      # optional: stop hotspot clients reaching SSH at all
```

Use key-based SSH either way, and change the default `pi` password.

Environment knobs for `install.sh`:

| Variable | Effect |
|---|---|
| `SKIP_APT=1` | Skip package installation (offline / already-installed) |
| `ADMIN_PASSWORD=…` | Set the web admin password non-interactively (for automation; a typed value lands in your shell history and `ps`, so prefer the interactive prompt) |

Re-running `install.sh` also restarts the admin UI. Replacing `webadmin.py` on
disk does not change the module already loaded by the running Python process, so
without that restart an upgrade keeps serving the previous UI. It touches no
radio and no firewall rule, so no client loses connectivity.

Re-running `install.sh` after an upgrade that changes the generated hostapd
config (as 0.2.4 does, adding handshake logging) restarts the hotspot **once**
on the next `rpi-router` run, which drops every client once. Do it when nobody
is connected, or just before a planned reboot.

`install.sh` also disables and masks `dhcpcd`. If you run it over SSH on the
upstream side, the upstream address may drop for up to a minute while the
watchdog re-leases it, so run it detached:
`sudo setsid nohup ./install.sh > /tmp/install.log 2>&1 &`, then reconnect.

**Boot takes about three minutes on a Pi Zero W** from power-on until clients
have internet. The SSID appears after about 1 min 45 s; clients that join before
the allowlist is populated (~2 min 45 s) get an address but no internet yet.

First run creates `/etc/rpi-router/router.conf`, **migrating live credentials**
off the device (current hostapd/wpa_supplicant configs) so users aren't
disrupted. Re-runs never overwrite an existing `router.conf` or `webadmin.conf`.

## Service control

```bash
systemctl status rpi-router.service          # main bring-up (oneshot)
systemctl status rpi-router-hostapd.service  # the AP daemon      (supervised)
systemctl status rpi-router-wpa.service      # upstream supplicant (supervised)
systemctl status rpi-router-healthcheck.timer # the 60s watchdog
systemctl status rpi-router-web.service      # admin UI
journalctl -u rpi-router -b                   # this boot's setup log
systemctl restart rpi-router.service          # re-apply everything
```

Verify the ghost network is gone (both must show **masked**):

```bash
systemctl status hostapd dnsmasq | grep -i masked
```

## Connectivity health and self-repair

A watchdog (`rpi-router-healthcheck.timer`) checks the upstream link every 60s
and repairs the first thing it finds broken. Inspect it at any time — `status`
reports every rung and changes nothing:

```bash
sudo /usr/local/sbin/rpi-router-healthcheck.sh status   # report, repair nothing
journalctl -u rpi-router-healthcheck -f                 # watch repairs live
sudo systemctl start rpi-router-healthcheck.service     # force a check now
```

What it repairs automatically, in order (each only if the one above is healthy):

| Rung | Check | Automatic repair |
|---|---|---|
| 0 | the hotspot is up (hostapd active, AP address present, AP power-save off) | start hostapd **only if it is down**; re-assert the AP address and clear AP power-save in place; warn if the AP and upstream channels overlap |
| 1 | interface present, radio unblocked, power-save off | unblock, disable power-save, re-cycle |
| 2 | NetworkManager isn't managing the radio | re-assert `unmanaged` |
| 3 | associated to the upstream | restart `rpi-router-wpa.service` (rate-limited to once per 90s) |
| 4 | unassociated for ≥3 checks **and** ≥180s | bounce the link, unbind/rebind the USB dongle |
| 5 | has an IPv4 address and a default route | re-run DHCP (a *renewing* client) |
| 6 | upstream reachable (by IP, never DNS) | restart the supplicant only if **nothing** responds |
| 7 | DNS resolves | **none — reported only** (see below) |
| 8 | every `app_*` ipset is non-empty | re-run the whitelist updater |
| 9 | the expected iptables rules exist | re-apply the firewall |

Rung 0 is the only rung asserted **in place**: the hotspot does not depend on the
upstream, so an AP fault never stops the upstream rungs from running and an
upstream outage never hides a dead hotspot. Its problems are always logged to the
journal, even on a run that is otherwise healthy.

Deliberate limits:

- **It never restarts a *running* hostapd, and never changes the AP channel.**
  Both deauthenticate every connected client, and a phone deauthed during its
  4-way handshake tells its user the password is wrong. Only a hotspot that is
  actually **down** is started.
- **It never falls open.** An empty allowlist keeps `FORWARD DROP` and is
  repaired in place, so the whitelist guarantee holds even during an outage.
- **It never restarts `pihole-FTL`** (rung 7 logs only) — an FTL restart also
  drops client DHCP, so that call stays with a human.
- **It never reboots the Pi.**
- If the gateway answers but the internet doesn't, that's an upstream WAN
  outage: it is reported and *not* "repaired", so the radio isn't thrashed.
- Reachability is judged on the **internet** probe, not the gateway — many
  gateways drop ICMP, and restarting a healthy supplicant every 90s because of
  that would be worse than the fault.
- Escalation to a dongle re-cycle needs both a failure count **and** elapsed
  wall-clock, so the 5-second boot-time loop can't tear the radio down in the
  middle of a WPA handshake.

Tunable via environment (defaults shown), e.g. in a systemd drop-in for
`rpi-router-healthcheck.service`:

| Variable | Default | Meaning |
|---|---|---|
| `RPI_ROUTER_PING_TARGET` | `1.1.1.1` | Reachability probe target |
| `RPI_ROUTER_RESTART_COOLDOWN` | `90` | Min seconds between supplicant restarts |
| `RPI_ROUTER_RECYCLE_AFTER` | `3` | Failed checks before a re-cycle is considered |
| `RPI_ROUTER_RECYCLE_GRACE` | `180` | Min seconds down before a re-cycle is allowed |

To pause automatic repairs during maintenance:

```bash
sudo systemctl stop rpi-router-healthcheck.timer
# ...work...
sudo systemctl start rpi-router-healthcheck.timer
```

## Change Wi-Fi credentials

**Preferred — web admin:** browse `http://router.lan` (or
`http://192.168.50.1:8088`) from the hotspot,
log in as `admin`, open the **Settings** tab, edit the Starlink (upstream) and/or Hotspot (broadcast)
name/password, **Save & apply**.

The hotspot is torn down **only when its own SSID or password changed**. A
Starlink-only edit (or any re-apply that changes nothing about the AP) leaves
every connected phone associated: the setup script compares the hostapd config it
generates against the one on disk and restarts the AP only on a real difference.
The page says which of the two happened.

**CLI alternative:**

```bash
sudo nano /etc/rpi-router/router.conf        # edit the credentials
sudo systemctl restart rpi-router.service    # apply
```

Other keys in that file:

| Key | Default | Meaning |
|---|---|---|
| `AP_CHANNEL` | `6` | 2.4 GHz channel for the hotspot (`1`, `6` or `11`). Pick the one farthest from the Starlink network's channel — the two radios share one board, and an overlap costs frames exactly during a client's handshake. Changing it **drops every client once**. |
| `AP_OPEN` | `0` | `1` broadcasts the hotspot with **no Wi-Fi password**. `AP_PASS` is kept and reused when it goes back to `0`. Toggleable in the web admin. Read [SECURITY.md](SECURITY.md#open-hotspot-mode) first. |

## Who is connected, and why did someone drop

The web admin has three read-only pages besides Settings (`/settings`):

- **Status** (`/`, the landing page) — the watchdog's last verdict and its
  rung-by-rung checks, read from `/run/rpi-router/healthcheck.state` and
  `last-report.txt` (the page never runs the ladder itself, because the ladder
  pings and repairs). It also shows the Starlink link (`iw dev wlan1 link`,
  address, default gateway), the hotspot unit, its clients, channel overlap
  with the upstream and crashes this boot (`NRestarts`), the firewall mode
  with each `app_*` set's entry count (an empty set is called out, because its
  traffic is DROPped), uptime and version, and the watchdog's last ten repairs
  and warnings this boot. If the verdict says *the watchdog has stopped
  reporting*, the timer is not running:
  `systemctl status rpi-router-healthcheck.timer`. Refreshes every minute.

- **Clients** (`/clients`) — every associated device: hostname, IP, MAC, how long
  it has been connected, signal, bytes each way, and idle time. Signal is dBm;
  closer to zero is stronger, and below roughly −75 is where handshakes start to
  fail. Counters are per association and reset on reconnect. Refreshes every 30 s.
- **Wi-Fi log** (`/events`) — the AP's own account of every connect, disconnect
  and deauthentication, filterable by device and by time window (1 h / 24 h /
  7 d / this boot). A device that associates and leaves **without completing its
  key handshake** is flagged in red: that is what a phone reports to its user as
  an incorrect password, so those rows are the ones worth chasing. Where
  hostapd's handshake lines say why, the flagged row does too: *it used the
  wrong password* (`invalid MIC`) or *its replies never arrived … not a wrong
  password* (`EAPOL-Key timeout`). The summary above the table counts each.

Event kinds: `connected`, `handshake`, `wrong password` (the phone sent a
different passphrase; have its user forget the network and re-enter it),
`disconnected`, `kicked` (the AP dropped
it, usually for being idle), `rf` (it stopped answering — a signal or channel
problem), and `ap` (the hotspot itself restarted, which drops everyone at once).
An `ap` row reading *hotspot process exited (code=…, status=…)* means hostapd
**crashed**; systemd restarts it within 5 s, and the watchdog also logs it.

Around a power cycle, read the rows' **order**, not their times: the Pi has no
real-time clock, so a new boot's first rows can carry a time earlier than the
rows below them. A `hotspot started` row that looks out of order is a reboot.

The same data from the shell:

```bash
sudo hostapd_cli -i wlan0 all_sta                      # stations, raw
journalctl -u rpi-router-hostapd --since -24h --no-pager
journalctl --disk-usage                                 # journal size (capped at 192M)
journalctl -k | grep brcmf_notify_connect_status_ap     # why each client left (firmware event + reason)
```

`install.sh` makes the journal persistent (`Storage=persistent`, 192 MB cap,
2 MB files), so the log survives reboots — a drop reported the next morning is
still diagnosable. The small files matter: every power cut strands the file
being written (it shows up as `*.journal~`) together with its whole allocation,
and with the old 8 MB files a few power cycles erased everything older than a
day.
See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for reading the signatures.

Reset the admin password:

```bash
sudo rm /etc/rpi-router/webadmin.conf
sudo ./install.sh        # prompts for the new password; rewrites just the web creds
```

## Whitelist management

Add an app:

```bash
sudo tee /etc/app-whitelists/newapp.list <<'EOF'
example.com
cdn.example.net
EOF
sudo /usr/local/bin/update-app-whitelists.sh     # builds ipset app_newapp
sudo /usr/local/sbin/rpi-router-firewall.sh apply # re-read sets into rules
```

Remove an app:

```bash
sudo rm /etc/app-whitelists/newapp.list
sudo ipset destroy app_newapp
sudo /usr/local/sbin/rpi-router-firewall.sh apply
```

Two things keep the sets fresh:

- `/etc/dnsmasq.d/05-rpi-router-ipsets.conf` — generated by `install.sh` from the
  `.list` files. Pi-hole adds every IP it resolves for those domains to the
  matching set **at resolve time**, so the allowlist can't drift behind CDN
  rotation. (Pi-hole v6 needs `misc.etc_dnsmasq_d` enabled; `install.sh` does
  this, or run `sudo pihole-FTL --config misc.etc_dnsmasq_d true`.)
- `/etc/cron.d/rpi-router-whitelists` — a 15-minute top-up, plus the watchdog
  re-runs the updater whenever it finds a set empty.

After editing a `.list`, re-run `install.sh` (to regenerate the dnsmasq snippet)
or at minimum the updater + `apply` as shown above.

### Whitelist tuning (important)

A destination-IP allowlist can miss IPs an app uses, especially **WhatsApp
voice/video** and rotating CDNs. To tune while watching what gets dropped:

```bash
sudo /usr/local/sbin/rpi-router-firewall.sh status   # FORWARD counters
# In another terminal, exercise the app on a client, then check the Pi-hole
# query log for domains that resolved but still got dropped:
pihole -t                                              # live query tail
```

Add the missing domains (or a broader parent domain) to the relevant `.list`,
re-run the updater + `apply`. For WhatsApp calls you may need Meta's ASN ranges
(AS32934); see [SECURITY.md](SECURITY.md#residual-gaps).

## Rollback (restore user connectivity fast)

If enforcement breaks legitimate apps:

```bash
sudo /usr/local/sbin/rpi-router-firewall.sh open      # open forwarding NOW
```

This persists (via `/etc/rpi-router/firewall.mode`) so a reboot stays open. Filtering
falls back to DNS-only. Re-enable enforcement when the lists are fixed:

```bash
sudo /usr/local/sbin/rpi-router-firewall.sh enforce
```

## Backups

`install.sh` writes timestamped backups of anything it changes to
`/etc/rpi-router/backups/<timestamp>/` (old hostapd.conf, rc.local, crontab, NM
config, removed unit files). To fully revert a change, restore from there.

## Health checklist

One command covers most of this:

```bash
sudo /usr/local/sbin/rpi-router-healthcheck.sh status
```

Manually:

```bash
iw dev                                   # wlan0 should be type AP with the right SSID
ip -br addr                              # wlan0=192.168.50.1, wlan1 has an upstream IP
ip route                                 # MUST show a default via wlan1
sudo iptables -L FORWARD -v -n           # policy DROP + allowlist ACCEPTs (enforce)
sudo ipset -t list app_whatsapp          # "Number of entries" must be > 0, not just present
systemctl is-active pihole-FTL           # active
systemctl is-active rpi-router-hostapd rpi-router-wpa   # both active
systemctl is-active rpi-router-healthcheck.timer        # active = self-healing on
systemctl is-enabled dhcpcd              # masked (it fights the watchdog's DHCP client)
iw dev wlan0 get power_save              # off
curl -s -o /dev/null -w '%{http_code}' http://192.168.50.1:8088   # 401 (auth required) = up
```

> An `app_*` ipset that **exists but is empty** silently drops all client
> traffic. Always check the entry *count* (`ipset -t list`), never just presence.
