# Troubleshooting

Symptom → likely cause → fix. Start with the setup log:

```bash
journalctl -u rpi-router -b --no-pager
```

## A "ghost" / wrong SSID still appears at boot

- **Check:** `systemctl status hostapd dnsmasq` — both must be **masked**.
- **Fix:** re-run `sudo ./install.sh` (it masks them and deletes the stale
  `/etc/hostapd/hostapd.conf`). Confirm the old crontab line is gone:
  `crontab -u pi -l | grep setup_ap` should print nothing.

## Hotspot SSID not broadcasting

- **Check:** `iw dev` — `wlan0` should be `type AP`. `sudo systemctl status rpi-router`.
- **Causes:** Wi-Fi soft-blocked (`rfkill list`), wlan0 grabbed by NetworkManager
  (`nmcli dev status` should show `wlan0` as `unmanaged`), or hostapd failed
  (`journalctl -u rpi-router -b | grep -i hostapd`).
- **Fix:** `sudo rfkill unblock wifi`; ensure
  `/etc/NetworkManager/conf.d/99-rpi-router-unmanaged.conf` lists `wlan0`; then
  `sudo systemctl restart rpi-router`.

## Phones fail to join, or join with no internet, right after a power cycle

Users of this router fix problems by pulling the plug, and the first minutes of
every boot are when joins fail. On the deployed Pi Zero W (Pi-hole and allowlist
times measured; the hotspot now follows Pi-hole by design):

| After power-on | State |
|---|---|
| ~1 min 40 s | Pi-hole starts; the hotspot SSID appears a few seconds later, with DHCP already answering and power-save already off |
| ~2 min 45 s | the allowlist is populated: the first moment clients have internet |
| ~2 min 50 s | boot complete (`systemd-analyze`) |

A phone that joins in between gets an address but no internet, and some phones
then leave the network on their own. **Wait three minutes after a power cycle.**
More importantly, **check before power-cycling**: if the watchdog says the
upstream WAN is down, a reboot cannot help and only adds a three-minute outage:

```bash
sudo /usr/local/sbin/rpi-router-healthcheck.sh status | grep -i "WAN is down"
```

Before the hotspot unit was ordered after Pi-hole, the SSID appeared ~25 s
before DHCP existed and ~30 s before power-save was cleared, so this window also
produced failed handshakes. If you see `power save enabled` *after* `AP-ENABLED`
in `journalctl -b -k -o short-monotonic`, the installed unit is an old one:
re-run `install.sh`.

## Clients connect but get no IP address

- **Cause:** Pi-hole FTL isn't serving DHCP on `wlan0`, usually because the AP IP
  wasn't set when FTL started.
- **Check:** `ip -br addr show wlan0` (expect `192.168.50.1/24`);
  `systemctl is-active pihole-FTL`.
- **Fix:** `sudo systemctl restart rpi-router` (re-sets the IP then restarts FTL).
  Confirm `/etc/dnsmasq.d/*.conf` has a `dhcp-range` for the AP subnet.

## Clients get an IP but no internet at all

**This should now self-repair within ~60 seconds.** From a phone on the
hotspot, the admin **Status** page (`http://192.168.50.1:8088/`) shows the same
verdict and failing check as the commands below, plus the Starlink signal and
any empty allowlist set. From the shell:

```bash
sudo /usr/local/sbin/rpi-router-healthcheck.sh status   # which rung is failing?
journalctl -u rpi-router-healthcheck -n 50 --no-pager    # what has it been doing?
```

If it is *not* repairing, confirm the watchdog is actually running:

```bash
systemctl is-active rpi-router-healthcheck.timer   # must be "active"
sudo systemctl start rpi-router-healthcheck.service # force one pass now
```

Underlying causes and manual equivalents:

- **Upstream (`wlan1`) not associated** — the historic cause of this outage.
  `systemctl status rpi-router-wpa.service` (it is supervised, so it should be
  `active (running)`; `Restart=always` brings it back if it dies).
  Verify credentials in `router.conf`; `journalctl -u rpi-router-wpa -b`.
- **Associated but no default route** (the lease expired — the Pi looks "still
  connected to Starlink" while passing nothing): `ip route` shows no
  `default ... dev wlan1`. Fix: `sudo rpi-router-healthcheck.sh dhcp`.
- **Empty allowlist.** Check the *count*, not just presence:
  `sudo ipset -t list app_whatsapp` → `Number of entries: 0` means all of that
  app's traffic is being dropped. Fix:
  `sudo /usr/local/bin/update-app-whitelists.sh`, then
  `sudo /usr/local/sbin/rpi-router-firewall.sh apply`.
  The router **never falls open by itself** — this stays blocked until repaired.
- **Pi-hole not answering** — routing works but no name resolves. Not
  auto-repaired by design (an FTL restart also drops client DHCP):
  `systemctl status pihole-FTL`.
- **Upstream WAN down** (gateway pings, internet doesn't) — nothing on the Pi
  can fix this; check the Starlink side.
- Emergency, removes the whitelist entirely:
  `sudo /usr/local/sbin/rpi-router-firewall.sh open`.

## Clients drop mid-session, then their phone says the password is wrong

**The password is almost certainly fine.** Android and iOS show "incorrect
password" / "authentication problem" whenever the WPA2 **4-way handshake** is
aborted or times out — they cannot tell a wrong key from a handshake that was
interrupted. So the question is never "what is the password", it is "why did the
handshake fail", and separately "why did the phone get dropped in the first
place".

**Start in the web admin's Wi-Fi log** (`http://192.168.50.1:8088/events`): it
reads the same journal as the commands below and flags in red every device that
associated and then left *without completing its handshake* — exactly the event
its owner reports as a wrong password. Where the handshake lines were captured,
the row also gives the cause from the table below: *it used the wrong password*
or *its replies never arrived (signal or channel)*. Filter by that device and
widen the time window to see whether it is one phone or all of them.

From the shell (the last three work only after the AP config gained a control
socket — re-run `install.sh` if `hostapd_cli` says the socket is missing):

```bash
journalctl -u rpi-router-hostapd -b --no-pager \
  | grep -iE 'deauth|disassoc|EAPOL|handshake|Started|Stopped|restart'
sudo hostapd_cli -i wlan0 all_sta | grep -cE '^([0-9a-f]{2}:){5}'   # station count
iw dev wlan0 info | grep channel      # AP channel
iw dev wlan1 link | grep freq         # upstream channel (2437 = ch6, 2462 = ch11)
dmesg | grep -iE 'brcmfmac|wlan0' | tail -30
sudo iw dev wlan1 scan | grep -A2 -B2 "SSID: $(grep -oP '^AP_SSID="\K[^"]*' /etc/rpi-router/router.conf)"
```

| Journal signature | What it means | Fix |
|---|---|---|
| `disassociated due to inactivity` in bulk | Phones idle for `ap_max_inactivity` are kicked. The Pi Zero W's `brcmfmac` driver cannot deliver hostapd's inactivity poll, so the poll is never answered and the kick is unavoidable at short intervals. | Already raised from 5 min to 30 min. Confirm `ap_max_inactivity=1800` in `/etc/hostapd/hostapd-wlan0.conf`. |
| `did not acknowledge authentication response`, EAPOL timeouts, `deauthenticated due to local deauth request` shortly after `associated` | The handshake is losing frames — weak signal or a jammed channel. This is the "incorrect password" case. | `wpa_pairwise_update_count=8` now gives ~7 s instead of ~3 s. If it persists, move the AP channel (below) and put the USB dongle on a short extension cable away from the board. |
| `Started`/`Stopped`/`Scheduled restart job` for the unit | hostapd is restarting, which deauthenticates **everyone**. | A save in the web admin only restarts the AP when the hotspot's own SSID/password changed. Repeated restarts on their own mean hostapd is crashing — check `dmesg` for the driver. |
| `start request repeated too quickly` | The unit hit its start limit and stays `failed`. | The watchdog now clears this and restarts it within 60 s. Manually: `sudo systemctl reset-failed rpi-router-hostapd && sudo systemctl start rpi-router-hostapd`. |
| `iw dev wlan0 get power_save` says `on` | The AP radio sleeps and misses client handshake frames. `brcmfmac` turns this on by itself. | The setup script and watchdog now clear it. Manually: `sudo iw dev wlan0 set power_save off`. |
| A **second AP with the same SSID** in the `iw scan` output | This is the one genuine wrong-password case: the phone is roaming to a different access point that shares your hotspot's name but not its passphrase. | Rename one of the two networks. |
| `EAPOL-Key timeout`, then `PTKSTART: Retry limit 8 reached` | The phone's handshake replies never arrived: lost frames, not a wrong password. | Same as the EAPOL-timeout row above: channel and dongle placement. |
| `invalid MIC in msg 2/4 of 4-Way Handshake` or `AP-STA-POSSIBLE-PSK-MISMATCH` | The passphrase the phone used really is wrong (or the phone has an old one saved). | Have the user forget the network and re-enter the password from the admin page. |
| `Main process exited, code=killed, status=…` (web log: *hotspot process exited*), then `Scheduled restart job` | **hostapd crashed.** systemd restarts it within 5 s, but every client was deauthenticated, and a phone reconnecting inside that gap reports a wrong password. The watchdog logs each crash: `journalctl -u rpi-router-healthcheck \| grep crashed`. | Capture the evidence below and open an issue; the four crashes seen so far all came within minutes of a boot. |

The first three of those lines exist only since hostapd logs the handshake at
debug level (`logger_stdout_level=1` in the generated config). To see **why a
client left**, read the kernel side as well: the onboard radio's firmware handles
disconnections and hostapd is never told the reason, so `install.sh` turns on the
driver's connection log.

```bash
journalctl -k --no-pager | grep brcmf_notify_connect_status_ap | tail -20
# Lines take this shape (event name, event number, 802.11 reason code):
# ... event DISASSOC_IND (12), reason 8   -> the phone left (reason 8: it was leaving the BSS)
# ... event DEAUTH_IND (6), reason 3      -> the phone left
# ... event DEAUTH (5), reason ...        -> the AP firmware kicked it
```

The reason codes are the standard IEEE 802.11 ones (2 = previous authentication
no longer valid, 4 = inactivity, 8 = station leaving, 15 = 4-way handshake
timeout). If nothing prints, check
`cat /etc/modprobe.d/rpi-router-brcmfmac.conf` and reboot.

**Timestamps around a power cycle are misleading.** The Pi has no real-time
clock: each boot starts from the last saved time and jumps when NTP syncs. The
Wi-Fi log lists events in journal order, so a `hotspot started` row whose time is
*earlier* than the rows below it is the next boot, not a restart. Read the order,
not the clock, around a boot.

**Channel overlap.** Both radios sit on the same board centimetres apart, and the
upstream dongle carries every client's traffic. If the AP and the upstream end up
on overlapping channels, the AP loses frames exactly when a distant phone is
handshaking. The watchdog reports this:

```bash
sudo /usr/local/sbin/rpi-router-healthcheck.sh status | grep -i overlap
```

Fix by setting `AP_CHANNEL` in `/etc/rpi-router/router.conf` to whichever of `1`
or `11` is farther from the upstream's channel, then
`sudo systemctl restart rpi-router.service`. **This restart drops every client
once** — it is the one change that cannot be applied without an outage. The
router never moves the channel by itself for that reason.

## The upstream keeps dropping / needs repeated reboots

This was the original bug and is what the watchdog exists to prevent. If it
recurs, capture evidence **while it is failing**:

```bash
sudo /usr/local/sbin/rpi-router-healthcheck.sh status
systemctl status rpi-router-wpa.service rpi-router-hostapd.service
iw dev wlan1 link; iw dev wlan1 get power_save    # associated? power-save off?
nmcli dev status                                   # wlan0/wlan1 must be "unmanaged"
dmesg | grep -iE 'wlan1|deauth|usb.*(reset|disconnect)' | tail -30
journalctl -u rpi-router-healthcheck -b --no-pager | tail -60
```

Common findings:

- **`systemctl is-enabled dhcpcd` is not `masked`** → dhcpcd is running alongside
  the watchdog's `dhclient`. On the deployed device it raced it for the upstream
  lease, tore routes down on every carrier blip and segfaulted. Re-run
  `install.sh`, which disables and masks it.
- **`power_save: on`** → a classic USB-dongle deauth cause. The supplicant unit
  and the watchdog both disable it; if it keeps coming back, a driver or a udev
  rule is re-enabling it.
- **USB resets in `dmesg`** → power delivery to the dongle. The watchdog will
  unbind/rebind it, but a powered hub or better PSU is the real fix.
- **`wlan1` not `unmanaged`** → NetworkManager is fighting the supplicant; see
  the section below.

## A specific app (e.g. WhatsApp calls) partially fails

- **Cause:** some of the app's IPs aren't in the allowlist.
- **Fix:** watch drops with `rpi-router-firewall.sh status` + `pihole -t` while
  using the app, add the missing domains to the relevant
  `/etc/app-whitelists/*.list`, re-run the updater + `apply`. See
  [SECURITY.md](SECURITY.md#residual-gaps).

## The Clients or Wi-Fi log page is empty

(The Status page shows "—" for anything it cannot read, for the same reasons.)

- **"Cannot read hostapd's control socket"** → the running AP config predates the
  control socket. `grep ctrl_interface /etc/hostapd/hostapd-wlan0.conf`; if it is
  missing, `sudo ./install.sh` then `sudo systemctl restart rpi-router.service`
  (this restart drops clients once, because the config genuinely changed).
- **No devices listed but phones are connected** → check you are looking at the
  right radio: `iw dev` should show `wlan0` as `type AP`.
- **No hostnames, only MACs** → the lease file is missing or the clients did not
  send a hostname. Check `/etc/pihole/dhcp.leases` exists and is non-empty.
- **The event log is always empty** → the journal is not persistent, or hostapd
  logs nothing. Check `journalctl --disk-usage` and
  `journalctl -u rpi-router-hostapd -b --no-pager | tail`. Re-run `install.sh`
  to install `/etc/systemd/journald.conf.d/rpi-router.conf`.
- **Events stop at the last reboot** → same cause; persistence was not applied.
- **History only goes back a day or so** → the journal drop-in still has 8 MB
  files. Every power cut strands one whole file, so frequent power cycles eat
  the cap. `grep SystemMaxFileSize /etc/systemd/journald.conf.d/rpi-router.conf`
  should say `2M`; re-run `install.sh` if not. Many `*.journal~` files in
  `/var/log/journal/*/` are the trace of those power cuts.

## router.lan does not open

`http://192.168.50.1:8088` works but `http://router.lan` doesn't. From a device
on the hotspot, or on the Pi:

```bash
dig +short @192.168.50.1 router.lan          # expect 192.0.2.1
sudo iptables -t nat -S PREROUTING | grep 192.0.2.1   # expect the DNAT to :8088
```

- **The browser searched instead.** Type `http://router.lan` with the
  `http://`; phone browsers treat an unfamiliar ending like `.lan` as a search.
- **`dig` says `0.0.0.0`:** Pi-hole blocked it. This Pi-hole denies every name
  by regex, so the admin name needs an exact allow. `install.sh` adds one;
  check with `sudo pihole-FTL sqlite3 /etc/pihole/gravity.db "select domain,
  enabled from domainlist where domain='router.lan'"`, re-run `install.sh` if it
  is missing, then `sudo pihole reloadlists`.
- **`dig` returns nothing (NXDOMAIN):** FTL hasn't loaded
  `/etc/dnsmasq.d/06-rpi-router-admin.conf` yet. It is read when FTL starts, and
  `rpi-router.service` restarts FTL on every apply:
  `sudo systemctl restart rpi-router.service`, or reboot. It also needs Pi-hole's
  `misc.etc_dnsmasq_d` switched on (see the ipset section in OPERATIONS.md).
- **No DNAT rule:** the firewall predates this feature;
  `sudo /usr/local/sbin/rpi-router-firewall.sh apply`.
- **The phone uses its own DNS** (iCloud Private Relay, a browser's "secure
  DNS"): the name never reaches Pi-hole. Use the numeric address on that device.

## Web admin unreachable

- **Check:** connect **to the hotspot** (not the upstream). `curl -s -o /dev/null
  -w '%{http_code}' http://192.168.50.1:8088` should return `401`.
- **Causes:** service down (`systemctl status rpi-router-web`), or you're on the
  upstream side (by design it's AP-only).
- **Fix:** `sudo systemctl restart rpi-router-web`; check `journalctl -u
  rpi-router-web -b`.

## After `install.sh`, upstream keeps dropping

- **Cause:** NetworkManager still managing `wlan1` and competing with the manual
  supplicant.
- **Check:** `nmcli dev status` — `wlan1` should be `unmanaged`.
- **Fix:** confirm the NM conf lists `wlan1`, `sudo systemctl reload
  NetworkManager`, `sudo systemctl restart rpi-router`.

## Full reset to the pre-install state

Restore from the timestamped backup `install.sh` made:

```bash
ls /etc/rpi-router/backups/                    # pick the newest
# restore the files you need (hostapd.conf, rc.local, crontab, NM conf)
sudo systemctl unmask hostapd dnsmasq          # if you want the old behavior back
```
