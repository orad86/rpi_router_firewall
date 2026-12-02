# Security Model

## Goal

Restrict client devices on the hotspot to a **whitelist of approved apps**, and
prevent users from bypassing that whitelist. "Bypass" specifically includes
VPNs, DNS-over-HTTPS/TLS, using an alternate DNS server, and connecting directly
to an IP address.

## Why DNS-only filtering was not enough

The earlier deployment allowed all forwarding and filtered only via Pi-hole DNS.
That is trivially bypassed:

| Bypass | Why it worked before |
|---|---|
| VPN (WireGuard/OpenVPN/IPSec) | Tunnel to any server IP; Pi-hole never sees the inner traffic |
| Direct IP | No DNS lookup at all; open forwarding allowed any destination |
| DoH (DNS over HTTPS) | Resolves over 443 to a public resolver, invisible to Pi-hole |
| Alternate DNS (8.8.8.8) | Client simply ignores Pi-hole |

A DNS blocklist/allowlist is advisory. Real enforcement must happen at the IP
layer.

## Enforcement design (defense in depth)

Implemented in `rpi-router-firewall.sh enforce`:

1. **Default-DROP forwarding.** `FORWARD` policy is DROP; a client packet is
   allowed out only if it matches an explicit rule. IPv6 forwarding is dropped
   entirely (the allowlist is IPv4-only, so v6 would be an open hole).

2. **Destination-IP allowlist.** Forwarding is accepted only to IPs in the
   `app_*` ipsets, which are populated from the whitelisted domains **resolved
   through Pi-hole** (so the allowed IPs are exactly the ones clients receive). A
   VPN/direct-IP/DoH connection to any other address hits the DROP policy — this
   is the core control, and it works **even for a VPN running over port 443**,
   because the *destination IP* isn't whitelisted.

3. **Forced DNS.** All client `:53` traffic is `REDIRECT`ed to Pi-hole, so
   clients cannot use an alternate resolver, and the ipset stays in sync with
   what clients actually resolve. DNS-over-TLS (`853`) is dropped; DoH (`443` to
   a public resolver) is denied by the allowlist in (2).

4. **Explicit VPN transport blocks.** ESP (proto 50), GRE (proto 47), IKE
   (500/4500), L2TP (1701), WireGuard (51820), OpenVPN (1194 TCP/UDP), PPTP
   (1723) are dropped ahead of the allowlist — a belt-and-suspenders layer that
   kills common VPNs even if aimed at an allowlisted IP.

## Residual gaps (honest limitations)

- **Whitelist completeness.** Apps that use many/rotating IPs (WhatsApp
  voice/video, large CDNs) may have calls/media fail if those IPs aren't in the
  allowlist. Tuning is expected — see
  [OPERATIONS.md](OPERATIONS.md#whitelist-tuning-important). Broaden the `.list`
  files (e.g. Meta AS32934 ranges) until legitimate use passes.
- **Obfuscated VPN over an allowlisted IP + allowlisted port.** If a VPN could
  route through an IP that is in the allowlist (e.g. abusing a whitelisted CDN as
  a relay) on 443, IP-level rules can't distinguish it. This is a fundamental
  limit of IP allowlisting; mitigated only by keeping the allowlist tight.
- **The allowlist is only as trustworthy as DNS resolution.** Forced DNS +
  resolving through Pi-hole closes the obvious holes, but DNS cache poisoning
  upstream is out of scope.

## Admin interface

- **Binding:** the web admin binds to `192.168.50.1:8088` **only**, so it is
  unreachable from the upstream side; the upstream `INPUT` allow-list (below)
  drops it as a second layer.
- **Friendly address (`http://router.lan`):** Pi-hole answers the name with
  `192.0.2.1` (TEST-NET-1, reserved and never routed), and a `nat PREROUTING`
  DNAT sends **only** `-i wlan0` port-80 traffic for that address to the admin.
  Everything else aimed at it is REJECTed in `FORWARD`, so it can't leak
  upstream. This adds no listener, no address and no reachability that
  `192.168.50.1:8088` didn't already have. The name is an exact allow in
  Pi-hole, which denies every other non-app name. Like the numeric address it is
  plain HTTP, so on an open hotspot the login still travels in the clear.
- **AuthN:** HTTP Basic against a **PBKDF2-HMAC-SHA256** hash (200k iterations,
  per-install random salt) in `/etc/rpi-router/webadmin.conf` (root, `600`).
  Verified with `hmac.compare_digest` (constant-time). Plaintext is never stored.
- **AuthZ:** single admin account; the server runs as root and is the only writer
  of `router.conf`, then applies via `systemctl restart`.
- **Input validation:** SSID (1–32 UTF-8 bytes) and PSK (8–63 ASCII characters;
  non-ASCII is refused because the limit is in bytes and hostapd rejects longer
  keys, which would leave the hotspot down) are length-checked, and any value containing `" ` `` ` `` `$` `\` or a newline
  is rejected — this is what makes it safe for the setup script to `source`
  `router.conf`. Enforced in the web layer and re-checkable in the shell layer.

- **CSRF:** the browser re-sends Basic credentials on every request to the host,
  including a form POST that another website's page makes for the admin. The save
  endpoint therefore requires (a) a token embedded in the settings form, which a
  foreign page cannot read, and (b) an `Origin`/`Referer` that names this host.
  Without both, it answers 403 and changes nothing.
- **Response headers:** every response carries a CSP (`default-src 'none'`, no
  script, no frames, `form-action 'self'`), `X-Frame-Options: DENY`, `nosniff`,
  `Cache-Control: no-store` and `Referrer-Policy: same-origin`. The pages use no
  JavaScript.
- **Login cost and abuse:** a successful login is cached by header (PBKDF2 at 200k
  iterations is about a second on a Pi Zero), five failed logins from an address
  in a minute earn a `429` for the rest of that minute, request bodies are capped
  at 4 KB, and each connection has a 10 s socket timeout.
- **Process sandbox:** `rpi-router-web.service` stays root (it writes `/etc` and
  restarts a unit) but runs with `NoNewPrivileges`, `PrivateTmp`, `ProtectHome`,
  kernel/cgroup protection and a restricted address-family set.

## Access to the router itself (INPUT)

The firewall also decides what may talk **to the Pi**, not just through it, in
both `enforce` and `open` mode. `INPUT` policy stays ACCEPT (so a mistake cannot
lock you out of an interface the script does not know), and each radio gets an
explicit allow-list ending in a DROP:

| Side | Allowed | Everything else |
|---|---|---|
| Upstream (`wlan1`, untrusted) | replies to what the Pi started, DHCP, ping; SSH and mDNS only if `SSH_FROM_UPSTREAM=1` | dropped (IPv4 and IPv6) |
| Hotspot (`wlan0`) | DNS, DHCP, Pi-hole UI (80), web admin (8088), ping, SSH unless `ADMIN_SSH_FROM_AP=0` | dropped |

Set `ADMIN_SSH_FROM_AP=0` if you do not want hotspot clients to be able to reach
SSH. Use key-based SSH either way and change the default `pi` password.

## Open hotspot mode

`AP_OPEN="1"` (a radio button in the web admin, or the key in `router.conf`)
broadcasts the hotspot with **no Wi-Fi password**, so users never meet a password
prompt. It is a deliberate admin action; the default is WPA2.

What does **not** change: the IP-layer allowlist, forced DNS, the VPN blocks and
default-DROP forwarding all apply to every client exactly as before. Open mode
removes the door lock, not the filter.

What it costs:

| Consequence | Detail |
|---|---|
| Anyone in range can join | There is no admission control at all — `macaddr_acl` is off and the DHCP pool is 41 addresses (`192.168.50.10–50`), so a stranger can also exhaust it. |
| No per-client encryption | WPA2 gives each station its own key; an open network has none. Every client can passively read every other client's traffic over the air, including traffic that would otherwise be private on the LAN. |
| The admin login is exposed | HTTP Basic already travels in the clear (below). On WPA2 that is only reachable by another *associated* client; on an open network it is readable by anyone in range with a passive radio, with no association at all. |
| Whitelisted-app traffic is still visible | The apps themselves use TLS, so contents stay encrypted, but who talks to what and when becomes observable. |

Recommendations: treat it as temporary, switch protection back on afterwards, and
**change the admin password** if you logged into the web admin while the hotspot
was open. Every admin page shows a persistent banner while the mode is active.

## Client visibility (web admin)

The admin UI can list associated stations and the AP's Wi-Fi event history. Both
are **read-only** and derived from data the router already holds:

- `hostapd_cli all_sta` over hostapd's control socket (`/var/run/hostapd`, root).
- Pi-hole's DHCP lease file, for the hostname and IP behind each MAC.
- The `rpi-router-hostapd` journal, for connect/disconnect/deauth events.

No new logging of client *traffic* is introduced: there is no packet capture, no
per-site history, and no record of DNS queries (Pi-hole keeps those separately,
under its own retention). What is exposed is association metadata — which device,
when, how strong, how much data, and why it left. Anyone who can log into the
admin UI can see it, which is the same boundary that already permits changing
both Wi-Fi passwords.

Event history persists across reboots (`Storage=persistent`, capped at 192 MB (2 MB files) by
`install.sh`), so a complaint reported the next morning can still be diagnosed.

### Known admin-interface risk

- **HTTP Basic over plain HTTP.** Credentials travel base64-encoded over the LAN.
  Another client on the (WPA2-encrypted) hotspot could ARP-spoof and capture
  them. Accepted for a private, admin-only network on the AP-side bind. A future
  hardening is a self-signed TLS socket (`ssl.SSLContext`) — not implemented.
  **In open-hotspot mode this is materially worse**: with no link-layer
  encryption the login is readable by anyone in range without associating at
  all. Change the admin password afterwards if you used it while open.

## Secrets handling

- Live Wi-Fi credentials exist only in root-owned `600` files on the Pi
  (`/etc/rpi-router/router.conf`, `hostapd-wlan0.conf`, `wpa_supplicant-wlan1.conf`).
- The repository ships **placeholders only** (`config/router.conf.example`);
  `.gitignore` blocks committing any real `router.conf`/`webadmin.conf`.
- The admin password is stored only as a salted hash.

## Trust boundaries

| Zone | Trust | Notes |
|---|---|---|
| Upstream Wi-Fi (`wlan1`) | untrusted | NAT'd; cannot reach the admin UI |
| The Pi itself | trusted | root-owned config + services |
| Hotspot clients (`wlan0`) | **restricted** | default-DROP; whitelist only; can reach admin UI + DNS/DHCP |
