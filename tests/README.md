# Tests

Run everything (no root, no hardware required):

```bash
bash tests/run_all.sh
```

## Suites

| File | Kind | Covers |
|---|---|---|
| `test_syntax.sh` | static | `bash -n` on every `*.sh`; `shellcheck` if installed; `py_compile` for the web admin; every `__PLACEHOLDER__` in a systemd unit has a matching `sed` in `install.sh`; units have the required sections and absolute `Exec*` paths; every relative link in the Markdown docs resolves; no live config, key or image is tracked by git |
| `test_firewall.sh` | integration (mocked) | `rpi-router-firewall.sh` with fake `iptables`/`ip6tables`/`ipset` on `PATH`; asserts the enforce ruleset really is default-DROP + forced-DNS + VPN-blocks + allowlist, that `INPUT` closes the Pi's own services to the upstream side (with the SSH switches), that `open` rolls back, that `apply` dispatches on the mode file, and — the key regression — that an ipset which **exists but is empty** is detected, reported, and **does not** cause a fail-open |
| `test_setup.sh` | behavioural (mocked) | `rpi-router-setup.sh`, the boot/apply entrypoint. Asserts the generated hostapd config (channel, control socket, inactivity limit, EAPOL retry counts, verbatim passphrase, `600`) and — the key regression — that a re-run whose AP config is **unchanged** does not stop, kill, or bounce the hotspot, while a changed hotspot password or a dead unit does restart it. Also covers `AP_CHANNEL` validation and the `AP_OPEN` (no-password) mode |
| `test_healthcheck.sh` | behavioural (mocked) | The watchdog's escalating ladder. Mocks `ip`/`wpa_cli`/`iw`/`nmcli`/`hostapd_cli`/`ping`/`dig`/`iptables`/`ipset`/`systemctl` and drives each failure the outage actually produced: dead hotspot, missing AP address, dead supplicant, wedged dongle, expired lease, NM stealing a radio, empty allowlist, missing rules, DNS down. Asserts the *chosen repair*, both restart cooldowns, that `status` mutates nothing, that it never falls open / never restarts Pi-hole, and that it **never restarts a running hostapd** |
| `test_webadmin.py` | unit | `webadmin.py` functions: WPA2 length + shell-metachar validation, `KEY=VALUE` read, config rewrite (targets only, preserves comments, `600` perms), PBKDF2 auth, the CSRF origin check, ASCII-only PSKs, the login throttle, and the view parsers — `hostapd_cli all_sta`, DHCP leases, hostapd journal lines, and the handshake-failure annotation that distinguishes a real "wrong password" from an aborted handshake |
| `test_webadmin_http.py` | e2e (in-process) | Starts the real HTTP handler on an ephemeral port with stub configs; checks 401/200, prefilled SSIDs, POST-save updates config, invalid input rejected, 404s, the Clients and Wi-Fi log pages (including a missing control socket), the journal time-window allowlist and MAC validation, and the open/WPA2 toggle with its warning banner, CSRF refusal (missing/wrong token, foreign `Origin`/`Referer`), the body cap, security headers on every response, and that no page needs script (the CSP forbids it) |

## How the mocks work

- **Firewall test** puts tiny fake commands in a temp dir at the front of `PATH`
  that log their arguments; the script's file paths are redirected with
  `RPI_ROUTER_CONF` / `RPI_ROUTER_MODE_FILE` / `RPI_ROUTER_SNAPSHOT` env vars, so
  no root or real netfilter is touched. Assertions grep the captured command log.
- **Healthcheck test** does the same, but the mocks are *driven by `MOCK_*` env
  vars* so one set of fakes can express many worlds — e.g. `MOCK_ASSOC=0`
  (supplicant down), `MOCK_HAS_ROUTE=0` (lease expired but still associated),
  `MOCK_COUNT_DEFAULT=0` (allowlist emptied), `MOCK_PING_GW=1 MOCK_PING_NET=0`
  (upstream WAN down, which must *not* trigger a repair). Paths are redirected
  with `RPI_ROUTER_CONF` / `RPI_ROUTER_STATE_DIR` / `RPI_ROUTER_UPDATER` /
  `RPI_ROUTER_FIREWALL`, and timing knobs (`RPI_ROUTER_RECYCLE_AFTER`,
  `RPI_ROUTER_RESTART_COOLDOWN`) make the escalation testable in milliseconds.
- **Setup test** mocks the same way, with `RPI_ROUTER_HOSTAPD_CONF` /
  `RPI_ROUTER_WPA_CONF` pointing the generated radio configs at a temp dir and
  `sleep` stubbed to a no-op. `systemctl is-active` answers from
  `MOCK_HOSTAPD_ACTIVE`, because whether the AP is already running is half of
  the idempotence decision under test.
- **Web admin HTTP test** points `webadmin.CONF`/`WEBCONF`/`LEASES` at temp files
  and monkeypatches `subprocess.run` so `systemctl` is never called. It also
  replaces `webadmin.run_cmd` with a stub returning canned `hostapd_cli` and
  `journalctl` output, so the client and event views are exercised on a machine
  with neither binary — and the recorded argv lets a test assert what was asked
  of `journalctl`.

## What is NOT covered by automated tests

Anything requiring the radios or a real client device: actual AP association,
DHCP leasing, real packet forwarding/drops, and per-app reachability. These are
validated by the **on-device smoke test** (see `docs/OPERATIONS.md` health
checklist) and by exercising apps from a connected client.
