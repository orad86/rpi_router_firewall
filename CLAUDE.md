# CLAUDE.md

Guidance for AI coding agents working in this repo. Humans: see
[README.md](README.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

**Read [docs/DESIGN-INVARIANTS.md](docs/DESIGN-INVARIANTS.md) before touching the
boot path, the hotspot path or the firewall.** It lists the invariants (never
fail open, never restart a running hostapd, `--no-block` systemctl calls, …) and
the outage behind each one.

## Essentials

- Raspberry Pi OS 13 "trixie" on a Pi Zero W; stdlib-only Python 3.13; bash.
- Test before pushing: `bash tests/run_all.sh` (no root or hardware needed).
- **Never commit real Wi-Fi credentials.** Only `config/router.conf.example`
  (placeholders) is tracked; test fixtures use obvious fakes.
- Config is the single source of truth: `/etc/rpi-router/router.conf`.
- The admin UI is read-only for status/clients/logs; no restart, reboot or
  firewall buttons. See the invariants doc.
- Follow the contribution flow in [CONTRIBUTING.md](CONTRIBUTING.md): issue →
  branch → PR; never push to `main`.
- The device can drift from the repo — when in doubt, check the device
  (`systemctl`, `iptables -S`, `ipset list -n`) before assuming.
