# Contributing

Thanks for helping. This is a small project with a few hard rules; the rest is
ordinary pull-request etiquette.

## Before you start

- **Read [docs/DESIGN-INVARIANTS.md](docs/DESIGN-INVARIANTS.md).** The boot,
  hotspot and firewall paths are full of constraints that look like cleanup
  opportunities and are not (never fail open, never restart a running hostapd,
  `systemctl ... --no-block` inside units, and so on). Each one is there because
  its absence caused a real outage.
- For anything bigger than a small fix, **open an issue first** so we can agree
  on the approach before you spend time on it.
- **Security problems do not go in public issues.** See [SECURITY.md](SECURITY.md).

## Setting up

You do not need a Pi, root, or any hardware to work on the code:

```bash
git clone https://github.com/orad86/rpi_router_firewall.git
cd rpi_router_firewall
bash tests/run_all.sh        # ~100 tests against mocked iptables, ipset, hostapd, ...
```

Install `shellcheck` if you can; the static suite runs it when present, and CI
always does. To see and change the web admin without a router:

```bash
python3 tools/demo_server.py      # http://127.0.0.1:8099, fake data, no login
```

## Making a change

1. Fork, then branch from `main` (`fix/short-description` or `feat/short-description`).
2. Keep the change focused, and match the style around it. Python is standard
   library only (no dependencies, by design); shell is bash with `set -uo pipefail`.
3. **Add or update a test.** Behaviour that protects against a past outage should
   get a regression test; the existing suites show how the mocks work
   ([tests/README.md](tests/README.md)).
4. Update the docs the change touches (README, `docs/`, comments that mention
   what you moved or renamed).
5. Run `bash tests/run_all.sh` and make sure it passes.
6. Open a pull request that says **what** changed and **why**, and link the issue.

If your change touches the web admin's look, regenerate the screenshots with
`bash tools/screenshots.sh` and check every image.

## Rules that are not negotiable

- **Never commit real credentials**, SSIDs, MAC addresses or device names. Test
  fixtures use obviously fake values (`Example-Hotspot`, `example-pass-1`).
- **Never fail open.** An empty allowlist stays closed and is repaired in place.
- The admin UI's status, client and log views are **read-only and metadata-only**:
  no packet capture, no per-site history, no restart/reboot/firewall buttons.
- No new runtime dependencies for the web admin or the scripts without a very
  good reason.

## Reporting bugs

Use the bug template. The most useful details: what you expected, what happened,
the output of `sudo rpi-router-healthcheck.sh status`, your Pi model, and OS
version. **Remove Wi-Fi names, passwords and MAC addresses first.**

By contributing you agree your work is released under the [MIT License](LICENSE).
