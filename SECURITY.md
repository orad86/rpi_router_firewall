# Security Policy

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Use GitHub's private reporting instead: on the repository page choose
**Security → Report a vulnerability**. Include what you found, how to reproduce
it, and the impact you expect. You will get an acknowledgement within a few days;
this is a volunteer project, so fixes follow as time allows. Reports are credited
in the release notes unless you ask otherwise.

## Scope

In scope: the scripts, the systemd units, the web admin and the firewall rules in
this repository, for example:

- a way for a hotspot client to bypass the allowlist (VPN, DNS, IPv6, a gap in
  `INPUT` or `FORWARD`);
- a way to reach or change the admin without the password (including CSRF,
  injection into the generated configs, or reading the credentials);
- anything that makes the router fail open.

Out of scope: the limits already documented in
[docs/SECURITY.md](docs/SECURITY.md#residual-gaps-honest-limitations) (such as an
allowlisted CDN used as a relay), attacks that need root on the Pi, physical
access, and vulnerabilities in Pi-hole, hostapd, or Raspberry Pi OS themselves
(report those upstream).

## Supported versions

Only the latest release receives fixes.

## If you run this

Change the default `pi` password and prefer SSH keys, keep the hotspot protected
(WPA2) unless you accept the trade-offs in
[docs/SECURITY.md](docs/SECURITY.md#open-hotspot-mode), and never put real Wi-Fi
credentials in an issue, a pull request or a log you share.
