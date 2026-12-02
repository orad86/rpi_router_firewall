#!/usr/bin/env python3
# ============================================================================
# webadmin.py — tiny admin web UI: router status + the Wi-Fi credentials
# ----------------------------------------------------------------------------
# Installed to /opt/rpi-router/webadmin.py, run as root by rpi-router-web.service.
#
# Pages: Status (/, read-only health dashboard), Clients, Wi-Fi log, Settings.
# Settings lets an admin edit the two Wi-Fi connections
#   - "Starlink" = the UPSTREAM the Pi joins for internet   (HOTSPOT_SSID/PASS)
#   - "Hotspot"  = the AP the Pi broadcasts for clients      (AP_SSID/PASS)
# by rewriting the single-source-of-truth config /etc/rpi-router/router.conf and
# restarting rpi-router.service to apply.
#
# Uses ONLY the Python standard library (no Flask/pip) — the Pi Zero has
# python3 preinstalled and nothing else.
#
# Security posture (private LAN, admin-only):
#   - Bound to the AP IP only (see main()) so the upstream side can't reach it.
#   - HTTP Basic auth against a PBKDF2 hash in /etc/rpi-router/webadmin.conf.
#   - All input is validated (WPA2 length rules) and rejects shell-metacharacters,
#     because router.conf is `source`d by bash.
# ============================================================================
# Layout of this file, top to bottom:
#   config + constants -> config read/write -> validation -> CSRF + throttling
#   -> auth -> read-only data sources (hostapd, leases, journal, watchdog)
#   -> formatting helpers -> CSS and page templates -> view renderers
#   -> Handler (routes, security headers) -> main()
# One file on purpose: it deploys as a single script with no dependencies.
# ============================================================================

import base64
import hashlib
import hmac
import html
import os
import re
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

CONF = "/etc/rpi-router/router.conf"
WEBCONF = "/etc/rpi-router/webadmin.conf"
PORT = 8088

# Read-only data sources for the client/usage views.
#   - hostapd's control socket: who is associated right now (it exists because
#     rpi-router-setup.sh generates ctrl_interface into the AP config).
#   - Pi-hole's DHCP leases: the hostname/IP behind each MAC.
#   - the journal: the AP's own account of every connect, disconnect and deauth.
HOSTAPD_CTRL = "/var/run/hostapd"
LEASES = "/etc/pihole/dhcp.leases"
LEASES_FALLBACK = "/var/lib/misc/dnsmasq.leases"
JOURNAL_UNIT = "rpi-router-hostapd"
HOSTAPD_UNIT = JOURNAL_UNIT + ".service"

# Read-only sources for the status dashboard.
#   - the watchdog's state + last rung-by-rung report (tmpfs, rewritten every 60 s)
#   - the persisted firewall mode, and the watchdog's own journal
STATE_DIR = "/run/rpi-router"
MODE_FILE = "/etc/rpi-router/firewall.mode"
HEALTH_UNIT = "rpi-router-healthcheck"
VERSION_FILE = "/opt/rpi-router/VERSION"
WATCHDOG_STALE = 180  # seconds: three missed 60 s ticks

# The four keys the UI is allowed to edit (label + form field name).
FIELDS = [
    ("HOTSPOT_SSID", "up_ssid", "Starlink (upstream) network name", "ssid"),
    ("HOTSPOT_PASS", "up_pass", "Starlink (upstream) password", "psk"),
    ("AP_SSID", "ap_ssid", "Hotspot (broadcast) network name", "ssid"),
    ("AP_PASS", "ap_pass", "Hotspot (broadcast) password", "psk"),
]

# Characters that must never reach a bash-`source`d, double-quoted value.
FORBIDDEN = set('"`$\\\n\r')

# Time windows the event log offers. An allowlist, not free text: the value is
# passed to journalctl.
SINCE_CHOICES = {
    "1h": "-1h",
    "24h": "-24h",
    "7d": "-7d",
    "boot": None,  # journalctl -b
}
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


# --- config parsing / writing ----------------------------------------------
def read_kv(path):
    """Plain KEY=VALUE parser matching the shell-`source`able format
    (KEY="value" with optional trailing '# comment'). Does NOT source/exec."""
    d = {}
    try:
        with open(path) as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                v = v.strip()
                if v.startswith('"'):
                    # Quoted: take content up to the closing quote (a trailing
                    # '# comment' or a '#' inside the quotes is handled correctly).
                    v = v[1:].split('"', 1)[0]
                else:
                    # Unquoted: drop any inline comment, then trim.
                    v = v.split("#", 1)[0].strip()
                d[k.strip()] = v
    except FileNotFoundError:
        pass
    return d


def write_values(path, updates):
    """Rewrite router.conf, replacing only the given KEYs, preserving every
    other line (comments, fixed params). Atomic + chmod 600."""
    with open(path) as f:
        lines = f.readlines()
    remaining = dict(updates)
    out = []
    for line in lines:
        stripped = line.lstrip()
        replaced = False
        if "=" in stripped and not stripped.startswith("#"):
            key = stripped.split("=", 1)[0].strip()
            if key in remaining:
                indent = line[: len(line) - len(stripped)]
                out.append(f'{indent}{key}="{remaining.pop(key)}"\n')
                replaced = True
        if not replaced:
            out.append(line)
    # Append any keys that weren't already present.
    for key, val in remaining.items():
        out.append(f'{key}="{val}"\n')

    tmp = path + ".tmp"
    # Created 0600 from the start: a write-then-chmod leaves the passwords
    # world-readable for an instant under the default umask.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.writelines(out)
    os.chmod(tmp, 0o600)  # also covers a stale tmp that already existed
    os.replace(tmp, path)


# --- validation ------------------------------------------------------------
def valid(kind, value):
    if any(c in FORBIDDEN for c in value) or not value.isprintable():
        return False
    if kind == "ssid":
        return 1 <= len(value.encode("utf-8")) <= 32
    if kind == "psk":
        # WPA2-PSK: 8-63 ASCII characters. ASCII only, because the limit is in
        # bytes: 63 accented characters pass a character count at 126 bytes,
        # hostapd then rejects the config and the hotspot stays down.
        return value.isascii() and 8 <= len(value) <= 63
    return False


# --- CSRF + login throttling -------------------------------------------------
# Basic auth is re-sent by the browser on EVERY request to this host, including
# a form POST that another website's page makes on the admin's behalf. So the
# save endpoint also needs something a foreign page cannot know: a token embedded
# in the settings form (the same-origin policy stops other sites reading it).
CSRF_SECRET = os.urandom(32)  # per process; a restart just expires open forms


def csrf_token():
    return hmac.new(CSRF_SECRET, b"save", hashlib.sha256).hexdigest()


def origin_ok(origin, referer, host):
    """A browser POST names where it came from. Refuse a foreign origin; allow a
    request that names none (curl), because the token still has to match."""
    src = origin or referer
    if not src:
        return True
    return urlparse(src).netloc == host


MAX_BODY = 4096                  # the form is four short fields
FAIL_LIMIT, FAIL_WINDOW = 5, 60  # failed logins per client IP per minute
_fails = {}                      # ip -> [count, window start]
_auth_ok = {}                    # sha256(Authorization header) -> WEBCONF mtime


def throttled(ip, now=None):
    now = time.monotonic() if now is None else now
    rec = _fails.get(ip)
    if not rec or now - rec[1] > FAIL_WINDOW:
        return False
    return rec[0] >= FAIL_LIMIT


def note_failure(ip, now=None):
    now = time.monotonic() if now is None else now
    rec = _fails.get(ip)
    if not rec or now - rec[1] > FAIL_WINDOW:
        _fails[ip] = [1, now]
    else:
        rec[0] += 1


# --- auth ------------------------------------------------------------------
def check_auth(header):
    """Verify HTTP Basic credentials against the PBKDF2 hash in WEBCONF.
    Stored format: ADMIN_PBKDF2=<algo>$<iterations>$<salt_hex>$<hash_hex>."""
    wc = read_kv(WEBCONF)
    stored = wc.get("ADMIN_PBKDF2", "")
    want_user = wc.get("ADMIN_USER", "admin")
    if not header or not header.startswith("Basic ") or "$" not in stored:
        return False
    try:
        decoded = base64.b64decode(header[6:]).decode("utf-8", "replace")
        user, _, pw = decoded.partition(":")
        algo, iters, salt_hex, want_hex = stored.split("$")
        got = hashlib.pbkdf2_hmac(algo, pw.encode(), bytes.fromhex(salt_hex), int(iters))
    except Exception:
        return False
    return hmac.compare_digest(user, want_user) and hmac.compare_digest(
        got.hex(), want_hex
    )


# --- read-only data sources -------------------------------------------------
def run_cmd(argv, timeout=5):
    """Run a read-only command and return its stdout ('' on any failure).

    Every caller is a diagnostic view: a missing binary, a dead socket or a slow
    journal must degrade into an empty page, never into a traceback or a hang.
    Tests monkeypatch this one function instead of the whole subprocess module.
    """
    try:
        p = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, check=False
        )
        return p.stdout or ""
    except Exception:  # noqa: BLE001 - missing binary, timeout, permissions
        return ""


def parse_all_sta(text):
    """Parse `hostapd_cli all_sta` into {mac: {field: value}}.

    Output is a MAC on its own line followed by `key=value` lines, repeated.
    Unknown keys are kept; missing ones are simply absent, because the field set
    differs between hostapd versions and drivers.
    """
    stations, cur = {}, None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if MAC_RE.match(line.lower()):
            cur = line.lower()
            stations[cur] = {}
        elif cur and "=" in line:
            k, _, v = line.partition("=")
            stations[cur][k.strip()] = v.strip()
    return stations


def parse_leases(text):
    """Parse dnsmasq/Pi-hole `dhcp.leases` into {mac: (ip, hostname)}.

    Format: `<expiry> <mac> <ip> <hostname> <client-id>`. A hostname of '*'
    means the client did not send one.
    """
    out = {}
    for raw in text.splitlines():
        parts = raw.split()
        if len(parts) < 4:
            continue
        mac, ip, hostname = parts[1].lower(), parts[2], parts[3]
        if not MAC_RE.match(mac):
            continue
        out[mac] = (ip, "" if hostname == "*" else hostname)
    return out


def read_leases():
    for path in (LEASES, LEASES_FALLBACK):
        try:
            with open(path) as f:
                return parse_leases(f.read())
        except OSError:
            continue
    return {}


# What each hostapd log line means, tested IN THIS ORDER, most specific first.
# Anchored on a distinctive fragment rather than the whole line, because the
# prefix (timestamp, host, "hostapd[pid]: wlan0: ") varies.
#
# Order is load-bearing: "disassociated" CONTAINS the substring "associated", so
# a naive association test would classify every inactivity kick as a connect.
# Every leave-reason is therefore matched before the join, and the join itself is
# anchored on hostapd's ": associated" (never ": disassociated").
#
# The first four come from the handshake debug lines (logger_stdout_level=1) and
# are the only ones of those worth reading: they say WHY a handshake failed.
# "invalid MIC" / PSK-MISMATCH is a genuinely wrong passphrase; an EAPOL-Key
# timeout is lost frames. `_lost` rows are markers only — they are consumed by
# annotate_handshake_failures and never shown.
_EVENT_PATTERNS = [
    ("invalid MIC", "badpass", "wrong password (the key it sent does not match)"),
    ("AP-STA-POSSIBLE-PSK-MISMATCH", "badpass", "wrong password (the key it sent does not match)"),
    ("EAPOL-Key timeout", "_lost", "handshake reply never arrived"),
    ("PTKSTART: Retry limit", "_lost", "handshake retries exhausted"),
    ("did not acknowledge authentication response", "rf", "no reply to the auth response"),
    ("did not acknowledge association response", "rf", "no reply to the assoc response"),
    ("disassociated due to inactivity", "kicked", "idle too long (inactivity)"),
    ("deauthenticated due to inactivity", "kicked", "idle too long (inactivity)"),
    ("deauthenticated due to local deauth request", "kicked", "deauthenticated by the AP"),
    ("disassociated", "disconnected", "disassociated"),
    ("deauthenticated", "disconnected", "deauthenticated"),
    ("AP-STA-DISCONNECTED", "disconnected", "disconnected"),
    ("WPA: pairwise key handshake completed", "handshake", "key handshake completed"),
    ("group key handshake completed", "handshake", "group key handshake completed"),
    (": associated", "connected", "associated"),
    ("AP-STA-CONNECTED", "connected", "authorized"),
]

# AP-wide lifecycle lines (no station involved). A restart here deauthenticates
# every client at once, so it belongs in the same timeline as the per-client
# events — it is usually the explanation for a burst of them.
_UNIT_PATTERNS = [
    ("Start request repeated too quickly", "ap", "hotspot hit its start limit and stopped"),
    # systemd's record of WHY hostapd died ("code=killed, status=11/SEGV"). The
    # detail is filled in from the line itself — see parse_journal_events.
    ("Main process exited", "ap", "hotspot process exited"),
    ("Scheduled restart job", "ap", "hotspot is being restarted (it exited)"),
    ("Started ", "ap", "hotspot started"),
    ("Stopping ", "ap", "hotspot stopping"),
    ("Stopped ", "ap", "hotspot stopped"),
]

_MAC_IN_LINE = re.compile(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b")
_EXIT_CAUSE = re.compile(r"(code=[\w-]+, status=\S+)")


def parse_journal_events(text):
    """Turn `journalctl -o short-iso -u rpi-router-hostapd` into event rows.

    Returns a list of dicts: ts, mac (None for AP-wide events), kind, detail.
    Lines that match nothing are dropped — hostapd is chatty at startup and the
    page is for answering "what happened to this phone", not for tailing logs.
    """
    rows = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        ts = line.split(" ", 1)[0] if line[:4].isdigit() else ""
        mac_match = _MAC_IN_LINE.search(line)
        mac = mac_match.group(1).lower() if mac_match else None

        matched = None
        for needle, kind, detail in _EVENT_PATTERNS:
            if needle in line:
                matched = (kind, detail)
                break
        if matched is None and mac is None:
            for needle, kind, detail in _UNIT_PATTERNS:
                if needle in line:
                    matched = (kind, detail)
                    break
        if matched is None:
            continue
        kind, detail = matched
        if detail == "hotspot process exited":
            cause = _EXIT_CAUSE.search(line)
            if cause:
                detail = f"{detail} ({cause.group(1)})"
        rows.append({"ts": ts, "mac": mac, "kind": kind, "detail": detail})
    return rows


# What a flagged leave says, by what the handshake debug lines showed. Every
# variant keeps "before the handshake completed" so the row reads the same way
# whether or not the debug lines were captured.
_FAILED_SUFFIX = {
    None: " before the handshake completed",
    "lost": " before the handshake completed — its replies never arrived "
            "(signal or channel), not a wrong password",
    "badpass": " before the handshake completed — it used the wrong password",
}


def annotate_handshake_failures(rows):
    """Flag the disconnects that a phone reports as "incorrect password".

    A station that associates and then leaves WITHOUT ever completing its
    pairwise key handshake did not necessarily fail on the passphrase — its
    4-way handshake may have been aborted or timed out. Phones cannot tell those
    apart and blame the password, which is the complaint this feature exists to
    explain. Where hostapd's debug lines say which it was, the flagged row
    carries `cause`: "badpass" (invalid MIC — really the wrong password) or
    "lost" (EAPOL-Key timeout — frames lost to signal/channel).

    `rows` must be in chronological order. Flagged rows are annotated in place;
    the returned list drops the internal `_lost` markers and the duplicate
    report hostapd makes of one wrong-password attempt.
    """
    pending = {}  # mac -> cause seen since its last un-completed `associated`
    out = []
    for row in rows:
        mac, kind = row.get("mac"), row.get("kind")
        if kind == "_lost":
            if mac in pending and pending[mac] is None:
                pending[mac] = "lost"
            continue
        if not mac:
            out.append(row)
            continue
        if kind == "connected" and row["detail"] == "associated":
            pending[mac] = None
        elif kind == "handshake":
            pending.pop(mac, None)
        elif kind == "badpass":
            # hostapd reports one bad attempt twice ("invalid MIC" and the
            # PSK-MISMATCH event); show it once per association.
            if pending.get(mac) == "badpass":
                continue
            if mac in pending:
                pending[mac] = "badpass"
        elif kind in ("disconnected", "kicked", "rf"):
            if mac in pending:
                cause = pending.pop(mac)
                row["failed_handshake"] = True
                row["cause"] = cause
                row["detail"] += _FAILED_SUFFIX[cause]
        out.append(row)
    return out


# --- status dashboard sources -----------------------------------------------
# The watchdog (rpi-router-healthcheck.timer) already judges the router every
# 60 s and leaves its verdict on tmpfs. The dashboard reads that rather than
# re-running the ladder: the ladder pings and may repair, and a page view must
# never do either.
_LADDER_LINE = re.compile(r"^\s*\[\s*(ok|warn|FAIL)\s*\]\s?(.*)$")
_LADDER_TONE = {"ok": "ok", "warn": "warn", "FAIL": "fail"}


def read_text(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def parse_ladder_report(text):
    """`last-report.txt` ("  [ ok ] msg" / "[warn]" / "[FAIL]") -> [(tone, msg)]."""
    out = []
    for raw in text.splitlines():
        m = _LADDER_LINE.match(raw)
        if m:
            out.append((_LADDER_TONE[m.group(1)], m.group(2).strip()))
    return out


def read_watchdog(now=None):
    """The watchdog's last verdict: healthy (True/False, None = no report yet
    this boot), age of its last report in seconds (None if unknown), checks."""
    state = read_kv(os.path.join(STATE_DIR, "healthcheck.state"))
    report = os.path.join(STATE_DIR, "last-report.txt")
    try:
        age = (time.time() if now is None else now) - os.path.getmtime(report)
        age = max(age, 0)  # no RTC: the clock can jump backwards past the mtime
    except OSError:
        age = None
    healthy = state.get("healthy")
    return {
        "healthy": None if healthy is None else healthy == "1",
        "age": age,
        "checks": parse_ladder_report(read_text(report)),
    }


def parse_iw_link(text):
    """`iw dev <if> link` -> {} (unknown), {"connected": False}, or
    {"connected": True, "ssid", "freq", "signal"}."""
    if not text.strip():
        return {}
    if text.strip().startswith("Not connected"):
        return {"connected": False}
    out = {"connected": True}
    for raw in text.splitlines():
        k, sep, v = raw.strip().partition(":")
        if not sep:
            continue
        v = v.strip()
        if k == "SSID":
            out["ssid"] = v
        elif k == "freq":
            out["freq"] = v.split()[0].split(".")[0]
        elif k == "signal":
            out["signal"] = v.split()[0]
    return out


def freq_to_channel(freq):
    try:
        f = int(freq)
    except (TypeError, ValueError):
        return None
    if 2412 <= f <= 2472:
        return (f - 2407) // 5
    if 5000 < f < 5900:
        return (f - 5000) // 5
    return None


def parse_iw_channel(text):
    """`iw dev <if> info` -> the channel number, or None."""
    m = re.search(r"\bchannel (\d+)", text)
    return int(m.group(1)) if m else None


def parse_ip_brief(text):
    """`ip -4 -brief addr show dev <if>` -> "a.b.c.d/nn" or ""."""
    m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b", text)
    return m.group(1) if m else ""


def parse_default_route(text, dev):
    """`ip -4 route show default` -> the gateway on `dev` (or the first), or ""."""
    first = ""
    for raw in text.splitlines():
        parts = raw.split()
        if "via" not in parts:
            continue
        gw = parts[parts.index("via") + 1]
        if "dev" in parts and parts[parts.index("dev") + 1] == dev:
            return gw
        first = first or gw
    return first


def parse_systemctl_show(text):
    """`systemctl show -p A -p B <unit>` -> {A: ..., B: ...}."""
    out = {}
    for raw in text.splitlines():
        k, sep, v = raw.partition("=")
        if sep:
            out[k.strip()] = v.strip()
    return out


def parse_ipset_count(text):
    """`ipset -t list <set>` -> its entry count, or None if unreadable."""
    m = re.search(r"^Number of entries:\s*(\d+)", text, re.M)
    return int(m.group(1)) if m else None


def parse_watchdog_journal(text):
    """The watchdog's journal -> its noteworthy lines: [{ts, tone, msg}].

    Its log() lines read "[local time] rpi-router-healthcheck: <msg>"; the
    rung detail after an UNHEALTHY line is the indented "[FAIL] ..." report.
    Routine noise (the lock skip, "[ ok ]" rungs) is dropped.
    """
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        ts = line.split(" ", 1)[0] if line[:4].isdigit() else ""
        if "rpi-router-healthcheck: " in line:
            msg = line.rsplit("rpi-router-healthcheck: ", 1)[1].strip()
        elif "]: " in line:
            msg = line.split("]: ", 1)[1].strip()
        else:
            continue
        if "[FAIL]" in msg or "UNHEALTHY" in msg or msg.startswith("FATAL"):
            tone = "fail"
        elif msg.startswith("REPAIR"):
            tone = "nav"
        elif "crashed" in msg or msg.startswith("WARN"):
            tone = "warn"
        elif "healthy" in msg:
            tone = "ok"
        else:
            continue
        out.append({"ts": ts, "tone": tone, "msg": msg})
    return out


def read_uptime():
    try:
        return float(read_text("/proc/uptime").split()[0])
    except (IndexError, ValueError):
        return None


# --- formatting ---------------------------------------------------------------
def human_bytes(value):
    try:
        n = float(value)
    except (TypeError, ValueError):
        return "—"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def human_duration(seconds, divisor=1):
    """Humanise a duration. `divisor` lets a caller pass milliseconds without
    doing the arithmetic itself — a station field that is missing or non-numeric
    (they vary by hostapd version) must render as a dash, never raise."""
    try:
        s = int(seconds) // divisor
    except (TypeError, ValueError):
        return "—"
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m"
    if s < 86400:
        return f"{s // 3600}h {(s % 3600) // 60:02d}m"
    return f"{s // 86400}d {(s % 86400) // 3600}h"


def signal_quality(dbm):
    """dBm -> (word, tone). −75 is where handshakes start to fail."""
    try:
        v = int(str(dbm).split()[0])
    except (TypeError, ValueError, IndexError):
        return None
    if v >= -65:
        return ("good", "ok")
    if v >= -75:
        return ("fair", "warn")
    return ("poor", "fail")


def ap_is_open(cur=None):
    cur = read_kv(CONF) if cur is None else cur
    return cur.get("AP_OPEN", "0") == "1"


def esc(value):
    return html.escape(str(value), quote=True)


def pill(text, tone):
    return f'<span class="pill p-{tone}">{esc(text)}</span>'


def signal_html(dbm):
    q = signal_quality(dbm)
    if q is None:
        return "—"
    return f"{esc(dbm)} dBm {pill(q[0], q[1])}"


def card(title, body, badge="", wide=False):
    cls = "card wide" if wide else "card"
    return f'<section class="{cls}"><h2><span>{esc(title)}</span>{badge}</h2>{body}</section>'


def kv(pairs):
    """[(label, html_value)] -> a definition list. Values are already HTML."""
    return "<dl class=kv>" + "".join(f"<dt>{esc(k)}</dt><dd>{v}</dd>" for k, v in pairs) + "</dl>"


def table(headers, rows, cls=""):
    """A data table that becomes stacked, labelled cards on a phone: every
    cell carries its column name in data-label for the narrow-screen CSS.
    `rows` are lists of HTML cells; a cell may be (html, css_class).
    cls="log" lays a [when, device, event, detail] row out as a compact
    two-line entry on a phone instead (the event log can run to 500 rows)."""
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = []
    for r in rows:
        tds = []
        for h, cell in zip(headers, r):
            content, td_cls = cell if isinstance(cell, tuple) else (cell, "")
            c = f' class="{td_cls}"' if td_cls else ""
            # One wrapper span: on a phone the cell is a flex row (label, value),
            # and bare text next to a pill would otherwise split into two items.
            tds.append(f'<td data-label="{esc(h)}"{c}><span>{content}</span></td>')
        body.append("<tr>" + "".join(tds) + "</tr>")
    return (
        f"<div class=scroll><table{' class=' + cls if cls else ''}><thead><tr>{head}</tr></thead>"
        f"<tbody>{''.join(body)}</tbody></table></div>"
    )


# --- HTTP handler ----------------------------------------------------------
# The design tokens ("sectional chart / daylight editorial"): a fixed palette
# and type scale, the subset this page uses. Keep the values stable so the look
# stays consistent; only --accent* and --type-* are meant to be adjusted.
# Fonts are the tokens' own fallbacks on purpose: hotspot clients can reach only
# the allowlisted apps, so a webfont CDN would never load. Light theme only, as
# in every house app. No raw hex below the :root block.
#
# Phone-first: the admin is opened from a phone on the hotspot. Tables collapse
# into labelled cards under 40rem, inputs are 16px (iOS zooms on anything
# smaller), tap targets are >= 44px, and the tab bar scrolls sideways.
CSS = """
:root{
--paper:#f5f1e7;--paper-raised:#fdfbf6;--paper-sunk:#ede7d9;
--ink:#14243b;--ink-2:#3d5169;--ink-3:#5b6b7d;--ink-inverse:#fdfbf6;
--rule:#dcd3c0;--rule-strong:#c4b9a1;
--accent:#c1521f;--accent-text:#a8461a;--accent-strong:#b0491a;--accent-wash:#c1521f14;
--nav:#14666b;--nav-wash:#14666b14;
--ok:#2f7a4f;--ok-wash:#2f7a4f14;--warn:#8f5e10;--warn-wash:#8f5e1014;
--danger:#b3352c;--danger-wash:#b3352c14;
--type-display:Georgia,"Times New Roman",serif;
--type-body:system-ui,-apple-system,"Segoe UI",sans-serif;
--type-mono:ui-monospace,"SF Mono",Menlo,monospace;
--fs-2xs:.6875rem;--fs-xs:.75rem;--fs-sm:.8125rem;--fs-base:.9375rem;
--fs-lg:1.125rem;--fs-xl:1.375rem;--fs-2xl:1.75rem;
--lh-tight:1.2;--lh-normal:1.6;--ls-tight:-.015em;--ls-caps:.1em;
--corner-sm:4px;--corner-md:6px;--corner-pill:999px;
--elev-sm:0 1px 2px #14243b0f;--elev-md:0 2px 6px #14243b14,0 1px 2px #14243b0a;
--curve-out:cubic-bezier(.16,1,.3,1);--dur-fast:120ms;
color-scheme:light}
@media (prefers-reduced-motion:reduce){:root{--dur-fast:0ms}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);font:var(--fs-base)/var(--lh-normal) var(--type-body)}
.page{max-width:62rem;margin:0 auto;padding:0 16px 3rem}
a{color:var(--nav)}
code{font-family:var(--type-mono);font-size:.9em;background:var(--paper-sunk);padding:.05rem .3rem;border-radius:var(--corner-sm);overflow-wrap:anywhere}
.top{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:.5rem 1rem;padding:1.4rem 0 .9rem}
.eyebrow{font-size:var(--fs-2xs);letter-spacing:var(--ls-caps);text-transform:uppercase;color:var(--ink-3);font-weight:600}
h1{font-family:var(--type-display);font-size:var(--fs-2xl);font-weight:600;letter-spacing:var(--ls-tight);line-height:var(--lh-tight);margin:.15rem 0 0}
.meta{display:flex;align-items:center;gap:.5rem;font-size:var(--fs-sm);color:var(--ink-2);min-width:0}
.meta strong{color:var(--ink);overflow-wrap:anywhere}
nav.tabs{display:flex;gap:.25rem;overflow-x:auto;-webkit-overflow-scrolling:touch;scrollbar-width:none;border-bottom:1px solid var(--rule-strong);margin:0 -16px 1.2rem;padding:0 16px}
nav.tabs::-webkit-scrollbar{display:none}
nav.tabs a{flex:none;display:flex;align-items:center;min-height:44px;padding:0 .9rem;color:var(--ink-2);text-decoration:none;font-weight:600;font-size:var(--fs-sm);border-bottom:2px solid transparent;margin-bottom:-1px;border-radius:var(--corner-sm) var(--corner-sm) 0 0;transition:background var(--dur-fast) var(--curve-out)}
nav.tabs a:hover{background:var(--paper-sunk)}
nav.tabs a.on{color:var(--accent-text);border-bottom-color:var(--accent);background:var(--accent-wash)}
a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.ok{--tone:var(--ok);--wash:var(--ok-wash)}
.warn{--tone:var(--warn);--wash:var(--warn-wash)}
.err,.fail{--tone:var(--danger);--wash:var(--danger-wash)}
.msg{color:var(--tone);background:var(--wash);border:1px solid var(--rule);border-left:3px solid var(--tone);border-radius:var(--corner-sm);padding:.65rem .85rem;margin:0 0 1rem;font-size:var(--fs-sm)}
.msg strong{color:inherit}
.verdict{display:flex;gap:.9rem;align-items:flex-start;background:var(--paper-raised);border:1px solid var(--rule);border-left:4px solid var(--tone);border-radius:var(--corner-md);box-shadow:var(--elev-md);padding:1rem 1.1rem;margin:0 0 1rem}
.verdict .dot{flex:none;width:.75rem;height:.75rem;border-radius:50%;background:var(--tone);margin-top:.45rem}
.verdict h2{font-family:var(--type-display);font-size:var(--fs-xl);line-height:var(--lh-tight);color:var(--tone);margin:0 0 .3rem}
.verdict p{margin:0;color:var(--ink-2);font-size:var(--fs-sm)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,22rem),1fr));gap:1rem;margin-bottom:1rem}
.card{background:var(--paper-raised);border:1px solid var(--rule);border-radius:var(--corner-md);box-shadow:var(--elev-sm);padding:1rem 1.1rem;margin:0 0 1rem;min-width:0}
.grid .card{margin:0}
.card h2{display:flex;justify-content:space-between;align-items:center;gap:.5rem;font-family:var(--type-display);font-size:var(--fs-lg);font-weight:600;margin:0 0 .7rem}
.card.flush{padding:0;overflow:hidden}
.card.flush h2{padding:1rem 1.1rem 0}
dl.kv{display:grid;grid-template-columns:auto 1fr;gap:.35rem .9rem;margin:0;font-size:var(--fs-sm)}
dl.kv dt{color:var(--ink-3)}
dl.kv dd{margin:0;min-width:0;overflow-wrap:anywhere}
ul.checks{list-style:none;margin:0;padding:0}
ul.checks li{display:flex;align-items:baseline;gap:.6rem;padding:.45rem 0;border-top:1px solid var(--rule);font-size:var(--fs-sm)}
ul.checks li:first-child{border-top:0}
ul.checks .pill{flex:none;min-width:3.2rem;text-align:center}
.pill{display:inline-block;padding:.08rem .5rem;border-radius:var(--corner-pill);font-size:var(--fs-xs);font-weight:600;line-height:1.5;white-space:nowrap;vertical-align:baseline}
.p-ok{color:var(--ok);background:var(--ok-wash)}
.p-warn{color:var(--warn);background:var(--warn-wash)}
.p-fail{color:var(--danger);background:var(--danger-wash)}
.p-alarm{color:var(--ink-inverse);background:var(--danger)}
.p-nav{color:var(--nav);background:var(--nav-wash)}
.p-accent{color:var(--accent-text);background:var(--accent-wash)}
.p-mute{color:var(--ink-3);background:var(--paper-sunk)}
.hint{color:var(--ink-3);font-size:var(--fs-sm);margin:.3rem 0 0}
.bad{color:var(--danger);font-weight:600}
.empty{color:var(--ink-3);padding:.5rem 0;margin:0}
.mac{font-family:var(--type-mono);font-size:var(--fs-xs);color:var(--ink-3)}
.scroll{overflow-x:auto;-webkit-overflow-scrolling:touch}
table{border-collapse:collapse;width:100%;font-size:var(--fs-sm)}
th{background:var(--paper-sunk);color:var(--ink-2);font-size:var(--fs-2xs);letter-spacing:var(--ls-caps);text-transform:uppercase;font-weight:600;text-align:left;padding:.5rem .7rem;white-space:nowrap}
td{padding:.5rem .7rem;border-top:1px solid var(--rule);vertical-align:top;white-space:nowrap}
td.wrap{white-space:normal}
td.when{color:var(--ink-3);white-space:nowrap;font-variant-numeric:tabular-nums}
.filters{display:flex;flex-wrap:wrap;gap:.6rem;align-items:center;margin:0 0 1rem}
.seg{display:inline-flex;border:1px solid var(--rule-strong);border-radius:var(--corner-sm);overflow:hidden;background:var(--paper-raised)}
.seg a{display:flex;align-items:center;min-height:44px;padding:0 .9rem;text-decoration:none;color:var(--ink-2);font-weight:600;font-size:var(--fs-sm);border-left:1px solid var(--rule)}
.seg a:first-child{border-left:0}
.seg a.on{background:var(--accent-wash);color:var(--accent-text)}
fieldset{background:var(--paper-raised);border:1px solid var(--rule);border-radius:var(--corner-md);box-shadow:var(--elev-sm);margin:0 0 1rem;padding:1rem 1.1rem 1.1rem;min-width:0}
legend{float:left;width:100%;padding:0;margin-bottom:.3rem;font-family:var(--type-display);font-size:var(--fs-lg);font-weight:600}
legend+*{clear:both}
legend small{display:block;font-family:var(--type-body);font-size:var(--fs-xs);font-weight:400;color:var(--ink-3)}
label{display:block;margin:.9rem 0 .3rem;font-weight:600;font-size:var(--fs-sm);color:var(--ink-2)}
label.choice{display:flex;align-items:center;gap:.6rem;min-height:44px;margin:0;font-weight:400;font-size:var(--fs-base);color:var(--ink)}
label.choice input{width:1.15rem;height:1.15rem;accent-color:var(--accent-strong);margin:0}
input[type=text],input[type=password],select{width:100%;min-height:44px;padding:.55rem .7rem;font:16px/1.3 var(--type-body);color:var(--ink);background:var(--paper-raised);border:1px solid var(--rule-strong);border-radius:var(--corner-sm)}
select{width:auto;max-width:100%}
button{min-height:44px;padding:.6rem 1.4rem;font:600 var(--fs-base)/1 var(--type-body);color:var(--ink-inverse);background:var(--accent-strong);border:0;border-radius:var(--corner-sm);box-shadow:var(--elev-sm);cursor:pointer;transition:filter var(--dur-fast) var(--curve-out)}
button:hover{filter:brightness(1.08)}
.actions{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem 1rem}
.actions .hint{flex:1 1 16rem;margin:0}
@media (max-width:40rem){
  h1{font-size:var(--fs-xl)}
  .card,.verdict{padding:.9rem}
  .card.flush{padding:0}
  .card.flush h2{padding:.9rem .9rem 0}
  .actions button{width:100%}
  .filters .seg{width:100%}
  .filters .seg a{flex:1;justify-content:center;padding:0 .4rem}
  .filters select{width:100%}
  table,tbody,tr,td{display:block;width:100%}
  thead{display:none}
  tr{padding:.55rem .9rem;border-top:1px solid var(--rule)}
  td{display:flex;justify-content:space-between;align-items:baseline;gap:1rem;border:0;padding:.18rem 0;text-align:right;white-space:normal;overflow-wrap:anywhere}
  td>span{min-width:0}
  td::before{content:attr(data-label);flex:none;color:var(--ink-3);font-size:var(--fs-2xs);letter-spacing:var(--ls-caps);text-transform:uppercase;font-weight:600;text-align:left}
  td.wrap,td.when{white-space:normal}
  table.log tr{display:grid;grid-template-columns:1fr auto;gap:.15rem .75rem}
  table.log td{display:block;padding:0;text-align:left}
  table.log td::before{content:none}
  table.log td:nth-child(1){grid-area:1/1;font-size:var(--fs-xs)}
  table.log td:nth-child(3){grid-area:1/2}
  table.log td:nth-child(2),table.log td:nth-child(4){grid-column:1/-1}
}
"""

SHELL = """<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name=theme-color content="#f5f1e7">
<title>{title} · RPi Router</title>{head}<style>{css}</style></head><body><div class=page>
<header class=top><div><div class=eyebrow>Raspberry Pi Router</div><h1>{title}</h1></div>
<div class=meta>{meta}</div></header>
<nav class=tabs>{nav}</nav>
<main>{banner}{body}</main></div></body></html>"""

FORM = """{msg}
<form method=post action=/save>
<input type=hidden name=csrf value="{csrf}">
<fieldset><legend>Starlink<small>Upstream Wi-Fi the Pi joins for internet</small></legend>
<label for=up_ssid>Network name (SSID)</label>
<input type=text id=up_ssid name=up_ssid value="{up_ssid}" maxlength=32 required autocapitalize=off autocorrect=off spellcheck=false>
<label for=up_pass>Password</label>
<input id=up_pass name=up_pass type=password placeholder="leave blank to keep current" autocomplete=new-password>
<p class=hint>8–63 characters.</p>
</fieldset>
<fieldset><legend>Hotspot<small>Wi-Fi the Pi broadcasts for clients</small></legend>
<label for=ap_ssid>Network name (SSID)</label>
<input type=text id=ap_ssid name=ap_ssid value="{ap_ssid}" maxlength=32 required autocapitalize=off autocorrect=off spellcheck=false>
<label>Wi-Fi protection</label>
<label class=choice><input type=radio name=ap_open value="0" {prot_checked}>
Require a password (WPA2)</label>
<label class=choice><input type=radio name=ap_open value="1" {open_checked}>
Open network — no password</label>
<div class="msg warn">Open lets anyone in range join and see other clients' traffic, and
sends this admin login unencrypted over the air. The app allowlist still applies
to everyone, and there are only 41 client addresses. The password below is kept
either way, so switching protection back on restores it.</div>
<label for=ap_pass>Password</label>
<input id=ap_pass name=ap_pass type=password placeholder="leave blank to keep current" autocomplete=new-password>
<p class=hint>8–63 characters.</p>
</fieldset>
<div class=actions><button type=submit>Save &amp; apply</button>
<p class=hint>Saving applies the change. The hotspot only drops for a few seconds
if its own name, password or protection changed.</p></div>
</form>"""

OPEN_BANNER = (
    '<div class="msg warn">The hotspot is <strong>OPEN</strong> — anyone in range '
    "can join, and this admin login travels unencrypted over the air. Re-enable "
    "password protection when you are done.</div>"
)

SECURITY_HEADERS = [
    ("Content-Security-Policy",
     "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
     "frame-ancestors 'none'; base-uri 'none'"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Cache-Control", "no-store"),
    ("Referrer-Policy", "same-origin"),
]

PAGES = [("/", "Status"), ("/clients", "Clients"), ("/events", "Wi-Fi log"), ("/settings", "Settings")]

# How each event kind is drawn, and what its pill says when not the kind name.
KIND_TONE = {
    "connected": "ok", "handshake": "nav", "disconnected": "mute", "kicked": "warn",
    "rf": "fail", "ap": "accent", "badpass": "alarm",
}
KIND_LABEL = {"badpass": "wrong password"}


def nav_html(current):
    return "".join(
        f'<a href="{href}" class="{"on" if href == current else ""}">{label}</a>'
        for href, label in PAGES
    )


def page(current, body, head=""):
    cur = read_kv(CONF)
    is_open = ap_is_open(cur)
    meta = (
        f'<span class=eyebrow>Hotspot</span> <strong>{esc(cur.get("AP_SSID", ""))}</strong> '
        + (pill("open", "fail") if is_open else pill("WPA2", "ok"))
    )
    return SHELL.format(
        title=dict(PAGES).get(current, "Admin"),
        head=head,
        css=CSS,
        meta=meta,
        nav=nav_html(current),
        banner=OPEN_BANNER if is_open else "",
        body=body,
    )


# --- status page sections ---------------------------------------------------
def verdict_html(wd, hotspot_state):
    """The one-line answer to "is it working?", most urgent problem first."""
    warnings = sum(1 for tone, _ in wd["checks"] if tone == "warn")
    if hotspot_state and hotspot_state not in ("active", "activating", "reloading"):
        tone, head, text = (
            "fail", "The hotspot is down",
            f"Its service is <code>{esc(hotspot_state)}</code>. The watchdog starts it "
            "again within a minute.",
        )
    elif wd["healthy"] is None:
        tone, head, text = (
            "warn", "Starting up",
            "The watchdog has not reported yet this boot. From power-on to clients "
            "having internet takes about 3 minutes.",
        )
    elif wd["age"] is not None and wd["age"] > WATCHDOG_STALE:
        tone, head, text = (
            "warn", "The watchdog has stopped reporting",
            f"Its last report is {human_duration(wd['age'])} old; it should run every "
            "minute. Check <code>systemctl status rpi-router-healthcheck.timer</code>.",
        )
    elif not wd["healthy"]:
        tone, head, text = (
            "fail", "Problem detected",
            "Clients may have no internet. The failing checks are listed below, and "
            "the watchdog retries the repair every minute — give it a few minutes "
            "before power-cycling.",
        )
    else:
        tone, head = "ok", "Working — clients have internet"
        text = (
            f"{warnings} warning(s) below." if warnings else "Every check passed."
        )
    if wd["age"] is not None:
        text += f" Last checked {human_duration(wd['age'])} ago."
    return (
        f'<div class="verdict {tone}"><span class=dot></span><div>'
        f"<h2>{esc(head)}</h2><p>{text}</p></div></div>"
    )


def upstream_card(cur, link, addr, gw):
    want = cur.get("HOTSPOT_SSID", "")
    if not link:
        badge, rows = pill("unknown", "mute"), [("Network", esc(want) or "—")]
    elif not link.get("connected"):
        badge = pill("not joined", "fail")
        rows = [("Network", esc(want) or "—"), ("Status", "searching — the watchdog keeps retrying")]
    else:
        badge = pill("joined", "ok") if addr and gw else pill("no address", "warn")
        ch = freq_to_channel(link.get("freq"))
        rows = [
            ("Network", esc(link.get("ssid", want))),
            ("Signal", signal_html(link.get("signal"))),
            ("Channel", f"{ch}" if ch else "—"),
        ]
    rows += [("Address", esc(addr) or "—"), ("Gateway", esc(gw) or "—")]
    return card("Starlink", kv(rows), badge)


def hotspot_card(cur, unit, stations, ap_ch, up_ch):
    state = unit.get("ActiveState", "")
    badge = (
        pill(state, "ok") if state == "active"
        else pill(state, "fail") if state else pill("unknown", "mute")
    )
    restarts = unit.get("NRestarts", "")
    if restarts.isdigit() and int(restarts) > 0:
        crash = pill(f"{restarts} this boot", "warn")
    elif restarts.isdigit():
        crash = "none this boot"
    else:
        crash = "—"
    want = cur.get("AP_CHANNEL", "6")
    channel = esc(ap_ch if ap_ch else want)
    if ap_ch and up_ch and up_ch <= 14 and abs(ap_ch - up_ch) < 5:
        channel += " " + pill(f"overlaps Starlink ch {up_ch}", "warn")
    rows = [
        ("Network", f"<strong>{esc(cur.get('AP_SSID', ''))}</strong>"),
        ("Protection", "open — no password" if ap_is_open(cur) else "WPA2"),
        ("Clients", f'<a href="/clients">{len(stations)} connected</a>' if state == "active" else "—"),
        ("Channel", channel),
        ("Crashes", crash),
    ]
    body = kv(rows)
    if restarts.isdigit() and int(restarts) > 0:
        body += (
            '<p class=hint>Each crash drops every client. The exit reason is on the '
            '<a href="/events?since=boot">Wi-Fi log</a>.</p>'
        )
    return card("Hotspot", body, badge)


def firewall_card(mode, counts):
    if mode == "open":
        return card(
            "Firewall",
            '<div class="msg warn">Open mode: filtering is DNS-only, so VPNs and '
            "direct-IP traffic get through. Re-enable with "
            "<code>sudo rpi-router-firewall.sh enforce</code>.</div>",
            pill("open", "warn"),
        )
    if not counts:
        body = (
            '<div class="msg err">No allowlist sets exist — every client is blocked. '
            "The watchdog refills them; check "
            "<code>sudo rpi-router-firewall.sh status</code>.</div>"
        )
        return card("Firewall", body, pill("enforce", "ok"))
    rows = []
    for name, n in counts.items():
        app = esc(name[4:] if name.startswith("app_") else name)
        if n is None:
            rows.append((app, "—"))
        elif n == 0:
            rows.append((app, pill("empty — its traffic is DROPped", "fail")))
        else:
            rows.append((app, f"{n} addresses"))
    body = kv(rows) + (
        "<p class=hint>Only these apps are reachable from the hotspot. "
        "VPN, DNS-over-TLS and direct-IP traffic are blocked.</p>"
    )
    return card("Firewall", body, pill("enforce", "ok"))


def system_card(uptime, version, admin_host):
    rows = [
        ("Admin", f'<a href="http://{esc(admin_host)}/">http://{esc(admin_host)}</a>'),
        ("Up for", human_duration(uptime) if uptime is not None else "—"),
        ("Clock", esc(time.strftime("%Y-%m-%d %H:%M"))),
        ("Version", esc(version) or "—"),
    ]
    return card(
        "System",
        kv(rows) + "<p class=hint>Bookmark the admin address, or add it to the home "
        "screen. No real-time clock: times are wrong until the Pi syncs over "
        "Starlink, a minute or so after boot.</p>",
    )


def checks_card(wd):
    if not wd["checks"]:
        body = "<p class=empty>No report yet.</p>"
    else:
        label = {"ok": "ok", "warn": "warn", "fail": "fail"}
        body = "<ul class=checks>" + "".join(
            f"<li>{pill(label[t], t)}<span>{esc(m)}</span></li>" for t, m in wd["checks"]
        ) + "</ul>"
    return card("Watchdog checks", body)


def activity_card(entries):
    if not entries:
        return card("Watchdog activity", "<p class=empty>Nothing to report this boot.</p>")
    label = {"fail": "problem", "nav": "repair", "warn": "warning", "ok": "recovered"}
    rows = [
        [(esc(e["ts"][:19].replace("T", " ")), "when"), pill(label[e["tone"]], e["tone"]),
         (esc(e["msg"]), "wrap")]
        for e in reversed(entries[-10:])
    ]
    return (
        '<section class="card flush"><h2><span>Watchdog activity</span></h2>'
        + table(["When", "What", "Detail"], rows)
        + "</section>"
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "rpi-router-admin"
    timeout = 10  # a stalled client must not hold a thread (slowloris)

    def end_headers(self):
        # Every response, including 401/404: the pages need no script, no image,
        # no frame and no off-site request, so say so.
        for k, v in SECURITY_HEADERS:
            self.send_header(k, v)
        super().end_headers()

    def _check_login(self):
        """check_auth with a cache: PBKDF2 at 200k iterations costs about a second
        on a Pi Zero, and a phone sends the header with every page load."""
        header = self.headers.get("Authorization")
        if not header:
            return False
        try:
            mtime = os.stat(WEBCONF).st_mtime_ns
        except OSError:
            mtime = None
        key = hashlib.sha256(header.encode("utf-8", "replace")).hexdigest()
        if mtime is not None and _auth_ok.get(key) == mtime:
            return True
        if check_auth(header):
            if mtime is not None:
                _auth_ok.clear()  # one admin: keep only the latest good login
                _auth_ok[key] = mtime
            return True
        return False

    def _authed(self):
        ip = self.client_address[0]
        if throttled(ip):
            self.send_response(429)
            self.send_header("Retry-After", str(FAIL_WINDOW))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False
        if self._check_login():
            return True
        if self.headers.get("Authorization"):
            note_failure(ip)
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="RPi Router Admin"')
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def _send(self, body, status=200):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _fail(self, status, message, current="/settings"):
        self._send(page(current, f'<div class="msg err">{esc(message)}</div>'), status)

    # --- / (status) -------------------------------------------------------
    def _render_status(self):
        cur = read_kv(CONF)
        ap_if, inet_if = cur.get("AP_IF", "wlan0"), cur.get("INET_IF", "wlan1")
        wd = read_watchdog()
        link = parse_iw_link(run_cmd(["iw", "dev", inet_if, "link"]))
        addr = parse_ip_brief(run_cmd(["ip", "-4", "-brief", "addr", "show", "dev", inet_if]))
        gw = parse_default_route(run_cmd(["ip", "-4", "route", "show", "default"]), inet_if)
        unit = parse_systemctl_show(run_cmd(
            ["systemctl", "show", "-p", "ActiveState", "-p", "NRestarts", HOSTAPD_UNIT]
        ))
        stations = parse_all_sta(
            run_cmd(["hostapd_cli", "-p", HOSTAPD_CTRL, "-i", ap_if, "all_sta"])
        )
        ap_ch = parse_iw_channel(run_cmd(["iw", "dev", ap_if, "info"]))
        up_ch = freq_to_channel(link.get("freq"))
        mode = read_text(MODE_FILE).strip() or "enforce"
        sets = sorted(n for n in run_cmd(["ipset", "list", "-n"]).split() if n.startswith("app_"))
        counts = {s: parse_ipset_count(run_cmd(["ipset", "-t", "list", s])) for s in sets}
        activity = parse_watchdog_journal(run_cmd(
            ["journalctl", "-u", HEALTH_UNIT, "-b", "-o", "short-iso", "-n", "400", "--no-pager"],
            timeout=15,
        ))
        body = (
            verdict_html(wd, unit.get("ActiveState", ""))
            + '<div class=grid>'
            + upstream_card(cur, link, addr, gw)
            + hotspot_card(cur, unit, stations, ap_ch, up_ch)
            + firewall_card(mode, counts)
            + system_card(read_uptime(), read_text(VERSION_FILE).strip(),
                          cur.get("ADMIN_HOST", "router.lan"))
            + "</div>"
            + checks_card(wd)
            + activity_card(activity)
            + "<p class=hint>Read-only. This page refreshes every minute.</p>"
        )
        self._send(page("/", body, head='<meta http-equiv="refresh" content="60">'))

    # --- /settings --------------------------------------------------------
    def _render(self, msg_html=""):
        cur = read_kv(CONF)
        is_open = ap_is_open(cur)
        body = FORM.format(
            msg=msg_html,
            csrf=csrf_token(),
            up_ssid=esc(cur.get("HOTSPOT_SSID", "")),
            ap_ssid=esc(cur.get("AP_SSID", "")),
            prot_checked="" if is_open else "checked",
            open_checked="checked" if is_open else "",
        )
        self._send(page("/settings", body))

    # --- /clients ---------------------------------------------------------
    def _render_clients(self):
        cur = read_kv(CONF)
        ap_if = cur.get("AP_IF", "wlan0")
        stations = parse_all_sta(
            run_cmd(["hostapd_cli", "-p", HOSTAPD_CTRL, "-i", ap_if, "all_sta"])
        )
        leases = read_leases()

        if not stations:
            # Distinguish "nobody is connected" from "we cannot see anything".
            probe = run_cmd(["hostapd_cli", "-p", HOSTAPD_CTRL, "-i", ap_if, "status"])
            if probe.strip():
                body = card("Connected devices", "<p class=empty>No devices are connected to the hotspot.</p>")
            else:
                body = (
                    '<div class="msg err">Cannot read hostapd\'s control socket, so the '
                    "station list is unavailable. If the hotspot is up, its config predates "
                    "the control socket — re-run <code>install.sh</code> and restart "
                    "<code>rpi-router.service</code>.</div>"
                )
            return self._send(page("/clients", body))

        rows = []
        for mac, st in sorted(stations.items()):
            ip, hostname = leases.get(mac, ("", ""))
            name = esc(hostname) if hostname else "<span class=hint>unknown</span>"
            rows.append([
                f'<a href="/events?mac={esc(mac)}&amp;since=24h">{name}</a>',
                esc(ip) or "—",
                f"<span class=mac>{esc(mac)}</span>",
                human_duration(st.get("connected_time")),
                signal_html(st.get("signal")),
                human_bytes(st.get("tx_bytes")),
                human_bytes(st.get("rx_bytes")),
                human_duration(st.get("inactive_msec"), 1000),
            ])
        body = (
            f'<p><strong>{len(stations)}</strong> device(s) connected to '
            f"<strong>{esc(cur.get('AP_SSID', ''))}</strong> on channel "
            f"{esc(cur.get('AP_CHANNEL', '6'))} "
            f"({'open — no password' if ap_is_open(cur) else 'WPA2'}).</p>"
            '<section class="card flush">'
            + table(
                ["Device", "IP", "MAC", "Connected", "Signal", "Sent to it", "Received", "Idle"],
                rows,
            )
            + "</section>"
            "<p class=hint>Tap a device for its Wi-Fi log. Counters are per association: "
            "they reset whenever a device reconnects. Signal is dBm — closer to zero is "
            "stronger, below about −75 is where handshakes start failing. This page "
            "refreshes every 30 seconds.</p>"
        )
        self._send(page("/clients", body, head='<meta http-equiv="refresh" content="30">'))

    # --- /events ----------------------------------------------------------
    def _render_events(self, query):
        since = (query.get("since", ["24h"])[0] or "24h").lower()
        if since not in SINCE_CHOICES:
            return self._fail(400, f"Unknown time window: {since}", "/events")
        mac = (query.get("mac", [""])[0] or "").lower()
        if mac and not MAC_RE.match(mac):
            return self._fail(400, "Not a MAC address.", "/events")

        argv = ["journalctl", "-u", JOURNAL_UNIT, "-o", "short-iso", "--no-pager", "-n", "5000"]
        argv += ["-b"] if SINCE_CHOICES[since] is None else ["--since", SINCE_CHOICES[since]]
        rows = annotate_handshake_failures(parse_journal_events(run_cmd(argv, timeout=15)))
        if mac:
            rows = [r for r in rows if r["mac"] == mac]

        leases = read_leases()
        def label(m):
            if not m:
                return "<span class=hint>the hotspot</span>"
            name = leases.get(m, ("", ""))[1]
            return f"{esc(name)} <span class=mac>{m}</span>" if name \
                else f"<span class=mac>{esc(m)}</span>"

        # Filters
        seen = sorted({r["mac"] for r in rows if r["mac"]} | set(leases))
        opts = ['<option value="">All devices</option>']
        for m in seen:
            name = leases.get(m, ("", ""))[1] or m
            sel = " selected" if m == mac else ""
            opts.append(f'<option value="{m}"{sel}>{esc(name)}</option>')
        windows = "".join(
            f'<a href="/events?since={w}{"&amp;mac=" + mac if mac else ""}"'
            f' class="{"on" if w == since else ""}">{w}</a>'
            for w in SINCE_CHOICES
        )
        controls = (
            f'<form method=get action=/events class=filters><div class=seg>{windows}</div>'
            f'<input type=hidden name=since value="{esc(since)}">'
            f'<select name=mac aria-label="Device">{"".join(opts)}</select>'
            "<button type=submit>Filter</button></form>"
        )

        failed = [r for r in rows if r.get("failed_handshake")]
        summary = f"<p><strong>{len(rows)}</strong> event(s) in this window"
        if failed:
            causes = [
                (sum(1 for r in failed if r.get("cause") == "badpass"), "with a wrong password"),
                (sum(1 for r in failed if r.get("cause") == "lost"), "lost to signal"),
                (sum(1 for r in failed if not r.get("cause")), "with no recorded cause"),
            ]
            split = ", ".join(f"{n} {what}" for n, what in causes if n)
            summary += (
                f', including <span class="bad">{len(failed)}</span> failed handshake(s) '
                f"({split}). A phone reports every one of these as an incorrect "
                "password; only the wrong-password ones really are."
            )
        else:
            summary += "."
        summary += "</p>"

        if not rows:
            listing = card(
                "Events",
                "<p class=empty>No Wi-Fi events in this window. If this is always empty, "
                "the journal may not be persistent yet — re-run <code>install.sh</code>.</p>",
            )
        else:
            trs = []
            for r in reversed(rows[-500:]):  # newest first, bounded
                kind = r["kind"]
                trs.append([
                    (esc(r["ts"][:19].replace("T", " ")), "when"),
                    label(r["mac"]),
                    pill(KIND_LABEL.get(kind, kind), KIND_TONE.get(kind, "mute")),
                    (esc(r["detail"]), "wrap bad" if r.get("failed_handshake") else "wrap"),
                ])
            listing = (
                '<section class="card flush">'
                + table(["When", "Device", "Event", "Detail"], trs, cls="log")
                + "</section>"
                "<p class=hint>Newest first, capped at 500 rows. "
                "<em>wrong password</em> means the phone really sent a different "
                "passphrase — have its user forget the network and re-enter it. "
                "<em>kicked</em> means the AP dropped the device (usually for being idle); "
                "<em>rf</em> means it stopped answering, which is a signal or channel "
                "problem; <em>ap</em> rows are the hotspot itself restarting, which drops "
                "everyone. See docs/TROUBLESHOOTING.md.</p>"
            )
        self._send(page("/events", controls + summary + listing))

    def do_GET(self):
        if not self._authed():
            return
        parsed = urlparse(self.path)
        route = parsed.path
        if route == "/":
            return self._render_status()
        if route == "/settings":
            return self._render()
        if route == "/clients":
            return self._render_clients()
        if route == "/events":
            return self._render_events(parse_qs(parsed.query))
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        if not self._authed():
            return
        if self.path.split("?")[0] != "/save":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        try:
            length = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            return self._fail(413, "Request body is too large.")
        if not origin_ok(self.headers.get("Origin"), self.headers.get("Referer"),
                         self.headers.get("Host", "")):
            return self._fail(403, "Cross-site request refused.")
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if not hmac.compare_digest(form.get("csrf", [""])[0], csrf_token()):
            return self._fail(
                403, "This page has expired. Reload Settings and try again.")
        cur = read_kv(CONF)

        updates, errors = {}, []
        for key, field, label, kind in FIELDS:
            raw = form.get(field, [""])[0]
            if kind == "psk" and raw == "":
                continue  # blank password = keep current
            value = raw.strip() if kind == "ssid" else raw
            if not valid(kind, value):
                errors.append(label)
            else:
                updates[key] = value

        # Wi-Fi protection. Absent (an older cached form) means "leave as is",
        # so a stale page cannot silently open the network.
        if "ap_open" in form:
            updates["AP_OPEN"] = "1" if form["ap_open"][0] == "1" else "0"

        if errors:
            m = "Invalid value(s): " + esc(", ".join(errors))
            return self._render(f'<div class="msg err">{m}</div>')

        # Does this save actually touch the hotspot? rpi-router-setup.sh only
        # restarts hostapd when its generated config changed, so a Starlink-only
        # edit leaves every connected client associated. Say which happened
        # instead of always warning about a drop that may not come.
        ap_changed = any(
            cur.get(k, "0" if k == "AP_OPEN" else None) != v
            for k, v in updates.items()
            if k in ("AP_SSID", "AP_PASS", "AP_OPEN")
        )

        try:
            write_values(CONF, updates)
        except Exception as e:  # noqa: BLE001
            m = "Could not write config: " + esc(str(e))
            return self._render(f'<div class="msg err">{m}</div>')

        # Apply asynchronously so this response reaches the browser before the
        # AP restarts and drops the admin's connection.
        subprocess.run(
            ["systemctl", "restart", "--no-block", "rpi-router.service"],
            check=False,
        )
        if ap_changed:
            note = (
                "Saved. Applying now — the hotspot will restart, "
                "reconnect in ~15 seconds."
            )
        else:
            note = "Saved. Applying now — hotspot clients stay connected."
        self._render(f'<div class="msg ok">{note}</div>')

    def log_message(self, *args):
        pass  # quiet; journald already timestamps the unit


def main():
    if os.geteuid() != 0:
        sys.exit("webadmin must run as root (it writes /etc and restarts services)")
    bind_ip = read_kv(CONF).get("AP_IP", "192.168.50.1")
    httpd = ThreadingHTTPServer((bind_ip, PORT), Handler)
    print(f"rpi-router webadmin listening on http://{bind_ip}:{PORT}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
