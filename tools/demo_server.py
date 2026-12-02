#!/usr/bin/env python3
"""Run the real web admin UI on made-up data, for screenshots and UI work.

    python3 tools/demo_server.py [port]        # http://127.0.0.1:8099

Nothing here touches a router. Every external read the pages make (hostapd_cli,
journalctl, iw, ip, ipset, systemctl) is replaced by the fixtures below, the
config lives in a temp dir, and login is switched off **in this process only**.
Do not copy this into a deployment: it exists so README screenshots can be
regenerated without exposing a real network's SSIDs, MACs or device names.

All names, addresses and MACs are invented (locally administered MACs from the
02:00:5e range, documentation IP ranges where it matters).
"""
import importlib.util
import os
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "webadmin", os.path.join(HERE, "..", "webadmin", "webadmin.py")
)
webadmin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(webadmin)

CONF = """AP_IF="wlan0"
INET_IF="wlan1"
AP_IP="192.168.50.1"
COUNTRY="US"
AP_CHANNEL="11"
AP_SSID="Family-Hotspot"
AP_PASS="demo-not-a-real-password"
AP_OPEN="0"
HOTSPOT_SSID="UpstreamWiFi"
HOTSPOT_PASS="demo-not-a-real-upstream"
ADMIN_HOST="router.lan"
"""

PIXEL, IPAD, GALAXY, LAPTOP = (
    "02:00:5e:10:00:01", "02:00:5e:10:00:02", "02:00:5e:10:00:03", "02:00:5e:10:00:04",
)
LEASES = (
    f"1893456000 {PIXEL} 192.168.50.11 Pixel-8 01:aa\n"
    f"1893456000 {IPAD} 192.168.50.12 iPad 01:bb\n"
    f"1893456000 {GALAXY} 192.168.50.13 Galaxy-A54 01:cc\n"
    f"1893456000 {LAPTOP} 192.168.50.14 Kids-Laptop 01:dd\n"
)


def sta(mac, connected, idle, signal, rx, tx):
    return (
        f"{mac}\nflags=[AUTH][ASSOC][AUTHORIZED]\nconnected_time={connected}\n"
        f"inactive_msec={idle}\nsignal={signal}\nrx_bytes={rx}\ntx_bytes={tx}\n"
    )


ALL_STA = (
    sta(PIXEL, 9120, 800, -48, 18_400_000, 142_000_000)
    + sta(IPAD, 4310, 2400, -61, 6_100_000, 58_300_000)
    + sta(GALAXY, 640, 300, -72, 920_000, 7_400_000)
)


def line(ts, mac, text):
    return f"{ts}+0000 router hostapd[812]: wlan0: STA {mac} {text}\n"


def handshake_ok(ts, mac):
    return line(ts, mac, "IEEE 802.11: associated") + line(
        ts, mac, "WPA: pairwise key handshake completed (RSN)")


JOURNAL = (
    handshake_ok("2026-06-14T07:58:02", PIXEL)
    + handshake_ok("2026-06-14T08:41:19", IPAD)
    + line("2026-06-14T09:12:40", LAPTOP, "IEEE 802.11: associated")
    + line("2026-06-14T09:12:40", LAPTOP, "WPA: sending 1/4 msg of 4-Way Handshake")
    + line("2026-06-14T09:12:41", LAPTOP, "WPA: received EAPOL-Key frame (2/4 Pairwise)")
    + line("2026-06-14T09:12:41", LAPTOP, "WPA: invalid MIC in msg 2/4 of 4-Way Handshake")
    + line("2026-06-14T09:12:41", LAPTOP, "IEEE 802.11: deauthenticated due to local deauth request")
    + line("2026-06-14T09:31:05", GALAXY, "IEEE 802.11: associated")
    + line("2026-06-14T09:31:05", GALAXY, "WPA: sending 1/4 msg of 4-Way Handshake")
    + line("2026-06-14T09:31:08", GALAXY, "WPA: EAPOL-Key timeout")
    + line("2026-06-14T09:31:08", GALAXY, "WPA: PTKSTART: Retry limit 8 reached")
    + line("2026-06-14T09:31:08", GALAXY, "IEEE 802.11: deauthenticated due to local deauth request")
    + handshake_ok("2026-06-14T09:31:40", GALAXY)
    + line("2026-06-14T10:02:11", LAPTOP, "IEEE 802.11: disassociated due to inactivity")
)

WATCHDOG_JOURNAL = (
    "2026-06-14T06:41:00+0000 router rpi-router-healthcheck.sh[900]: [2026-06-14 06:41:00] "
    "rpi-router-healthcheck: REPAIR: re-leasing DHCP on wlan1\n"
    "2026-06-14T06:42:00+0000 router rpi-router-healthcheck.sh[901]: [2026-06-14 06:42:00] "
    "rpi-router-healthcheck: upstream healthy (recovered or first check)\n"
)

REPORT = (
    "  [ ok ] wlan1 exists\n  [ ok ] AP interface wlan0 is up with 192.168.50.1\n"
    "  [ ok ] wlan1 associated with the upstream\n  [ ok ] wlan1 has an address\n"
    "  [ ok ] default route via wlan1\n  [ ok ] gateway and internet reachable (by IP)\n"
    "  [ ok ] DNS answers\n  [ ok ] allowlist ipsets are populated\n"
    "  [ ok ] firewall rules in place\n"
)

SYSTEM = {
    ("iw", "dev", "wlan1", "link"):
        "Connected to 02:00:5e:20:00:01 (on wlan1)\n\tSSID: UpstreamWiFi\n"
        "\tfreq: 2412\n\tsignal: -57 dBm\n\ttx bitrate: 65.0 MBit/s\n",
    ("iw", "dev", "wlan0", "info"):
        "Interface wlan0\n\ttype AP\n\tchannel 11 (2462 MHz), width: 20 MHz\n",
    ("ip", "-4", "-brief", "addr", "show", "dev", "wlan1"): "wlan1  UP  203.0.113.23/24 \n",
    ("ip", "-4", "route", "show", "default"):
        "default via 203.0.113.1 dev wlan1 proto dhcp src 203.0.113.23 metric 303\n",
    ("ipset", "list", "-n"): "app_whatsapp\napp_gmail\n",
    ("ipset", "-t", "list", "app_whatsapp"): "Name: app_whatsapp\nNumber of entries: 61\n",
    ("ipset", "-t", "list", "app_gmail"): "Name: app_gmail\nNumber of entries: 38\n",
}


def fake_run_cmd(argv, timeout=5):
    if argv[0] == "hostapd_cli":
        return "state=ENABLED\n" if argv[-1] == "status" else ALL_STA
    if argv[0] == "journalctl":
        return WATCHDOG_JOURNAL if webadmin.HEALTH_UNIT in argv else JOURNAL
    if argv[0] == "systemctl":
        return "ActiveState=active\nNRestarts=0\n"
    return SYSTEM.get(tuple(argv), "")


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    tmp = tempfile.mkdtemp(prefix="rpi-router-demo-")

    def write(name, text):
        path = os.path.join(tmp, name)
        with open(path, "w") as f:
            f.write(text)
        return path

    webadmin.CONF = write("router.conf", CONF)
    webadmin.WEBCONF = write("webadmin.conf", "ADMIN_USER=admin\n")
    webadmin.LEASES = write("dhcp.leases", LEASES)
    webadmin.STATE_DIR = tmp
    webadmin.MODE_FILE = write("firewall.mode", "enforce\n")
    webadmin.VERSION_FILE = write("VERSION", open(os.path.join(HERE, "..", "VERSION")).read())
    write("healthcheck.state", "healthy=1\n")
    write("last-report.txt", REPORT)

    webadmin.run_cmd = fake_run_cmd
    webadmin.read_uptime = lambda: 3 * 86400 + 4 * 3600 + 17 * 60
    webadmin.subprocess.run = lambda *a, **k: None          # never touch systemctl
    webadmin.Handler._check_login = lambda self: True       # demo only: no login

    def keep_report_fresh():  # the Status page calls a watchdog report older than 3 min stale
        while True:
            time.sleep(30)
            os.utime(os.path.join(tmp, "last-report.txt"))

    threading.Thread(target=keep_report_fresh, daemon=True).start()

    httpd = ThreadingHTTPServer(("127.0.0.1", port), webadmin.Handler)
    print(f"demo admin on http://127.0.0.1:{port}  (fake data, no login) — Ctrl-C to stop",
          flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
