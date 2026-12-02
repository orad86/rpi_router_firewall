#!/usr/bin/env python3
"""End-to-end HTTP tests for the web admin handler.

Starts the real ThreadingHTTPServer on 127.0.0.1:<ephemeral> against stub
config files, and drives it over HTTP. `systemctl` is stubbed out so POST /save
doesn't try to restart anything.

Run:  python3 tests/test_webadmin_http.py
"""
import base64
import hashlib
import importlib.util
import os
import re
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "webadmin", os.path.join(_HERE, "..", "webadmin", "webadmin.py")
)
webadmin = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(webadmin)

CONF = """AP_IF="wlan0"
INET_IF="wlan1"
AP_IP="192.168.50.1"
COUNTRY="US"
AP_CHANNEL="6"
AP_SSID="Example-Hotspot"
AP_PASS="example-pass-1"
AP_OPEN="0"
HOTSPOT_SSID="UpstreamWiFi"
HOTSPOT_PASS="example-pass-2"
"""

LEASES = (
    "1893456000 aa:bb:cc:dd:ee:01 192.168.50.11 galaxy-s21 01:aa\n"
    "1893456000 aa:bb:cc:dd:ee:02 192.168.50.12 * *\n"
)

ALL_STA = """aa:bb:cc:dd:ee:01
flags=[AUTH][ASSOC][AUTHORIZED]
connected_time=3725
inactive_msec=1200
signal=-58
rx_bytes=90210
tx_bytes=1048576
"""

JOURNAL = (
    "2026-09-17T08:00:01+0300 p hostapd[1]: wlan0: STA aa:bb:cc:dd:ee:01 IEEE 802.11: associated\n"
    "2026-09-17T08:00:01+0300 p hostapd[1]: wlan0: STA aa:bb:cc:dd:ee:01 WPA: pairwise key handshake completed (RSN)\n"
    "2026-09-17T09:02:10+0300 p hostapd[1]: wlan0: STA aa:bb:cc:dd:ee:02 IEEE 802.11: associated\n"
    "2026-09-17T09:02:13+0300 p hostapd[1]: wlan0: STA aa:bb:cc:dd:ee:02 IEEE 802.11: deauthenticated\n"
)


# What the status dashboard reads from the system.
IW_LINK = """Connected to 74:24:9f:00:00:01 (on wlan1)
\tSSID: UpstreamWiFi
\tfreq: 2437
\tsignal: -61 dBm
\ttx bitrate: 72.2 MBit/s
"""
IW_AP_INFO = """Interface wlan0
\tifindex 3
\ttype AP
\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz
"""
WATCHDOG_JOURNAL = (
    "2026-10-17T08:01:00+0300 pi rpi-router-healthcheck.sh[900]: [2026-10-17 08:01:00] "
    "rpi-router-healthcheck: REPAIR: restarting rpi-router-wpa.service\n"
    "2026-10-17T08:02:00+0300 pi rpi-router-healthcheck.sh[901]: [2026-10-17 08:02:00] "
    "rpi-router-healthcheck: upstream healthy (recovered or first check)\n"
)
SYSTEM = {
    ("iw", "dev", "wlan1", "link"): IW_LINK,
    ("iw", "dev", "wlan0", "info"): IW_AP_INFO,
    ("ip", "-4", "-brief", "addr", "show", "dev", "wlan1"): "wlan1  UP  192.168.1.23/24 \n",
    ("ip", "-4", "route", "show", "default"):
        "default via 192.168.1.1 dev wlan1 proto dhcp src 192.168.1.23 metric 303\n",
    ("ipset", "list", "-n"): "app_whatsapp\napp_gmail\n",
    ("ipset", "-t", "list", "app_whatsapp"): "Name: app_whatsapp\nNumber of entries: 42\n",
    ("ipset", "-t", "list", "app_gmail"): "Name: app_gmail\nNumber of entries: 0\n",
}


def fake_run_cmd(argv, timeout=5):
    """Stand in for every external read the views make, recording the argv so a
    test can assert what was asked of journalctl."""
    CALLS.append(argv)
    if argv[0] == "hostapd_cli":
        return "state=ENABLED\n" if argv[-1] == "status" else ALL_STA
    if argv[0] == "journalctl":
        return WATCHDOG_JOURNAL if webadmin.HEALTH_UNIT in argv else JOURNAL
    if argv[0] == "systemctl":
        return "ActiveState=active\nNRestarts=2\n"
    return SYSTEM.get(tuple(argv), "")


CALLS = []


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.conf = tempfile.NamedTemporaryFile("w", delete=False); cls.conf.write(CONF); cls.conf.close()
        cls.webconf = tempfile.NamedTemporaryFile("w", delete=False)
        iters, salt = 1000, bytes.fromhex("0011223344556677")
        h = hashlib.pbkdf2_hmac("sha256", b"pw12345678", salt, iters).hex()
        cls.webconf.write(f"ADMIN_USER=admin\nADMIN_PBKDF2=sha256${iters}${salt.hex()}${h}\n")
        cls.webconf.close()

        cls.leases = tempfile.NamedTemporaryFile("w", delete=False)
        cls.leases.write(LEASES); cls.leases.close()

        webadmin.CONF = cls.conf.name
        webadmin.WEBCONF = cls.webconf.name
        webadmin.LEASES = cls.leases.name

        # The watchdog's tmpfs state, the firewall mode file and VERSION.
        cls.state = tempfile.TemporaryDirectory()
        webadmin.STATE_DIR = cls.state.name
        cls.set_watchdog(healthy="1", report="  [ ok ] wlan1 associated\n  [warn] AP channel 6 overlaps\n")
        webadmin.MODE_FILE = os.path.join(cls.state.name, "firewall.mode")
        with open(webadmin.MODE_FILE, "w") as f:
            f.write("enforce\n")
        webadmin.VERSION_FILE = os.path.join(cls.state.name, "VERSION")
        with open(webadmin.VERSION_FILE, "w") as f:
            f.write("0.2.5\n")
        webadmin.subprocess.run = lambda *a, **k: None  # neuter systemctl
        webadmin.run_cmd = fake_run_cmd  # no hostapd_cli / journalctl on this host

        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), webadmin.Handler)
        cls.port = cls.httpd.server_address[1]
        cls.t = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.t.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        os.unlink(cls.conf.name)
        os.unlink(cls.webconf.name)
        os.unlink(cls.leases.name)
        cls.state.cleanup()

    @classmethod
    def set_watchdog(cls, healthy=None, report="", age=0):
        state = os.path.join(cls.state.name, "healthcheck.state")
        rep = os.path.join(cls.state.name, "last-report.txt")
        for path in (state, rep):
            if os.path.exists(path):
                os.unlink(path)
        if healthy is not None:
            with open(state, "w") as f:
                f.write(f"healthy={healthy}\n")
            with open(rep, "w") as f:
                f.write(report)
            t = time.time() - age
            os.utime(rep, (t, t))

    def _req(self, path, method="GET", auth=("admin", "pw12345678"), data=None,
             csrf=True, headers=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        if method == "POST" and csrf and data is not None:
            data += b"&csrf=" + webadmin.csrf_token().encode()
        r = urllib.request.Request(url, method=method, data=data)
        for k, v in (headers or {}).items():
            r.add_header(k, v)
        if auth:
            tok = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
            r.add_header("Authorization", "Basic " + tok)
        try:
            resp = urllib.request.urlopen(r)
            return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def test_save_without_csrf_token_refused(self):
        data = b"ap_ssid=Hijacked&ap_pass=&up_ssid=UpstreamWiFi&up_pass="
        code, body = self._req("/save", method="POST", data=data, csrf=False)
        self.assertEqual(code, 403)
        self.assertIn("expired", body)
        self.assertNotEqual(webadmin.read_kv(self.conf.name)["AP_SSID"], "Hijacked")

    def test_save_with_wrong_csrf_token_refused(self):
        data = b"ap_ssid=Hijacked&ap_pass=&up_ssid=UpstreamWiFi&up_pass=&csrf=nope"
        code, _ = self._req("/save", method="POST", data=data, csrf=False)
        self.assertEqual(code, 403)

    def test_save_from_a_foreign_origin_refused(self):
        data = b"ap_ssid=Hijacked&ap_pass=&up_ssid=UpstreamWiFi&up_pass="
        for hdr in ({"Origin": "http://evil.example"}, {"Referer": "http://evil.example/x"}):
            code, body = self._req("/save", method="POST", data=data, headers=hdr)
            self.assertEqual(code, 403, hdr)
            self.assertIn("Cross-site", body)
        self.assertNotEqual(webadmin.read_kv(self.conf.name)["AP_SSID"], "Hijacked")

    def test_settings_form_embeds_the_token(self):
        _, body = self._req("/settings")
        self.assertIn(f'name=csrf value="{webadmin.csrf_token()}"', body)

    def test_oversized_body_refused(self):
        code, _ = self._req("/save", method="POST", data=b"x=" + b"a" * 5000)
        self.assertEqual(code, 413)

    def test_every_response_carries_security_headers(self):
        for path, auth in (("/settings", True), ("/", False), ("/nope", True)):
            r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}")
            if auth:
                r.add_header("Authorization", "Basic " + base64.b64encode(b"admin:pw12345678").decode())
            try:
                h = urllib.request.urlopen(r).headers
            except urllib.error.HTTPError as e:
                h = e.headers
            self.assertEqual(h["X-Frame-Options"], "DENY", path)
            self.assertEqual(h["X-Content-Type-Options"], "nosniff", path)
            self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"], path)
            self.assertEqual(h["Cache-Control"], "no-store", path)

    def test_pages_need_no_script(self):
        # The CSP forbids script, so no page may depend on one.
        for path in ("/", "/clients", "/events", "/settings"):
            _, body = self._req(path)
            self.assertNotIn("<script", body, path)
            self.assertNotIn("onchange=", body, path)

    def test_repeated_bad_logins_are_throttled(self):
        webadmin._fails.clear()
        try:
            codes = [self._req("/", auth=("admin", "wrong"))[0] for _ in range(webadmin.FAIL_LIMIT + 1)]
            self.assertEqual(codes[0], 401)
            self.assertEqual(codes[-1], 429)
            self.assertEqual(self._req("/")[0], 429)  # the right password waits too
        finally:
            webadmin._fails.clear()

    def test_get_requires_auth(self):
        code, _ = self._req("/", auth=None)
        self.assertEqual(code, 401)

    def test_get_with_auth_shows_current_ssids(self):
        code, body = self._req("/settings")
        self.assertEqual(code, 200)
        self.assertIn("Example-Hotspot", body)      # current AP SSID prefilled
        self.assertIn("UpstreamWiFi", body)   # current upstream SSID prefilled

    def test_bad_password_rejected(self):
        code, _ = self._req("/", auth=("admin", "wrong"))
        self.assertEqual(code, 401)

    def test_post_save_valid_updates_config(self):
        data = b"ap_ssid=NewHotspot&ap_pass=&up_ssid=Starlink&up_pass="
        code, body = self._req("/save", method="POST", data=data)
        self.assertEqual(code, 200)
        self.assertIn("Applying", body)
        self.assertEqual(webadmin.read_kv(self.conf.name)["AP_SSID"], "NewHotspot")
        # Blank passwords kept the originals.
        self.assertEqual(webadmin.read_kv(self.conf.name)["AP_PASS"], "example-pass-1")

    def test_post_save_upstream_only_says_clients_stay_connected(self):
        """A Starlink-only edit must not promise a hotspot outage.

        rpi-router-setup.sh now restarts hostapd only when its generated config
        changed, so an upstream-only save leaves every phone associated. The old
        UI always warned the Wi-Fi would drop, which trained users to expect the
        disconnect-and-reconnect cycle this project is fixing.
        """
        cur = webadmin.read_kv(self.conf.name)
        data = (
            f"ap_ssid={cur['AP_SSID']}&ap_pass=&"
            "up_ssid=Starlink&up_pass=brandnewupstream"
        ).encode()
        code, body = self._req("/save", method="POST", data=data)
        self.assertEqual(code, 200)
        self.assertIn("stay connected", body)
        self.assertNotIn("will restart", body)
        # The upstream credential itself must still have been written.
        self.assertEqual(
            webadmin.read_kv(self.conf.name)["HOTSPOT_PASS"], "brandnewupstream"
        )

    def test_post_save_hotspot_change_warns_about_the_drop(self):
        cur = webadmin.read_kv(self.conf.name)
        # These tests share one config file, so put the passphrase back for
        # whichever case runs next.
        self.addCleanup(
            webadmin.write_values, self.conf.name, {"AP_PASS": cur["AP_PASS"]}
        )
        data = (
            f"ap_ssid={cur['AP_SSID']}&ap_pass=a-fresh-hotspot-pass&"
            f"up_ssid={cur['HOTSPOT_SSID']}&up_pass="
        ).encode()
        code, body = self._req("/save", method="POST", data=data)
        self.assertEqual(code, 200)
        self.assertIn("hotspot will restart", body)

    def test_post_save_invalid_ssid_rejected(self):
        before = webadmin.read_kv(self.conf.name)["AP_SSID"]
        data = b'ap_ssid=bad"quote&ap_pass=&up_ssid=Starlink&up_pass='
        code, body = self._req("/save", method="POST", data=data)
        self.assertEqual(code, 200)
        self.assertIn("Invalid", body)
        self.assertEqual(webadmin.read_kv(self.conf.name)["AP_SSID"], before)  # unchanged

    def test_unknown_path_404(self):
        code, _ = self._req("/nope")
        self.assertEqual(code, 404)

    # --- navigation -------------------------------------------------------
    def test_every_page_links_to_the_others(self):
        for path in ("/", "/clients", "/events", "/settings"):
            code, body = self._req(path)
            self.assertEqual(code, 200, path)
            for href in ("/", "/clients", "/events", "/settings"):
                self.assertIn(f'href="{href}"', body, (path, href))

    # --- /clients ---------------------------------------------------------
    def test_clients_joins_stations_with_dhcp_leases(self):
        code, body = self._req("/clients")
        self.assertEqual(code, 200)
        self.assertIn("galaxy-s21", body)        # hostname from the lease file
        self.assertIn("192.168.50.11", body)     # its IP
        self.assertIn("aa:bb:cc:dd:ee:01", body)  # its MAC from hostapd
        self.assertIn("-58", body)               # signal
        self.assertIn("1h 02m", body)            # connected_time, humanised
        self.assertIn("1.0 MB", body)            # tx_bytes, humanised

    def test_clients_requires_auth(self):
        code, _ = self._req("/clients", auth=None)
        self.assertEqual(code, 401)

    def test_clients_reports_a_missing_control_socket(self):
        """An AP config predating the control socket must say so, not look empty."""
        orig = webadmin.run_cmd
        webadmin.run_cmd = lambda argv, timeout=5: ""
        try:
            code, body = self._req("/clients")
        finally:
            webadmin.run_cmd = orig
        self.assertEqual(code, 200)
        self.assertIn("control socket", body)

    # --- /events ----------------------------------------------------------
    def test_events_lists_wifi_events(self):
        code, body = self._req("/events")
        self.assertEqual(code, 200)
        self.assertIn("galaxy-s21", body)   # MAC resolved to a hostname
        self.assertIn("associated", body)

    def test_events_flags_a_failed_handshake(self):
        """The station that left without completing its handshake is what the
        user experiences as 'incorrect password' — it must be called out."""
        code, body = self._req("/events")
        self.assertIn("before the handshake completed", body)
        self.assertIn("failed handshake", body)

    def test_events_time_window_reaches_journalctl(self):
        CALLS.clear()
        code, _ = self._req("/events?since=7d")
        self.assertEqual(code, 200)
        journal = [c for c in CALLS if c[0] == "journalctl"][0]
        self.assertIn("--since", journal)
        self.assertEqual(journal[journal.index("--since") + 1], "-7d")

    def test_events_boot_window_uses_dash_b(self):
        CALLS.clear()
        self._req("/events?since=boot")
        journal = [c for c in CALLS if c[0] == "journalctl"][0]
        self.assertIn("-b", journal)
        self.assertNotIn("--since", journal)

    def test_events_rejects_an_unknown_window(self):
        # The value is passed to journalctl, so only the allowlist may through.
        code, _ = self._req("/events?since=;rm+-rf+/")
        self.assertEqual(code, 400)

    def test_events_rejects_a_bad_mac(self):
        code, _ = self._req("/events?mac=zz")
        self.assertEqual(code, 400)

    def test_events_filters_by_mac(self):
        code, body = self._req("/events?mac=aa:bb:cc:dd:ee:02")
        self.assertEqual(code, 200)
        # Only the selected device's rows survive. The picker still lists every
        # device (that is how you switch), so assert on the table, not the page.
        table = body.split("<tbody>", 1)[1]
        self.assertIn("aa:bb:cc:dd:ee:02", table)
        self.assertNotIn("aa:bb:cc:dd:ee:01", table)
        self.assertIn("2</strong> event(s)", body)

    # --- open hotspot toggle ----------------------------------------------
    def test_save_can_open_the_hotspot_and_close_it_again(self):
        cur = webadmin.read_kv(self.conf.name)
        self.addCleanup(
            webadmin.write_values, self.conf.name, {"AP_OPEN": cur.get("AP_OPEN", "0")}
        )
        data = (
            f"ap_ssid={cur['AP_SSID']}&ap_pass=&ap_open=1&"
            f"up_ssid={cur['HOTSPOT_SSID']}&up_pass="
        ).encode()
        code, body = self._req("/save", method="POST", data=data)
        self.assertEqual(code, 200)
        self.assertEqual(webadmin.read_kv(self.conf.name)["AP_OPEN"], "1")
        # Turning protection off changes the AP, so the drop warning is right.
        self.assertIn("hotspot will restart", body)
        # And the warning banner must now appear on every page.
        for path in ("/", "/clients", "/events", "/settings"):
            _, page_body = self._req(path)
            self.assertIn("is <strong>OPEN</strong>", page_body)

        # The passphrase must survive, so switching back restores it.
        self.assertEqual(webadmin.read_kv(self.conf.name)["AP_PASS"], cur["AP_PASS"])
        data = (
            f"ap_ssid={cur['AP_SSID']}&ap_pass=&ap_open=0&"
            f"up_ssid={cur['HOTSPOT_SSID']}&up_pass="
        ).encode()
        code, _ = self._req("/save", method="POST", data=data)
        self.assertEqual(webadmin.read_kv(self.conf.name)["AP_OPEN"], "0")
        _, settings = self._req("/settings")
        self.assertNotIn("is <strong>OPEN</strong>", settings)

    def test_save_without_the_toggle_leaves_protection_untouched(self):
        """A stale cached form must never silently open the network."""
        before = webadmin.read_kv(self.conf.name).get("AP_OPEN", "0")
        cur = webadmin.read_kv(self.conf.name)
        data = (
            f"ap_ssid={cur['AP_SSID']}&ap_pass=&"
            f"up_ssid={cur['HOTSPOT_SSID']}&up_pass="
        ).encode()
        self._req("/save", method="POST", data=data)
        self.assertEqual(webadmin.read_kv(self.conf.name).get("AP_OPEN", "0"), before)

    def test_settings_form_offers_both_protection_modes(self):
        _, body = self._req("/settings")
        self.assertIn('name=ap_open value="0"', body)
        self.assertIn('name=ap_open value="1"', body)

    # --- / (status dashboard) ---------------------------------------------
    def test_status_requires_auth(self):
        code, _ = self._req("/", auth=None)
        self.assertEqual(code, 401)

    def test_status_is_the_landing_page(self):
        code, body = self._req("/")
        self.assertEqual(code, 200)
        self.assertIn("<h1>Status</h1>", body)
        self.assertIn('href="/" class="on"', body)

    def test_status_healthy_router(self):
        self.set_watchdog(healthy="1", report="  [ ok ] wlan1 associated\n  [warn] AP channel 6 overlaps\n")
        _, body = self._req("/")
        self.assertIn("Working — clients have internet", body)
        self.assertIn("1 warning(s)", body)
        self.assertIn("wlan1 associated", body)           # the watchdog's checklist

    def test_status_shows_the_upstream_link(self):
        _, body = self._req("/")
        self.assertIn("-61 dBm", body)                    # upstream signal
        self.assertIn("192.168.1.23/24", body)            # its address
        self.assertIn("192.168.1.1", body)                # its gateway
        self.assertIn("overlaps Starlink ch 6", body)     # AP ch 6 vs upstream 2437 MHz

    def test_status_shows_hotspot_crashes_and_clients(self):
        _, body = self._req("/")
        self.assertIn("2 this boot", body)                # NRestarts
        self.assertIn("1 connected", body)                # stations from all_sta

    def test_status_calls_out_an_empty_allowlist(self):
        _, body = self._req("/")
        self.assertIn("42 addresses", body)
        self.assertIn("empty — its traffic is DROPped", body)   # app_gmail has 0

    def test_status_shows_the_friendly_admin_address(self):
        _, body = self._req("/")
        self.assertIn('href="http://router.lan/"', body)   # default ADMIN_HOST

    def test_status_shows_watchdog_repairs(self):
        _, body = self._req("/")
        self.assertIn("REPAIR: restarting rpi-router-wpa.service", body)
        self.assertIn("0.2.5", body)

    def test_status_unhealthy(self):
        self.addCleanup(self.set_watchdog, healthy="1", report="  [ ok ] fine\n")
        self.set_watchdog(healthy="0", report="  [FAIL] wlan1 not associated to Starlink\n")
        _, body = self._req("/")
        self.assertIn("Problem detected", body)
        self.assertIn("wlan1 not associated to Starlink", body)

    def test_status_stale_watchdog(self):
        self.addCleanup(self.set_watchdog, healthy="1", report="  [ ok ] fine\n")
        self.set_watchdog(healthy="1", report="  [ ok ] fine\n", age=900)
        _, body = self._req("/")
        self.assertIn("stopped reporting", body)

    def test_status_before_the_first_watchdog_run(self):
        self.addCleanup(self.set_watchdog, healthy="1", report="  [ ok ] fine\n")
        self.set_watchdog(healthy=None)
        _, body = self._req("/")
        self.assertIn("Starting up", body)

    def test_status_warns_in_open_firewall_mode(self):
        def restore():
            with open(webadmin.MODE_FILE, "w") as f:
                f.write("enforce\n")
        self.addCleanup(restore)
        with open(webadmin.MODE_FILE, "w") as f:
            f.write("open\n")
        _, body = self._req("/")
        self.assertIn("Open mode", body)

    # --- look and feel ----------------------------------------------------
    def test_no_raw_colours_outside_the_token_block(self):
        """House rule: components use tokens, never raw hex."""
        css = webadmin.CSS
        rest = css[css.index("color-scheme:light}") :]
        self.assertEqual(re.findall(r"#[0-9a-fA-F]{3,8}\b", rest), [])

    def test_tables_carry_labels_for_the_phone_layout(self):
        _, body = self._req("/clients")
        self.assertIn('data-label="Signal"', body)
        _, log = self._req("/events")
        self.assertIn("<table class=log>", log)   # compact phone layout
        self.assertIn("width=device-width", body)

    def test_clients_link_to_their_wifi_log(self):
        _, body = self._req("/clients")
        self.assertIn('href="/events?mac=aa:bb:cc:dd:ee:01&amp;since=24h"', body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
