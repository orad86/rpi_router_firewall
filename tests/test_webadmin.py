#!/usr/bin/env python3
"""Unit tests for webadmin.py (stdlib unittest, no external deps).

Run:  python3 -m unittest discover -s tests -v
  or: python3 tests/test_webadmin.py
"""
import hashlib
import importlib.util
import os
import tempfile
import unittest

# Import webadmin.py by path without executing its __main__ block.
_HERE = os.path.dirname(os.path.abspath(__file__))
_MOD_PATH = os.path.join(_HERE, "..", "webadmin", "webadmin.py")
_spec = importlib.util.spec_from_file_location("webadmin", _MOD_PATH)
webadmin = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(webadmin)


SAMPLE_CONF = """# comment line
AP_IF="wlan0"
INET_IF="wlan1"
AP_IP="192.168.50.1"
COUNTRY="US"
AP_SSID="Example-Hotspot"
AP_PASS="example-pass-1"
HOTSPOT_SSID="UpstreamWiFi"
HOTSPOT_PASS="example-pass-2"
"""


class ValidationTests(unittest.TestCase):
    def test_psk_must_be_ascii_within_63_bytes(self):
        self.assertTrue(webadmin.valid("psk", "a" * 63))
        self.assertFalse(webadmin.valid("psk", "é" * 63))     # 63 chars, 126 bytes
        self.assertFalse(webadmin.valid("psk", "pässword1"))

    def test_origin_check(self):
        ok = webadmin.origin_ok
        self.assertTrue(ok("http://router.lan", None, "router.lan"))
        self.assertTrue(ok(None, "http://192.168.50.1:8088/settings", "192.168.50.1:8088"))
        self.assertTrue(ok(None, None, "router.lan"))          # no header: token decides
        self.assertFalse(ok("http://evil.example", None, "router.lan"))
        self.assertFalse(ok("null", None, "router.lan"))

    def test_throttle_window(self):
        webadmin._fails.clear()
        for _ in range(webadmin.FAIL_LIMIT):
            webadmin.note_failure("10.0.0.9", now=100.0)
        self.assertTrue(webadmin.throttled("10.0.0.9", now=101.0))
        self.assertFalse(webadmin.throttled("10.0.0.9", now=100.0 + webadmin.FAIL_WINDOW + 1))
        self.assertFalse(webadmin.throttled("10.0.0.10", now=101.0))
        webadmin._fails.clear()

    def test_ssid_length_bounds(self):
        self.assertTrue(webadmin.valid("ssid", "A"))            # 1 byte ok
        self.assertTrue(webadmin.valid("ssid", "X" * 32))       # 32 bytes ok
        self.assertFalse(webadmin.valid("ssid", ""))            # empty rejected
        self.assertFalse(webadmin.valid("ssid", "X" * 33))      # 33 rejected

    def test_ssid_utf8_byte_counting(self):
        # "é" is 2 UTF-8 bytes: 16 of them = 32 bytes (ok), 17 = 34 (reject).
        self.assertTrue(webadmin.valid("ssid", "é" * 16))
        self.assertFalse(webadmin.valid("ssid", "é" * 17))

    def test_psk_length_bounds(self):
        self.assertFalse(webadmin.valid("psk", "short"))        # <8 rejected
        self.assertTrue(webadmin.valid("psk", "12345678"))      # 8 ok
        self.assertTrue(webadmin.valid("psk", "x" * 63))        # 63 ok
        self.assertFalse(webadmin.valid("psk", "x" * 64))       # 64 rejected

    def test_forbidden_shell_metacharacters(self):
        for bad in ['a"b', "a`b", "a$b", "a\\b", "a\nb", "a\rb"]:
            self.assertFalse(webadmin.valid("ssid", bad), f"should reject {bad!r}")
            self.assertFalse(webadmin.valid("psk", bad + "xxxxxx"))

    def test_nonprintable_rejected(self):
        self.assertFalse(webadmin.valid("ssid", "ab\x00cd"))
        self.assertFalse(webadmin.valid("ssid", "ab\tcd"))


class ConfigIOTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
        self.tmp.write(SAMPLE_CONF)
        self.tmp.close()
        self.path = self.tmp.name

    def tearDown(self):
        os.unlink(self.path)

    def test_read_kv_strips_quotes_and_comments(self):
        kv = webadmin.read_kv(self.path)
        self.assertEqual(kv["AP_SSID"], "Example-Hotspot")
        self.assertEqual(kv["HOTSPOT_SSID"], "UpstreamWiFi")
        self.assertNotIn("# comment line", kv)

    def test_read_kv_missing_file(self):
        self.assertEqual(webadmin.read_kv("/no/such/file"), {})

    def test_read_kv_ignores_inline_comments(self):
        # Regression: a trailing '# comment' on a value line (as in the shipped
        # template) must not leak into the value — this broke the AP_IP bind.
        tmp = tempfile.NamedTemporaryFile("w", delete=False)
        tmp.write('AP_IP="192.168.50.1"   # the AP address\n')
        tmp.write("COUNTRY=US   # regdomain\n")
        tmp.write('AP_PASS="pa#ssword"   # a hash inside quotes stays\n')
        tmp.close()
        kv = webadmin.read_kv(tmp.name)
        os.unlink(tmp.name)
        self.assertEqual(kv["AP_IP"], "192.168.50.1")
        self.assertEqual(kv["COUNTRY"], "US")
        self.assertEqual(kv["AP_PASS"], "pa#ssword")

    def test_write_values_updates_only_targets(self):
        webadmin.write_values(self.path, {"AP_SSID": "NewAP", "AP_PASS": "newpass1"})
        kv = webadmin.read_kv(self.path)
        self.assertEqual(kv["AP_SSID"], "NewAP")
        self.assertEqual(kv["AP_PASS"], "newpass1")
        # Untouched keys preserved.
        self.assertEqual(kv["HOTSPOT_SSID"], "UpstreamWiFi")
        self.assertEqual(kv["AP_IF"], "wlan0")

    def test_write_values_preserves_comments_and_structure(self):
        webadmin.write_values(self.path, {"HOTSPOT_SSID": "NewUp"})
        with open(self.path) as f:
            text = f.read()
        self.assertIn("# comment line", text)
        self.assertIn('HOTSPOT_SSID="NewUp"', text)

    def test_write_values_roundtrip_value_with_spaces(self):
        webadmin.write_values(self.path, {"HOTSPOT_SSID": "My Home Net"})
        self.assertEqual(webadmin.read_kv(self.path)["HOTSPOT_SSID"], "My Home Net")

    def test_write_values_sets_600_perms(self):
        webadmin.write_values(self.path, {"AP_SSID": "Perms"})
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)


ALL_STA = """aa:bb:cc:dd:ee:01
flags=[AUTH][ASSOC][AUTHORIZED][SHORT_PREAMBLE][WMM]
connected_time=3725
inactive_msec=1200
signal=-58
rx_bytes=90210
tx_bytes=1048576
aa:bb:cc:dd:ee:02
flags=[AUTH][ASSOC]
connected_time=45
signal=-81
"""

LEASES = """1893456000 aa:bb:cc:dd:ee:01 192.168.50.11 galaxy-s21 01:aa:bb:cc:dd:ee:01
1893456000 aa:bb:cc:dd:ee:02 192.168.50.12 * *
garbage line
"""

# Real-shaped hostapd output: association, the key handshake, then a kick.
JOURNAL = """2026-09-17T08:00:01+0300 pi hostapd[431]: wlan0: STA aa:bb:cc:dd:ee:01 IEEE 802.11: associated
2026-09-17T08:00:01+0300 pi hostapd[431]: wlan0: STA aa:bb:cc:dd:ee:01 WPA: pairwise key handshake completed (RSN)
2026-09-17T08:00:01+0300 pi hostapd[431]: wlan0: AP-STA-CONNECTED aa:bb:cc:dd:ee:01
2026-09-17T08:31:44+0300 pi hostapd[431]: wlan0: STA aa:bb:cc:dd:ee:01 IEEE 802.11: disassociated due to inactivity
2026-09-17T09:02:10+0300 pi hostapd[431]: wlan0: STA aa:bb:cc:dd:ee:02 IEEE 802.11: associated
2026-09-17T09:02:13+0300 pi hostapd[431]: wlan0: STA aa:bb:cc:dd:ee:02 IEEE 802.11: deauthenticated due to local deauth request
2026-09-17T09:10:00+0300 pi systemd[1]: Started RPi Router - hostapd (AP on wlan0).
2026-09-17T09:11:00+0300 pi hostapd[431]: wlan0: some chatter we do not care about
"""


class StationParsingTests(unittest.TestCase):
    def test_parse_all_sta_two_stations(self):
        sta = webadmin.parse_all_sta(ALL_STA)
        self.assertEqual(set(sta), {"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"})
        self.assertEqual(sta["aa:bb:cc:dd:ee:01"]["signal"], "-58")
        self.assertEqual(sta["aa:bb:cc:dd:ee:01"]["connected_time"], "3725")

    def test_parse_all_sta_tolerates_missing_fields(self):
        # Field sets differ between hostapd versions and drivers; a station that
        # reports less must still appear rather than breaking the page.
        sta = webadmin.parse_all_sta(ALL_STA)
        self.assertNotIn("rx_bytes", sta["aa:bb:cc:dd:ee:02"])

    def test_parse_all_sta_empty(self):
        self.assertEqual(webadmin.parse_all_sta(""), {})

    def test_parse_leases(self):
        leases = webadmin.parse_leases(LEASES)
        self.assertEqual(leases["aa:bb:cc:dd:ee:01"], ("192.168.50.11", "galaxy-s21"))
        # '*' means the client sent no hostname — show nothing, not a literal '*'.
        self.assertEqual(leases["aa:bb:cc:dd:ee:02"], ("192.168.50.12", ""))
        self.assertEqual(len(leases), 2)


class EventParsingTests(unittest.TestCase):
    def setUp(self):
        self.rows = webadmin.parse_journal_events(JOURNAL)

    def test_recognises_the_event_kinds(self):
        kinds = [(r["mac"], r["kind"]) for r in self.rows]
        self.assertIn(("aa:bb:cc:dd:ee:01", "connected"), kinds)
        self.assertIn(("aa:bb:cc:dd:ee:01", "handshake"), kinds)
        self.assertIn(("aa:bb:cc:dd:ee:01", "kicked"), kinds)

    def test_keeps_the_timestamp(self):
        self.assertTrue(self.rows[0]["ts"].startswith("2026-09-17T08:00:01"))

    def test_unit_lifecycle_lines_are_ap_wide(self):
        ap = [r for r in self.rows if r["kind"] == "ap"]
        self.assertEqual(len(ap), 1)
        self.assertIsNone(ap[0]["mac"])

    def test_unmatched_chatter_is_dropped(self):
        self.assertFalse(any("chatter" in r["detail"] for r in self.rows))

    def test_inactivity_kick_is_labelled_as_such(self):
        kicked = [r for r in self.rows if r["kind"] == "kicked"
                  and r["mac"] == "aa:bb:cc:dd:ee:01"]
        self.assertIn("inactivity", kicked[0]["detail"])


class HandshakeFailureTests(unittest.TestCase):
    """The whole point of the event log: tell a real handshake failure (which a
    phone reports as a wrong password) from an ordinary disconnect."""

    def test_flags_a_disconnect_with_no_completed_handshake(self):
        rows = webadmin.annotate_handshake_failures(
            webadmin.parse_journal_events(JOURNAL)
        )
        failed = [r for r in rows if r.get("failed_handshake")]
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0]["mac"], "aa:bb:cc:dd:ee:02")
        self.assertIn("before the handshake completed", failed[0]["detail"])

    def test_does_not_flag_a_client_that_completed_its_handshake(self):
        rows = webadmin.annotate_handshake_failures(
            webadmin.parse_journal_events(JOURNAL)
        )
        first = [r for r in rows if r["mac"] == "aa:bb:cc:dd:ee:01"]
        self.assertFalse(any(r.get("failed_handshake") for r in first))

    def test_reconnect_after_a_failure_is_not_retroactively_flagged(self):
        log = (
            "2026-09-17T08:00:01 p hostapd[1]: wlan0: STA aa:bb:cc:dd:ee:01 IEEE 802.11: associated\n"
            "2026-09-17T08:00:04 p hostapd[1]: wlan0: STA aa:bb:cc:dd:ee:01 IEEE 802.11: deauthenticated\n"
            "2026-09-17T08:00:20 p hostapd[1]: wlan0: STA aa:bb:cc:dd:ee:01 IEEE 802.11: associated\n"
            "2026-09-17T08:00:21 p hostapd[1]: wlan0: STA aa:bb:cc:dd:ee:01 WPA: pairwise key handshake completed (RSN)\n"
            "2026-09-17T09:00:00 p hostapd[1]: wlan0: STA aa:bb:cc:dd:ee:01 IEEE 802.11: disassociated\n"
        )
        rows = webadmin.annotate_handshake_failures(webadmin.parse_journal_events(log))
        failed = [r for r in rows if r.get("failed_handshake")]
        self.assertEqual(len(failed), 1)          # only the first attempt
        self.assertEqual(failed[0]["ts"][:19], "2026-09-17T08:00:04")


class CrashAndDebugLineTests(unittest.TestCase):
    """hostapd crashes and the handshake debug lines (logger_stdout_level=1)."""

    def test_crash_row_carries_systemds_exit_reason(self):
        log = (
            "2026-10-11T06:07:02+0100 pi systemd[1]: rpi-router-hostapd.service: "
            "Main process exited, code=killed, status=11/SEGV\n"
            "2026-10-11T06:07:02+0100 pi systemd[1]: rpi-router-hostapd.service: "
            "Scheduled restart job, restart counter is at 1.\n"
        )
        rows = webadmin.parse_journal_events(log)
        self.assertEqual([r["kind"] for r in rows], ["ap", "ap"])
        self.assertIsNone(rows[0]["mac"])
        self.assertEqual(rows[0]["detail"],
                         "hotspot process exited (code=killed, status=11/SEGV)")
        self.assertEqual(rows[1]["detail"], "hotspot is being restarted (it exited)")

    def test_handshake_debug_lines_add_no_rows(self):
        # Exactly what hostapd 2.10 prints for one join at logger_stdout_level=1.
        # None of it may be mistaken for a join or a leave, or the failed-
        # handshake flag below would fire on healthy clients.
        mac = "aa:bb:cc:dd:ee:01"
        lines = [
            "IEEE 802.11: associated",
            "WPA: event 1 notification",
            "WPA: start authentication",
            "WPA: sending 1/4 msg of 4-Way Handshake",
            "WPA: received EAPOL-Key frame (2/4 Pairwise)",
            "WPA: sending 3/4 msg of 4-Way Handshake",
            "WPA: received EAPOL-Key frame (4/4 Pairwise)",
            "WPA: pairwise key handshake completed (RSN)",
        ]
        log = "".join(
            f"2026-10-17T09:00:0{i}+0100 pi hostapd[1]: wlan0: STA {mac} {t}\n"
            for i, t in enumerate(lines)
        )
        rows = webadmin.annotate_handshake_failures(webadmin.parse_journal_events(log))
        self.assertEqual([r["kind"] for r in rows], ["connected", "handshake"])
        self.assertFalse(any(r.get("failed_handshake") for r in rows))

    def test_a_timed_out_handshake_is_still_flagged(self):
        mac = "aa:bb:cc:dd:ee:02"
        log = "".join(
            f"2026-10-17T09:00:0{i}+0100 pi hostapd[1]: wlan0: STA {mac} {t}\n"
            for i, t in enumerate([
                "IEEE 802.11: associated",
                "WPA: sending 1/4 msg of 4-Way Handshake",
                "WPA: EAPOL-Key timeout",
                "WPA: PTKSTART: Retry limit 8 reached",
                "IEEE 802.11: deauthenticated due to local deauth request",
            ])
        )
        rows = webadmin.annotate_handshake_failures(webadmin.parse_journal_events(log))
        failed = [r for r in rows if r.get("failed_handshake")]
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0]["kind"], "kicked")


def _sta(mac, *lines):
    return "".join(
        f"2026-10-17T09:00:{i:02d}+0100 pi hostapd[1]: wlan0: STA {mac} {t}\n"
        for i, t in enumerate(lines)
    )


class HandshakeCauseTests(unittest.TestCase):
    """A wrong password vs a handshake whose replies never arrived (#5, #9)."""

    def test_invalid_mic_is_a_wrong_password(self):
        log = _sta(
            "aa:bb:cc:dd:ee:03",
            "IEEE 802.11: associated",
            "WPA: sending 1/4 msg of 4-Way Handshake",
            "WPA: received EAPOL-Key frame (2/4 Pairwise)",
            "WPA: invalid MIC in msg 2/4 of 4-Way Handshake",
            "IEEE 802.11: deauthenticated due to local deauth request",
        )
        rows = webadmin.annotate_handshake_failures(webadmin.parse_journal_events(log))
        self.assertEqual([r["kind"] for r in rows], ["connected", "badpass", "kicked"])
        self.assertEqual(rows[-1]["cause"], "badpass")
        self.assertIn("wrong password", rows[-1]["detail"])

    def test_one_bad_attempt_is_shown_once(self):
        # hostapd logs "invalid MIC" AND emits AP-STA-POSSIBLE-PSK-MISMATCH.
        mac = "aa:bb:cc:dd:ee:03"
        log = _sta(mac, "IEEE 802.11: associated", "WPA: invalid MIC in msg 2/4 of 4-Way Handshake")
        log += f"2026-10-17T09:00:09+0100 pi hostapd[1]: wlan0: AP-STA-POSSIBLE-PSK-MISMATCH {mac}\n"
        rows = webadmin.annotate_handshake_failures(webadmin.parse_journal_events(log))
        self.assertEqual([r["kind"] for r in rows].count("badpass"), 1)

    def test_eapol_timeout_is_lost_frames_not_a_password(self):
        log = _sta(
            "aa:bb:cc:dd:ee:02",
            "IEEE 802.11: associated",
            "WPA: EAPOL-Key timeout",
            "WPA: PTKSTART: Retry limit 8 reached",
            "IEEE 802.11: deauthenticated due to local deauth request",
        )
        rows = webadmin.annotate_handshake_failures(webadmin.parse_journal_events(log))
        self.assertEqual([r["kind"] for r in rows], ["connected", "kicked"])  # no marker rows
        self.assertEqual(rows[-1]["cause"], "lost")
        self.assertIn("not a wrong password", rows[-1]["detail"])

    def test_wrong_password_outweighs_a_timeout(self):
        log = _sta(
            "aa:bb:cc:dd:ee:02",
            "IEEE 802.11: associated",
            "WPA: invalid MIC in msg 2/4 of 4-Way Handshake",
            "WPA: EAPOL-Key timeout",
            "IEEE 802.11: deauthenticated",
        )
        rows = webadmin.annotate_handshake_failures(webadmin.parse_journal_events(log))
        self.assertEqual(rows[-1]["cause"], "badpass")


class StatusParsingTests(unittest.TestCase):
    def test_ladder_report(self):
        text = "  [ ok ] wlan1 exists\n  [warn] AP channel 6 overlaps\n  [FAIL] no default route\n         would repair: x\n"
        self.assertEqual(
            webadmin.parse_ladder_report(text),
            [("ok", "wlan1 exists"), ("warn", "AP channel 6 overlaps"), ("fail", "no default route")],
        )

    def test_iw_link(self):
        out = webadmin.parse_iw_link(
            "Connected to 74:24:9f:00:00:01 (on wlan1)\n\tSSID: UpstreamWiFi\n\tfreq: 2437.0\n\tsignal: -61 dBm\n"
        )
        self.assertEqual(out, {"connected": True, "ssid": "UpstreamWiFi", "freq": "2437", "signal": "-61"})
        self.assertEqual(webadmin.parse_iw_link("Not connected.\n"), {"connected": False})
        self.assertEqual(webadmin.parse_iw_link(""), {})

    def test_freq_to_channel(self):
        self.assertEqual(webadmin.freq_to_channel("2412"), 1)
        self.assertEqual(webadmin.freq_to_channel("2462"), 11)
        self.assertEqual(webadmin.freq_to_channel("5180"), 36)
        self.assertIsNone(webadmin.freq_to_channel(None))

    def test_iw_channel(self):
        self.assertEqual(webadmin.parse_iw_channel("\ttype AP\n\tchannel 11 (2462 MHz), width: 20 MHz"), 11)
        self.assertIsNone(webadmin.parse_iw_channel(""))

    def test_ip_and_route(self):
        self.assertEqual(webadmin.parse_ip_brief("wlan1  UP  192.168.1.23/24 \n"), "192.168.1.23/24")
        self.assertEqual(webadmin.parse_ip_brief("wlan1  DOWN\n"), "")
        routes = "default via 10.0.0.1 dev eth0\ndefault via 192.168.1.1 dev wlan1 proto dhcp\n"
        self.assertEqual(webadmin.parse_default_route(routes, "wlan1"), "192.168.1.1")
        self.assertEqual(webadmin.parse_default_route(routes, "wlan9"), "10.0.0.1")
        self.assertEqual(webadmin.parse_default_route("", "wlan1"), "")

    def test_systemctl_show_and_ipset(self):
        self.assertEqual(
            webadmin.parse_systemctl_show("ActiveState=active\nNRestarts=3\n"),
            {"ActiveState": "active", "NRestarts": "3"},
        )
        self.assertEqual(webadmin.parse_ipset_count("Name: app_x\nNumber of entries: 17\n"), 17)
        self.assertIsNone(webadmin.parse_ipset_count(""))

    def test_watchdog_journal_keeps_only_noteworthy_lines(self):
        pre = "2026-10-17T08:00:00+0300 pi rpi-router-healthcheck.sh[9]: [2026-10-17 08:00:00] rpi-router-healthcheck: "
        text = (
            pre + "another healthcheck run holds the lock; skipping\n"
            + pre + "REPAIR: restarting rpi-router-wpa.service\n"
            + pre + "WARNING: rpi-router-hostapd.service crashed and systemd restarted it\n"
            + pre + "UNHEALTHY — rung detail follows:\n"
            + "2026-10-17T08:00:00+0300 pi rpi-router-healthcheck.sh[9]:     [FAIL] no default route\n"
            + "2026-10-17T08:00:00+0300 pi rpi-router-healthcheck.sh[9]:     [ ok ] wlan1 exists\n"
            + pre + "upstream healthy (recovered or first check)\n"
        )
        tones = [e["tone"] for e in webadmin.parse_watchdog_journal(text)]
        self.assertEqual(tones, ["nav", "warn", "fail", "fail", "ok"])

    def test_signal_quality(self):
        self.assertEqual(webadmin.signal_quality("-58"), ("good", "ok"))
        self.assertEqual(webadmin.signal_quality("-70 dBm"), ("fair", "warn"))
        self.assertEqual(webadmin.signal_quality("-81"), ("poor", "fail"))
        self.assertIsNone(webadmin.signal_quality(None))

    def test_watchdog_state(self):
        with tempfile.TemporaryDirectory() as d:
            orig = webadmin.STATE_DIR
            webadmin.STATE_DIR = d
            try:
                self.assertEqual(webadmin.read_watchdog()["healthy"], None)
                with open(os.path.join(d, "healthcheck.state"), "w") as f:
                    f.write("usb_id=1-1\nhealthy=0\n")
                with open(os.path.join(d, "last-report.txt"), "w") as f:
                    f.write("  [FAIL] x\n")
                wd = webadmin.read_watchdog()
                self.assertIs(wd["healthy"], False)
                self.assertLess(wd["age"], 60)
                self.assertEqual(wd["checks"], [("fail", "x")])
            finally:
                webadmin.STATE_DIR = orig


class FormattingTests(unittest.TestCase):
    def test_human_bytes(self):
        self.assertEqual(webadmin.human_bytes(512), "512 B")
        self.assertEqual(webadmin.human_bytes(1536), "1.5 KB")
        self.assertEqual(webadmin.human_bytes("1048576"), "1.0 MB")

    def test_human_bytes_handles_missing_values(self):
        self.assertEqual(webadmin.human_bytes(None), "—")
        self.assertEqual(webadmin.human_bytes("n/a"), "—")

    def test_human_duration(self):
        self.assertEqual(webadmin.human_duration(45), "45s")
        self.assertEqual(webadmin.human_duration(600), "10m")
        self.assertEqual(webadmin.human_duration(3725), "1h 02m")
        self.assertEqual(webadmin.human_duration(None), "—")

    def test_human_duration_converts_milliseconds(self):
        self.assertEqual(webadmin.human_duration("90000", 1000), "1m")
        # hostapd's field set varies by version: a missing or junk value must
        # render as a dash rather than crash the whole clients page.
        self.assertEqual(webadmin.human_duration(None, 1000), "—")
        self.assertEqual(webadmin.human_duration("n/a", 1000), "—")

    def test_time_windows_are_an_allowlist(self):
        # The value reaches journalctl, so free text must not.
        self.assertIn("24h", webadmin.SINCE_CHOICES)
        self.assertNotIn("; rm -rf /", webadmin.SINCE_CHOICES)

    def test_mac_validation(self):
        self.assertTrue(webadmin.MAC_RE.match("aa:bb:cc:dd:ee:01"))
        self.assertFalse(webadmin.MAC_RE.match("zz:bb:cc:dd:ee:01"))
        self.assertFalse(webadmin.MAC_RE.match("aa:bb:cc:dd:ee"))


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
        iters, salt = 1000, bytes.fromhex("00112233445566778899aabbccddeeff")
        h = hashlib.pbkdf2_hmac("sha256", b"s3cret!!", salt, iters).hex()
        self.tmp.write(f"ADMIN_USER=admin\nADMIN_PBKDF2=sha256${iters}${salt.hex()}${h}\n")
        self.tmp.close()
        self._orig = webadmin.WEBCONF
        webadmin.WEBCONF = self.tmp.name

    def tearDown(self):
        webadmin.WEBCONF = self._orig
        os.unlink(self.tmp.name)

    @staticmethod
    def _hdr(user, pw):
        import base64
        return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()

    def test_correct_credentials(self):
        self.assertTrue(webadmin.check_auth(self._hdr("admin", "s3cret!!")))

    def test_wrong_password(self):
        self.assertFalse(webadmin.check_auth(self._hdr("admin", "nope")))

    def test_wrong_user(self):
        self.assertFalse(webadmin.check_auth(self._hdr("root", "s3cret!!")))

    def test_missing_or_malformed_header(self):
        self.assertFalse(webadmin.check_auth(None))
        self.assertFalse(webadmin.check_auth(""))
        self.assertFalse(webadmin.check_auth("Bearer abc"))
        self.assertFalse(webadmin.check_auth("Basic not-base64!!"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
