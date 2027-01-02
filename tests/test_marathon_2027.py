# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Adversarial marathon 1 Jan 2027 (post round 8): log fuzzing,
encoding, timestamp/dedupe/threshold gaming, framing variants,
config abuse, DB corruption, rotation and concurrency regressions."""
import hashlib
import hmac
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import tripwr
from tripwr import (detect_agent_anomalies, detect_failed_login_threshold,
                    init_db, insert_log, parse_line)

CFG = {"agent_denial_threshold": 3, "scope_probing_threshold": 99,
       "agent_window_seconds": 300, "auto_revoke_enabled": True,
       "scopr_base_url": "http://scopr.test",
       "scopr_admin_key_env": "SCOPR_ADMIN_KEY"}


def _ts(offset=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=offset)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")


def event(tag, i, agent="victim", reason="scope_not_authorized",
          authenticated=True, offset=0, etype="token_denied",
          outcome="denied", scope="crm:read", timestamp="now"):
    rec = {"event_id": f"{tag}-{i}", "agent_id": agent,
           "event_type": etype, "outcome": outcome, "scope": scope,
           "description": "x",
           "details": {"reason": reason, "authenticated": authenticated}}
    if timestamp == "now":
        rec["timestamp"] = _ts(offset)
    elif timestamp is not None:
        rec["timestamp"] = timestamp
    return parse_line(json.dumps(rec))


class Marathon(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "t.db")
        self.conn = init_db(self.db)
        os.environ["SCOPR_ADMIN_KEY"] = "test-admin"
        os.environ.pop("SCOPR_AUDIT_SIGNING_KEY", None)
        tripwr._recent_revokes.clear()
        self.calls = []
        resp = MagicMock(); resp.status = 200
        resp.read = MagicMock(
            return_value=b'{"status": "success"}')
        resp.__enter__ = MagicMock(return_value=resp)
        resp.__exit__ = MagicMock(return_value=False)
        self.resp = resp

    def tearDown(self):
        self.conn.close(); self.tmp.cleanup()
        os.environ.pop("SCOPR_AUDIT_SIGNING_KEY", None)

    def feed(self, events, cfg=CFG):
        with patch("tripwr._open_no_redirect",
                   side_effect=lambda req, timeout=5:
                   (self.calls.append(req.full_url), self.resp)[1]):
            for e in events:
                if e and insert_log(self.conn, e) is not None:
                    detect_agent_anomalies(self.conn, e, cfg)

    def alerts(self):
        return [r[0] for r in self.conn.execute(
            "SELECT alert_type FROM alerts ORDER BY id")]

    def write(self, name, data, mode="w"):
        path = os.path.join(self.tmp.name, name)
        with open(path, mode) as fh:
            fh.write(data)
        return path

    # --- fuzzing / encoding ---
    def test_deeply_nested_json_does_not_kill_detector(self):
        deep = ('{"event_type":"token_denied","agent_id":"a","details":'
                + '{"a":' * 20000 + '1' + '}' * 20000 + '}')
        good = json.dumps({"event_id": "g1", "timestamp": _ts(),
                           "agent_id": "a", "event_type": "token_denied",
                           "outcome": "denied", "details": {}})
        path = self.write("a.log", deep + "\n" + good + "\n")
        tripwr.process_file(path, self.conn, {})  # must not raise
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM logs").fetchone()[0], 1)

    def test_lone_surrogates_never_crash(self):
        e = parse_line(r'{"event_type":"token_denied",'
                       r'"agent_id":"victim\ud800","event_id":"s1",'
                       r'"outcome":"denied","details":{"reason":"x"}}')
        self.assertIsNotNone(insert_log(self.conn, e))
        os.environ["SCOPR_AUDIT_SIGNING_KEY"] = "k"
        forged = parse_line(
            r'{"event_type":"token_denied","agent_id":"a\ud800",'
            r'"description":"\ud800","sig_alg":"hmac-sha256","sig":"00"}',
            {})
        self.assertEqual(forged["event_type"],
                         "scopr:audit_signature_invalid")
        self.assertIsNotNone(insert_log(self.conn, forged))

    def test_bom_and_utf16_utf32_logs_parse(self):
        line = json.dumps({"event_id": "u1", "timestamp": _ts(),
                           "agent_id": "a", "event_type": "token_denied",
                           "outcome": "denied", "details": {}}) + "\n"
        self.assertIsNotNone(parse_line("\ufeff" + line))
        for enc in ("utf-16", "utf-32", "utf-8-sig"):
            conn = init_db(os.path.join(self.tmp.name, enc + ".db"))
            path = self.write(enc + ".log", line.encode(enc), "wb")
            tripwr.process_file(path, conn, {})
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM logs").fetchone()[0], 1, enc)
            conn.close()

    def test_ansi_and_newline_injection_stripped_from_alerts(self):
        alerts = os.path.join(self.tmp.name, "alerts.txt")
        tripwr.raise_alert(self.conn, "x", "evil \x1b[31mRED\x1b[0m\n"
                           "[ALERT:critical] forged", alerts_file=alerts,
                           agent_id="a\x07b")
        text = open(alerts).read()
        self.assertNotIn("\x1b", text)
        self.assertEqual(text.count("\n"), 1)
        self.assertNotIn("\x07", self.conn.execute(
            "SELECT agent_id FROM alerts").fetchone()[0])

    def test_broken_alerts_path_does_not_crash(self):
        self.assertTrue(tripwr.raise_alert(
            self.conn, "x", "y",
            alerts_file=os.path.join(self.tmp.name, "no-dir", "a.txt"),
            agent_id="a"))

    def test_huge_syslog_line_truncated_in_db(self):
        e = parse_line("Sep 11 16:50:01 h sshd[1]: " + "A" * 500000)
        insert_log(self.conn, e)
        raw, msg = self.conn.execute(
            "SELECT raw, message FROM logs").fetchone()
        self.assertLessEqual(len(raw), 8192)
        self.assertLessEqual(len(msg), 2000)

    # --- normalisation / framing variants ---
    def test_case_and_whitespace_variants_cannot_frame_victim(self):
        # "AGENT_REVOKED" must hit the unauthenticated guard, not the
        # auto-revoke denial-burst path; " victim " is the same agent.
        events = []
        for i in range(3):
            rec = {"event_id": f"case-{i}", "timestamp": _ts(),
                   "agent_id": " victim ", "event_type": "TOKEN_DENIED",
                   "outcome": " Denied ", "scope": "crm:read",
                   "description": "x",
                   "details": {"reason": "AGENT_REVOKED"}}
            events.append(parse_line(json.dumps(rec)))
        self.feed(events)
        self.assertEqual(self.calls, [])
        self.assertIn("revoked_agent_activity", self.alerts())

    def test_zero_width_agent_id_does_not_split_identity(self):
        self.feed([event("zw", i, agent=a) for i, a in enumerate(
            ["victim", "victim\u200b", "victim\u202e"])])
        self.assertIn("agent_denial_burst", self.alerts())

    def test_long_prefix_fields_do_not_collide(self):
        a = parse_line(json.dumps(
            {"event_type": "x", "agent_id": "a" * 128 + "AAAA",
             "event_id": "e" * 128 + "AAAA", "scope": "s" * 128 + "AAAA"}))
        b = parse_line(json.dumps(
            {"event_type": "x", "agent_id": "a" * 128 + "BBBB",
             "event_id": "e" * 128 + "BBBB", "scope": "s" * 128 + "BBBB"}))
        self.assertNotEqual(a["event_id"], b["event_id"])
        self.assertNotEqual(a["agent_id"], b["agent_id"])
        self.assertNotEqual(a["scope"], b["scope"])
        self.assertIsNotNone(insert_log(self.conn, a))
        self.assertIsNotNone(insert_log(self.conn, b))  # not deduped away

    def test_empty_event_id_falls_back_to_line_hash(self):
        evs = [event("empty", i) for i in range(2)]
        for e in evs:
            e["event_id"] = ""
        # distinct raw lines -> both stored despite empty event_id
        evs[1]["raw"] += " "
        self.assertIsNotNone(insert_log(self.conn, evs[0]))
        self.assertIsNotNone(insert_log(self.conn, evs[1]))

    # --- timestamp abuse ---
    def test_bad_or_missing_timestamp_alerts_but_never_revokes(self):
        self.feed([event("badts", i, timestamp="garbage!!")
                   for i in range(3)])
        self.assertEqual(self.calls, [])
        self.assertIn("agent_denial_burst", self.alerts())

    def test_naive_timestamp_read_as_utc(self):
        naive = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        e = event("naive", 0, timestamp=naive)
        self.assertAlmostEqual(e["ts_epoch"], tripwr.now_epoch(), delta=5)

    def test_iso_line_future_timestamp_clamped(self):
        e = parse_line("2999-01-01T00:00:00Z,INFO,hi")
        self.assertLessEqual(e["ts_epoch"], tripwr.now_epoch() + 300)

    def test_invalid_syslog_date_dropped_not_stamped_now(self):
        self.assertIsNone(parse_line(
            "Foo 99 16:50:01 h sshd[1]: Failed password for admin "
            "from 1.2.3.4 port 22"))
        self.assertIsNone(parse_line(
            "Feb 30 16:50:01 h sshd[1]: Failed password for admin "
            "from 1.2.3.4 port 22"))

    # --- SSH parsing ---
    def _ssh(self, sec, ip="5.5.5.5", proc="sshd[1]", method="password",
             prefix=""):
        return parse_line(
            f"{prefix}Sep 11 16:50:{sec:02d} h {proc}: Failed {method} "
            f"for admin from {ip} port 22 ssh2")

    def test_ssh_methods_proc_and_pri(self):
        self.assertEqual(self._ssh(1, method="publickey")["event_type"],
                         "failed_login")
        self.assertEqual(
            self._ssh(2, method="keyboard-interactive/pam")["event_type"],
            "failed_login")
        self.assertEqual(self._ssh(3, proc="sshd-session[9]")["event_type"],
                         "failed_login")
        self.assertEqual(self._ssh(4, prefix="<13>")["event_type"],
                         "failed_login")
        # Another daemon emitting the same text must not frame an IP.
        self.assertEqual(self._ssh(5, proc="cron[1]")["event_type"], "info")

    def test_ip_representations_count_as_one_source(self):
        ips = ["1.2.3.4", "::ffff:1.2.3.4", "1.2.3.4", "::ffff:102:304",
               "1.2.3.4"]
        for i, ip in enumerate(ips):
            e = self._ssh(i + 1, ip=ip)
            self.assertEqual(e["src_ip"], "1.2.3.4")
            insert_log(self.conn, e)
            detect_failed_login_threshold(self.conn, e, 5, 60)
        self.assertIn("multiple_failed_logins", self.alerts())
        for bad in ("999.1.1.1", "01.2.3.4", "1.2.3.4."):
            self.assertEqual(self._ssh(9, ip=bad)["event_type"], "info")

    def test_reverse_order_bursts_still_detected(self):
        for sec in range(8, 0, -1):  # SSH, newest first
            e = self._ssh(sec)
            insert_log(self.conn, e)
            detect_failed_login_threshold(self.conn, e, 5, 60)
        self.assertIn("multiple_failed_logins", self.alerts())
        # Agent denial burst delivered newest-first, middle last.
        self.feed([event("rev", i, offset=o)
                   for i, o in enumerate([200, 0, 100])])
        self.assertIn("agent_denial_burst", self.alerts())
        self.assertEqual(len(self.calls), 1)

    def test_reverse_order_scope_probing_and_token_velocity(self):
        cfg = dict(CFG, agent_denial_threshold=99,
                   scope_probing_threshold=3,
                   agent_token_velocity_threshold=3,
                   agent_token_velocity_window_seconds=300)
        self.feed([event("probe", i, offset=o, scope=f"s{i}")
                   for i, o in enumerate([200, 0, 100])], cfg=cfg)
        self.assertIn("agent_scope_probing", self.alerts())
        self.feed([event("vel", i, offset=o, etype="token_issued",
                         outcome="success", reason=None)
                   for i, o in enumerate([200, 0, 100])], cfg=cfg)
        self.assertIn("agent_token_velocity", self.alerts())

    def test_window_boundary_exact(self):
        # Span exactly == window counts; span window+1 does not.
        self.feed([event("bnd", i, offset=o)
                   for i, o in enumerate([0, 150, 300])])
        self.assertIn("agent_denial_burst", self.alerts())
        conn2 = init_db(os.path.join(self.tmp.name, "b.db"))
        for i, o in enumerate([0, 150, 301]):
            e = event("bnd2", i, offset=o - 301)
            insert_log(conn2, e)
            detect_agent_anomalies(conn2, e, CFG)
        self.assertEqual(conn2.execute(
            "SELECT COUNT(*) FROM alerts").fetchone()[0], 0)
        conn2.close()

    # --- config / revoke abuse ---
    def _config(self, text):
        return tripwr.load_config(self.write("c.yaml", text))

    def test_config_abuse_rejected(self):
        for bad in ("db_file: [1, 2]\n",
                    "alerts_file: 42\n",
                    "scopr_base_url: 'http://127.0.0.1:8000@evil.example'\n",
                    "scopr_base_url: 'ftp://127.0.0.1:8000'\n",
                    "scopr_admin_key_env: 'X; rm -rf'\n",
                    "audit_signing_key_env: 'not a var'\n",
                    "log_files: [a.log]\nalerts_file: a.log\n",
                    "alerts_file: same.txt\nalerts_json_file: same.txt\n"):
            with self.assertRaises(ValueError, msg=bad):
                self._config(bad)

    def test_string_false_never_enables_revoke_direct_cfg(self):
        with patch("tripwr._open_no_redirect") as mock:
            self.assertFalse(tripwr.revoke_agent_via_scopr(
                "victim", dict(CFG, auto_revoke_enabled="false")))
            self.assertFalse(tripwr.revoke_agent_via_scopr(
                "victim", dict(CFG,
                               scopr_base_url="http://127.0.0.1@evil.example")))
        mock.assert_not_called()

    def test_revoke_dotdot_agent_id_encoded(self):
        with patch("tripwr._open_no_redirect",
                   side_effect=lambda req, timeout=5:
                   (self.calls.append(req.full_url), self.resp)[1]):
            self.assertTrue(tripwr.revoke_agent_via_scopr("..", CFG))
        self.assertIn("/agents/%2E%2E/revoke", self.calls[0])

    def test_signed_line_uppercase_sig_accepted(self):
        os.environ["SCOPR_AUDIT_SIGNING_KEY"] = "k"
        rec = {"event_id": "sig1", "timestamp": _ts(), "agent_id": "a",
               "event_type": "token_denied", "outcome": "denied",
               "details": {"reason": "agent_revoked"}}
        canonical = json.dumps(rec, sort_keys=True,
                               separators=(",", ":")).encode()
        rec["sig_alg"] = "hmac-sha256"
        rec["sig"] = hmac.new(b"k", canonical,
                              hashlib.sha256).hexdigest().upper()
        e = parse_line(json.dumps(rec), {})
        self.assertEqual(e["event_type"], "scopr:token_denied")

    # --- DB corruption / concurrency ---
    def test_corrupt_db_raises_database_error(self):
        path = self.write("bad.db", b"not a database" * 100, "wb")
        with self.assertRaises(sqlite3.DatabaseError):
            init_db(path)

    def test_db_trigger_abort_does_not_kill_process_file(self):
        self.conn.execute(
            "CREATE TRIGGER boom BEFORE INSERT ON logs "
            "BEGIN SELECT RAISE(ABORT, 'boom'); END")
        self.conn.commit()
        line = json.dumps({"event_id": "x1", "timestamp": _ts(),
                           "agent_id": "a", "event_type": "token_denied",
                           "outcome": "denied", "details": {}})
        path = self.write("a.log", line + "\n" + line.replace("x1", "x2")
                          + "\n")
        tripwr.process_file(path, self.conn, {})  # must not raise

    def test_concurrent_alert_dedupe_and_insert(self):
        def raiser():
            conn = init_db(self.db)
            tripwr.raise_alert(conn, "race", "x", agent_id="a")
            conn.close()
        threads = [threading.Thread(target=raiser) for _ in range(8)]
        [t.start() for t in threads]; [t.join() for t in threads]
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE alert_type='race'"
        ).fetchone()[0], 1)
        e = event("race", 0)
        results = []
        def inserter():
            conn = init_db(self.db)
            results.append(insert_log(conn, dict(e)))
            conn.close()
        threads = [threading.Thread(target=inserter) for _ in range(8)]
        [t.start() for t in threads]; [t.join() for t in threads]
        self.assertEqual(sum(r is not None for r in results), 1)

    def test_summary_strips_ansi(self):
        self.conn.execute(
            "INSERT INTO logs (ts_epoch, ts_iso, event_type, agent_id,"
            " outcome) VALUES (0, 'x', 'evil\x1b[31m', 'a\x1b[0m',"
            " 'denied')")
        self.conn.commit()
        self.assertNotIn("\x1b", tripwr.summary(self.conn))

    # --- tail: multi-file, partial line, rotation (subprocess) ---
    def test_tail_multifile_partial_line_and_rotation(self):
        log1 = self.write("one.log", "")
        log2 = self.write("two.log", "")
        cfg = self.write("tail.yaml",
                         f"db_file: {self.db}\n"
                         f"log_files: [{log1}, {log2}]\n"
                         f"alerts_file: {self.tmp.name}/al.txt\n"
                         f"alerts_json_file: {self.tmp.name}/al.jsonl\n")
        root = os.path.join(os.path.dirname(__file__), "..")
        proc = subprocess.Popen(
            [sys.executable, os.path.join(root, "tripwr.py"),
             "--config", cfg, "--tail"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(1.0)
            rec = {"event_id": "tail-1", "timestamp": _ts(),
                   "agent_id": "a", "event_type": "token_denied",
                   "outcome": "denied", "details": {}}
            line = json.dumps(rec)
            with open(log2, "a") as fh:  # second file must be followed
                fh.write(line[:20]); fh.flush()  # partial write
            time.sleep(1.2)
            with open(log2, "a") as fh:
                fh.write(line[20:] + "\n")
            # Rotate first file, then write to the new inode.
            os.rename(log1, log1 + ".old")
            with open(log1, "w") as fh:
                fh.write(json.dumps(dict(rec, event_id="tail-2")) + "\n")
            deadline = time.time() + 8
            ids = set()
            while time.time() < deadline:
                ids = {r[0] for r in self.conn.execute(
                    "SELECT event_id FROM logs")}
                if {"tail-1", "tail-2"} <= ids:
                    break
                time.sleep(0.3)
            self.assertTrue({"tail-1", "tail-2"} <= ids, ids)
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    def test_main_skips_unreadable_log_and_continues(self):
        good = self.write("good.log", json.dumps(
            {"event_id": "m1", "timestamp": _ts(), "agent_id": "a",
             "event_type": "token_denied", "outcome": "denied",
             "details": {}}) + "\n")
        cfg = self.write("main.yaml",
                         f"db_file: {self.db}\n"
                         f"log_files: [{self.tmp.name}, {good}]\n"
                         f"alerts_file: {self.tmp.name}/al.txt\n"
                         f"alerts_json_file: {self.tmp.name}/al.jsonl\n")
        root = os.path.join(os.path.dirname(__file__), "..")
        out = subprocess.run(
            [sys.executable, os.path.join(root, "tripwr.py"),
             "--config", cfg, "--run-once"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM logs").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()


class MarathonRound2(unittest.TestCase):
    setUp = Marathon.setUp
    tearDown = Marathon.tearDown
    feed = Marathon.feed
    alerts = Marathon.alerts

    def test_failed_revoke_retries_despite_alert_dedupe(self):
        tripwr._pending_revokes.clear()
        outcomes = [False, True]
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          side_effect=lambda a, c: outcomes.pop(0)) as rv:
            for i in range(4):  # 4th denial: alert deduped, retry fires
                e = event("retry", i)
                if insert_log(self.conn, e) is not None:
                    detect_agent_anomalies(self.conn, e, CFG)
        self.assertEqual(rv.call_count, 2)
        self.assertIn("agent_auto_revoked", self.alerts())

    def test_reason_separator_variant_still_unauthenticated(self):
        self.feed([event("sep", i, reason="agent-revoked",
                         authenticated=None) for i in range(3)])
        self.assertEqual(self.calls, [])
        self.assertIn("revoked_agent_activity", self.alerts())

    def test_wal_sidecars_not_world_readable(self):
        import stat as statmod
        for suffix in ("", "-wal"):
            path = self.db + suffix
            if os.path.exists(path):
                self.assertEqual(
                    statmod.S_IMODE(os.stat(path).st_mode) & 0o077, 0, path)
