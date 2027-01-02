# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Tripwr-only adversarial marathon #2, 1 Jan 2027: unauthenticated
reason families, syslog format coverage, identity normalisation,
dedupe/alert poisoning, config abuse, tail robustness, exhaustion."""
import json
import os
import sqlite3
import stat as statmod
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import tripwr
from tripwr import (detect_agent_anomalies, init_db, insert_log,
                    parse_line)

CFG = {"agent_denial_threshold": 3, "scope_probing_threshold": 99,
       "agent_window_seconds": 300, "auto_revoke_enabled": True,
       "scopr_base_url": "http://scopr.test",
       "scopr_admin_key_env": "SCOPR_ADMIN_KEY"}


def _ts(offset=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=offset)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")


def event(tag, i, agent="victim", reason="scope_not_authorized",
          authenticated="omit", offset=0, etype="token_denied",
          outcome="denied", scope="crm:read"):
    details = {"reason": reason}
    if authenticated != "omit":
        details["authenticated"] = authenticated
    rec = {"event_id": f"{tag}-{i}", "timestamp": _ts(offset),
           "agent_id": agent, "event_type": etype, "outcome": outcome,
           "scope": scope, "description": "x", "details": details}
    return parse_line(json.dumps(rec))


class Marathon2(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "t.db")
        self.conn = init_db(self.db)
        os.environ["SCOPR_ADMIN_KEY"] = "test-admin"
        os.environ.pop("SCOPR_AUDIT_SIGNING_KEY", None)
        tripwr._recent_revokes.clear()
        tripwr._pending_revokes.clear()
        self.calls = []
        resp = MagicMock()
        resp.status = 200
        resp.read = MagicMock(
            return_value=b'{"status": "success"}')
        resp.__enter__ = MagicMock(return_value=resp)
        resp.__exit__ = MagicMock(return_value=False)
        self.resp = resp

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()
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

    # --- unauthenticated framing: reason families, not a fixed list ---
    def test_new_unauth_reason_names_never_frame_victim(self):
        for reason in ("pop_expired", "pop:expired", "unknown_agent",
                       "agent_not_found", "invalid_signature",
                       "secret_mismatch", "token_revoked",
                       "authentication_failed", "agent.revoked",
                       "unknown/agent"):
            self.conn.execute("DELETE FROM logs")
            self.conn.execute("DELETE FROM alerts")
            self.conn.commit()
            tripwr._recent_revokes.clear()
            self.calls.clear()
            self.feed([event("u", i, reason=reason) for i in range(3)])
            self.assertEqual(self.calls, [], reason)

    def test_direct_entry_string_false_is_unauthenticated(self):
        events = [event("s", i) for i in range(3)]
        for e in events:
            e["authenticated"] = "false"
        self.feed(events)
        self.assertEqual(self.calls, [])
        row = self.conn.execute(
            "SELECT authenticated FROM logs LIMIT 1").fetchone()
        self.assertEqual(row[0], 0)

    def test_stale_alert_does_not_dedupe_away_fresh_revoke(self):
        # Window wider than the stale guard: historic burst fires the
        # alert (no revoke); the fresh hit inside the 60s alert
        # dedupe must still revoke.
        cfg = dict(CFG, agent_window_seconds=10000)
        self.feed([event("st", i, offset=-2000) for i in range(3)],
                  cfg=cfg)
        self.assertEqual(self.calls, [])
        self.feed([event("st", 3, offset=0)], cfg=cfg)
        self.assertEqual(len(self.calls), 1)

    # --- identity / token normalisation ---
    def test_invisible_and_compat_identity_variants_merge(self):
        self.feed([event("id", i, agent=a) for i, a in enumerate(
            ["victim", "victim\ufe0f", "victim\u00ad"])])
        self.assertIn("agent_denial_burst", self.alerts())
        e = parse_line(json.dumps(
            {"event_type": "token_denied", "agent_id": "cafe\u0301",
             "outcome": "denied", "details": {}}))
        self.assertEqual(e["agent_id"], "caf\u00e9")  # NFC
        e = parse_line(json.dumps(
            {"event_type": "token_denied", "agent_id": "vic\u00a0tim",
             "outcome": "denied", "details": {}}))
        self.assertEqual(e["agent_id"], "vic tim")  # NBSP -> space

    def test_event_prefix_and_outcome_variants_detected(self):
        self.feed([event("p", i, etype="scopr:done_claim_false",
                         reason=None, outcome="deny")
                   for i in range(2)])
        self.assertIn("agent_repeat_false_done", self.alerts())

    def test_duplicate_json_keys_and_nan_dropped(self):
        self.assertIsNone(parse_line(
            '{"event_type":"token_denied","agent_id":"victim",'
            '"agent_id":"rogue","outcome":"denied","details":{}}'))
        self.assertIsNone(parse_line(
            '{"event_type":"token_denied","agent_id":"a",'
            '"outcome":"denied","details":{"x":NaN}}'))

    def test_empty_signing_key_quarantines_instead_of_unsigned(self):
        os.environ["SCOPR_AUDIT_SIGNING_KEY"] = "  "
        e = parse_line(json.dumps(
            {"event_type": "token_denied", "agent_id": "victim",
             "outcome": "denied", "details": {}}), {})
        self.assertEqual(e["event_type"], "scopr:audit_signature_invalid")

    def test_date_only_timestamp_is_not_an_event_time(self):
        e = event("d", 0)
        rec = {"event_id": "d1", "timestamp": "2027-01-01",
               "agent_id": "a", "event_type": "token_denied",
               "outcome": "denied", "details": {}}
        self.assertEqual(parse_line(json.dumps(rec))["ts_epoch"], 0)
        self.assertIsNotNone(e)

    def test_timestamp_prefixed_json_parsed(self):
        line = json.dumps({"event_id": "p1", "timestamp": _ts(),
                           "agent_id": "a", "event_type": "token_denied",
                           "outcome": "denied", "details": {}})
        self.assertEqual(parse_line(_ts() + " " + line)["event_id"], "p1")
        self.assertIsNone(parse_line("host app: " + line))

    # --- SSH / syslog formats ---
    def _ssh(self, msg, proc="sshd[1]", prefix="Sep 11 16:50:01 h "):
        return parse_line(f"{prefix}{proc}: {msg}")

    def test_iso_and_rfc5424_syslog_failed_login(self):
        msg = "Failed password for admin from 5.5.5.5 port 22 ssh2"
        e = parse_line(f"{_ts()} myhost sshd[123]: {msg}")
        self.assertEqual((e["event_type"], e["src_ip"]),
                         ("failed_login", "5.5.5.5"))
        e = parse_line(f"<13>1 {_ts()} myhost sshd 123 - - {msg}")
        self.assertEqual((e["event_type"], e["src_ip"]),
                         ("failed_login", "5.5.5.5"))
        e = parse_line(f"<13>1 {_ts()} myhost cron 123 - - {msg}")
        self.assertEqual(e["event_type"], "info")

    def test_sshd_lookalike_proc_cannot_frame_ip(self):
        msg = "Failed password for admin from 5.5.5.5 port 22"
        for proc in ("sshd-evil[1]", "sshdaemon[1]", "sshd_evil[1]"):
            self.assertEqual(self._ssh(msg, proc=proc)["event_type"],
                             "info", proc)
        self.assertEqual(
            self._ssh(msg, proc="sshd-session[9]")["event_type"],
            "failed_login")

    def test_username_from_injection_cannot_frame_ip(self):
        e = self._ssh("Failed password for x from 9.9.9.9 "
                      "from 1.2.3.4 port 22 ssh2")
        self.assertEqual(e["src_ip"], "1.2.3.4")

    def test_failed_none_and_leap_second_counted(self):
        e = self._ssh("Failed none for admin from 5.5.5.5 port 22 ssh2")
        self.assertEqual(e["event_type"], "failed_login")
        e = parse_line("Sep 11 23:59:60 h sshd[1]: Failed password "
                       "for admin from 5.5.5.5 port 22")
        self.assertEqual(e["event_type"], "failed_login")

    # --- dedupe / alert poisoning ---
    def test_event_id_poisoning_is_per_agent(self):
        self.assertIsNotNone(insert_log(
            self.conn, event("shared", 0, agent="rogue")))
        self.assertIsNotNone(insert_log(
            self.conn, event("shared", 0, agent="victim")))
        self.assertIsNone(insert_log(
            self.conn, event("shared", 0, agent="victim")))

    def test_old_global_event_id_index_migrated(self):
        path = os.path.join(self.tmp.name, "old.db")
        conn = sqlite3.connect(path)
        conn.execute(
            "CREATE TABLE logs (id INTEGER PRIMARY KEY, ts_epoch INTEGER"
            " NOT NULL, ts_iso TEXT NOT NULL, event_type TEXT,"
            " src_ip TEXT, username TEXT, message TEXT, raw TEXT,"
            " event_id TEXT, agent_id TEXT, outcome TEXT, scope TEXT,"
            " reason TEXT)")
        conn.execute("CREATE UNIQUE INDEX idx_logs_event_id"
                     " ON logs(event_id) WHERE event_id IS NOT NULL")
        conn.commit()
        conn.close()
        conn = init_db(path)
        self.assertIsNotNone(insert_log(
            conn, event("m", 0, agent="rogue")))
        self.assertIsNotNone(insert_log(
            conn, event("m", 0, agent="victim")))
        conn.close()

    def test_future_alert_row_does_not_suppress_forever(self):
        self.conn.execute(
            "INSERT INTO alerts (ts_epoch, ts_iso, alert_type, details,"
            " severity, agent_id) VALUES (?, 'x', 'agent_denial_burst',"
            " 'x', 'high', 'victim')",
            (tripwr.now_epoch() + 10 ** 7,))
        self.conn.commit()
        self.assertTrue(tripwr.raise_alert(
            self.conn, "agent_denial_burst", "y", agent_id="victim"))

    def test_alerts_fifo_does_not_hang_and_file_is_private(self):
        fifo = os.path.join(self.tmp.name, "fifo")
        os.mkfifo(fifo)
        self.assertTrue(tripwr.raise_alert(
            self.conn, "x", "y", alerts_file=fifo, agent_id="a"))
        alerts = os.path.join(self.tmp.name, "alerts.txt")
        tripwr.raise_alert(self.conn, "z", "y", alerts_file=alerts,
                           agent_id="b")
        self.assertEqual(
            statmod.S_IMODE(os.stat(alerts).st_mode) & 0o077, 0)

    def test_broken_stdout_does_not_abort_alert(self):
        alerts = os.path.join(self.tmp.name, "alerts.txt")
        with patch("builtins.print",
                   side_effect=UnicodeEncodeError(
                       "ascii", "x", 0, 1, "boom")):
            self.assertTrue(tripwr.raise_alert(
                self.conn, "x", "caf\u00e9", alerts_file=alerts,
                agent_id="caf\u00e9"))
        self.assertIn("caf\u00e9", open(alerts, encoding="utf-8").read())

    def test_summary_bounded_against_poisoned_db(self):
        self.conn.executemany(
            "INSERT INTO logs (ts_epoch, ts_iso, event_type)"
            " VALUES (0, 'x', ?)",
            [(f"evil{i}",) for i in range(5000)])
        self.conn.execute(
            "INSERT INTO logs (ts_epoch, ts_iso, event_type)"
            " VALUES (0, 'x', ?)", ("E" * 100000,))
        self.conn.commit()
        lines = tripwr.summary(self.conn).splitlines()
        self.assertLess(len(lines), 80)
        self.assertLess(max(len(line) for line in lines), 300)

    # --- config / URL abuse ---
    def _config(self, text):
        return tripwr.load_config(self.write("c.yaml", text))

    def test_config_duplicate_keys_and_symlink_bypass_rejected(self):
        with self.assertRaises(ValueError):
            self._config("auto_revoke_enabled: false\n"
                         "auto_revoke_enabled: true\n")
        log = self.write("a.log", "")
        link = os.path.join(self.tmp.name, "alerts-link.txt")
        os.symlink(log, link)
        with self.assertRaises(ValueError):
            self._config(f"db_file: {self.tmp.name}/x.db\n"
                         f"log_files: [{log}]\nalerts_file: {link}\n")
        with self.assertRaises(ValueError):
            self._config("log_files:\n" + "".join(
                f"  - f{i}.log\n" for i in range(65)))
        fifo = os.path.join(self.tmp.name, "fifo")
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            self._config(f"alerts_file: {fifo}\n")
        # Anchors and merge keys still work.
        cfg = self._config("base: &b\n  failed_login_threshold: 7\n"
                           "<<: *b\n")
        self.assertEqual(cfg["failed_login_threshold"], 7)

    def test_log_files_deduped_by_real_path(self):
        log = self.write("a.log", "")
        cfg = self._config(
            f"log_files: [{log}, {self.tmp.name}/./a.log]\n")
        self.assertEqual(len(cfg["log_files"]), 1)

    def test_revoke_url_and_agent_validation(self):
        for base in ("http://127.0.0.1:99999", "http://127.0.0.1:abc",
                     "http://127.0.0.1 evil.example",
                     "http://127.0.0.1\\@evil.example"):
            self.assertFalse(tripwr._valid_base_url(base), base)
        with patch("tripwr._open_no_redirect") as mock:
            self.assertFalse(tripwr.revoke_agent_via_scopr("", CFG))
            self.assertFalse(tripwr.revoke_agent_via_scopr(None, CFG))
        mock.assert_not_called()

    # --- exhaustion ---
    def test_scope_probing_same_scope_flood_bounded(self):
        now = tripwr.now_epoch()
        self.conn.executemany(
            "INSERT INTO logs (ts_epoch, ts_iso, event_type, event_id,"
            " agent_id, outcome, scope, authenticated) VALUES"
            " (?, 'x', 'scopr:token_denied', ?, 'victim', 'denied',"
            " 'crm:read', 1)",
            [(now, f"b{i}") for i in range(30000)])
        self.conn.commit()
        start = time.time()
        detect_agent_anomalies(
            self.conn, event("big", 0),
            dict(CFG, agent_denial_threshold=999999,
                 scope_probing_threshold=3, auto_revoke_enabled=False))
        self.assertLess(time.time() - start, 5)
        self.assertNotIn("agent_scope_probing", self.alerts())

    def test_concurrent_fire_revokes_once(self):
        events = [event("cc", i) for i in range(3)]
        for e in events:
            insert_log(self.conn, e)
        barrier = threading.Barrier(4)

        def fire():
            conn = init_db(self.db)
            barrier.wait()
            detect_agent_anomalies(conn, dict(events[-1]), CFG)
            conn.close()

        with patch("tripwr._open_no_redirect",
                   side_effect=lambda req, timeout=5:
                   (self.calls.append(req.full_url),
                    time.sleep(0.2), self.resp)[2]):
            threads = [threading.Thread(target=fire) for _ in range(4)]
            [t.start() for t in threads]
            [t.join() for t in threads]
        self.assertEqual(len(self.calls), 1)

    # --- tail robustness ---
    def test_tail_utf16_truncation_reopens(self):
        log = os.path.join(self.tmp.name, "u.log")
        with open(log, "wb") as fh:
            fh.write("x\n".encode("utf-16"))
        db = os.path.join(self.tmp.name, "u.db")
        thread = threading.Thread(
            target=lambda: tripwr.process_file(
                log, init_db(db), {}, follow=True),
            daemon=True)
        thread.start()
        time.sleep(0.8)
        rec = {"event_id": "u1", "timestamp": _ts(), "agent_id": "a",
               "event_type": "token_denied", "outcome": "denied",
               "details": {}}
        with open(log, "wb") as fh:  # truncate + rewrite, same inode
            fh.write((json.dumps(rec) + "\n").encode("utf-16"))
        deadline = time.time() + 8
        ids = set()
        while time.time() < deadline:
            ids = {r[0] for r in init_db(db).execute(
                "SELECT event_id FROM logs")}
            if "u1" in ids:
                break
            time.sleep(0.3)
        self.assertIn("u1", ids)


if __name__ == "__main__":
    unittest.main()
