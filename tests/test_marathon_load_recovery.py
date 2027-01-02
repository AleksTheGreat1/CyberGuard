# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Second-wave marathon: load / recovery.

Restart persistence (crash between insert and detection, pending
revokes), DB corruption, log rotation/truncation mid-tail, flood
CPU, clock skew, disk-full simulation (PRAGMA max_page_count).
Each test pins a break found against the previous build.
"""
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import tripwr
from tripwr import init_db, insert_log, parse_line, process_file

CFG = {"auto_revoke_enabled": True,
       "scopr_base_url": "http://scopr.test",
       "scopr_admin_key_env": "SCOPR_ADMIN_KEY"}


def _ts(offset=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=offset)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")


def line(tag, i, agent="rogue", etype="done_claim_false", offset=0):
    return json.dumps({
        "event_id": f"{tag}-{i}", "timestamp": _ts(offset),
        "agent_id": agent, "event_type": etype, "outcome": "denied",
        "details": {"authenticated": True}}) + "\n"


class LoadRecovery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "t.db")
        self.conn = init_db(self.db)
        os.environ["SCOPR_ADMIN_KEY"] = "test-admin"
        os.environ.pop("SCOPR_AUDIT_SIGNING_KEY", None)
        tripwr._recent_revokes.clear()
        tripwr._pending_revokes.clear()
        tripwr._pending_revoke_last_try.clear()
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

    def alerts(self, conn=None):
        return [r[0] for r in (conn or self.conn).execute(
            "SELECT alert_type FROM alerts ORDER BY id")]

    def write_log(self, name, text):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    # --- restart persistence ---

    def test_crash_after_insert_recovers_on_restart(self):
        # Break: rows committed, crash before detection; on restart
        # the lines deduped and detection never re-ran -- a burst
        # sat in the DB with no alert and no revoke.
        log = self.write_log("a.log", line("d", 0) + line("d", 1))
        for raw in (line("d", 0), line("d", 1)):
            insert_log(self.conn, parse_line(raw, {}))
        self.conn.close()
        self.conn = init_db(self.db)  # restart
        process_file(log, self.conn, {})
        self.assertIn("agent_repeat_false_done", self.alerts())
        # ...and a further reprocess does not re-alert (detected=1).
        before = self.alerts()
        process_file(log, self.conn, {})
        self.assertEqual(self.alerts(), before)

    def test_crash_orphan_recovers_without_the_log_file(self):
        # Log rotated away during the crash: recovery scan alone
        # must still run detection for undetected rows.
        for i in range(2):
            insert_log(self.conn, parse_line(line("e", i), {}))
        empty = self.write_log("empty.log", "")
        process_file(empty, self.conn, {})
        self.assertIn("agent_repeat_false_done", self.alerts())

    def test_stale_detection_claim_recovered_fresh_claim_not_stolen(self):
        insert_log(self.conn, parse_line(line("f", 0), {}))
        insert_log(self.conn, parse_line(line("f", 1), {}))
        # Simulate a claim orphaned by a crash an hour ago.
        self.conn.execute(
            "UPDATE logs SET detected = 2, detected_epoch = ?",
            (tripwr.now_epoch() - 3600,))
        self.conn.commit()
        process_file(self.write_log("x.log", ""), self.conn, {})
        self.assertIn("agent_repeat_false_done", self.alerts())

    def test_pending_revoke_survives_restart(self):
        # Break: pending revokes were in-memory only; a restart
        # during a Scopr outage forgot the revocation entirely.
        log = self.write_log("r.log", line("r", 0) + line("r", 1))
        with patch("tripwr._open_no_redirect",
                   side_effect=OSError("scopr down")):
            process_file(log, self.conn, CFG)
        self.assertIn("rogue", tripwr._pending_revokes)
        # Restart: memory wiped, DB row must revive the retry.
        tripwr._pending_revokes.clear()
        tripwr._pending_revoke_last_try.clear()
        tripwr._recent_revokes.clear()
        self.conn.execute(
            "UPDATE pending_revokes SET last_try = last_try - 60")
        self.conn.commit()
        self.conn.close()
        self.conn = init_db(self.db)
        with patch("tripwr._open_no_redirect", return_value=self.resp) as m:
            self.assertEqual(
                tripwr.retry_pending_revokes(self.conn, CFG), 1)
            self.assertIn("/agents/rogue/revoke", m.call_args[0][0].full_url)
        self.assertNotIn("rogue", tripwr._pending_revokes)
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM pending_revokes").fetchone()[0], 0)
        self.assertIn("agent_auto_revoked", self.alerts())

    def test_expired_pending_revoke_not_revived_after_restart(self):
        # A revoke queued before a long shutdown must not fire days
        # later against a possibly-reactivated agent.
        self.conn.execute(
            "INSERT INTO pending_revokes VALUES ('rogue', ?, ?)",
            (tripwr.now_epoch() - 86400, tripwr.now_epoch() - 86400))
        self.conn.commit()
        with patch("tripwr._open_no_redirect", return_value=self.resp) as m:
            self.assertEqual(
                tripwr.retry_pending_revokes(self.conn, CFG), 0)
            m.assert_not_called()
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM pending_revokes").fetchone()[0], 0)

    # --- flood CPU ---

    def test_same_agent_flood_bounded(self):
        # Break: exact window counts made ingestion quadratic
        # (~180/s at 2k in-window rows and falling; same-scope
        # floods were ~90/s). Capped counts + covering indexes
        # keep per-event cost bounded by the threshold.
        now = tripwr.now_epoch()
        start = time.time()
        for i in range(3000):
            entry = {"ts_epoch": now, "ts_iso": tripwr.iso_now(),
                     "event_type": "scopr:token_denied", "message": "m",
                     "raw": "r", "event_id": f"fl-{i}",
                     "agent_id": "flooder", "outcome": "denied",
                     "scope": "only-scope", "reason": "scope_denied",
                     "authenticated": True}
            if insert_log(self.conn, entry) is not None:
                tripwr.detect_agent_anomalies(self.conn, entry, {})
        self.assertLess(time.time() - start, 10)
        self.assertIn("agent_denial_burst", self.alerts())
        # Count is capped at threshold, not exact.
        self.assertEqual(tripwr._window_max_count(
            self.conn, "agent_id = ? AND outcome = 'denied'",
            ("flooder",), now, 300, 3), 3)
        # Distinct-scope enumeration still exact below the cap.
        self.assertEqual(tripwr._window_max_count(
            self.conn, "agent_id = ? AND outcome = 'denied'"
            " AND scope IS NOT NULL", ("flooder",), now, 300, 3,
            distinct_col="scope"), 1)

    def test_scope_probing_still_detected_out_of_order(self):
        # Reverse-chronological distinct scopes must still trip the
        # two-pointer path after the capped-count rework.
        for i, scope in enumerate(("s1", "s2", "s3")):
            entry = parse_line(json.dumps({
                "event_id": f"sp-{i}", "timestamp": _ts(-i * 10),
                "agent_id": "prober", "event_type": "token_denied",
                "outcome": "denied", "scope": scope,
                "details": {"authenticated": True,
                            "reason": "scope_denied"}}), {})
            insert_log(self.conn, entry)
            tripwr.detect_agent_anomalies(self.conn, entry, {})
        self.assertIn("agent_scope_probing", self.alerts())

    # --- rotation / truncation mid-tail ---

    def test_copytruncate_regrow_past_offset_not_missed(self):
        # Break: copytruncate + rewrite larger than the consumed
        # offset between polls kept the same inode and a size above
        # last_size, so the tail resumed mid-file and the burst at
        # the start of the new content was never seen.
        log = self.write_log("tail.log", line("t", 0))
        db = os.path.join(self.tmp.name, "tail.db")

        def follow():
            process_file(log, init_db(db), {}, follow=True)
        threading.Thread(target=follow, daemon=True).start()
        time.sleep(1.2)
        pad = "".join(line("pad", i, agent="pad", etype="info")
                      for i in range(200))
        with open(log, "a") as fh:
            fh.write(pad)
        time.sleep(1.5)  # consumed; fingerprint of tail bytes set
        burst = line("t", 1) + line("t", 2)
        bigger = burst + "".join(
            line("padB", i, agent="pad", etype="info")
            for i in range(400))
        self.assertGreater(len(bigger), os.path.getsize(log))
        with open(log, "w") as fh:  # same inode, larger than offset
            fh.write(bigger)
        deadline = time.time() + 8
        found = []
        while time.time() < deadline:
            conn = init_db(db)
            found = [r[0] for r in conn.execute(
                "SELECT event_id FROM logs WHERE event_id LIKE 't-%'")]
            conn.close()
            if "t-1" in found and "t-2" in found:
                break
            time.sleep(0.3)
        self.assertIn("t-1", found)
        self.assertIn("t-2", found)

    # --- disk full ---

    def test_disk_full_insert_retries_then_recovers_on_rerun(self):
        # Simulated with max_page_count: inserts fail 'database or
        # disk is full', process_file retries with backoff, skips
        # loudly, and a rerun after freeing space ingests + detects
        # (nothing was half-stored or dedupe-poisoned).
        now = tripwr.now_epoch()
        for i in range(30):
            insert_log(self.conn, {
                "ts_epoch": now, "ts_iso": "x", "event_type": "info",
                "raw": "x" * 7000 + str(i), "event_id": f"fill{i}",
                "message": "m"})
        self.conn.execute("UPDATE logs SET detected = 1")
        self.conn.commit()
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        pages = self.conn.execute("PRAGMA page_count").fetchone()[0]
        self.conn.execute(f"PRAGMA max_page_count = {pages}")
        # Padded lines: each stored row needs fresh pages, so the
        # cap actually bites (small rows fit in free space / WAL).
        def big(i):
            rec = json.loads(line("full", i))
            rec["description"] = "y" * 7000
            return json.dumps(rec) + "\n"
        log = self.write_log("full.log", big(0) + big(1))
        with patch.object(tripwr.time, "sleep", lambda *_: None):
            process_file(log, self.conn, {})
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM logs WHERE event_id LIKE 'full-%'"
        ).fetchone()[0], 0)
        self.conn.execute("PRAGMA max_page_count = 1073741823")
        process_file(log, self.conn, {})
        self.assertIn("agent_repeat_false_done", self.alerts())

    # --- DB corruption ---

    def test_corrupt_db_clean_error_not_traceback(self):
        bad = os.path.join(self.tmp.name, "bad.db")
        with open(bad, "wb") as fh:
            fh.write(b"NOTADB" * 1000)
        with self.assertRaises(sqlite3.DatabaseError):
            init_db(bad)
        cfg = self.write_log("bad.yaml",
                             f"db_file: {bad}\nlog_files: [{bad}]\n")
        with patch("sys.argv", ["tripwr", "--config", cfg, "--summary"]):
            with self.assertRaises(SystemExit) as cm:
                tripwr.main()
        self.assertEqual(cm.exception.code, 2)

    def test_truncated_db_raises_database_error(self):
        for i in range(20):
            insert_log(self.conn, {
                "ts_epoch": 1, "ts_iso": "x", "event_type": "info",
                "raw": "x" * 5000 + str(i), "event_id": f"tr{i}",
                "message": "m"})
        self.conn.close()
        size = os.path.getsize(self.db)
        os.truncate(self.db, size // 2)
        for suffix in ("-wal", "-shm"):
            try:
                os.unlink(self.db + suffix)
            except OSError:
                pass
        with self.assertRaises(sqlite3.DatabaseError):
            init_db(self.db)
        self.conn = init_db(os.path.join(self.tmp.name, "fresh.db"))

    # --- clock skew ---

    def test_future_dated_burst_clamped_not_window_poisoning(self):
        # Events stamped an hour ahead (skewed emitter clock) clamp
        # to now on parse: they still alert, and a later honest
        # burst is not suppressed by future-dated rows.
        log = self.write_log(
            "clk.log",
            line("clk", 0, offset=3600) + line("clk", 1, offset=3600))
        process_file(log, self.conn, {})
        self.assertIn("agent_repeat_false_done", self.alerts())
        rows = self.conn.execute(
            "SELECT MAX(ts_epoch) FROM logs").fetchone()[0]
        self.assertLessEqual(rows, tripwr.now_epoch() + 300)


if __name__ == "__main__":
    unittest.main()
