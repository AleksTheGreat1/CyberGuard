# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Adversarial round 9 (2027-01-02 probe T1-T16) regressions.

Throttle suppression (crossing inside the throttle window then
silence), pending-revoke eviction, revoke body verification, slow
revoke bounds, unbounded agent-check table, malformed Scopr silent
drop, fractional timestamps, clock-step immunity, tail DB-lock
event loss, partial line + rotation, alert dedupe incidents.
Local only; nothing here publishes.
"""
import contextlib
import datetime
import io
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

import tripwr
from tripwr import detect_agent_anomalies, init_db, insert_log, parse_line

BASE = 1_800_000_000
CFG = dict(tripwr.load_config(
    os.path.join(os.path.dirname(__file__), "..", "config.yaml")),
    auto_revoke_enabled=True, alerts_file=None, alerts_json_file=None)


def _clear_globals():
    for d in (tripwr._recent_revokes, tripwr._pending_revokes,
              tripwr._pending_revoke_last_try,
              tripwr._aggregate_last_check, tripwr._agent_check_last,
              tripwr._throttle_seen, tripwr._throttle_generation):
        d.clear()
    tripwr._revoke_inflight.clear()


class Harness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = init_db(os.path.join(self.tmp.name, "t.db"))
        self.clock = {"now": BASE}
        self.revokes = []
        self._orig = (tripwr.now_epoch, tripwr.iso_now,
                      tripwr.revoke_agent_via_scopr)
        tripwr.now_epoch = lambda: self.clock["now"]
        tripwr.iso_now = lambda: datetime.datetime.fromtimestamp(
            self.clock["now"], datetime.timezone.utc).isoformat()
        tripwr.revoke_agent_via_scopr = (
            lambda a, cfg: (self.revokes.append(a), True)[1])
        _clear_globals()
        self.n = 0

    def tearDown(self):
        (tripwr.now_epoch, tripwr.iso_now,
         tripwr.revoke_agent_via_scopr) = self._orig
        _clear_globals()
        self.conn.close()
        self.tmp.cleanup()

    def feed(self, dt, agent, event="token_denied", scope=None,
             reason="scope_not_authorized", auth=True,
             outcome="denied"):
        self.n += 1
        self.clock["now"] = BASE + dt
        e = {"ts_epoch": BASE + dt, "ts_iso": "",
             "event_type": "scopr:" + event, "agent_id": agent,
             "outcome": outcome, "scope": scope, "reason": reason,
             "authenticated": auth, "event_id": f"r9-{self.n}",
             "raw": "x", "message": ""}
        with contextlib.redirect_stdout(io.StringIO()):
            if insert_log(self.conn, e) is not None:
                detect_agent_anomalies(self.conn, e, CFG)

    def alerts(self):
        return [r[0] for r in self.conn.execute(
            "SELECT alert_type FROM alerts ORDER BY id")]


class ThrottleSuppression(Harness):
    def test_t1_aggregate_crossing_then_silence_alerts(self):
        for i in range(20):
            self.feed(i, f"agg{i}", scope=f"s{i}:read")
        self.assertIn("scope_probing_aggregate", self.alerts())

    def test_t2_agent_long_crossing_inside_throttle_revokes(self):
        for i in range(5):
            self.feed(i * 3600, "slow1", scope=f"s{i}:read")
        self.feed(5 * 3600, "slow1", scope="s0:read")
        self.feed(5 * 3600 + 30, "slow1", scope="s5:read")
        self.assertIn("agent_scope_probing_persistent", self.alerts())
        self.assertIn("slow1", self.revokes)

    def test_t3_revoked_multi_crossing_then_silence_alerts(self):
        for i in range(3):
            self.feed(i * 5, f"victim{i}", event="token_rejected",
                      reason="agent_revoked", auth=False)
        self.assertIn("revoked_token_reuse_multi_agent", self.alerts())

    def test_repeat_identity_stays_throttled_new_bypasses(self):
        self.assertTrue(tripwr._aggregate_due(
            "scope_aggregate", BASE, identity=("a", "s1")))
        self.assertFalse(tripwr._aggregate_due(
            "scope_aggregate", BASE + 1, identity=("a", "s1")))
        self.assertTrue(tripwr._aggregate_due(
            "scope_aggregate", BASE + 2, identity=("a", "s2")))
        self.assertFalse(tripwr._aggregate_due(
            "scope_aggregate", BASE + 3, identity=("a", "s2")))
        self.assertTrue(tripwr._agent_check_due(
            "scope_long", "a", BASE, scope="s1"))
        self.assertFalse(tripwr._agent_check_due(
            "scope_long", "a", BASE + 1, scope="s1"))
        self.assertTrue(tripwr._agent_check_due(
            "scope_long", "a", BASE + 2, scope="s2"))

    def test_t9_agent_check_table_hard_capped(self):
        for i in range(10000):
            tripwr._agent_check_due("scope_long", f"agent{i}", BASE)
        self.assertLessEqual(len(tripwr._agent_check_last),
                             tripwr._AGENT_CHECK_MAX)
        self.assertLessEqual(len(tripwr._throttle_seen),
                             tripwr._THROTTLE_SEEN_MAX)


class PendingRevokeAndClock(Harness):
    def test_t4_cap_refuses_newest_keeps_oldest(self):
        with tripwr._revoke_lock:
            self.assertTrue(tripwr._mark_pending_revoke(
                "legit-victim", self.conn))
            for i in range(tripwr._PENDING_REVOKE_MAX):
                tripwr._mark_pending_revoke(f"flood{i}", self.conn)
        self.assertIn("legit-victim", tripwr._pending_revokes)
        self.assertEqual(len(tripwr._pending_revokes),
                         tripwr._PENDING_REVOKE_MAX)
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM pending_revokes"
            " WHERE agent_id='legit-victim'").fetchone()[0], 1)

    def test_t13_future_recent_revoke_does_not_immunise(self):
        tripwr._recent_revokes["rogue"] = BASE + 3600
        for i in range(3):
            self.feed(i * 10, "rogue", scope="crm:read")
        self.assertIn("rogue", self.revokes)

    def test_t13_recent_within_skew_kept(self):
        tripwr._recent_revokes["rogue"] = BASE + 60
        tripwr._prune_recent_revokes(BASE)
        self.assertIn("rogue", tripwr._recent_revokes)

    def test_t13_future_pending_clamped_not_immortal(self):
        tripwr.revoke_agent_via_scopr = lambda a, cfg: False
        tripwr._pending_revokes["pend"] = BASE + 3600
        tripwr._pending_revoke_last_try["pend"] = BASE + 3600
        with contextlib.redirect_stdout(io.StringIO()):
            tripwr.retry_pending_revokes(self.conn, CFG)
        self.assertLessEqual(tripwr._pending_revokes["pend"], BASE)
        self.assertLessEqual(
            tripwr._pending_revoke_last_try["pend"], BASE)

    def test_t6_retry_batch_time_bounded(self):
        self.assertLessEqual(tripwr._REVOKE_TIMEOUT, 2)
        for i in range(8):
            tripwr._pending_revokes[f"a{i}"] = BASE - 100
            tripwr._pending_revoke_last_try[f"a{i}"] = BASE - 100
        calls = []

        def slow(agent, cfg):
            calls.append(agent)
            time.sleep(0.2)
            return True

        tripwr.revoke_agent_via_scopr = slow
        with patch.object(tripwr, "_REVOKE_BATCH_BUDGET", 0.25), \
                contextlib.redirect_stdout(io.StringIO()):
            tripwr.retry_pending_revokes(self.conn, CFG)
        # Batch stops starting attempts past the budget; the rest
        # stay pending and due (last_try untouched).
        self.assertLess(len(calls), 8)
        self.assertTrue(tripwr._pending_revokes)
        untouched = [a for a, t in
                     tripwr._pending_revoke_last_try.items()
                     if t == BASE - 100]
        self.assertTrue(untouched)


class RevokeBodyVerification(unittest.TestCase):
    def setUp(self):
        os.environ["R9_ADMIN_KEY"] = "k"
        self.cfg = {"auto_revoke_enabled": True,
                    "scopr_base_url": "http://127.0.0.1:9",
                    "scopr_admin_key_env": "R9_ADMIN_KEY"}

    def tearDown(self):
        os.environ.pop("R9_ADMIN_KEY", None)

    def _revoke(self, body, agent="rogue", status=200):
        resp = MagicMock()
        resp.status = status
        resp.read = MagicMock(return_value=body)
        resp.__enter__ = MagicMock(return_value=resp)
        resp.__exit__ = MagicMock(return_value=False)
        with patch("tripwr._open_no_redirect", return_value=resp):
            return tripwr.revoke_agent_via_scopr(agent, self.cfg)

    def test_t5_real_scopr_shape_accepted(self):
        self.assertTrue(self._revoke(
            b'{"status": "success", "agent_id": "rogue",'
            b' "message": "Agent permissions revoked immediately."}'))
        self.assertTrue(self._revoke(b'{"revoked": true,'
                                     b' "agent_id": "rogue"}'))

    def test_t5_negative_or_mismatched_body_rejected(self):
        for body in (
                b'{"revoked": false, "status": "not_revoked",'
                b' "agent_id": "other"}',
                b'{"status": "success", "agent_id": "other"}',
                b'{"status": "error", "agent_id": "rogue"}',
                b'{"revoked": false}',
                b'', b'not json', b'{}', b'[]', b'{"status": null}'):
            self.assertFalse(self._revoke(body), body)


class MalformedAndFractional(Harness):
    def test_t10_malformed_shapes_quarantined(self):
        lines = [
            '{"event_type":"token_denied","agent_id":123,'
            '"outcome":"denied"}',
            '{"event_type":123,"agent_id":"victim",'
            '"outcome":"denied"}',
            '{"event_type":"token_denied","agent_id":"victim"}'
            ' trailing-junk',
            '[{"event_type":"token_denied","agent_id":"victim"}]',
            '{"event_type":"token_denied","agent_id":null}',
        ]
        for line in lines:
            e = parse_line(line, {})
            self.assertIsNotNone(e, line)
            self.assertEqual(e["event_type"], "scopr:malformed_event")
            self.assertIsNone(e["outcome"])
        # Generic JSON and ambiguous duplicate-key lines still drop.
        self.assertIsNone(parse_line('{"hello": "world"}', {}))
        self.assertIsNone(parse_line(
            '{"event_type":"token_denied","agent_id":"a",'
            '"agent_id":"b"}', {}))

    def test_t10_malformed_alerts_once_globally_never_revokes(self):
        for i in range(3):
            e = parse_line(
                '{"event_type":"token_denied","agent_id":%d}' % i, {})
            e["ts_epoch"] = BASE
            self.clock["now"] = BASE
            with contextlib.redirect_stdout(io.StringIO()):
                if insert_log(self.conn, e) is not None:
                    detect_agent_anomalies(self.conn, e, CFG)
        self.assertEqual(self.alerts().count("scopr_malformed_event"), 1)
        self.assertEqual(self.revokes, [])

    def test_t12_fractional_span_outside_window_no_revoke(self):
        base_dt = datetime.datetime.fromtimestamp(
            BASE, datetime.timezone.utc)
        for i, off in enumerate((0.9, 150.0, 300.95)):
            ts = (base_dt + datetime.timedelta(seconds=off)).isoformat()
            e = parse_line(json.dumps({
                "event_id": f"frac{i}", "timestamp": ts,
                "agent_id": "frac", "event_type": "token_denied",
                "outcome": "denied", "scope": "crm:read",
                "details": {"authenticated": True}}), {})
            self.assertAlmostEqual(e["ts_epoch"], BASE + off, places=6)
            self.clock["now"] = BASE + 302
            with contextlib.redirect_stdout(io.StringIO()):
                if insert_log(self.conn, e) is not None:
                    detect_agent_anomalies(self.conn, e, CFG)
        self.assertEqual(self.revokes, [])
        stored = [r[0] for r in self.conn.execute(
            "SELECT typeof(ts_epoch) FROM logs ORDER BY ts_epoch")]
        self.assertIn("real", stored)

    def test_t16_distinct_revoked_reasons_both_alert(self):
        self.feed(0, "victim", event="token_rejected",
                  reason="agent_revoked", auth=False)
        self.feed(10, "victim", event="token_rejected",
                  reason="token_revoked", auth=False)
        self.feed(20, "victim", event="token_rejected",
                  reason="token_revoked", auth=False)
        self.assertEqual(
            self.alerts().count("revoked_agent_activity"), 2)


class TailRecovery(unittest.TestCase):
    def setUp(self):
        _clear_globals()
        self.tmp = tempfile.TemporaryDirectory()
        self.log = os.path.join(self.tmp.name, "a.log")
        open(self.log, "w").close()
        self.db = os.path.join(self.tmp.name, "t.db")
        init_db(self.db).close()
        self.cfg = {"alerts_file": None, "alerts_json_file": None}

    def tearDown(self):
        _clear_globals()
        self.tmp.cleanup()

    def _tail(self, busy_timeout=None):
        def run():
            conn = init_db(self.db)
            if busy_timeout is not None:
                conn.execute(f"PRAGMA busy_timeout={busy_timeout}")
            tripwr.process_file(self.log, conn, self.cfg, True)
        threading.Thread(target=run, daemon=True).start()
        time.sleep(0.8)

    def _ids(self):
        conn = sqlite3.connect(self.db)
        try:
            return {r[0] for r in conn.execute(
                "SELECT event_id FROM logs")}
        finally:
            conn.close()

    def _wait_ids(self, want, timeout=6):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if want <= self._ids():
                return True
            time.sleep(0.2)
        return want <= self._ids()

    def _rec(self, event_id):
        return {"event_id": event_id,
                "timestamp": datetime.datetime.now(
                    datetime.timezone.utc).isoformat(),
                "agent_id": "rogue", "event_type": "token_denied",
                "outcome": "denied", "details": {}}

    def test_t14_event_during_db_lock_recovered(self):
        self._tail(busy_timeout=100)
        locker = sqlite3.connect(self.db, timeout=5)
        locker.execute("BEGIN IMMEDIATE")
        locker.execute(
            "INSERT INTO alerts(ts_epoch,ts_iso,alert_type)"
            " VALUES(0,'','lock-holder')")
        with open(self.log, "a") as f:
            f.write(json.dumps(self._rec("lost-1")) + "\n")
        time.sleep(2.5)  # insert attempts exhaust; line queues
        locker.rollback()
        locker.close()
        with open(self.log, "a") as f:
            f.write(json.dumps(self._rec("after-1")) + "\n")
        self.assertTrue(self._wait_ids({"lost-1", "after-1"}),
                        self._ids())

    def test_t15_partial_line_then_rotation_recovered(self):
        self._tail()
        line = json.dumps(self._rec("split-1"))
        with open(self.log, "a") as f:
            f.write(line[:30])
            f.flush()
        time.sleep(1.2)
        os.rename(self.log, self.log + ".old")
        with open(self.log, "w") as f:
            f.write(line[30:] + "\n")
        self.assertTrue(self._wait_ids({"split-1"}), self._ids())

    def test_t15_fragment_does_not_corrupt_fresh_line(self):
        self._tail()
        with open(self.log, "a") as f:
            f.write('{"event_id": "abandoned", "agent_id":')
            f.flush()
        time.sleep(1.2)
        os.rename(self.log, self.log + ".old")
        with open(self.log, "w") as f:
            f.write(json.dumps(self._rec("fresh-1")) + "\n")
        self.assertTrue(self._wait_ids({"fresh-1"}), self._ids())
        self.assertNotIn("abandoned", self._ids())


if __name__ == "__main__":
    unittest.main()
