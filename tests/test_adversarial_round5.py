# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Adversarial round 5 (31 Dec 2026) regression tests."""
import json
import os
import tempfile
import time
import tracemalloc
import unittest

from cyberguard import detect_agent_anomalies, init_db, insert_log, parse_line, process_file

CFG = {"alerts_file": None, "alerts_json_file": None,
       "agent_denial_threshold": 3, "scope_probing_threshold": 99,
       "agent_window_seconds": 300}


def entry(agent, ts, eid):
    return {"ts_epoch": ts, "ts_iso": "x", "event_type": "scopr:token_denied",
            "src_ip": None, "username": None, "message": "m", "raw": eid,
            "event_id": eid, "agent_id": agent, "outcome": "denied",
            "scope": "crm:read", "reason": "scope_not_authorized"}


class TestRound5(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = init_db(os.path.join(self.tmp.name, "t.db"))

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def alerts(self):
        return [r[0] for r in self.conn.execute("SELECT alert_type FROM alerts")]

    def test_future_poisoning_does_not_suppress_real_burst(self):
        now = int(time.time())
        for i in range(10):
            e = entry("victim", now + 10000 + i, f"future-{i}")
            if insert_log(self.conn, e) is not None:
                detect_agent_anomalies(self.conn, e, CFG)
        self.conn.execute("DELETE FROM alerts")
        self.conn.commit()
        for i in range(3):
            e = entry("victim", now + i, f"real-{i}")
            if insert_log(self.conn, e) is not None:
                detect_agent_anomalies(self.conn, e, CFG)
        self.assertIn("agent_denial_burst", self.alerts())

    def test_future_timestamp_clamped_on_parse(self):
        rec = {"event_id": "f1", "timestamp": "2099-01-01T00:00:00Z",
               "agent_id": "a", "event_type": "token_denied",
               "outcome": "denied", "description": "d", "details": {}}
        parsed = parse_line(json.dumps(rec))
        self.assertLessEqual(parsed["ts_epoch"], int(time.time()) + 300)

    def test_oversized_line_not_buffered(self):
        path = os.path.join(self.tmp.name, "big.log")
        with open(path, "w") as f:
            f.write("x" * (20 * 1024 * 1024) + "\n")
            f.write(json.dumps({"event_type": "token_denied", "agent_id": "a1",
                                "outcome": "denied", "event_id": "after-big",
                                "timestamp": "2026-12-31T00:00:00Z",
                                "description": "d", "details": {}}) + "\n")
        tracemalloc.start()
        process_file(path, self.conn, dict(CFG))
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.assertLess(peak, 8 * 1024 * 1024)
        stored = self.conn.execute(
            "SELECT COUNT(*) FROM logs WHERE event_id='after-big'").fetchone()[0]
        self.assertEqual(stored, 1)


if __name__ == "__main__":
    unittest.main()
