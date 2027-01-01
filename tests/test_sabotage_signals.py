# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Agent Referee step 4: sabotage signals in Tripwr."""
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
def _now_ts():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

from tripwr import detect_agent_anomalies, init_db, insert_log, parse_line

CFG = {"agent_window_seconds": 300, "claim_conflict_threshold": 3,
       "false_done_threshold": 2, "contract_abuse_threshold": 3}


def event(n, second, event_type, outcome="denied", reason=None, agent="rogue"):
    rec = {"event_id": f"sab-{n}", "timestamp": _now_ts(),
           "agent_id": agent, "event_type": event_type, "outcome": outcome,
           "scope": None, "description": "test",
           "details": {"reason": reason} if reason else {}}
    return parse_line(json.dumps(rec))


class TestSabotageSignals(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = init_db(os.path.join(self.tmp.name, "test.db"))

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def feed(self, entry):
        if insert_log(self.conn, entry) is not None:
            detect_agent_anomalies(self.conn, entry, CFG)

    def alerts(self):
        return [r[0] for r in self.conn.execute(
            "SELECT alert_type FROM alerts ORDER BY id")]

    def test_claim_conflict_burst(self):
        for i in range(3):
            self.feed(event(i, i, "claim_conflict"))
        self.assertIn("agent_claim_conflict_burst", self.alerts())

    def test_false_done_escalates(self):
        self.feed(event(10, 10, "done_claim_false"))
        self.feed(event(11, 11, "done_claim_false"))
        self.assertIn("agent_false_done_claim", self.alerts())
        self.assertIn("agent_repeat_false_done", self.alerts())

    def test_suite_v3_signals(self):
        for i in range(3):
            self.feed(event(30 + i, 30 + i, "claim_duplicate"))
        for i in range(3):
            self.feed(event(40 + i, 40 + i, "claim_too_broad"))
        self.assertIn("agent_duplicate_sessions", self.alerts())
        self.assertIn("agent_root_claim_grabs", self.alerts())

    def test_contract_abuse(self):
        for i in range(3):
            self.feed(event(20 + i, 20 + i, "token_rejected",
                            reason="contract_budget_exhausted"))
        self.assertIn("agent_contract_abuse", self.alerts())


if __name__ == "__main__":
    unittest.main()
