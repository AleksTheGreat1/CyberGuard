# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.

import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
def _now_ts():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

from tripwr import (
    detect_agent_anomalies,
    init_db,
    insert_log,
    parse_line,
    process_file,
)

CFG = {
    "agent_denial_threshold": 3,
    "scope_probing_threshold": 3,
    "agent_window_seconds": 300,
    "agent_token_velocity_threshold": 5,
    "agent_token_velocity_window_seconds": 60,
}


def scopr_event(n, second, event_type="token_denied", outcome="denied",
                scope="crm:delete", reason="scope_not_authorized",
                agent="crm_agent"):
    rec = {
        "event_id": f"evt-{n}",
        "timestamp": _now_ts(),
        "agent_id": agent,
        "event_type": event_type,
        "outcome": outcome,
        "scope": scope,
        "description": "test",
        "details": {"reason": reason} if reason else {},
    }
    return parse_line(json.dumps(rec))


class TestAgentDetection(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = init_db(os.path.join(self.tmp.name, "test.db"))

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def alerts(self):
        return [r[0] for r in self.conn.execute(
            "SELECT alert_type FROM alerts ORDER BY id")]

    def feed(self, entry):
        if insert_log(self.conn, entry) is not None:
            detect_agent_anomalies(self.conn, entry, CFG)

    def test_scopr_line_parses(self):
        entry = scopr_event(1, 1)
        self.assertEqual(entry["event_type"], "scopr:token_denied")
        self.assertEqual(entry["agent_id"], "crm_agent")
        self.assertEqual(entry["reason"], "scope_not_authorized")

    def test_denial_burst_and_scope_probing(self):
        for i, scope in enumerate(["crm:delete", "crm:export", "billing:write"]):
            self.feed(scopr_event(i, i * 5, scope=scope))
        self.assertEqual(self.alerts(),
                         ["agent_denial_burst", "agent_scope_probing"])

    def test_revoked_activity_is_critical(self):
        self.feed(scopr_event(1, 1, event_type="token_rejected",
                              scope="crm:read", reason="agent_revoked"))
        row = self.conn.execute(
            "SELECT alert_type, severity FROM alerts").fetchone()
        self.assertEqual(row, ("revoked_agent_activity", "critical"))

    def test_token_velocity(self):
        for i in range(5):
            self.feed(scopr_event(i, i, event_type="token_issued",
                                  outcome="success", scope="crm:read",
                                  reason=None))
        self.assertEqual(self.alerts(), ["agent_token_velocity"])

    def test_idempotent_ingestion(self):
        entry = scopr_event(1, 1)
        self.assertIsNotNone(insert_log(self.conn, entry))
        self.assertIsNone(insert_log(self.conn, entry))
        count = self.conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
        self.assertEqual(count, 1)

    def test_sample_scopr_log_end_to_end(self):
        sample = os.path.join(os.path.dirname(__file__), "..",
                              "logs", "scopr_audit.log")
        cfg = dict(CFG, alerts_file=None, alerts_json_file=None)
        process_file(sample, self.conn, cfg)
        process_file(sample, self.conn, cfg)  # re-run must not duplicate
        self.assertEqual(self.alerts(), ["agent_denial_burst",
                                         "agent_scope_probing",
                                         "revoked_agent_activity"])


if __name__ == "__main__":
    unittest.main()


class TestSummaryAndConfig(unittest.TestCase):
    def test_summary_reports_alerts_and_agents(self):
        from tripwr import summary
        tmp = tempfile.TemporaryDirectory()
        conn = init_db(os.path.join(tmp.name, "t.db"))
        sample = os.path.join(os.path.dirname(__file__), "..",
                              "logs", "scopr_audit.log")
        process_file(sample, conn, dict(CFG, alerts_file=None,
                                        alerts_json_file=None))
        text = summary(conn)
        self.assertIn("agent_scope_probing", text)
        self.assertIn("crm_agent", text)
        conn.close()
        tmp.cleanup()

    def test_invalid_config_rejected(self):
        from tripwr import load_config
        tmp = tempfile.TemporaryDirectory()
        bad = os.path.join(tmp.name, "bad.yaml")
        with open(bad, "w") as f:
            f.write("agent_denial_threshold: -1\n")
        with self.assertRaises(ValueError):
            load_config(bad)
        tmp.cleanup()
