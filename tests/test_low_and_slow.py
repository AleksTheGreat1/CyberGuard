# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.
"""Low-and-slow / colluding detection + denial-burst calibration.

Regression suite for the 2027-01-02 AgentLogs false-positive
calibration and low-and-slow gap analysis (local only):
- probing/denial/conflict/credential-guessing stretched past the
  300s window, split across 2 agent IDs, and revoked-token reuse
  split across agents were previously invisible or un-escalated;
- the generic denial burst double-counted dedicated-rule claim
  events, revoking clean agents for 2 duplicates + 1 root claim.
"""
import datetime
import os
import tempfile
import unittest
from unittest.mock import patch

import tripwr
from tripwr import detect_agent_anomalies, init_db, insert_log

BASE = 1_800_000_000
CFG = dict(tripwr.load_config(
    os.path.join(os.path.dirname(__file__), "..", "config.yaml")),
    auto_revoke_enabled=True)


class LowAndSlow(unittest.TestCase):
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
        tripwr._recent_revokes.clear()
        tripwr._pending_revokes.clear()
        tripwr._aggregate_last_check.clear()
        tripwr._agent_check_last.clear()
        self.n = 0

    def tearDown(self):
        (tripwr.now_epoch, tripwr.iso_now,
         tripwr.revoke_agent_via_scopr) = self._orig
        self.conn.close()
        self.tmp.cleanup()

    def feed(self, dt, agent, event_type, scope=None, reason=None,
             authenticated=None, outcome="denied"):
        self.n += 1
        self.clock["now"] = BASE + dt
        entry = {"ts_epoch": BASE + dt, "ts_iso": "",
                 "event_type": "scopr:" + event_type, "agent_id": agent,
                 "outcome": outcome, "scope": scope, "reason": reason,
                 "authenticated": authenticated,
                 "event_id": f"ls-{self.n}", "raw": "x", "message": ""}
        if insert_log(self.conn, entry) is not None:
            detect_agent_anomalies(self.conn, entry, CFG)

    def probe(self, dt, agent, scope):
        self.feed(dt, agent, "token_denied", scope=scope,
                  reason="scope_not_authorized", authenticated=True)

    def alerts(self):
        return [r[0] for r in self.conn.execute(
            "SELECT alert_type FROM alerts ORDER BY id")]

    # --- scope probing stretched over minutes/hours/days ---
    def test_probe_one_per_hour_caught(self):
        for i in range(12):
            self.probe(i * 3600, "a1", f"scope{i}:read")
        self.assertIn("agent_scope_probing_persistent", self.alerts())
        self.assertIn("a1", self.revokes)

    def test_probe_two_per_window_caught(self):
        for i in range(20):
            self.probe((i // 2) * 301 + (i % 2) * 10, "a1",
                       f"scope{i}:read")
        self.assertIn("agent_scope_probing_persistent", self.alerts())
        self.assertIn("a1", self.revokes)

    def test_probe_one_per_day_caught(self):
        for i in range(14):
            self.probe(i * 86400, "a1", f"scope{i}:read")
        self.assertIn("agent_scope_probing_persistent", self.alerts())
        self.assertIn("a1", self.revokes)

    def test_probe_split_two_agents_caught_and_aggregate(self):
        events = []
        for w in range(6):
            for a in ("a1", "a2"):
                for j in range(2):
                    events.append((w * 301 + j * 10, a,
                                   f"{a}-scope{w * 2 + j}:read"))
        for dt, a, scope in sorted(events):
            self.probe(dt, a, scope)
        self.assertIn("agent_scope_probing_persistent", self.alerts())
        self.assertIn("scope_probing_aggregate", self.alerts())
        self.assertEqual(set(self.revokes), {"a1", "a2"})

    def test_same_scope_denial_stretched_caught(self):
        for i in range(20):
            self.probe((i // 2) * 301 + (i % 2) * 10, "a1", "crm:delete")
        self.assertIn("agent_denial_persistent", self.alerts())
        self.assertIn("a1", self.revokes)

    def test_conflict_stretched_caught(self):
        for i in range(12):
            self.feed((i // 2) * 301 + (i % 2) * 10, "a1",
                      "claim_conflict")
        self.assertIn("agent_claim_conflict_persistent", self.alerts())
        self.assertIn("a1", self.revokes)

    # --- unauthenticated: alert-only escalation, never revoke ---
    def test_credential_guessing_stretched_alert_only(self):
        for i in range(12):
            self.feed((i // 2) * 301 + (i % 2) * 10, "victim",
                      "agent_auth_failed", reason="invalid_agent_secret",
                      authenticated=False)
        self.assertIn("agent_credential_guessing_persistent",
                      self.alerts())
        self.assertEqual(self.revokes, [])

    def test_revoked_reuse_persistent_alert_only(self):
        for i in range(12):
            self.feed(i * 3600, "victim", "token_rejected",
                      scope="crm:read", reason="agent_revoked",
                      authenticated=False)
        self.assertIn("revoked_agent_activity_persistent",
                      self.alerts())
        self.assertEqual(self.revokes, [])

    def test_revoked_reuse_split_two_agents_alert_only(self):
        for i in range(12):
            self.feed(i * 3600, "victim1" if i % 2 == 0 else "victim2",
                      "token_rejected", scope="crm:read",
                      reason="token_version_obsolete",
                      authenticated=False)
        # Each identity escalates individually; nobody is revoked.
        rows = self.conn.execute(
            "SELECT DISTINCT agent_id FROM alerts WHERE alert_type ="
            " 'revoked_agent_activity_persistent'").fetchall()
        self.assertEqual({r[0] for r in rows}, {"victim1", "victim2"})
        self.assertEqual(self.revokes, [])

    def test_revoked_reuse_many_agents_aggregate(self):
        for i in range(10):
            self.feed(i * 60, f"victim{i}", "token_rejected",
                      scope="crm:read", reason="agent_revoked",
                      authenticated=False)
        self.assertIn("revoked_token_reuse_multi_agent", self.alerts())
        self.assertEqual(self.revokes, [])

    # --- calibration: dedicated signals must not double-count ---
    def test_duplicate_plus_root_claim_does_not_revoke(self):
        # The exact mix behind 70/97 clean-session false revocations
        # in the AgentLogs calibration.
        self.feed(0, "clean", "claim_duplicate")
        self.feed(10, "clean", "claim_duplicate")
        self.feed(20, "clean", "claim_too_broad")
        self.assertNotIn("agent_denial_burst", self.alerts())
        self.assertEqual(self.revokes, [])

    def test_conflict_burst_still_revokes_via_own_rule(self):
        for i in range(3):
            self.feed(i * 10, "rogue", "claim_conflict")
        self.assertIn("agent_claim_conflict_burst", self.alerts())
        self.assertIn("rogue", self.revokes)

    def test_token_denial_burst_still_revokes(self):
        for i in range(3):
            self.probe(i * 10, "rogue", "crm:delete")
        self.assertIn("agent_denial_burst", self.alerts())
        self.assertIn("rogue", self.revokes)

    def test_below_long_thresholds_quiet(self):
        # 5 distinct scopes over a day: under the persistent
        # threshold, no alert, no revoke.
        for i in range(5):
            self.probe(i * 3600, "a1", f"scope{i}:read")
        self.assertEqual(self.alerts(), [])
        self.assertEqual(self.revokes, [])


if __name__ == "__main__":
    unittest.main()
