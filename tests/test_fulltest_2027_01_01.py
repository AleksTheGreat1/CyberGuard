# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Full-suite test 1 Jan 2027: cross-product framing/replay regressions."""
import json, os, tempfile, unittest
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, patch
import tripwr
from tripwr import detect_agent_anomalies, init_db, insert_log, parse_line

CFG = {"agent_denial_threshold": 3, "scope_probing_threshold": 99,
       "agent_window_seconds": 300, "auto_revoke_enabled": True,
       "scopr_base_url": "http://scopr.test",
       "scopr_admin_key_env": "SCOPR_ADMIN_KEY", "false_done_threshold": 2}

def _ts(days_ago=0):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")

def event(i, reason="pop_missing", etype="token_rejected", details=None,
          days_ago=0):
    rec = {"event_id": f"ft-{etype}-{reason}-{i}-{days_ago}",
           "timestamp": _ts(days_ago), "agent_id": "victim",
           "event_type": etype, "outcome": "denied", "scope": "crm:read",
           "description": "x",
           "details": details if details is not None else {"reason": reason}}
    return parse_line(json.dumps(rec))

class FullTest(unittest.TestCase):
    def setUp(self):
        self.conn = init_db(os.path.join(tempfile.mkdtemp(), "t.db"))
        os.environ["SCOPR_ADMIN_KEY"] = "test"
        tripwr._recent_revokes.clear()
        self.calls = []
        resp = MagicMock(); resp.status = 200
        resp.read = MagicMock(
            return_value=b'{"status": "success"}')
        resp.__enter__ = MagicMock(return_value=resp)
        resp.__exit__ = MagicMock(return_value=False)
        self.resp = resp
    def _feed(self, events):
        with patch("tripwr._open_no_redirect",
                   side_effect=lambda req, timeout=5:
                   (self.calls.append(req.full_url), self.resp)[1]):
            for e in events:
                if insert_log(self.conn, e) is not None:
                    detect_agent_anomalies(self.conn, e, CFG)
    def test_stolen_token_without_pop_never_revokes(self):
        self._feed([event(i) for i in range(3)])
        self.assertEqual(self.calls, [])
    def test_obsolete_token_after_reactivation_never_revokes(self):
        self._feed([event(0, reason="token_version_obsolete")])
        self.assertEqual(self.calls, [])
        alerts = [r[0] for r in self.conn.execute(
            "SELECT alert_type FROM alerts")]
        self.assertIn("revoked_agent_activity", alerts)
    def test_historic_log_replay_alerts_but_never_revokes(self):
        self._feed([event(i, reason="scope_not_authorized",
                          etype="token_denied", days_ago=365,
                          details={"reason": "scope_not_authorized",
                                   "authenticated": True})
                    for i in range(3)])
        self.assertEqual(self.calls, [])
    def test_authenticated_string_false_is_unauthenticated(self):
        self._feed([event(i, reason="scope_not_authorized",
                          etype="token_denied",
                          details={"reason": "scope_not_authorized",
                                   "authenticated": "false"})
                    for i in range(3)])
        self.assertEqual(self.calls, [])
    def test_fresh_false_done_still_revokes_once(self):
        self._feed([event(i, reason=None, etype="done_claim_false",
                          details={"verdict": "FALSE",
                                   "authenticated": True})
                    for i in range(2)])
        self.assertEqual(len(self.calls), 1)
if __name__ == "__main__":
    unittest.main()
