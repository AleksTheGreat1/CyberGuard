# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
import json, os, tempfile, unittest
from unittest.mock import patch, MagicMock
import tripwr
from datetime import datetime, timezone
def _now_ts():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
from tripwr import detect_agent_anomalies, init_db, insert_log, parse_line

CFG = {"agent_denial_threshold": 3, "scope_probing_threshold": 99,
       "agent_window_seconds": 300, "auto_revoke_enabled": True,
       "scopr_base_url": "http://scopr.test", "scopr_admin_key_env": "SCOPR_ADMIN_KEY"}

def event(n):
    rec = {"event_id": f"cl-{n}", "timestamp": _now_ts(),
           "agent_id": "rogue_agent", "event_type": "token_denied",
           "outcome": "denied", "scope": "crm:delete",
           "description": "test", "details": {"reason": "scope_not_authorized"}}
    return parse_line(json.dumps(rec))

class TestClosedLoop(unittest.TestCase):
    def setUp(self):
        tripwr._auto_revoked_agents.clear()
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = init_db(os.path.join(self.tmp.name, "t.db"))
        os.environ["SCOPR_ADMIN_KEY"] = "test-admin-key"
    def tearDown(self):
        self.conn.close(); self.tmp.cleanup()
    def test_denial_burst_auto_revokes_once(self):
        resp = MagicMock(); resp.status = 200
        resp.read = MagicMock(
            return_value=b'{"status": "success"}')
        resp.__enter__ = MagicMock(return_value=resp); resp.__exit__ = MagicMock(return_value=False)
        with patch("tripwr._open_no_redirect", return_value=resp) as mock:
            for i in range(4):
                e = event(i)
                if insert_log(self.conn, e) is not None:
                    detect_agent_anomalies(self.conn, e, CFG)
        alerts = [r[0] for r in self.conn.execute("SELECT alert_type FROM alerts ORDER BY id")]
        self.assertIn("agent_denial_burst", alerts)
        self.assertIn("agent_auto_revoked", alerts)
        self.assertEqual(mock.call_count, 1)
        req = mock.call_args[0][0]
        self.assertTrue(req.full_url.endswith("/agents/rogue_agent/revoke"))
    def test_disabled_by_default(self):
        cfg = dict(CFG, auto_revoke_enabled=False)
        with patch("tripwr._open_no_redirect") as mock:
            for i in range(3):
                e = event(i)
                if insert_log(self.conn, e) is not None:
                    detect_agent_anomalies(self.conn, e, cfg)
        mock.assert_not_called()

if __name__ == "__main__":
    unittest.main()
