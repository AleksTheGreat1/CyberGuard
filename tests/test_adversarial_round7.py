# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Adversarial round 7 (1 Jan 2027) regression tests."""
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
def _now_ts():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
from unittest.mock import MagicMock, patch

import tripwr
from tripwr import detect_agent_anomalies, init_db, insert_log, parse_line

CFG = {"agent_denial_threshold": 3, "scope_probing_threshold": 99,
       "agent_window_seconds": 300, "auto_revoke_enabled": True,
       "scopr_base_url": "http://scopr.test",
       "scopr_admin_key_env": "SCOPR_ADMIN_KEY"}


def event(tag, i, agent="victim", reason="scope_not_authorized",
          authenticated=True):
    rec = {"event_id": f"{tag}-{i}", "timestamp": _now_ts(),
           "agent_id": agent, "event_type": "token_denied",
           "outcome": "denied", "scope": "crm:read",
           "description": "x",
           "details": {"reason": reason, "authenticated": authenticated}}
    return parse_line(json.dumps(rec))


class Round7(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = init_db(os.path.join(self.tmp.name, "t.db"))
        os.environ["SCOPR_ADMIN_KEY"] = "test-admin"
        self.calls = []
        resp = MagicMock(); resp.status = 200
        resp.read = MagicMock(
            return_value=b'{"status": "success"}')
        resp.__enter__ = MagicMock(return_value=resp)
        resp.__exit__ = MagicMock(return_value=False)
        self.resp = resp

    def tearDown(self):
        self.conn.close(); self.tmp.cleanup()

    def _feed(self, events):
        with patch("tripwr._open_no_redirect",
                   side_effect=lambda req, timeout=5:
                   (self.calls.append(req.full_url), self.resp)[1]):
            for e in events:
                if insert_log(self.conn, e) is not None:
                    detect_agent_anomalies(self.conn, e, CFG)

    def test_unauthenticated_denials_never_auto_revoke_victim(self):
        self._feed([event("unauth", i, reason="invalid_agent_secret",
                          authenticated=False) for i in range(3)])
        self.assertEqual(self.calls, [])
        alerts = [r[0] for r in self.conn.execute(
            "SELECT alert_type FROM alerts")]
        self.assertIn("agent_credential_guessing", alerts)

    def test_reactivated_agent_can_be_revoked_again(self):
        self._feed([event("first", i, agent="rogue") for i in range(3)])
        self.assertEqual(len(self.calls), 1)
        # Admin reactivates; later fresh burst (alert dedupe expired).
        self.conn.execute("UPDATE alerts SET ts_epoch = ts_epoch - 3600")
        tripwr._recent_revokes.clear()  # 60s revoke dedupe also aged out
        self.conn.commit()
        self._feed([event("second", i, agent="rogue") for i in range(3)])
        self.assertEqual(len(self.calls), 2)

    def test_forged_line_flood_dedupes_globally(self):
        os.environ["SCOPR_AUDIT_SIGNING_KEY"] = "r7-key"
        try:
            for i in range(20):
                line = json.dumps({
                    "event_id": f"forged-{i}",
                    "timestamp": _now_ts(),
                    "agent_id": f"victim{i}", "event_type": "token_denied",
                    "outcome": "denied", "scope": "x",
                    "description": "forged", "details": {}})
                e = parse_line(line, {})
                if insert_log(self.conn, e) is not None:
                    detect_agent_anomalies(self.conn, e, {})
        finally:
            del os.environ["SCOPR_AUDIT_SIGNING_KEY"]
        n = self.conn.execute(
            "SELECT COUNT(*) FROM alerts"
            " WHERE alert_type='audit_signature_invalid'").fetchone()[0]
        self.assertEqual(n, 1)

    def test_invalid_utf8_line_does_not_crash(self):
        log = os.path.join(self.tmp.name, "a.log")
        with open(log, "wb") as fh:
            fh.write(b'{"event_type":"token_denied","agent_id":"a",'
                     b'"event_id":"u1"}\n')
            fh.write(b"\xff\xfe binary junk \x80\x81\n")
            fh.write(b'{"event_type":"token_denied","agent_id":"a",'
                     b'"event_id":"u2"}\n')
        tripwr.process_file(log, self.conn, {})
        n = self.conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
        self.assertEqual(n, 2)

    def test_oversized_fields_truncated(self):
        e = parse_line(json.dumps({
            "event_id": "e" * 5000, "timestamp": _now_ts(),
            "agent_id": "a" * 5000, "event_type": "token_denied",
            "outcome": "denied", "scope": "s" * 5000,
            "description": "d", "details": {"reason": "r" * 5000}}))
        self.assertLessEqual(len(e["agent_id"]), 128)
        self.assertLessEqual(len(e["scope"]), 128)
        self.assertLessEqual(len(e["reason"]), 128)
        self.assertLessEqual(len(e["event_id"]), 128)

    def test_string_false_does_not_enable_auto_revoke(self):
        cfgp = os.path.join(self.tmp.name, "c.yaml")
        with open(cfgp, "w") as fh:
            fh.write('auto_revoke_enabled: "false"\n')
        with self.assertRaises(ValueError):
            tripwr.load_config(cfgp)


if __name__ == "__main__":
    unittest.main()
