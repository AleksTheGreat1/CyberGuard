# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Suite v4 stage 2: signed audit stream + rate-limit flood signal."""
import hashlib
import hmac
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
def _now_ts():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
from unittest.mock import patch

import tripwr

KEY = "shared-test-key"
CFG = {"audit_signing_key_env": "SCOPR_AUDIT_SIGNING_KEY",
       "agent_window_seconds": 300, "rate_limit_threshold": 3,
       "auto_revoke_enabled": True}


def _line(agent="victim", event="token_denied", reason="agent_revoked",
          sign=True, key=KEY, event_id="evt-1"):
    rec = {"event_id": event_id, "timestamp": tripwr.iso_now(),
           "agent_id": agent, "event_type": event, "outcome": "denied",
           "scope": "crm:read", "description": "x",
           "details": {"reason": reason}}
    if sign:
        canonical = json.dumps(rec, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False).encode()
        rec = {**rec, "sig_alg": "hmac-sha256",
               "sig": hmac.new(key.encode(), canonical,
                               hashlib.sha256).hexdigest()}
    return json.dumps(rec)


class SignedStream(unittest.TestCase):
    def setUp(self):
        os.environ["SCOPR_AUDIT_SIGNING_KEY"] = KEY
        self.tmp = tempfile.NamedTemporaryFile(delete=False)
        self.tmp.close()
        self.conn = tripwr.init_db(self.tmp.name)
        tripwr._auto_revoked_agents.clear()

    def tearDown(self):
        self.conn.close()
        os.unlink(self.tmp.name)
        os.environ.pop("SCOPR_AUDIT_SIGNING_KEY", None)

    def _ingest(self, line, cfg=CFG):
        parsed = tripwr.parse_line(line, cfg)
        if parsed and tripwr.insert_log(self.conn, parsed) is not None:
            tripwr.detect_agent_anomalies(self.conn, parsed, cfg)
        return parsed

    def _alerts(self):
        return [r[0] for r in self.conn.execute(
            "SELECT alert_type FROM alerts ORDER BY id")]

    def test_signed_line_accepted(self):
        parsed = self._ingest(_line())
        self.assertEqual(parsed["event_type"], "scopr:token_denied")
        self.assertIn("revoked_agent_activity", self._alerts())

    def test_forged_line_quarantined_never_revokes(self):
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            parsed = self._ingest(_line(sign=False))
        self.assertEqual(parsed["event_type"],
                         "scopr:audit_signature_invalid")
        self.assertIn("audit_signature_invalid", self._alerts())
        self.assertNotIn("revoked_agent_activity", self._alerts())
        revoke.assert_not_called()

    def test_tampered_signed_line_quarantined(self):
        rec = json.loads(_line())
        rec["agent_id"] = "someone_else"
        parsed = self._ingest(json.dumps(rec))
        self.assertEqual(parsed["event_type"],
                         "scopr:audit_signature_invalid")

    def test_wrong_key_quarantined(self):
        parsed = self._ingest(_line(key="attacker-key"))
        self.assertEqual(parsed["event_type"],
                         "scopr:audit_signature_invalid")

    def test_unsigned_accepted_without_key(self):
        os.environ.pop("SCOPR_AUDIT_SIGNING_KEY", None)
        parsed = self._ingest(_line(sign=False))
        self.assertEqual(parsed["event_type"], "scopr:token_denied")

    def test_forged_event_id_does_not_poison_dedupe(self):
        self._ingest(_line(sign=False, event_id="evt-real"))
        parsed = self._ingest(_line(event_id="evt-real"))
        self.assertEqual(parsed["event_type"], "scopr:token_denied")
        self.assertIn("revoked_agent_activity", self._alerts())

    def test_rate_limit_flood_alerts_without_revoke(self):
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            for i in range(3):
                self._ingest(_line(event="rate_limited",
                                   reason="rate_limited",
                                   event_id=f"rl-{i}"))
        self.assertIn("agent_rate_limit_flood", self._alerts())
        revoke.assert_not_called()


if __name__ == "__main__":
    unittest.main()
