# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Witnesr evidence-integrity signals in Tripwr.

Framing contract under test: a Witnesr event always alerts, but
auto-revoke requires BOTH a verified signature (trusted source)
AND an authenticated_agent_id identical to the named agent_id.
Anything else -- unsigned stream, forged signature, merely named
agent, authenticated *other* agent -- is alert-only.
"""
import hashlib
import hmac
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import tripwr

KEY = "shared-test-key"
CFG = {"audit_signing_key_env": "SCOPR_AUDIT_SIGNING_KEY",
       "agent_window_seconds": 300, "agent_denial_threshold": 3,
       "auto_revoke_enabled": True}


def _sign(rec, key=KEY):
    canonical = json.dumps(rec, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False).encode()
    return {**rec, "sig_alg": "hmac-sha256",
            "sig": hmac.new(key.encode(), canonical,
                            hashlib.sha256).hexdigest()}


def _line(event="witnesr_chain_break", agent="rogue",
          authenticated_agent="rogue", sign=True, key=KEY,
          event_id="wit-1", timestamp=None, details=None, **extra):
    rec = {"source": "witnesr", "event_id": event_id,
           "timestamp": timestamp or tripwr.iso_now(),
           "agent_id": agent, "event_type": event,
           "description": "ledger check failed",
           "details": details if details is not None
           else {"ledger_id": "main", "entry_seq": 42}}
    if authenticated_agent is not None:
        rec["authenticated_agent_id"] = authenticated_agent
    rec.update(extra)
    if sign:
        rec = _sign(rec, key)
    return json.dumps(rec)


class WitnesrSignals(unittest.TestCase):
    def setUp(self):
        os.environ.pop("SCOPR_AUDIT_SIGNING_KEY", None)
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = tripwr.init_db(os.path.join(self.tmp.name, "t.db"))
        tripwr._recent_revokes.clear()
        tripwr._pending_revokes.clear()
        tripwr._auto_revoked_agents.clear()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()
        os.environ.pop("SCOPR_AUDIT_SIGNING_KEY", None)

    def _ingest(self, line, cfg=CFG):
        parsed = tripwr.parse_line(line, cfg)
        if parsed and tripwr.insert_log(self.conn, parsed) is not None:
            tripwr.detect_agent_anomalies(self.conn, parsed, cfg)
        return parsed

    def _alerts(self):
        return [r[0] for r in self.conn.execute(
            "SELECT alert_type FROM alerts ORDER BY id")]

    def _use_key(self):
        os.environ["SCOPR_AUDIT_SIGNING_KEY"] = KEY

    # --- revoke path: trusted source + authenticated agent ---

    def test_each_signal_signed_authenticated_revokes(self):
        self._use_key()
        events = ["witnesr_chain_verification_failed",
                  "witnesr_chain_break", "witnesr_anchor_mismatch",
                  "witnesr_anchor_rollback",
                  "witnesr_key_rotation_failed"]
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            for i, event in enumerate(events):
                agent = f"rogue{i}"
                self._ingest(_line(event=event, agent=agent,
                                   authenticated_agent=agent,
                                   event_id=f"wit-{i}"))
                self.assertIn(event, self._alerts())
            self.assertEqual(revoke.call_count, len(events))
            self.assertEqual(
                [c.args[0] for c in revoke.call_args_list],
                [f"rogue{i}" for i in range(len(events))])
        self.assertIn("agent_auto_revoked", self._alerts())

    def test_alias_and_prefixed_forms(self):
        self._use_key()
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            parsed = self._ingest(_line(event="chain-break",
                                        event_id="wit-alias"))
            self.assertEqual(parsed["event_type"],
                             "witnesr:witnesr_chain_break")
            parsed = self._ingest(_line(
                event="witnesr:anchor_rollback_detected",
                agent="rogue2", authenticated_agent="rogue2",
                event_id="wit-alias2"))
            self.assertEqual(parsed["event_type"],
                             "witnesr:witnesr_anchor_rollback")
        self.assertEqual(revoke.call_count, 2)

    def test_context_fields_reach_alert(self):
        self._use_key()
        self._ingest(_line())
        details = self.conn.execute(
            "SELECT details FROM alerts WHERE alert_type = ?",
            ("witnesr_chain_break",)).fetchone()[0]
        self.assertIn("ledger_id=main", details)
        self.assertIn("entry_seq=42", details)

    # --- framing: alert only, never revoke ---

    def test_unauthenticated_event_naming_victim_alerts_only(self):
        # No signing key configured: even an event asserting an
        # authenticated_agent_id is just a claim by whoever wrote
        # the line. Alert, no revoke, no agent on the alert row.
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            parsed = self._ingest(_line(agent="victim",
                                        authenticated_agent="victim",
                                        sign=False))
        self.assertFalse(parsed["source_authenticated"])
        self.assertIn("witnesr_chain_break", self._alerts())
        row = self.conn.execute(
            "SELECT agent_id, details FROM alerts WHERE alert_type = ?",
            ("witnesr_chain_break",)).fetchone()
        self.assertIsNone(row[0])
        self.assertIn("claimed agent victim", row[1])
        revoke.assert_not_called()

    def test_signed_but_merely_named_agent_alerts_only(self):
        self._use_key()
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            self._ingest(_line(agent="victim",
                               authenticated_agent=None))
        self.assertIn("witnesr_chain_break", self._alerts())
        revoke.assert_not_called()

    def test_signed_authenticated_other_agent_revokes_neither(self):
        self._use_key()
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            self._ingest(_line(agent="victim",
                               authenticated_agent="someone_else"))
        self.assertIn("witnesr_chain_break", self._alerts())
        revoke.assert_not_called()

    def test_contradictory_authenticated_flag_alerts_only(self):
        self._use_key()
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            self._ingest(_line(details={"authenticated": False}))
        self.assertIn("witnesr_chain_break", self._alerts())
        revoke.assert_not_called()

    def test_signed_ledger_wide_event_no_agent_alerts_only(self):
        self._use_key()
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            self._ingest(_line(agent=None, authenticated_agent=None))
        self.assertIn("witnesr_chain_break", self._alerts())
        revoke.assert_not_called()

    def test_stale_signed_event_alerts_without_revoke(self):
        self._use_key()
        stale = (datetime.now(timezone.utc)
                 - timedelta(hours=2)).isoformat()
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            self._ingest(_line(timestamp=stale))
        self.assertIn("witnesr_chain_break", self._alerts())
        revoke.assert_not_called()

    def test_auto_revoke_disabled_alerts_only(self):
        self._use_key()
        cfg = dict(CFG, auto_revoke_enabled=False)
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            self._ingest(_line(), cfg=cfg)
        self.assertIn("witnesr_chain_break", self._alerts())
        revoke.assert_not_called()

    # --- forged / malformed: quarantined, never acted on ---

    def test_forged_signature_quarantined_never_revokes(self):
        self._use_key()
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            parsed = self._ingest(_line(key="attacker-key"))
            tampered = json.loads(_line(event_id="wit-2"))
            tampered["agent_id"] = "victim"
            tampered["authenticated_agent_id"] = "victim"
            self._ingest(json.dumps(tampered))
        self.assertEqual(parsed["event_type"],
                         "witnesr:audit_signature_invalid")
        self.assertIn("witnesr_signature_invalid", self._alerts())
        self.assertNotIn("witnesr_chain_break", self._alerts())
        revoke.assert_not_called()

    def test_unsigned_line_quarantined_when_key_configured(self):
        self._use_key()
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            parsed = self._ingest(_line(sign=False))
        self.assertEqual(parsed["event_type"],
                         "witnesr:audit_signature_invalid")
        self.assertIn("witnesr_signature_invalid", self._alerts())
        revoke.assert_not_called()

    def test_empty_signing_key_fails_closed(self):
        os.environ["SCOPR_AUDIT_SIGNING_KEY"] = "  "
        parsed = self._ingest(_line())
        self.assertEqual(parsed["event_type"],
                         "witnesr:audit_signature_invalid")

    def test_malformed_signed_events_quarantined(self):
        self._use_key()
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            unknown = self._ingest(_line(event="witnesr_something_new",
                                         event_id="wit-u"))
            bad_agent = self._ingest(_line(agent=123,
                                           authenticated_agent=None,
                                           event_id="wit-b"))
            conflict = self._ingest(_line(source="scopr",
                                          event_id="wit-c"))
        for parsed in (unknown, bad_agent, conflict):
            self.assertEqual(parsed["event_type"],
                             "witnesr:malformed_event")
        self.assertIn("witnesr_malformed_event", self._alerts())
        revoke.assert_not_called()

    def test_malformed_json_dropped(self):
        self.assertIsNone(tripwr.parse_line("{not json", CFG))
        self.assertIsNone(tripwr.parse_witnesr_line(
            json.dumps({"source": "scopr", "event_type": "token_denied",
                        "agent_id": "a"}), CFG))

    # --- duplicate / replay ---

    def test_duplicate_signed_event_does_not_double_revoke(self):
        self._use_key()
        line = _line()
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            self._ingest(line)
            self._ingest(line)  # exact replay: deduped at ingest
            # Same event_id, re-signed with new description: still
            # the same event, still deduped.
            self._ingest(_line(description="again"))
        self.assertEqual(revoke.call_count, 1)
        self.assertEqual(self._alerts().count("witnesr_chain_break"), 1)

    def test_unauthenticated_preplay_cannot_poison_event_id(self):
        # Attacker writes the genuine event's id first (unsigned
        # stream); the later signed event must still land + revoke.
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            self._ingest(_line(sign=False))
            revoke.assert_not_called()
            self._use_key()
            self._ingest(_line())
        self.assertEqual(revoke.call_count, 1)

    def test_duplicate_unauthenticated_line_alerts_once(self):
        line = _line(sign=False)
        self._ingest(line)
        self._ingest(line)
        self.assertEqual(self._alerts().count("witnesr_chain_break"), 1)

    # --- adversarial variants (post-builder pass) ---

    def test_contradictory_authenticated_flag_spellings_alert_only(self):
        # details.authenticated=false was covered; the string/0/"no"
        # spellings and a top-level authenticated=false must also
        # contradict the authenticated-agent assertion.
        self._use_key()
        variants = [
            _line(event_id="wit-c1", details={"authenticated": "false"}),
            _line(event_id="wit-c2", details={"authenticated": 0}),
            _line(event_id="wit-c3", details={"authenticated": "no"}),
            _line(event_id="wit-c4", authenticated=False),
            _line(event_id="wit-c5", authenticated="false"),
        ]
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            for line in variants:
                self._ingest(line)
        self.assertIn("witnesr_chain_break", self._alerts())
        revoke.assert_not_called()

    def test_same_event_id_across_witnesr_types_both_land(self):
        # An emitter reusing one id across types must not suppress
        # the second distinct signal.
        self._use_key()
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            self._ingest(_line(event="witnesr_chain_break",
                               event_id="shared-1"))
            tripwr._recent_revokes.clear()
            self._ingest(_line(event="witnesr_anchor_rollback",
                               event_id="shared-1"))
        self.assertIn("witnesr_chain_break", self._alerts())
        self.assertIn("witnesr_anchor_rollback", self._alerts())
        self.assertEqual(revoke.call_count, 2)

    def test_scopr_line_cannot_claim_witnesr_event_id_namespace(self):
        # A Scopr line claiming event_id "witnesr:..." for the agent
        # must not dedupe-poison the genuine signed Witnesr event.
        self._use_key()
        rec = {"event_id": "witnesr:witnesr_chain_break:wit-1",
               "timestamp": tripwr.iso_now(), "agent_id": "rogue",
               "event_type": "token_denied", "outcome": "denied",
               "details": {"reason": "invalid_agent_secret",
                           "authenticated": False}}
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            self._ingest(json.dumps(_sign(rec)))
            self._ingest(_line())  # genuine, event_id wit-1
        self.assertIn("witnesr_chain_break", self._alerts())
        self.assertEqual(revoke.call_count, 1)
        self.assertEqual(revoke.call_args.args[0], "rogue")

    def test_future_dated_signed_event_alerts_without_revoke(self):
        self._use_key()
        future = (datetime.now(timezone.utc)
                  + timedelta(hours=2)).isoformat()
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            self._ingest(_line(timestamp=future))
        self.assertIn("witnesr_chain_break", self._alerts())
        revoke.assert_not_called()

    # --- integration ---

    def test_process_file_end_to_end_idempotent(self):
        self._use_key()
        path = os.path.join(self.tmp.name, "witnesr.log")
        with open(path, "w") as f:
            f.write(_line() + "\n")
            f.write(_line(event="witnesr_anchor_mismatch",
                           agent="victim", authenticated_agent=None,
                           event_id="wit-9") + "\n")
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            tripwr.process_file(path, self.conn, CFG)
            tripwr.process_file(path, self.conn, CFG)  # re-run: no-op
        self.assertEqual(revoke.call_count, 1)
        self.assertEqual(revoke.call_args.args[0], "rogue")
        self.assertIn("witnesr_anchor_mismatch", self._alerts())

    def test_crash_recovery_keeps_trust_gate(self):
        # Row inserted but detection never ran (crash): recovery
        # must apply the same signed+authenticated gate from the
        # persisted columns.
        self._use_key()
        parsed = tripwr.parse_line(_line(), CFG)
        self.assertIsNotNone(tripwr.insert_log(self.conn, parsed))
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            tripwr._recover_undetected(self.conn, CFG)
        self.assertEqual(revoke.call_count, 1)

    def test_crash_recovery_unauthenticated_alerts_only(self):
        parsed = tripwr.parse_line(
            _line(agent="victim", authenticated_agent="victim",
                  sign=False), CFG)
        self.assertIsNotNone(tripwr.insert_log(self.conn, parsed))
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as revoke:
            tripwr._recover_undetected(self.conn, CFG)
        self.assertIn("witnesr_chain_break", self._alerts())
        revoke.assert_not_called()

    def test_unauthenticated_witnesr_rows_not_credential_guessing(self):
        # Witnesr rows naming a victim must not inflate the Scopr
        # credential-guessing count for that victim.
        for i in range(3):
            self._ingest(_line(agent="victim",
                               authenticated_agent="victim",
                               sign=False, event_id=f"wit-g{i}",
                               description=f"claim {i}"))
        for i in range(2):
            rec = {"event_id": f"scopr-g{i}",
                   "timestamp": tripwr.iso_now(), "agent_id": "victim",
                   "event_type": "token_denied", "outcome": "denied",
                   "details": {"reason": "invalid_agent_secret",
                               "authenticated": False}}
            self._ingest(json.dumps(rec))
        self.assertNotIn("agent_credential_guessing", self._alerts())


if __name__ == "__main__":
    unittest.main()
