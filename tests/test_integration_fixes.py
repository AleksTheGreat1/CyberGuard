# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Integration regressions: secret env-name confusion and
pending-revoke retry consumption."""
import os
import tempfile
import time
import unittest
from unittest.mock import patch

import tripwr
from tripwr import init_db, load_config

CFG = {"auto_revoke_enabled": True,
       "scopr_base_url": "http://scopr.test",
       "scopr_admin_key_env": "SCOPR_ADMIN_KEY",
       "audit_signing_key_env": "SCOPR_AUDIT_SIGNING_KEY"}

OTHER_SECRETS = ["SCOPR_JWT_SECRET", "SCOPR_ADMIN_KEY",
                 "SCOPR_AUDIT_SIGNING_KEY", "WITNESR_PRIVATE_KEY",
                 "WITNESR_KEY"]


class EnvNameConfusion(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        for name in OTHER_SECRETS:
            os.environ[name] = "x" * 40

    def tearDown(self):
        self.tmp.cleanup()

    def _config(self, text):
        path = os.path.join(self.tmp.name, "c.yaml")
        with open(path, "w") as fh:
            fh.write(text)
        return load_config(path)

    def test_config_rejects_other_roles_secret(self):
        for role, own in (("audit_signing_key_env",
                           "SCOPR_AUDIT_SIGNING_KEY"),
                          ("scopr_admin_key_env", "SCOPR_ADMIN_KEY")):
            for name in OTHER_SECRETS:
                if name == own:
                    continue
                with self.assertRaises(ValueError, msg=f"{role}={name}"):
                    self._config(f"{role}: {name}\n")
            # own canonical name and a custom name are fine
            self._config(f"{role}: {own}\n")
            self._config(f"{role}: MY_DEDICATED_KEY\n")

    def test_config_rejects_same_variable_both_roles(self):
        with self.assertRaises(ValueError):
            self._config("audit_signing_key_env: SHARED_KEY\n"
                         "scopr_admin_key_env: SHARED_KEY\n")
        # sharing via the other role's default is also caught
        with self.assertRaises(ValueError):
            self._config("scopr_admin_key_env: SCOPR_AUDIT_SIGNING_KEY\n")
        with self.assertRaises(ValueError):  # case-insensitive spelling
            self._config("audit_signing_key_env: witnesr_private_key\n")

    def test_direct_cfg_fails_closed(self):
        # Programmatic cfg bypassing load_config must not verify audit
        # lines with, or send as admin key, another role's secret.
        bad_audit = dict(CFG, audit_signing_key_env="WITNESR_PRIVATE_KEY")
        self.assertEqual(tripwr._audit_signing_key(bad_audit), "")
        bad_admin = dict(CFG, scopr_admin_key_env="SCOPR_JWT_SECRET")
        with patch("tripwr._open_no_redirect") as mock:
            self.assertFalse(
                tripwr.revoke_agent_via_scopr("agent1", bad_admin))
        mock.assert_not_called()
        shared = dict(CFG, audit_signing_key_env="SHARED",
                      scopr_admin_key_env="SHARED")
        self.assertEqual(tripwr._audit_signing_key(shared), "")


class PendingRevokeRetry(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = init_db(os.path.join(self.tmp.name, "t.db"))
        tripwr._pending_revokes.clear()
        tripwr._pending_revoke_last_try.clear()
        tripwr._recent_revokes.clear()
        tripwr._revoke_inflight.clear()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()
        tripwr._pending_revokes.clear()
        tripwr._pending_revoke_last_try.clear()

    def _queue(self, agent, age=0, last_try_age=3600):
        now = tripwr.now_epoch()
        tripwr._pending_revokes[agent] = now - age
        tripwr._pending_revoke_last_try[agent] = now - last_try_age

    def test_retry_succeeds_and_clears_pending(self):
        self._queue("rogue")
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as rv:
            self.assertEqual(
                tripwr.retry_pending_revokes(self.conn, CFG), 1)
        rv.assert_called_once()
        self.assertNotIn("rogue", tripwr._pending_revokes)
        alerts = [r[0] for r in self.conn.execute(
            "SELECT alert_type FROM alerts")]
        self.assertIn("agent_auto_revoked", alerts)

    def test_retry_throttled_and_bounded(self):
        self._queue("fresh_failure", last_try_age=0)  # just failed
        for i in range(20):
            self._queue(f"agent{i}")
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=False) as rv:
            self.assertEqual(
                tripwr.retry_pending_revokes(self.conn, CFG), 0)
        self.assertEqual(rv.call_count, 8)  # max_attempts bound
        self.assertNotIn("fresh_failure",
                         [c.args[0] for c in rv.call_args_list])
        # failures stay pending for a later retry
        self.assertIn("agent0", tripwr._pending_revokes)

    def test_retry_expires_and_respects_disabled(self):
        self._queue("ancient", age=tripwr._PENDING_REVOKE_TTL + 1)
        self._queue("rogue")
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as rv:
            off = dict(CFG, auto_revoke_enabled=False)
            self.assertEqual(
                tripwr.retry_pending_revokes(self.conn, off), 0)
            rv.assert_not_called()
            self.assertEqual(
                tripwr.retry_pending_revokes(self.conn, CFG), 1)
        self.assertNotIn("ancient", tripwr._pending_revokes)
        self.assertEqual([c.args[0] for c in rv.call_args_list],
                         ["rogue"])

    def test_process_file_run_consumes_pending(self):
        # Next run (process_file) retries even with an empty log.
        self._queue("rogue")
        log = os.path.join(self.tmp.name, "empty.log")
        open(log, "w").close()
        with patch.object(tripwr, "revoke_agent_via_scopr",
                          return_value=True) as rv:
            tripwr.process_file(log, self.conn, CFG)
        rv.assert_called_once()
        self.assertNotIn("rogue", tripwr._pending_revokes)


if __name__ == "__main__":
    unittest.main()
