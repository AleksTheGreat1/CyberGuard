# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.

import os
import tempfile
import unittest

from cyberguard import (
    detect_failed_login_threshold,
    init_db,
    insert_log,
    parse_line,
    process_file,
)


def failed_login(second, ip="192.168.1.100"):
    line = (
        f"Sep 11 16:50:{second:02d} myhost sshd[1234]: "
        f"Failed password for invalid user admin from {ip} port 22 ssh2"
    )
    return parse_line(line)


class TestDetection(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "test.db")
        self.conn = init_db(self.db)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def alert_count(self):
        return self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

    def test_alert_fires_once_at_threshold(self):
        # 8 failures inside the window, threshold 5: exactly one alert,
        # not one per failure after the threshold.
        for second in range(1, 9):
            entry = failed_login(second)
            insert_log(self.conn, entry)
            detect_failed_login_threshold(self.conn, entry, 5, 60)
        self.assertEqual(self.alert_count(), 1)

    def test_no_alert_below_threshold(self):
        for second in range(1, 5):
            entry = failed_login(second)
            insert_log(self.conn, entry)
            detect_failed_login_threshold(self.conn, entry, 5, 60)
        self.assertEqual(self.alert_count(), 0)

    def test_failures_outside_window_do_not_alert(self):
        # One failure every 30s: never 5 inside any 60s window.
        for second in (0, 30):
            entry = failed_login(second)
            insert_log(self.conn, entry)
            detect_failed_login_threshold(self.conn, entry, 5, 60)
        entry = parse_line(
            "Sep 11 16:51:30 myhost sshd[1234]: Failed password for "
            "invalid user admin from 192.168.1.100 port 22 ssh2"
        )
        insert_log(self.conn, entry)
        detect_failed_login_threshold(self.conn, entry, 5, 60)
        self.assertEqual(self.alert_count(), 0)

    def test_sample_log_end_to_end(self):
        sample = os.path.join(
            os.path.dirname(__file__), "..", "logs", "auth.log"
        )
        cfg = {
            "failed_login_threshold": 5,
            "failed_login_window_seconds": 60,
            "alerts_file": os.path.join(self.tmp.name, "alerts.txt"),
        }
        process_file(sample, self.conn, cfg)
        logs = self.conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
        self.assertEqual(logs, 6)
        self.assertEqual(self.alert_count(), 1)


if __name__ == "__main__":
    unittest.main()
