# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.


import unittest
from cyberguard import parse_line

class TestParse(unittest.TestCase):
    def test_failed_login_syslog(self):
        line = 'Sep 11 16:50:01 myhost sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2'
        parsed = parse_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed['event_type'], 'failed_login')
        self.assertEqual(parsed['src_ip'], '192.168.1.100')
        self.assertEqual(parsed['username'], 'admin')

    def test_iso_line(self):
        line = '2025-09-11T16:51:00Z,INFO,User jane logged in from 10.0.0.5'
        parsed = parse_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed['event_type'], 'info')
        self.assertIn('jane', parsed['message'])

if __name__ == '__main__':
    unittest.main()
