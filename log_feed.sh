
#!/usr/bin/env bash
# Simple simulator for repeated failed login attempts, append to logs/auth.log
TARGET="logs/auth.log"
echo "Simulating repeated failed logins to ${TARGET}"
for i in {1..8}; do
  ts=$(date -u +"%b %d %T")
  echo "${ts} myhost sshd[$((2000 + i))]: Failed password for invalid user attacker from 192.168.1.250 port 22 ssh2" >> "${TARGET}"
  sleep 0.5
done
echo "Done simulating"
