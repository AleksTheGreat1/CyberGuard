
# CyberGuard - Python Threat Detection System

CyberGuard is a lightweight, GitHub-ready Python prototype for detecting intrusion-like events
by parsing system logs, storing events in a local SQLite database, and raising SIEM-style alerts.
It is designed as a demonstrable project for resumes and portfolios, showing skills in Python,
Linux scripting, SQL, log parsing, and security automation.

## What it does
- Ingests and parses syslog-style and simple ISO timestamp logs, including sshd failed login entries.
- Stores parsed events in an SQLite database for correlation.
- Detects anomalous behavior such as repeated failed logins from the same IP within a configurable window.
- Writes alerts to console, to `alerts.txt`, and to the `alerts` table in the database.
- Comes with sample logs, a log feed script to simulate attacks, and unit tests.

## Files in this repo
- `cyberguard.py`: Main Python application, CLI, parsing and detection logic.
- `config.yaml`: Configuration file for thresholds and file locations.
- `requirements.txt`: Python dependencies, install with pip.
- `logs/`: Sample log files, including `auth.log` to test the system.
- `scripts/log_feed.sh`: Bash script to simulate log events, use for demonstrations.
- `sql/init.sql`: SQL schema for reference, used automatically by the app.
- `tests/`: Simple unit tests for parse logic and basic flows.
- `README.md`: This file, explains usage and GitHub setup steps.

## Quick start: local run
1. Create a virtual environment, install dependencies:
   ```bash
   python -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```
2. Run CyberGuard against the sample log:
   ```bash
   python cyberguard.py --config config.yaml --run-once
   ```
3. Simulate an attack in another terminal:
   ```bash
   bash scripts/log_feed.sh
   ```
   then run CyberGuard with `--tail` to follow the log:
   ```bash
   python cyberguard.py --config config.yaml --tail
   ```

## How to use this project on GitHub
See the `GITHUB STEPS` section near the end of this README for a full, step-by-step walkthrough,
with exact titles and button names to use on GitHub, plus the git cli commands to push from your machine.
