# CyberGuard — Python Threat Detection Prototype

CyberGuard is a lightweight, self-hosted Python prototype for detecting
intrusion-like events in system logs. It parses syslog-style and ISO-timestamp
log lines, stores events in a local SQLite database for correlation, and raises
SIEM-style alerts when behaviour crosses a configurable threshold — for
example, repeated failed SSH logins from the same IP inside a short window.

It is a portfolio project demonstrating Python, Linux scripting, SQL, log
parsing, and security automation. It runs entirely locally with no external
services.

## What it does

- Ingests and parses syslog-style lines (including `sshd` failed-login
  entries) and simple ISO-timestamp lines.
- Stores every parsed event in SQLite (`logs` table) with indexes on event
  type, source IP, and timestamp for correlation queries.
- Detects brute-force patterns: when failed logins from one IP reach the
  configured threshold inside the configured window, it raises exactly one
  `multiple_failed_logins` alert for that burst.
- Writes alerts to the console, to `alerts.txt`, and to the `alerts` table.
- Ships with a sample log, a bash log-feed simulator for live demos, and a
  unit test suite.

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Process the bundled sample log once:
python cyberguard.py --config config.yaml --run-once
```

Expected output — the sample log contains five failed logins from one IP
inside five seconds, which crosses the default threshold:

```text
[ALERT] 2026-12-28T08:17:41+00:00 multiple_failed_logins: 5 failed logins from 192.168.1.100 in the last 60 seconds
```

## Live demo

In one terminal, follow the log:

```bash
python cyberguard.py --config config.yaml --tail
```

In another, simulate a brute-force attempt (eight failed logins):

```bash
bash scripts/log_feed.sh
```

CyberGuard raises a single alert as the threshold is crossed.

## Configuration

`config.yaml`:

| Key | Default | Meaning |
|---|---|---|
| `db_file` | `cyberguard.db` | SQLite database path |
| `log_files` | `logs/auth.log` | Log files to process |
| `failed_login_threshold` | `5` | Failed logins that trigger an alert |
| `failed_login_window_seconds` | `60` | Correlation window |
| `alerts_file` | `alerts.txt` | Alert output file |

## Tests

```bash
python -m unittest discover -s tests -v
```

Six tests cover syslog and ISO parsing, threshold detection (fires once per
burst, silent below threshold and outside the window), and an end-to-end run
over the sample log.

## Project layout

```text
cyberguard.py        Main application: CLI, parsing, detection
config.yaml          Thresholds and file locations
logs/auth.log        Sample log (brute-force burst + a normal login)
scripts/log_feed.sh  Bash simulator for live demos
sql/init.sql         SQLite schema, applied automatically on startup
tests/               Unit tests
```

## Known limitations

- Detection currently covers one pattern (failed-login bursts). The event
  store and parser are structured so further rules can be added.
- Syslog timestamps carry no year, so the current year is assumed.
- Re-running `--run-once` over the same log re-ingests its events; use a
  fresh database for a clean demo run.

## License

MIT — see `LICENSE`.
