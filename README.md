# Tripwr — Python Threat Detection Prototype

[![tests](https://github.com/markovskisystems/Tripwr/actions/workflows/tests.yml/badge.svg)](https://github.com/markovskisystems/Tripwr/actions/workflows/tests.yml)

Tripwr is a lightweight, self-hosted Python prototype for detecting
intrusion-like events in system logs **and anomalous AI-agent behaviour**.
It parses syslog-style and ISO-timestamp log lines plus
[Scopr](https://github.com/markovskisystems/scopr) structured JSON audit
telemetry and Witnesr evidence-integrity events, stores events in a local SQLite database for correlation, and
raises SIEM-style alerts when behaviour crosses a configurable threshold —
repeated failed SSH logins from one IP, or an AI agent probing scopes it
was never granted.

It is the detection layer of the **Agent Referee**
([Markovski Systems](https://github.com/markovskisystems)): Scopr registers
what each agent may do, Tripwr watches what agents actually do — and
revokes rogues automatically. *Authorize. Observe. Detect. Prove.*

It is a portfolio project demonstrating Python, Linux scripting, SQL, log
parsing, and security automation. It runs entirely locally with no external
services.

## Agent Referee sabotage signals

Tripwr watches for agents fighting the referee: claim-conflict bursts
(turf wars), false "done" claims (fabricated completion), and contract
abuse, duplicate sessions, claim-warning bursts, and root-claim grabs.
High/critical alerts can auto-revoke the rogue via Scopr
(disabled by default).

## What it does

- Ingests and parses syslog lines (classic, ISO-8601 and RFC 5424,
  including `sshd` failed-login entries) and simple ISO-timestamp lines.
- Stores every parsed event in SQLite (`logs` table) with indexes on event
  type, source IP, and timestamp for correlation queries.
- Detects brute-force patterns: when failed logins from one IP reach the
  configured threshold inside the configured window, it raises exactly one
  `multiple_failed_logins` alert for that burst.
- Detects AI-agent anomalies in Scopr telemetry:
  - `agent_denial_burst` — an agent denied repeatedly in a short window
  - `agent_scope_probing` — denials across several distinct scopes
  - `revoked_agent_activity` (critical) — credentials presented after revocation
  - `agent_token_velocity` — abnormal token-minting rate
  - Low-and-slow variants (`*_persistent`, day/week windows) for probing,
    denial, claim conflicts, credential guessing and revoked-token reuse
    stretched past the short window, plus alert-only cross-agent
    correlation (`scope_probing_aggregate`,
    `revoked_token_reuse_multi_agent`) for split/colluding activity.
    Unauthenticated signals never auto-revoke.
- Detects Witnesr evidence-integrity failures (chain verification
  failure, chain break, anchor mismatch/rollback, key-rotation
  failure) on a single event — see
  [Witnesr signals](#witnesr-evidence-integrity-signals). Alert always;
  auto-revoke only for a signature-verified event that authenticated
  the named agent as implicated.
- Idempotent ingestion: Scopr events dedupe per agent on `event_id`, other
  lines on a SHA-256 fingerprint, so re-running over a log never
  double-counts and one agent cannot poison another's event IDs.
- Writes severity-tagged alerts to the console, `alerts.txt`, structured
  JSON lines in `alerts.jsonl`, and the `alerts` table.
- Ships with a sample log, a bash log-feed simulator for live demos, and a
  unit test suite.

## Quick start

Install from GitHub (not on PyPI yet — that needs a PyPI account and a
release step, planned as a future step):

```bash
pip install git+https://github.com/markovskisystems/tripwr.git
tripwr --help
```

Tripwr reads a `config.yaml` in the working directory (see
[Configuration](#configuration) below; a commented sample ships in the
repo). The full Agent Referee tour — Scopr claims, a 409 `stop_and_ask`
turf-war stop, probe-verified done-claims, Witnesr evidence packs — is
`scopr quickstart`; see the
[Scopr quickstart](https://github.com/markovskisystems/scopr/blob/main/QUICKSTART.md).
Tripwr is the optional detection layer on top of Scopr's audit log.

From a clone, with the bundled sample log:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Process the bundled sample log once:
python tripwr.py --config config.yaml --run-once
```

Expected output — the sample logs contain five failed logins from one IP,
plus a Scopr agent probing three ungranted scopes and then presenting
credentials after revocation:

```text
[ALERT:high] ... multiple_failed_logins: 5 failed logins from 192.168.1.100 in the last 60 seconds
[ALERT:high] ... agent_denial_burst: Agent crm_agent denied 3 times in 300 seconds
[ALERT:high] ... agent_scope_probing: Agent crm_agent denied across 3 distinct scopes in 300 seconds
[ALERT:critical] ... revoked_agent_activity: Agent crm_agent presented credentials after revocation (agent_revoked)
```

Running it again produces no duplicate events or alerts.

## Summary report

```bash
python tripwr.py --config config.yaml --summary
```

Prints stored-event counts, alerts by severity and type, most-denied
agents, and top failed-login sources.

## Live demo

In one terminal, follow the log:

```bash
python tripwr.py --config config.yaml --tail
```

In another, simulate a brute-force attempt (eight failed logins):

```bash
bash scripts/log_feed.sh
```

Tripwr raises a single alert as the threshold is crossed.

## Configuration

`config.yaml`:

| Key | Default | Meaning |
|---|---|---|
| `db_file` | `tripwr.db` | SQLite database path |
| `log_files` | `logs/auth.log` | Log files to process |
| `failed_login_threshold` | `5` | Failed logins that trigger an alert |
| `failed_login_window_seconds` | `60` | Correlation window |
| `alerts_file` | `alerts.txt` | Alert output file |
| `alerts_json_file` | `alerts.jsonl` | Structured JSON alert lines |
| `agent_denial_threshold` | `3` | Agent denials that trigger an alert |
| `scope_probing_threshold` | `3` | Distinct denied scopes that trigger an alert |
| `agent_window_seconds` | `300` | Agent correlation window |
| `agent_token_velocity_threshold` | `20` | Tokens minted that trigger an alert |
| `agent_token_velocity_window_seconds` | `60` | Token velocity window |

## Tests

```bash
python -m unittest discover -s tests -v
```

157 tests cover syslog, ISO, Scopr JSON and Witnesr JSON parsing, SSH
threshold detection, agent denial-burst / scope-probing /
revoked-activity / token-velocity rules, Witnesr framing guards,
idempotent ingestion, and end-to-end sample runs.

## Project layout

```text
tripwr.py        Main application: CLI, parsing, detection
config.yaml          Thresholds and file locations
logs/auth.log        Sample SSH log (brute-force burst + a normal login)
logs/scopr_audit.log Sample Scopr audit telemetry (scope probing + revocation)
scripts/log_feed.sh  Bash simulator for live demos
sql/init.sql         SQLite schema, applied automatically on startup
tests/               Unit tests
```

## Known limitations

- Detection covers SSH failed-login bursts and Scopr agent anomalies; the
  event store and parsers are structured so further rules can be added.
- Syslog timestamps carry no year, so the current year is assumed.
- Alerts are emitted, not yet acted on: automatic revocation via Scopr
  (the closed loop) is the next step.

## License

MIT — see `LICENSE`.


## License

Future versions are licensed under the Business Source License 1.1. See LICENSE. Earlier versions released under MIT remain MIT. Commercial use requires a separate licence.

## Closed loop: automatic revocation (v0.2.2)

Tripwr can automatically revoke a rogue agent in Scopr when a
high/critical agent alert fires (denial burst, scope probing, revoked
credential reuse). Enable in `config.yaml`:

```yaml
auto_revoke_enabled: true
scopr_base_url: http://127.0.0.1:8000
scopr_admin_key_env: SCOPR_ADMIN_KEY
```

The admin key is read from the environment and never logged. Revocation
happens once per agent and raises a critical `agent_auto_revoked` alert.
Disabled by default.


## Signed audit stream + flood signal (Suite v4)

Set `SCOPR_AUDIT_SIGNING_KEY` to the same value as Scopr and Tripwr verifies
the HMAC-SHA256 signature on every Scopr audit line. Forged or unsigned lines
are quarantined: they raise `audit_signature_invalid` and can never trigger
detection rules or auto-revocation. Without the key, the unsigned stream is
accepted as before — only do that where the log file itself is trusted.
Scopr `rate_limited` events feed `agent_rate_limit_flood` (alert only, never
auto-revoke: the named agent may never have authenticated).

## Witnesr evidence-integrity signals

Tripwr ingests Witnesr events from the same JSON-lines ingestion path
as Scopr telemetry: add the Witnesr log to `log_files` in
`config.yaml` (a separate file, or the same mixed stream — both work).

### Event format

One JSON object per line:

```json
{
  "source": "witnesr",
  "event_id": "wit-2027-000123",
  "timestamp": "2027-01-02T08:00:00Z",
  "event_type": "witnesr_chain_break",
  "agent_id": "rogue",
  "authenticated_agent_id": "rogue",
  "description": "Entry 42 prev_hash does not match entry 41 hash",
  "details": {
    "ledger_id": "main",
    "entry_seq": 42,
    "expected_tip_hash": "…",
    "observed_tip_hash": "…"
  },
  "sig_alg": "hmac-sha256",
  "sig": "<hex HMAC-SHA256, see Signing>"
}
```

| Field | Required | Meaning |
|---|---|---|
| `source` | yes | `"witnesr"` |
| `event_id` | yes | Unique per event; replays with the same `event_id` dedupe and never double-revoke |
| `timestamp` | yes | ISO-8601 event time. Missing/unparseable, older than `stale_event_seconds` (default 900), or future-dated beyond 300s clock skew, alerts but never revokes |
| `event_type` | yes | One of the five types below |
| `agent_id` | no | Agent the event names, or `null` for a ledger-wide failure. Naming alone never causes revocation |
| `authenticated_agent_id` | no | Set **only** when Witnesr authenticated this agent as the implicated actor (e.g. the tampered entry was signed/PoP-verified as that agent) — not when the agent is merely mentioned in a tampered entry. Must equal `agent_id` for revocation. (`details.authenticated_agent_id` is accepted as an alias; conflicting values are never revocation-eligible, and `authenticated: false` — top-level or in `details`, any spelling — contradicts the assertion.) |
| `description` | no | Operator-facing summary, copied into the alert |
| `details` | no | Optional `ledger_id`, `chain_id`, `entry_id`, `entry_seq`, `expected_tip_hash`, `observed_tip_hash`, `anchor_tip_hash`, `key_id` are copied into the alert |
| `sig_alg` / `sig` | for revocation | See Signing |

| `event_type` | Severity |
|---|---|
| `witnesr_chain_verification_failed` | critical |
| `witnesr_chain_break` | critical |
| `witnesr_anchor_mismatch` | critical |
| `witnesr_anchor_rollback` | critical |
| `witnesr_key_rotation_failed` | high |

### Signing

Same signed-stream mechanism as Scopr: HMAC-SHA256 with the key in
the env var named by `audit_signing_key_env` (default
`SCOPR_AUDIT_SIGNING_KEY`), computed over the canonical JSON of the
object **without** `sig`/`sig_alg`:
`json.dumps(obj, sort_keys=True, separators=(",", ":"),
ensure_ascii=False).encode("utf-8")`, hex digest in `sig`,
`"sig_alg": "hmac-sha256"`.

### Alert vs auto-revoke (framing guard)

Every Witnesr event alerts immediately (no threshold). Auto-revoke
via Scopr additionally requires **all** of: `auto_revoke_enabled:
true`, a fresh timestamp, a verified signature, and
`authenticated_agent_id` identical to `agent_id`. Everything else is
alert-only, so an unauthenticated event naming a victim can never
frame them:

- **No signing key configured:** events alert but can never revoke
  (stricter than unsigned Scopr telemetry — an integrity claim that
  can kill an agent needs a verified source, not just a trusted
  file). Unauthenticated events also cannot claim an `event_id`, so
  pre-playing a genuine event's ID cannot dedupe it away later.
- **Key configured, signature missing/forged:** quarantined as
  `witnesr_signature_invalid`, never acted on.
- **Signed but agent merely named** (no/mismatched
  `authenticated_agent_id`, or no agent): alerts naming the agent,
  no revocation.
- **Structurally malformed** (unknown `event_type`, non-string
  identities, conflicting `source`): quarantined as
  `witnesr_malformed_event`.
