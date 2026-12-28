# Changelog

## v0.2.1 — 2026-12-28

Small operability update, preparing for the closed loop.

- `--summary` flag: event/alert roll-up with most-denied agents and top
  failed-login sources.
- Config validation with friendly errors (positive-integer thresholds,
  non-empty `log_files`) instead of tracebacks.
- 14 tests passing.

## v0.2.0 — 2026-12-28

CyberGuard becomes the detection half of Markovski Systems.

- Ingests Scopr structured JSON audit telemetry alongside syslog/ISO logs.
- New AI-agent detection rules: `agent_denial_burst`,
  `agent_scope_probing`, `revoked_agent_activity` (critical), and
  `agent_token_velocity`, all configurable in `config.yaml`.
- Severity-tagged alerts (`medium` / `high` / `critical`) written to the
  console, `alerts.txt`, structured JSON lines in `alerts.jsonl`, and the
  `alerts` table (new `severity`, `agent_id`, `src_ip` columns).
- Idempotent ingestion: Scopr events dedupe on `event_id`, other lines on a
  SHA-256 fingerprint. Re-running over a log no longer double-counts.
- `logs` table gains `event_id`, `agent_id`, `outcome`, `scope`, `reason`;
  pre-v0.2 databases migrate in place.
- Bundled `logs/scopr_audit.log` sample: scope probing + post-revocation
  credential use. 12 tests passing.

## v0.1.0 — 2026-12-28

- Restored intended project layout (`logs/`, `scripts/`, `sql/`, `tests/`)
  so the quickstart works from a fresh clone.
- Alert once when the failed-login threshold is crossed, not on every
  subsequent failure; alert output flushes immediately for live tailing.
- README rewritten with accurate quickstart, demo, and config reference;
  MIT LICENSE and `.gitignore` added. Made public under Markovski Systems.
