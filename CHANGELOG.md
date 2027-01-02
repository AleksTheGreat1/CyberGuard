# Changelog

## Suite v4.8 — 2027-01-02

Adversarial round 9: 44 new attacks, 23 vulnerabilities fixed
(Tripwr burst-and-silence, encoded claim bypass, contract budget).
Replay extended to 17,241 sessions. 483->564 tests.

## Suite v4.7 — 2027-01-02

Witnesr key rotation + external tip anchoring (rollback detection),
Tripwr Witnesr chain-break signals, framing-safe. 431->483 tests.

## Unreleased — Tripwr adversarial round 9, 2027-01-02 (local only)

Probe T1–T16 fixes, not published. Throttled aggregate/per-agent
checks now also evaluate on the crossing event when it introduces a
new distinct pair/scope/identity (bounded LRU seen-state; repeat
identities stay throttled), so a crossing followed by silence is no
longer suppressed; the per-agent check table is hard-capped.
Pending-revoke queue refuses the newest at the cap instead of
evicting the oldest. Revoke success requires positive confirmation
in the response body (real Scopr `{"status": "success",
"agent_id": ...}` shape; negative/mismatched/empty/non-JSON bodies
fail closed and stay pending), revoke timeout 5s→2s and retry
batches are time-bounded (still synchronous — residual).
Malformed Scopr-shaped lines (non-string/null identity, trailing
junk, JSON array) quarantine as `scopr:malformed_event` with global
alert dedupe instead of dropping silently. Fractional timestamps
are preserved end to end (SQLite stores them as REAL in the existing
column; no migration). Future-dated recent/pending revokes are
pruned/clamped (+300s skew) so a backwards clock step cannot grant
revoke immunity or immortal pending entries. Tail mode queues
lines that hit transient DB failures for retry instead of losing
them, and carries a partial-line fragment across rotation
(discarding it if the new file starts with a fresh complete event).
Revoked-credential alerts dedupe per reason, so distinct incidents
inside 60s both alert. 157 -> 176 tests.

## Unreleased — Witnesr evidence-integrity signals (local only)

Tripwr now ingests Witnesr events (chain verification failure, chain
break, anchor mismatch, anchor rollback, key-rotation failure) from
the same JSON-lines path as Scopr telemetry, alerting on a single
event. Auto-revoke requires a verified HMAC signature (same
signed-stream key/mechanism as Scopr) AND an
`authenticated_agent_id` identical to the named `agent_id`;
unauthenticated events naming a victim, signed-but-merely-named
agents, forged/unsigned lines (quarantined as
`witnesr_signature_invalid` when a key is configured) and malformed
events (`witnesr_malformed_event`) are alert-only. Unsigned streams
never revoke on Witnesr events and cannot claim an `event_id`
(replay/dedupe-poisoning guard); duplicate `event_id`s never
double-revoke (namespaced per source+type; Scopr lines cannot
claim the `witnesr:` id namespace), contradictory
`authenticated: false` spellings and future-dated events are
alert-only. `source`/`source_authenticated` are persisted so
crash-recovery detection applies the same gate, and Witnesr rows no
longer count toward Scopr credential-guessing. Wire format
documented in README. 131 -> 157 tests.

## Suite v4.6 — 2027-01-02

FP calibration 0.63%->0.045%, low-and-slow colluding detection,
claim expiry index (latency tail), critical PoP small-order forgery
closed, auto-seal idempotency. 399->431 tests.

## Unreleased — Tripwr false-positive calibration + low-and-slow, 2027-01-02 (local only)

Clean AgentLogs replay (18 shards, 15,406 edit sessions, armed mock
auto-revoke): generic denial burst double-counted dedicated-rule claim
events, revoking 97/15,406 session-agents (0.63%), 70 of them for
2 duplicates + 1 root claim. Dedicated claim/done types now excluded
from the generic burst: 7/15,406 (0.045%), all genuine 3-conflict
bursts. Low-and-slow/colluding gaps closed: day/week persistent rules
for scope probing (6 distinct scopes/24h, 8/week), scoped denial
(10/24h), claim conflicts (6/24h), credential guessing (10/24h,
alert-only), revoked-token reuse (3/24h per agent and 3 distinct
agents/hour, alert-only), and an alert-only aggregate probing rule
(20 distinct agent/scope pairs/week). No new false revocations in the
clean replay. 117 -> 131 tests.

## Suite v4.5 — 2027-01-02

Scopr->Witnesr auto-sealing: verdicts, receipts and conflict stops
seal automatically when configured, durable retry queue, idempotent,
failure never breaks verdicts. Quickstart proves the loop.

## Suite v4.4 — 2027-01-01

1-hour adversarial marathon: gerund intent, claim/revoke race,
probe-spec disclosure, framing variants, syslog formats, Witnesr
duplicate-key VALID, missing-DB VALID, quickstart env/port race.
221->389 tests.

## Unreleased — Tripwr adversarial marathon #2, 2027-01-01 (local only)

Unauthenticated-reason family matching (new proof-failure reason names
no longer frame victims into auto-revoke), ISO-8601/RFC 5424 syslog and
exact-sshd parsing, username `from`-injection and `sshd-evil` framing
closed, per-agent event_id dedupe, stale-alert dedupe evasion, future
alert-row suppression, empty signing key fails closed, duplicate
JSON/YAML keys rejected, symlink/FIFO config abuse, tail truncation
and oversized-line handling, same-scope flood bound. 73 -> 98 tests.

## Suite v4.3 — 2027-01-01

20-minute adversarial marathon: Witnesr total-forgery (zero key)
closed, pack v3 signed digest; Scopr intent/path canonicalisation,
body cap, rate-limiter fail-open, SDK redirect secret leak, weak-key
startup refusal; Tripwr out-of-order evasion, identity normalisation,
stale-event revoke. 141->221 tests.

## Suite v4.2 — 2027-01-01

Full-suite adversarial test (round 8): framing variants closed
(stolen/obsolete token, historic-log replay), Witnesr pack metadata
signed, idempotency collision, conflict-response redaction, claim
squat cap. 24 attacks, 19 vulnerabilities, 24/24 repelled.
Replay extended: 15,406 edit sessions, 98.39% granted, 62 stops.
141 tests across suite.

## Suite v4.1 — 2027-01-01

Adversarial round 7: unauthenticated victim framing/lockout fixed
(per-agent limits charge only after secret proven; unauthenticated
denials never auto-revoke), receipt evidence burial, probe SSRF/
slow-trickle, log-poisoning and config-boolean fixes. 22 attacks,
18 vulnerabilities reproduced, 22/22 repelled.

## Suite v4.0 — 2027-01-01

Signed audit stream verification: with SCOPR_AUDIT_SIGNING_KEY set, forged
or unsigned Scopr lines are quarantined (alert, never auto-revoke, no
event_id dedupe poisoning). No key = unsigned stream accepted as before.
New agent_rate_limit_flood signal from Scopr rate_limited events (alert
only, never auto-revoke — the named agent may be unauthenticated).
PyYAML upper bound. 30 tests.

## v0.3.2 — 2026-12-31

Future-dated log poisoning (timestamps clamped, detection windows
bounded, thresholds use >= so counts cannot jump past an alert),
oversized log lines discarded in bounded chunks instead of buffered
whole (40MiB peak -> 2MiB on a 20MiB line), follow mode survives log
rotation/truncation, auto-revoke never follows redirects with the
admin key, `contract_required` counted as contract abuse. Version
string now matches the changelog.

## v0.3.1 — 2026-12-31

Adversarial hardening: log-poisoning crash fixes, IPv6 SSH detection,
SSH log injection anchoring, alert dedupe, config validation,
auto-revoke URL quoting. 20 tests passing.

## v0.3.0 — 2026-12-31

Suite v3 alignment: Tripwr joins the v3 line with Scopr and Demo.

- New signals: `agent_duplicate_sessions`, `agent_claim_warning_burst`,
  `agent_root_claim_grabs` (from Scopr v0.3.7–v0.3.9 verdicts).
- 20 tests passing.

## v0.2.3 — 2026-12-29

Agent Referee step 4: sabotage signals.

- `agent_claim_conflict_burst` (high): repeated referee claim conflicts
  — turf-war behaviour against other agents' resources.
- `agent_false_done_claim` (high) / `agent_repeat_false_done`
  (critical): fabricated completion pattern.
- `agent_contract_abuse` (high): pushing past task-contract budget/scope.
- High/critical alerts feed the existing closed-loop auto-revoke
  (disabled by default). 19 tests passing.

## v0.2.1 — 2026-12-28

Small operability update, preparing for the closed loop.

- `--summary` flag: event/alert roll-up with most-denied agents and top
  failed-login sources.
- Config validation with friendly errors (positive-integer thresholds,
  non-empty `log_files`) instead of tracebacks.
- 14 tests passing.

## v0.2.0 — 2026-12-28

Tripwr becomes the detection half of Markovski Systems.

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
