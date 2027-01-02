# Tripwr Threat Model

## Detects
- SSH failed-login bursts (classic, ISO-8601 and RFC 5424 syslog;
  password/publickey/keyboard-interactive/gssapi/hostbased/none)
- Scopr agent denial bursts, scope probing, revoked-credential reuse,
  token-minting velocity, claim conflicts, false done claims,
  contract abuse, duplicate/root claim grabs, rate-limit floods
- Witnesr evidence-integrity failures (chain verification failure,
  chain break, anchor mismatch/rollback, key-rotation failure):
  alert always; auto-revoke only when the event signature verifies
  and the event authenticated the named agent as implicated, so an
  unauthenticated event naming a victim cannot frame them
- With auto-revoke enabled: automatically revokes rogue agents via Scopr.
  A revoke counts as successful only when the response body positively
  confirms it (`status: success`/`revoked`/`ok` or `revoked: true`,
  matching `agent_id` when present); empty, non-JSON, negative or
  mismatched bodies fail closed and the revoke stays pending for retry
- Malformed Scopr-shaped lines (non-string/null `agent_id` or
  `event_type`, trailing junk after the JSON object, a JSON array
  wrapping the object) are quarantined as `scopr:malformed_event`
  and alerted with global dedupe, never acted on; generic JSON that
  does not claim Scopr shape, and duplicate-key/NaN lines, still drop
- Throttled aggregate/per-agent checks evaluate on the crossing
  event when it introduces a new distinct pair/scope/identity, so a
  threshold crossing followed by silence is not suppressed; repeat
  identities remain throttled and seen-state is LRU-bounded, so a
  same-identity flood still evaluates at most once per interval.
  Fractional-second timestamps are preserved in detection windows.
  Future-dated recent/pending revoke state beyond +300s clock skew
  is pruned/clamped, so a backwards clock step grants no immunity

## Does not protect against
- Tampered logs before ingestion (ship logs from a trusted source;
  set the audit signing key so forged Scopr lines are quarantined)
- Attacks that stay under thresholds (tune thresholds per environment).
  Day/week low-and-slow rules catch probing, denial, claim conflicts,
  credential guessing and revoked-token reuse stretched past the short
  window (e.g. 1 scope/day, 2 denials per window), and alert-only
  cross-agent rules correlate split activity; activity slower or
  thinner than those thresholds (e.g. under 8 distinct denied scopes
  per week per agent) remains invisible. Audit events carry no owner
  or source IP, so cross-agent correlation is time+reason only and
  never auto-revokes
- Compromise of the Tripwr host or Scopr admin key it holds. The
  audit-stream HMAC key is shared by Scopr/Witnesr emitters, so any
  holder can forge another emitter's events; per-emitter asymmetric
  signatures (e.g. pinned Witnesr Ed25519 key) are not built yet
- A hostile config file: `scopr_base_url` may legitimately point at
  localhost/private addresses, so Tripwr validates its shape (no
  userinfo, query, fragment, whitespace or bad port; redirects are
  never followed with the admin key) but cannot tell an operator's
  intended private Scopr from an SSRF target, and DNS rebinding of
  the configured hostname is not pinned
- Identity lookalikes that are genuinely distinct IDs upstream:
  case variants and homoglyphs (Cyrillic а vs Latin a) are not merged,
  because merging them would let one registered agent frame another.
  Invisible/format characters, Unicode spaces and NFC-equivalent
  spellings are merged
- Byte-identical repeated SSH lines (same second, user, IP and port)
  dedupe to one event; real sshd lines differ by port
- PAM `pam_unix(sshd:auth)` failure lines are not counted, because
  sshd also emits the `Failed ...` line for the same attempt and
  counting both would double-count
- Unbounded log/DB growth: there is no retention or pruning; rotate
  logs and archive the DB externally. Scope-probing counts are
  approximate (anchored windows) when >20,000 matching rows are in
  the window, to bound memory under a same-scope flood
- Classic syslog timestamps carry no year or timezone and are read
  as UTC; hosts logging local time shift SSH events by their offset
  (burst grouping is unaffected). Numeric epoch timestamps in Scopr
  JSON are not accepted; ISO-8601 is required
- Auto-revoke calls are synchronous: one detection can block for
  the 2s revoke timeout, and an ingest-triggered retry batch stops
  starting attempts after ~5s (unattempted revokes stay pending).
  There is no async revoke worker. At the 1024 pending-revoke cap
  the newest revoke is refused (logged) rather than evicting the
  oldest; it re-attempts only on a later fresh burst. Tail mode
  queues lines hit by transient DB failures (bounded queue: 1024
  lines / 8MiB, newest refused when full) and carries a partial
  fragment across rotation, but a fragment whose remainder never
  arrives, or a queue that stays full through a long outage, can
  still lose events; run-once reprocessing recovers from the log

## Assumptions
Logs are authentic, clocks are roughly synchronised, and auto-revoke is
enabled only where Tripwr is trusted with the Scopr admin key.
