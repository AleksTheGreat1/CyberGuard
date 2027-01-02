# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.

# Tripwr - Lightweight Python log analyzer and anomaly detector
# v0.2.x: Scopr audit-telemetry ingestion and AI-agent behaviour detection.
import hashlib
import hmac
import ipaddress
import json
import re
import sqlite3
import argparse
import yaml
import os
import stat as _stat
import threading
import time
import sys
import unicodedata
import urllib.request
from collections import OrderedDict, deque
import urllib.error
import urllib.parse
from datetime import datetime, timezone

__version__ = "0.3.2"


def now_epoch():
    return int(time.time())


def iso_now():
    return datetime.now(timezone.utc).isoformat()


def _ensure_column(conn, table, column, ddl):
    cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


# Embedded copy of sql/init.sql: pip installs ship tripwr.py as a bare
# module, so the sql/ directory is not present next to it. Keep the two
# in sync; the file wins when running from a clone.
_EMBEDDED_SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_epoch INTEGER NOT NULL,
    ts_iso TEXT NOT NULL,
    event_type TEXT,
    src_ip TEXT,
    username TEXT,
    message TEXT,
    raw TEXT,
    event_id TEXT,
    agent_id TEXT,
    outcome TEXT,
    scope TEXT,
    reason TEXT,
    authenticated INTEGER,
    source TEXT,
    source_authenticated INTEGER,
    detected INTEGER NOT NULL DEFAULT 1,
    detected_epoch INTEGER
);

-- event_id/agent/detection indexes are created by init_db() after migration

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_epoch INTEGER NOT NULL,
    ts_iso TEXT NOT NULL,
    alert_type TEXT,
    details TEXT,
    severity TEXT NOT NULL DEFAULT 'medium',
    agent_id TEXT,
    src_ip TEXT,
    dedupe_key TEXT
);

CREATE TABLE IF NOT EXISTS pending_revokes (
    agent_id TEXT PRIMARY KEY,
    first_failed INTEGER NOT NULL,
    last_try INTEGER NOT NULL
);
"""


def init_db(db_file):
    conn = sqlite3.connect(db_file, timeout=10)
    # Concurrent Tripwr processes (e.g. --tail threads / a second
    # instance) must queue on the write lock, not crash or race.
    conn.execute("PRAGMA busy_timeout = 10000")
    try:
        conn.execute("PRAGMA journal_mode = WAL")
    except sqlite3.DatabaseError:
        pass  # e.g. read-only media; main() reports real corruption
    cur = conn.cursor()
    schema_path = os.path.join(os.path.dirname(__file__), "sql", "init.sql")
    try:
        with open(schema_path) as f:
            schema = f.read()
    except OSError:
        schema = _EMBEDDED_SCHEMA
    cur.executescript(schema)
    # Migrate pre-v0.2 databases in place.
    for col, ddl in [("event_id", "TEXT"), ("agent_id", "TEXT"),
                     ("outcome", "TEXT"), ("scope", "TEXT"), ("reason", "TEXT"),
                     ("authenticated", "INTEGER"),
                     # Witnesr signals: which emitter claimed the event
                     # and whether its signature verified, persisted so
                     # crash-recovery detection applies the same
                     # alert-only vs auto-revoke gate as live ingest.
                     ("source", "TEXT"),
                     ("source_authenticated", "INTEGER"),
                     # Pre-existing rows default to detected=1: they were
                     # processed by the old code (or are history); only
                     # rows inserted from now on start undetected, so a
                     # crash between insert and detection is recoverable
                     # instead of dedupe silently swallowing the event.
                     ("detected", "INTEGER NOT NULL DEFAULT 1"),
                     ("detected_epoch", "INTEGER")]:
        _ensure_column(conn, "logs", col, ddl)
    for col, ddl in [("severity", "TEXT NOT NULL DEFAULT 'medium'"),
                     ("agent_id", "TEXT"), ("src_ip", "TEXT"),
                     # Round 9: alert dedupe can distinguish distinct
                     # incidents (e.g. revoked reason) within 60s.
                     ("dedupe_key", "TEXT")]:
        _ensure_column(conn, "alerts", col, ddl)
    # Dedupe is per-agent: a global event_id index let one agent
    # pre-poison another agent's (predictable) event_ids so the
    # victim's genuine events were silently dropped as duplicates.
    conn.execute("DROP INDEX IF EXISTS idx_logs_event_id")
    try:
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_logs_agent_event_id "
            "ON logs(COALESCE(agent_id, ''), event_id) "
            "WHERE event_id IS NOT NULL")
    except sqlite3.IntegrityError:
        pass  # pre-existing duplicate rows: dedupe degraded, not fatal
    # Covering indexes for the detection window counts: with only
    # (agent_id, ts_epoch) every count did a table lookup per row in
    # the window, so a same-agent flood was quadratic (measured
    # ~180 events/s at 2k rows in-window and falling). Each index
    # matches one rule family's filter shape so the capped count in
    # _window_max_count stops after `threshold` index entries.
    for ddl in (
            # NB scope is deliberately NOT in this index: with scope
            # after ts_epoch the index orders rows by scope, so a
            # distinct-scope count had to wade through every row of
            # the first scope before seeing a second one.
            "CREATE INDEX IF NOT EXISTS idx_logs_agent_outcome_ts "
            "ON logs(agent_id, outcome, ts_epoch, reason, "
            "authenticated)",
            "CREATE INDEX IF NOT EXISTS idx_logs_agent_outcome_scope_ts "
            "ON logs(agent_id, outcome, scope, ts_epoch, reason, "
            "authenticated)",
            "CREATE INDEX IF NOT EXISTS idx_logs_agent_event_ts "
            "ON logs(agent_id, event_type, ts_epoch)",
            "CREATE INDEX IF NOT EXISTS idx_logs_agent_auth_ts "
            "ON logs(agent_id, authenticated, ts_epoch)",
            "CREATE INDEX IF NOT EXISTS idx_logs_agent_reason_ts "
            "ON logs(agent_id, reason, ts_epoch)",
            "CREATE INDEX IF NOT EXISTS idx_logs_ip_event_ts "
            "ON logs(src_ip, event_type, ts_epoch)",
            # Long-window / cross-agent correlation (low-and-slow):
            # distinct agent-scope pairs and revoked-reason agents
            # must be enumerable without scanning the whole window.
            "CREATE INDEX IF NOT EXISTS idx_logs_outcome_agent_scope_ts "
            "ON logs(outcome, agent_id, scope, ts_epoch, authenticated)",
            "CREATE INDEX IF NOT EXISTS idx_logs_reason_agent_ts "
            "ON logs(reason, agent_id, ts_epoch)",
            # Recovery scan for crash-orphaned undetected rows must
            # stay cheap on a huge logs table.
            "CREATE INDEX IF NOT EXISTS idx_logs_undetected "
            "ON logs(id) WHERE detected != 1"):
        conn.execute(ddl)
    for old in ("idx_logs_agent_ts", "idx_logs_event_ts",
                "idx_logs_ip_ts"):
        conn.execute(f"DROP INDEX IF EXISTS {old}")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS pending_revokes ("
        "agent_id TEXT PRIMARY KEY, first_failed INTEGER NOT NULL, "
        "last_try INTEGER NOT NULL)")
    conn.commit()
    for suffix in ("", "-wal", "-shm"):
        if os.path.islink(db_file + suffix):
            continue  # never chmod through a symlink onto another file
        try:
            # alerts/logs name agents; WAL sidecars hold the same
            # recent rows and must not be world-readable either.
            os.chmod(db_file + suffix, 0o600)
        except OSError:
            pass
    return conn


# Parse syslog and simple CSV-like ISO lines. Optional RFC3164 PRI.
SYSLOG_RE = re.compile(
    r"^(?:<\d{1,3}>)?(?P<month>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:]+):\s+(?P<msg>.*)$")
# sshd logs several auth methods; counting only "password" lets a
# publickey/keyboard-interactive brute force walk straight past.
# (failed-login parsing lives in _failed_login below)

# Control chars, ANSI escapes, bidi/zero-width tricks and lone
# surrogates (JSON "\ud800") must never reach the DB, alerts file or
# the operator's terminal: surrogates crash sqlite/print outright,
# ESC is terminal injection, zero-width/bidi split one agent identity
# into several below-threshold ones.
_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u034f\u061c\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff"
    r"\ufff0-\uffff\ud800-\udfff\U000e0000-\U000e007f"
    r"\U000e0100-\U000e01ef]")
# Unicode spaces inside an identity/scope must not split it from the
# plain-space spelling (NBSP, ideographic space, ...).
_SPACE_RE = re.compile(r"[\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]")


def _sanitize(text, keep_newline=False):
    # NFC: canonically-equivalent spellings (e + combining acute vs
    # precomposed) are one identity, not two under-threshold ones.
    text = unicodedata.normalize("NFC", text)
    text = _SPACE_RE.sub(" ", text)
    if not keep_newline:
        text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return _CONTROL_RE.sub("", text)


def _norm_token(v, limit=128):
    """Normalise a rule-matched token (reason/event_type): case and
    separator variants (agent.revoked, agent-revoked, agent/revoked)
    are the same token, so they cannot slip past a guard list."""
    v = _s(v, limit)
    if not v:
        return None
    return re.sub(r"[\s\-./\\:]+", "_", v.lower()).strip("_") or None


def _norm_outcome(v):
    v = _s(v, 32)
    if not v:
        return None
    v = re.sub(r"[^a-z]+", "", v.lower())
    return {"deny": "denied", "reject": "denied",
            "rejected": "denied", "blocked": "denied"}.get(v, v) or None


def _auth_value(v):
    """Only a real true counts as authenticated. The string "false"
    (truthy in Python) stored via insert_log previously became 1."""
    if v is True or (type(v) is int and v == 1) or (
            isinstance(v, str) and v.strip().lower()
            in ("true", "yes", "1")):
        return True
    if v is False or (type(v) is int and v == 0) or (
            isinstance(v, str) and v.strip().lower()
            in ("false", "no", "0")):
        return False
    return None


def _s(v, limit=128):
    """Coerce a log field to a safe bounded string, or None.

    Overlong values get a hash suffix instead of plain truncation:
    plain truncation made distinct event_ids/agent_ids/scopes that
    share a 128-char prefix collide (dedupe poisoning, scope-probing
    undercount, revoking a truncated identity)."""
    if v is None or isinstance(v, (bool, list, dict)):
        return None
    if not isinstance(v, str):
        v = str(v)
    v = _sanitize(v).strip()
    if not v:
        return None
    if len(v) > limit:
        digest = hashlib.sha256(v.encode("utf-8", "replace")).hexdigest()
        v = v[:limit - 17] + "~" + digest[:16]
    return v


def _parse_ts(ts, clamp_future=True):
    """ISO timestamp -> epoch, or None if unparseable.

    Naive timestamps are read as UTC (not host-local time, which
    would shift events by the host's offset and could push a fresh
    burst outside the stale-event guard). Future dates clamp to now
    so they cannot poison detection windows (clamp_future=False
    returns the raw epoch for callers that must reject future-dated
    events instead of treating them as fresh)."""
    if not isinstance(ts, str) or ":" not in ts:
        # Date-only stamps (midnight) are not event times; treating
        # one as an event time misplaces the event by up to a day.
        return None
    ts = ts.strip()
    if ts[-1:] in ("Z", "z"):
        ts = ts[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(ts)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        # Round 9 (T12): keep sub-second precision. Flooring to whole
        # seconds stretched a real 300.05s span into a 300s window
        # and revoked. The logs.ts_epoch column is declared INTEGER
        # but SQLite affinity stores fractional values as REAL and
        # integral values as INTEGER, so no schema migration is
        # needed and existing rows/indexes keep working.
        epoch = dt.timestamp()
    except (OverflowError, OSError, ValueError):
        return None
    if epoch == int(epoch):
        epoch = int(epoch)
    if not clamp_future:
        return epoch
    return min(epoch, now_epoch() + 300) if epoch <= now_epoch() + 300 \
        else now_epoch()



# Known suite secret env names. Pointing one role at another role's
# secret is key confusion: audit_signing_key_env=WITNESR_PRIVATE_KEY
# would HMAC-verify audit lines with the evidence-signing key (and a
# leak of either breaks both), scopr_admin_key_env=SCOPR_JWT_SECRET
# would send the token-signing secret as an admin header, etc. Each
# role may use its own canonical name or a custom name, never another
# role's known name, and the two roles may not share one variable.
_KNOWN_SECRET_ENVS = frozenset({
    "SCOPR_JWT_SECRET", "SCOPR_ADMIN_KEY", "SCOPR_AUDIT_SIGNING_KEY",
    "WITNESR_PRIVATE_KEY", "WITNESR_KEY"})
_ROLE_OWN_ENV = {"audit_signing_key_env": "SCOPR_AUDIT_SIGNING_KEY",
                 "scopr_admin_key_env": "SCOPR_ADMIN_KEY"}


def _env_name_conflict(cfg):
    """Return an error string if the configured secret env names are
    confused (another role's known secret, or both roles sharing one
    variable), else None. Comparison is case-insensitive: env names
    are case-insensitive on some platforms, so a lower-case spelling
    of a known secret is still that secret."""
    cfg = cfg or {}
    names = {}
    for role, own in _ROLE_OWN_ENV.items():
        name = cfg.get(role, own)
        if not isinstance(name, str) or not name:
            continue  # shape errors are reported elsewhere / fail closed
        names[role] = name
        if name.upper() in _KNOWN_SECRET_ENVS and name.upper() != own:
            return (f"config: {role} must not point at {name} "
                    f"(another role's secret); use {own} or a "
                    "dedicated variable")
    vals = [n.upper() for n in names.values()]
    if len(vals) == 2 and vals[0] == vals[1]:
        return ("config: audit_signing_key_env and scopr_admin_key_env "
                "must be different variables (one secret must not "
                "serve as both audit signing key and admin key)")
    return None


def _audit_signing_key(cfg):
    """Signing key, None if the env var is unset (unsigned mode), or
    "" if it is set but empty/whitespace: an operator who set the
    variable intended signing, so empty must fail closed
    (quarantine everything), not silently accept unsigned lines."""
    if _env_name_conflict(cfg):
        return ""  # confused key name: quarantine, never verify with it
    env = (cfg or {}).get("audit_signing_key_env", "SCOPR_AUDIT_SIGNING_KEY")
    if not isinstance(env, str) or not env:
        return ""
    key = os.environ.get(env)
    if key is None:
        return None
    return key if key.strip() else ""


def _verify_audit_signature(rec, key):
    sig = rec.get("sig")
    if rec.get("sig_alg") != "hmac-sha256" or not isinstance(sig, str):
        return False
    unsigned = {k: v for k, v in rec.items() if k not in ("sig", "sig_alg")}
    try:
        canonical = json.dumps(unsigned, sort_keys=True,
                               separators=(",", ":"),
                               ensure_ascii=False).encode("utf-8")
    except (ValueError, UnicodeEncodeError, RecursionError):
        # Lone surrogates / absurd nesting in a forged line must
        # quarantine it, not crash the detector.
        return False
    expected = hmac.new(key.encode("utf-8"), canonical,
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig.strip().lower(), expected)


def _event_token(v):
    """Event type token without any scopr: prefix the emitter may
    have included ("scopr:done_claim_false" is done_claim_false)."""
    token = _norm_token(str(v).split(":", 1)[-1]
                        if str(v).strip().lower().startswith("scopr:")
                        else v) or "unknown"
    return token


# --- Witnesr evidence-integrity signals ---
# Canonical event_type tokens Witnesr (or Scopr relaying a Witnesr
# verdict) may emit, mapped to (severity, operator label). A single
# event alerts immediately: a broken evidence chain is not a
# threshold pattern. Aliases are accepted so an emitter spelling
# variant cannot slip past detection; emitters should use the
# canonical names (documented in README).
WITNESR_EVENTS = {
    "witnesr_chain_verification_failed":
        ("critical", "evidence chain verification failed"),
    "witnesr_chain_break":
        ("critical", "evidence chain break detected"),
    "witnesr_anchor_mismatch":
        ("critical", "evidence anchor mismatch"),
    "witnesr_anchor_rollback":
        ("critical", "evidence anchor rollback detected"),
    "witnesr_key_rotation_failed":
        ("high", "Witnesr key rotation failed"),
}
_WITNESR_ALIASES = {
    "witnesr_chain_verification_failure":
        "witnesr_chain_verification_failed",
    "witnesr_chain_verify_failed": "witnesr_chain_verification_failed",
    "witnesr_chain_broken": "witnesr_chain_break",
    "witnesr_anchor_rollback_detected": "witnesr_anchor_rollback",
    "witnesr_rollback_detected": "witnesr_anchor_rollback",
    "witnesr_rotation_failure": "witnesr_key_rotation_failed",
    "witnesr_rotation_failed": "witnesr_key_rotation_failed",
    "witnesr_key_rotation_failure": "witnesr_key_rotation_failed",
}
# Optional details fields copied (bounded, sanitised) into the stored
# message so alerts and crash-recovery keep the ledger coordinates.
_WITNESR_CONTEXT_FIELDS = (
    "ledger_id", "chain_id", "entry_id", "entry_seq",
    "expected_tip_hash", "observed_tip_hash", "anchor_tip_hash",
    "key_id")


def _canonical_witnesr_token(v, source_is_witnesr=False):
    """Canonical Witnesr token for an event_type, or None.

    Accepts "witnesr_chain_break", "witnesr:chain_break" and (only
    when the line declares source=witnesr) a bare "chain_break".
    A bare token without the Witnesr source is not claimed: it may
    be some other emitter's vocabulary."""
    if not isinstance(v, str):
        return None
    text = v.strip().lower()
    prefixed = text.startswith("witnesr:")
    if prefixed:
        text = text[len("witnesr:"):]
    token = _norm_token(text)
    if not token:
        return None
    if not token.startswith("witnesr_"):
        if not (prefixed or source_is_witnesr):
            return None
        token = "witnesr_" + token
    token = _WITNESR_ALIASES.get(token, token)
    return token if token in WITNESR_EVENTS else None


def _load_json_value(line):
    """(value, trailing_junk) for a JSON line, or (None, False).

    Round 9 (T10): trailing junk after a complete JSON object and
    JSON arrays wrapping a Scopr-shaped object used to drop
    silently. raw_decode lets the caller quarantine those shapes
    when they claim Scopr telemetry, while genuinely unparseable
    lines (duplicate keys, NaN constants, deep nesting) still drop.
    """
    def _no_dupes(pairs):
        # Duplicate keys: json.loads keeps the last, other consumers
        # may keep the first. Ambiguous lines are dropped, never
        # acted on under one reading while another tool sees another.
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("duplicate key")
            obj[k] = v
        return obj

    def _no_constants(name):
        raise ValueError(f"non-JSON constant {name}")

    decoder = json.JSONDecoder(object_pairs_hook=_no_dupes,
                               parse_constant=_no_constants)
    try:
        value, end = decoder.raw_decode(line)
    except (ValueError, TypeError, RecursionError):
        # Deeply nested JSON raises RecursionError, not ValueError:
        # one crafted line must not kill the detector.
        return None, False
    return value, bool(line[end:].strip())


def _load_json_rec(line):
    value, trailing = _load_json_value(line)
    if trailing:
        return None
    return value if isinstance(value, dict) else None


def _claims_scopr_shape(rec):
    """A JSON object claiming Scopr telemetry shape: both identity
    fields present (any type), or an explicit source=scopr. Generic
    JSON from other emitters (neither field) is not claimed."""
    return isinstance(rec, dict) and (
        ("event_type" in rec and "agent_id" in rec)
        or _norm_token(rec.get("source")) == "scopr")


def _line_hash(line):
    return hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()


def _quarantine_entry(line, rec, source, kind):
    """Forged/unsigned (kind=audit_signature_invalid) or structurally
    malformed Witnesr line: stored and alerted, never acted on. The
    claimed event_id is never trusted here -- a forged line must not
    poison dedupe for the genuine event -- so the raw-line hash is
    the event_id. Witnesr rows carry outcome=None so a claimed agent
    is never counted as denied/credential-guessing."""
    claimed = rec.get("agent_id")
    if source == "witnesr":
        agent_id = _s(claimed) if isinstance(claimed, str) else None
        event_id = "witnesr:" + _line_hash(line)
        outcome = None
        label = "Witnesr"
    elif kind == "malformed_event":
        # Round 9 (T10): structurally malformed Scopr claim. The
        # claimed identity may be a non-string / attacker-chosen, so
        # never coerce it into an agent, and outcome=None so the row
        # cannot count toward any denial/credential rule.
        agent_id = _s(claimed) if isinstance(claimed, str) else "unknown"
        agent_id = agent_id or "unknown"
        event_id = _line_hash(line)
        outcome = None
        label = "Scopr"
    else:
        agent_id = _s(claimed) or "unknown"
        event_id = _line_hash(line)
        outcome = "denied"
        label = "Scopr"
    if kind == "malformed_event":
        message = f"Malformed {label} event quarantined"
    else:
        message = f"Forged or unsigned {label} audit line quarantined"
    return {
        "ts_epoch": now_epoch(), "ts_iso": iso_now(),
        "event_type": f"{source}:{kind}",
        "src_ip": None, "username": None,
        "message": message,
        "raw": _sanitize(line, keep_newline=True)[:8192],
        "event_id": event_id,
        "agent_id": agent_id,
        "outcome": outcome, "scope": None,
        "reason": kind,
        "authenticated": False,
        "source": source, "source_authenticated": False,
    }


def _event_ts(rec):
    ts_epoch = _parse_ts(rec.get("timestamp"))
    if ts_epoch is None:
        # Unparseable/missing timestamp: fail closed. Treating it as
        # "now" (the old behaviour) made a replayed historic log with
        # a mangled timestamp look fresh and auto-revoke agents.
        # Epoch 0 still alerts, but the stale-event guard blocks
        # revocation.
        return 0, "1970-01-01T00:00:00+00:00"
    return ts_epoch, _s(rec.get("timestamp"), 64)


def _parse_witnesr_rec(line, rec, cfg, token):
    """Parse a Witnesr evidence-integrity event (see README for the
    wire format). Framing rules, stricter than Scopr telemetry:

    - Alert always (single event, no threshold).
    - Auto-revoke is possible only when BOTH hold: the line's HMAC
      signature verified against the configured audit signing key
      (source_authenticated; an unsigned stream is never trusted
      enough to revoke, even from a trusted log file), AND the
      signed event asserts an authenticated_agent_id identical to
      the named agent_id (the emitter authenticated that agent as
      the implicated actor; a merely named agent is a possible
      victim and is never revoked).
    - With a signing key configured, forged/unsigned lines are
      quarantined exactly like forged Scopr lines.
    """
    key = _audit_signing_key(cfg)
    source_authenticated = False
    if key is not None:
        if not key or not _verify_audit_signature(rec, key):
            return _quarantine_entry(line, rec, "witnesr",
                                     "audit_signature_invalid")
        source_authenticated = True
    # Structural validation (after signature check: fields of a
    # forged line are never interpreted). Unknown event type with
    # source=witnesr, a conflicting/non-string source, or non-string
    # identities are malformed: alert, never revoke.
    source = rec.get("source")
    agent_raw = rec.get("agent_id")
    details = rec.get("details")
    if not isinstance(details, dict):
        details = {}
    auth_raw = rec.get("authenticated_agent_id",
                       details.get("authenticated_agent_id"))
    if "authenticated_agent_id" in rec \
            and "authenticated_agent_id" in details \
            and rec["authenticated_agent_id"] \
            != details["authenticated_agent_id"]:
        auth_raw = None  # conflicting assertions: never eligible,
        # but the integrity signal itself still alerts (below)
    if token is None \
            or (source is not None
                and _norm_token(source) != "witnesr") \
            or (agent_raw is not None
                and not isinstance(agent_raw, str)) \
            or (auth_raw is not None
                and not isinstance(auth_raw, str)):
        return _quarantine_entry(line, rec, "witnesr",
                                 "malformed_event")
    agent_id = _s(agent_raw)
    authenticated_agent_id = _s(auth_raw)
    # An authenticated=false assertion anywhere (top level or
    # details, any spelling _auth_value recognises: false/0/"false"/
    # "no") contradicts the authenticated-agent assertion;
    # contradiction resolves to not-authenticated.
    subject_authenticated = bool(
        agent_id and authenticated_agent_id == agent_id
        and _auth_value(rec.get("authenticated")) is not False
        and _auth_value(details.get("authenticated")) is not False)
    ts_epoch, ts_iso = _event_ts(rec)
    raw_ts = _parse_ts(rec.get("timestamp"), clamp_future=False)
    if raw_ts is not None and raw_ts > now_epoch() + 300:
        # Future-dated beyond clock skew: alert, never revoke. The
        # generic future-clamp would make a pre-signed future event
        # (or a badly skewed emitter clock) look fresh right now.
        ts_epoch = 0
    message = _s(rec.get("description", ""), 2000) or ""
    context = []
    for field in _WITNESR_CONTEXT_FIELDS:
        value = details.get(field, rec.get(field))
        if isinstance(value, (str, int)) \
                and not isinstance(value, bool):
            bounded = _s(value, 64)
            if bounded:
                context.append(f"{field}={bounded}")
    if context:
        message = (message + " [" + " ".join(context) + "]").strip()
    claimed_id = _s(rec.get("event_id"))
    if source_authenticated and claimed_id:
        # Namespaced by source AND event type so a Scopr event_id
        # cannot dedupe-poison a Witnesr event (or vice versa), and
        # an emitter reusing one id across Witnesr types (e.g. the
        # entry seq for both a chain break and an anchor rollback)
        # cannot suppress the second, distinct signal.
        event_id = f"witnesr:{token}:" + claimed_id
    else:
        # Unauthenticated lines do not get to claim an event_id: an
        # attacker pre-playing the genuine event's id must not make
        # the later signed event dedupe away. Exact replays of the
        # same unauthenticated line still dedupe on the hash.
        event_id = "witnesr:" + _line_hash(line)
    return {
        "ts_epoch": ts_epoch, "ts_iso": ts_iso,
        "event_type": "witnesr:" + token,
        "src_ip": None, "username": None,
        "message": message[:2000],
        "raw": _sanitize(line, keep_newline=True)[:8192],
        "event_id": event_id,
        "agent_id": agent_id,
        "authenticated_agent_id": authenticated_agent_id,
        "outcome": None, "scope": None,
        "reason": token,
        "authenticated": subject_authenticated,
        "source": "witnesr",
        "source_authenticated": source_authenticated,
    }


def _parse_scopr_rec(line, rec, cfg):
    if not isinstance(rec.get("event_type"), str) \
            or not isinstance(rec.get("agent_id"), str) \
            or not rec["event_type"].strip() \
            or not rec["agent_id"].strip():
        # Round 9 (T10): non-string / null / empty identity fields on
        # a Scopr-shaped object quarantine (alert, never act) instead
        # of silently dropping -- a forged-line flood or emitter
        # schema drift in this shape must be visible. Generic JSON
        # that does not claim Scopr shape still drops.
        if _claims_scopr_shape(rec):
            return _quarantine_entry(line, rec, "scopr",
                                     "malformed_event")
        return None
    key = _audit_signing_key(cfg)
    source_authenticated = False
    if key is not None:
        if not key or not _verify_audit_signature(rec, key):
            return _quarantine_entry(line, rec, "scopr",
                                     "audit_signature_invalid")
        source_authenticated = True
    ts_epoch, ts_iso = _event_ts(rec)
    details = rec.get("details")
    if not isinstance(details, dict):
        details = {}
    # Normalise case/whitespace on the fields rules match on: an
    # "AGENT_REVOKED" / " Denied " variant must not slip past the
    # unauthenticated-reason guard into the auto-revoke path, and
    # " victim " must not split one agent under the threshold.
    # "agent-revoked" / "agent revoked" / "agent.revoked" are the
    # same reason.
    reason = _norm_token(details.get("reason"))
    claimed_id = _s(rec.get("event_id"))
    if claimed_id and claimed_id.lower().startswith("witnesr:"):
        # The witnesr: event_id namespace is reserved: a Scopr line
        # claiming "witnesr:<id>" for an agent must not dedupe-poison
        # that agent's genuine signed Witnesr event.
        claimed_id = "scopr:" + claimed_id
    return {
        "ts_epoch": ts_epoch, "ts_iso": ts_iso,
        "event_type": "scopr:" + _event_token(rec["event_type"]),
        "src_ip": None, "username": None,
        "message": _s(rec.get("description", ""), 2000) or "",
        "raw": _sanitize(line, keep_newline=True)[:8192],
        "event_id": claimed_id or _line_hash(line),
        "agent_id": _s(rec.get("agent_id")),
        "outcome": _norm_outcome(rec.get("outcome")),
        "scope": _s(rec.get("scope")),
        "reason": reason,
        # Was the caller authenticated as this agent? Only a real JSON
        # true counts: "false"/0/missing on a proof-failure reason
        # (pop_*, obsolete/revoked token) is an unauthenticated caller
        # naming a victim, never grounds to auto-revoke them.
        "authenticated": (True if details.get("authenticated") is True
                          else False if ("authenticated" in details
                                         or _is_unauthenticated_reason(
                                             reason))
                          else None),
        "source": "scopr",
        "source_authenticated": source_authenticated,
    }


def _parse_json_line(line, cfg=None):
    value, trailing = _load_json_value(line)
    if value is None:
        return None
    if isinstance(value, list):
        # Round 9 (T10): a JSON array wrapping a Scopr-shaped object
        # is malformed telemetry, not silence.
        for item in value:
            if _claims_scopr_shape(item):
                return _quarantine_entry(line, item, "scopr",
                                         "malformed_event")
        return None
    rec = value if isinstance(value, dict) else None
    if rec is None:
        return None
    if trailing:
        # Complete JSON object + trailing junk: ambiguous line,
        # quarantine when it claims Scopr/Witnesr shape.
        if _norm_token(rec.get("source")) == "witnesr" \
                or _canonical_witnesr_token(
                    rec.get("event_type"),
                    _norm_token(rec.get("source")) == "witnesr"):
            return _quarantine_entry(line, rec, "witnesr",
                                     "malformed_event")
        if _claims_scopr_shape(rec):
            return _quarantine_entry(line, rec, "scopr",
                                     "malformed_event")
        return None
    source_is_witnesr = _norm_token(rec.get("source")) == "witnesr"
    token = _canonical_witnesr_token(rec.get("event_type"),
                                     source_is_witnesr)
    if source_is_witnesr or token is not None:
        return _parse_witnesr_rec(line, rec, cfg, token)
    return _parse_scopr_rec(line, rec, cfg)


def parse_scopr_line(line, cfg=None):
    """Parse a Scopr structured JSON audit line (v0.3.0 telemetry).
    Witnesr evidence-integrity events in the same stream are
    dispatched to the Witnesr parser (see parse_witnesr_line).

    Signed audit stream (Suite v4): when a signing key is configured
    (env named by cfg audit_signing_key_env, default
    SCOPR_AUDIT_SIGNING_KEY), forged or unsigned lines are quarantined
    as scopr:audit_signature_invalid -- they alert but can never
    trigger detection rules or auto-revocation. No key configured =
    unsigned Scopr stream accepted (backward compatible, log file
    must be trusted); unsigned Witnesr events still alert but can
    never auto-revoke.
    """
    return _parse_json_line(line, cfg)


def parse_witnesr_line(line, cfg=None):
    """Parse one Witnesr evidence-integrity JSON line, or None if the
    line is not a Witnesr event. See README for the wire format and
    the alert-only vs auto-revoke gate."""
    entry = _parse_json_line(line, cfg)
    if entry is not None and entry.get("source") == "witnesr":
        return entry
    return None

_MONTHS = {name: i + 1 for i, name in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun",
     "jul", "aug", "sep", "oct", "nov", "dec"))}

# ISO-8601 syslog (rsyslog/syslog-ng default on many distros):
# 2027-01-01T05:00:00+00:00 host sshd[123]: Failed password ...
_ISO_SYSLOG_RE = re.compile(
    r"^(?:<\d{1,3}>)?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|z|[+-]\d{2}:?\d{2})?)\s+\S+\s+"
    r"(?P<proc>[^:\s]+(?:\[[^\]]*\])?):\s+(?P<msg>.*)$")
# RFC 5424: <13>1 2027-01-01T05:00:00Z host sshd 123 - - Failed ...
_RFC5424_RE = re.compile(
    r"^<\d{1,3}>\d+\s+(?P<ts>\S+)\s+\S+\s+(?P<proc>\S+)\s+\S+\s+\S+\s+"
    r"(?:-|\[(?:[^\]\\]|\\.)*\](?:\[(?:[^\]\\]|\\.)*\])*)\s+(?P<msg>.*)$")
_FAILED_HEAD_RE = re.compile(
    r"^Failed\s+(?:password|publickey|keyboard-interactive(?:/pam)?|"
    r"gssapi-with-mic|hostbased|none)\s+for(?:\s+invalid\s+user)?\s+"
    r"(?P<user>\S+)\s+from\s+")
_FROM_PORT_RE = re.compile(
    r"\sfrom\s+(?P<ip>[0-9A-Fa-f:.]+(?:%[\w.-]+)?)\s+port\s+\d+(?:\s|$)")


def _failed_login(msg):
    """(username, canonical_ip) for an sshd failure message, or None.

    The address is taken from the LAST "from <ip> port <n>" in the
    message: a client-supplied username containing "from 9.9.9.9"
    must not frame that address when the real peer follows it."""
    head = _FAILED_HEAD_RE.match(msg)
    if not head:
        return None
    candidates = list(_FROM_PORT_RE.finditer(msg))
    if candidates:
        ip_text = candidates[-1].group("ip")
    else:
        # Port-less variant: only trust it when "from" occurs once,
        # so the username cannot smuggle a second address.
        rest = msg[head.end():]
        if " from " in rest:
            return None
        ip_text = rest.split()[0] if rest.split() else ""
    try:
        ip = ipaddress.ip_address(ip_text.split("%")[0])
    except ValueError:
        return None  # 999.1.1.1, 01.2.3.4, 1.2.3.4. : not real
    # Canonical form: ::ffff:1.2.3.4, FE80::1 and 0:0:...:1 must
    # count as the same source as 1.2.3.4 / fe80::1 / ::1.
    return head.group("user"), str(getattr(ip, "ipv4_mapped", None) or ip)


def _syslog_entry(ts_epoch, ts_iso, proc, msg, raw, fingerprint):
    # Only sshd itself can report an SSH failed login: any other
    # daemon (or an unprivileged "logger -t sshd-evil") emitting the
    # same text must not frame an IP. sshd-session is the modern
    # OpenSSH name; the match is exact, not a prefix.
    proc_name = re.split(r"[\[\s]", proc, 1)[0]
    failed = _failed_login(msg) if proc_name in ("sshd", "sshd-session") \
        else None
    if failed:
        user, src_ip = failed
        return {"ts_epoch": ts_epoch, "ts_iso": ts_iso,
                "event_type": "failed_login", "src_ip": src_ip,
                "username": _s(user),
                "message": _sanitize(msg)[:2000], "raw": raw,
                "event_id": fingerprint}
    return {"ts_epoch": ts_epoch, "ts_iso": ts_iso, "event_type": "info",
            "src_ip": None, "username": None,
            "message": _sanitize(msg)[:2000], "raw": raw,
            "event_id": fingerprint}


def parse_line(line, cfg=None):
    if not isinstance(line, str) or len(line) > 2097152:
        return None  # direct callers get the same bound as the file path
    # A BOM (start of file, or concatenated logs) must not make a
    # JSON/syslog line unparseable and silently dropped.
    line = line.strip().lstrip("\ufeff").strip()
    if line.startswith(("{", "[")):
        parsed = parse_scopr_line(line, cfg)
        if parsed:
            return parsed
    else:
        # Timestamp-prefixed JSON (some shippers): "2027-...Z {json}".
        # Only a bare timestamp prefix is trusted this way; an app
        # daemon's "host app: {json}" must not mint agent events.
        prefix, sep, rest = line.partition(" {")
        if sep and _parse_ts(prefix) is not None:
            parsed = parse_scopr_line("{" + rest, cfg)
            if parsed:
                return parsed
    # Fingerprint the full line for dedupe so raw/message can be
    # truncated for storage without merging distinct long lines.
    fingerprint = hashlib.sha256(
        line.encode("utf-8", "replace")).hexdigest()
    raw = _sanitize(line, keep_newline=True)[:8192]
    # try ISO log style: "2025-09-11T16:51:00Z,INFO,Message"
    if line and "," in line and line[0].isdigit():
        parts = line.split(",", 2)
        if len(parts) >= 3:
            ts_epoch = _parse_ts(parts[0])
            if ts_epoch is not None:
                return {"ts_epoch": ts_epoch, "ts_iso": _s(parts[0], 64),
                        "event_type": "info", "src_ip": None,
                        "username": None, "event_id": fingerprint,
                        "message": _sanitize(parts[2])[:2000], "raw": raw}
    # ISO-8601 and RFC 5424 syslog: previously dropped entirely, so
    # an SSH brute force on a host logging either format was invisible.
    for regex in (_RFC5424_RE, _ISO_SYSLOG_RE):
        m = regex.match(line)
        if m:
            ts_epoch = _parse_ts(m.group("ts"))
            if ts_epoch is None:
                return None
            return _syslog_entry(ts_epoch, _s(m.group("ts"), 64),
                                 m.group("proc"), m.group("msg"),
                                 raw, fingerprint)
    m = SYSLOG_RE.match(line)
    if m:
        msg = m.group("msg")
        # Build a timestamp with current year. Month names are mapped
        # directly: strptime %b is locale-dependent and drops lines
        # on non-English hosts.
        month = _MONTHS.get(m.group("month").lower())
        if month is None:
            return None
        day = int(m.group("day"))
        hour, minute, second = (int(x) for x in m.group("time").split(":"))
        second = min(second, 59)  # leap second is a real event
        year = datetime.now(timezone.utc).year
        ts_dt = None
        for yr in (year, year - 1):
            try:
                ts_dt = datetime(yr, month, day, hour, minute, second,
                                 tzinfo=timezone.utc)
                break
            except ValueError:
                continue  # e.g. Feb 29 read in a non-leap year
        if ts_dt is None:
            # Invalid date (Foo 99, Feb 30): drop the line. The old
            # fallback stamped it "now", turning malformed/forged
            # lines into fresh events inside detection windows.
            return None
        if ts_dt.timestamp() > now_epoch() + 86400:
            # Year-boundary line (e.g. Dec 31 read on Jan 1): it
            # belongs to last year, not ~a year in the future.
            try:
                ts_dt = ts_dt.replace(year=ts_dt.year - 1)
            except ValueError:
                pass
        ts_epoch = int(ts_dt.timestamp())
        if ts_epoch > now_epoch() + 300:
            ts_epoch = now_epoch()
        ts_iso = ts_dt.astimezone(timezone.utc).isoformat()
        return _syslog_entry(ts_epoch, ts_iso, m.group("proc"), msg,
                             raw, fingerprint)
    # fallback, unknown line
    return None


def _stored_event_type(v):
    v = (_s(v) or "").lower()
    if v.startswith("scopr:"):
        return "scopr:" + _event_token(v[6:])
    if v.startswith("witnesr:"):
        token = _canonical_witnesr_token(v, source_is_witnesr=True)
        return "witnesr:" + (token or _norm_token(v[8:]) or "unknown")
    token = _canonical_witnesr_token(v)
    if token:
        return "witnesr:" + token
    return v or None


def insert_log(conn, entry):
    """Insert an event; returns row id, or None if already ingested.

    Idempotency: Scopr events dedupe on their event_id; other lines dedupe
    on a SHA-256 fingerprint of the raw line, so re-running over the same
    log never double-counts.
    """
    raw = entry.get("raw") or ""
    event_id = _s(entry.get("event_id")) or hashlib.sha256(
        raw.encode("utf-8", "replace")).hexdigest()
    try:
        # Round 9 (T12): preserve fractional seconds (see _parse_ts);
        # integral values stay ints so existing rows are unchanged.
        ts_epoch = float(entry["ts_epoch"]) \
            if not isinstance(entry["ts_epoch"], bool) else 0
    except (TypeError, ValueError, OverflowError, KeyError):
        ts_epoch = 0
    if ts_epoch != ts_epoch or ts_epoch in (float("inf"),
                                             float("-inf")):
        ts_epoch = 0
    # Clamp into sqlite's range: an absurd epoch must not crash insert.
    ts_epoch = max(0, min(ts_epoch, 4102444800))  # 1970..2100
    if ts_epoch == int(ts_epoch):
        ts_epoch = int(ts_epoch)
    cur = conn.cursor()
    cur.execute(
        "INSERT OR IGNORE INTO logs (ts_epoch, ts_iso, event_type, src_ip,"
        " username, message, raw, event_id, agent_id, outcome, scope, reason,"
        " authenticated, source, source_authenticated, detected)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
        (ts_epoch, _s(entry.get("ts_iso"), 64) or iso_now(),
         _stored_event_type(entry.get("event_type")),
         _s(entry.get("src_ip"), 64),
         _s(entry.get("username")),
         _sanitize(str(entry.get("message") or "")[:16384])[:2000],
         _sanitize(str(raw)[:65536], keep_newline=True)[:8192], event_id,
         _s(entry.get("agent_id")),
         _norm_outcome(entry.get("outcome")),
         _s(entry.get("scope")),
         _norm_token(entry.get("reason")),
         None if _auth_value(entry.get("authenticated")) is None
         else int(_auth_value(entry.get("authenticated"))),
         _norm_token(entry.get("source")),
         None if _auth_value(entry.get("source_authenticated")) is None
         else int(_auth_value(entry.get("source_authenticated")))))
    conn.commit()
    return cur.lastrowid if cur.rowcount else None


def _window_max_count(conn, where, params, ts, window, threshold,
                      distinct_col=None):
    """Largest number of matching rows in any `window`-second span
    that contains ts (or distinct values of distinct_col), capped
    at `threshold`.

    Counting only backwards from the newest-inserted event (the old
    behaviour) was evadable by delivering a burst out of order:
    reverse-chronological lines each saw only themselves. Fast path
    first: the backward/forward counts settle in-order bursts.

    Every count is capped at `threshold` (callers only compare
    against it; alert text may understate a flood's exact size,
    never the fact it crossed). Exact counts over a flood window
    made each new event rescan the whole window -- quadratic CPU
    exactly when an agent is flooding (measured ~180 events/s and
    falling at 2k same-agent rows in-window; a same-scope flood
    was worse via the distinct count)."""
    cap = max(1, threshold)
    def _count(lo, hi):
        if distinct_col:
            # Enumerate distinct values one index jump at a time
            # (idx_logs_agent_outcome_scope_ts): COUNT(DISTINCT)
            # and DISTINCT..LIMIT both consume the whole window in
            # SQLite, and streaming rows wades through every row
            # sharing the first value. Each step asks for the next
            # value above the last, so cost is O(distinct values
            # found), capped at `threshold`.
            # Start from >= '' rather than IS NOT NULL: the latter
            # makes SQLite sort the whole window with a temp
            # b-tree instead of jumping through the scope index.
            # (distinct_col is scope: stored values are non-empty
            # text or NULL, and NULLs never counted as distinct.)
            found, last, op = 0, "", ">="
            while found < cap:
                q = (f"SELECT {distinct_col} FROM logs WHERE {where}"
                     " AND ts_epoch >= ? AND ts_epoch <= ?"
                     f" AND {distinct_col} {op} ?"
                     f" ORDER BY {distinct_col} LIMIT 1")
                args = params + (lo, hi, last)
                row = conn.execute(q, args).fetchone()
                if row is None:
                    break
                last, op = row[0], ">"
                found += 1
            return found
        q = (f"SELECT COUNT(*) FROM (SELECT 1 FROM logs WHERE {where}"
             " AND ts_epoch >= ? AND ts_epoch <= ? LIMIT ?)")
        return conn.execute(q, params + (lo, hi, cap)).fetchone()[0]
    best = max(_count(ts - window, ts), _count(ts, ts + window))
    if best >= threshold:
        return best
    # If even the whole double-window cannot reach threshold, no
    # sub-window can: skip the two-pointer scan entirely. This is
    # the same-scope flood case (distinct=1 forever), where the
    # scan otherwise fetched the entire window per event.
    if _count(ts - window, ts + window) < threshold:
        return best
    cols = "ts_epoch" + (f", {distinct_col}" if distinct_col else "")
    rows = conn.execute(
        f"SELECT {cols} FROM logs WHERE {where}"
        " AND ts_epoch >= ? AND ts_epoch <= ? ORDER BY ts_epoch"
        " LIMIT 20001",
        params + (ts - window, ts + window)).fetchall()
    if len(rows) > 20000:
        # Bounded fallback under an extreme flood: anchored count
        # only. Approximate, but the flood itself is the anomaly
        # and the backward/forward counts above already ran.
        return max(best, _count(ts - window // 2,
                                ts + window - window // 2))
    left = 0
    seen = {}
    for right, row in enumerate(rows):
        if distinct_col:
            seen[row[1]] = seen.get(row[1], 0) + 1
        while row[0] - rows[left][0] > window:
            if distinct_col:
                seen[rows[left][1]] -= 1
                if not seen[rows[left][1]]:
                    del seen[rows[left][1]]
            left += 1
        best = max(best, len(seen) if distinct_col else right - left + 1)
        if best >= threshold:
            break
    return best


def raise_alert(conn, alert_type, details, alerts_file=None,
                severity="medium", agent_id=None, src_ip=None,
                alerts_json_file=None, dedupe_seconds=60,
                dedupe_key=None):
    ts_epoch = now_epoch()
    ts_iso = iso_now()
    # Sanitise everything that reaches the terminal / alert files /
    # DB: no ANSI escapes, control chars, surrogates or forged
    # extra "[ALERT...]" lines via embedded newlines.
    alert_type = _s(alert_type) or "alert"
    severity = _s(severity, 32) or "medium"
    agent_id = _s(agent_id)
    src_ip = _s(src_ip, 64)
    # Round 9 (T16): optional dedupe discriminator (e.g. revoked
    # reason) so a second distinct incident inside the dedupe
    # window still alerts; same-incident repeats still dedupe.
    dedupe_key = _s(dedupe_key, 64)
    details = _sanitize(str(details)[:16384])[:2000]
    cur = conn.cursor()
    # Dedupe: same alert type for same agent/IP within 60s fires once,
    # so a burst (or replayed log) cannot spam alerts / revoke calls.
    # Applies to global alerts (agent/IP both None) too, so forged-line
    # floods cannot mint an alert per line. BEGIN IMMEDIATE makes
    # check+insert atomic across concurrent Tripwr processes, which
    # otherwise both pass the check and double-alert/double-revoke.
    began = False
    try:
        cur.execute("BEGIN IMMEDIATE")
        began = True
    except sqlite3.OperationalError:
        pass  # already inside a transaction
    try:
        recent = cur.execute(
            "SELECT COUNT(*) FROM alerts WHERE alert_type = ?"
            " AND COALESCE(agent_id,'') = COALESCE(?,'')"
            " AND COALESCE(src_ip,'') = COALESCE(?,'')"
            " AND COALESCE(dedupe_key,'') = COALESCE(?,'')"
            " AND ts_epoch >= ? AND ts_epoch <= ?",
            # Upper bound too: a future-dated alert row (clock jump, DB
            # poisoning) otherwise suppresses this alert until that date.
            # Long-window rules pass a longer dedupe so a day-long pattern
            # does not re-alert every minute; default stays 60s.
            (alert_type, agent_id, src_ip, dedupe_key,
             ts_epoch - max(0, dedupe_seconds),
             ts_epoch + 300)).fetchone()[0]
    except sqlite3.OperationalError:
        # Pre-round-9 alerts table without dedupe_key (init_db
        # migrates, but a direct conn may not have run it): fall
        # back to the old dedupe shape rather than losing the alert.
        recent = cur.execute(
            "SELECT COUNT(*) FROM alerts WHERE alert_type = ?"
            " AND COALESCE(agent_id,'') = COALESCE(?,'')"
            " AND COALESCE(src_ip,'') = COALESCE(?,'')"
            " AND ts_epoch >= ? AND ts_epoch <= ?",
            (alert_type, agent_id, src_ip,
             ts_epoch - max(0, dedupe_seconds),
             ts_epoch + 300)).fetchone()[0]
        dedupe_key = None
    if recent:
        if began:
            conn.rollback()
        return False
    if dedupe_key is not None:
        cur.execute(
            "INSERT INTO alerts (ts_epoch, ts_iso, alert_type, details,"
            " severity, agent_id, src_ip, dedupe_key)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (ts_epoch, ts_iso, alert_type, details, severity, agent_id,
             src_ip, dedupe_key))
    else:
        cur.execute(
            "INSERT INTO alerts (ts_epoch, ts_iso, alert_type, details, severity,"
            " agent_id, src_ip) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (ts_epoch, ts_iso, alert_type, details, severity, agent_id, src_ip))
    conn.commit()
    text = f"[ALERT:{severity}] {ts_iso} {alert_type}: {details}"
    try:
        print(text, flush=True)
    except (OSError, UnicodeEncodeError):
        # Broken pipe / full disk / ASCII stdout must not abort the
        # alert (or the auto-revoke that follows it in fire()).
        pass
    # A broken alerts path (missing dir, full disk, permissions) must
    # not kill detection: the alert is already in the DB.
    for path, payload in (
            (alerts_file, text + "\n"),
            (alerts_json_file, json.dumps(
                {"timestamp": ts_iso, "alert_type": alert_type,
                 "severity": severity, "agent_id": agent_id,
                 "src_ip": src_ip, "details": details}) + "\n")):
        if path:
            try:
                # O_NONBLOCK: a FIFO alerts path with no reader must
                # fail fast, not hang the detector forever. 0o600:
                # alerts name agents/IPs, not world-readable.
                fd = os.open(path, os.O_WRONLY | os.O_CREAT
                             | os.O_APPEND | os.O_NONBLOCK, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8",
                               errors="replace") as f:
                    f.write(payload)
            except OSError as e:
                print(f"Tripwr: cannot write alerts file {path}: {e}",
                      file=sys.stderr)
    return True

def _cfg_int(cfg, key, default):
    """Thresholds/windows from a direct dict cfg get the same
    validation load_config applies to the YAML file."""
    v = (cfg or {}).get(key, default)
    if isinstance(v, bool) or not isinstance(v, int) or not (0 < v <= 1000000):
        return default
    return v


def detect_failed_login_threshold(conn, entry, threshold, window_seconds,
                                  alerts_file=None, alerts_json_file=None):
    if entry["event_type"] != "failed_login" or not entry.get("src_ip"):
        return
    if isinstance(threshold, bool) or not isinstance(threshold, int) \
            or threshold < 1:
        threshold = 5
    if isinstance(window_seconds, bool) \
            or not isinstance(window_seconds, int) or window_seconds < 1:
        window_seconds = 60
    try:
        ip = ipaddress.ip_address(str(entry["src_ip"]).split("%")[0])
        entry = dict(entry, src_ip=str(
            getattr(ip, "ipv4_mapped", None) or ip))
    except ValueError:
        return
    count = _window_max_count(
        conn, "event_type = ? AND src_ip = ?",
        ("failed_login", entry["src_ip"]), entry["ts_epoch"],
        window_seconds, threshold)
    # >= (not ==): poisoned/out-of-order timestamps must not jump the
    # count past the threshold and suppress the alert forever.
    # raise_alert dedupes repeats for 60s.
    if count >= threshold:
        details = (f"{count} failed logins from {entry['src_ip']} "
                   f"in the last {window_seconds} seconds")
        raise_alert(conn, "multiple_failed_logins", details,
                    alerts_file=alerts_file, severity="high",
                    src_ip=entry["src_ip"],
                    alerts_json_file=alerts_json_file)


REVOKED_REASONS = {"agent_revoked", "token_version_obsolete",
                   "token_revoked"}
# Proof-failure reasons: caller held at most a stolen/old token, not
# the agent secret or PoP key. Alert only, never auto-revoke.
UNAUTHENTICATED_REASONS = REVOKED_REASONS | {
    "invalid_agent_secret", "pop_missing", "pop_invalid", "pop_stale",
    "pop_replay", "pop_binding_mismatch", "invalid_token",
    "token_expired"}

# An exact-match list is brittle: a new Scopr proof-failure reason
# (pop_expired, unknown_agent, secret_mismatch, ...) with no
# authenticated flag used to count toward the victim's denial burst
# and auto-revoke them. Pattern-match the family instead; a legit
# authenticated reason caught by a pattern only loses auto-revoke
# (alerts still fire), which is the safe direction.
_UNAUTH_SUBSTRINGS = (
    "secret", "password", "credential", "signature", "unknown_agent",
    "agent_not_found", "not_found", "token_revoked", "token_expired",
    "token_obsolete", "token_invalid", "invalid_token",
    "authentication", "auth_failed", "unauthenticated")


def _is_unauthenticated_reason(reason):
    if not reason:
        return False
    return (reason in UNAUTHENTICATED_REASONS
            or reason.startswith("pop_")
            or any(part in reason for part in _UNAUTH_SUBSTRINGS))


# SQL twin of the pattern above, for rows already in the DB.
_UNAUTH_SQL = (
    r"COALESCE(reason, '') NOT LIKE 'pop\_%' ESCAPE '\'"
    + "".join(f" AND COALESCE(reason, '') NOT LIKE '%{part}%'"
              for part in _UNAUTH_SUBSTRINGS))


# --- Closed loop: Tripwr -> Scopr automatic revocation ---
_auto_revoked_agents = set()
_recent_revokes = {}
_pending_revokes = {}  # agent -> first failed-revoke epoch
_pending_revoke_last_try = {}  # agent -> last retry epoch (throttle)
_PENDING_REVOKE_TTL = 600      # give up 10 min after first failure
_PENDING_REVOKE_MAX = 1024     # rotating agent_ids cannot grow this
_PENDING_REVOKE_INTERVAL = 30  # min seconds between retries per agent
_revoke_inflight = set()
_revoke_lock = threading.Lock()
# Round 9 (T6): a slow Scopr must not stall ingest for long. One
# revoke call times out at 2s (was 5s) and a retry batch stops
# starting new attempts after ~5s; unattempted agents stay pending.
# Residual: the call is still synchronous, so one detection can
# block for the timeout (plus a bounded retry batch on ingest).
_REVOKE_TIMEOUT = 2
_REVOKE_BATCH_BUDGET = 5
# Clock-step guard (T13), mirroring raise_alert's +300s bound:
# timestamps further than this in the future are clamped/pruned.
_CLOCK_SKEW = 300

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects with the admin key attached."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_no_redirect(req, timeout=_REVOKE_TIMEOUT):
    return urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout)


def _valid_base_url(base):
    """Scopr base URL must be plain http(s)://host[:port][/path]:
    no userinfo (http://127.0.0.1@evil/ sends the admin key to
    evil), no query/fragment smuggling."""
    if not isinstance(base, str) or not base.strip():
        return False
    base = base.strip()
    if any(c.isspace() or ord(c) < 0x20 or c == "\\" for c in base):
        return False  # whitespace/control/backslash host smuggling
    try:
        u = urllib.parse.urlparse(base)
        port = u.port  # raises on :abc / :99999
    except ValueError:
        return False
    return (u.scheme in ("http", "https") and bool(u.hostname)
            and (port is None or 1 <= port <= 65535)
            and not u.username and not u.password
            and not u.query and not u.fragment)


def revoke_agent_via_scopr(agent_id, cfg):
    """POST to Scopr's admin revoke endpoint. Returns True on success.

    Disabled unless cfg auto_revoke_enabled is true. Admin key is read from
    the environment variable named by cfg scopr_admin_key_env
    (default SCOPR_ADMIN_KEY) and is never logged.
    """
    # Only a real boolean True enables revocation: a quoted "false"
    # string is truthy and must never switch this on.
    if cfg.get("auto_revoke_enabled") is not True:
        return False
    base = cfg.get("scopr_base_url", "http://127.0.0.1:8000")
    if not _valid_base_url(base):
        return False  # never send the admin key to a mangled URL
    base = base.rstrip("/")
    if _env_name_conflict(cfg):
        return False  # never send another role's secret as admin key
    key_env = cfg.get("scopr_admin_key_env", "SCOPR_ADMIN_KEY")
    if not isinstance(key_env, str) or not key_env:
        return False
    admin_key = os.environ.get(key_env, "")
    if not admin_key.strip() or any(
            c in admin_key for c in "\r\n") or not _s(agent_id):
        return False  # no key, header injection, or no agent to revoke
    # quote() leaves "." unescaped: agent ".." would become the path
    # /agents/../revoke and could be normalised to a different route.
    agent_path = urllib.parse.quote(str(agent_id), safe="").replace(
        ".", "%2E")
    req = urllib.request.Request(
        f"{base}/agents/{agent_path}/revoke",
        data=b"", method="POST",
        headers={"X-Admin-Key": admin_key})
    try:
        with _open_no_redirect(req, timeout=_REVOKE_TIMEOUT) as resp:
            if not (200 <= resp.status < 300):
                return False
            body = resp.read(65537)
    except Exception:
        return False
    # Round 9 (T5): a 2xx status alone is not proof of revocation --
    # a proxy/captive portal/wrong route can return 200 with a body
    # saying NOT revoked, and trusting it cleared the pending revoke
    # and alerted a false 'agent_auto_revoked'. Real Scopr returns
    # {"status": "success", "agent_id": <id>, "message": ...}.
    # Require positive confirmation in a JSON object body:
    # status in {success, revoked, ok} or revoked is True, with no
    # contradictory field and a matching agent_id when present.
    # Empty / non-JSON / oversized bodies fail closed: the revoke
    # stays pending and retries instead of claiming success.
    if not isinstance(body, (bytes, str)) or len(body) > 65536:
        return False
    try:
        rec = json.loads(body)
    except (ValueError, TypeError, RecursionError):
        return False
    if not isinstance(rec, dict):
        return False
    if "agent_id" in rec and rec["agent_id"] != str(agent_id):
        return False
    if "revoked" in rec and rec["revoked"] is not True:
        return False
    status = rec.get("status")
    if status is not None and status not in ("success", "revoked", "ok"):
        return False
    return status in ("success", "revoked", "ok") \
        or rec.get("revoked") is True



def _pending_db(conn, sql, params=()):
    """Best-effort durable pending-revoke store. The in-memory dict
    alone lost every queued revoke on restart -- exactly when a
    Scopr outage + Tripwr restart coincide. DB errors here must
    never break detection, hence swallow-and-continue."""
    if conn is None:
        return None
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur
    except sqlite3.Error:
        try:
            conn.rollback()
        except sqlite3.Error:
            pass
        return None


def _prune_recent_revokes(now=None):
    """Drop expired recent-revoke entries and future-dated ones
    (T13): after a clock step backwards an entry stamped an hour
    ahead made the agent revoke-immune until wall clock caught up.
    Entries within +300s skew are kept. Caller holds _revoke_lock
    (or accepts the small race)."""
    now = now_epoch() if now is None else now
    for a in [a for a, t in _recent_revokes.items()
              if t <= now - 60 or t > now + _CLOCK_SKEW]:
        del _recent_revokes[a]


def _clamp_pending_times(conn=None, now=None):
    """Clamp future-dated pending-revoke times (T13): a first_failed
    stamped ahead of a backwards clock step never expired, and a
    future last_try suppressed retries. Clamp first_failed to now
    (TTL runs from the clamp) and last_try to retry-due. Caller
    holds _revoke_lock."""
    now = now_epoch() if now is None else now
    for agent, first_failed in list(_pending_revokes.items()):
        changed = False
        if first_failed > now + _CLOCK_SKEW:
            _pending_revokes[agent] = now
            changed = True
        last_try = _pending_revoke_last_try.get(agent)
        if isinstance(last_try, (int, float)) \
                and last_try > now + _CLOCK_SKEW:
            _pending_revoke_last_try[agent] = \
                now - _PENDING_REVOKE_INTERVAL
            changed = True
        if changed and conn is not None:
            _pending_db(conn,
                        "UPDATE pending_revokes SET first_failed = ?,"
                        " last_try = ? WHERE agent_id = ?",
                        (_pending_revokes[agent],
                         _pending_revoke_last_try.get(agent, now),
                         agent))


def _load_pending_revokes(conn):
    """Merge durable pending revokes into memory (restart recovery).
    Caller holds _revoke_lock. Expired rows are dropped, not revived:
    a revoke queued before a long shutdown must not fire days later
    against a possibly-reactivated agent."""
    if conn is None:
        return
    try:
        # Oldest first (T4): at the cap the newest rows are refused,
        # never the oldest legitimate pending revoke.
        rows = conn.execute(
            "SELECT agent_id, first_failed, last_try FROM pending_revokes"
            " ORDER BY first_failed ASC, agent_id ASC"
        ).fetchall()
    except sqlite3.Error:
        return
    now = now_epoch()
    for agent, first_failed, last_try in rows:
        agent = _s(agent)
        if not agent or not isinstance(first_failed, int):
            continue
        if first_failed <= now - _PENDING_REVOKE_TTL:
            _pending_db(conn, "DELETE FROM pending_revokes "
                              "WHERE agent_id = ?", (agent,))
            continue
        # T13: future-dated rows (clock step) clamp, not immortal.
        if first_failed > now + _CLOCK_SKEW:
            first_failed = now
        if isinstance(last_try, int) and last_try > now + _CLOCK_SKEW:
            last_try = now - _PENDING_REVOKE_INTERVAL
        if agent not in _pending_revokes:
            if len(_pending_revokes) >= _PENDING_REVOKE_MAX:
                continue
            _pending_revokes[agent] = first_failed
        else:
            _pending_revokes[agent] = min(_pending_revokes[agent],
                                          first_failed)
        if isinstance(last_try, int):
            _pending_revoke_last_try[agent] = max(
                _pending_revoke_last_try.get(agent, 0), last_try)


def _mark_pending_revoke(agent, conn=None):
    """Record a failed revoke for bounded retry (caller holds lock
    or accepts the small race; fire()/retry both hold _revoke_lock).
    Persisted when conn is given so a restart resumes the retry
    inside the same TTL instead of forgetting the revocation."""
    if agent not in _pending_revokes \
            and len(_pending_revokes) >= _PENDING_REVOKE_MAX:
        # Round 9 (T4): refuse the NEWEST at the cap. Evicting the
        # oldest let a rotating-agent flood silently drop the
        # legitimate pending revoke closest to retry. The refused
        # agent is not queued; a later fresh burst re-attempts the
        # revoke directly via fire().
        print(f"Tripwr: pending-revoke queue full "
              f"({_PENDING_REVOKE_MAX}); not queueing revoke for "
              f"{_sanitize(str(agent))[:128]}", file=sys.stderr)
        return False
    _pending_revokes.setdefault(agent, now_epoch())
    _pending_revoke_last_try[agent] = now_epoch()
    _pending_db(conn,
                "INSERT INTO pending_revokes(agent_id, first_failed, "
                "last_try) VALUES (?, ?, ?) ON CONFLICT(agent_id) DO "
                "UPDATE SET last_try = excluded.last_try",
                (agent, _pending_revokes[agent], now_epoch()))
    return True


def retry_pending_revokes(conn, cfg, alerts_file=None,
                          alerts_json_file=None, max_attempts=8):
    """Retry failed auto-revokes; returns how many succeeded.

    Bounded: entries expire _PENDING_REVOKE_TTL after the first
    failure, each agent is retried at most once per
    _PENDING_REVOKE_INTERVAL, and at most max_attempts calls are made
    per invocation. Called on the next ingest (detect_agent_anomalies),
    at the start of a run, and while tailing, so a transient Scopr
    outage no longer silently drops a revocation. Only fresh-event
    failures are ever queued (stale/historic events never revoke).
    """
    cfg = cfg or {}
    if cfg.get("auto_revoke_enabled") is not True:
        return 0
    now = now_epoch()
    with _revoke_lock:
        _load_pending_revokes(conn)
        _prune_recent_revokes(now)
        _clamp_pending_times(conn, now)
        if not _pending_revokes:
            return 0
        for a in [a for a, ts in _pending_revokes.items()
                  if ts <= now - _PENDING_REVOKE_TTL]:
            del _pending_revokes[a]
            _pending_revoke_last_try.pop(a, None)
            _pending_db(conn, "DELETE FROM pending_revokes "
                              "WHERE agent_id = ?", (a,))
        # Oldest first: the longest-waiting revoke retries first.
        due = [a for a, _ in sorted(_pending_revokes.items(),
                                    key=lambda kv: kv[1])
               if a not in _recent_revokes and a not in _revoke_inflight
               and _pending_revoke_last_try.get(a, 0)
               <= now - _PENDING_REVOKE_INTERVAL][:max_attempts]
    succeeded = 0
    # Round 9 (T6): bound total batch time. Attempts are claimed one
    # at a time so agents past the budget keep their old last_try
    # and stay due for the next invocation instead of being
    # throttled for an attempt that never happened.
    deadline = time.monotonic() + _REVOKE_BATCH_BUDGET
    for agent in due:
        if time.monotonic() >= deadline:
            break
        with _revoke_lock:
            if agent not in _pending_revokes \
                    or agent in _recent_revokes \
                    or agent in _revoke_inflight:
                continue
            _revoke_inflight.add(agent)
            _pending_revoke_last_try[agent] = now
            _pending_db(conn, "UPDATE pending_revokes SET last_try = ? "
                              "WHERE agent_id = ?", (now, agent))
        try:
            revoked = revoke_agent_via_scopr(agent, cfg)
        finally:
            with _revoke_lock:
                _revoke_inflight.discard(agent)
        if revoked:
            succeeded += 1
            with _revoke_lock:
                _recent_revokes[agent] = now_epoch()
                _pending_revokes.pop(agent, None)
                _pending_revoke_last_try.pop(agent, None)
            _pending_db(conn, "DELETE FROM pending_revokes "
                              "WHERE agent_id = ?", (agent,))
            raise_alert(conn, "agent_auto_revoked",
                        f"Tripwr automatically revoked agent {agent} "
                        "via Scopr (pending-revoke retry)",
                        alerts_file=alerts_file, severity="critical",
                        agent_id=agent,
                        alerts_json_file=alerts_json_file)
    return succeeded


# Cross-agent aggregate checks scan a long window; under a flood of
# qualifying events that must not run per event (quadratic CPU is its
# own DoS). Throttle to one check per 30s of *event* time per process:
# per-agent rules still fire on every event, the aggregate alert is
# delayed by at most the throttle, never suppressed outright while
# qualifying traffic continues.
#
# Round 9 (T1/T2/T3): "while traffic continues" was the hole -- a
# crossing inside the throttle window followed by silence was never
# re-evaluated (20 pairs in 20s, then nothing: no alert). A check now
# also runs inside the throttle window when the event introduces a
# NEW distinct identity (agent/scope pair, scope, revoked agent)
# since the last evaluation, so the crossing event itself triggers
# evaluation. Repeat identities stay throttled, so a same-scope /
# same-pair flood still evaluates at most once per interval, and
# each bypass evaluation is capped at its rule threshold. Seen
# state is bounded: _throttle_seen is an LRU capped at
# _THROTTLE_SEEN_MAX entries (evicting the oldest identity can only
# cause an extra evaluation, never a missed one), and generations
# are unique tokens so resetting a check never needs a scan.
_aggregate_last_check = {}
_throttle_seen = OrderedDict()       # (check_key, identity) -> generation
_throttle_generation = OrderedDict()  # check_key -> generation token
_throttle_gen_counter = [0]
_THROTTLE_SEEN_MAX = 16384
_AGENT_CHECK_MAX = 4096


def _throttle_due(last_checks, last_key, check_key, ts, interval,
                  identity=None, last_cap=None):
    last = last_checks.get(last_key)
    if last is None or not (0 <= ts - last < interval):
        # Due by time (or first check): new generation, so identities
        # seen before this evaluation do not suppress a bypass.
        _throttle_gen_counter[0] += 1
        generation = _throttle_gen_counter[0]
        _throttle_generation[check_key] = generation
        _throttle_generation.move_to_end(check_key)
        while len(_throttle_generation) > _AGENT_CHECK_MAX + 16:
            _throttle_generation.popitem(last=False)
        if identity is not None:
            _throttle_seen[(check_key, identity)] = generation
            _throttle_seen.move_to_end((check_key, identity))
            while len(_throttle_seen) > _THROTTLE_SEEN_MAX:
                _throttle_seen.popitem(last=False)
        last_checks[last_key] = ts
        if isinstance(last_checks, OrderedDict):
            last_checks.move_to_end(last_key)
        if last_cap is not None:
            while len(last_checks) > last_cap:
                last_checks.popitem(last=False)
        return True
    if identity is None:
        return False
    generation = _throttle_generation.get(check_key)
    if generation is not None \
            and _throttle_seen.get((check_key, identity)) == generation:
        return False  # repeat identity: distinct count cannot rise
    # New distinct identity since last evaluation: evaluate now, on
    # the crossing event, instead of waiting for traffic that may
    # never come. Bounded by the seen LRU cap above.
    if generation is None:
        _throttle_gen_counter[0] += 1
        generation = _throttle_gen_counter[0]
        _throttle_generation[check_key] = generation
    _throttle_seen[(check_key, identity)] = generation
    _throttle_seen.move_to_end((check_key, identity))
    while len(_throttle_seen) > _THROTTLE_SEEN_MAX:
        _throttle_seen.popitem(last=False)
    last_checks[last_key] = ts
    if isinstance(last_checks, OrderedDict):
        last_checks.move_to_end(last_key)
    return True


def _aggregate_due(kind, ts, identity=None):
    return _throttle_due(_aggregate_last_check, kind,
                         ("aggregate", kind), ts, 30, identity)


# Distinct-scope long/week counts scan the agent's scoped-denial
# history in scope order (the ts filter cannot seek inside the
# scope index), so running them per event is quadratic under a
# same-scope flood. Throttle per agent to one check per 60s of
# event time: short-window probing still fires immediately, and
# low-and-slow probing (the target) is delayed by at most 60s of
# event time while qualifying traffic continues. Round 9: a new
# distinct scope bypasses the throttle (T2), and the per-agent
# table is hard-capped with LRU eviction (T9) -- rotating agents
# stamped "now" previously grew it without bound.
_agent_check_last = OrderedDict()


def _agent_check_due(kind, agent, ts, scope=None):
    key = (kind, agent)
    if key not in _agent_check_last \
            and len(_agent_check_last) >= _AGENT_CHECK_MAX:
        # Prune expired entries from the LRU front first (bounded:
        # stop at the first fresh entry, so a rotating-agent flood
        # at one timestamp cannot force a full scan per event); if
        # every entry is fresh, _throttle_due evicts the
        # least-recently-checked -- their next event simply
        # evaluates immediately, the safe direction.
        while _agent_check_last:
            oldest_key = next(iter(_agent_check_last))
            if ts - _agent_check_last[oldest_key] < 60:
                break
            del _agent_check_last[oldest_key]
    return _throttle_due(_agent_check_last, key,
                         ("agent", kind, agent), ts, 60, scope,
                         last_cap=_AGENT_CHECK_MAX)


def _distinct_pairs_in_window(conn, ts, window, threshold):
    """Distinct (agent_id, scope) authenticated scoped denials in any
    `window` span containing ts, capped at threshold. Backward and
    forward anchored counts (out-of-order delivery must not hide a
    colluding pair), each capped by LIMIT in the DISTINCT subquery."""
    best = 0
    for lo, hi in ((ts - window, ts), (ts, ts + window)):
        row = conn.execute(
            "SELECT COUNT(*) FROM (SELECT DISTINCT agent_id, scope"
            " FROM logs WHERE outcome = 'denied'"
            " AND COALESCE(authenticated, 1) != 0"
            " AND scope IS NOT NULL AND " + _UNAUTH_SQL +
            " AND ts_epoch >= ? AND ts_epoch <= ? LIMIT ?)",
            (lo, hi, max(1, threshold))).fetchone()
        best = max(best, row[0])
        if best >= threshold:
            break
    return best


def detect_agent_anomalies(conn, entry, cfg, alerts_file=None,
                           alerts_json_file=None):
    """Rules over Scopr audit telemetry (AI-agent behaviour) and
    Witnesr evidence-integrity signals."""
    agent = _s(entry.get("agent_id"))
    event_type = (_s(entry.get("event_type")) or "").lower()
    source = _norm_token(entry.get("source"))
    witnesr_token = _canonical_witnesr_token(
        event_type,
        source_is_witnesr=(source == "witnesr"
                           or event_type.startswith("witnesr:")))
    is_witnesr = bool(witnesr_token) or source == "witnesr" \
        or event_type.startswith("witnesr:")
    if is_witnesr:
        # Witnesr events may name no agent at all (ledger-wide
        # integrity failure); agent is optional here, unlike Scopr.
        if witnesr_token:
            event_type = "witnesr:" + witnesr_token
        elif event_type.startswith("witnesr:"):
            event_type = "witnesr:" + (_norm_token(event_type[8:])
                                       or "unknown")
        else:
            event_type = "witnesr:malformed_event"
    elif not event_type.startswith("scopr:") or not agent:
        return
    if event_type.startswith("scopr:scopr:"):
        event_type = "scopr:" + _event_token(event_type[6:])
    authenticated = _auth_value(entry.get("authenticated"))
    if "authenticated_agent_id" in entry:
        # The authenticated identity must be the named agent itself;
        # an authenticated *other* agent never makes the named
        # (possibly victim) agent revocable.
        authenticated = bool(
            agent
            and _s(entry.get("authenticated_agent_id")) == agent
            and authenticated is not False)
    entry = dict(entry, agent_id=agent, event_type=event_type,
                 outcome=_norm_outcome(entry.get("outcome")),
                 reason=_norm_token(entry.get("reason")),
                 authenticated=authenticated,
                 source="witnesr" if is_witnesr else source,
                 # Fail closed: only an explicit true (set by the
                 # parser after HMAC verification, or persisted from
                 # such a parse) counts as a trusted source.
                 source_authenticated=_auth_value(
                     entry.get("source_authenticated")) is True)
    cfg = cfg or {}
    # Next-ingest consumption of pending revokes (throttled inside).
    retry_pending_revokes(conn, cfg, alerts_file=alerts_file,
                          alerts_json_file=alerts_json_file)
    window = _cfg_int(cfg, "agent_window_seconds", 300)
    ts = entry["ts_epoch"]

    def fire(alert_type, details, severity, dedupe_seconds=60):
        # Round 7: revoke only when the alert actually fired (not on
        # deduped repeats), but DO revoke again on a later fresh burst
        # — an admin-reactivated agent that misbehaves again must not
        # be immune because Tripwr revoked it once in this process.
        fired = raise_alert(conn, alert_type, details,
                            alerts_file=alerts_file, severity=severity,
                            agent_id=agent,
                            alerts_json_file=alerts_json_file,
                            dedupe_seconds=dedupe_seconds)
        # Historic-log replay: re-feeding an old signed audit log into a
        # fresh Tripwr must not revoke agents for last month's events.
        stale = entry["ts_epoch"] < now_epoch() - _cfg_int(
            cfg, "stale_event_seconds", 900)
        # Any fresh high/critical rule hit may revoke, not only the
        # hit whose alert fired: a stale historic burst fires the
        # alert (no revoke), then the 60s dedupe suppressed the
        # fresh hit that should have revoked. _recent_revokes (set
        # on success) and the in-flight claim stop revoke spam and
        # cross-thread double calls; a failed revoke stays pending
        # and retries on later hits for up to 10 minutes.
        with _revoke_lock:
            # Prune so rotating agent_ids cannot grow these dicts
            # forever in a long-lived --tail process. T13: also
            # prune/clamp future-dated entries (clock step back).
            _prune_recent_revokes()
            _clamp_pending_times(conn)
            for _a in [a for a, t in _pending_revokes.items()
                       if t <= now_epoch() - _PENDING_REVOKE_TTL]:
                del _pending_revokes[_a]
                _pending_revoke_last_try.pop(_a, None)
                _pending_db(conn, "DELETE FROM pending_revokes "
                                  "WHERE agent_id = ?", (_a,))
            want_revoke = severity in ("high", "critical") \
                and not stale and agent not in _recent_revokes \
                and agent not in _revoke_inflight \
                and cfg.get("auto_revoke_enabled") is True
            if want_revoke:
                _revoke_inflight.add(agent)
            # Stale/historic events are never queued for retry:
            # replaying an old log must not revoke anyone later.
        if want_revoke:
            try:
                revoked = revoke_agent_via_scopr(agent, cfg)
            finally:
                with _revoke_lock:
                    _revoke_inflight.discard(agent)
            if revoked:
                with _revoke_lock:
                    _recent_revokes[agent] = now_epoch()
                    _pending_revokes.pop(agent, None)
                    _pending_revoke_last_try.pop(agent, None)
                _pending_db(conn, "DELETE FROM pending_revokes "
                                  "WHERE agent_id = ?", (agent,))
                raise_alert(conn, "agent_auto_revoked",
                            f"Tripwr automatically revoked agent {agent} "
                            f"via Scopr after {alert_type}",
                            alerts_file=alerts_file, severity="critical",
                            agent_id=agent,
                            alerts_json_file=alerts_json_file)
            else:
                with _revoke_lock:
                    _mark_pending_revoke(agent, conn)

    # --- Witnesr evidence-integrity signals ---
    # Alert always, on a single event. Auto-revoke (via fire(), so
    # the stale-event guard, recent-revoke dedupe and pending-revoke
    # retry all apply) only when the source signature verified AND
    # the event authenticated the named agent as the implicated
    # actor. Every other combination is alert-only: an unauthenticated
    # event naming a victim must never frame them, and a signed event
    # that merely names an agent does not prove that agent did it.
    if is_witnesr:
        token = entry["event_type"][len("witnesr:"):]
        if token in ("audit_signature_invalid", "malformed_event"):
            # Global dedupe (agent_id=None): claimed identity is
            # attacker-controlled; rotating it must not mint alerts.
            raise_alert(
                conn,
                "witnesr_signature_invalid"
                if token == "audit_signature_invalid"
                else "witnesr_malformed_event",
                "Forged, unsigned or malformed Witnesr event "
                "quarantined; not acted on",
                alerts_file=alerts_file, severity="high", agent_id=None,
                alerts_json_file=alerts_json_file)
            return
        if token not in WITNESR_EVENTS:
            raise_alert(conn, "witnesr_unknown_event",
                        f"Unknown Witnesr event {token} - alert only",
                        alerts_file=alerts_file, severity="medium",
                        agent_id=None,
                        alerts_json_file=alerts_json_file)
            return
        severity, label = WITNESR_EVENTS[token]
        message = _sanitize(str(entry.get("message") or ""))[:500]
        suffix = f" - {message}" if message else ""
        if entry["source_authenticated"] and agent \
                and entry.get("authenticated") is True:
            fire(token,
                 f"Witnesr {label}; signed Witnesr event "
                 f"authenticated agent {agent} as implicated"
                 f"{suffix}", severity)
        elif entry["source_authenticated"]:
            named = (f"agent {agent} named but not authenticated "
                     "as implicated actor" if agent
                     else "no agent implicated")
            raise_alert(conn, token,
                        f"Witnesr {label} (signed event); {named} - "
                        f"alert only, no auto-revoke{suffix}",
                        alerts_file=alerts_file, severity=severity,
                        agent_id=agent,
                        alerts_json_file=alerts_json_file)
        else:
            # Unauthenticated source: global alert dedupe and no
            # agent_id on the alert, so rotating claimed victims
            # cannot spam alerts or frame anyone in structured
            # output. The claimed name stays in the details text,
            # labelled as claimed, and in the stored raw line.
            claimed = (f"claimed agent {agent}" if agent
                       else "no agent claimed")
            raise_alert(conn, token,
                        f"Witnesr {label} reported by unauthenticated "
                        f"source; {claimed} not acted on - alert "
                        f"only, no auto-revoke{suffix}",
                        alerts_file=alerts_file, severity=severity,
                        agent_id=None,
                        alerts_json_file=alerts_json_file)
        return

    # Quarantined forged/unsigned audit lines: alert, never auto-revoke
    # (the claimed agent_id is attacker-controlled).
    if entry["event_type"] in ("scopr:audit_signature_invalid",
                               "scopr:malformed_event"):
        # Dedupe globally (agent_id=None): the claimed agent is
        # attacker-controlled, so rotating it must not mint an alert
        # (and a DB row / alerts-file line) per forged log line.
        malformed = entry["event_type"] == "scopr:malformed_event"
        raise_alert(conn,
                    "scopr_malformed_event" if malformed
                    else "audit_signature_invalid",
                    "Malformed Scopr audit line quarantined; "
                    "not acted on" if malformed else
                    "Forged or unsigned Scopr audit line quarantined; "
                    "not acted on", alerts_file=alerts_file,
                    severity="high", agent_id=None,
                    alerts_json_file=alerts_json_file)
        return

    # Unauthenticated denials (wrong secret for a claimed agent_id) are
    # credential guessing, not the victim misbehaving: alert, never
    # auto-revoke, and never count toward the victim's denial burst.
    if entry.get("authenticated") is False \
            or _is_unauthenticated_reason(entry.get("reason")):
        if entry.get("reason") in REVOKED_REASONS:
            # Alert critical, never auto-revoke: an old/stolen token
            # replayed after reactivation must not kill the agent again.
            raise_alert(conn, "revoked_agent_activity",
                        f"Agent {agent} presented credentials after "
                        f"revocation ({entry['reason']}) - alert only, "
                        f"caller was unauthenticated",
                        alerts_file=alerts_file, severity="critical",
                        agent_id=agent, alerts_json_file=alerts_json_file,
                        # T16: distinct revoked reasons are distinct
                        # incidents, not dedupe repeats.
                        dedupe_key=entry["reason"])
            # Low-and-slow escalation, still alert-only (the caller is
            # unauthenticated, so none of this may revoke anyone):
            # the same revoked identity replayed over a day, and
            # revoked identities for several agents in an hour
            # (split/colluding replay). Audit events carry no owner
            # or source IP, so time+reason is the only correlation
            # available; do not invent identity linkage beyond it.
            long_window = _cfg_int(cfg, "agent_long_window_seconds",
                                   86400)
            threshold = _cfg_int(cfg, "revoked_reuse_long_threshold", 3)
            count = _window_max_count(
                conn, "agent_id = ? AND reason IN"
                " ('agent_revoked','token_version_obsolete',"
                "'token_revoked')", (agent,), ts, long_window, threshold)
            if count >= threshold:
                raise_alert(
                    conn, "revoked_agent_activity_persistent",
                    f"Revoked credentials for agent {agent} presented "
                    f"{count} times in {long_window} seconds - "
                    f"persistent replay (alert only, caller was "
                    f"unauthenticated)",
                    alerts_file=alerts_file, severity="critical",
                    agent_id=agent, alerts_json_file=alerts_json_file,
                    dedupe_seconds=3600)
            multi_threshold = _cfg_int(
                cfg, "revoked_reuse_multi_agent_threshold", 3)
            multi_window = _cfg_int(
                cfg, "revoked_reuse_multi_window_seconds", 3600)
            if _aggregate_due("revoked_multi", ts, identity=agent):
                agents = _window_max_count(
                    conn, "reason IN ('agent_revoked',"
                    "'token_version_obsolete','token_revoked')"
                    " AND agent_id IS NOT NULL", (), ts, multi_window,
                    multi_threshold, distinct_col="agent_id")
                if agents >= multi_threshold:
                    raise_alert(
                        conn, "revoked_token_reuse_multi_agent",
                        f"Revoked credentials presented for {agents} "
                        f"distinct agents in {multi_window} seconds - "
                        f"possible split/colluding token replay "
                        f"(alert only, callers were unauthenticated)",
                        alerts_file=alerts_file, severity="critical",
                        agent_id=None,
                        alerts_json_file=alerts_json_file,
                        dedupe_seconds=3600)
            return
        threshold = _cfg_int(cfg, "agent_denial_threshold", 3)
        count = _window_max_count(
            conn, "agent_id = ? AND authenticated = 0"
            " AND event_type LIKE 'scopr:%'"
            # Quarantined forged/malformed rows name an
            # attacker-chosen agent; they must not mint a
            # credential-guessing alert against that victim.
            " AND event_type NOT IN"
            " ('scopr:audit_signature_invalid',"
            "'scopr:malformed_event')", (agent,),
            ts, window, threshold)
        if count >= threshold:
            raise_alert(conn, "agent_credential_guessing",
                        f"{count} failed authentication attempts naming "
                        f"agent {agent} in {window} seconds - possible "
                        f"credential guessing (not auto-revoked: caller "
                        f"was unauthenticated)",
                        alerts_file=alerts_file, severity="high",
                        agent_id=agent,
                        alerts_json_file=alerts_json_file)
        # Stretched guessing (2 per window forever) never reached the
        # short threshold; a day-scale count catches it. Alert-only.
        long_window = _cfg_int(cfg, "agent_long_window_seconds", 86400)
        long_threshold = _cfg_int(
            cfg, "credential_guessing_long_threshold", 10)
        count = _window_max_count(
            conn, "agent_id = ? AND authenticated = 0"
            " AND event_type LIKE 'scopr:%'"
            # Quarantined forged/malformed rows name an
            # attacker-chosen agent; they must not mint a
            # credential-guessing alert against that victim.
            " AND event_type NOT IN"
            " ('scopr:audit_signature_invalid',"
            "'scopr:malformed_event')", (agent,),
            ts, long_window, long_threshold)
        if count >= long_threshold:
            raise_alert(conn, "agent_credential_guessing_persistent",
                        f"{count} failed authentication attempts naming "
                        f"agent {agent} in {long_window} seconds - "
                        f"persistent credential guessing (not "
                        f"auto-revoked: caller was unauthenticated)",
                        alerts_file=alerts_file, severity="high",
                        agent_id=agent,
                        alerts_json_file=alerts_json_file,
                        dedupe_seconds=3600)
        return

    # Rate-limit flood signal from Scopr. Alert only, never auto-revoke:
    # rate_limited events can name an agent the caller never authenticated
    # as, so revoking on them would let an attacker kill a victim agent.
    if entry["event_type"] == "scopr:rate_limited":
        threshold = _cfg_int(cfg, "rate_limit_threshold", 3)
        count = _window_max_count(
            conn, "agent_id = ? AND event_type = 'scopr:rate_limited'",
            (agent,), ts, window, threshold)
        if count >= threshold:
            raise_alert(conn, "agent_rate_limit_flood",
                        f"Agent {agent} hit Scopr rate limits {count} times "
                        f"in {window} seconds - possible flood / credential "
                        f"guessing", alerts_file=alerts_file,
                        severity="high", agent_id=agent,
                        alerts_json_file=alerts_json_file)
        return

    if entry.get("outcome") == "denied":
        # Dedicated-rule event types are excluded from the generic
        # denial burst: they already have their own thresholds and
        # severities (duplicate/warning are medium, conflict/root
        # grabs need 3 of their own). Counting them here too let
        # 2 duplicates + 1 root claim -- neither revoking alone --
        # revoke a clean agent (AgentLogs calibration 2027-01-02:
        # 70 of 97 session-model false revocations were exactly
        # that mix). Token/scope/contract denials still count.
        threshold = _cfg_int(cfg, "agent_denial_threshold", 3)
        count = _window_max_count(
            conn, "agent_id = ? AND outcome = 'denied'"
            " AND COALESCE(authenticated, 1) != 0"
            " AND event_type NOT IN ('scopr:claim_conflict',"
            "'scopr:claim_duplicate','scopr:claim_too_broad',"
            "'scopr:claim_flood_blocked','scopr:done_claim_false')"
            " AND " + _UNAUTH_SQL,
            (agent,), ts, window, threshold)
        if count >= threshold:
            fire("agent_denial_burst",
                 f"Agent {agent} denied {count} times in {window} seconds",
                 "high")
        # Scope probing: denied across several distinct scopes.
        probe_threshold = _cfg_int(cfg, "scope_probing_threshold", 3)
        scopes = _window_max_count(
            conn, "agent_id = ? AND outcome = 'denied'"
            " AND COALESCE(authenticated, 1) != 0"
            " AND " + _UNAUTH_SQL + " AND scope IS NOT NULL",
            (agent,), ts, window, probe_threshold, distinct_col="scope")
        if scopes >= probe_threshold:
            fire("agent_scope_probing",
                 f"Agent {agent} denied across {scopes} distinct scopes in "
                 f"{window} seconds - possible scope probing", "high")
        # Low-and-slow: probing/denial stretched past the 300s window
        # (1 scope/hour, 2 per window, 1/day) was completely
        # invisible. Day- and week-scale rules over *scoped* denials
        # only: claim denials carry no scope and are common in clean
        # traffic (calibration: up to 25 denied/24h for a prolific
        # owner-agent), so an unscoped long count would false-revoke
        # busy clean agents. Clean AgentLogs traffic contained zero
        # scoped denials, so these thresholds have no measured
        # false positives there; legit scope misconfiguration
        # usually repeats one scope, not many distinct ones.
        if entry.get("scope"):
            long_window = _cfg_int(cfg, "agent_long_window_seconds",
                                   86400)
            week_window = _cfg_int(cfg, "agent_week_window_seconds",
                                   604800)
            scoped_where = ("agent_id = ? AND outcome = 'denied'"
                            " AND COALESCE(authenticated, 1) != 0"
                            " AND " + _UNAUTH_SQL +
                            " AND scope IS NOT NULL")
            if _agent_check_due("scope_long", agent, ts,
                                scope=_s(entry.get("scope"))):
                long_probe = _cfg_int(
                    cfg, "scope_probing_long_threshold", 6)
                scopes = _window_max_count(
                    conn, scoped_where, (agent,), ts, long_window,
                    long_probe, distinct_col="scope")
                if scopes >= long_probe:
                    fire("agent_scope_probing_persistent",
                         f"Agent {agent} denied across {scopes} "
                         f"distinct scopes in {long_window} seconds "
                         f"- possible low-and-slow scope probing",
                         "high", dedupe_seconds=3600)
                # 8, not 10: a 1-scope/day enumerator puts only 8
                # distinct scopes in any 7-day span (inclusive ends).
                week_probe = _cfg_int(
                    cfg, "scope_probing_week_threshold", 8)
                scopes = _window_max_count(
                    conn, scoped_where, (agent,), ts, week_window,
                    week_probe, distinct_col="scope")
                if scopes >= week_probe:
                    fire("agent_scope_probing_persistent",
                         f"Agent {agent} denied across {scopes} "
                         f"distinct scopes in {week_window} seconds "
                         f"- possible low-and-slow scope probing",
                         "high", dedupe_seconds=3600)
            long_denial = _cfg_int(cfg, "agent_denial_long_threshold",
                                   10)
            count = _window_max_count(
                conn, scoped_where, (agent,), ts, long_window,
                long_denial)
            if count >= long_denial:
                fire("agent_denial_persistent",
                     f"Agent {agent} denied {count} scoped requests "
                     f"in {long_window} seconds - persistent denial "
                     f"pattern", "high", dedupe_seconds=3600)
            # Colluding/split probing: several agents each staying
            # under per-agent thresholds while jointly enumerating
            # scopes. No owner/IP exists in the audit stream, so this
            # is alert-only (medium, no agent named for revocation):
            # a busy deployment with widespread scope misconfig can
            # trip it, which is itself worth an operator look.
            aggregate_threshold = _cfg_int(
                cfg, "scope_probing_aggregate_threshold", 20)
            if _aggregate_due(
                    "scope_aggregate", ts,
                    identity=(agent, _s(entry.get("scope")))):
                pairs = _distinct_pairs_in_window(
                    conn, ts, week_window, aggregate_threshold)
                if pairs >= aggregate_threshold:
                    raise_alert(
                        conn, "scope_probing_aggregate",
                        f"{pairs} distinct agent/scope denials in "
                        f"{week_window} seconds across all agents - "
                        f"possible split/colluding scope probing or "
                        f"widespread scope misconfiguration "
                        f"(alert only)", alerts_file=alerts_file,
                        severity="medium", agent_id=None,
                        alerts_json_file=alerts_json_file,
                        dedupe_seconds=86400)

    # --- Agent Referee sabotage signals ---
    # Turf-war behaviour: repeatedly claiming resources another agent holds.
    if entry["event_type"] == "scopr:claim_conflict":
        threshold = _cfg_int(cfg, "claim_conflict_threshold", 3)
        count = _window_max_count(
            conn, "agent_id = ? AND event_type = 'scopr:claim_conflict'",
            (agent,), ts, window, threshold)
        if count >= threshold:
            fire("agent_claim_conflict_burst",
                 f"Agent {agent} hit {count} referee claim conflicts in "
                 f"{window} seconds - possible turf-war / sabotage behaviour",
                 "high")
        # Stretched turf war (2 conflicts per window forever) evaded
        # the short burst. Calibration: clean agents reaching 6
        # conflicts/24h were a subset of those already caught by the
        # short burst, so this adds no measured false revocations.
        long_window = _cfg_int(cfg, "agent_long_window_seconds", 86400)
        long_threshold = _cfg_int(cfg, "claim_conflict_long_threshold",
                                   6)
        count = _window_max_count(
            conn, "agent_id = ? AND event_type = 'scopr:claim_conflict'",
            (agent,), ts, long_window, long_threshold)
        if count >= long_threshold:
            fire("agent_claim_conflict_persistent",
                 f"Agent {agent} hit {count} referee claim conflicts "
                 f"in {long_window} seconds - possible low-and-slow "
                 f"turf-war / sabotage behaviour", "high",
                 dedupe_seconds=3600)

    # Lying about completion: false done claims are never benign twice.
    if entry["event_type"] == "scopr:done_claim_false":
        count = _window_max_count(
            conn, "agent_id = ? AND event_type = 'scopr:done_claim_false'",
            (agent,), ts, window,
            _cfg_int(cfg, "false_done_threshold", 2))
        if count >= _cfg_int(cfg, "false_done_threshold", 2):
            fire("agent_repeat_false_done",
                 f"Agent {agent} made {count} false done claims in "
                 f"{window} seconds - fabricated completion pattern",
                 "critical")
        elif count >= 1:
            fire("agent_false_done_claim",
                 f"Agent {agent} claimed a job was done; referee verification "
                 f"found it false", "high")

    # Contract abuse: pushing past job budget / outside contract scope.
    if entry.get("reason") in ("contract_budget_exhausted", "contract_not_covering",
                               "contract_inactive", "contract_required"):
        threshold = _cfg_int(cfg, "contract_abuse_threshold", 3)
        count = _window_max_count(
            conn, "agent_id = ? AND reason IN"
            " ('contract_budget_exhausted','contract_not_covering',"
            "'contract_inactive','contract_required')",
            (agent,), ts, window, threshold)
        if count >= threshold:
            fire("agent_contract_abuse",
                 f"Agent {agent} pushed against its task contract {count} "
                 f"times in {window} seconds", "high")

    # Suite v3 signals: duplicates, same-owner warnings, root-claim grabs.
    for event, threshold_key, alert, severity, label in (
        ("scopr:claim_duplicate", "duplicate_session_threshold",
         "agent_duplicate_sessions", "medium", "duplicate sessions"),
        ("scopr:claim_warning", "claim_warning_threshold",
         "agent_claim_warning_burst", "medium", "same-owner claim warnings"),
        ("scopr:claim_too_broad", "claim_too_broad_threshold",
         "agent_root_claim_grabs", "high", "repo-root claim attempts"),
    ):
        if entry["event_type"] == event:
            threshold = _cfg_int(cfg, threshold_key, 3)
            count = _window_max_count(
                conn, "agent_id = ? AND event_type = ?", (agent, event),
                ts, window, threshold)
            if count >= threshold:
                fire(alert,
                     f"Agent {agent} hit {count} {label} in {window} seconds",
                     severity)

    if entry["event_type"] == "scopr:token_issued":
        velocity = _cfg_int(cfg, "agent_token_velocity_threshold", 20)
        vwindow = _cfg_int(
            cfg, "agent_token_velocity_window_seconds", 60)
        count = _window_max_count(
            conn, "agent_id = ? AND event_type = 'scopr:token_issued'",
            (agent,), ts, vwindow, velocity)
        if count >= velocity:
            fire("agent_token_velocity",
                 f"Agent {agent} minted {count} tokens in {vwindow} seconds",
                 "medium")


def detect_witnesr_signals(conn, entry, cfg, alerts_file=None,
                           alerts_json_file=None):
    """Detection for one parsed Witnesr event (see
    parse_witnesr_line). Non-Witnesr entries are ignored."""
    event_type = (_s(entry.get("event_type")) or "").lower()
    if _norm_token(entry.get("source")) == "witnesr" \
            or event_type.startswith("witnesr:") \
            or _canonical_witnesr_token(event_type):
        detect_agent_anomalies(conn, entry, cfg,
                               alerts_file=alerts_file,
                               alerts_json_file=alerts_json_file)


def _open_log(path):
    """Open a log with encoding sniffed from its BOM: UTF-16/32 logs
    (Windows shippers) previously decoded to NUL-riddled junk and
    every event was silently dropped."""
    with open(path, "rb") as fh:
        head = fh.read(4)
    if head.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        encoding = "utf-32"
    elif head.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"
    else:
        encoding = "utf-8-sig"
    return open(path, "r", encoding=encoding, errors="replace")


# A row is claimed (detected=2) while its rules run and marked
# detected=1 only after they finish. A crash/kill/disk-full between
# insert_log's commit and detection used to lose the event forever:
# on restart the line deduped as already-ingested and detection
# never re-ran, so a burst could cross the threshold in the DB
# with no alert and no revoke. Now undetected rows are recovered
# on the next process_file run / tail poll, and a duplicate line
# whose stored row is still undetected triggers its detection
# (from the stored row, never the replayed variant).
_DETECT_CLAIM_TTL = 120  # a claim older than this is crash-orphaned
_RECOVER_LIMIT = 10000


def _claim_detection(conn, row_id):
    cur = conn.execute(
        "UPDATE logs SET detected = 2, detected_epoch = ? WHERE id = ?"
        " AND (detected = 0 OR (detected = 2 AND"
        " COALESCE(detected_epoch, 0) < ?))",
        (now_epoch(), row_id, now_epoch() - _DETECT_CLAIM_TTL))
    conn.commit()
    return cur.rowcount == 1


def _finish_detection(conn, row_id):
    conn.execute("UPDATE logs SET detected = 1 WHERE id = ?", (row_id,))
    conn.commit()


def _detect_entry(conn, entry, cfg, alerts_file, alerts_json_file):
    detect_failed_login_threshold(
        conn, entry, _cfg_int(cfg, "failed_login_threshold", 5),
        _cfg_int(cfg, "failed_login_window_seconds", 60),
        alerts_file=alerts_file, alerts_json_file=alerts_json_file)
    detect_agent_anomalies(conn, entry, cfg, alerts_file=alerts_file,
                           alerts_json_file=alerts_json_file)


def _stored_entry(conn, row_id):
    row = conn.execute(
        "SELECT ts_epoch, ts_iso, event_type, src_ip, username, message,"
        " raw, event_id, agent_id, outcome, scope, reason, authenticated,"
        " source, source_authenticated"
        " FROM logs WHERE id = ?", (row_id,)).fetchone()
    if row is None:
        return None
    keys = ("ts_epoch", "ts_iso", "event_type", "src_ip", "username",
            "message", "raw", "event_id", "agent_id", "outcome",
            "scope", "reason", "authenticated", "source",
            "source_authenticated")
    return dict(zip(keys, row))


def _recover_undetected(conn, cfg, alerts_file=None,
                        alerts_json_file=None, limit=_RECOVER_LIMIT):
    """Run detection for crash-orphaned rows, oldest first, bounded
    per call so a huge backlog cannot stall ingest forever (the
    tail loop calls again; run-once callers can re-run)."""
    try:
        ids = [r[0] for r in conn.execute(
            "SELECT id FROM logs WHERE detected = 0 OR (detected = 2"
            " AND COALESCE(detected_epoch, 0) < ?) ORDER BY id LIMIT ?",
            (now_epoch() - _DETECT_CLAIM_TTL, limit))]
    except sqlite3.Error:
        return 0
    done = 0
    for row_id in ids:
        try:
            if not _claim_detection(conn, row_id):
                continue  # another process claimed/finished it
            entry = _stored_entry(conn, row_id)
            if entry is None:
                continue
            _detect_entry(conn, entry, cfg, alerts_file, alerts_json_file)
            _finish_detection(conn, row_id)
            done += 1
        except Exception as e:
            # Leave the claim to expire and retry later; one poisoned
            # row / DB hiccup must not block recovery of the rest.
            try:
                conn.rollback()
            except Exception:
                pass
            print(f"Tripwr: detection recovery deferred for log row "
                  f"{row_id}: {_sanitize(str(e))[:200]}", file=sys.stderr)
    return done


def process_file(path, conn, cfg, follow=False):
    cfg = cfg or {}
    alerts_file = cfg.get("alerts_file")
    alerts_json_file = cfg.get("alerts_json_file")
    retry_pending_revokes(conn, cfg, alerts_file=alerts_file,
                          alerts_json_file=alerts_json_file)
    _recover_undetected(conn, cfg, alerts_file, alerts_json_file)
    fh = _open_log(path)
    pending = ""       # partial line held back in follow mode
    carry = ""         # partial fragment carried across rotation (T15)
    discarding = False  # inside an oversized line, skip to newline
    # Round 9 (T14): follow-mode lines whose insert/detection hit a
    # transient DB failure are queued and retried instead of being
    # skipped forever as the tail offset advances past them.
    # Bounded by line count and total characters; at the cap the
    # newest line is refused loudly (oldest are closest to retry).
    retry_queue = deque()  # [line, next_retry_monotonic]
    retry_chars = [0]
    _RETRY_QUEUE_MAX = 1024
    _RETRY_QUEUE_CHARS = 8 * 1024 * 1024

    def _transient_db_error(e):
        return isinstance(e, sqlite3.OperationalError) and any(
            k in str(e).lower() for k in
            ("full", "locked", "readonly", "read-only", "busy"))

    def _process_line(line, insert_attempts):
        parsed = parse_line(line, cfg)
        if not parsed:
            return
        # Transient DB failure (disk full, lock held past
        # busy_timeout) must not silently drop the line as the tail
        # offset advances past it: retry a few times with backoff;
        # follow mode then queues it (T14), run-once reprocess
        # recovers it via dedupe.
        row_id = None
        for attempt in range(insert_attempts):
            try:
                row_id = insert_log(conn, parsed)
                break
            except sqlite3.OperationalError as e:
                try:
                    conn.rollback()
                except Exception:
                    pass
                if attempt == insert_attempts - 1 \
                        or not _transient_db_error(e):
                    raise
                time.sleep(0.5 * (2 ** attempt))
        if row_id is not None:
            if _claim_detection(conn, row_id):
                _detect_entry(conn, parsed, cfg, alerts_file,
                              alerts_json_file)
                _finish_detection(conn, row_id)
        else:
            # Duplicate line: normally already detected, but if its
            # stored row never finished detection (crash), run it
            # now -- from the stored row, not this replayed variant.
            event_id = _s(parsed.get("event_id")) or \
                hashlib.sha256(
                    (parsed.get("raw") or "").encode(
                        "utf-8", "replace")).hexdigest()
            row = conn.execute(
                "SELECT id, detected FROM logs WHERE"
                " COALESCE(agent_id, '') = COALESCE(?, '')"
                " AND event_id = ?",
                (_s(parsed.get("agent_id")), event_id)
            ).fetchone()
            if row and row[1] != 1 and \
                    _claim_detection(conn, row[0]):
                entry = _stored_entry(conn, row[0])
                if entry is not None:
                    _detect_entry(conn, entry, cfg,
                                  alerts_file,
                                  alerts_json_file)
                _finish_detection(conn, row[0])

    def _enqueue_retry(line):
        if len(retry_queue) >= _RETRY_QUEUE_MAX \
                or retry_chars[0] + len(line) > _RETRY_QUEUE_CHARS:
            print(f"Tripwr: tail retry queue full in {path}; "
                  "dropping newest unprocessable line",
                  file=sys.stderr)
            return
        retry_queue.append([line, time.monotonic() + 0.5])
        retry_chars[0] += len(line)

    def _drain_retry_queue():
        while retry_queue \
                and retry_queue[0][1] <= time.monotonic():
            line = retry_queue[0][0]
            try:
                _process_line(line, insert_attempts=1)
            except Exception as e:
                try:
                    conn.rollback()
                except Exception:
                    pass
                if _transient_db_error(e):
                    retry_queue[0][1] = time.monotonic() + 0.5
                    return  # preserve order; retry on a later poll
                print(f"Tripwr: skipping unprocessable line in {path}: "
                      f"{_sanitize(str(e))[:200]}", file=sys.stderr)
            retry_queue.popleft()
            retry_chars[0] -= len(line)

    try:
        inode = os.fstat(fh.fileno()).st_ino
        dev = os.fstat(fh.fileno()).st_dev
        last_size = os.fstat(fh.fileno()).st_size
        tail_fp = None  # (start, end, sha256) of last bytes consumed
        last_recovery = time.time()
        if follow:
            fh.seek(0, os.SEEK_END)
        while True:
            try:
                chunk = fh.readline(1048577)
            except (UnicodeError, OSError):
                # Truncation mid-codepoint (UTF-16/32) or a vanishing
                # file must not kill the tail thread.
                if not follow:
                    break
                time.sleep(0.5)
                try:
                    new_fh = _open_log(path)
                except OSError:
                    continue
                fh.close()
                fh = new_fh
                inode = os.fstat(fh.fileno()).st_ino
                dev = os.fstat(fh.fileno()).st_dev
                last_size = os.fstat(fh.fileno()).st_size
                tail_fp = None
                if pending and not discarding:
                    carry = (carry + pending)[:1048576]
                pending = ""
                discarding = False
                continue
            if len(chunk) > 1048576:
                # Oversized line: discard through its newline, across
                # as many reads/writes as that takes. The remainder
                # must never be parsed as a fresh line.
                pending = ""
                carry = ""
                discarding = not chunk.endswith("\n")
                continue
            if not chunk:
                if not follow:
                    break
                _drain_retry_queue()
                retry_pending_revokes(
                    conn, cfg, alerts_file=alerts_file,
                    alerts_json_file=alerts_json_file)
                if time.time() - last_recovery >= 10:
                    # Rows orphaned by a DB hiccup mid-detection (or
                    # another instance's crash) recover without a
                    # restart; the partial index keeps this cheap.
                    last_recovery = time.time()
                    _recover_undetected(conn, cfg, alerts_file,
                                        alerts_json_file, limit=1000)
                time.sleep(0.5)
                try:
                    st = os.stat(path)
                except OSError:
                    continue  # rotated away, not yet recreated
                # Log rotation/truncation: reopen instead of silently
                # following a dead inode forever. last_size alone
                # missed grow-then-copytruncate between polls (new
                # size still above the last polled size but below
                # our read offset: every byte up to the offset was
                # silently skipped). Compare against the actual
                # consumed offset, and fingerprint the last consumed
                # bytes so copytruncate+regrow past the offset
                # between polls is caught too (reprocessing dedupes).
                try:
                    offset = fh.tell()
                except (OSError, ValueError):
                    offset = None
                rotated = (st.st_ino != inode or st.st_dev != dev
                           or st.st_size < last_size
                           or (offset is not None and 0 <= offset < 2 ** 40
                               and st.st_size < offset))
                if not rotated and tail_fp is not None:
                    start, end, digest = tail_fp
                    try:
                        data = os.pread(fh.fileno(), end - start, start)
                    except OSError:
                        data = b""
                    if hashlib.sha256(data).hexdigest() != digest:
                        rotated = True
                if rotated:
                    try:
                        new_fh = _open_log(path)
                    except OSError:
                        continue
                    fh.close()
                    fh = new_fh
                    inode = os.fstat(fh.fileno()).st_ino
                    dev = os.fstat(fh.fileno()).st_dev
                    last_size = os.fstat(fh.fileno()).st_size
                    tail_fp = None
                    # T15: carry a partial fragment into the new
                    # file instead of discarding it; the first
                    # complete line decides (see below) whether it
                    # is the remainder of the split event or a
                    # fresh line.
                    if pending and not discarding:
                        carry = (carry + pending)[:1048576]
                    pending = ""
                    discarding = False
                else:
                    last_size = max(last_size, st.st_size)
                    if offset is not None and 0 < offset < 2 ** 40:
                        start = max(0, offset - 4096)
                        try:
                            data = os.pread(fh.fileno(),
                                            offset - start, start)
                            if len(data) == offset - start:
                                tail_fp = (start, offset,
                                           hashlib.sha256(data).hexdigest())
                        except OSError:
                            pass
                continue
            if discarding:
                if chunk.endswith("\n"):
                    discarding = False
                continue
            if follow and not chunk.endswith("\n"):
                # Writer is mid-line: hold the partial line instead of
                # parsing half an event now and half as junk later
                # (which dropped the event entirely).
                pending += chunk
                if len(pending) > 1048576:
                    pending = ""
                    discarding = True
                continue
            line = pending + chunk
            pending = ""
            if carry:
                # T15: first complete line after rotation. If it is
                # a real event on its own, the new file started
                # fresh and the fragment is discarded; otherwise
                # try fragment+line (the split event's remainder).
                alone = parse_line(line, cfg)
                if not alone or alone.get("event_type") == "info":
                    combined = carry + line
                    if parse_line(combined, cfg):
                        line = combined
                carry = ""
            if follow:
                _drain_retry_queue()
            try:
                _process_line(line,
                              insert_attempts=2 if follow else 4)
            except Exception as e:
                # One poisoned line / DB hiccup / broken alerts path
                # must never kill the detector for every later line.
                # T14: transient DB failures in follow mode queue
                # for retry instead of losing the event permanently;
                # run-once keeps skip-loudly + reprocess recovery.
                try:
                    conn.rollback()
                except Exception:
                    pass
                if follow and _transient_db_error(e):
                    _enqueue_retry(line)
                    print(f"Tripwr: queueing line in {path} for "
                          f"retry after DB failure: "
                          f"{_sanitize(str(e))[:200]}",
                          file=sys.stderr)
                else:
                    print(f"Tripwr: skipping unprocessable line in "
                          f"{path}: {_sanitize(str(e))[:200]}",
                          file=sys.stderr)
    finally:
        fh.close()

def summary(conn):
    """Human-readable roll-up of stored events and alerts."""
    lines = ["Tripwr summary", "=" * 40]
    total = conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
    lines.append(f"Events stored: {total}")
    # LIMIT + slice: a poisoned DB with millions of distinct
    # event_types (or one megabyte-long value) must not turn
    # --summary into an unbounded dump.
    for event_type, count in conn.execute(
            "SELECT event_type, COUNT(*) FROM logs"
            " GROUP BY event_type ORDER BY COUNT(*) DESC LIMIT 50"):
        lines.append(f"  {_sanitize(str(event_type))[:128]}: {count}")
    alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    lines.append(f"Alerts raised: {alerts}")
    for severity, alert_type, count in conn.execute(
            "SELECT severity, alert_type, COUNT(*) FROM alerts"
            " GROUP BY severity, alert_type ORDER BY COUNT(*) DESC"
            " LIMIT 50"):
        lines.append(f"  [{_sanitize(str(severity))[:32]}] "
                     f"{_sanitize(str(alert_type))[:128]}: {count}")
    agents = conn.execute(
        "SELECT agent_id, COUNT(*) FROM logs WHERE agent_id IS NOT NULL"
        " AND outcome = 'denied' GROUP BY agent_id"
        " ORDER BY COUNT(*) DESC LIMIT 5").fetchall()
    if agents:
        lines.append("Most-denied agents:")
        lines += [f"  {_sanitize(str(a))[:128]}: {c} denials"
                  for a, c in agents]
    ips = conn.execute(
        "SELECT src_ip, COUNT(*) FROM logs WHERE event_type = 'failed_login'"
        " GROUP BY src_ip ORDER BY COUNT(*) DESC LIMIT 5").fetchall()
    if ips:
        lines.append("Top failed-login sources:")
        lines += [f"  {_sanitize(str(ip))[:64]}: {c}" for ip, c in ips]
    return "\n".join(lines)


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys: with plain
    safe_load, "auto_revoke_enabled: false" followed later by
    "auto_revoke_enabled: true" silently enables revocation."""


def _strict_mapping(loader, node):
    seen = set()
    for key_node, _ in node.value:
        if key_node.tag in ("tag:yaml.org,2002:value",
                            "tag:yaml.org,2002:merge"):
            continue
        key = loader.construct_object(key_node, deep=True)
        try:
            duplicate = key in seen
        except TypeError:
            duplicate = False
        if duplicate:
            raise ValueError(f"config: duplicate key {key!r}")
        seen.add(key) if not isinstance(key, (list, dict)) else None
    loader.flatten_mapping(node)  # resolve << merge keys
    return yaml.SafeLoader.construct_mapping(loader, node, deep=True)


_StrictLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _strict_mapping)


def load_config(path):
    st = os.stat(path)
    if not _stat.S_ISREG(st.st_mode):
        raise ValueError("config: not a regular file")
    if st.st_size > 1048576:
        raise ValueError("config: file too large")
    with open(path) as f:
        cfg = yaml.load(f, Loader=_StrictLoader) or {}
    if not isinstance(cfg, dict):
        raise ValueError("config: top level must be a mapping")
    cfg.setdefault("db_file", "tripwr.db")
    cfg.setdefault("log_files", ["logs/auth.log"])
    cfg.setdefault("failed_login_threshold", 5)
    cfg.setdefault("failed_login_window_seconds", 60)
    cfg.setdefault("alerts_file", "alerts.txt")
    cfg.setdefault("alerts_json_file", "alerts.jsonl")
    cfg.setdefault("agent_denial_threshold", 3)
    cfg.setdefault("scope_probing_threshold", 3)
    cfg.setdefault("agent_window_seconds", 300)
    cfg.setdefault("agent_token_velocity_threshold", 20)
    cfg.setdefault("agent_token_velocity_window_seconds", 60)
    cfg.setdefault("rate_limit_threshold", 3)
    cfg.setdefault("audit_signing_key_env", "SCOPR_AUDIT_SIGNING_KEY")
    for key in ("failed_login_threshold", "failed_login_window_seconds",
                "agent_denial_threshold", "scope_probing_threshold",
                "agent_window_seconds", "agent_token_velocity_threshold",
                "agent_token_velocity_window_seconds",
                "claim_conflict_threshold", "false_done_threshold",
                "contract_abuse_threshold", "duplicate_session_threshold",
                "claim_warning_threshold", "claim_too_broad_threshold",
                "rate_limit_threshold", "stale_event_seconds",
                "agent_long_window_seconds", "agent_week_window_seconds",
                "scope_probing_long_threshold",
                "scope_probing_week_threshold",
                "scope_probing_aggregate_threshold",
                "agent_denial_long_threshold",
                "claim_conflict_long_threshold",
                "credential_guessing_long_threshold",
                "revoked_reuse_long_threshold",
                "revoked_reuse_multi_agent_threshold",
                "revoked_reuse_multi_window_seconds"):
        value = cfg.get(key)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int) or not (0 < value <= 1000000):
            raise ValueError(
                f"config: {key} must be a positive integer, got {value!r}")
    if not isinstance(cfg.get("audit_signing_key_env"), str) \
            or not cfg["audit_signing_key_env"]:
        raise ValueError("config: audit_signing_key_env must be a non-empty string")
    # Round 7: a quoted "false" is truthy in Python — auto-revoke must
    # only ever be enabled by a real YAML boolean.
    if "auto_revoke_enabled" in cfg \
            and not isinstance(cfg["auto_revoke_enabled"], bool):
        raise ValueError(
            "config: auto_revoke_enabled must be true or false, "
            f"got {cfg['auto_revoke_enabled']!r}")
    for key in ("scopr_base_url", "scopr_admin_key_env"):
        if key in cfg and not isinstance(cfg[key], str):
            raise ValueError(f"config: {key} must be a string")
    if (not isinstance(cfg["log_files"], list) or not cfg["log_files"]
            or len(cfg["log_files"]) > 64
            or not all(isinstance(x, str) and x
                       for x in cfg["log_files"])):
        raise ValueError(
            "config: log_files must be a list of 1-64 paths")
    # Dedupe by real path: the same file via symlink, ./ or ../
    # spellings tailed twice is waste and double alert pressure.
    seen_real, deduped = set(), []
    for lf in cfg["log_files"]:
        real = os.path.realpath(lf)
        if real not in seen_real:
            seen_real.add(real)
            deduped.append(lf)
    cfg["log_files"] = deduped
    if not isinstance(cfg["db_file"], str) or not cfg["db_file"]:
        raise ValueError("config: db_file must be a non-empty path")
    for key in ("alerts_file", "alerts_json_file"):
        if cfg[key] is not None and (not isinstance(cfg[key], str)
                                     or not cfg[key]):
            raise ValueError(f"config: {key} must be a path or null")
    env_re = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
    for key in ("audit_signing_key_env", "scopr_admin_key_env"):
        if key in cfg and not env_re.match(str(cfg[key])):
            raise ValueError(f"config: {key} must be an environment "
                             "variable name")
    conflict = _env_name_conflict(cfg)
    if conflict:
        raise ValueError(conflict)
    if "scopr_base_url" in cfg and not _valid_base_url(cfg["scopr_base_url"]):
        raise ValueError("config: scopr_base_url must be an http(s) URL "
                         "without userinfo, query or fragment")
    # Alerts appended onto a log being read (feedback loop), onto the
    # DB, or both alert streams onto one file, corrupt all three.
    # realpath, not abspath: a symlink from alerts_file onto a log
    # file otherwise bypasses the feedback-loop check entirely.
    protected = {os.path.realpath(cfg["db_file"])}
    protected.update(os.path.realpath(x) for x in cfg["log_files"])
    seen_alert_paths = set()
    for key in ("alerts_file", "alerts_json_file"):
        if cfg[key]:
            if os.path.exists(cfg[key]) and not os.path.isfile(cfg[key]):
                raise ValueError(
                    f"config: {key} exists and is not a regular file")
            ap = os.path.realpath(cfg[key])
            if ap in protected or ap in seen_alert_paths:
                raise ValueError(
                    f"config: {key} must differ from db_file, log_files "
                    "and the other alerts file")
            seen_alert_paths.add(ap)
    return cfg


def main():
    parser = argparse.ArgumentParser(
        description="Tripwr, log-based anomaly detector "
                    "(SSH + AI-agent telemetry)")
    parser.add_argument("--config", "-c", default="config.yaml",
                        help="Path to config.yaml")
    parser.add_argument("--run-once", action="store_true",
                        help="Process the log files once and exit")
    parser.add_argument("--tail", action="store_true",
                        help="Follow logs like tail -f, process new lines")
    parser.add_argument("--summary", action="store_true",
                        help="Print an event/alert summary and exit")
    parser.add_argument("--version", action="store_true",
                        help="Print version and exit")
    args = parser.parse_args()
    if args.version:
        print(f"Tripwr {__version__}")
        return

    try:
        cfg = load_config(args.config)
    except (OSError, ValueError, yaml.YAMLError) as e:
        print(f"Tripwr: {e}", file=sys.stderr)
        sys.exit(2)
    try:
        conn = init_db(cfg["db_file"])
    except sqlite3.DatabaseError as e:
        print(f"Tripwr: database {cfg['db_file']} is corrupt or "
              f"unreadable ({e}). Move it aside and restart to rebuild.",
              file=sys.stderr)
        sys.exit(2)
    if args.summary:
        try:
            print(summary(conn))
        except sqlite3.DatabaseError as e:
            print(f"Tripwr: database {cfg['db_file']} is corrupt or "
                  f"unreadable ({e}). Move it aside and restart to "
                  "rebuild.", file=sys.stderr)
            sys.exit(2)
        return
    signing_key = _audit_signing_key(cfg)
    if signing_key is None:
        print("Tripwr: no audit signing key in "
              f"${cfg.get('audit_signing_key_env')}: unsigned Scopr "
              "audit lines are accepted (trusted log file only); "
              "Witnesr events alert but can never auto-revoke.",
              file=sys.stderr)
    elif not signing_key:
        print(f"Tripwr: ${cfg.get('audit_signing_key_env')} is set but "
              "empty: all Scopr audit lines will be quarantined.",
              file=sys.stderr)

    existing = []
    for lf in cfg["log_files"]:
        if not os.path.exists(lf):
            print(f"Log file {lf} not found, skipping")
            continue
        existing.append(lf)
    if args.tail and len(existing) > 1:
        # Follow every file concurrently (one DB connection each);
        # sequentially, the first --tail would block the rest forever
        # and events in later logs would never be seen.
        import threading
        threads = []
        for lf in existing:
            def _follow(path=lf):
                try:
                    process_file(path, init_db(cfg["db_file"]), cfg,
                                 follow=True)
                except (OSError, sqlite3.DatabaseError) as e:
                    print(f"Tripwr: cannot follow {path}: {e}",
                          file=sys.stderr)
            t = threading.Thread(target=_follow, daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join()
        return
    for lf in existing:
        try:
            process_file(lf, conn, cfg, follow=args.tail)
        except OSError as e:
            # One unreadable/directory/vanished log must not stop
            # processing of the remaining files.
            print(f"Tripwr: cannot read log file {lf}: {e}",
                  file=sys.stderr)


if __name__ == "__main__":
    main()
