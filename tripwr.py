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
import time
import sys
import urllib.request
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
    reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_logs_event_ts ON logs(event_type, ts_epoch);
CREATE INDEX IF NOT EXISTS idx_logs_ip_ts ON logs(src_ip, ts_epoch);
-- event_id/agent indexes are created by init_db() after migration

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_epoch INTEGER NOT NULL,
    ts_iso TEXT NOT NULL,
    alert_type TEXT,
    details TEXT,
    severity TEXT NOT NULL DEFAULT 'medium',
    agent_id TEXT,
    src_ip TEXT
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
                     ("authenticated", "INTEGER")]:
        _ensure_column(conn, "logs", col, ddl)
    for col, ddl in [("severity", "TEXT NOT NULL DEFAULT 'medium'"),
                     ("agent_id", "TEXT"), ("src_ip", "TEXT")]:
        _ensure_column(conn, "alerts", col, ddl)
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_logs_event_id "
        "ON logs(event_id) WHERE event_id IS NOT NULL")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_logs_agent_ts "
        "ON logs(agent_id, ts_epoch)")
    conn.commit()
    for suffix in ("", "-wal", "-shm"):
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
FAILED_LOGIN_RE = re.compile(
    r"^Failed\s+(?:password|publickey|keyboard-interactive(?:/pam)?|"
    r"gssapi-with-mic|hostbased)\s+for(?:\s+invalid\s+user)?\s+"
    r"(?P<user>\S+)\s+from\s+(?P<ip>[0-9A-Fa-f:.]+(?:%[\w.-]+)?)")

# Control chars, ANSI escapes, bidi/zero-width tricks and lone
# surrogates (JSON "\ud800") must never reach the DB, alerts file or
# the operator's terminal: surrogates crash sqlite/print outright,
# ESC is terminal injection, zero-width/bidi split one agent identity
# into several below-threshold ones.
_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f"
    r"\u202a-\u202e\u2060\ufeff\ud800-\udfff]")


def _sanitize(text, keep_newline=False):
    if not keep_newline:
        text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return _CONTROL_RE.sub("", text)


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


def _parse_ts(ts):
    """ISO timestamp -> epoch, or None if unparseable.

    Naive timestamps are read as UTC (not host-local time, which
    would shift events by the host's offset and could push a fresh
    burst outside the stale-event guard). Future dates clamp to now
    so they cannot poison detection windows."""
    if not isinstance(ts, str) or not ts.strip():
        return None
    try:
        dt = datetime.fromisoformat(ts.strip().replace("Z", "+00:00")
                                    .replace("z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        epoch = int(dt.timestamp())
    except (OverflowError, OSError, ValueError):
        return None
    return min(epoch, now_epoch() + 300) if epoch <= now_epoch() + 300 \
        else now_epoch()


def _audit_signing_key(cfg):
    env = (cfg or {}).get("audit_signing_key_env", "SCOPR_AUDIT_SIGNING_KEY")
    if not isinstance(env, str) or not env:
        return None
    return os.environ.get(env) or None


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


def parse_scopr_line(line, cfg=None):
    """Parse a Scopr structured JSON audit line (v0.3.0 telemetry).

    Signed audit stream (Suite v4): when a signing key is configured
    (env named by cfg audit_signing_key_env, default
    SCOPR_AUDIT_SIGNING_KEY), forged or unsigned lines are quarantined as
    scopr:audit_signature_invalid — they alert but can never trigger
    detection rules or auto-revocation. No key configured = unsigned
    stream accepted (backward compatible, log file must be trusted).
    """
    try:
        rec = json.loads(line)
    except (ValueError, TypeError, RecursionError):
        # Deeply nested JSON raises RecursionError, not ValueError:
        # one crafted line must not kill the detector.
        return None
    if not isinstance(rec, dict) \
            or not isinstance(rec.get("event_type"), str) \
            or not isinstance(rec.get("agent_id"), str):
        return None
    key = _audit_signing_key(cfg)
    if key and not _verify_audit_signature(rec, key):
        return {
            "ts_epoch": now_epoch(), "ts_iso": iso_now(),
            "event_type": "scopr:audit_signature_invalid",
            "src_ip": None, "username": None,
            "message": "Forged or unsigned Scopr audit line quarantined",
            "raw": _sanitize(line, keep_newline=True)[:8192],
            # Hash of the raw line, never the claimed event_id: a forged
            # line must not poison dedupe for the genuine event.
            "event_id": hashlib.sha256(
                line.encode("utf-8", "replace")).hexdigest(),
            "agent_id": _s(rec.get("agent_id")) or "unknown",
            "outcome": "denied", "scope": None,
            "reason": "audit_signature_invalid",
        }
    ts_epoch = _parse_ts(rec.get("timestamp"))
    if ts_epoch is None:
        # Unparseable/missing timestamp: fail closed. Treating it as
        # "now" (the old behaviour) made a replayed historic log with
        # a mangled timestamp look fresh and auto-revoke agents.
        # Epoch 0 still alerts relative to its peers, but the
        # stale-event guard blocks revocation.
        ts_epoch, ts_iso = 0, "1970-01-01T00:00:00+00:00"
    else:
        ts_iso = _s(rec.get("timestamp"), 64)
    details = rec.get("details")
    if not isinstance(details, dict):
        details = {}
    # Normalise case/whitespace on the fields rules match on: an
    # "AGENT_REVOKED" / " Denied " variant must not slip past the
    # unauthenticated-reason guard into the auto-revoke path, and
    # " victim " must not split one agent under the threshold.
    reason = _s(details.get("reason"))
    # "agent-revoked" / "agent revoked" are the same reason.
    reason = re.sub(r"[\s-]+", "_", reason.lower()) if reason else None
    outcome = _s(rec.get("outcome"), 32)
    return {
        "ts_epoch": ts_epoch, "ts_iso": ts_iso,
        "event_type": "scopr:" + re.sub(
            r"[\s-]+", "_", (_s(rec["event_type"]) or "unknown").lower()),
        "src_ip": None, "username": None,
        "message": _s(rec.get("description", ""), 2000) or "",
        "raw": _sanitize(line, keep_newline=True)[:8192],
        "event_id": _s(rec.get("event_id")) or hashlib.sha256(
            line.encode("utf-8", "replace")).hexdigest(),
        "agent_id": _s(rec.get("agent_id")),
        "outcome": outcome.lower() if outcome else None,
        "scope": _s(rec.get("scope")),
        "reason": reason,
        # Was the caller authenticated as this agent? Only a real JSON
        # true counts: "false"/0/missing on a proof-failure reason
        # (pop_*, obsolete/revoked token) is an unauthenticated caller
        # naming a victim, never grounds to auto-revoke them.
        "authenticated": (True if details.get("authenticated") is True
                          else False if ("authenticated" in details
                                         or reason in
                                         UNAUTHENTICATED_REASONS)
                          else None),
    }

def parse_line(line, cfg=None):
    # A BOM (start of file, or concatenated logs) must not make a
    # JSON/syslog line unparseable and silently dropped.
    line = line.strip().lstrip("\ufeff").strip()
    if line.startswith("{"):
        parsed = parse_scopr_line(line, cfg)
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
    m = SYSLOG_RE.match(line)
    if m:
        msg = m.group("msg")
        # Build a timestamp with current year
        month_str = m.group("month")
        day = int(m.group("day"))
        timestr = m.group("time")
        year = datetime.now(timezone.utc).year
        ts_dt = None
        for yr in (year, year - 1):
            try:
                ts_dt = datetime.strptime(
                    f"{month_str} {day} {yr} {timestr} +0000",
                    "%b %d %Y %H:%M:%S %z")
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
        fm = FAILED_LOGIN_RE.search(msg)
        # Only sshd can report an SSH failed login: any other daemon
        # (or user-controlled app log) emitting the same text must
        # not frame an IP. sshd-session is the modern OpenSSH name.
        proc = re.split(r"[\[\s]", m.group("proc"), 1)[0]
        if fm and proc.startswith("sshd"):
            try:
                ip = ipaddress.ip_address(fm.group("ip").split("%")[0])
            except ValueError:
                ip = None  # 999.1.1.1, 01.2.3.4, 1.2.3.4. : not real
            if ip is not None:
                # Canonical form: ::ffff:1.2.3.4, FE80::1 and
                # 0:0:...:1 must count as the same source as
                # 1.2.3.4 / fe80::1 / ::1, not split under threshold.
                mapped = getattr(ip, "ipv4_mapped", None)
                return {"ts_epoch": ts_epoch, "ts_iso": ts_iso,
                        "event_type": "failed_login",
                        "src_ip": str(mapped or ip),
                        "username": _s(fm.group("user")),
                        "message": _sanitize(msg)[:2000], "raw": raw,
                        "event_id": fingerprint}
        return {"ts_epoch": ts_epoch, "ts_iso": ts_iso, "event_type": "info",
                "src_ip": None, "username": None,
                "message": _sanitize(msg)[:2000], "raw": raw,
                "event_id": fingerprint}
    # fallback, unknown line
    return None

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
        ts_epoch = int(entry["ts_epoch"])
    except (TypeError, ValueError, OverflowError):
        ts_epoch = 0
    # Clamp into sqlite's range: an absurd epoch must not crash insert.
    ts_epoch = max(0, min(ts_epoch, 4102444800))  # 1970..2100
    cur = conn.cursor()
    cur.execute(
        "INSERT OR IGNORE INTO logs (ts_epoch, ts_iso, event_type, src_ip,"
        " username, message, raw, event_id, agent_id, outcome, scope, reason,"
        " authenticated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (ts_epoch, _s(entry.get("ts_iso"), 64) or iso_now(),
         (_s(entry.get("event_type")) or "").lower() or None,
         _s(entry.get("src_ip"), 64),
         _s(entry.get("username")),
         _sanitize(str(entry.get("message") or ""))[:2000],
         _sanitize(str(raw), keep_newline=True)[:8192], event_id,
         _s(entry.get("agent_id")),
         (_s(entry.get("outcome"), 32) or "").lower() or None,
         _s(entry.get("scope")),
         re.sub(r"[\s-]+", "_",
                (_s(entry.get("reason")) or "").lower()) or None,
         None if entry.get("authenticated") is None
         else int(bool(entry["authenticated"]))))
    conn.commit()
    return cur.lastrowid if cur.rowcount else None


def _window_max_count(conn, where, params, ts, window, threshold,
                      distinct_col=None):
    """Largest number of matching rows in any `window`-second span
    that contains ts (or distinct values of distinct_col).

    Counting only backwards from the newest-inserted event (the old
    behaviour) was evadable by delivering a burst out of order:
    reverse-chronological lines each saw only themselves. Fast path
    first: the backward/forward counts settle in-order bursts; the
    two-pointer scan only runs when neither reaches threshold, so
    its row count is bounded by ~2*threshold."""
    def _count(lo, hi):
        if distinct_col:
            q = (f"SELECT COUNT(DISTINCT {distinct_col}) FROM logs"
                 f" WHERE {where} AND ts_epoch >= ? AND ts_epoch <= ?")
        else:
            q = (f"SELECT COUNT(*) FROM logs WHERE {where}"
                 " AND ts_epoch >= ? AND ts_epoch <= ?")
        return conn.execute(q, params + (lo, hi)).fetchone()[0]
    best = max(_count(ts - window, ts), _count(ts, ts + window))
    if best >= threshold or threshold > 20000:
        return best
    cols = "ts_epoch" + (f", {distinct_col}" if distinct_col else "")
    rows = conn.execute(
        f"SELECT {cols} FROM logs WHERE {where}"
        " AND ts_epoch >= ? AND ts_epoch <= ? ORDER BY ts_epoch",
        params + (ts - window, ts + window)).fetchall()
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
    return best


def raise_alert(conn, alert_type, details, alerts_file=None,
                severity="medium", agent_id=None, src_ip=None,
                alerts_json_file=None):
    ts_epoch = now_epoch()
    ts_iso = iso_now()
    # Sanitise everything that reaches the terminal / alert files /
    # DB: no ANSI escapes, control chars, surrogates or forged
    # extra "[ALERT...]" lines via embedded newlines.
    alert_type = _s(alert_type) or "alert"
    severity = _s(severity, 32) or "medium"
    agent_id = _s(agent_id)
    src_ip = _s(src_ip, 64)
    details = _sanitize(str(details))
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
    recent = cur.execute(
        "SELECT COUNT(*) FROM alerts WHERE alert_type = ?"
        " AND COALESCE(agent_id,'') = COALESCE(?,'')"
        " AND COALESCE(src_ip,'') = COALESCE(?,'')"
        " AND ts_epoch >= ?",
        (alert_type, agent_id, src_ip, ts_epoch - 60)).fetchone()[0]
    if recent:
        if began:
            conn.rollback()
        return False
    cur.execute(
        "INSERT INTO alerts (ts_epoch, ts_iso, alert_type, details, severity,"
        " agent_id, src_ip) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (ts_epoch, ts_iso, alert_type, details, severity, agent_id, src_ip))
    conn.commit()
    text = f"[ALERT:{severity}] {ts_iso} {alert_type}: {details}"
    print(text, flush=True)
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
                with open(path, "a") as f:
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


REVOKED_REASONS = {"agent_revoked", "token_version_obsolete"}
# Proof-failure reasons: caller held at most a stolen/old token, not
# the agent secret or PoP key. Alert only, never auto-revoke.
UNAUTHENTICATED_REASONS = REVOKED_REASONS | {
    "invalid_agent_secret", "pop_missing", "pop_invalid", "pop_stale",
    "pop_replay", "pop_binding_mismatch", "invalid_token",
    "token_expired"}


# --- Closed loop: Tripwr -> Scopr automatic revocation ---
_auto_revoked_agents = set()
_recent_revokes = {}
_pending_revokes = {}  # agent -> first failed-revoke epoch

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects with the admin key attached."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_no_redirect(req, timeout=5):
    return urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout)


def _valid_base_url(base):
    """Scopr base URL must be plain http(s)://host[:port][/path]:
    no userinfo (http://127.0.0.1@evil/ sends the admin key to
    evil), no query/fragment smuggling."""
    if not isinstance(base, str) or not base.strip():
        return False
    try:
        u = urllib.parse.urlparse(base.strip())
    except ValueError:
        return False
    return (u.scheme in ("http", "https") and bool(u.netloc)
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
    key_env = cfg.get("scopr_admin_key_env", "SCOPR_ADMIN_KEY")
    if not isinstance(key_env, str) or not key_env:
        return False
    admin_key = os.environ.get(key_env, "")
    if not admin_key:
        return False
    # quote() leaves "." unescaped: agent ".." would become the path
    # /agents/../revoke and could be normalised to a different route.
    agent_path = urllib.parse.quote(str(agent_id), safe="").replace(
        ".", "%2E")
    req = urllib.request.Request(
        f"{base}/agents/{agent_path}/revoke",
        data=b"", method="POST",
        headers={"X-Admin-Key": admin_key})
    try:
        with _open_no_redirect(req, timeout=5) as resp:
            ok = 200 <= resp.status < 300
    except Exception:
        return False
    return ok


def detect_agent_anomalies(conn, entry, cfg, alerts_file=None,
                           alerts_json_file=None):
    """Rules over Scopr audit telemetry: AI-agent behaviour detection."""
    agent = _s(entry.get("agent_id"))
    event_type = (_s(entry.get("event_type")) or "").lower()
    if not event_type.startswith("scopr:") or not agent:
        return
    entry = dict(entry, agent_id=agent, event_type=event_type,
                 outcome=(_s(entry.get("outcome"), 32) or "").lower()
                 or None,
                 reason=re.sub(r"[\s-]+", "_",
                               (_s(entry.get("reason")) or "").lower())
                 or None)
    cfg = cfg or {}
    window = _cfg_int(cfg, "agent_window_seconds", 300)
    ts = entry["ts_epoch"]

    def fire(alert_type, details, severity):
        # Round 7: revoke only when the alert actually fired (not on
        # deduped repeats), but DO revoke again on a later fresh burst
        # — an admin-reactivated agent that misbehaves again must not
        # be immune because Tripwr revoked it once in this process.
        fired = raise_alert(conn, alert_type, details,
                            alerts_file=alerts_file, severity=severity,
                            agent_id=agent,
                            alerts_json_file=alerts_json_file)
        # Historic-log replay: re-feeding an old signed audit log into a
        # fresh Tripwr must not revoke agents for last month's events.
        stale = entry["ts_epoch"] < now_epoch() - _cfg_int(
            cfg, "stale_event_seconds", 900)
        # Prune so rotating agent_ids cannot grow these dicts forever
        # in a long-lived --tail process.
        for _a in [a for a, t in _recent_revokes.items()
                   if t <= now_epoch() - 60]:
            del _recent_revokes[_a]
        for _a in [a for a, t in _pending_revokes.items()
                   if t <= now_epoch() - 600]:
            del _pending_revokes[_a]
        # If Scopr was briefly down when the burst fired, the 60s
        # alert dedupe would otherwise suppress every retry and the
        # rogue would stay unrevoked. Retry on later rule hits for
        # up to 10 minutes, even when the alert itself is deduped.
        want_revoke = severity in ("high", "critical") and not stale \
            and agent not in _recent_revokes \
            and (fired or agent in _pending_revokes)
        if want_revoke and cfg.get("auto_revoke_enabled") is True:
            if revoke_agent_via_scopr(agent, cfg):
                _recent_revokes[agent] = now_epoch()
                _pending_revokes.pop(agent, None)
                raise_alert(conn, "agent_auto_revoked",
                            f"Tripwr automatically revoked agent {agent} "
                            f"via Scopr after {alert_type}",
                            alerts_file=alerts_file, severity="critical",
                            agent_id=agent,
                            alerts_json_file=alerts_json_file)
            else:
                _pending_revokes.setdefault(agent, now_epoch())

    # Quarantined forged/unsigned audit lines: alert, never auto-revoke
    # (the claimed agent_id is attacker-controlled).
    if entry["event_type"] == "scopr:audit_signature_invalid":
        # Dedupe globally (agent_id=None): the claimed agent is
        # attacker-controlled, so rotating it must not mint an alert
        # (and a DB row / alerts-file line) per forged log line.
        raise_alert(conn, "audit_signature_invalid",
                    "Forged or unsigned Scopr audit line quarantined; "
                    "not acted on", alerts_file=alerts_file,
                    severity="high", agent_id=None,
                    alerts_json_file=alerts_json_file)
        return

    # Unauthenticated denials (wrong secret for a claimed agent_id) are
    # credential guessing, not the victim misbehaving: alert, never
    # auto-revoke, and never count toward the victim's denial burst.
    if entry.get("authenticated") is False \
            or entry.get("reason") in UNAUTHENTICATED_REASONS:
        if entry.get("reason") in REVOKED_REASONS:
            # Alert critical, never auto-revoke: an old/stolen token
            # replayed after reactivation must not kill the agent again.
            raise_alert(conn, "revoked_agent_activity",
                        f"Agent {agent} presented credentials after "
                        f"revocation ({entry['reason']}) - alert only, "
                        f"caller was unauthenticated",
                        alerts_file=alerts_file, severity="critical",
                        agent_id=agent, alerts_json_file=alerts_json_file)
            return
        threshold = _cfg_int(cfg, "agent_denial_threshold", 3)
        count = _window_max_count(
            conn, "agent_id = ? AND authenticated = 0", (agent,),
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
        threshold = _cfg_int(cfg, "agent_denial_threshold", 3)
        count = _window_max_count(
            conn, "agent_id = ? AND outcome = 'denied'"
            " AND COALESCE(authenticated, 1) != 0"
            " AND COALESCE(reason, '') != 'invalid_agent_secret'",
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
            " AND COALESCE(reason, '') != 'invalid_agent_secret'"
            " AND scope IS NOT NULL",
            (agent,), ts, window, probe_threshold, distinct_col="scope")
        if scopes >= probe_threshold:
            fire("agent_scope_probing",
                 f"Agent {agent} denied across {scopes} distinct scopes in "
                 f"{window} seconds - possible scope probing", "high")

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


def process_file(path, conn, cfg, follow=False):
    cfg = cfg or {}
    alerts_file = cfg.get("alerts_file")
    alerts_json_file = cfg.get("alerts_json_file")
    fh = _open_log(path)
    pending = ""       # partial line held back in follow mode
    discarding = False  # inside an oversized line, skip to newline
    try:
        inode = os.fstat(fh.fileno()).st_ino
        if follow:
            fh.seek(0, os.SEEK_END)
        while True:
            chunk = fh.readline(1048577)
            if len(chunk) > 1048576:
                # Oversized line: discard the rest in bounded chunks,
                # never buffer an unbounded line in memory.
                pending = ""
                while chunk and not chunk.endswith("\n"):
                    chunk = fh.readline(65536)
                continue
            if not chunk:
                if not follow:
                    break
                time.sleep(0.5)
                try:
                    st = os.stat(path)
                except OSError:
                    continue  # rotated away, not yet recreated
                # Log rotation/truncation: reopen instead of silently
                # following a dead inode forever.
                if st.st_ino != inode or (
                        fh.encoding.startswith("utf-8")
                        and st.st_size < fh.tell()):
                    try:
                        new_fh = _open_log(path)
                    except OSError:
                        continue
                    fh.close()
                    fh = new_fh
                    inode = os.fstat(fh.fileno()).st_ino
                    pending = ""
                    discarding = False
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
            try:
                parsed = parse_line(line, cfg)
                if parsed and insert_log(conn, parsed) is not None:
                    detect_failed_login_threshold(
                        conn, parsed,
                        _cfg_int(cfg, "failed_login_threshold", 5),
                        _cfg_int(cfg, "failed_login_window_seconds", 60),
                        alerts_file=alerts_file,
                        alerts_json_file=alerts_json_file)
                    detect_agent_anomalies(
                        conn, parsed, cfg, alerts_file=alerts_file,
                        alerts_json_file=alerts_json_file)
            except Exception as e:
                # One poisoned line / DB hiccup / broken alerts path
                # must never kill the detector for every later line.
                try:
                    conn.rollback()
                except Exception:
                    pass
                print(f"Tripwr: skipping unprocessable line in {path}: "
                      f"{_sanitize(str(e))[:200]}", file=sys.stderr)
    finally:
        fh.close()

def summary(conn):
    """Human-readable roll-up of stored events and alerts."""
    lines = ["Tripwr summary", "=" * 40]
    total = conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
    lines.append(f"Events stored: {total}")
    for event_type, count in conn.execute(
            "SELECT event_type, COUNT(*) FROM logs"
            " GROUP BY event_type ORDER BY COUNT(*) DESC"):
        lines.append(f"  {_sanitize(str(event_type))}: {count}")
    alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    lines.append(f"Alerts raised: {alerts}")
    for severity, alert_type, count in conn.execute(
            "SELECT severity, alert_type, COUNT(*) FROM alerts"
            " GROUP BY severity, alert_type ORDER BY COUNT(*) DESC"):
        lines.append(f"  [{_sanitize(str(severity))}] "
                     f"{_sanitize(str(alert_type))}: {count}")
    agents = conn.execute(
        "SELECT agent_id, COUNT(*) FROM logs WHERE agent_id IS NOT NULL"
        " AND outcome = 'denied' GROUP BY agent_id"
        " ORDER BY COUNT(*) DESC LIMIT 5").fetchall()
    if agents:
        lines.append("Most-denied agents:")
        lines += [f"  {_sanitize(str(a))}: {c} denials"
                  for a, c in agents]
    ips = conn.execute(
        "SELECT src_ip, COUNT(*) FROM logs WHERE event_type = 'failed_login'"
        " GROUP BY src_ip ORDER BY COUNT(*) DESC LIMIT 5").fetchall()
    if ips:
        lines.append("Top failed-login sources:")
        lines += [f"  {_sanitize(str(ip))}: {c}" for ip, c in ips]
    return "\n".join(lines)


def load_config(path):
    with open(path) as f:
        cfg = yaml.safe_load(f) or {}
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
                "rate_limit_threshold", "stale_event_seconds"):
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
            or not all(isinstance(x, str) and x for x in cfg["log_files"])):
        raise ValueError("config: log_files must be a non-empty list of paths")
    # Dedupe: tailing the same file twice is pure waste/confusion.
    cfg["log_files"] = list(dict.fromkeys(cfg["log_files"]))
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
    if "scopr_base_url" in cfg and not _valid_base_url(cfg["scopr_base_url"]):
        raise ValueError("config: scopr_base_url must be an http(s) URL "
                         "without userinfo, query or fragment")
    # Alerts appended onto a log being read (feedback loop), onto the
    # DB, or both alert streams onto one file, corrupt all three.
    protected = {os.path.abspath(cfg["db_file"])}
    protected.update(os.path.abspath(x) for x in cfg["log_files"])
    seen_alert_paths = set()
    for key in ("alerts_file", "alerts_json_file"):
        if cfg[key]:
            ap = os.path.abspath(cfg[key])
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
        print(summary(conn))
        return
    if not _audit_signing_key(cfg):
        print("Tripwr: no audit signing key in "
              f"${cfg.get('audit_signing_key_env')}: unsigned Scopr "
              "audit lines are accepted (trusted log file only).",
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
                except OSError as e:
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
