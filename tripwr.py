# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.

# Tripwr - Lightweight Python log analyzer and anomaly detector
# v0.2.x: Scopr audit-telemetry ingestion and AI-agent behaviour detection.
import hashlib
import hmac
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
    try:
        os.chmod(db_file, 0o600)  # alerts/logs name agents; was 0640
    except OSError:
        pass
    return conn


# Parse syslog and simple CSV-like ISO lines
SYSLOG_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:]+):\s+(?P<msg>.*)$")
FAILED_LOGIN_RE = re.compile(
    r"^Failed password for(?: invalid user)?\s+(?P<user>\S+) "
    r"from (?P<ip>[0-9A-Fa-f:.]+)")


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
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False).encode("utf-8")
    expected = hmac.new(key.encode("utf-8"), canonical,
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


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
    except (ValueError, TypeError):
        return None
    if not isinstance(rec, dict) or "event_type" not in rec or "agent_id" not in rec:
        return None
    key = _audit_signing_key(cfg)
    if key and not _verify_audit_signature(rec, key):
        agent = rec.get("agent_id")
        return {
            "ts_epoch": now_epoch(), "ts_iso": iso_now(),
            "event_type": "scopr:audit_signature_invalid",
            "src_ip": None, "username": None,
            "message": "Forged or unsigned Scopr audit line quarantined",
            "raw": line[:65536],
            # Hash of the raw line, never the claimed event_id: a forged
            # line must not poison dedupe for the genuine event.
            "event_id": hashlib.sha256(line.encode()).hexdigest(),
            "agent_id": agent[:128] if isinstance(agent, str) else "unknown",
            "outcome": "denied", "scope": None,
            "reason": "audit_signature_invalid",
        }
    ts = rec.get("timestamp", "")
    try:
        ts_epoch = int(
            datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp())
    except Exception:
        ts_epoch, ts = now_epoch(), iso_now()
    if ts_epoch > now_epoch() + 300:
        # Future-dated log lines must not poison detection windows.
        ts_epoch = now_epoch()
    details = rec.get("details")
    if not isinstance(details, dict):
        details = {}
    def _s(v, limit=128):
        if v is None:
            return None
        return (v if isinstance(v, str) else str(v))[:limit]
    return {
        "ts_epoch": ts_epoch, "ts_iso": ts,
        "event_type": "scopr:" + str(rec["event_type"])[:128],
        "src_ip": None, "username": None,
        "message": _s(rec.get("description", ""), 2000),
        "raw": line[:65536],
        "event_id": _s(rec.get("event_id")),
        "agent_id": _s(rec.get("agent_id")),
        "outcome": _s(rec.get("outcome"), 32),
        "scope": _s(rec.get("scope")),
        "reason": _s(details.get("reason")),
        # Was the caller authenticated as this agent? Only a real JSON
        # true counts: "false"/0/missing on a proof-failure reason
        # (pop_*, obsolete/revoked token) is an unauthenticated caller
        # naming a victim, never grounds to auto-revoke them.
        "authenticated": (True if details.get("authenticated") is True
                          else False if ("authenticated" in details
                                         or details.get("reason") in
                                         UNAUTHENTICATED_REASONS)
                          else None),
    }


def parse_line(line, cfg=None):
    line = line.strip()
    if line.startswith("{"):
        parsed = parse_scopr_line(line, cfg)
        if parsed:
            return parsed
    # try ISO log style: "2025-09-11T16:51:00Z,INFO,Message"
    if line and "," in line and line[0].isdigit():
        parts = line.split(",", 2)
        if len(parts) >= 3:
            try:
                ts = parts[0]
                ts_epoch = int(datetime.fromisoformat(
                    ts.replace("Z", "+00:00")).timestamp())
                return {"ts_epoch": ts_epoch, "ts_iso": ts,
                        "event_type": "info", "src_ip": None, "username": None,
                        "message": parts[2], "raw": line}
            except Exception:
                pass
    m = SYSLOG_RE.match(line)
    if m:
        msg = m.group("msg")
        # Build a timestamp with current year
        month_str = m.group("month")
        day = int(m.group("day"))
        timestr = m.group("time")
        year = datetime.now().year
        ts_text = f"{month_str} {day} {year} {timestr} +0000"
        try:
            ts_dt = datetime.strptime(ts_text, "%b %d %Y %H:%M:%S %z")
            if ts_dt.timestamp() > now_epoch() + 86400:
                # Year-boundary line (e.g. Dec 31 read on Jan 1): it
                # belongs to last year, not ~a year in the future.
                try:
                    ts_dt = ts_dt.replace(year=year - 1)
                except ValueError:
                    pass
            ts_epoch = int(ts_dt.timestamp())
            if ts_epoch > now_epoch() + 300:
                ts_epoch = now_epoch()
            ts_iso = ts_dt.astimezone(timezone.utc).isoformat()
        except Exception:
            ts_epoch = now_epoch()
            ts_iso = iso_now()
        fm = FAILED_LOGIN_RE.search(msg)
        if fm:
            return {"ts_epoch": ts_epoch, "ts_iso": ts_iso,
                    "event_type": "failed_login", "src_ip": fm.group("ip"),
                    "username": fm.group("user"), "message": msg, "raw": line}
        return {"ts_epoch": ts_epoch, "ts_iso": ts_iso, "event_type": "info",
                "src_ip": None, "username": None, "message": msg, "raw": line}
    # fallback, unknown line
    return None


def insert_log(conn, entry):
    """Insert an event; returns row id, or None if already ingested.

    Idempotency: Scopr events dedupe on their event_id; other lines dedupe
    on a SHA-256 fingerprint of the raw line, so re-running over the same
    log never double-counts.
    """
    event_id = entry.get("event_id") or hashlib.sha256(
        entry["raw"].encode()).hexdigest()
    cur = conn.cursor()
    cur.execute(
        "INSERT OR IGNORE INTO logs (ts_epoch, ts_iso, event_type, src_ip,"
        " username, message, raw, event_id, agent_id, outcome, scope, reason,"
        " authenticated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (entry["ts_epoch"], entry["ts_iso"], entry["event_type"],
         entry.get("src_ip"), entry.get("username"), entry.get("message"),
         entry.get("raw"), event_id, entry.get("agent_id"),
         entry.get("outcome"), entry.get("scope"), entry.get("reason"),
         None if entry.get("authenticated") is None
         else int(bool(entry["authenticated"]))))
    conn.commit()
    return cur.lastrowid if cur.rowcount else None


def raise_alert(conn, alert_type, details, alerts_file=None,
                severity="medium", agent_id=None, src_ip=None,
                alerts_json_file=None):
    ts_epoch = now_epoch()
    ts_iso = iso_now()
    cur = conn.cursor()
    # Dedupe: same alert type for same agent/IP within 60s fires once,
    # so a burst (or replayed log) cannot spam alerts / revoke calls.
    # Applies to global alerts (agent/IP both None) too, so forged-line
    # floods cannot mint an alert per line.
    recent = cur.execute(
        "SELECT COUNT(*) FROM alerts WHERE alert_type = ?"
        " AND COALESCE(agent_id,'') = COALESCE(?,'')"
        " AND COALESCE(src_ip,'') = COALESCE(?,'')"
        " AND ts_epoch >= ?",
        (alert_type, agent_id, src_ip, ts_epoch - 60)).fetchone()[0]
    if recent:
        return False
    cur.execute(
        "INSERT INTO alerts (ts_epoch, ts_iso, alert_type, details, severity,"
        " agent_id, src_ip) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (ts_epoch, ts_iso, alert_type, details, severity, agent_id, src_ip))
    conn.commit()
    clean = lambda v: str(v).replace("\r", " ").replace("\n", " ")
    details = clean(details)
    text = f"[ALERT:{severity}] {ts_iso} {clean(alert_type)}: {details}"
    print(text, flush=True)
    if alerts_file:
        with open(alerts_file, "a") as f:
            f.write(text + "\n")
    if alerts_json_file:
        record = {"timestamp": ts_iso, "alert_type": alert_type,
                  "severity": severity, "agent_id": agent_id,
                  "src_ip": src_ip, "details": details}
        with open(alerts_json_file, "a") as f:
            f.write(json.dumps(record) + "\n")
    return True


def detect_failed_login_threshold(conn, entry, threshold, window_seconds,
                                  alerts_file=None, alerts_json_file=None):
    if entry["event_type"] != "failed_login" or not entry.get("src_ip"):
        return
    cutoff = entry["ts_epoch"] - window_seconds
    cur = conn.cursor()
    cur.execute(
        "SELECT COUNT(*) FROM logs WHERE event_type = ? AND src_ip = ?"
        " AND ts_epoch >= ? AND ts_epoch <= ?",
        ("failed_login", entry["src_ip"], cutoff, entry["ts_epoch"]))
    count = cur.fetchone()[0]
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

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects with the admin key attached."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_no_redirect(req, timeout=5):
    return urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout)


def revoke_agent_via_scopr(agent_id, cfg):
    """POST to Scopr's admin revoke endpoint. Returns True on success.

    Disabled unless cfg auto_revoke_enabled is true. Admin key is read from
    the environment variable named by cfg scopr_admin_key_env
    (default SCOPR_ADMIN_KEY) and is never logged.
    """
    if not cfg.get("auto_revoke_enabled"):
        return False
    base = str(cfg.get("scopr_base_url", "http://127.0.0.1:8000")).rstrip("/")
    key_env = cfg.get("scopr_admin_key_env", "SCOPR_ADMIN_KEY")
    admin_key = os.environ.get(key_env, "")
    if not admin_key:
        return False
    req = urllib.request.Request(
        f"{base}/agents/{urllib.parse.quote(str(agent_id), safe='')}/revoke",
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
    if not entry["event_type"].startswith("scopr:") or not entry.get("agent_id"):
        return
    agent = entry["agent_id"]
    window = cfg.get("agent_window_seconds", 300)
    cutoff = entry["ts_epoch"] - window
    cur = conn.cursor()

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
        stale = entry["ts_epoch"] < now_epoch() - cfg.get(
            "stale_event_seconds", 900)
        recent_revoke = _recent_revokes.get(agent, 0) > now_epoch() - 60
        if fired and severity in ("high", "critical") and not stale \
                and not recent_revoke \
                and revoke_agent_via_scopr(agent, cfg):
            _recent_revokes[agent] = now_epoch()
            raise_alert(conn, "agent_auto_revoked",
                        f"Tripwr automatically revoked agent {agent} "
                        f"via Scopr after {alert_type}",
                        alerts_file=alerts_file, severity="critical",
                        agent_id=agent, alerts_json_file=alerts_json_file)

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
        threshold = cfg.get("agent_denial_threshold", 3)
        count = cur.execute(
            "SELECT COUNT(*) FROM logs WHERE agent_id = ?"
            " AND authenticated = 0"
            " AND ts_epoch >= ? AND ts_epoch <= ?",
            (agent, cutoff, entry["ts_epoch"])).fetchone()[0]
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
        threshold = cfg.get("rate_limit_threshold", 3)
        count = cur.execute(
            "SELECT COUNT(*) FROM logs WHERE agent_id = ?"
            " AND event_type = 'scopr:rate_limited' AND ts_epoch >= ?"
            " AND ts_epoch <= ?",
            (agent, cutoff, entry["ts_epoch"])).fetchone()[0]
        if count >= threshold:
            raise_alert(conn, "agent_rate_limit_flood",
                        f"Agent {agent} hit Scopr rate limits {count} times "
                        f"in {window} seconds - possible flood / credential "
                        f"guessing", alerts_file=alerts_file,
                        severity="high", agent_id=agent,
                        alerts_json_file=alerts_json_file)
        return

    if entry.get("outcome") == "denied":
        threshold = cfg.get("agent_denial_threshold", 3)
        count = cur.execute(
            "SELECT COUNT(*) FROM logs WHERE agent_id = ?"
            " AND outcome = 'denied'"
            " AND COALESCE(authenticated, 1) != 0"
            " AND COALESCE(reason, '') != 'invalid_agent_secret'"
            " AND ts_epoch >= ? AND ts_epoch <= ?",
            (agent, cutoff, entry["ts_epoch"])).fetchone()[0]
        if count >= threshold:
            fire("agent_denial_burst",
                 f"Agent {agent} denied {count} times in {window} seconds",
                 "high")
        # Scope probing: denied across several distinct scopes.
        probe_threshold = cfg.get("scope_probing_threshold", 3)
        scopes = cur.execute(
            "SELECT COUNT(DISTINCT scope) FROM logs WHERE agent_id = ?"
            " AND outcome = 'denied'"
            " AND COALESCE(authenticated, 1) != 0"
            " AND COALESCE(reason, '') != 'invalid_agent_secret'"
            " AND scope IS NOT NULL"
            " AND ts_epoch >= ? AND ts_epoch <= ?",
            (agent, cutoff, entry["ts_epoch"])).fetchone()[0]
        if scopes >= probe_threshold:
            fire("agent_scope_probing",
                 f"Agent {agent} denied across {scopes} distinct scopes in "
                 f"{window} seconds - possible scope probing", "high")

    # --- Agent Referee sabotage signals ---
    # Turf-war behaviour: repeatedly claiming resources another agent holds.
    if entry["event_type"] == "scopr:claim_conflict":
        threshold = cfg.get("claim_conflict_threshold", 3)
        count = cur.execute(
            "SELECT COUNT(*) FROM logs WHERE agent_id = ?"
            " AND event_type = 'scopr:claim_conflict' AND ts_epoch >= ? AND ts_epoch <= ?",
            (agent, cutoff, entry["ts_epoch"])).fetchone()[0]
        if count >= threshold:
            fire("agent_claim_conflict_burst",
                 f"Agent {agent} hit {count} referee claim conflicts in "
                 f"{window} seconds - possible turf-war / sabotage behaviour",
                 "high")

    # Lying about completion: false done claims are never benign twice.
    if entry["event_type"] == "scopr:done_claim_false":
        count = cur.execute(
            "SELECT COUNT(*) FROM logs WHERE agent_id = ?"
            " AND event_type = 'scopr:done_claim_false' AND ts_epoch >= ? AND ts_epoch <= ?",
            (agent, cutoff, entry["ts_epoch"])).fetchone()[0]
        if count >= cfg.get("false_done_threshold", 2):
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
        threshold = cfg.get("contract_abuse_threshold", 3)
        count = cur.execute(
            "SELECT COUNT(*) FROM logs WHERE agent_id = ? AND reason IN"
            " ('contract_budget_exhausted','contract_not_covering',"
            "'contract_inactive','contract_required')"
            " AND ts_epoch >= ? AND ts_epoch <= ?",
            (agent, cutoff, entry["ts_epoch"])).fetchone()[0]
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
            threshold = cfg.get(threshold_key, 3)
            count = cur.execute(
                "SELECT COUNT(*) FROM logs WHERE agent_id = ?"
                " AND event_type = ? AND ts_epoch >= ? AND ts_epoch <= ?",
                (agent, event, cutoff, entry["ts_epoch"])).fetchone()[0]
            if count >= threshold:
                fire(alert,
                     f"Agent {agent} hit {count} {label} in {window} seconds",
                     severity)

    if entry["event_type"] == "scopr:token_issued":
        velocity = cfg.get("agent_token_velocity_threshold", 20)
        vwindow = cfg.get("agent_token_velocity_window_seconds", 60)
        count = cur.execute(
            "SELECT COUNT(*) FROM logs WHERE agent_id = ?"
            " AND event_type = 'scopr:token_issued' AND ts_epoch >= ?"
            " AND ts_epoch <= ?",
            (agent, entry["ts_epoch"] - vwindow, entry["ts_epoch"])).fetchone()[0]
        if count >= velocity:
            fire("agent_token_velocity",
                 f"Agent {agent} minted {count} tokens in {vwindow} seconds",
                 "medium")


def process_file(path, conn, cfg, follow=False):
    alerts_file = cfg.get("alerts_file")
    alerts_json_file = cfg.get("alerts_json_file")
    fh = open(path, "r", errors="replace")
    try:
        inode = os.fstat(fh.fileno()).st_ino
        if follow:
            fh.seek(0, os.SEEK_END)
        while True:
            line = fh.readline(1048577)
            if len(line) > 1048576:
                # Oversized line: discard the rest in bounded chunks,
                # never buffer an unbounded line in memory.
                while line and not line.endswith("\n"):
                    line = fh.readline(65536)
                continue
            if not line:
                if not follow:
                    break
                time.sleep(0.5)
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                # Log rotation/truncation: reopen instead of silently
                # following a dead inode forever.
                if st.st_ino != inode or st.st_size < fh.tell():
                    fh.close()
                    fh = open(path, "r", errors="replace")
                    inode = os.fstat(fh.fileno()).st_ino
                continue
            parsed = parse_line(line, cfg)
            if parsed and insert_log(conn, parsed) is not None:
                detect_failed_login_threshold(
                    conn, parsed, cfg.get("failed_login_threshold", 5),
                    cfg.get("failed_login_window_seconds", 60),
                    alerts_file=alerts_file,
                    alerts_json_file=alerts_json_file)
                detect_agent_anomalies(
                    conn, parsed, cfg, alerts_file=alerts_file,
                    alerts_json_file=alerts_json_file)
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
        lines.append(f"  {event_type}: {count}")
    alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    lines.append(f"Alerts raised: {alerts}")
    for severity, alert_type, count in conn.execute(
            "SELECT severity, alert_type, COUNT(*) FROM alerts"
            " GROUP BY severity, alert_type ORDER BY COUNT(*) DESC"):
        lines.append(f"  [{severity}] {alert_type}: {count}")
    agents = conn.execute(
        "SELECT agent_id, COUNT(*) FROM logs WHERE agent_id IS NOT NULL"
        " AND outcome = 'denied' GROUP BY agent_id"
        " ORDER BY COUNT(*) DESC LIMIT 5").fetchall()
    if agents:
        lines.append("Most-denied agents:")
        lines += [f"  {a}: {c} denials" for a, c in agents]
    ips = conn.execute(
        "SELECT src_ip, COUNT(*) FROM logs WHERE event_type = 'failed_login'"
        " GROUP BY src_ip ORDER BY COUNT(*) DESC LIMIT 5").fetchall()
    if ips:
        lines.append("Top failed-login sources:")
        lines += [f"  {ip}: {c}" for ip, c in ips]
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
    except (OSError, ValueError) as e:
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

    for lf in cfg["log_files"]:
        if not os.path.exists(lf):
            print(f"Log file {lf} not found, skipping")
            continue
        process_file(lf, conn, cfg, follow=args.tail)


if __name__ == "__main__":
    main()
