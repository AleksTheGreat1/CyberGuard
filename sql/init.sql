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
