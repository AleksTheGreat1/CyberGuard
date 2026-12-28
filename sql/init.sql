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
