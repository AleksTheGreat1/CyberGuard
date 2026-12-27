
# CyberGuard - Lightweight Python log analyzer and anomaly detector
import re, sqlite3, argparse, yaml, os, time, sys
from datetime import datetime, timezone

def now_epoch():
    return int(time.time())

def iso_now():
    return datetime.now(timezone.utc).isoformat()

def init_db(db_file):
    conn = sqlite3.connect(db_file, timeout=10)
    cur = conn.cursor()
    cur.executescript(open(os.path.join(os.path.dirname(__file__), 'sql', 'init.sql')).read())
    conn.commit()
    return conn

# Parse syslog and simple CSV-like ISO lines
SYSLOG_RE = re.compile(r'^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^:]+):\s+(?P<msg>.*)$')
FAILED_LOGIN_RE = re.compile(r'Failed password for(?: invalid user)?\s+(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)')

def parse_line(line):
    line = line.strip()
    # try ISO log style: "2025-09-11T16:51:00Z,INFO,Message"
    if line and ',' in line and line[0].isdigit():
        parts = line.split(',', 2)
        if len(parts) >= 3:
            try:
                ts = parts[0]
                ts_epoch = int(datetime.fromisoformat(ts.replace('Z', '+00:00')).timestamp())
                return {'ts_epoch': ts_epoch, 'ts_iso': ts, 'event_type': 'info', 'src_ip': None, 'username': None, 'message': parts[2], 'raw': line}
            except Exception:
                pass
    m = SYSLOG_RE.match(line)
    if m:
        msg = m.group('msg')
        # Build a timestamp with current year
        month_str = m.group('month')
        day = int(m.group('day'))
        timestr = m.group('time')
        year = datetime.now().year
        ts_text = f"{month_str} {day} {year} {timestr} +0000"
        try:
            ts_dt = datetime.strptime(ts_text, "%b %d %Y %H:%M:%S %z")
            ts_epoch = int(ts_dt.timestamp())
            ts_iso = ts_dt.astimezone(timezone.utc).isoformat()
        except Exception:
            ts_epoch = now_epoch()
            ts_iso = iso_now()
        # check for failed login
        fm = FAILED_LOGIN_RE.search(msg)
        if fm:
            return {'ts_epoch': ts_epoch, 'ts_iso': ts_iso, 'event_type': 'failed_login', 'src_ip': fm.group('ip'), 'username': fm.group('user'), 'message': msg, 'raw': line}
        # no special pattern found
        return {'ts_epoch': ts_epoch, 'ts_iso': ts_iso, 'event_type': 'info', 'src_ip': None, 'username': None, 'message': msg, 'raw': line}
    # fallback, unknown line
    return None

def insert_log(conn, entry):
    cur = conn.cursor()
    cur.execute('''INSERT INTO logs (ts_epoch, ts_iso, event_type, src_ip, username, message, raw)
                   VALUES (?, ?, ?, ?, ?, ?, ?)''',
                (entry['ts_epoch'], entry['ts_iso'], entry['event_type'], entry.get('src_ip'), entry.get('username'), entry.get('message'), entry.get('raw')))
    conn.commit()
    return cur.lastrowid

def raise_alert(conn, alert_type, details, alerts_file=None):
    ts_epoch = now_epoch()
    ts_iso = iso_now()
    cur = conn.cursor()
    cur.execute('INSERT INTO alerts (ts_epoch, ts_iso, alert_type, details) VALUES (?, ?, ?, ?)', (ts_epoch, ts_iso, alert_type, details))
    conn.commit()
    text = f"[ALERT] {ts_iso} {alert_type}: {details}"
    print(text, flush=True)
    if alerts_file:
        with open(alerts_file, 'a') as f:
            f.write(text + "\n")

def detect_failed_login_threshold(conn, entry, threshold, window_seconds, alerts_file=None):
    if entry['event_type'] != 'failed_login' or not entry.get('src_ip'):
        return
    cutoff = entry['ts_epoch'] - window_seconds
    cur = conn.cursor()
    cur.execute('SELECT COUNT(*) FROM logs WHERE event_type = ? AND src_ip = ? AND ts_epoch >= ?', ('failed_login', entry['src_ip'], cutoff))
    count = cur.fetchone()[0]
    # Alert once, when the threshold is first crossed, not on every
    # subsequent failure in the same burst.
    if count == threshold:
        details = f"{count} failed logins from {entry['src_ip']} in the last {window_seconds} seconds"
        raise_alert(conn, 'multiple_failed_logins', details, alerts_file=alerts_file)

def process_file(path, conn, cfg, follow=False):
    alerts_file = cfg.get('alerts_file')
    seen = 0
    with open(path, 'r') as fh:
        # if following, seek to end first, otherwise start at beginning
        if follow:
            fh.seek(0, os.SEEK_END)
        else:
            fh.seek(0)
        while True:
            line = fh.readline()
            if not line:
                if follow:
                    time.sleep(0.5)
                    continue
                else:
                    break
            parsed = parse_line(line)
            if parsed:
                insert_log(conn, parsed)
                detect_failed_login_threshold(conn, parsed, cfg.get('failed_login_threshold', 5), cfg.get('failed_login_window_seconds', 60), alerts_file=alerts_file)

def load_config(path):
    with open(path) as f:
        cfg = yaml.safe_load(f)
    # set defaults
    cfg.setdefault('db_file', 'cyberguard.db')
    cfg.setdefault('log_files', ['logs/auth.log'])
    cfg.setdefault('failed_login_threshold', 5)
    cfg.setdefault('failed_login_window_seconds', 60)
    cfg.setdefault('alerts_file', 'alerts.txt')
    return cfg

def main():
    parser = argparse.ArgumentParser(description='CyberGuard, simple log-based anomaly detector')
    parser.add_argument('--config', '-c', default='config.yaml', help='Path to config.yaml')
    parser.add_argument('--run-once', action='store_true', help='Process the log files once and exit')
    parser.add_argument('--tail', action='store_true', help='Follow logs like tail -f, process new lines')
    args = parser.parse_args()

    cfg = load_config(args.config)
    conn = init_db(cfg['db_file'])

    for lf in cfg['log_files']:
        if not os.path.exists(lf):
            print(f"Log file {lf} not found, skipping")
            continue
        process_file(lf, conn, cfg, follow=args.tail)

if __name__ == '__main__':
    main()
