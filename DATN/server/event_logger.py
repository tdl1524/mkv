import sqlite3
import threading
import time
import json


class EventLogger:
    """
    Lưu toàn bộ sự kiện bảo mật vào SQLite để:
      - Dashboard truy vấn;
      - DeviceStateManager tính cửa sổ trượt;
      - Sinh CSV/PDF làm minh chứng báo cáo.
    """

    def __init__(self, path="events.db"):
        self.path = path
        self.lock = threading.Lock()
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    device_id INTEGER,
                    session_id INTEGER,
                    counter INTEGER,
                    event_type TEXT NOT NULL,
                    result TEXT NOT NULL,     -- 'accepted' / 'rejected'
                    severity TEXT NOT NULL,   -- info / warn / critical
                    detail TEXT
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_dev ON events(device_id, ts)")
            conn.commit()

    def log(self, device_id, session_id, counter, event_type,
            result, severity, detail=None):
        with self.lock, sqlite3.connect(self.path) as conn:
            conn.execute("""
                INSERT INTO events
                  (ts, device_id, session_id, counter, event_type, result, severity, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                time.time(), device_id, session_id, counter,
                event_type, result, severity,
                json.dumps(detail, ensure_ascii=False) if detail else None,
            ))
            conn.commit()

    def recent(self, limit=100, device_id=None, event_type=None):
        q = "SELECT * FROM events"
        params = []
        clauses = []
        if device_id is not None:
            clauses.append("device_id = ?")
            params.append(device_id)
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if clauses:
            q += " WHERE " + " AND ".join(clauses)
        q += " ORDER BY ts DESC LIMIT ?"
        params.append(limit)
        with self.lock, sqlite3.connect(self.path) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(r) for r in conn.execute(q, params).fetchall()]

    def stats(self, window_sec=3600):
        since = time.time() - window_sec
        with self.lock, sqlite3.connect(self.path) as conn:
            cur = conn.execute("""
                SELECT event_type, result, COUNT(*) FROM events
                WHERE ts >= ? GROUP BY event_type, result
            """, (since,))
            out = {}
            for et, res, cnt in cur.fetchall():
                out.setdefault(et, {})[res] = cnt
            return out

    def recent_failures(self, device_id, event_types, window_sec):
        if not event_types:
            return 0
        since = time.time() - window_sec
        ph = ",".join("?" * len(event_types))
        with self.lock, sqlite3.connect(self.path) as conn:
            cur = conn.execute(f"""
                SELECT COUNT(*) FROM events
                WHERE ts >= ? AND device_id = ? AND result = 'rejected'
                  AND event_type IN ({ph})
            """, (since, device_id, *event_types))
            return cur.fetchone()[0]
