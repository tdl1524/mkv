#!/usr/bin/env python3
"""
Bơm sự kiện giả vào events.db để kiểm thử state machine / dashboard
mà không cần chạy tấn công thật.
"""
import sqlite3, time, sys

DB = sys.argv[1] if len(sys.argv) > 1 else "server/events.db"
DEV = int(sys.argv[2]) if len(sys.argv) > 2 else 1

rows = [
    ("TAG_INVALID",  "rejected", "critical"),
    ("TAG_INVALID",  "rejected", "critical"),
    ("TAG_INVALID",  "rejected", "critical"),  # -> WARNING
    ("TAG_INVALID",  "rejected", "critical"),
    ("TAG_INVALID",  "rejected", "critical"),  # -> SUSPICIOUS
    ("ARP_CHANGE",   "rejected", "critical"),
    ("AUTH_OK",      "accepted", "info"),
]

with sqlite3.connect(DB) as c:
    c.execute("""CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, device_id INTEGER,
        session_id INTEGER, counter INTEGER, event_type TEXT, result TEXT,
        severity TEXT, detail TEXT)""")
    for et, res, sev in rows:
        c.execute("""INSERT INTO events
            (ts, device_id, session_id, counter, event_type, result, severity, detail)
            VALUES (?,?,?,?,?,?,?,?)""",
            (time.time(), DEV, 1001, 0, et, res, sev, None))
    c.commit()
print("injected", len(rows), "events into", DB, "for device", DEV)