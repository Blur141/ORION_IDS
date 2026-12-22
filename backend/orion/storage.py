"""SQLite history. Every row records which mode it came from."""

import sqlite3
import threading
from pathlib import Path

EVENT_FIELDS = ("ts", "mode", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "size", "ttl",
                "flags", "service", "category", "severity", "attack_type", "info")
ALERT_FIELDS = ("id", "ts", "last_ts", "mode", "type", "severity", "score", "src_ip", "dst_ip",
                "description", "count", "acknowledged")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, ts REAL, mode TEXT, src_ip TEXT, dst_ip TEXT, src_port INTEGER,
  dst_port INTEGER, protocol TEXT, size INTEGER, ttl INTEGER, flags TEXT, service TEXT,
  category TEXT, severity TEXT, attack_type TEXT, info TEXT);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY, ts REAL, last_ts REAL, mode TEXT, type TEXT, severity TEXT, score INTEGER,
  src_ip TEXT, dst_ip TEXT, description TEXT, count INTEGER, acknowledged INTEGER);
CREATE TABLE IF NOT EXISTS minutes (
  minute INTEGER, mode TEXT, packets INTEGER, bytes INTEGER, info INTEGER, suspicious INTEGER,
  malicious INTEGER, PRIMARY KEY (minute, mode));
"""


class Storage:
    def __init__(self, path: str | Path, max_events: int = 200_000):
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(_SCHEMA)
        self.max_events = max_events

    def next_alert_id(self) -> int:
        with self._lock:
            return (self._db.execute("SELECT MAX(id) FROM alerts").fetchone()[0] or 0) + 1

    def save(self, events: list[dict], alerts: list[dict], minutes: list[tuple]) -> None:
        with self._lock, self._db:
            self._db.executemany(
                f"INSERT INTO events ({','.join(EVENT_FIELDS)}) "
                f"VALUES ({','.join(':' + c for c in EVENT_FIELDS)})", events)
            self._db.executemany(
                f"INSERT OR REPLACE INTO alerts ({','.join(ALERT_FIELDS)}) "
                f"VALUES ({','.join(':' + c for c in ALERT_FIELDS)})", alerts)
            self._db.executemany(
                "INSERT INTO minutes VALUES (?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET "
                "packets=packets+excluded.packets, bytes=bytes+excluded.bytes, info=info+excluded.info, "
                "suspicious=suspicious+excluded.suspicious, malicious=malicious+excluded.malicious", minutes)
            if events:
                self._db.execute("DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?",
                                 (self.max_events,))

    def _select(self, table: str, where: dict, limit: int) -> list[dict]:
        # Column names come from this file, never from a request.
        used = {k: v for k, v in where.items() if v is not None}
        clause = " AND ".join(f"{k} = :{k}" for k in used) or "1"
        with self._lock:
            rows = self._db.execute(f"SELECT * FROM {table} WHERE {clause} ORDER BY ts DESC, id DESC "
                                    "LIMIT :_limit", {**used, "_limit": limit}).fetchall()
        return [dict(r) for r in rows]

    def events(self, limit=100, **where) -> list[dict]:
        return self._select("events", where, limit)

    def alerts(self, limit=100, **where) -> list[dict]:
        return [{**a, "acknowledged": bool(a["acknowledged"])} for a in self._select("alerts", where, limit)]

    def acknowledge(self, alert_id: int) -> bool:
        with self._lock, self._db:
            return self._db.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,)).rowcount > 0

    def timeline(self, mode: str, since_minute: int) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM minutes WHERE mode=? AND minute>=? ORDER BY minute",
                                    (mode, since_minute)).fetchall()
        return [{"ts": r["minute"] * 60, **{k: r[k] for k in
                 ("packets", "bytes", "info", "suspicious", "malicious")}} for r in rows]

    def close(self) -> None:
        with self._lock:
            self._db.close()
