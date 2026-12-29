"""Persistent velocity counters with a Redis-ready interface (v0.3).

Backends:
- sqlite (default): counters survive restarts in the same DB file.
- memory: tests / ephemeral demo.
- redis: same interface; requires the optional ``redis`` package and
  BANKSHIELD_REDIS_URL. Not a hard dependency of the prototype.

Interface: incr(key, amount, window_seconds) -> snapshot dict,
snapshot(key, window_seconds), reset(key=None), backend name.
Windows are fixed buckets (window start = floor(now/window)*window),
which is simple, explainable and good enough for a prototype.
"""
from __future__ import annotations
import os, sqlite3, threading, time

def _bucket(window: int, now: float | None = None) -> int:
    now = time.time() if now is None else now
    return int(now // window) * window

class MemoryVelocityCounters:
    backend = "memory"
    def __init__(self):
        self._data: dict[tuple, dict] = {}
        self._lock = threading.Lock()
    def incr(self, key: str, amount: float = 0.0, window_seconds: int = 3600) -> dict:
        b = _bucket(window_seconds)
        with self._lock:
            row = self._data.setdefault((key, window_seconds, b),
                                        {"count": 0, "amount": 0.0})
            row["count"] += 1; row["amount"] += float(amount)
            return {"key": key, "window_seconds": window_seconds,
                    "window_start": b, **row, "backend": self.backend}
    def snapshot(self, key: str, window_seconds: int = 3600) -> dict:
        b = _bucket(window_seconds)
        with self._lock:
            row = self._data.get((key, window_seconds, b), {"count": 0, "amount": 0.0})
            return {"key": key, "window_seconds": window_seconds,
                    "window_start": b, **row, "backend": self.backend}
    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None: self._data.clear()
            else: self._data = {k: v for k, v in self._data.items() if k[0] != key}

class SQLiteVelocityCounters:
    backend = "sqlite"
    def __init__(self, path: str = ":memory:"):
        self._lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("""CREATE TABLE IF NOT EXISTS velocity_counters(
            key TEXT, window_seconds INTEGER, window_start INTEGER,
            count INTEGER DEFAULT 0, amount REAL DEFAULT 0,
            PRIMARY KEY(key, window_seconds, window_start))""")
        self.db.commit()
    def incr(self, key: str, amount: float = 0.0, window_seconds: int = 3600) -> dict:
        b = _bucket(window_seconds)
        with self._lock:
            self.db.execute(
                "INSERT INTO velocity_counters(key,window_seconds,window_start,count,amount)"
                " VALUES(?,?,?,1,?) ON CONFLICT(key,window_seconds,window_start)"
                " DO UPDATE SET count=count+1, amount=amount+excluded.amount",
                (key, window_seconds, b, float(amount)))
            self.db.commit()
        return self.snapshot(key, window_seconds)
    def snapshot(self, key: str, window_seconds: int = 3600) -> dict:
        b = _bucket(window_seconds)
        with self._lock:
            row = self.db.execute(
                "SELECT count,amount FROM velocity_counters WHERE key=? AND window_seconds=? AND window_start=?",
                (key, window_seconds, b)).fetchone()
            return {"key": key, "window_seconds": window_seconds, "window_start": b,
                    "count": row["count"] if row else 0,
                    "amount": row["amount"] if row else 0.0, "backend": self.backend}
    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None: self.db.execute("DELETE FROM velocity_counters")
            else: self.db.execute("DELETE FROM velocity_counters WHERE key=?", (key,))
            self.db.commit()

class RedisVelocityCounters:
    """Redis-ready backend. Import is lazy so redis stays optional."""
    backend = "redis"
    def __init__(self, url: str):
        try:
            import redis  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "redis backend selected but the optional 'redis' package is not "
                "installed; pip install redis or use sqlite/memory") from exc
        self.client = redis.Redis.from_url(url, decode_responses=True)
    def _keys(self, key, window_seconds):
        b = _bucket(window_seconds)
        base = f"bankshield:velocity:{key}:{window_seconds}:{b}"
        return b, base + ":count", base + ":amount"
    def incr(self, key: str, amount: float = 0.0, window_seconds: int = 3600) -> dict:
        b, ck, ak = self._keys(key, window_seconds)
        pipe = self.client.pipeline()
        pipe.incr(ck); pipe.incrbyfloat(ak, float(amount))
        pipe.expire(ck, window_seconds * 2); pipe.expire(ak, window_seconds * 2)
        count, total, *_ = pipe.execute()
        return {"key": key, "window_seconds": window_seconds, "window_start": b,
                "count": int(count), "amount": float(total), "backend": self.backend}
    def snapshot(self, key: str, window_seconds: int = 3600) -> dict:
        b, ck, ak = self._keys(key, window_seconds)
        return {"key": key, "window_seconds": window_seconds, "window_start": b,
                "count": int(self.client.get(ck) or 0),
                "amount": float(self.client.get(ak) or 0), "backend": self.backend}
    def reset(self, key: str | None = None) -> None:
        pattern = f"bankshield:velocity:{key}:*" if key else "bankshield:velocity:*"
        for k in self.client.scan_iter(match=pattern):
            self.client.delete(k)

def make_velocity_counters(db_path: str = ":memory:"):
    backend = os.environ.get("BANKSHIELD_VELOCITY_BACKEND", "sqlite").lower()
    if backend == "memory": return MemoryVelocityCounters()
    if backend == "redis":
        url = os.environ.get("BANKSHIELD_REDIS_URL", "")
        if not url: raise RuntimeError("BANKSHIELD_REDIS_URL required for redis backend")
        return RedisVelocityCounters(url)
    return SQLiteVelocityCounters(db_path)
