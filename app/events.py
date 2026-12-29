"""Real-time event bus + SSE formatting (v0.3).

In-process pub/sub for the prototype: every scored login/transaction,
alert action and demo run publishes an event. The dashboard consumes
GET /api/v1/events/stream (Server-Sent Events). A production deployment
would swap this for Redis pub/sub / Kafka behind the same publish API.
Synthetic data only.
"""
from __future__ import annotations
import asyncio, json, threading
from collections import deque
from datetime import datetime, timezone

class EventBus:
    def __init__(self, history: int = 200):
        self._history: deque[dict] = deque(maxlen=history)
        self._subscribers: set[asyncio.Queue] = set()
        self._lock = threading.Lock()
        self._seq = 0
    def publish(self, event_type: str, payload: dict) -> dict:
        with self._lock:
            self._seq += 1
            event = {"id": self._seq, "type": event_type,
                     "ts": datetime.now(timezone.utc).isoformat(), "data": payload}
            self._history.append(event)
            subs = list(self._subscribers)
        for q in subs:
            try: q.put_nowait(event)
            except Exception: pass
        return event
    def history(self, limit: int = 50) -> list[dict]:
        with self._lock:
            return list(self._history)[-limit:]
    def since(self, last_event_id: int) -> dict:
        """Replay support (v0.8): events after last_event_id, with gap
        detection when the client fell behind the retained history."""
        with self._lock:
            hist = list(self._history)
            latest = self._seq
        if not hist:
            return {"events": [], "gap": False, "latest_id": latest}
        oldest = hist[0]["id"]
        gap = last_event_id < oldest - 1
        return {"events": [e for e in hist if e["id"] > last_event_id],
                "gap": gap, "oldest_id": oldest, "latest_id": latest}
    @property
    def latest_id(self) -> int:
        with self._lock: return self._seq
    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        with self._lock: self._subscribers.add(q)
        return q
    def unsubscribe(self, q: asyncio.Queue) -> None:
        with self._lock: self._subscribers.discard(q)
    @property
    def subscriber_count(self) -> int:
        with self._lock: return len(self._subscribers)

def sse_format(event: dict) -> str:
    return (f"id: {event['id']}\n"
            f"event: {event['type']}\n"
            f"data: {json.dumps(event, default=str)}\n\n")
