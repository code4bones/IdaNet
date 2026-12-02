"""Thread-safe fan-out bus for debugger and job events."""

from __future__ import annotations

import json
import queue
import threading
import time
from dataclasses import dataclass
from typing import Any, Iterable

from ..util import json_safe


@dataclass(eq=False)
class Subscription:
    bus: "EventBus"
    queue: "queue.Queue[dict[str, Any]]"
    closed: bool = False


class EventBus:
    def __init__(self, instance_id: str, *, subscriber_queue_size: int = 512) -> None:
        self.instance_id = instance_id
        self._lock = threading.Lock()
        self._subscribers: set[Subscription] = set()
        self._sequence = 0
        self._closed = False
        self._subscriber_queue_size = subscriber_queue_size

    @property
    def closed(self) -> bool:
        return self._closed

    def subscribe(self) -> Subscription:
        sub = Subscription(self, queue.Queue(maxsize=self._subscriber_queue_size))
        with self._lock:
            if self._closed:
                raise RuntimeError("event bus is closed")
            self._subscribers.add(sub)
        return sub

    def unsubscribe(self, sub: Subscription) -> None:
        sub.closed = True
        with self._lock:
            self._subscribers.discard(sub)

    def publish(
        self,
        event_type: str,
        data: Any = None,
        *,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if self._closed:
                return {}
            self._sequence += 1
            event: dict[str, Any] = {
                "seq": self._sequence,
                "time": time.time(),
                "type": event_type,
                "instance_id": self.instance_id,
                "data": json_safe(data),
            }
            if job_id:
                event["job_id"] = job_id
            subscribers: Iterable[Subscription] = tuple(self._subscribers)
        for sub in subscribers:
            self._put_drop_oldest(sub.queue, event)
        return event

    def close(self) -> None:
        with self._lock:
            self._closed = True
            subscribers: Iterable[Subscription] = tuple(self._subscribers)
            self._subscribers.clear()
        for sub in subscribers:
            sub.closed = True
            try:
                sub.queue.put_nowait({"type": "__closed__"})
            except queue.Full:
                pass

    @staticmethod
    def _put_drop_oldest(q: "queue.Queue[dict[str, Any]]", event: dict[str, Any]) -> None:
        try:
            q.put_nowait(event)
            return
        except queue.Full:
            pass
        try:
            q.get_nowait()
        except queue.Empty:
            pass
        try:
            q.put_nowait(event)
        except queue.Full:
            pass


def sse_event(event: dict[str, Any]) -> bytes:
    seq = event.get("seq", "")
    event_type = event.get("type", "message")
    data = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
    return ("id: %s\nevent: %s\ndata: %s\n\n" % (seq, event_type, data)).encode("utf-8")

