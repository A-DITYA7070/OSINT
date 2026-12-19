"""In-process typed event bus.

Kept behind a small interface so a Redis Streams implementation can replace it
without touching publishers or subscribers.
"""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from collections.abc import Awaitable, Callable
from typing import Any

from pydantic import BaseModel, Field

from reconharness.sdk.models import utcnow

log = logging.getLogger(__name__)


class Events:
    SCAN_STARTED = "scan.started"
    SCAN_COLLECTION_DONE = "scan.collection_done"
    SCAN_COMPLETED = "scan.completed"
    SCAN_FAILED = "scan.failed"
    ENTITY_DISCOVERED = "entity.discovered"
    JOB_QUEUED = "job.queued"
    JOB_STARTED = "job.started"
    JOB_COMPLETED = "job.completed"
    JOB_FAILED = "job.failed"
    FINDING_CREATED = "finding.created"
    LOG = "log"


class Event(BaseModel):
    type: str
    scan_id: str
    payload: dict[str, Any] = Field(default_factory=dict)
    ts: Any = Field(default_factory=utcnow)


Handler = Callable[[Event], Awaitable[None] | None]


class EventBus:
    def __init__(self) -> None:
        self._subs: dict[str, list[Handler]] = defaultdict(list)

    def subscribe(self, event_type: str, handler: Handler) -> None:
        """Subscribe to one event type, or '*' for all."""
        self._subs[event_type].append(handler)

    async def publish(self, event: Event) -> None:
        for handler in [*self._subs.get(event.type, []), *self._subs.get("*", [])]:
            try:
                result = handler(event)
                if asyncio.iscoroutine(result):
                    await result
            except Exception:  # a failing subscriber must never break the scan
                log.exception("event handler failed for %s", event.type)

    async def emit(self, event_type: str, scan_id: str, **payload: Any) -> None:
        await self.publish(Event(type=event_type, scan_id=scan_id, payload=payload))
