"""Audit log: who ran what, against which target, and when.

Append-only and hash-chained: every entry stores the hash of the one before it, so an
edited, removed or reordered entry breaks the chain and `verify` reports where. This makes
the log tamper-evident, not tamper-proof: someone with write access to the database can
still truncate the tail or rebuild the whole chain. Ship entries to an external sink for
stronger guarantees.

The kernel writes entries directly (never through the event bus, which is allowed to drop
a failing subscriber). Never put secret values in an entry.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import socket
from datetime import datetime
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from reconharness.core.store import StoreBackend

GENESIS = "0" * 64


class AuditEntry(BaseModel):
    seq: int
    ts: datetime
    actor: str
    interface: str
    action: str
    scan_id: str | None = None
    detail: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    hash: str


class AuditCheck(BaseModel):
    ok: bool
    entries: int
    bad_seq: int | None = None
    reason: str = ""


def entry_hash(seq: int, ts: str, actor: str, interface: str, action: str, scan_id: str | None,
               detail_json: str, prev_hash: str) -> str:
    """Hash over the exact strings that are stored, so verification needs no re-serialisation."""
    payload = json.dumps([seq, ts, actor, interface, action, scan_id, detail_json, prev_hash],
                         separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode()).hexdigest()


def default_actor() -> str:
    try:
        user = getpass.getuser()
    except Exception:  # no login name available (some containers)
        user = "unknown"
    return f"{user}@{socket.gethostname()}"


class AuditLog:
    """Writes audit entries on behalf of one interface (cli, mcp, api)."""

    def __init__(self, store: StoreBackend, actor: str | None = None, interface: str = "api") -> None:
        self._store = store
        self.actor = actor or default_actor()
        self.interface = interface

    def record(self, action: str, scan_id: str | None = None, actor: str | None = None, **detail: Any) -> AuditEntry:
        return self._store.append_audit(actor or self.actor, self.interface, action, scan_id, detail)

    def entries(self, scan_id: str | None = None, limit: int | None = 200) -> list[AuditEntry]:
        return self._store.audit(scan_id, limit)

    def verify(self) -> AuditCheck:
        return self._store.verify_audit()
