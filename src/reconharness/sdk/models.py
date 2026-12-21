"""Core data contracts shared by the kernel and every module.

Modules exchange only these types. Nothing in here knows about specific tools.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


class Scope(StrEnum):
    IN = "in"
    OUT = "out"
    UNKNOWN = "unknown"


class Mode(StrEnum):
    """How much a module touches the target. Ordered: passive < light < active."""

    PASSIVE = "passive"  # third-party data only, never contacts the target
    LIGHT = "light"  # ordinary requests a browser would make (HTTP GET, DNS)
    ACTIVE = "active"  # port scans, fuzzing, vuln checks

    @property
    def rank(self) -> int:
        return {"passive": 0, "light": 1, "active": 2}[self.value]

    def allows(self, other: Mode) -> bool:
        return other.rank <= self.rank


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


class EntityRef(BaseModel):
    """Identifies an entity by its dedupe key, independent of storage ids."""

    type: str
    value: str

    @property
    def key(self) -> str:
        return f"{self.type}:{self.value}"


class Entity(BaseModel):
    id: str | None = None
    scan_id: str | None = None
    type: str
    value: str
    attrs: dict[str, Any] = Field(default_factory=dict)
    scope: Scope = Scope.UNKNOWN
    sources: list[str] = Field(default_factory=list)
    depth: int = 0
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)

    @property
    def ref(self) -> EntityRef:
        return EntityRef(type=self.type, value=self.value)

    @property
    def key(self) -> str:
        return f"{self.type}:{self.value}"


class Relation(BaseModel):
    src: EntityRef
    dst: EntityRef
    type: str
    source: str | None = None


class Evidence(BaseModel):
    id: str = Field(default_factory=lambda: new_id("ev"))
    scan_id: str
    module: str
    job_id: str
    path: str
    sha256: str
    size: int
    content_type: str = "application/octet-stream"
    ts: datetime = Field(default_factory=utcnow)


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: new_id("fd"))
    scan_id: str | None = None
    rule_id: str
    severity: Severity
    title: str
    description: str = ""
    entity_keys: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    status: str = "new"
    ts: datetime = Field(default_factory=utcnow)
    found_by: list[str] = Field(default_factory=list)  # tools behind the finding; worked out when read


class ParseResult(BaseModel):
    entities: list[Entity] = Field(default_factory=list)
    relations: list[Relation] = Field(default_factory=list)

    def extend(self, other: ParseResult) -> None:
        self.entities.extend(other.entities)
        self.relations.extend(other.relations)


class CollectResult(BaseModel):
    """What a collector returns.

    Either raw output (parsed later by the parser named in the manifest), an already
    parsed result (Python collectors), or both.
    """

    raw: bytes | None = None
    content_type: str = "text/plain"
    parsed: ParseResult | None = None
    exit_code: int = 0
    stderr: str = ""
    egress: dict[str, Any] | None = None  # egress guard report for the run, recorded in the audit log


class ScanStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    ANALYZING = "analyzing"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Scan(BaseModel):
    id: str = Field(default_factory=lambda: new_id("scan"))
    target: str
    playbook: str
    status: ScanStatus = ScanStatus.PENDING
    scope_domains: list[str] = Field(default_factory=list)
    scope_cidrs: list[str] = Field(default_factory=list)
    max_mode: Mode = Mode.PASSIVE
    created: datetime = Field(default_factory=utcnow)
    finished: datetime | None = None
    error: str | None = None
    created_by: str | None = None  # who started it: a signed-in user, or the OS user for CLI and MCP
    name: str = ""  # the assessor's label for this scan, e.g. "Q1 external review"
    description: str = ""  # free text: engagement, ticket, what this run is for


class JobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    SKIPPED = "skipped"


class Job(BaseModel):
    id: str = Field(default_factory=lambda: new_id("job"))
    scan_id: str
    module: str
    inputs: list[str]
    status: JobStatus = JobStatus.QUEUED
    started: datetime | None = None
    finished: datetime | None = None
    error: str | None = None
    produced: int = 0
    evidence_id: str | None = None
