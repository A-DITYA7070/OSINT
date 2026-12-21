"""Module interfaces. Every extension implements one of these.

A module only talks to the rest of the system through ModuleContext. It never
imports the kernel, opens the database or starts processes on its own.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from enum import StrEnum
from typing import Any, ClassVar, Protocol

from pydantic import BaseModel, Field

from reconharness.sdk.models import CollectResult, Entity, Evidence, Finding, Mode, ParseResult, Relation, Scan

SDK_VERSION = "1.4"  # 1.1: ReportData.evidence; 1.2: Collector.accepts; 1.3: egress specs


class ModuleKind(StrEnum):
    COLLECTOR = "collector"
    PARSER = "parser"
    ANALYZER = "analyzer"
    REPORTER = "reporter"


class ModuleManifest(BaseModel):
    id: str
    name: str
    kind: ModuleKind
    version: str = "0.1.0"
    description: str = ""
    requires_sdk: str = ">=1.0,<2"
    config_schema: dict[str, Any] = Field(default_factory=dict)  # JSON Schema; the UI renders forms from it
    secrets: list[str] = Field(default_factory=list)
    enabled: bool = True


class Health(BaseModel):
    ok: bool
    detail: str = ""


class EgressSpec(BaseModel):
    """What one job's container may reach. Built by the kernel from the job's in-scope inputs."""

    profile: str  # internet | dns | targets
    hosts: list[str] = Field(default_factory=list)  # names or addresses the job was given
    cidrs: list[str] = Field(default_factory=list)  # in-scope network ranges


class RunnerResult(BaseModel):
    exit_code: int
    stdout: bytes
    stderr: str
    truncated: bool = False
    timed_out: bool = False
    files: dict[str, bytes] = Field(default_factory=dict)  # files the tool wrote to {{output_dir}}
    egress: dict[str, Any] | None = None  # what the egress guard allowed and blocked for this run


class Runner(Protocol):
    async def run(
        self,
        *,
        image: str | None,
        binary: str | None,
        args: list[str],
        input_files: dict[str, bytes] | None = None,
        env: dict[str, str] | None = None,
        timeout: int = 600,
        memory: str = "512m",
        cpus: float = 1.0,
        max_output: int = 50_000_000,
        egress: EgressSpec | None = None,
    ) -> RunnerResult: ...


class GraphView(Protocol):
    """Read-only view of one scan's graph, given to analyzers and reporters."""

    def entities(self, type: str | None = None, scope: str | None = None) -> list[Entity]: ...
    def relations(self, type: str | None = None) -> list[Relation]: ...
    def neighbors(self, key: str, rel_type: str | None = None) -> list[Entity]: ...


class ModuleContext(Protocol):
    scan: Scan
    config: dict[str, Any]
    secrets: dict[str, str]
    runner: Runner
    graph: GraphView

    def log(self, msg: str) -> None: ...


class Module(ABC):  # noqa: B024 - lifecycle hooks are optional
    manifest: ClassVar[ModuleManifest]

    @property
    def id(self) -> str:
        return self.manifest.id

    async def setup(self, ctx: ModuleContext) -> None:  # noqa: B027
        return None

    async def health(self, runner: Runner | None = None) -> Health:
        return Health(ok=True)

    async def teardown(self) -> None:  # noqa: B027
        return None


class Collector(Module):
    consumes: ClassVar[set[str]]
    produces: ClassVar[set[str]]
    mode: ClassVar[Mode] = Mode.PASSIVE
    batch: ClassVar[bool] = False  # True: receives many inputs per job
    batch_size: ClassVar[int] = 500
    concurrency: ClassVar[int] = 2
    parser: ClassVar[str | None] = None  # parser id used when collect() returns raw output
    mapping: ClassVar[list[dict[str, Any]]] = []

    def accepts(self, entity: Entity) -> bool:
        """Narrow `consumes` to some entities of a type, e.g. only the root URL of a site."""
        return True

    @abstractmethod
    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult: ...


class Parser(Module):
    formats: ClassVar[set[str]]

    @abstractmethod
    def parse(self, raw: bytes, mapping: list[dict[str, Any]], *, source: str) -> ParseResult: ...


class Analyzer(Module):
    @abstractmethod
    async def analyze(self, graph: GraphView, ctx: ModuleContext) -> list[Finding]: ...


class Reporter(Module):
    formats: ClassVar[set[str]]

    @abstractmethod
    async def render(self, report: ReportData, fmt: str) -> bytes: ...


class ReportData(BaseModel):
    """Everything a reporter needs, assembled by the kernel."""

    scan: Scan
    entities: list[Entity]
    relations: list[Relation]
    findings: list[Finding]
    jobs: list[dict[str, Any]]
    stats: dict[str, Any]
    evidence: list[Evidence] = Field(default_factory=list)  # raw output records; `path` is the file name only
    # entities and findings arrive de-duplicated; these say what each tool found and how much was folded
    attribution: list[dict[str, Any]] = Field(default_factory=list)
    merged: dict[str, int] = Field(default_factory=dict)
