"""Scan orchestration: scheduler, ingest, analysis and reporting.

How a scan flows:
  seed target -> entity.discovered -> every collector that consumes that type is queued
  (subject to policy, playbook, dedupe, depth and budget) -> jobs run in parallel under
  global + per-module concurrency limits -> output is parsed into entities -> new in-scope
  entities are discovered in turn -> when nothing is pending, analyzers run.
"""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from reconharness.core.audit import AuditLog
from reconharness.core.bus import EventBus, Events
from reconharness.core.dedup import consolidate
from reconharness.core.playbook import Playbook
from reconharness.core.policy import Policy, PolicyDenied, ScopeRules
from reconharness.core.registry import Registry
from reconharness.core.store import EvidenceStore, ScanGraph, StoreBackend
from reconharness.sdk.entity_types import ENTITY_TYPES, InvalidEntity, validate_target
from reconharness.sdk.models import (
    Entity,
    EntityRef,
    Job,
    JobStatus,
    Mode,
    ParseResult,
    Scan,
    ScanStatus,
    Scope,
    utcnow,
)
from reconharness.sdk.module import Collector, GraphView, Module, ReportData, Runner

log = logging.getLogger(__name__)

BATCH_WINDOW = 1.5  # seconds to wait for more inputs before flushing a batch


def clean_label(text: str, limit: int, keep_lines: bool = False) -> str:
    """A name or description as typed, minus control characters and surplus space, cut to a limit."""
    text = "".join(ch if ch.isprintable() or (keep_lines and ch == "\n") else " " if ch.isspace() else ""
                   for ch in str(text or ""))
    if keep_lines:
        text = "\n".join(" ".join(ln.split()) for ln in text.strip().splitlines())
    else:
        text = " ".join(text.split())
    return text[:limit].strip()


@dataclass
class _Ctx:
    scan: Scan
    config: dict[str, Any]
    secrets: dict[str, str]
    runner: Runner
    graph: GraphView
    _bus: EventBus
    _log_tasks: set[asyncio.Task[None]] = field(default_factory=set)

    def log(self, msg: str) -> None:
        log.info("[%s] %s", self.scan.id, msg)
        task = asyncio.get_running_loop().create_task(self._bus.emit(Events.LOG, self.scan.id, message=msg))
        self._log_tasks.add(task)  # keep a reference so the task isn't garbage-collected mid-flight
        task.add_done_callback(self._log_tasks.discard)


@dataclass
class _ScanRun:
    scan: Scan
    playbook: Playbook
    policy: Policy
    seen: set[tuple[str, str]] = field(default_factory=set)
    jobs_started: int = 0
    pending: int = 0
    idle: asyncio.Event = field(default_factory=asyncio.Event)
    tasks: set[asyncio.Task[Any]] = field(default_factory=set)
    module_sems: dict[str, asyncio.Semaphore] = field(default_factory=dict)
    buffers: dict[str, list[Entity]] = field(default_factory=lambda: defaultdict(list))
    flush_handles: dict[str, asyncio.TimerHandle] = field(default_factory=dict)
    budget_hit: bool = False
    skipped: dict[str, str] = field(default_factory=dict)
    invalid: int = 0
    cancelled: bool = False
    timed_out: bool = False
    unavailable: dict[str, str] = field(default_factory=dict)


class Engine:
    def __init__(
        self,
        registry: Registry,
        store: StoreBackend,
        evidence: EvidenceStore,
        runner: Runner,
        playbooks: dict[str, Playbook],
        bus: EventBus | None = None,
        secrets: dict[str, str] | None = None,
        max_workers: int = 8,
        module_config: dict[str, dict[str, Any]] | None = None,
        audit: AuditLog | None = None,
        allow_active: bool = True,
    ) -> None:
        self.registry = registry
        self.store = store
        self.evidence = evidence
        self.runner = runner
        self.playbooks = playbooks
        self.bus = bus or EventBus()
        self.secrets = secrets or {}
        self.module_config = module_config or {}
        self.audit = audit or AuditLog(store)
        self.allow_active = allow_active
        self._global = asyncio.Semaphore(max_workers)
        self._runs: dict[str, _ScanRun] = {}
        self._actors: dict[str, str] = {}  # scan id -> who started it, so its audit entries carry that name

    def _rec(self, action: str, scan_id: str | None = None, actor: str | None = None, **detail: Any) -> None:
        self.audit.record(action, scan_id, actor=actor or (self._actors.get(scan_id) if scan_id else None), **detail)

    # public API ---------------------------------------------------------------
    def create_scan(
        self,
        target: str,
        playbook_id: str,
        extra_domains: list[str] | None = None,
        cidrs: list[str] | None = None,
        attested_authorized: bool = False,
        active_opt_in: bool = False,
        actor: str | None = None,
        name: str = "",
        description: str = "",
    ) -> Scan:
        root = validate_target(target)
        if playbook_id not in self.playbooks:
            raise ValueError(f"unknown playbook {playbook_id}; have {sorted(self.playbooks)}")
        pb = self.playbooks[playbook_id]
        try:
            Policy.check_start(pb.max_mode, authorized=attested_authorized, active_opt_in=active_opt_in,
                               allow_active=self.allow_active)
        except PolicyDenied as exc:
            self._rec("scan.denied", actor=actor, target=root, playbook=pb.id, max_mode=pb.max_mode.value,
                              reason=str(exc))
            raise
        domains = sorted({root, *(validate_target(d) for d in (extra_domains or []))})
        scan = Scan(target=root, playbook=pb.id, scope_domains=domains, scope_cidrs=cidrs or [],
                    max_mode=pb.max_mode, created_by=actor or self.audit.actor,
                    name=clean_label(name, 120), description=clean_label(description, 2000, keep_lines=True))
        self.store.create_scan(scan)
        if scan.created_by:
            self._actors[scan.id] = scan.created_by
        self._rec("scan.created", scan.id, actor=actor, target=root, playbook=pb.id, max_mode=pb.max_mode.value,
                          name=scan.name,
                          scope_domains=domains, scope_cidrs=scan.scope_cidrs,
                          attested_authorized=attested_authorized,
                          active_opt_in=active_opt_in and pb.max_mode == Mode.ACTIVE)
        return scan

    async def run_scan(self, scan_id: str, exclude: list[str] | None = None) -> Scan:
        scan = self.store.get_scan(scan_id)
        if scan is None:
            raise ValueError(f"no scan {scan_id}")
        if scan.created_by:
            self._actors[scan.id] = scan.created_by
        pb = self.playbooks[scan.playbook]
        policy = Policy(ScopeRules(scan.scope_domains, scan.scope_cidrs, exclude or []), max_mode=scan.max_mode)
        run = _ScanRun(scan=scan, playbook=pb, policy=policy)
        self._runs[scan.id] = run
        scan.status = ScanStatus.RUNNING
        self.store.update_scan(scan)
        try:
            await self._preflight(run)
            self._rec("scan.started", scan.id, exclude=policy.scope.exclude,
                              unavailable_modules=sorted(run.unavailable),
                              egress=getattr(self.runner, "egress_mode", "unknown"))
            await self.bus.emit(Events.SCAN_STARTED, scan.id, target=scan.target, playbook=pb.id,
                                unavailable=run.unavailable)
            for root in scan.scope_domains:
                seed = Entity(scan_id=scan.id, type="domain", value=root, scope=Scope.IN, depth=0)
                await self._ingest(run, ParseResult(entities=[seed]), source="seed", parent_depth=-1)
            if run.pending == 0:
                run.idle.set()
            try:
                await asyncio.wait_for(run.idle.wait(), timeout=pb.time_budget)
            except TimeoutError:
                log.warning("scan %s hit its time budget", scan.id)
                run.timed_out = True
                await self._cancel_tasks(run)
            if run.cancelled:
                scan.status = ScanStatus.CANCELLED
            else:
                await self.bus.emit(Events.SCAN_COLLECTION_DONE, scan.id, counts=self.store.counts(scan.id))
                scan.status = ScanStatus.ANALYZING
                self.store.update_scan(scan)
                await self.analyze(scan.id)
                scan.status = ScanStatus.COMPLETED
        except Exception as exc:
            log.exception("scan %s failed", scan.id)
            scan.status = ScanStatus.FAILED
            scan.error = repr(exc)
            await self.bus.emit(Events.SCAN_FAILED, scan.id, error=repr(exc))
        finally:
            scan.finished = utcnow()
            self.store.update_scan(scan)
            self._runs.pop(scan.id, None)
            self._rec("scan.finished", scan.id, status=scan.status.value, error=scan.error,
                              jobs=run.jobs_started, entities=self.store.counts(scan.id),
                              findings=len(self.store.findings(scan.id)), job_budget_hit=run.budget_hit,
                              time_budget_hit=run.timed_out)
        await self.bus.emit(Events.SCAN_COMPLETED, scan.id, status=scan.status.value)
        return scan

    async def cancel(self, scan_id: str, actor: str | None = None) -> bool:
        run = self._runs.get(scan_id)
        if not run:
            return False
        run.cancelled = True
        self._rec("scan.cancel_requested", scan_id, actor=actor)
        await self._cancel_tasks(run)
        run.idle.set()
        return True

    def live_state(self, scan_id: str) -> dict[str, Any] | None:
        run = self._runs.get(scan_id)
        if not run:
            return None
        return {"pending": run.pending, "jobs_started": run.jobs_started, "budget_hit": run.budget_hit,
                "skipped_modules": run.skipped, "unavailable_modules": run.unavailable,
                "invalid_values": run.invalid}

    def graph(self, scan_id: str) -> ScanGraph:
        return ScanGraph(self.store, scan_id)

    async def analyze(self, scan_id: str) -> int:
        scan = self.store.get_scan(scan_id)
        assert scan
        pb = self.playbooks.get(scan.playbook)
        graph = self.graph(scan_id)
        added = 0
        for a in self.registry.analyzers.values():
            if pb and not pb.allows_analyzer(a.id):
                continue
            try:
                findings = await a.analyze(graph, self._ctx(scan, graph, a))
            except Exception:
                log.exception("analyzer %s failed", a.id)
                continue
            for f in findings:
                f.scan_id = scan_id
                if not f.evidence_ids:  # back every finding with the raw output its entities came from
                    f.evidence_ids = self.store.evidence_for(scan_id, f.entity_keys)
                if self.store.add_finding(f):
                    added += 1
                    await self.bus.emit(Events.FINDING_CREATED, scan_id, severity=f.severity.value, title=f.title)
        return added

    def describe_scan(self, scan_id: str, name: str, description: str, actor: str | None = None) -> Scan:
        """Change a scan's name and description. The scan's data is untouched; the change is audited."""
        if self.store.get_scan(scan_id) is None:
            raise ValueError(f"no scan {scan_id}")
        name, description = clean_label(name, 120), clean_label(description, 2000, keep_lines=True)
        self.store.describe_scan(scan_id, name, description)
        self._rec("scan.described", scan_id, actor=actor, name=name, description=description[:300])
        scan = self.store.get_scan(scan_id)
        assert scan is not None
        return scan

    def report_data(self, scan_id: str) -> ReportData:
        scan = self.store.get_scan(scan_id)
        if scan is None:
            raise ValueError(f"no scan {scan_id}")
        jobs = self.store.jobs(scan_id)
        per_module: dict[str, dict[str, Any]] = defaultdict(lambda: {"jobs": 0, "failed": 0, "produced": 0,
                                                                     "seconds": 0.0})
        for j in jobs:
            m = per_module[j.module]
            m["jobs"] += 1
            m["failed"] += j.status == JobStatus.FAILED
            m["produced"] += j.produced
            if j.started and j.finished:
                m["seconds"] += (j.finished - j.started).total_seconds()
        duration = (scan.finished - scan.created).total_seconds() if scan.finished else None
        job_rows = [{"module": k, **v} for k, v in sorted(per_module.items())]
        # one row per real asset and per finding, each marked with the tools that found it
        c = consolidate(self.store.entities(scan_id), self.store.findings(scan_id), self.store.relations(scan_id),
                        job_rows)
        return ReportData(
            scan=scan, entities=c.entities, relations=c.relations, findings=c.findings,
            attribution=c.attribution, merged=c.merged,
            # file name only: reports get shared, and local paths are nobody else's business
            evidence=[ev.model_copy(update={"path": Path(ev.path).name}) for ev in self.store.evidence(scan_id)],
            jobs=job_rows,
            stats={"counts": self.store.counts(scan_id), "duration_seconds": duration},
        )

    async def report(self, scan_id: str, fmt: str, actor: str | None = None) -> bytes:
        for r in self.registry.reporters.values():
            if fmt in r.formats:
                data = await r.render(self.report_data(scan_id), fmt)
                self._rec("report.generated", scan_id, actor=actor, format=fmt, reporter=r.id, bytes=len(data))
                return data
        raise ValueError(f"no reporter for format {fmt!r}")

    # internals ----------------------------------------------------------------
    def _ctx(self, scan: Scan, graph: GraphView, module: Module) -> _Ctx:
        # least privilege: a module only ever sees the secrets its manifest declares
        secrets = {k: self.secrets[k] for k in module.manifest.secrets if k in self.secrets}
        return _Ctx(scan=scan, config=self.module_config.get(module.id, {}), secrets=secrets,
                    runner=self.runner, graph=graph, _bus=self.bus)

    async def _preflight(self, run: _ScanRun) -> None:
        """Skip collectors whose tool isn't available (image not pulled, binary missing)."""
        for c in self.registry.collectors.values():
            if not run.playbook.allows_collector(c.id) or not run.policy.max_mode.allows(c.mode):
                continue
            try:
                health = await c.health(self.runner)
            except Exception as exc:
                run.unavailable[c.id] = repr(exc)
                continue
            if not health.ok:
                run.unavailable[c.id] = health.detail

    async def _cancel_tasks(self, run: _ScanRun) -> None:
        for h in run.flush_handles.values():
            h.cancel()
        for t in list(run.tasks):
            t.cancel()
        await asyncio.gather(*run.tasks, return_exceptions=True)

    def _normalize(self, run: _ScanRun, e: Entity) -> Entity | None:
        try:
            value = ENTITY_TYPES.normalize(e.type, e.value)
        except InvalidEntity:
            run.invalid += 1
            return None
        # a hostname equal to a scope root is the root domain, not a subdomain
        etype = e.type
        if etype == "subdomain" and value in run.scan.scope_domains:
            etype = "domain"
        return e.model_copy(update={"type": etype, "value": value, "scan_id": run.scan.id})

    def _norm_ref(self, run: _ScanRun, ref: EntityRef) -> EntityRef | None:
        e = self._normalize(run, Entity(type=ref.type, value=ref.value))
        return EntityRef(type=e.type, value=e.value) if e else None

    async def _ingest(self, run: _ScanRun, parsed: ParseResult, source: str, parent_depth: int,
                      evidence_id: str | None = None) -> int:
        created_count = 0
        touched: dict[str, tuple[Entity, bool]] = {}
        for raw in parsed.entities:
            e = self._normalize(run, raw)
            if e is None:
                continue
            e.depth = parent_depth + 1
            e.scope = run.policy.scope.classify(e)
            stored, created = self.store.upsert_entity(e, source)
            if created:
                created_count += 1
            touched[stored.key] = (stored, created or touched.get(stored.key, (stored, False))[1])
        if evidence_id:
            self.store.link_evidence(run.scan.id, touched, evidence_id)
        for rel in parsed.relations:
            src, dst = self._norm_ref(run, rel.src), self._norm_ref(run, rel.dst)
            if src and dst:
                self.store.add_relation(run.scan.id, rel.model_copy(update={"src": src, "dst": dst}))
        for e, created in touched.values():
            if created:
                await self.bus.emit(Events.ENTITY_DISCOVERED, run.scan.id, type=e.type, value=e.value,
                                    scope=e.scope.value, depth=e.depth, source=source)
            # Also dispatch entities seen before: one first found at the depth limit and found again
            # on a shorter path must still be expanded. `run.seen` keeps this idempotent.
            self._dispatch(run, e)
        return created_count

    def _dispatch(self, run: _ScanRun, entity: Entity) -> None:
        if run.cancelled or not run.policy.may_expand(entity):
            return
        if entity.depth >= run.playbook.max_depth:
            return
        for c in self.registry.collectors_for(entity.type):
            if not run.playbook.allows_collector(c.id) or c.id in run.unavailable:
                continue
            if not c.accepts(entity):
                continue
            try:
                run.policy.check_input(c.id, c.mode, entity)
            except PolicyDenied as exc:
                if c.id not in run.skipped:  # once per module per scan
                    run.skipped[c.id] = str(exc)
                    self._rec("policy.denied", run.scan.id, module=c.id, mode=c.mode.value, reason=str(exc))
                continue
            key = (c.id, entity.key)
            if key in run.seen:
                continue
            run.seen.add(key)
            if c.batch:
                self._buffer(run, c, entity)
            else:
                self._submit(run, c, [entity])

    def _buffer(self, run: _ScanRun, c: Collector, entity: Entity) -> None:
        buf = run.buffers[c.id]
        if not buf:
            run.pending += 1  # a non-empty buffer counts as pending work
            run.idle.clear()
            loop = asyncio.get_running_loop()
            run.flush_handles[c.id] = loop.call_later(BATCH_WINDOW, self._flush, run, c)
        buf.append(entity)
        if len(buf) >= c.batch_size:
            run.flush_handles.pop(c.id).cancel()
            self._flush(run, c)

    def _flush(self, run: _ScanRun, c: Collector) -> None:
        run.flush_handles.pop(c.id, None)
        items = run.buffers.pop(c.id, [])
        if items:
            self._submit(run, c, items)
        self._done_one(run)  # release the buffer's pending token

    def _submit(self, run: _ScanRun, c: Collector, inputs: list[Entity]) -> None:
        if run.jobs_started >= run.playbook.job_budget:
            run.budget_hit = True
            return
        run.jobs_started += 1
        run.pending += 1
        run.idle.clear()
        job = Job(scan_id=run.scan.id, module=c.id, inputs=[e.key for e in inputs])
        self.store.save_job(job)
        task = asyncio.get_running_loop().create_task(self._run_job(run, c, job, inputs))
        run.tasks.add(task)
        task.add_done_callback(run.tasks.discard)

    def _done_one(self, run: _ScanRun) -> None:
        run.pending -= 1
        if run.pending <= 0:
            run.pending = 0
            run.idle.set()

    async def _run_job(self, run: _ScanRun, c: Collector, job: Job, inputs: list[Entity]) -> None:
        sem = run.module_sems.setdefault(c.id, asyncio.Semaphore(max(1, c.concurrency)))
        evidence_sha: str | None = None
        egress: dict[str, Any] | None = None
        try:
            async with self._global, sem:
                job.status = JobStatus.RUNNING
                job.started = utcnow()
                self.store.save_job(job)
                self._rec("job.started", run.scan.id, job_id=job.id, module=c.id, mode=c.mode.value,
                                  input_count=len(inputs), inputs=job.inputs[:50])
                await self.bus.emit(Events.JOB_STARTED, run.scan.id, module=c.id, inputs=len(inputs))
                ctx = self._ctx(run.scan, self.graph(run.scan.id), c)
                result = await c.collect(inputs, ctx)
                egress = result.egress
                parsed = result.parsed or ParseResult()
                if result.raw:
                    ev = self.evidence.put(run.scan.id, c.id, job.id, result.raw, result.content_type)
                    self.store.add_evidence(ev)
                    job.evidence_id = ev.id
                    evidence_sha = ev.sha256
                    if result.parsed is None:
                        parser = self.registry.parsers.get(c.parser or "")
                        if parser is None:
                            raise RuntimeError(f"{c.id}: no parser {c.parser!r}")
                        parsed = parser.parse(result.raw, c.mapping, source=c.id)
                if result.exit_code not in (0, None) and not parsed.entities:
                    raise RuntimeError(f"exit {result.exit_code}: {result.stderr.strip()[-500:]}")
                parent_depth = max(e.depth for e in inputs)
                job.produced = await self._ingest(run, parsed, source=c.id, parent_depth=parent_depth,
                                                  evidence_id=job.evidence_id)
                job.status = JobStatus.DONE
                await self.bus.emit(Events.JOB_COMPLETED, run.scan.id, module=c.id, produced=job.produced)
        except asyncio.CancelledError:
            job.status = JobStatus.SKIPPED
            job.error = "cancelled"
            raise
        except Exception as exc:
            log.warning("job %s (%s) failed: %s", job.id, c.id, exc)
            job.status = JobStatus.FAILED
            job.error = str(exc)[:1000]
            await self.bus.emit(Events.JOB_FAILED, run.scan.id, module=c.id, error=job.error)
        finally:
            job.finished = utcnow()
            try:
                self.store.save_job(job)
                if job.started:  # jobs cancelled while still queued never ran
                    self._rec("job.finished", run.scan.id, job_id=job.id, module=c.id,
                                      status=job.status.value, produced=job.produced, error=job.error,
                                      evidence_id=job.evidence_id, evidence_sha256=evidence_sha, egress=egress)
            finally:
                self._done_one(run)
