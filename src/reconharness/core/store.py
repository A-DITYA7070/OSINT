"""Storage backends.

StoreBackend is the interface; SQLiteStore is the v1 implementation. A Postgres
backend implements the same methods later. Evidence blobs go to an EvidenceStore
(local disk now, S3/MinIO later).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

from reconharness.core.audit import GENESIS, AuditCheck, AuditEntry, entry_hash
from reconharness.sdk.models import (
    Entity,
    EntityRef,
    Evidence,
    Finding,
    Job,
    JobStatus,
    Mode,
    Relation,
    Scan,
    ScanStatus,
    Scope,
    Severity,
    utcnow,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY, target TEXT NOT NULL, playbook TEXT NOT NULL, status TEXT NOT NULL,
  scope_domains TEXT NOT NULL, scope_cidrs TEXT NOT NULL, max_mode TEXT NOT NULL,
  created TEXT NOT NULL, finished TEXT, error TEXT
);
CREATE TABLE IF NOT EXISTS entities (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL,
  attrs TEXT NOT NULL, scope TEXT NOT NULL, sources TEXT NOT NULL, depth INTEGER NOT NULL,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  UNIQUE(scan_id, type, value)
);
CREATE INDEX IF NOT EXISTS ix_entities_scan_type ON entities(scan_id, type);
CREATE TABLE IF NOT EXISTS relations (
  scan_id TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL, type TEXT NOT NULL, source TEXT,
  UNIQUE(scan_id, src, dst, type)
);
CREATE INDEX IF NOT EXISTS ix_rel_src ON relations(scan_id, src);
CREATE INDEX IF NOT EXISTS ix_rel_dst ON relations(scan_id, dst);
CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, module TEXT NOT NULL, job_id TEXT NOT NULL,
  path TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL, content_type TEXT NOT NULL, ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, rule_id TEXT NOT NULL, severity TEXT NOT NULL,
  title TEXT NOT NULL, description TEXT NOT NULL, entity_keys TEXT NOT NULL, evidence_ids TEXT NOT NULL,
  status TEXT NOT NULL, ts TEXT NOT NULL,
  UNIQUE(scan_id, rule_id, title)
);
CREATE TABLE IF NOT EXISTS jobs (
  id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, module TEXT NOT NULL, inputs TEXT NOT NULL,
  status TEXT NOT NULL, started TEXT, finished TEXT, error TEXT, produced INTEGER NOT NULL DEFAULT 0,
  evidence_id TEXT
);
CREATE INDEX IF NOT EXISTS ix_jobs_scan ON jobs(scan_id);
CREATE TABLE IF NOT EXISTS entity_evidence (
  scan_id TEXT NOT NULL, entity_key TEXT NOT NULL, evidence_id TEXT NOT NULL,
  UNIQUE(scan_id, entity_key, evidence_id)
);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL, interface TEXT NOT NULL,
  action TEXT NOT NULL, scan_id TEXT, detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_audit_scan ON audit(scan_id);
"""


def _dt(v: datetime | None) -> str | None:
    return v.isoformat() if v else None


def _pdt(v: str | None) -> datetime | None:
    return datetime.fromisoformat(v) if v else None


def _rdt(v: str) -> datetime:
    return datetime.fromisoformat(v)


class StoreBackend(Protocol):
    def create_scan(self, scan: Scan) -> None: ...
    def update_scan(self, scan: Scan) -> None: ...
    def get_scan(self, scan_id: str) -> Scan | None: ...
    def list_scans(self, limit: int = 50) -> list[Scan]: ...
    def upsert_entity(self, entity: Entity, source: str) -> tuple[Entity, bool]: ...
    def get_entity(self, scan_id: str, type: str, value: str) -> Entity | None: ...
    def add_relation(self, scan_id: str, rel: Relation) -> bool: ...
    def entities(self, scan_id: str, type: str | None = None, scope: str | None = None) -> list[Entity]: ...
    def relations(self, scan_id: str, type: str | None = None) -> list[Relation]: ...
    def relations_of(self, scan_id: str, key: str, type: str | None = None) -> list[Relation]: ...
    def add_evidence(self, ev: Evidence) -> None: ...
    def get_evidence(self, evidence_id: str) -> Evidence | None: ...
    def evidence(self, scan_id: str) -> list[Evidence]: ...
    def link_evidence(self, scan_id: str, entity_keys: Iterable[str], evidence_id: str) -> None: ...
    def evidence_for(self, scan_id: str, entity_keys: list[str]) -> list[str]: ...
    def append_audit(self, actor: str, interface: str, action: str, scan_id: str | None,
                     detail: dict[str, Any]) -> AuditEntry: ...
    def audit(self, scan_id: str | None = None, limit: int | None = 200) -> list[AuditEntry]: ...
    def verify_audit(self) -> AuditCheck: ...
    def add_finding(self, f: Finding) -> bool: ...
    def findings(self, scan_id: str, min_severity: Severity = Severity.INFO) -> list[Finding]: ...
    def save_job(self, job: Job) -> None: ...
    def jobs(self, scan_id: str) -> list[Job]: ...
    def counts(self, scan_id: str) -> dict[str, int]: ...


class SQLiteStore:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(SCHEMA)
        self._lock = threading.RLock()

    def close(self) -> None:
        self._db.close()

    def _x(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._db.execute(sql, params)

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        """One write transaction. IMMEDIATE takes the write lock up front, so a read-then-insert
        (the audit chain) is atomic even with another process on the same database."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    # scans ----------------------------------------------------------------
    def create_scan(self, scan: Scan) -> None:
        self._x(
            "INSERT INTO scans VALUES (?,?,?,?,?,?,?,?,?,?)",
            (scan.id, scan.target, scan.playbook, scan.status.value, json.dumps(scan.scope_domains),
             json.dumps(scan.scope_cidrs), scan.max_mode.value, _dt(scan.created), _dt(scan.finished), scan.error),
        )

    def update_scan(self, scan: Scan) -> None:
        self._x(
            "UPDATE scans SET status=?, finished=?, error=? WHERE id=?",
            (scan.status.value, _dt(scan.finished), scan.error, scan.id),
        )

    def _scan(self, r: sqlite3.Row) -> Scan:
        return Scan(
            id=r["id"], target=r["target"], playbook=r["playbook"], status=ScanStatus(r["status"]),
            scope_domains=json.loads(r["scope_domains"]), scope_cidrs=json.loads(r["scope_cidrs"]),
            max_mode=Mode(r["max_mode"]), created=_rdt(r["created"]), finished=_pdt(r["finished"]),
            error=r["error"],
        )

    def get_scan(self, scan_id: str) -> Scan | None:
        r = self._x("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        return self._scan(r) if r else None

    def list_scans(self, limit: int = 50) -> list[Scan]:
        rows = self._x("SELECT * FROM scans ORDER BY created DESC LIMIT ?", (limit,)).fetchall()
        return [self._scan(r) for r in rows]

    # entities ---------------------------------------------------------------
    def _entity(self, r: sqlite3.Row) -> Entity:
        return Entity(
            id=str(r["id"]), scan_id=r["scan_id"], type=r["type"], value=r["value"],
            attrs=json.loads(r["attrs"]), scope=Scope(r["scope"]), sources=json.loads(r["sources"]),
            depth=r["depth"], first_seen=_rdt(r["first_seen"]), last_seen=_rdt(r["last_seen"]),
        )

    def get_entity(self, scan_id: str, type: str, value: str) -> Entity | None:
        r = self._x("SELECT * FROM entities WHERE scan_id=? AND type=? AND value=?", (scan_id, type, value)).fetchone()
        return self._entity(r) if r else None

    def upsert_entity(self, entity: Entity, source: str) -> tuple[Entity, bool]:
        """Insert or merge. Returns (stored entity, created?)."""
        assert entity.scan_id
        with self._lock:
            existing = self.get_entity(entity.scan_id, entity.type, entity.value)
            now = utcnow()
            if existing is None:
                sources = sorted({*entity.sources, source})
                cur = self._db.execute(
                    "INSERT INTO entities (scan_id,type,value,attrs,scope,sources,depth,first_seen,last_seen) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (entity.scan_id, entity.type, entity.value, json.dumps(entity.attrs, default=str),
                     entity.scope.value, json.dumps(sources), entity.depth, _dt(now), _dt(now)),
                )
                stored = entity.model_copy(update={"id": str(cur.lastrowid), "sources": sources,
                                                   "first_seen": now, "last_seen": now})
                return stored, True
            attrs = {**existing.attrs, **{k: v for k, v in entity.attrs.items() if v not in (None, "", [])}}
            sources = sorted({*existing.sources, *entity.sources, source})
            depth = min(existing.depth, entity.depth)
            self._db.execute(
                "UPDATE entities SET attrs=?, sources=?, depth=?, last_seen=? WHERE id=?",
                (json.dumps(attrs, default=str), json.dumps(sources), depth, _dt(now), int(existing.id or 0)),
            )
            return existing.model_copy(update={"attrs": attrs, "sources": sources, "depth": depth,
                                               "last_seen": now}), False

    def entities(self, scan_id: str, type: str | None = None, scope: str | None = None) -> list[Entity]:
        sql, params = "SELECT * FROM entities WHERE scan_id=?", [scan_id]
        if type:
            sql += " AND type=?"
            params.append(type)
        if scope:
            sql += " AND scope=?"
            params.append(scope)
        return [self._entity(r) for r in self._x(sql + " ORDER BY type, value", tuple(params)).fetchall()]

    # relations --------------------------------------------------------------
    def add_relation(self, scan_id: str, rel: Relation) -> bool:
        cur = self._x(
            "INSERT OR IGNORE INTO relations VALUES (?,?,?,?,?)",
            (scan_id, rel.src.key, rel.dst.key, rel.type, rel.source),
        )
        return cur.rowcount > 0

    def relations(self, scan_id: str, type: str | None = None) -> list[Relation]:
        sql, params = "SELECT * FROM relations WHERE scan_id=?", [scan_id]
        if type:
            sql += " AND type=?"
            params.append(type)
        return [self._relation(r) for r in self._x(sql, tuple(params)).fetchall()]

    def relations_of(self, scan_id: str, key: str, type: str | None = None) -> list[Relation]:
        """Relations touching one entity key; uses the src/dst indexes instead of a full scan."""
        sql, params = "SELECT * FROM relations WHERE scan_id=? AND (src=? OR dst=?)", [scan_id, key, key]
        if type:
            sql += " AND type=?"
            params.append(type)
        return [self._relation(r) for r in self._x(sql, tuple(params)).fetchall()]

    @staticmethod
    def _relation(r: sqlite3.Row) -> Relation:
        st, sv = r["src"].split(":", 1)
        dt, dv = r["dst"].split(":", 1)
        return Relation(src=EntityRef(type=st, value=sv), dst=EntityRef(type=dt, value=dv),
                        type=r["type"], source=r["source"])

    # evidence / findings / jobs --------------------------------------------
    def add_evidence(self, ev: Evidence) -> None:
        self._x(
            "INSERT INTO evidence VALUES (?,?,?,?,?,?,?,?,?)",
            (ev.id, ev.scan_id, ev.module, ev.job_id, ev.path, ev.sha256, ev.size, ev.content_type, _dt(ev.ts)),
        )

    @staticmethod
    def _evidence(r: sqlite3.Row) -> Evidence:
        return Evidence(id=r["id"], scan_id=r["scan_id"], module=r["module"], job_id=r["job_id"], path=r["path"],
                        sha256=r["sha256"], size=r["size"], content_type=r["content_type"], ts=_rdt(r["ts"]))

    def get_evidence(self, evidence_id: str) -> Evidence | None:
        r = self._x("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
        return self._evidence(r) if r else None

    def evidence(self, scan_id: str) -> list[Evidence]:
        rows = self._x("SELECT * FROM evidence WHERE scan_id=? ORDER BY ts, id", (scan_id,)).fetchall()
        return [self._evidence(r) for r in rows]

    def link_evidence(self, scan_id: str, entity_keys: Iterable[str], evidence_id: str) -> None:
        """Record that these entities were seen in this piece of raw output."""
        rows = [(scan_id, k, evidence_id) for k in entity_keys]
        if rows:
            with self._tx() as db:
                db.executemany("INSERT OR IGNORE INTO entity_evidence VALUES (?,?,?)", rows)

    def evidence_for(self, scan_id: str, entity_keys: list[str]) -> list[str]:
        """Ids of every evidence item any of these entities was seen in."""
        found: set[str] = set()
        for i in range(0, len(entity_keys), 500):  # stay under SQLite's bound-parameter limit
            chunk = entity_keys[i:i + 500]
            marks = ",".join("?" * len(chunk))
            rows = self._x(f"SELECT DISTINCT evidence_id FROM entity_evidence WHERE scan_id=? "  # noqa: S608
                           f"AND entity_key IN ({marks})", (scan_id, *chunk)).fetchall()
            found.update(r["evidence_id"] for r in rows)
        return sorted(found)

    # audit ------------------------------------------------------------------
    def append_audit(self, actor: str, interface: str, action: str, scan_id: str | None,
                     detail: dict[str, Any]) -> AuditEntry:
        ts = utcnow()
        detail_json = json.dumps(detail, sort_keys=True, default=str)
        with self._tx() as db:
            last = db.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (last["seq"] + 1, last["hash"]) if last else (1, GENESIS)
            digest = entry_hash(seq, ts.isoformat(), actor, interface, action, scan_id, detail_json, prev)
            db.execute("INSERT INTO audit VALUES (?,?,?,?,?,?,?,?,?)",
                       (seq, ts.isoformat(), actor, interface, action, scan_id, detail_json, prev, digest))
        return AuditEntry(seq=seq, ts=ts, actor=actor, interface=interface, action=action, scan_id=scan_id,
                          detail=json.loads(detail_json), prev_hash=prev, hash=digest)

    def audit(self, scan_id: str | None = None, limit: int | None = 200) -> list[AuditEntry]:
        """The most recent `limit` entries (all when None), oldest first."""
        sql = "SELECT * FROM audit"
        params: list[Any] = []
        if scan_id:
            sql += " WHERE scan_id=?"
            params.append(scan_id)
        sql += " ORDER BY seq DESC"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)
        rows = self._x(sql, tuple(params)).fetchall()
        return [AuditEntry(seq=r["seq"], ts=_rdt(r["ts"]), actor=r["actor"], interface=r["interface"],
                           action=r["action"], scan_id=r["scan_id"], detail=json.loads(r["detail"]),
                           prev_hash=r["prev_hash"], hash=r["hash"]) for r in reversed(rows)]

    def verify_audit(self) -> AuditCheck:
        prev, expected, n = GENESIS, 1, 0
        for r in self._x("SELECT * FROM audit ORDER BY seq").fetchall():
            n += 1
            if r["seq"] != expected:
                return AuditCheck(ok=False, entries=n, bad_seq=r["seq"], reason=f"entry {expected} is missing")
            if r["prev_hash"] != prev:
                return AuditCheck(ok=False, entries=n, bad_seq=r["seq"], reason="does not chain to the entry before")
            want = entry_hash(r["seq"], r["ts"], r["actor"], r["interface"], r["action"], r["scan_id"],
                              r["detail"], r["prev_hash"])
            if r["hash"] != want:
                return AuditCheck(ok=False, entries=n, bad_seq=r["seq"], reason="content was changed")
            prev, expected = r["hash"], expected + 1
        return AuditCheck(ok=True, entries=n)

    def add_finding(self, f: Finding) -> bool:
        cur = self._x(
            "INSERT OR IGNORE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?)",
            (f.id, f.scan_id, f.rule_id, f.severity.value, f.title, f.description, json.dumps(f.entity_keys),
             json.dumps(f.evidence_ids), f.status, _dt(f.ts)),
        )
        return cur.rowcount > 0

    def findings(self, scan_id: str, min_severity: Severity = Severity.INFO) -> list[Finding]:
        rows = self._x("SELECT * FROM findings WHERE scan_id=?", (scan_id,)).fetchall()
        out = [
            Finding(id=r["id"], scan_id=r["scan_id"], rule_id=r["rule_id"], severity=Severity(r["severity"]),
                    title=r["title"], description=r["description"], entity_keys=json.loads(r["entity_keys"]),
                    evidence_ids=json.loads(r["evidence_ids"]), status=r["status"], ts=_rdt(r["ts"]))
            for r in rows
        ]
        out = [f for f in out if f.severity.rank >= min_severity.rank]
        return sorted(out, key=lambda f: (-f.severity.rank, f.title))

    def save_job(self, job: Job) -> None:
        self._x(
            "INSERT OR REPLACE INTO jobs VALUES (?,?,?,?,?,?,?,?,?,?)",
            (job.id, job.scan_id, job.module, json.dumps(job.inputs), job.status.value, _dt(job.started),
             _dt(job.finished), job.error, job.produced, job.evidence_id),
        )

    def jobs(self, scan_id: str) -> list[Job]:
        rows = self._x("SELECT * FROM jobs WHERE scan_id=? ORDER BY started", (scan_id,)).fetchall()
        return [
            Job(id=r["id"], scan_id=r["scan_id"], module=r["module"], inputs=json.loads(r["inputs"]),
                status=JobStatus(r["status"]), started=_pdt(r["started"]), finished=_pdt(r["finished"]),
                error=r["error"], produced=r["produced"], evidence_id=r["evidence_id"])
            for r in rows
        ]

    def counts(self, scan_id: str) -> dict[str, int]:
        rows = self._x("SELECT type, COUNT(*) c FROM entities WHERE scan_id=? GROUP BY type", (scan_id,)).fetchall()
        return {r["type"]: r["c"] for r in rows}


class ScanGraph:
    """GraphView over one scan, handed to analyzers and reporters (read-only)."""

    def __init__(self, store: StoreBackend, scan_id: str) -> None:
        self._store = store
        self._scan_id = scan_id

    def entities(self, type: str | None = None, scope: str | None = None) -> list[Entity]:
        return self._store.entities(self._scan_id, type, scope)

    def relations(self, type: str | None = None) -> list[Relation]:
        return self._store.relations(self._scan_id, type)

    def neighbors(self, key: str, rel_type: str | None = None) -> list[Entity]:
        out = []
        for rel in self._store.relations_of(self._scan_id, key, rel_type):
            other = rel.dst if rel.src.key == key else rel.src if rel.dst.key == key else None
            if other:
                e = self._store.get_entity(self._scan_id, other.type, other.value)
                if e:
                    out.append(e)
        return out


class EvidenceStore:
    """Content-addressed raw output on local disk."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)

    def put(self, scan_id: str, module: str, job_id: str, data: bytes, content_type: str) -> Evidence:
        digest = hashlib.sha256(data).hexdigest()
        folder = self.root / scan_id
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{module}-{digest[:16]}.out"
        if not path.exists():
            path.write_bytes(data)
        return Evidence(scan_id=scan_id, module=module, job_id=job_id, path=str(path), sha256=digest,
                        size=len(data), content_type=content_type)

    def _safe_path(self, ev: Evidence) -> Path | None:
        """The file for an evidence record, only if it really lives under the evidence root."""
        path = Path(ev.path).resolve()
        return path if path.is_relative_to(self.root.resolve()) and path.is_file() else None

    def verify(self, ev: Evidence) -> str:
        """'ok', 'missing' or 'modified': does the file on disk still match the recorded hash?"""
        path = self._safe_path(ev)
        if path is None:
            return "missing"
        return "ok" if hashlib.sha256(path.read_bytes()).hexdigest() == ev.sha256 else "modified"

    def read(self, ev: Evidence, max_bytes: int = 1_000_000) -> bytes:
        path = self._safe_path(ev)
        if path is None:
            raise FileNotFoundError(ev.id)
        with path.open("rb") as fh:
            return fh.read(max_bytes)
