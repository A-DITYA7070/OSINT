"""Storage backends.

StoreBackend is the interface. SqlStore holds every query once; SQLiteStore (one file, no
server) and PostgresStore (shared server) differ only in how they connect, lock and spell a
few column types. Evidence blobs go to an EvidenceStore (local disk now, S3/MinIO later).

Timestamps and JSON are stored as text in both databases. The audit chain hashes the exact
stored strings, so keeping them as text means a row copied between databases still verifies.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

from reconharness.core.audit import GENESIS, AuditCheck, AuditEntry, entry_hash
from reconharness.core.auth import Role, Session, User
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

# Schema changes, applied in order and recorded in schema_version. Never edit a released entry: add a new one.
# {serial} and {big} are spelled per database.
MIGRATIONS: list[tuple[int, str]] = [
    (1, """
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY, target TEXT NOT NULL, playbook TEXT NOT NULL, status TEXT NOT NULL,
  scope_domains TEXT NOT NULL, scope_cidrs TEXT NOT NULL, max_mode TEXT NOT NULL,
  created TEXT NOT NULL, finished TEXT, error TEXT
);
CREATE TABLE IF NOT EXISTS entities (
  id {serial}, scan_id TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL,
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
  path TEXT NOT NULL, sha256 TEXT NOT NULL, size {big} NOT NULL, content_type TEXT NOT NULL, ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_evidence_scan ON evidence(scan_id);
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
  seq {big} PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL, interface TEXT NOT NULL,
  action TEXT NOT NULL, scan_id TEXT, detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_audit_scan ON audit(scan_id)
"""),
    (2, """
ALTER TABLE scans ADD COLUMN created_by TEXT;
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL, last_login TEXT,
  failed_logins INTEGER NOT NULL DEFAULT 0, locked_until TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created TEXT NOT NULL, expires TEXT NOT NULL,
  last_seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_sessions_user ON sessions(user_id)
"""),
    (3, """
ALTER TABLE scans ADD COLUMN name TEXT NOT NULL DEFAULT '';
ALTER TABLE scans ADD COLUMN description TEXT NOT NULL DEFAULT ''
"""),
]
SCHEMA_VERSION = MIGRATIONS[-1][0]

# Every table and its columns, in copy order. Used to move a whole database (SQLite -> Postgres).
TABLES: dict[str, tuple[str, ...]] = {
    "scans": ("id", "target", "playbook", "status", "scope_domains", "scope_cidrs", "max_mode", "created",
              "finished", "error", "created_by", "name", "description"),
    "entities": ("id", "scan_id", "type", "value", "attrs", "scope", "sources", "depth", "first_seen", "last_seen"),
    "relations": ("scan_id", "src", "dst", "type", "source"),
    "evidence": ("id", "scan_id", "module", "job_id", "path", "sha256", "size", "content_type", "ts"),
    "findings": ("id", "scan_id", "rule_id", "severity", "title", "description", "entity_keys", "evidence_ids",
                 "status", "ts"),
    "jobs": ("id", "scan_id", "module", "inputs", "status", "started", "finished", "error", "produced",
             "evidence_id"),
    "entity_evidence": ("scan_id", "entity_key", "evidence_id"),
    "audit": ("seq", "ts", "actor", "interface", "action", "scan_id", "detail", "prev_hash", "hash"),
    "users": ("id", "username", "password_hash", "role", "disabled", "created", "last_login", "failed_logins",
              "locked_until"),
}
# sessions are left out on purpose: nobody stays signed in across a move.

Row = Any  # a row readable by column name (sqlite3.Row or a psycopg dict row)

def _dt(v: datetime | None) -> str | None:
    return v.isoformat() if v else None


def _pdt(v: str | None) -> datetime | None:
    return datetime.fromisoformat(v) if v else None


def _rdt(v: str) -> datetime:
    return datetime.fromisoformat(v)


class StoreBackend(Protocol):
    def create_scan(self, scan: Scan) -> None: ...
    def update_scan(self, scan: Scan) -> None: ...
    def describe_scan(self, scan_id: str, name: str, description: str) -> None: ...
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
    def save_user(self, user: User) -> None: ...
    def get_user(self, username: str) -> User | None: ...
    def get_user_by_id(self, user_id: str) -> User | None: ...
    def list_users(self) -> list[User]: ...
    def save_session(self, s: Session) -> None: ...
    def get_session(self, token_hash: str) -> Session | None: ...
    def touch_session(self, token_hash: str, now: str) -> None: ...
    def delete_session(self, token_hash: str) -> None: ...
    def delete_sessions(self, user_id: str) -> None: ...
    def purge_sessions(self, now: str) -> None: ...
    def schema_version(self) -> int: ...
    def close(self) -> None: ...


class _Tx(Protocol):
    def x(self, sql: str, params: Sequence[Any] = ()) -> Any: ...
    def many(self, sql: str, rows: Sequence[Sequence[Any]]) -> None: ...


class SqlStore:
    """Every query, written once with ? placeholders. Subclasses supply the connection."""

    backend = "sql"
    location = ""  # where the data lives, for status output (never includes a password)
    _for_update = ""  # row lock for read-then-write inside a transaction, where the database has one

    def _x(self, sql: str, params: Sequence[Any] = ()) -> Any:
        raise NotImplementedError

    @contextmanager
    def _tx(self, lock_audit: bool = False, lock_schema: bool = False) -> Iterator[_Tx]:
        raise NotImplementedError
        yield  # pragma: no cover

    def close(self) -> None:
        raise NotImplementedError

    def _ddl(self, sql: str) -> str:
        raise NotImplementedError

    def _migrate(self) -> None:
        """Bring the schema up to SCHEMA_VERSION. Safe to run on every start and from several processes."""
        self._x("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
        with self._tx(lock_schema=True) as tx:
            row = tx.x("SELECT MAX(version) AS v FROM schema_version").fetchone()
            have = row["v"] or 0
            for version, script in MIGRATIONS:
                if version <= have:
                    continue
                for stmt in self._ddl(script).split(";"):
                    if stmt.strip():
                        tx.x(stmt)
                tx.x("INSERT INTO schema_version (version) VALUES (?)", (version,))

    def schema_version(self) -> int:
        return int(self._x("SELECT MAX(version) AS v FROM schema_version").fetchone()["v"] or 0)

    # scans ----------------------------------------------------------------
    def create_scan(self, scan: Scan) -> None:
        self._x(
            "INSERT INTO scans (id,target,playbook,status,scope_domains,scope_cidrs,max_mode,created,finished,error,"
            "created_by,name,description) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (scan.id, scan.target, scan.playbook, scan.status.value, json.dumps(scan.scope_domains),
             json.dumps(scan.scope_cidrs), scan.max_mode.value, _dt(scan.created), _dt(scan.finished), scan.error,
             scan.created_by, scan.name, scan.description),
        )

    def describe_scan(self, scan_id: str, name: str, description: str) -> None:
        self._x("UPDATE scans SET name=?, description=? WHERE id=?", (name, description, scan_id))

    def update_scan(self, scan: Scan) -> None:
        self._x(
            "UPDATE scans SET status=?, finished=?, error=? WHERE id=?",
            (scan.status.value, _dt(scan.finished), scan.error, scan.id),
        )

    def _scan(self, r: Row) -> Scan:
        return Scan(
            id=r["id"], target=r["target"], playbook=r["playbook"], status=ScanStatus(r["status"]),
            scope_domains=json.loads(r["scope_domains"]), scope_cidrs=json.loads(r["scope_cidrs"]),
            max_mode=Mode(r["max_mode"]), created=_rdt(r["created"]), finished=_pdt(r["finished"]),
            error=r["error"], created_by=r["created_by"], name=r["name"] or "", description=r["description"] or "",
        )

    def get_scan(self, scan_id: str) -> Scan | None:
        r = self._x("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        return self._scan(r) if r else None

    def list_scans(self, limit: int = 50) -> list[Scan]:
        rows = self._x("SELECT * FROM scans ORDER BY created DESC LIMIT ?", (limit,)).fetchall()
        return [self._scan(r) for r in rows]

    # entities ---------------------------------------------------------------
    def _entity(self, r: Row) -> Entity:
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
        with self._tx() as tx:
            r = tx.x("SELECT * FROM entities WHERE scan_id=? AND type=? AND value=?" + self._for_update,  # noqa: S608
                     (entity.scan_id, entity.type, entity.value)).fetchone()
            existing = self._entity(r) if r else None
            now = utcnow()
            if existing is None:
                sources = sorted({*entity.sources, source})
                new = tx.x(
                    "INSERT INTO entities (scan_id,type,value,attrs,scope,sources,depth,first_seen,last_seen) "
                    "VALUES (?,?,?,?,?,?,?,?,?) RETURNING id",
                    (entity.scan_id, entity.type, entity.value, json.dumps(entity.attrs, default=str),
                     entity.scope.value, json.dumps(sources), entity.depth, _dt(now), _dt(now)),
                ).fetchone()
                stored = entity.model_copy(update={"id": str(new["id"]), "sources": sources,
                                                   "first_seen": now, "last_seen": now})
                return stored, True
            attrs = {**existing.attrs, **{k: v for k, v in entity.attrs.items() if v not in (None, "", [])}}
            sources = sorted({*existing.sources, *entity.sources, source})
            depth = min(existing.depth, entity.depth)
            tx.x(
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
            "INSERT INTO relations (scan_id,src,dst,type,source) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING",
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
    def _relation(r: Row) -> Relation:
        st, sv = r["src"].split(":", 1)
        dt, dv = r["dst"].split(":", 1)
        return Relation(src=EntityRef(type=st, value=sv), dst=EntityRef(type=dt, value=dv),
                        type=r["type"], source=r["source"])

    # evidence / findings / jobs --------------------------------------------
    def add_evidence(self, ev: Evidence) -> None:
        self._x(
            "INSERT INTO evidence (id,scan_id,module,job_id,path,sha256,size,content_type,ts) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (ev.id, ev.scan_id, ev.module, ev.job_id, ev.path, ev.sha256, ev.size, ev.content_type, _dt(ev.ts)),
        )

    @staticmethod
    def _evidence(r: Row) -> Evidence:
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
            with self._tx() as tx:
                tx.many("INSERT INTO entity_evidence (scan_id,entity_key,evidence_id) VALUES (?,?,?) "
                        "ON CONFLICT DO NOTHING", rows)

    def evidence_for(self, scan_id: str, entity_keys: list[str]) -> list[str]:
        """Ids of every evidence item any of these entities was seen in."""
        found: set[str] = set()
        for i in range(0, len(entity_keys), 500):  # stay under the bound-parameter limit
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
        with self._tx(lock_audit=True) as tx:
            last = tx.x("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (last["seq"] + 1, last["hash"]) if last else (1, GENESIS)
            digest = entry_hash(seq, ts.isoformat(), actor, interface, action, scan_id, detail_json, prev)
            tx.x("INSERT INTO audit (seq,ts,actor,interface,action,scan_id,detail,prev_hash,hash) "
                 "VALUES (?,?,?,?,?,?,?,?,?)",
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
            "INSERT INTO findings (id,scan_id,rule_id,severity,title,description,entity_keys,evidence_ids,status,ts) "
            "VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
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
            "INSERT INTO jobs (id,scan_id,module,inputs,status,started,finished,error,produced,evidence_id) "
            "VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT (id) DO UPDATE SET status=excluded.status, "
            "started=excluded.started, finished=excluded.finished, error=excluded.error, "
            "produced=excluded.produced, evidence_id=excluded.evidence_id",
            (job.id, job.scan_id, job.module, json.dumps(job.inputs), job.status.value, _dt(job.started),
             _dt(job.finished), job.error, job.produced, job.evidence_id),
        )

    def jobs(self, scan_id: str) -> list[Job]:
        rows = self._x("SELECT * FROM jobs WHERE scan_id=? ORDER BY started, id", (scan_id,)).fetchall()
        return [
            Job(id=r["id"], scan_id=r["scan_id"], module=r["module"], inputs=json.loads(r["inputs"]),
                status=JobStatus(r["status"]), started=_pdt(r["started"]), finished=_pdt(r["finished"]),
                error=r["error"], produced=r["produced"], evidence_id=r["evidence_id"])
            for r in rows
        ]

    def counts(self, scan_id: str) -> dict[str, int]:
        rows = self._x("SELECT type, COUNT(*) AS c FROM entities WHERE scan_id=? GROUP BY type", (scan_id,)).fetchall()
        return {r["type"]: r["c"] for r in rows}

    # users and sessions -------------------------------------------------------
    @staticmethod
    def _user(r: Row) -> User:
        return User(id=r["id"], username=r["username"], password_hash=r["password_hash"], role=Role(r["role"]),
                    disabled=bool(r["disabled"]), created=_rdt(r["created"]), last_login=_pdt(r["last_login"]),
                    failed_logins=r["failed_logins"], locked_until=_pdt(r["locked_until"]))

    def save_user(self, user: User) -> None:
        self._x(
            "INSERT INTO users (id,username,password_hash,role,disabled,created,last_login,failed_logins,"
            "locked_until) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT (id) DO UPDATE SET "
            "password_hash=excluded.password_hash, role=excluded.role, disabled=excluded.disabled, "
            "last_login=excluded.last_login, failed_logins=excluded.failed_logins, "
            "locked_until=excluded.locked_until",
            (user.id, user.username, user.password_hash, user.role.value, int(user.disabled), _dt(user.created),
             _dt(user.last_login), user.failed_logins, _dt(user.locked_until)),
        )

    def get_user(self, username: str) -> User | None:
        r = self._x("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        return self._user(r) if r else None

    def get_user_by_id(self, user_id: str) -> User | None:
        r = self._x("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        return self._user(r) if r else None

    def list_users(self) -> list[User]:
        return [self._user(r) for r in self._x("SELECT * FROM users ORDER BY username").fetchall()]

    def save_session(self, s: Session) -> None:
        self._x("INSERT INTO sessions (token_hash,user_id,created,expires,last_seen) VALUES (?,?,?,?,?)",
                (s.token_hash, s.user_id, _dt(s.created), _dt(s.expires), _dt(s.last_seen)))

    def get_session(self, token_hash: str) -> Session | None:
        r = self._x("SELECT * FROM sessions WHERE token_hash=?", (token_hash,)).fetchone()
        return Session(token_hash=r["token_hash"], user_id=r["user_id"], created=_rdt(r["created"]),
                       expires=_rdt(r["expires"]), last_seen=_rdt(r["last_seen"])) if r else None

    def touch_session(self, token_hash: str, now: str) -> None:
        self._x("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now, token_hash))

    def delete_session(self, token_hash: str) -> None:
        self._x("DELETE FROM sessions WHERE token_hash=?", (token_hash,))

    def delete_sessions(self, user_id: str) -> None:
        self._x("DELETE FROM sessions WHERE user_id=?", (user_id,))

    def purge_sessions(self, now: str) -> None:
        self._x("DELETE FROM sessions WHERE expires<=?", (now,))

    # whole-database copy ------------------------------------------------------
    def table_counts(self) -> dict[str, int]:
        return {t: self._x(f"SELECT COUNT(*) AS c FROM {t}").fetchone()["c"] for t in TABLES}  # noqa: S608

    def dump_table(self, table: str) -> list[tuple[Any, ...]]:
        cols = TABLES[table]  # KeyError for anything that is not one of our tables
        rows = self._x(f"SELECT {','.join(cols)} FROM {table}").fetchall()  # noqa: S608
        return [tuple(r[c] for c in cols) for r in rows]

    def load_all(self, data: dict[str, list[tuple[Any, ...]]]) -> None:
        """Insert whole tables in one transaction: either everything arrives or nothing does."""
        with self._tx() as tx:
            for table, rows in data.items():
                cols = TABLES[table]
                marks = ",".join("?" * len(cols))
                for i in range(0, len(rows), 1000):
                    tx.many(f"INSERT INTO {table} ({','.join(cols)}) VALUES ({marks})", rows[i:i + 1000])  # noqa: S608
            self._after_load(tx)

    def _after_load(self, tx: _Tx) -> None:
        """Hook: bring id counters back in line after rows were inserted with explicit ids."""


class _SqliteTx:
    def __init__(self, db: sqlite3.Connection) -> None:
        self._db = db

    def x(self, sql: str, params: Sequence[Any] = ()) -> Any:
        return self._db.execute(sql, tuple(params))

    def many(self, sql: str, rows: Sequence[Sequence[Any]]) -> None:
        self._db.executemany(sql, rows)


class SQLiteStore(SqlStore):
    """One file, no server. Good for a single tester on one machine, and for tests."""

    backend = "sqlite"

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        self.location = self.path
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._lock = threading.RLock()
        self._depth = 0
        self._migrate()

    def close(self) -> None:
        self._db.close()

    def _ddl(self, sql: str) -> str:
        return sql.format(serial="INTEGER PRIMARY KEY AUTOINCREMENT", big="INTEGER")

    def _x(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._db.execute(sql, tuple(params))

    @contextmanager
    def _tx(self, lock_audit: bool = False, lock_schema: bool = False) -> Iterator[_Tx]:
        """One write transaction. IMMEDIATE takes the write lock up front, so a read-then-insert
        (the audit chain) is atomic even with another process on the same database."""
        with self._lock:
            if self._depth:  # already inside a transaction on this thread: join it
                yield _SqliteTx(self._db)
                return
            self._db.execute("BEGIN IMMEDIATE")
            self._depth = 1
            try:
                yield _SqliteTx(self._db)
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            else:
                self._db.execute("COMMIT")
            finally:
                self._depth = 0

class _PgTx:
    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def x(self, sql: str, params: Sequence[Any] = ()) -> Any:
        return self._conn.execute(sql.replace("?", "%s"), tuple(params) or None)

    def many(self, sql: str, rows: Sequence[Sequence[Any]]) -> None:
        with self._conn.cursor() as cur:
            cur.executemany(sql.replace("?", "%s"), rows)


class PostgresStore(SqlStore):
    """PostgreSQL: one shared database for the UI, the CLI and any number of testers.

    One connection per process, guarded by a lock; statements are short. A dropped connection
    is reopened once, outside transactions only.
    """

    backend = "postgres"
    _for_update = " FOR UPDATE"
    _SCHEMA_LOCK = 7_265_001  # advisory lock ids: any fixed numbers, shared by every reconharness process
    _AUDIT_LOCK = 7_265_002

    def __init__(self, url: str, password: str | None = None) -> None:
        import psycopg
        from psycopg.conninfo import conninfo_to_dict

        self._psycopg = psycopg
        self._url = url
        self._password = password
        info = conninfo_to_dict(url)
        self.location = f"{info.get('host', 'localhost')}:{info.get('port', 5432)}/{info.get('dbname', '')}"
        self._lock = threading.RLock()
        self._depth = 0
        self._conn = self._connect()
        self._migrate()

    def _connect(self) -> Any:
        from psycopg.rows import dict_row

        kwargs: dict[str, Any] = {"autocommit": True, "row_factory": dict_row, "connect_timeout": 10,
                                  "application_name": "reconharness"}
        if self._password:
            kwargs["password"] = self._password
        return self._psycopg.connect(self._url, **kwargs)

    def close(self) -> None:
        self._conn.close()

    def _ddl(self, sql: str) -> str:
        return sql.format(serial="BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY", big="BIGINT").replace(
            "ADD COLUMN ", "ADD COLUMN IF NOT EXISTS ")

    def _x(self, sql: str, params: Sequence[Any] = ()) -> Any:
        sql = sql.replace("?", "%s")
        args = tuple(params) or None
        with self._lock:
            try:
                return self._conn.execute(sql, args)
            except self._psycopg.OperationalError:
                if self._depth or not (self._conn.closed or self._conn.broken):
                    raise
                self._conn = self._connect()  # the server restarted or the connection idled out
                return self._conn.execute(sql, args)

    @contextmanager
    def _tx(self, lock_audit: bool = False, lock_schema: bool = False) -> Iterator[_Tx]:
        with self._lock:
            if self._depth:
                yield _PgTx(self._conn)
                return
            if self._conn.closed or self._conn.broken:
                self._conn = self._connect()
            self._depth = 1
            try:
                with self._conn.transaction():
                    # held until commit: two processes cannot both read the same "last entry"
                    if lock_audit:
                        self._conn.execute("SELECT pg_advisory_xact_lock(%s)", (self._AUDIT_LOCK,))
                    if lock_schema:
                        self._conn.execute("SELECT pg_advisory_xact_lock(%s)", (self._SCHEMA_LOCK,))
                    yield _PgTx(self._conn)
            finally:
                self._depth = 0

    def _after_load(self, tx: _Tx) -> None:
        tx.x("SELECT setval(pg_get_serial_sequence('entities','id'), "
             "GREATEST((SELECT COALESCE(MAX(id), 0) FROM entities), 1))")


def open_store(database_url: str | None, sqlite_path: str | Path, password: str | None = None) -> SqlStore:
    """PostgreSQL when a database URL is configured, otherwise the SQLite file."""
    if database_url:
        if not database_url.startswith(("postgresql://", "postgres://")):
            raise ValueError("database_url must start with postgresql://")
        return PostgresStore(database_url, password)
    return SQLiteStore(sqlite_path)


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
