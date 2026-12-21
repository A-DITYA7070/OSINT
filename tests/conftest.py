from __future__ import annotations

import json
import os
from typing import ClassVar

import pytest

from reconharness.core.engine import Engine
from reconharness.core.playbook import Playbook
from reconharness.core.registry import Registry
from reconharness.core.store import TABLES, EvidenceStore, PostgresStore, SQLiteStore, SqlStore
from reconharness.modules import builtin_modules
from reconharness.modules.collectors.web_sources import COLLECTORS
from reconharness.sdk import (
    Collector,
    CollectResult,
    Entity,
    Health,
    Mode,
    ModuleContext,
    ModuleKind,
    ModuleManifest,
    RunnerResult,
)

FAKE_SUBS = {
    "example.com": ["www.example.com", "dev.example.com", "shop.example.com", "cdn.thirdparty.net",
                    "jenkins.example.com", "*.wild.example.com"],
}


class FakeRunner:
    async def run(self, **kw) -> RunnerResult:  # noqa: ANN003
        return RunnerResult(exit_code=0, stdout=b"", stderr="")

    async def image_present(self, image: str) -> bool:
        return True


class FakeSubfinder(Collector):
    """Emits raw JSONL like subfinder, parsed by the real jsonl parser + mapping."""

    manifest: ClassVar[ModuleManifest] = ModuleManifest(id="fake-subfinder", name="f", kind=ModuleKind.COLLECTOR)
    consumes: ClassVar[set[str]] = {"domain"}
    produces: ClassVar[set[str]] = {"subdomain"}
    mode: ClassVar[Mode] = Mode.PASSIVE
    parser: ClassVar[str | None] = "jsonl"
    mapping: ClassVar[list] = [{"entity": "subdomain", "value": "$.host", "attrs": {"source": "$.source"},
                                "relations": [{"type": "has_subdomain", "entity": "domain", "value": "$.input",
                                               "direction": "in"}]}]
    calls: ClassVar[list] = []

    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult:
        FakeSubfinder.calls.append([e.value for e in inputs])
        lines = [json.dumps({"host": h, "input": inputs[0].value, "source": "fake"})
                 for h in FAKE_SUBS.get(inputs[0].value, [])]
        lines.append("not json garbage")
        return CollectResult(raw="\n".join(lines).encode())


class FakeDnsx(Collector):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(id="fake-dnsx", name="f", kind=ModuleKind.COLLECTOR)
    consumes: ClassVar[set[str]] = {"domain", "subdomain"}
    produces: ClassVar[set[str]] = {"ip", "subdomain"}
    mode: ClassVar[Mode] = Mode.LIGHT
    batch: ClassVar[bool] = True
    batch_size: ClassVar[int] = 100
    parser: ClassVar[str | None] = "jsonl"
    mapping: ClassVar[list] = [{"entity": "subdomain", "value": "$.host", "relations": [
        {"type": "resolves_to", "entity": "ip", "value": "$.a[*]"},
        {"type": "cname_to", "entity": "subdomain", "value": "$.cname[*]"}]}]
    calls: ClassVar[list] = []

    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult:
        FakeDnsx.calls.append(sorted(e.value for e in inputs))
        out = []
        for e in inputs:
            rec: dict = {"host": e.value, "a": ["93.184.216.34"]}
            if e.value == "shop.example.com":
                rec = {"host": e.value, "cname": ["shops.myshopify.com"]}
            out.append(json.dumps(rec))
        return CollectResult(raw="\n".join(out).encode())


class FakeHttpx(Collector):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(id="fake-httpx", name="f", kind=ModuleKind.COLLECTOR)
    consumes: ClassVar[set[str]] = {"subdomain"}
    produces: ClassVar[set[str]] = {"url"}
    mode: ClassVar[Mode] = Mode.LIGHT
    batch: ClassVar[bool] = True
    parser: ClassVar[str | None] = "jsonl"
    mapping: ClassVar[list] = [{"entity": "url", "value": "$.url", "attrs": {"status": "$.status_code",
                                "title": "$.title", "tech": "$.tech"},
                                "relations": [{"type": "has_url", "entity": "subdomain", "value": "$.input",
                                               "direction": "in"}]}]

    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult:
        out = []
        for e in inputs:
            title = "Dashboard [Jenkins]" if e.value.startswith("jenkins") else "<script>alert(1)</script>"
            out.append(json.dumps({"url": f"https://{e.value}", "input": e.value, "status_code": 200,
                                   "title": title, "tech": ["Nginx"]}))
        return CollectResult(raw="\n".join(out).encode())


class BrokenCollector(Collector):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(id="broken", name="b", kind=ModuleKind.COLLECTOR)
    consumes: ClassVar[set[str]] = {"domain"}
    produces: ClassVar[set[str]] = set()

    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult:
        raise RuntimeError("tool exploded")


class MissingTool(Collector):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(id="missing", name="m", kind=ModuleKind.COLLECTOR)
    consumes: ClassVar[set[str]] = {"domain"}
    produces: ClassVar[set[str]] = set()
    ran: ClassVar[bool] = False

    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult:
        MissingTool.ran = True
        return CollectResult()

    async def health(self, runner=None) -> Health:  # noqa: ANN001
        return Health(ok=False, detail="image not pulled")


PG_URL = os.environ.get("RH_TEST_DATABASE_URL")  # set to run the whole suite against PostgreSQL
_open: list[SqlStore] = []


def make_store(tmp_path, name: str = "t.db") -> SqlStore:  # noqa: ANN001
    """A clean store: a fresh SQLite file, or the PostgreSQL test database emptied."""
    if PG_URL:
        assert "test" in PG_URL.rsplit("/", 1)[-1], "refusing to empty a database not named *test*"
        store: SqlStore = PostgresStore(PG_URL, os.environ.get("RH_TEST_DATABASE_PASSWORD"))
        store._x("TRUNCATE " + ", ".join([*TABLES, "sessions"]) + " RESTART IDENTITY")
    else:
        store = SQLiteStore(tmp_path / name)
    _open.append(store)
    return store


def make_engine(tmp_path, collectors, playbooks=None, max_workers=4):  # noqa: ANN001
    reg = Registry()
    web_ids = {c.id for c in COLLECTORS} | {"github"}
    for m in builtin_modules():
        if m.id not in web_ids:  # no network in tests
            reg.register(m)
    for c in collectors:
        reg.register(c)
    pbs = playbooks or {
        "std": Playbook(id="std", name="std", max_mode=Mode.LIGHT, max_depth=3, job_budget=100, time_budget=30),
        "passive": Playbook(id="passive", name="p", max_mode=Mode.PASSIVE, max_depth=3, job_budget=100),
    }
    store = make_store(tmp_path)
    return Engine(reg, store, EvidenceStore(tmp_path / "ev"), FakeRunner(), pbs, max_workers=max_workers)


@pytest.fixture(autouse=True)
def _reset():
    FakeSubfinder.calls.clear()
    FakeDnsx.calls.clear()
    MissingTool.ran = False
    import reconharness.core.auth as auth
    import reconharness.core.engine as eng
    eng.BATCH_WINDOW = 0.05
    auth.SCRYPT_N = 2**10  # real cost is 2**17; tests only need the mechanism
    yield
    while _open:
        try:
            _open.pop().close()
        except Exception:  # noqa: S110 - already closed by the test
            pass
