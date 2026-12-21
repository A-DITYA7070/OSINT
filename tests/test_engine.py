from __future__ import annotations

import pytest
from conftest import BrokenCollector, FakeDnsx, FakeHttpx, FakeSubfinder, MissingTool, make_engine

from reconharness.core.playbook import Playbook
from reconharness.sdk import JobStatus, Mode, ScanStatus


async def test_full_flow_chains_modules_and_respects_scope(tmp_path):
    eng = make_engine(tmp_path, [FakeSubfinder(), FakeDnsx(), FakeHttpx()])
    scan = eng.create_scan("Example.COM.", "std", attested_authorized=True)
    assert scan.target == "example.com"
    result = await eng.run_scan(scan.id)
    assert result.status == ScanStatus.COMPLETED

    subs = {e.value: e for e in eng.store.entities(scan.id, "subdomain")}
    # wildcard stripped and normalised, third-party host stored but out of scope
    assert "wild.example.com" in subs
    assert subs["cdn.thirdparty.net"].scope.value == "out"
    assert subs["www.example.com"].scope.value == "in"

    # dnsx ran in batches and never on out-of-scope hosts
    flat = [h for call in FakeDnsx.calls for h in call]
    assert "cdn.thirdparty.net" not in flat
    assert "example.com" in flat and "www.example.com" in flat
    assert len(flat) == len(set(flat)), "a module must never run twice on the same entity"
    assert len(FakeDnsx.calls) <= 3

    # CNAME target is stored, out of scope, and not resolved further
    assert subs["shops.myshopify.com"].scope.value == "out"
    assert "shops.myshopify.com" not in flat

    # IPs are not expanded (no CIDR in scope) and stay 'unknown'
    ips = eng.store.entities(scan.id, "ip")
    assert ips and all(i.scope.value == "unknown" for i in ips)

    # relations kept
    rels = {(r.type, r.src.value, r.dst.value) for r in eng.store.relations(scan.id)}
    assert ("cname_to", "shop.example.com", "shops.myshopify.com") in rels
    assert ("has_subdomain", "example.com", "www.example.com") in rels

    # analyzers produced findings
    titles = [f.title for f in eng.store.findings(scan.id)]
    assert any("Possible takeover: shop.example.com" in t for t in titles)
    assert any("Jenkins reachable" in t for t in titles)
    assert any("'dev'" in t for t in titles)

    # evidence recorded for each successful job
    jobs = eng.store.jobs(scan.id)
    assert all(j.status == JobStatus.DONE for j in jobs)
    assert all(j.evidence_id for j in jobs)


async def test_passive_playbook_blocks_light_modules(tmp_path):
    eng = make_engine(tmp_path, [FakeSubfinder(), FakeDnsx(), FakeHttpx()])
    scan = eng.create_scan("example.com", "passive")
    await eng.run_scan(scan.id)
    assert FakeSubfinder.calls == [["example.com"]]
    assert FakeDnsx.calls == []
    assert not eng.store.entities(scan.id, "url")


async def test_failed_job_does_not_break_scan(tmp_path):
    eng = make_engine(tmp_path, [BrokenCollector(), FakeSubfinder()])
    scan = eng.create_scan("example.com", "std", attested_authorized=True)
    result = await eng.run_scan(scan.id)
    assert result.status == ScanStatus.COMPLETED
    statuses = {j.module: j.status for j in eng.store.jobs(scan.id)}
    assert statuses["broken"] == JobStatus.FAILED
    assert statuses["fake-subfinder"] == JobStatus.DONE


async def test_unavailable_tool_is_skipped(tmp_path):
    eng = make_engine(tmp_path, [MissingTool(), FakeSubfinder()])
    scan = eng.create_scan("example.com", "std", attested_authorized=True)
    await eng.run_scan(scan.id)
    assert MissingTool.ran is False
    assert "missing" not in {j.module for j in eng.store.jobs(scan.id)}


async def test_depth_and_budget_limits(tmp_path):
    pbs = {"shallow": Playbook(id="shallow", name="s", max_mode=Mode.LIGHT, max_depth=1, job_budget=100),
           "tiny": Playbook(id="tiny", name="t", max_mode=Mode.LIGHT, max_depth=3, job_budget=1)}
    eng = make_engine(tmp_path, [FakeSubfinder(), FakeDnsx()], playbooks=pbs)
    s1 = eng.create_scan("example.com", "shallow", attested_authorized=True)
    await eng.run_scan(s1.id)
    flat = [h for call in FakeDnsx.calls for h in call]
    assert flat == ["example.com"], "subdomains at depth 1 must not be expanded when max_depth=1"

    s2 = eng.create_scan("example.com", "tiny", attested_authorized=True)
    await eng.run_scan(s2.id)
    assert len(eng.store.jobs(s2.id)) == 1


async def test_invalid_target_rejected(tmp_path):
    eng = make_engine(tmp_path, [FakeSubfinder()])
    for bad in ["example.com; rm -rf /", "$(id).example.com", "-oProxyCommand=x", "localhost", "1.2.3.4", ""]:
        with pytest.raises(ValueError):
            eng.create_scan(bad, "std", attested_authorized=True)


async def test_reports_escape_untrusted_values(tmp_path):
    eng = make_engine(tmp_path, [FakeSubfinder(), FakeDnsx(), FakeHttpx()])
    scan = eng.create_scan("example.com", "std", attested_authorized=True)
    await eng.run_scan(scan.id)
    html = (await eng.report(scan.id, "html")).decode()
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    md = (await eng.report(scan.id, "md")).decode()
    assert "<script>" not in md
    js = (await eng.report(scan.id, "json")).decode()
    assert '"target": "example.com"' in js


async def test_module_only_sees_its_declared_secrets(tmp_path):
    from typing import ClassVar

    from reconharness.sdk import Collector, CollectResult, ModuleKind, ModuleManifest

    class NeedsKey(Collector):
        manifest: ClassVar[ModuleManifest] = ModuleManifest(id="needs-key", name="k", kind=ModuleKind.COLLECTOR,
                                                            secrets=["MINE"])
        consumes: ClassVar[set[str]] = {"domain"}
        produces: ClassVar[set[str]] = set()
        got: ClassVar[list] = []

        async def collect(self, inputs, ctx):  # noqa: ANN001
            NeedsKey.got.append(dict(ctx.secrets))
            return CollectResult()

    class NoKeys(NeedsKey):
        manifest: ClassVar[ModuleManifest] = ModuleManifest(id="no-keys", name="n", kind=ModuleKind.COLLECTOR)
        got: ClassVar[list] = []

        async def collect(self, inputs, ctx):  # noqa: ANN001
            NoKeys.got.append(dict(ctx.secrets))
            return CollectResult()

    eng = make_engine(tmp_path, [NeedsKey(), NoKeys()])
    eng.secrets = {"MINE": "a", "SOMEONE_ELSES": "b"}
    await eng.run_scan(eng.create_scan("example.com", "passive").id)
    assert NeedsKey.got == [{"MINE": "a"}]
    assert NoKeys.got == [{}]


async def test_entity_refound_on_shorter_path_is_still_expanded(tmp_path):
    import asyncio
    from typing import ClassVar

    from reconharness.sdk import Collector, CollectResult, Entity, ModuleKind, ModuleManifest, ParseResult

    def emit(*hosts):  # noqa: ANN002
        return CollectResult(parsed=ParseResult(entities=[Entity(type="subdomain", value=h) for h in hosts]))

    class Fast(Collector):  # domain -> a (depth 1)
        manifest: ClassVar[ModuleManifest] = ModuleManifest(id="fast", name="f", kind=ModuleKind.COLLECTOR)
        consumes: ClassVar[set[str]] = {"domain"}
        produces: ClassVar[set[str]] = {"subdomain"}

        async def collect(self, inputs, ctx):  # noqa: ANN001
            return emit("a.example.com")

    class Slow(Fast):  # domain -> b (depth 1), but only after b was already found at depth 2
        manifest: ClassVar[ModuleManifest] = ModuleManifest(id="slow", name="s", kind=ModuleKind.COLLECTOR)

        async def collect(self, inputs, ctx):  # noqa: ANN001
            await asyncio.sleep(0.3)
            return emit("b.example.com")

    class Chain(Collector):  # a -> b (depth 2 = the limit, so b is not expanded at first)
        manifest: ClassVar[ModuleManifest] = ModuleManifest(id="chain", name="c", kind=ModuleKind.COLLECTOR)
        consumes: ClassVar[set[str]] = {"subdomain"}
        produces: ClassVar[set[str]] = {"subdomain"}
        calls: ClassVar[list] = []

        async def collect(self, inputs, ctx):  # noqa: ANN001
            Chain.calls.append(inputs[0].value)
            return emit("b.example.com") if inputs[0].value == "a.example.com" else CollectResult()

    pbs = {"d2": Playbook(id="d2", name="d", max_mode=Mode.PASSIVE, max_depth=2, job_budget=50, time_budget=30)}
    eng = make_engine(tmp_path, [Fast(), Slow(), Chain()], playbooks=pbs)
    await eng.run_scan(eng.create_scan("example.com", "d2", attested_authorized=True).id)
    assert sorted(Chain.calls) == ["a.example.com", "b.example.com"]


async def test_findings_are_backed_by_evidence(tmp_path):
    eng = make_engine(tmp_path, [FakeSubfinder(), FakeDnsx(), FakeHttpx()])
    scan = eng.create_scan("example.com", "std", attested_authorized=True)
    await eng.run_scan(scan.id)
    evidence = {ev.id: ev for ev in eng.store.evidence(scan.id)}
    findings = eng.store.findings(scan.id)
    assert findings and all(f.evidence_ids for f in findings)
    assert all(i in evidence for f in findings for i in f.evidence_ids)

    # the takeover lead points at the DNS output that showed the CNAME, the panel at the HTTP output
    takeover = next(f for f in findings if f.title.startswith("Possible takeover: shop.example.com"))
    assert "fake-dnsx" in {evidence[i].module for i in takeover.evidence_ids}
    panel = next(f for f in findings if "Jenkins reachable" in f.title)
    assert "fake-httpx" in {evidence[i].module for i in panel.evidence_ids}

    # an entity found by two tools is linked to both outputs
    linked = eng.store.evidence_for(scan.id, ["subdomain:www.example.com"])
    assert {evidence[i].module for i in linked} >= {"fake-subfinder", "fake-dnsx"}

    # every file still matches its hash; tampering and loss are both detected
    assert all(eng.evidence.verify(ev) == "ok" for ev in evidence.values())
    first, second = list(evidence.values())[:2]
    from pathlib import Path
    Path(first.path).write_bytes(b"tampered")
    assert eng.evidence.verify(first) == "modified"
    Path(second.path).unlink()
    assert eng.evidence.verify(second) == "missing"

    # reports cite evidence by id and hash, and never leak the local path
    md = (await eng.report(scan.id, "md")).decode()
    html = (await eng.report(scan.id, "html")).decode()
    js = (await eng.report(scan.id, "json")).decode()
    for doc in (md, html, js):
        assert takeover.evidence_ids[0] in doc and first.sha256 in doc
        assert str(tmp_path) not in doc and str(tmp_path).replace("\\", "\\\\") not in doc


async def test_audit_log_records_who_ran_what_and_detects_tampering(tmp_path):
    from reconharness.core.audit import AuditLog

    eng = make_engine(tmp_path, [FakeSubfinder(), FakeDnsx(), BrokenCollector()])
    eng.audit = AuditLog(eng.store, actor="alice@box", interface="cli")
    scan = eng.create_scan("example.com", "passive", attested_authorized=True)
    await eng.run_scan(scan.id, exclude=["legacy.example.com"])
    await eng.report(scan.id, "json")

    entries = eng.audit.entries(scan.id, limit=None)
    actions = [e.action for e in entries]
    assert actions[0] == "scan.created" and actions[1] == "scan.started"
    assert actions.index("scan.finished") < actions.index("report.generated")
    assert all(e.actor == "alice@box" and e.interface == "cli" for e in entries)

    created = entries[0].detail
    assert created["target"] == "example.com" and created["attested_authorized"] is True
    assert entries[1].detail["exclude"] == ["legacy.example.com"]

    # a light module in a passive scan is refused once, and that refusal is on record
    denied = [e for e in entries if e.action == "policy.denied"]
    assert [e.detail["module"] for e in denied] == ["fake-dnsx"]

    # every job that ran has a start and a finish, with the evidence hash for the ones that produced output
    started = {e.detail["job_id"]: e.detail for e in entries if e.action == "job.started"}
    finished = {e.detail["job_id"]: e.detail for e in entries if e.action == "job.finished"}
    assert started.keys() == finished.keys() and len(started) == 2
    by_module = {d["module"]: d for d in finished.values()}
    assert by_module["broken"]["status"] == "failed" and "exploded" in by_module["broken"]["error"]
    ev = eng.store.get_evidence(by_module["fake-subfinder"]["evidence_id"])
    assert ev and by_module["fake-subfinder"]["evidence_sha256"] == ev.sha256
    assert next(iter(started.values()))["inputs"] == ["domain:example.com"]

    total = len(eng.audit.entries(limit=None))
    assert eng.audit.verify().model_dump() == {"ok": True, "entries": total, "bad_seq": None, "reason": ""}

    x = eng.store._x  # straight to the database, as someone with write access to it would
    original = x("SELECT detail FROM audit WHERE seq=3").fetchone()["detail"]
    x("UPDATE audit SET detail=? WHERE seq=3", ('{"module": "something-else"}',))
    check = eng.audit.verify()
    assert not check.ok and check.bad_seq == 3 and "changed" in check.reason
    x("UPDATE audit SET detail=? WHERE seq=3", (original,))
    assert eng.audit.verify().ok

    x("DELETE FROM audit WHERE seq=2")
    check = eng.audit.verify()
    assert not check.ok and check.bad_seq == 3 and "missing" in check.reason


async def test_cancel_is_audited(tmp_path):
    import asyncio
    from typing import ClassVar

    from reconharness.sdk import Collector, CollectResult, ModuleKind, ModuleManifest

    class Hang(Collector):
        manifest: ClassVar[ModuleManifest] = ModuleManifest(id="hang", name="h", kind=ModuleKind.COLLECTOR)
        consumes: ClassVar[set[str]] = {"domain"}
        produces: ClassVar[set[str]] = set()

        async def collect(self, inputs, ctx):  # noqa: ANN001
            await asyncio.sleep(60)
            return CollectResult()

    eng = make_engine(tmp_path, [Hang()])
    scan = eng.create_scan("example.com", "passive")
    task = asyncio.create_task(eng.run_scan(scan.id))
    await asyncio.sleep(0.2)
    assert await eng.cancel(scan.id)
    result = await task
    assert result.status == ScanStatus.CANCELLED
    actions = [e.action for e in eng.audit.entries(scan.id, limit=None)]
    assert "scan.cancel_requested" in actions and actions[-1] == "scan.finished"
    done = next(e for e in eng.audit.entries(scan.id, limit=None) if e.action == "job.finished")
    assert done.detail["status"] == "skipped" and done.detail["error"] == "cancelled"
    assert eng.audit.verify().ok


async def test_lookalike_domains_are_reported_but_never_expanded(tmp_path):
    from typing import ClassVar

    from reconharness.sdk import Collector, CollectResult, ModuleKind, ModuleManifest

    class FakeTwist(Collector):
        manifest: ClassVar[ModuleManifest] = ModuleManifest(id="fake-twist", name="t", kind=ModuleKind.COLLECTOR)
        consumes: ClassVar[set[str]] = {"domain"}
        produces: ClassVar[set[str]] = {"subdomain"}
        parser: ClassVar[str | None] = "json"
        mapping: ClassVar[list] = [{"where_not": {"fuzzer": "*original"}, "entity": "subdomain",
                                    "value": "$.domain", "attrs": {"lookalike": True, "dns_mx": "$.dns_mx"}}]

        async def collect(self, inputs, ctx):  # noqa: ANN001
            return CollectResult(raw=b'[{"fuzzer":"*original","domain":"example.com"},'
                                     b'{"fuzzer":"homoglyph","domain":"examp1e.com","dns_mx":["mx.examp1e.com"]},'
                                     b'{"fuzzer":"addition","domain":"examplea.com"}]')

    eng = make_engine(tmp_path, [FakeTwist(), FakeDnsx()])
    scan = eng.create_scan("example.com", "std", attested_authorized=True)
    await eng.run_scan(scan.id)

    subs = {e.value: e for e in eng.store.entities(scan.id, "subdomain")}
    assert subs["examp1e.com"].scope.value == "out" and subs["examplea.com"].scope.value == "out"
    assert not eng.store.get_entity(scan.id, "domain", "example.com").attrs.get("lookalike")
    resolved = [h for call in FakeDnsx.calls for h in call]
    assert resolved == ["example.com"], "someone else's lookalike domain must never be probed"

    finding = next(f for f in eng.store.findings(scan.id) if f.rule_id == "lookalike-domains")
    assert finding.title == "Registered lookalike domains (2)" and finding.severity.value == "low"
    assert "examp1e.com (mail)" in finding.description and finding.evidence_ids
