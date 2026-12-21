"""External MCP servers, de-duplication of results, and which-tool-found-what."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from reconharness.core.config import McpServerSettings
from reconharness.core.dedup import canonical, consolidate
from reconharness.harness import Agent, ToolCall, Turn
from reconharness.sdk import Entity, Finding, Scan, Scope, Severity
from tests.test_harness import ScriptedProvider, _seed_scan, _web, assistant  # noqa: F401 - fixture

FAKE = str(Path(__file__).with_name("fake_mcp_server.py"))


def _ent(type_: str, value: str, *sources: str, scope: Scope = Scope.IN, **attrs: object) -> Entity:
    return Entity(scan_id="s", type=type_, value=value, scope=scope, sources=list(sources), attrs=dict(attrs))


def test_rows_that_differ_only_in_spelling_become_one_row_with_every_tool():
    ents = [
        _ent("url", "https://www.example.com/login", "httpx", status=200),
        _ent("url", "https://WWW.example.com:443/login/", "katana", status=200, title="Sign in"),
        _ent("url", "http://www.example.com/login", "archiveurls", archived=True),  # never requested: same lead
        _ent("url", "http://www.example.com/old", "archiveurls", archived=True),
        _ent("url", "https://www.example.com/old/", "paramspider", archived=True),
        _ent("url", "http://www.example.com/live", "httpx", status=301),  # http and https answers stay apart
        _ent("url", "https://www.example.com/live", "httpx", status=200),
        _ent("subdomain", "dev.example.com", "subfinder"),
        _ent("subdomain", "DEV.example.com.", "amass"),
        _ent("email", "Admin@Example.com", "theharvester"),
        _ent("email", "admin@example.com", "whois"),
        _ent("secret", "aws AKIA... @ a", "gitleaks", tool="gitleaks", repository="github.com/o/r", file="prod.env",
             hint="AKIA", length=20, commit="1111"),
        _ent("secret", "AWS AKIA... @ b", "trufflehog", tool="trufflehog", repository="github.com/o/r",
             file="prod.env", hint="AKIA", length=20, commit="2222"),
        _ent("secret", "aws AKIA... @ c", "gitleaks", tool="gitleaks", repository="github.com/o/r", file="other.env",
             hint="AKIA", length=20),
    ]
    findings = [
        Finding(scan_id="s", rule_id="exposed-secrets", severity=Severity.MEDIUM, title="Exposed AWS key (2)",
                entity_keys=["secret:aws AKIA... @ a", "secret:AWS AKIA... @ b"], evidence_ids=["ev1"]),
        Finding(scan_id="s", rule_id="ai.review", severity=Severity.HIGH, title="exposed  AWS key",
                description="Longer text from the review.", entity_keys=["secret:AWS AKIA... @ b"],
                evidence_ids=["ev2"]),
        Finding(scan_id="s", rule_id="interesting-hosts", severity=Severity.INFO, title="Hosts named 'dev' (2)",
                entity_keys=["subdomain:dev.example.com", "subdomain:DEV.example.com."]),
    ]
    c = consolidate(ents, findings, jobs=[{"module": "nikto", "jobs": 1, "failed": 1}])
    by = {e.value: e for e in c.entities}
    assert c.merged == {"assets": 6, "findings": 1} and len(c.entities) == 8
    login = by["https://www.example.com/login"]
    assert login.sources == ["archiveurls", "httpx", "katana"] and login.attrs["title"] == "Sign in"
    assert "archived" not in login.attrs and login.attrs["merged_rows"] == 3
    assert by["https://www.example.com/old/"].sources == ["archiveurls", "paramspider"]
    assert {"http://www.example.com/live", "https://www.example.com/live"} <= set(by)
    assert by["dev.example.com"].sources == ["amass", "subfinder"]
    secret = next(e for e in c.entities if e.type == "secret" and e.attrs.get("merged_rows"))
    assert secret.attrs["tool"] == "gitleaks, trufflehog" and secret.sources == ["gitleaks", "trufflehog"]
    assert canonical(ents[11]) != canonical(ents[13])  # same key shape in another file is another secret

    key = next(f for f in c.findings if "AWS" in f.title.upper())
    assert key.severity == Severity.HIGH and key.entity_keys == [secret.key]
    assert key.evidence_ids == ["ev2", "ev1"] and key.description == "Longer text from the review."
    assert key.found_by == ["ai-review", "gitleaks", "trufflehog"]
    dev = next(f for f in c.findings if "dev" in f.title)
    assert dev.entity_keys == ["subdomain:dev.example.com"] and dev.found_by == ["amass", "subfinder"]

    rows = {r["tool"]: r for r in c.attribution}
    assert rows["httpx"]["assets"] == 3 and rows["httpx"]["only_this_tool"] == 2
    assert rows["gitleaks"]["by_type"] == {"secret": 2} and rows["gitleaks"]["only_this_tool"] == 1
    assert rows["trufflehog"]["findings"] == 1 and rows["ai-review"]["findings"] == 1
    assert rows["nikto"] == {"tool": "nikto", "assets": 0, "only_this_tool": 0, "by_type": {}, "findings": 0,
                             "jobs": 1, "failed": 1}


async def test_report_and_api_show_one_row_per_asset_and_who_found_it(assistant):  # noqa: ANN001, F811
    scan = Scan(target="example.com", playbook="passive-domain", scope_domains=["example.com"])
    assistant.store.create_scan(scan)
    for value, tool in (("https://example.com/a", "httpx"), ("https://example.com/a/", "katana"),
                        ("https://example.com/b", "katana")):
        assistant.store.upsert_entity(Entity(scan_id=scan.id, type="url", value=value, scope=Scope.IN,
                                             attrs={"status": 200}), tool)
    assistant.store.add_finding(Finding(scan_id=scan.id, rule_id="open-access", severity=Severity.INFO,
                                        title="Open endpoints", entity_keys=["url:https://example.com/a/"]))
    md = (await assistant.engine.report(scan.id, "md")).decode()
    assert "## Which tool found what" in md and "| katana | 2 | 1 | 2 url |" in md
    assert "Duplicates folded into one row: **1** assets" in md and "Found by: **httpx, katana**" in md
    assert md.count("| https://example.com/a | 200 |") == 1 and "| httpx, katana |" in md
    html = (await assistant.engine.report(scan.id, "html")).decode()
    assert "Which tool found what" in html and "<b>httpx, katana</b>" in html

    _api, client, _prov = _web(assistant, [])
    rows = client.get(f"/api/scans/{scan.id}/entities").json()
    assert rows["total"] == 2 and rows["duplicates_merged"] == 1
    assert client.get(f"/api/scans/{scan.id}/entities?source=httpx").json()["total"] == 1
    assert client.get(f"/api/scans/{scan.id}/findings").json()["findings"][0]["found_by"] == ["httpx", "katana"]
    tools = client.get(f"/api/scans/{scan.id}/tools").json()
    assert [t["tool"] for t in tools["tools"]] == ["katana", "httpx"] and tools["duplicates_merged"]["assets"] == 1


@pytest.fixture
def with_server(assistant):  # noqa: ANN001, ANN201, F811
    assistant.settings.mcp_servers = {"osint": McpServerSettings(
        command=sys.executable, args=[FAKE], exclude=["osint_config_set"])}
    return assistant


async def test_external_tools_join_the_tool_set_and_each_call_is_the_assessors(with_server):  # noqa: ANN001
    from reconharness.interfaces.assistant import build_agent

    app = with_server
    scan_id = _seed_scan(app)
    asked: list[str] = []

    async def ask(text: str) -> bool:
        asked.append(text)
        return len(asked) > 1  # decline the first call, approve the second

    call = {"domain": "example.com", "reconharness_scan_id": scan_id}
    prov = ScriptedProvider([Turn("", [ToolCall("a", "osint_subdomain_enum", call)], "tools"),
                             Turn("", [ToolCall("b", "osint_subdomain_enum", call)], "tools"),
                             Turn("Done.", [], "end")])
    agent: Agent = build_agent(app, prov, ask=ask, actor="tess")
    assert await agent.ask("Find more subdomains of example.com") == "Done."

    names = {t.name: t for t in prov.tools}
    assert "osint_subdomain_enum" in names and "osint_config_set" not in names  # excluded in the config
    assert "osint__list_scans" in names and "theirs" not in names["list_scans"].description  # ours is never shadowed
    assert "external tool from the 'osint' MCP server" in names["osint_subdomain_enum"].description
    assert "Tool:      osint_subdomain_enum" in asked[0] and "outside the reconharness scope check" in asked[0]

    first, second = prov.conv.results[0][0], prov.conv.results[1][0]
    assert first.is_error and "declined" in first.text
    assert "api.example.com" in second.text and "ghp_abcdefghijklmnopqrstuvwxyz0123456789" not in second.text
    assert "4 new and 0 known in-scope assets" in second.text

    # in-scope names joined the scan, attributed to the external tool; the rest stayed out
    ents = {e.key: e for e in app.store.entities(scan_id)}
    assert ents["subdomain:api.example.com"].sources == ["osint:osint_subdomain_enum"]
    assert "email:admin@example.com" in ents and "subdomain:other.example.org" not in ents
    assert any(ev.module == "osint:osint_subdomain_enum" for ev in app.store.evidence(scan_id))
    actions = [e.action for e in app.audit.entries(None, 100)]
    assert actions.count("ai.external_decision") == 2 and "mcp.external_call" in actions


async def test_a_review_runs_external_tools_only_when_its_starter_allowed_them(with_server):  # noqa: ANN001
    import reconharness.interfaces.mcp_server as m
    from reconharness.interfaces.review import run_review

    app = with_server
    m._app = app
    scan_id = _seed_scan(app)
    done = Turn("Summary. Next steps: none.", [], "end")
    off = ScriptedProvider([Turn("", [ToolCall("a", "graph_query", {"scan_id": scan_id})], "tools"),
                            Turn("", [ToolCall("b", "get_findings", {"scan_id": scan_id})], "tools"),
                            Turn("", [ToolCall("c", "get_findings", {"scan_id": scan_id})], "tools"), done])
    await run_review(app, scan_id, off, search=False)
    assert not any(t.name.startswith("osint") for t in off.tools)

    on = ScriptedProvider([Turn("", [ToolCall("a", "osint_subdomain_enum", {"domain": "example.com"})], "tools"),
                           Turn("", [ToolCall("b", "get_findings", {"scan_id": scan_id})], "tools"),
                           Turn("", [ToolCall("c", "get_findings", {"scan_id": scan_id})], "tools"), done])
    await run_review(app, scan_id, on, search=False, external=True, actor="tess")
    assert "subdomain:new.example.com" in {e.key for e in app.store.entities(scan_id)}  # filed without being asked
    started = [e for e in app.audit.entries(scan_id, 100) if e.action == "ai.review.started"]
    assert sorted(e.detail["external_tools"] for e in started) == [[], ["osint"]]


async def test_a_server_that_will_not_start_costs_only_its_own_tools(assistant):  # noqa: ANN001, F811
    from reconharness.interfaces.assistant import McpToolbox, Toolbox
    from reconharness.interfaces.external import ExternalTools

    assistant.settings.mcp_servers = {"gone": McpServerSettings(command="no-such-program-here", start_timeout=10)}
    ext = ExternalTools(assistant)
    specs = await Toolbox(McpToolbox(), ext).specs()
    assert {"recon_start", "list_scans"} <= {t.name for t in specs} and "gone" in ext.errors
    assert ext.describe()[0]["tools"] == [] and ext.describe()[0]["error"]


async def test_a_small_model_that_stops_early_is_reminded_once(assistant):  # noqa: ANN001, F811
    import reconharness.interfaces.mcp_server as m
    from reconharness.interfaces.review import run_review

    m._app = assistant
    scan_id = _seed_scan(assistant)
    prov = ScriptedProvider([Turn("I will proceed with searching.", [], "end"), Turn("Nothing more found.", [], "end")])
    res = await run_review(assistant, scan_id, prov, search=False)
    assert len(prov.conv.users) == 2 and "You stopped before doing the work" in prov.conv.users[1]
    assert res.summary.endswith("Nothing more found.")


def test_a_scan_carries_a_name_and_description_that_can_be_changed(assistant):  # noqa: ANN001, F811
    _api, client, _prov = _web(assistant, [])
    h = {"X-RH-Request": "1"}
    made = client.post("/api/scans", json={"target": "example.com", "name": "  Q1 external\treview ",
                                           "description": "Ticket DLD-1\n\x07 second   line"}, headers=h)
    assert made.status_code == 201, made.text
    scan_id = made.json()["id"]
    assert made.json()["name"] == "Q1 external review" and made.json()["description"] == "Ticket DLD-1\nsecond line"
    assert client.get("/api/scans").json()["scans"][0]["name"] == "Q1 external review"
    md = client.get(f"/api/scans/{scan_id}/report.md").text
    assert md.startswith("# Recon report: Q1 external review") and "**Target:** example.com" in md
    assert "**Description:** Ticket DLD-1 second line" in md
    assert "<h1>Recon report: Q1 external review</h1>" in client.get(f"/api/scans/{scan_id}/report.html").text

    changed = client.put(f"/api/scans/{scan_id}/label", json={"name": "Renamed", "description": ""}, headers=h)
    assert changed.status_code == 200 and changed.json()["name"] == "Renamed" and changed.json()["description"] == ""
    assert client.put("/api/scans/scan_000000000000/label", json={"name": "x"}, headers=h).status_code == 404
    assert client.put(f"/api/scans/{scan_id}/label", json={"name": "n" * 121}, headers=h).status_code == 422
    actions = [e.action for e in assistant.audit.entries(scan_id, 50)]
    assert "scan.described" in actions
    assert assistant.store.schema_version() == 3 and assistant.store.get_scan(scan_id).name == "Renamed"
