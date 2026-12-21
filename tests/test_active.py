"""Active scanning: the opt-in gate, the active tools' parsers and analyzers, and the web UI."""

from __future__ import annotations

import time
from typing import ClassVar

import pytest
import yaml
from conftest import FakeDnsx, FakeHttpx, FakeSubfinder, make_engine
from fastapi.testclient import TestClient

from reconharness.core.audit import AuditLog
from reconharness.core.auth import AuthService, Role
from reconharness.core.bus import EventBus
from reconharness.core.config import Settings
from reconharness.core.manifest_collector import ManifestCollector
from reconharness.core.playbook import Playbook
from reconharness.core.policy import Policy, PolicyDenied, ScopeRules
from reconharness.core.registry import Registry
from reconharness.interfaces.api import create_api
from reconharness.interfaces.bootstrap import App
from reconharness.modules import MANIFEST_DIR, PLAYBOOK_DIR, builtin_modules
from reconharness.modules.analyzers.rules import ExposedServices, ScannerResults, WeakTls
from reconharness.modules.parsers.generic import JsonlParser, JsonParser
from reconharness.modules.parsers.mapping import apply_mapping
from reconharness.modules.parsers.xml_tools import NmapXmlParser, SslscanXmlParser
from reconharness.sdk import (
    ENTITY_TYPES,
    Collector,
    CollectResult,
    Entity,
    InvalidEntity,
    Mode,
    ModuleContext,
    ModuleKind,
    ModuleManifest,
    ParseResult,
    Scope,
    Severity,
    ToolManifest,
    host_of,
)

ACTIVE_TOOLS = ("nmap", "sslscan", "nikto", "nuclei", "ffuf")
PLAYBOOKS = {
    "passive-domain": Playbook(id="passive-domain", name="p", max_mode=Mode.PASSIVE, time_budget=30),
    "standard-domain": Playbook(id="standard-domain", name="s", max_mode=Mode.LIGHT, time_budget=30),
    "active-domain": Playbook(id="active-domain", name="a", max_mode=Mode.ACTIVE, max_depth=4, time_budget=30),
}


class FakePortScan(Collector):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(id="fake-portscan", name="f", kind=ModuleKind.COLLECTOR)
    consumes: ClassVar[set[str]] = {"subdomain"}
    produces: ClassVar[set[str]] = {"service"}
    mode: ClassVar[Mode] = Mode.ACTIVE
    batch: ClassVar[bool] = True
    ran: ClassVar[list] = []

    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult:
        FakePortScan.ran.extend(e.value for e in inputs)
        ents = [Entity(type="service", value=f"{e.value}:6379/tcp", attrs={"port": 6379, "service": "redis"})
                for e in inputs]
        return CollectResult(parsed=ParseResult(entities=ents))


@pytest.fixture(autouse=True)
def _clear():
    FakePortScan.ran.clear()


def _manifest(tool: str) -> ManifestCollector:
    return ManifestCollector(ToolManifest.model_validate(yaml.safe_load((MANIFEST_DIR / f"{tool}.yaml").read_text())))


# ---- the gate -------------------------------------------------------------------
def test_start_gate_needs_authorization_and_a_separate_active_decision():
    Policy.check_start(Mode.PASSIVE, authorized=False, active_opt_in=False)
    Policy.check_start(Mode.LIGHT, authorized=True, active_opt_in=False)
    Policy.check_start(Mode.ACTIVE, authorized=True, active_opt_in=True)
    for kwargs in ({"authorized": False, "active_opt_in": False}, {"authorized": False, "active_opt_in": True},
                   {"authorized": True, "active_opt_in": False}):
        with pytest.raises(PolicyDenied):
            Policy.check_start(Mode.ACTIVE, **kwargs)
    with pytest.raises(PolicyDenied):
        Policy.check_start(Mode.LIGHT, authorized=False, active_opt_in=True)
    with pytest.raises(PolicyDenied, match="switched off"):
        Policy.check_start(Mode.ACTIVE, authorized=True, active_opt_in=True, allow_active=False)


async def test_engine_refuses_active_scan_without_opt_in_and_audits_it(tmp_path):
    eng = make_engine(tmp_path, [FakeSubfinder(), FakePortScan()], PLAYBOOKS)
    with pytest.raises(PolicyDenied):
        eng.create_scan("example.com", "active-domain", attested_authorized=True)
    with pytest.raises(PolicyDenied):
        eng.create_scan("example.com", "active-domain", active_opt_in=True)
    with pytest.raises(PolicyDenied):
        eng.create_scan("example.com", "standard-domain")
    assert eng.store.list_scans() == []
    denied = [e for e in eng.audit.entries() if e.action == "scan.denied"]
    assert len(denied) == 3 and denied[0].detail["max_mode"] == "active"
    eng.allow_active = False
    with pytest.raises(PolicyDenied):
        eng.create_scan("example.com", "active-domain", attested_authorized=True, active_opt_in=True)


async def test_active_tools_run_only_in_an_opted_in_active_scan(tmp_path):
    eng = make_engine(tmp_path, [FakeSubfinder(), FakePortScan()], PLAYBOOKS)
    std = eng.create_scan("example.com", "standard-domain", attested_authorized=True, active_opt_in=True)
    await eng.run_scan(std.id)
    assert FakePortScan.ran == []  # a standard scan never runs an active tool, whatever flags arrive
    assert eng.store.counts(std.id).get("service") is None
    created = next(e for e in eng.audit.entries(std.id) if e.action == "scan.created")
    assert created.detail["active_opt_in"] is False

    act = eng.create_scan("example.com", "active-domain", attested_authorized=True, active_opt_in=True)
    await eng.run_scan(act.id)
    assert FakePortScan.ran and all(h.endswith("example.com") for h in FakePortScan.ran)
    created = next(e for e in eng.audit.entries(act.id) if e.action == "scan.created")
    assert created.detail["active_opt_in"] is True and created.detail["attested_authorized"] is True
    titles = [f.title for f in eng.store.findings(act.id)]
    assert any(t.startswith("Redis reachable") for t in titles)
    md = (await eng.report(act.id, "md")).decode()
    assert "## Open services" in md and ":6379/tcp" in md


async def test_mcp_scan_level_is_the_assessors_decision(tmp_path, monkeypatch):
    monkeypatch.setenv("RH_HOME", str(tmp_path))
    monkeypatch.setenv("RH_EGRESS", "off")
    import reconharness.interfaces.mcp_server as m

    m._app = None
    try:
        a = m.app()
        assert a.settings.mcp_max_mode == Mode.ACTIVE  # no level is closed by default

        async def idle(scan_id, exclude=None):  # noqa: ANN001, ANN202 - the decision is under test, not the scan
            return None

        monkeypatch.setattr(a.engine, "run_scan", idle)
        # the decision has to be stated: without it the scan does not start
        assert "error" in await m.recon_start("example.com", playbook="standard-domain")
        out = await m.recon_start("example.com", playbook="active-domain", user_confirmed_authorized=True)
        assert "error" in out and "switched on" in out["error"]
        # stated: it starts, and the audit log records who decided what
        out = await m.recon_start("example.com", playbook="active-domain", user_confirmed_authorized=True,
                                  active_scan=True)
        assert out["max_mode"] == "active" and out["status"] == "running"
        created = next(e for e in a.audit.entries(out["scan_id"]) if e.action == "scan.created")
        assert created.detail["active_opt_in"] is True and created.interface == "mcp"
        assert (await m.list_scans())["scans"][0]["scan_id"] == out["scan_id"]
        # an installation can still set its own limit in config.yaml
        a.settings.mcp_max_mode = Mode.PASSIVE
        capped = await m.recon_start("example.com", playbook="active-domain", user_confirmed_authorized=True,
                                     active_scan=True)
        assert "error" in capped and "mcp_max_mode" in capped["error"]
    finally:
        m._tasks.clear()
        m._app = None


# ---- tool definitions -------------------------------------------------------------
def test_active_tools_are_marked_active_and_bundled_playbooks_keep_them_out():
    for tool in ACTIVE_TOOLS:
        assert _manifest(tool).mode == Mode.ACTIVE, tool
    books = {p.stem: yaml.safe_load(p.read_text()) for p in PLAYBOOK_DIR.glob("*.yaml")}
    assert books["active-domain"]["max_mode"] == "active"
    assert books["standard-domain"]["max_mode"] == "light" and books["passive-domain"]["max_mode"] == "passive"
    nuclei, nikto, nmap = (_manifest(t).tool.command for t in ("nuclei", "nikto", "nmap"))
    assert "dos" in nuclei[nuclei.index("-etags") + 1] and "-ni" in nuclei and "-duc" in nuclei
    assert nikto[nikto.index("-Tuning") + 1] == "x6"  # everything except denial of service
    assert "-sT" in nmap and "-sS" not in nmap  # connect scan: no raw sockets in the sandbox


def test_wafw00f_is_active_and_standard_scans_skip_amass():
    from reconharness.core.playbook import load_playbooks

    assert _manifest("wafw00f").mode == Mode.ACTIVE  # it sends XSS/SQL injection test strings
    books = load_playbooks(PLAYBOOK_DIR)
    assert not books["standard-domain"].allows_collector("amass")
    assert books["active-domain"].allows_collector("amass")
    assert books["standard-domain"].allows_collector("subfinder")


def test_site_scanners_only_take_the_root_url():
    for tool in ("nikto", "nuclei", "ffuf", "wafw00f"):
        c = _manifest(tool)
        assert c.accepts(Entity(type="url", value="https://www.example.com/")), tool
        assert c.accepts(Entity(type="url", value="http://www.example.com:8080/")), tool
        assert not c.accepts(Entity(type="url", value="https://www.example.com/admin")), tool
    with pytest.raises(ValueError):
        ToolManifest.model_validate({**_manifest("ffuf").tool.model_dump(), "input": {"type": "url", "match": "("}})


def test_unknown_parser_is_recorded_not_fatal(tmp_path):
    reg = Registry()
    for m in builtin_modules():
        reg.register(m)
    bad = _manifest("nmap").tool.model_dump(mode="json")
    bad["output"]["format"] = "no-such-parser"
    (tmp_path / "bad.yaml").write_text(yaml.safe_dump(bad))
    assert reg.load_manifest_dir(tmp_path) == 0 and "no parser" in next(iter(reg.errors.values()))


# ---- entity types -----------------------------------------------------------------
def test_service_and_vulnerability_entities_follow_scope():
    assert ENTITY_TYPES.normalize("service", "WWW.Example.com:0443/TCP") == "www.example.com:443/tcp"
    for bad in ("www.example.com", "www.example.com:0/tcp", "www.example.com:70000/tcp", "bad host:80/tcp"):
        with pytest.raises(InvalidEntity):
            ENTITY_TYPES.normalize("service", bad)
    v = ENTITY_TYPES.normalize("vulnerability", "  cve-2021-1234   @ https://www.example.com/x ")
    assert v == "cve-2021-1234 @ https://www.example.com/x"
    with pytest.raises(InvalidEntity):
        ENTITY_TYPES.normalize("vulnerability", "no location")
    assert host_of("service", "www.example.com:443/tcp") == "www.example.com"
    assert host_of("vulnerability", "x @ https://a.example.com/p") == "a.example.com"
    assert host_of("vulnerability", "x @ a.example.com:443") == "a.example.com"
    assert host_of("vulnerability", "013587 msg @ a.example.com:80/admin/") == "a.example.com"
    rules = ScopeRules(["example.com"], exclude=["old.example.com"])
    assert rules.classify(Entity(type="service", value="www.example.com:22/tcp")) == Scope.IN
    assert rules.classify(Entity(type="service", value="old.example.com:22/tcp")) == Scope.OUT
    assert rules.classify(Entity(type="service", value="203.0.113.5:22/tcp")) == Scope.UNKNOWN
    assert rules.classify(Entity(type="vulnerability", value="x @ https://evil.test/")) == Scope.OUT


# ---- parsers ----------------------------------------------------------------------
NMAP_XML = b"""<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun>
<host><status state="up"/><address addr="203.0.113.7" addrtype="ipv4"/>
<hostnames><hostname name="www.example.com" type="user"/><hostname name="ptr.isp.test" type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="http" product="nginx" version="1.24" tunnel="ssl"/></port>
<port protocol="tcp" portid="25"><state state="filtered"/><service name="smtp"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="&lt;b&gt;OpenSSH"/></port>
</ports></host></nmaprun>"""

SSLSCAN_XML = b"""<?xml version="1.0"?><document><ssltest host="www.example.com" sniname="www.example.com" port="443">
<protocol type="ssl" version="3" enabled="1"/><protocol type="tls" version="1.0" enabled="1"/>
<protocol type="tls" version="1.2" enabled="1"/><protocol type="tls" version="1.3" enabled="0"/>
<heartbleed sslversion="TLSv1.2" vulnerable="1"/>
<cipher status="preferred" sslversion="TLSv1.2" cipher="AES256-GCM-SHA384" strength="strong"/>
<cipher status="accepted" sslversion="TLSv1.0" cipher="DES-CBC3-SHA" strength="weak"/>
<certificate type="short"><signature-algorithm>sha256WithRSAEncryption</signature-algorithm>
<subject>www.example.com</subject><issuer>Test CA</issuer><self-signed>false</self-signed>
<not-valid-after>Jan  1 00:00:00 2020 GMT</not-valid-after><expired>true</expired></certificate>
</ssltest><ssltest host="closed.example.com" sniname="closed.example.com" port="443"></ssltest></document>"""


def test_nmap_xml_parser_keeps_open_ports_and_links_them_to_the_host():
    r = NmapXmlParser().parse(NMAP_XML, [], source="nmap")
    assert [e.value for e in r.entities] == ["www.example.com:443/tcp", "www.example.com:22/tcp"]
    tls = r.entities[0].attrs
    assert tls["product"] == "nginx" and tls["tunnel"] == "ssl" and tls["ip"] == "203.0.113.7" and tls["port"] == 443
    assert r.entities[1].attrs["product"] == "<b>OpenSSH"  # kept as text; the UI and reports escape it
    assert {(x.src.key, x.type) for x in r.relations} == {("subdomain:www.example.com", "has_service")}


def test_xml_parsers_refuse_entity_declarations_and_garbage():
    bomb = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun><host/></nmaprun>'
    for parser in (NmapXmlParser(), SslscanXmlParser()):
        assert parser.parse(bomb, [], source="t").entities == []
        assert parser.parse(b"not xml at all", [], source="t").entities == []
        assert parser.parse(b"", [], source="t").entities == []


def test_sslscan_parser_reports_weak_protocols_ciphers_and_certificate_state():
    r = SslscanXmlParser().parse(SSLSCAN_XML, [], source="sslscan")
    assert [e.value for e in r.entities] == ["www.example.com:443/tcp"]  # the host with nothing on 443 is dropped
    a = r.entities[0].attrs
    assert a["tls_protocols"] == ["SSLv3", "TLSv1.0", "TLSv1.2"] and a["tls_weak_protocols"] == ["SSLv3", "TLSv1.0"]
    assert a["tls_weak_ciphers"] == ["DES-CBC3-SHA"] and a["tls_heartbleed"] is True
    assert a["cert_expired"] is True and a["cert_self_signed"] is False and a["cert_issuer"] == "Test CA"


def test_mapping_each_and_join():
    rec = {"host": "h.example.com", "port": "80",
           "items": [{"id": "1", "msg": "a", "url": "/x"}, {"id": "2", "msg": "b"}]}
    spec = [{"each": "$.items[*]", "entity": "vulnerability",
             "value": {"sep": " @ ", "join": [{"join": ["$.id", "$.msg"], "sep": " "},
                                             {"sep": "", "skip_missing": True,
                                              "join": [{"join": ["$._parent.host", "$._parent.port"], "sep": ":"},
                                                       "$.url"]}]}}]
    assert [e.value for e in apply_mapping([rec], spec, "t").entities] == ["1 a @ h.example.com:80/x",
                                                                           "2 b @ h.example.com:80"]
    strict = [{"entity": "vulnerability", "value": {"join": ["$.id", "$.missing"], "sep": " @ "}}]
    assert apply_mapping([{"id": "1"}], strict, "t").entities == []


def test_nikto_nuclei_and_ffuf_output_maps_to_entities():
    nikto = _manifest("nikto")
    raw = (b'[{"host":"www.example.com","ip":"203.0.113.7","port":"80","vulnerabilities":['
           b'{"id":"013587","method":"GET","msg":"Suggested security header missing: csp.","url":"/"},'
           b'{"id":"013587","method":"GET","msg":"Suggested security header missing: hsts.","url":"/"},'
           b'{"id":"006230","method":"GET","msg":"Admin login page/section found.","url":"/admin/"}]}]')
    ents = JsonParser().parse(raw, nikto.mapping, source="nikto").entities
    assert len({e.value for e in ents}) == 3  # same check id on the same path stays distinct by message
    assert ents[2].value == "006230 Admin login page/section found. @ www.example.com:80/admin/"
    assert ents[0].attrs["tool"] == "nikto" and host_of("vulnerability", ents[2].value) == "www.example.com"

    nuclei = _manifest("nuclei")
    line = (b'{"template-id":"CVE-2021-41773","info":{"name":"Apache Path Traversal","severity":"critical",'
            b'"description":"d","tags":["cve"]},"matched-at":"https://www.example.com/cgi-bin/x","host":"www.example.com"}')
    e = JsonlParser().parse(line, nuclei.mapping, source="nuclei").entities[0]
    assert e.type == "vulnerability" and e.value == "CVE-2021-41773 @ https://www.example.com/cgi-bin/x"
    assert e.attrs["severity"] == "critical" and e.attrs["name"] == "Apache Path Traversal"

    ffuf = _manifest("ffuf")
    doc = (b'{"results":[{"url":"https://www.example.com/admin","status":301,"length":0,"redirectlocation":"/admin/"},'
           b'{"url":"https://www.example.com/.git/HEAD","status":200,"length":23,"redirectlocation":""}]}')
    found = JsonParser().parse(doc, ffuf.mapping, source="ffuf").entities
    assert [(x.value, x.attrs["status"]) for x in found] == [("https://www.example.com/admin", 301),
                                                             ("https://www.example.com/.git/HEAD", 200)]
    assert found[0].attrs["redirect"] == "/admin/" and "redirect" not in found[1].attrs
    assert ffuf.build_args([Entity(type="url", value="https://www.example.com/")])[0][2] == "https://www.example.com/FUZZ"


# ---- analyzers --------------------------------------------------------------------
class _Graph:
    def __init__(self, ents: list[Entity]) -> None:
        self.ents = ents

    def entities(self, type=None, scope=None):  # noqa: ANN001, A002
        return [e for e in self.ents if (type is None or e.type == type) and (scope is None or e.scope.value == scope)]

    def relations(self, type=None):  # noqa: ANN001, A002
        return []

    def neighbors(self, key, rel_type=None):  # noqa: ANN001
        return []


async def test_analyzers_turn_active_results_into_findings():
    def ent(type_: str, value: str, scope: Scope = Scope.IN, **attrs) -> Entity:  # noqa: ANN003
        return Entity(type=type_, value=value, scope=scope, attrs=attrs)

    g = _Graph([
        ent("service", "db.example.com:3306/tcp", port=3306, service="mysql", seen_by="nmap"),
        ent("service", "www.example.com:443/tcp", port=443, service="http", seen_by="nmap",
            tls_weak_protocols=["TLSv1.0"], cert_expired=True, tls_heartbleed=False),
        ent("service", "other.test:3306/tcp", Scope.OUT, port=3306, service="mysql", seen_by="nmap"),
        ent("vulnerability", "CVE-1 @ https://www.example.com/a", tool="nuclei", severity="high", name="Bad thing"),
        ent("vulnerability", "CVE-1 @ https://app.example.com/a", tool="nuclei", severity="critical", name="Bad thing"),
        ent("vulnerability", "013587 header @ www.example.com:80/", tool="nikto", name="Header missing"),
        ent("vulnerability", "CVE-9 @ https://evil.test/", Scope.OUT, tool="nuclei", severity="critical"),
    ])
    services = await ExposedServices().analyze(g, None)
    assert [(f.severity, f.title) for f in services] == [
        (Severity.MEDIUM, "MySQL reachable from the internet (1)"),
        (Severity.INFO, "Open ports: 2 service(s) on 2 host(s)")]
    assert services[0].entity_keys == ["service:db.example.com:3306/tcp"]  # the out-of-scope host is left out

    tls = {f.title: f.severity for f in await WeakTls().analyze(g, None)}
    assert tls == {"Expired TLS certificate (1)": Severity.MEDIUM,
                   "Deprecated TLS versions enabled (1)": Severity.MEDIUM}

    scanner = await ScannerResults().analyze(g, None)
    assert [(f.severity, f.title) for f in scanner] == [(Severity.CRITICAL, "Bad thing (2)"),
                                                        (Severity.INFO, "nikto: 1 items to review")]
    assert "manual confirmation" in scanner[0].description and len(scanner[0].entity_keys) == 2


# ---- web UI -----------------------------------------------------------------------
def _ui(tmp_path, collectors=None, **settings):  # noqa: ANN001, ANN003
    eng = make_engine(tmp_path, collectors or [FakeSubfinder(), FakeDnsx(), FakeHttpx(), FakePortScan()], PLAYBOOKS)
    cfg = Settings(home=tmp_path, **settings)
    eng.allow_active = cfg.allow_active
    eng.audit = AuditLog(eng.store, actor="tester@lab", interface="ui")
    bus: EventBus = eng.bus
    auth = AuthService(eng.store, eng.audit)
    core = App(cfg, eng.registry, eng.store, eng.runner, PLAYBOOKS, eng, bus, eng.evidence, eng.audit, auth)  # type: ignore[arg-type]
    return create_api(core), eng


PASSWORD = "correct horse battery"


def _signed_in(api, username: str = "tess", role: Role = Role.TESTER) -> TestClient:  # noqa: ANN001
    auth: AuthService = api.state.core.auth
    if api.state.core.store.get_user(username) is None:
        auth.create_user(username, PASSWORD, role, by="setup")
    client = TestClient(api, follow_redirects=False)
    client.__enter__()
    r = client.post("/auth/login", json={"username": username, "password": PASSWORD}, headers={"X-RH-Request": "1"})
    assert r.status_code == 200, r.text
    return client


def _wait(client: TestClient, scan_id: str) -> dict:
    for _ in range(200):
        data = client.get(f"/api/scans/{scan_id}").json()
        if not data["running"]:
            return data
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


POST = {"X-RH-Request": "1"}


def test_ui_needs_sign_in_and_rejects_cross_site_requests(tmp_path):
    api, eng = _ui(tmp_path)
    with TestClient(api, follow_redirects=False) as anon:
        assert anon.get("/api/scans").status_code == 401
        assert anon.post("/api/scans", json={"target": "example.com"}, headers=POST).status_code == 401
        home = anon.get("/")
        assert home.status_code == 303 and home.headers["location"] == "/login"  # not signed in: no app page
        page = anon.get("/login")
        assert page.status_code == 200 and "script-src 'self'" in page.headers["content-security-policy"]
        assert anon.get("/", headers={"Host": "attacker.test"}).status_code == 400  # DNS rebinding
    client = _signed_in(api)
    try:
        cookie = client.cookies.get("rh_session")
        assert cookie and eng.store.get_session(cookie) is None  # the database holds a hash, not the cookie
        assert client.get("/api/scans").json() == {"scans": []}
        body = {"target": "example.com"}
        assert client.post("/api/scans", json=body).status_code == 403  # no custom header: a plain form post
        assert client.post("/api/scans", json=body, headers={**POST, "Origin": "http://evil.test"}).status_code == 403
        assert eng.store.list_scans() == []
    finally:
        client.__exit__(None, None, None)


def test_ui_active_switch_is_enforced_on_the_server(tmp_path):
    api, eng = _ui(tmp_path)
    client = _signed_in(api)
    try:
        meta = client.get("/api/meta").json()
        assert meta["allow_active"] is True
        assert meta["egress"] == "enforce" and all(t["egress"] == "host" for t in meta["tools"])  # fakes: no container
        assert "fake-portscan" in {t["id"] for t in meta["tools"] if t["mode"] == "active"}
        # the page cannot talk the server into it: each flag is checked again here
        for body in ({"target": "example.com", "active": True},
                     {"target": "example.com", "active": True, "authorized": False, "level": "standard"},
                     {"target": "example.com", "level": "standard"}):
            r = client.post("/api/scans", json=body, headers=POST)
            assert r.status_code == 403, body
        assert client.post("/api/scans", json={"target": "not a domain"}, headers=POST).status_code == 400
        bad_level = {"target": "example.com", "level": "nuclear"}
        assert client.post("/api/scans", json=bad_level, headers=POST).status_code == 422
        assert eng.store.list_scans() == [] and FakePortScan.ran == []

        std = client.post("/api/scans", json={"target": "example.com", "level": "standard", "authorized": True},
                          headers=POST)
        assert std.status_code == 201 and std.json()["mode"] == "light"
        assert _wait(client, std.json()["id"])["status"] == "completed" and FakePortScan.ran == []

        act = client.post("/api/scans", json={"target": "example.com", "active": True, "authorized": True,
                                              "exclude": ["jenkins.example.com"]}, headers=POST)
        assert act.status_code == 201 and act.json()["mode"] == "active"
        done = _wait(client, act.json()["id"])
        assert done["status"] == "completed" and done["counts"]["service"] >= 1
        assert FakePortScan.ran and "jenkins.example.com" not in FakePortScan.ran
        scan_id = done["id"]
        assert any(m["module"] == "fake-portscan" and m["mode"] == "active" for m in done["modules"])
        services = client.get(f"/api/scans/{scan_id}/entities", params={"type": "service", "scope": "in"}).json()
        assert services["total"] >= 1 and services["items"][0]["attrs"]["port"] == 6379
        assert client.get(f"/api/scans/{scan_id}/entities", params={"type": "nonsense"}).status_code == 400
        findings = client.get(f"/api/scans/{scan_id}/findings").json()["findings"]
        assert any(f["title"].startswith("Redis reachable") and f["severity"] == "high" for f in findings)
        assert client.get(f"/api/scans/{scan_id}/events").json()["events"]
        report = client.get(f"/api/scans/{scan_id}/report.html")
        assert report.status_code == 200 and report.headers["content-security-policy"].startswith("sandbox")
        assert "attachment" in client.get(f"/api/scans/{scan_id}/report.md").headers["content-disposition"]
        assert client.get("/api/scans/scan_000000000000").status_code == 404
        assert client.get("/api/scans/..%2f..%2fetc").status_code == 404

        log = client.get("/api/audit", params={"verify": True}).json()
        assert log["chain"]["ok"] is True
        created = [e for e in log["entries"] if e["action"] == "scan.created" and e["scan_id"] == scan_id][0]
        assert created["actor"] == "tess" and created["interface"] == "ui"  # the signed-in user, not the OS user
        assert {e["actor"] for e in log["entries"] if e["scan_id"] == scan_id} == {"tess"}
        assert created["detail"]["active_opt_in"] is True
        assert sum(e["action"] == "scan.denied" for e in log["entries"]) == 3
    finally:
        client.__exit__(None, None, None)


def test_ui_respects_the_installation_wide_active_switch(tmp_path):
    api, eng = _ui(tmp_path, allow_active=False)
    client = _signed_in(api)
    try:
        assert client.get("/api/meta").json()["allow_active"] is False
        r = client.post("/api/scans", json={"target": "example.com", "active": True, "authorized": True}, headers=POST)
        assert r.status_code == 403 and "switched off" in r.json()["detail"]
        assert eng.store.list_scans() == []
    finally:
        client.__exit__(None, None, None)
