"""Exposure reporting: repositories, redacted secrets, sign-in state of endpoints, and the full-inventory report."""

from __future__ import annotations

import importlib.util
import json
from typing import ClassVar

import pytest
from conftest import FakeDnsx, FakeHttpx, FakeSubfinder, make_engine

from reconharness.core.manifest_collector import ManifestCollector
from reconharness.core.playbook import Playbook
from reconharness.core.policy import Policy, ScopeRules
from reconharness.core.registry import Registry
from reconharness.modules import DOCKER_DIR, MANIFEST_DIR, builtin_modules
from reconharness.modules.analyzers.exposure import (
    ExposedEmails,
    ExposedSecrets,
    OpenAccess,
    PublicCode,
    classify_access,
    looks_sensitive,
)
from reconharness.modules.collectors.github import GitHubCollector, candidates, owns
from reconharness.modules.parsers.generic import JsonlParser, JsonParser
from reconharness.modules.parsers.xml_tools import NmapXmlParser, open_access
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
)

FULL_KEY = "AKIAIOSFODNN7EXAMPLE"  # AWS's documented example key ID, not a real one


def _tool(name: str) -> ManifestCollector:
    reg = Registry()
    for m in builtin_modules():
        reg.register(m)
    reg.load_manifest_dir(MANIFEST_DIR)
    assert not reg.errors
    return reg.collectors[name]  # type: ignore[return-value]


# ---- entity types and scope -----------------------------------------------------------
def test_repository_and_secret_types():
    norm = ENTITY_TYPES.normalize
    assert norm("repository", "https://GitHub.com/Acme/Web-App.git") == "github.com/acme/web-app"
    assert norm("repository", "git@github.com:acme/api") == "github.com/acme/api"
    for bad in ("gitlab.com/acme/x", "github.com/acme", "github.com/acme/..", "github.com/a b/c", "github.com/acme/x;rm"):
        with pytest.raises(InvalidEntity):
            norm("repository", bad)
    assert norm("secret", "aws-access-token AKIA...  @  github.com/acme/api/blob/abc/f#L2").startswith("aws-access-token AKIA... @ ")
    with pytest.raises(InvalidEntity):
        norm("secret", "no location here")


def test_only_the_targets_own_repositories_are_in_scope():
    policy = Policy(ScopeRules(["example.com"], [], []), max_mode=Mode.ACTIVE)
    own = Entity(type="repository", value="github.com/acme/api", attrs={"ownership": "target"})
    fork = Entity(type="repository", value="github.com/acme/fork", attrs={"ownership": "target-unscanned"})
    other = Entity(type="repository", value="github.com/someone/notes", attrs={"ownership": "mentions"})
    bare = Entity(type="repository", value="github.com/someone/else")
    assert [policy.scope.classify(e) for e in (own, fork, other, bare)] == [Scope.IN, Scope.OUT, Scope.OUT, Scope.OUT]
    assert policy.may_expand(own.model_copy(update={"scope": Scope.IN}))
    web = Entity(type="secret", value="github-token ghp_... @ https://www.example.com/app.js")
    off = Entity(type="secret", value="github-token ghp_... @ https://cdn.other.net/app.js")
    repo = Entity(type="secret", value="aws-access-token AKIA... @ github.com/acme/api/blob/abc/f#L2")
    assert [policy.scope.classify(e) for e in (web, off, repo)] == [Scope.IN, Scope.OUT, Scope.IN]


# ---- GitHub collector -------------------------------------------------------------------
def test_github_ownership_needs_the_profile_to_name_the_domain():
    assert owns({"blog": "https://www.example.com/about"}, ["example.com"]) == "example.com"
    assert owns({"blog": "example.com"}, ["example.com"]) == "example.com"
    assert owns({"email": "oss@example.com"}, ["example.com"]) == "example.com"
    assert owns({"blog": "https://example.com.evil.net"}, ["example.com"]) is None  # look-alike host
    assert owns({"blog": "https://notexample.com"}, ["example.com"]) is None
    assert owns({"blog": "", "email": None}, ["example.com"]) is None  # same name, no proof: not the target's
    assert candidates("my-corp.co.uk") == ["my-corp", "mycorp"] and candidates("acme.com") == ["acme"]


class _Ctx:
    def __init__(self, secrets=None, config=None):  # noqa: ANN001
        self.secrets = secrets or {}
        self.config = config or {}
        self.scan = type("S", (), {"scope_domains": ["example.com"], "scope_cidrs": []})()
        self.logged: list[str] = []

    def log(self, msg: str) -> None:
        self.logged.append(msg)


def _fake_github(monkeypatch, calls: list[str]):  # noqa: ANN001, ANN202
    repos = [{"full_name": f"Example/repo{i}", "html_url": f"https://github.com/Example/repo{i}", "fork": i == 1,
              "pushed_at": "2026-01-01T00:00:00Z", "description": "d", "stargazers_count": i} for i in range(4)]

    async def get(self, client, path, notes):  # noqa: ANN001, ANN202
        calls.append(path)
        if path.startswith("/search/users"):
            return {"items": [{"login": "example-fans"}]}
        if path == "/orgs/example":
            return {"login": "Example", "blog": "https://example.com", "html_url": "https://github.com/Example",
                    "public_repos": 4, "is_verified": True}
        if path == "/orgs/example-fans":
            return {"login": "example-fans", "blog": "https://fans.net"}  # similar name, different owner
        if path.startswith("/orgs/Example/repos"):
            return repos
        if path.startswith("/search/code"):
            return {"items": [
                {"path": "deploy/prod.env", "repository": {"full_name": "someone/dotfiles",
                                                           "html_url": "https://github.com/someone/dotfiles"}},
                {"path": "notes.md", "repository": {"full_name": "someone/dotfiles"}},
                {"path": "README.md", "repository": {"full_name": "Example/repo0"}}]}
        return None

    monkeypatch.setattr(GitHubCollector, "_get", get)


async def test_github_collector_lists_owned_and_mentioning_repositories(monkeypatch):
    calls: list[str] = []
    _fake_github(monkeypatch, calls)
    ctx = _Ctx(secrets={"github_token": "tok"}, config={"max_scanned_repos": 2})
    res = await GitHubCollector().collect([Entity(type="domain", value="example.com")], ctx)
    by = {e.value: e for e in res.parsed.entities}
    assert "GitHub: Example" in by and "GitHub: example-fans" not in by
    assert not any(c.startswith("/orgs/example-fans/repos") for c in calls)  # never lists a stranger's repositories
    own = {v: e.attrs["ownership"] for v, e in by.items() if v.startswith("github.com/example/")}
    assert own == {"github.com/example/repo0": "target", "github.com/example/repo1": "target-unscanned",  # a fork
                   "github.com/example/repo2": "target", "github.com/example/repo3": "target-unscanned"}  # past the cap
    other = by["github.com/someone/dotfiles"]
    assert other.attrs["ownership"] == "mentions" and other.attrs["files"] == ["deploy/prod.env", "notes.md"]
    assert by["github.com/example/repo0"].attrs["files"] == ["README.md"]
    rels = {(r.type, r.dst.value) for r in res.parsed.relations}
    assert ("mentioned_in", "github.com/someone/dotfiles") in rels and ("has_repository", "github.com/example/repo1") in rels
    assert b"tok" not in res.raw  # the token is never written to evidence

    calls.clear()
    anon = _Ctx()
    res = await GitHubCollector().collect([Entity(type="domain", value="example.com")], anon)
    assert not any(c.startswith("/search/code") for c in calls)
    assert any("github_token" in m for m in anon.logged)
    assert "github.com/someone/dotfiles" not in {e.value for e in res.parsed.entities}
    assert GitHubCollector.manifest.secrets == ["github_token"] and GitHubCollector.mode == Mode.PASSIVE


# ---- secret scanners ----------------------------------------------------------------------
def test_gitleaks_manifest_keeps_the_target_out_of_the_script_and_maps_redacted_output():
    tool = _tool("gitleaks")
    assert tool.mode == Mode.PASSIVE and tool.tool.egress_profile == "internet" and tool.consumes == {"repository"}
    assert tool.accepts(Entity(type="repository", value="github.com/acme/api"))
    args, _ = tool.build_args([Entity(type="repository", value="github.com/acme/api")])
    script = args[2]
    assert args[:2] == ["sh", "-c"] and "acme" not in script and args[4] == "github.com/acme/api"
    assert "/tmp/raw.json" in script and '"$2/secrets.json"' in script  # the full report never reaches the output folder
    assert ".Secret[0:4]" in script and "Match" not in script  # only a four-character hint is kept
    assert '.RuleID == "generic-api-key" and (.Secret | test("[0-9]") | not)' in script  # word-like generic hits are marked
    out = json.dumps([{"rule": "aws-access-token", "name": "long text", "repo": "github.com/acme/api", "file": "cfg/prod.env",
                       "line": 7, "commit": "abc123", "date": "2026-01-01", "author": "dev", "hint": "AKIA...",
                       "length": 20, "confidence": "normal",
                       "location": "github.com/acme/api/blob/abc123/cfg/prod.env#L7"}]).encode()
    parsed = JsonParser().parse(out, tool.mapping, source="gitleaks")
    secret = next(e for e in parsed.entities if e.type == "secret")
    assert secret.value == "aws-access-token AKIA... @ github.com/acme/api/blob/abc123/cfg/prod.env#L7"
    assert secret.attrs["found_in"] == "repository" and secret.attrs["name"] == "aws-access-token"
    assert secret.attrs["line"] == 7 and secret.attrs["repository"] == "github.com/acme/api"
    assert secret.attrs["confidence"] == "normal"
    assert parsed.relations[0].type == "exposes_secret" and parsed.relations[0].src.value == "github.com/acme/api"


def _websecrets():  # noqa: ANN202
    spec = importlib.util.spec_from_file_location("websecrets", DOCKER_DIR / "kali" / "websecrets.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_websecrets_finds_known_formats_and_never_prints_the_value():
    ws = _websecrets()
    google = "AIza" + "B" * 35
    text = "\n".join([
        f'const a = "{FULL_KEY}";',
        f'maps("{google}")',
        'db = "postgres://app:Sup3rS3cretPw@db.example.com/prod"',
        'doc = "https://user:password@host.example.com/"',  # a documentation placeholder
        'token = "ghp_' + "a" * 36 + '"',
        "nothing to see: sk_test_12345 and AKIA_NOT_A_KEY",
    ])
    hits = ws.scan(text, "https://www.example.com/app.js", "https://www.example.com/")
    assert {h["detector"] for h in hits} == {"aws-access-key-id", "google-api-key", "url-credentials", "github-token"}
    dumped = json.dumps(hits)
    for secret in (FULL_KEY, google, "Sup3rS3cretPw", "a" * 36):
        assert secret not in dumped
    aws = next(h for h in hits if h["detector"] == "aws-access-key-id")
    assert aws["hint"] == "AKIA..." and aws["length"] == 20 and aws["line"] == 1 and aws["note"]
    assert len([h for h in hits if h["detector"] == "url-credentials"]) == 1  # the placeholder is skipped
    assert ws.redact("short") == "..."

    tool = _tool("websecrets")
    assert tool.mode == Mode.LIGHT and tool.tool.egress_profile == "targets"
    assert tool.accepts(Entity(type="url", value="https://www.example.com/"))
    assert not tool.accepts(Entity(type="url", value="https://www.example.com/admin"))
    parsed = JsonlParser().parse("\n".join(json.dumps(h) for h in hits).encode(), tool.mapping, source="websecrets")
    values = {e.value for e in parsed.entities if e.type == "secret"}
    assert "aws-access-key-id AKIA... @ https://www.example.com/app.js" in values
    assert all(r.src.value == "https://www.example.com/" for r in parsed.relations)


# ---- sign-in state ---------------------------------------------------------------------------
def _url(value: str, **attrs) -> Entity:  # noqa: ANN003
    return Entity(type="url", value=value, attrs=attrs, scope=Scope.IN)


def test_access_is_classified_from_one_response():
    cases = [
        (_url("https://www.example.com/", status=200, title="Welcome"), "open"),
        (_url("https://app.example.com/", status=200, title="Sign in to Example"), "login-page"),
        (_url("https://app.example.com/", status=200, title="Console", password_field=["rx"]), "login-page"),
        (_url("https://x.example.com/", status=200, title="Home", final_url="https://x.example.com/Login.jsp"), "login-page"),
        (_url("https://sso.example.com/", status=302, location="https://login.microsoftonline.com/abc/oauth2"), "login-redirect"),
        (_url("https://a.example.com/", status=302, location="/account/login?next=/"), "login-redirect"),
        (_url("https://example.com/", status=301, location="https://www.example.com/"), "redirect"),
        (_url("https://api.example.com/", status=401), "auth-required"),
        (_url("https://api.example.com/", status=403), "denied"),
        (_url("https://old.example.com/", status=503), "error"),
        (_url("https://none.example.com/"), "unknown"),
    ]
    for entity, want in cases:
        assert classify_access(entity)[0] == want, entity.value
    assert looks_sensitive(_url("https://grafana.example.com/", title="Home")) == "grafana"
    assert looks_sensitive(_url("https://www.example.com/", title="Admin dashboard")) == "admin"
    assert looks_sensitive(_url("https://www.example.com/", title="Products")) is None


def test_nmap_scripts_mark_services_that_answer_without_a_password():
    assert open_access({"ftp-anon": "Anonymous FTP login allowed (FTP code 230)"}) == "FTP accepts an anonymous login"
    assert open_access({"redis-info": "\n  Version: 7.2.4\n  Role: master"}) == "Redis answers without a password"
    assert open_access({"redis-info": "ERROR: NOAUTH Authentication required."}) is None
    assert open_access({"mongodb-info": "  errmsg = not authorized on admin"}) is None
    assert open_access({"http-title": "Site"}) is None and open_access({}) is None
    xml = b"""<nmaprun><host><address addr="93.184.216.34" addrtype="ipv4"/>
      <hostnames><hostname name="cache.example.com" type="user"/></hostnames><ports>
      <port protocol="tcp" portid="6379"><state state="open"/><service name="redis" product="Redis key-value store"/>
        <script id="redis-info" output="&#10;  Version: 7.2.4&#10;  Role: master"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
      </ports></host></nmaprun>"""
    ents = {e.value: e for e in NmapXmlParser().parse(xml, [], source="nmap").entities}
    assert ents["cache.example.com:6379/tcp"].attrs["open_access"] == "Redis answers without a password"
    assert "open_access" not in ents["cache.example.com:443/tcp"].attrs
    nmap = _tool("nmap").tool.command
    assert nmap[nmap.index("--script") + 1] == "ftp-anon,redis-info,mongodb-info,memcached-info"
    httpx = _tool("httpx").tool.command
    assert "-location" in httpx and "-extract-regex" in httpx


# ---- end to end: analyzers and the report ----------------------------------------------------
class FakeGitHub(Collector):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(id="fake-github", name="g", kind=ModuleKind.COLLECTOR)
    consumes: ClassVar[set[str]] = {"domain"}
    produces: ClassVar[set[str]] = {"repository"}
    mode: ClassVar[Mode] = Mode.PASSIVE

    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult:
        return CollectResult(raw=b"{}", parsed=ParseResult(entities=[
            Entity(type="repository", value="github.com/example/api", attrs={"ownership": "target", "pushed_at": "2026-01-02"}),
            Entity(type="repository", value="github.com/example/fork", attrs={"ownership": "target-unscanned"}),
            Entity(type="repository", value="github.com/someone/dotfiles",
                   attrs={"ownership": "mentions", "files": ["deploy/prod.env"]}),
            Entity(type="email", value="admin@example.com")]))


class FakeGitleaks(Collector):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(id="fake-gitleaks", name="s", kind=ModuleKind.COLLECTOR)
    consumes: ClassVar[set[str]] = {"repository"}
    produces: ClassVar[set[str]] = {"secret"}
    mode: ClassVar[Mode] = Mode.PASSIVE
    scanned: ClassVar[list[str]] = []

    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult:
        repo = inputs[0].value
        FakeGitleaks.scanned.append(repo)
        return CollectResult(raw=b"[]", parsed=ParseResult(entities=[Entity(
            type="secret", value=f"aws-access-token AKIA... @ {repo}/blob/abc123/cfg/prod.env#L7",
            attrs={"tool": "gitleaks", "found_in": "repository", "detector": "aws-access-token",
                   "name": "aws-access-token", "hint": "AKIA...", "length": 20, "repository": repo,
                   "file": "cfg/prod.env", "line": 7, "commit": "abc1234567890"}), Entity(
            type="secret", value=f"generic-api-key Fore... @ {repo}/blob/abc123/sysmon.xml#L40",
            attrs={"tool": "gitleaks", "found_in": "repository", "detector": "generic-api-key",
                   "name": "generic-api-key", "hint": "Fore...", "length": 16, "confidence": "low",
                   "repository": repo, "file": "sysmon.xml", "line": 40, "commit": "abc1234567890"})]))


async def test_scan_reports_repositories_secrets_emails_and_open_endpoints(tmp_path):
    FakeGitleaks.scanned.clear()
    pbs = {"std": Playbook(id="std", name="std", max_mode=Mode.LIGHT, max_depth=3, job_budget=100, time_budget=30)}
    eng = make_engine(tmp_path, [FakeSubfinder(), FakeDnsx(), FakeHttpx(), FakeGitHub(), FakeGitleaks()], pbs)
    scan = eng.create_scan("example.com", "std", attested_authorized=True)
    await eng.run_scan(scan.id)
    assert FakeGitleaks.scanned == ["github.com/example/api"]  # the fork and the stranger's repository are left alone

    scopes = {e.value: e.scope for e in eng.store.entities(scan.id, "repository")}
    assert scopes == {"github.com/example/api": Scope.IN, "github.com/example/fork": Scope.OUT,
                      "github.com/someone/dotfiles": Scope.OUT}
    titles = {f.title: f.severity for f in eng.store.findings(scan.id)}
    assert titles["Exposed secret: aws-access-token (1)"] == Severity.HIGH
    # a generic match with the shape of ordinary text is listed, and kept apart from real exposures
    assert titles["Scanner matches that look like plain text: generic-api-key (1)"] == Severity.INFO
    assert not any(t.startswith("Exposed secret: generic-api-key") for t in titles)
    assert titles["Public repositories owned by the target (2)"] == Severity.INFO
    assert titles["Third-party public code mentions the target (1 repositories, 1 files)"] == Severity.LOW
    assert titles["Email addresses exposed in public sources (1)"] == Severity.INFO
    assert any(t.startswith("Sensitive-looking endpoints answer without sign-in") for t in titles)  # dev., jenkins.

    md = (await eng.report(scan.id, "md")).decode()
    html = (await eng.report(scan.id, "html")).decode()
    for doc in (md, html):
        for heading in ("Exposed keys and credentials", "Access without sign-in", "Web endpoints", "IP addresses",
                        "Email addresses", "Public repositories", "Other domains seen"):
            assert heading in doc, heading
        assert "admin@example.com" in doc.replace("\\", "") and "93.184.216.34" in doc
        assert "Owned by the target, searched for secrets" in doc and "Third party, mentions the target" in doc
        assert "deploy/prod.env" in doc.replace("\\", "") and "cdn.thirdparty.net" in doc
        assert "Answers without sign-in" in doc and "Looks like plain text" in doc
    assert "AKIA..." in md.replace("\\", "") and "abc1234567" in md
    data = json.loads(await eng.report(scan.id, "json"))
    assert {e["type"] for e in data["entities"]} >= {"repository", "secret", "email", "ip", "url", "subdomain"}


async def test_analyzers_stay_quiet_without_data(tmp_path):
    eng = make_engine(tmp_path, [])
    scan = eng.create_scan("example.com", "passive")
    await eng.run_scan(scan.id)
    from reconharness.core.store import ScanGraph

    g = ScanGraph(eng.store, scan.id)
    for analyzer in (OpenAccess(), ExposedSecrets(), PublicCode(), ExposedEmails()):
        assert await analyzer.analyze(g, None) == []
