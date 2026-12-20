from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from reconharness.core.manifest_collector import ManifestCollector
from reconharness.core.policy import Policy, PolicyDenied, ScopeRules
from reconharness.core.registry import Registry
from reconharness.core.runner import docker_argv
from reconharness.modules import MANIFEST_DIR
from reconharness.modules.parsers.generic import JsonlParser, LinesParser, RegexParser
from reconharness.modules.parsers.mapping import resolve
from reconharness.sdk import ENTITY_TYPES, Entity, InvalidEntity, Mode, Scope, ToolManifest, validate_target


@pytest.mark.parametrize("raw,expected", [
    ("WWW.Example.COM.", "www.example.com"), ("*.example.com", "example.com"),
    ("bücher.de", "xn--bcher-kva.de"),
])
def test_hostname_normalisation(raw, expected):
    assert ENTITY_TYPES.normalize("subdomain", raw) == expected


@pytest.mark.parametrize("bad", ["exa mple.com", "-bad.com", "a..b.com", "com", "x" * 300 + ".com", "1.2.3.4"])
def test_hostname_rejects(bad):
    with pytest.raises(InvalidEntity):
        ENTITY_TYPES.normalize("subdomain", bad)


def test_url_ip_email_normalisation():
    assert ENTITY_TYPES.normalize("url", "HTTPS://WWW.Example.com:443") == "https://www.example.com/"
    assert ENTITY_TYPES.normalize("url", "http://a.example.com:8080/x?y=1#frag") == "http://a.example.com:8080/x?y=1"
    assert ENTITY_TYPES.normalize("ip", " 2001:DB8::1 ") == "2001:db8::1"
    assert ENTITY_TYPES.normalize("email", "Bob@Example.COM") == "bob@example.com"
    assert ENTITY_TYPES.normalize("asn", "as13335") == "AS13335"
    assert validate_target("https://Example.com/path") == "example.com"


def test_scope_rules():
    rules = ScopeRules(domains=["example.com"], cidrs=["10.0.0.0/24"], exclude=["legacy.example.com"])
    assert rules.classify(Entity(type="subdomain", value="a.example.com")) == Scope.IN
    assert rules.classify(Entity(type="subdomain", value="evilexample.com")) == Scope.OUT
    assert rules.classify(Entity(type="subdomain", value="x.legacy.example.com")) == Scope.OUT
    assert rules.classify(Entity(type="url", value="https://a.example.com/")) == Scope.IN
    assert rules.classify(Entity(type="ip", value="10.0.0.7")) == Scope.IN
    assert rules.classify(Entity(type="ip", value="8.8.8.8")) == Scope.UNKNOWN
    assert rules.classify(Entity(type="email", value="a@example.com")) == Scope.IN


def test_policy_modes():
    p = Policy(ScopeRules(domains=["example.com"]), max_mode=Mode.LIGHT)
    p.check_module("x", Mode.PASSIVE)
    p.check_module("x", Mode.LIGHT)
    with pytest.raises(PolicyDenied):
        p.check_module("x", Mode.ACTIVE)
    with pytest.raises(PolicyDenied):
        p.check_input("x", Mode.PASSIVE, Entity(type="subdomain", value="a.other.com", scope=Scope.OUT))


def test_resolve_paths():
    rec = {"host": "a", "a": ["1.1.1.1", "2.2.2.2"], "n": {"x": [{"y": 1}, {"y": 2}]}, "tech": ["Nginx", "PHP"]}
    assert resolve(rec, "$.host") == ["a"]
    assert resolve(rec, "$.a[*]") == ["1.1.1.1", "2.2.2.2"]
    assert resolve(rec, "$.a[1]") == ["2.2.2.2"]
    assert resolve(rec, "$.n.x[*].y") == [1, 2]
    assert resolve(rec, "$.tech") == [["Nginx", "PHP"]]
    assert resolve(rec, "$.missing") == []
    assert resolve(rec, "constant") == ["constant"]


def test_parsers():
    raw = b'{"host":"a.example.com","input":"example.com","source":"crtsh"}\nbroken\n{"host":"b.example.com"}\n'
    mapping = [{"entity": "subdomain", "value": "$.host", "attrs": {"source": "$.source", "tool": "x"},
                "relations": [{"type": "has_subdomain", "entity": "domain", "value": "$.input", "direction": "in"}]}]
    r = JsonlParser().parse(raw, mapping, source="t")
    subs = [e for e in r.entities if e.type == "subdomain"]
    assert [e.value for e in subs] == ["a.example.com", "b.example.com"]
    assert subs[0].attrs == {"source": "crtsh", "tool": "x"}
    assert r.relations[0].src.value == "example.com" and r.relations[0].dst.value == "a.example.com"

    lines = LinesParser().parse(b"x.example.com\n\n y.example.com \n", [{"entity": "subdomain", "value": "$.line"}],
                                source="t")
    assert [e.value for e in lines.entities] == ["x.example.com", "y.example.com"]

    rx = RegexParser().parse(b"Discovered open port 443/tcp on 10.0.0.1\n",
                             [{"pattern": r"port (?P<port>\d+)/tcp on (?P<ip>[\d.]+)", "entity": "ip",
                               "value": "$.ip", "attrs": {"port": "$.port"}}], source="t")
    assert rx.entities[0].value == "10.0.0.1" and rx.entities[0].attrs["port"] == "443"

    unmapped = JsonlParser().parse(b'{"weird": 1}\n', [], source="t")
    assert unmapped.entities[0].type == "artifact"


def test_builtin_manifests_valid():
    reg = Registry()
    assert reg.load_manifest_dir(MANIFEST_DIR) == 33
    assert not reg.errors
    expected = {"subfinder", "dnsx", "httpx", "amass", "theharvester", "dnsrecon", "assetfinder", "wafw00f",
                "whois", "sublist3r", "dnstwist", "whatweb", "nmap", "sslscan", "nikto", "nuclei",
                "ffuf", "gitleaks", "websecrets"}
    assert expected <= set(reg.collectors)
    assert reg.collectors["dnsx"].consumes == {"domain", "subdomain"}


def test_manifest_rejects_bad_command():
    base = yaml.safe_load((Path(MANIFEST_DIR) / "subfinder.yaml").read_text())
    with pytest.raises(ValidationError):
        ToolManifest.model_validate({**base, "command": ["-d", "{{target}}", "{{evil}}"]})
    with pytest.raises(ValidationError):
        ToolManifest.model_validate({**base, "command": ["-silent"]})
    with pytest.raises(ValidationError):
        ToolManifest.model_validate({**base, "id": "Bad ID"})


def test_manifest_collector_args():
    reg = Registry()
    reg.load_manifest_dir(MANIFEST_DIR)
    sub: ManifestCollector = reg.collectors["subfinder"]  # type: ignore[assignment]
    args, files = sub.build_args([Entity(type="domain", value="example.com")])
    assert args[:2] == ["-d", "example.com"] and not files
    dnsx: ManifestCollector = reg.collectors["dnsx"]  # type: ignore[assignment]
    args, files = dnsx.build_args([Entity(type="subdomain", value="a.example.com"),
                                   Entity(type="subdomain", value="b.example.com")])
    assert "{{input_dir}}/targets.txt" in args
    assert files["targets.txt"] == b"a.example.com\nb.example.com\n"


def test_docker_argv_hardening():
    argv = docker_argv(image="projectdiscovery/dnsx:latest", args=["-l", "/input/targets.txt"],
                       input_dir="/tmp/x", env={"K": "v"}, memory="256m", cpus=0.5, name="rh-1")
    for flag in ["--rm", "--read-only", "--cap-drop=ALL", "no-new-privileges", "--pids-limit"]:
        assert flag in argv
    assert "/tmp/x:/input:ro" in argv
    assert argv[argv.index("projectdiscovery/dnsx:latest") + 1:] == ["-l", "/input/targets.txt"]
    with pytest.raises(ValueError):
        docker_argv(image="bad image;rm", args=[], input_dir=None, env=None, memory="1g", cpus=1, name="x")


async def test_crtsh_and_rdap_parsing(monkeypatch):
    from reconharness.modules.collectors import web_sources as ws

    crt = [{"name_value": "www.example.com\n*.api.example.com", "issuer_name": "CN=R3"},
           {"name_value": "admin@example.com"}, {"name_value": "www.example.com"}]
    rdap = {"events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                       {"eventAction": "expiration", "eventDate": "2030-08-13T04:00:00Z"}],
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "RESERVED-IANA"]]]}],
            "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}], "status": ["client delete prohibited"]}

    async def fake_get(url, timeout=60.0, retries=3):  # noqa: ANN001
        return (crt, b"[]") if "crt.sh" in url else (rdap, b"{}")

    monkeypatch.setattr(ws, "_get_json", fake_get)
    dom = [Entity(type="domain", value="example.com")]
    r = await ws.CrtShCollector().collect(dom, None)  # type: ignore[arg-type]
    vals = {(e.type, e.value) for e in r.parsed.entities}
    assert vals == {("subdomain", "www.example.com"), ("subdomain", "api.example.com"), ("email", "admin@example.com")}
    r2 = await ws.RdapCollector().collect(dom, None)  # type: ignore[arg-type]
    root = r2.parsed.entities[0]
    assert root.attrs["registrar"] == "RESERVED-IANA"
    assert root.attrs["expiration"].startswith("2030")
    assert root.attrs["nameservers"] == ["a.iana-servers.net"]


async def test_mcp_tools(tmp_path, monkeypatch):
    monkeypatch.setenv("RH_HOME", str(tmp_path))
    import reconharness.interfaces.mcp_server as m

    m._app = None
    pbs = await m.list_playbooks()
    allowed = {p["id"]: p["allowed_via_mcp"] for p in pbs}
    assert allowed == {"passive-domain": True, "standard-domain": False, "active-domain": False}
    assert "error" in await m.recon_start("example.com", playbook="standard-domain")
    assert "error" in await m.recon_start("bad target; id")
    assert (await m.recon_status("nope"))["error"] == "unknown scan"
    m._app = None


def test_mapping_transform_and_where():
    from reconharness.modules.parsers.generic import JsonParser

    harvester = b'{"hosts": ["a.example.com:1.2.3.4", "b.example.com"], "emails": ["x@example.com"], "ips": []}'
    reg = Registry()
    reg.load_manifest_dir(MANIFEST_DIR)
    th = reg.collectors["theharvester"]
    r = JsonParser().parse(harvester, th.mapping, source="theharvester")
    assert {(e.type, e.value) for e in r.entities} == {
        ("subdomain", "a.example.com"), ("subdomain", "b.example.com"), ("email", "x@example.com")}

    dnsrecon = (b'[{"type":"ScanInfo","date":"x"},{"type":"A","name":"www.example.com","address":"1.2.3.4"},'
                b'{"type":"CNAME","name":"shop.example.com","target":"x.myshopify.com"},'
                b'{"type":"NS","target":"ns1.example.net","address":"5.6.7.8"},'
                b'{"type":"MX","exchange":"mx.example.com","address":"9.9.9.9"}]')
    r = JsonParser().parse(dnsrecon, reg.collectors["dnsrecon"].mapping, source="dnsrecon")
    rels = {(x.type, x.src.value, x.dst.value) for x in r.relations}
    assert ("resolves_to", "www.example.com", "1.2.3.4") in rels
    assert ("cname_to", "shop.example.com", "x.myshopify.com") in rels
    vals = {e.value for e in r.entities}
    assert {"ns1.example.net", "mx.example.com"} <= vals and "ScanInfo" not in vals

    amass_out = b"example.com\nwww.example.com\nold.example.com\n\nSession Scope\n"  # `amass subs -names`
    r = RegexParser().parse(amass_out, reg.collectors["amass"].mapping, source="amass")
    assert {e.value for e in r.entities} == {"example.com", "www.example.com", "old.example.com"}

    waf = b'[{"url":"https://a.example.com/","detected":true,"firewall":"Cloudflare","manufacturer":"CF"},' \
          b'{"url":"https://b.example.com/","detected":false,"firewall":"None","manufacturer":"None"}]'
    r = JsonParser().parse(waf, reg.collectors["wafw00f"].mapping, source="wafw00f")
    assert [(e.value, e.attrs["waf"]) for e in r.entities] == [("https://a.example.com/", "Cloudflare")]
    # -a made wafw00f list every match per site, and a trailing "Generic" row replaced the real vendor
    assert "-a" not in reg.collectors["wafw00f"].tool.command  # type: ignore[attr-defined]


async def test_runner_output_dir_with_binary(tmp_path):
    import sys

    from reconharness.core.runner import ProcessRunner

    code = "import sys; open(sys.argv[1] + '/out.json', 'w').write('[1]'); print('stdout-ok')"
    res = await ProcessRunner().run(image=None, binary=sys.executable, args=["-c", code, "{{output_dir}}"], timeout=30)
    assert res.exit_code == 0 and res.stdout.strip() == b"stdout-ok"
    assert res.files == {"out.json": b"[1]"}


def test_duplicate_manifest_id_is_recorded_not_fatal():
    reg = Registry()
    assert reg.load_manifest_dir(MANIFEST_DIR) == 33
    assert reg.load_manifest_dir(MANIFEST_DIR) == 0  # same ids again: skipped, app still starts
    assert len(reg.errors) == 33 and all("duplicate" in e for e in reg.errors.values())


def test_docker_argv_keeps_secret_values_off_the_command_line():
    argv = docker_argv(image="x/y:1", args=[], input_dir=None, env={"API_KEY": "s3cret"}, memory="1g", cpus=1,
                       name="rh-1")
    assert argv[argv.index("API_KEY") - 1] == "-e"
    assert not any("s3cret" in a for a in argv)
    with pytest.raises(ValueError):
        docker_argv(image="x/y:1", args=[], input_dir=None, env={"A=B": "v"}, memory="1g", cpus=1, name="rh-1")


async def test_runner_removes_container_on_timeout_and_cancel():
    import asyncio
    import sys

    from reconharness.core.runner import ProcessRunner

    class Recording(ProcessRunner):
        removed: list[str] = []

        async def _remove_container(self, container: str) -> None:
            Recording.removed.append(container)

    r = Recording()
    sleeper = [sys.executable, "-c", "import time; time.sleep(60)"]
    res = await r._exec(sleeper, None, 1, 1000, "rh-timeout")
    assert res.timed_out and Recording.removed == ["rh-timeout"]

    task = asyncio.create_task(r._exec(sleeper, None, 60, 1000, "rh-cancel"))
    await asyncio.sleep(0.5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert Recording.removed == ["rh-timeout", "rh-cancel"]

    ok = await r._exec([sys.executable, "-c", "print(1)"], None, 30, 1000, "rh-ok")
    assert ok.exit_code == 0 and "rh-ok" not in Recording.removed


def test_graph_neighbors_uses_relations_of(tmp_path):
    from conftest import make_store

    from reconharness.core.store import ScanGraph
    from reconharness.sdk import EntityRef, Relation

    store = make_store(tmp_path, "n.db")
    for t, v in [("subdomain", "a.example.com"), ("ip", "1.2.3.4"), ("subdomain", "b.example.com")]:
        store.upsert_entity(Entity(scan_id="s", type=t, value=v), "t")
    a, ip, b = (EntityRef(type="subdomain", value="a.example.com"), EntityRef(type="ip", value="1.2.3.4"),
                EntityRef(type="subdomain", value="b.example.com"))
    store.add_relation("s", Relation(src=a, dst=ip, type="resolves_to"))
    store.add_relation("s", Relation(src=b, dst=a, type="cname_to"))
    g = ScanGraph(store, "s")
    assert {e.value for e in g.neighbors(a.key)} == {"1.2.3.4", "b.example.com"}
    assert [e.value for e in g.neighbors(a.key, "resolves_to")] == ["1.2.3.4"]
    assert g.neighbors("subdomain:none.example.com") == []


async def test_mcp_evidence_and_audit(tmp_path, monkeypatch):
    monkeypatch.setenv("RH_HOME", str(tmp_path))
    import reconharness.interfaces.mcp_server as m
    from reconharness.sdk import Evidence

    m._app = None
    a = m.app()
    assert a.audit.interface == "mcp"

    # a refused start is on record, attributed to the MCP interface
    assert "error" in await m.recon_start("example.com", playbook="standard-domain")
    denied = a.audit.entries()[-1]
    assert denied.action == "scan.denied" and denied.interface == "mcp" and denied.detail["target"] == "example.com"

    ev = a.evidence.put("scan_x", "subfinder", "job_1", b'{"host":"a.example.com"}\n', "text/plain")
    a.store.add_evidence(ev)
    got = await m.get_evidence("scan_x", ev.id)
    assert got["integrity"] == "ok" and "a.example.com" in got["text"] and got["note"] == m.UNTRUSTED
    assert "path" not in got
    assert a.audit.entries()[-1].action == "evidence.read"

    # wrong scan, unknown id, and a record pointing outside the evidence folder all give nothing away
    assert "error" in await m.get_evidence("other_scan", ev.id)
    assert "error" in await m.get_evidence("scan_x", "ev_nope")
    outside = tmp_path / "secrets.yaml"
    outside.write_text("API_KEY: hunter2")
    rogue = Evidence(scan_id="scan_x", module="x", job_id="j", path=str(outside), sha256="0" * 64, size=16)
    a.store.add_evidence(rogue)
    leaked = await m.get_evidence("scan_x", rogue.id)
    assert leaked["integrity"] == "missing" and "text" not in leaked
    m._app = None


def test_new_kali_tool_mappings():
    from reconharness.modules.parsers.generic import JsonParser

    reg = Registry()
    reg.load_manifest_dir(MANIFEST_DIR)

    # whatweb: real output shape; plugin names come from the keys of an object
    ww = (b'[\n{"target":"https://a.example.com/","http_status":200,"request_config":{},'
          b'"plugins":{"HTTPServer":{"string":["nginx"]},"Title":{"string":["Jenkins [test]"]},'
          b'"X-Powered-By":{"string":["PHP/8.2"]},"WordPress":{"version":["6.4"]}}},\n'
          b'{"target":"https://b.example.com/","http_status":403,"plugins":{}}\n]')
    r = JsonParser().parse(ww, reg.collectors["whatweb"].mapping, source="whatweb")
    a, b = r.entities
    assert a.type == "url" and a.attrs == {
        "whatweb": ["HTTPServer", "Title", "X-Powered-By", "WordPress"], "whatweb_title": "Jenkins [test]",
        "whatweb_server": "nginx", "powered_by": "PHP/8.2"}
    assert b.value == "https://b.example.com/" and b.attrs == {}

    # dnstwist: the original domain is dropped, lookalikes are flagged
    tw = (b'[{"fuzzer":"*original","domain":"example.com","dns_a":["1.2.3.4"]},'
          b'{"fuzzer":"homoglyph","domain":"examp1e.com","dns_a":["5.6.7.8"],"dns_mx":["mx.examp1e.com"]},'
          b'{"fuzzer":"addition","domain":"examplea.com","dns_ns":["ns1.park.net"]}]')
    r = JsonParser().parse(tw, reg.collectors["dnstwist"].mapping, source="dnstwist")
    assert [e.value for e in r.entities] == ["examp1e.com", "examplea.com"]
    assert r.entities[0].attrs == {"lookalike": True, "fuzzer": "homoglyph", "dns_a": ["5.6.7.8"],
                                   "dns_mx": ["mx.examp1e.com"]}

    # sublist3r: names glued together with <BR> are still split
    sl = b"www.example.com\napi.example.com<BR>dev.example.com\n"
    r = RegexParser().parse(sl, reg.collectors["sublist3r"].mapping, source="sublist3r")
    assert [e.value for e in r.entities] == ["www.example.com", "api.example.com", "dev.example.com"]

    # whois: real organisation kept, privacy placeholder ignored
    who = (b"Domain Name: EXAMPLE.COM\r\nRegistrar: Example Registrar, Inc.\r\n"
           b"Registrar Abuse Contact Email: abuse@registrar.example\r\n"
           b"Registrant Organization: Example Holdings LLC\r\n"
           b"Name Server: A.IANA-SERVERS.NET\r\nName Server: B.IANA-SERVERS.NET\r\n")
    r = RegexParser().parse(who, reg.collectors["whois"].mapping, source="whois")
    got = {(e.type, e.value) for e in r.entities}
    assert got == {("organization", "Example Holdings LLC"), ("email", "abuse@registrar.example"),
                   ("subdomain", "A.IANA-SERVERS.NET"), ("subdomain", "B.IANA-SERVERS.NET")}
    redacted = b"Registrant Organization: REDACTED FOR PRIVACY\nRegistrant Organization: Privacy service by X\n"
    r = RegexParser().parse(redacted, reg.collectors["whois"].mapping, source="whois")
    assert not [e for e in r.entities if e.type == "organization"]


def test_new_tools_stay_within_their_mode():
    reg = Registry()
    reg.load_manifest_dir(MANIFEST_DIR)
    modes = {i: reg.collectors[i].mode for i in ("whois", "sublist3r", "dnstwist", "whatweb")}
    assert modes == {"whois": Mode.PASSIVE, "sublist3r": Mode.PASSIVE, "dnstwist": Mode.PASSIVE,
                     "whatweb": Mode.LIGHT}
    sub: ManifestCollector = reg.collectors["sublist3r"]  # type: ignore[assignment]
    assert not {"-b", "--bruteforce", "-p", "--ports"} & set(sub.tool.command)  # those would make it active
    ww: ManifestCollector = reg.collectors["whatweb"]  # type: ignore[assignment]
    assert ww.tool.command[ww.tool.command.index("-a") + 1] == "1"
    assert "--follow-redirect=same-site" in ww.tool.command


def test_amass_is_light_and_keeps_the_target_out_of_the_script():
    reg = Registry()
    reg.load_manifest_dir(MANIFEST_DIR)
    amass: ManifestCollector = reg.collectors["amass"]  # type: ignore[assignment]
    assert amass.manifest.enabled and amass.mode == Mode.LIGHT  # it resolves names, so never in a passive scan
    args, _ = amass.build_args([Entity(type="domain", value="example.com")])
    assert args[:2] == ["sh", "-c"] and args[-1] == "example.com"
    script = args[2]
    assert "example.com" not in script and "$1" in script  # the target is an argument, never script text
    assert "-active" not in script and "-brute" not in script
    assert "timeout 600" in script and amass.tool.limits.timeout > 600
