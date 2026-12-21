"""The second batch of Kali OSINT tools: what each manifest runs, and how its output becomes assets."""

from __future__ import annotations

import json

from reconharness.core.manifest_collector import ManifestCollector
from reconharness.core.policy import ScopeRules
from reconharness.core.registry import Registry
from reconharness.modules import MANIFEST_DIR, builtin_modules
from reconharness.modules.analyzers.exposure import CloudResources
from reconharness.modules.parsers.generic import JsonlParser, JsonParser, LinesParser, RegexParser
from reconharness.sdk import Entity, Mode, Scope, Severity


def _tool(name: str) -> ManifestCollector:
    reg = Registry()
    for m in builtin_modules():
        reg.register(m)
    reg.load_manifest_dir(MANIFEST_DIR)
    assert not reg.errors, reg.errors
    tool = reg.collectors[name]
    assert isinstance(tool, ManifestCollector)
    return tool


def test_levels_and_network_profiles():
    want = {"findomain": (Mode.PASSIVE, "internet"), "trufflehog": (Mode.PASSIVE, "internet"),
            "cloudenum": (Mode.PASSIVE, "internet"), "fierce": (Mode.LIGHT, "dns"), "dnsenum": (Mode.LIGHT, "dns"),
            "subjack": (Mode.LIGHT, "internet"), "katana": (Mode.ACTIVE, "targets")}
    for name, (mode, profile) in want.items():
        tool = _tool(name)
        assert (tool.mode, tool.tool.egress_profile) == (mode, profile), name


def test_findomain_lines_become_subdomains():
    tool = _tool("findomain")
    parsed = LinesParser().parse(b"www.example.com\napi.example.com\n", tool.mapping, source="findomain")
    assert {e.value for e in parsed.entities} == {"www.example.com", "api.example.com"}


def test_trufflehog_never_verifies_and_keeps_only_a_hint():
    tool = _tool("trufflehog")
    args, _ = tool.build_args([Entity(type="repository", value="github.com/acme/api")])
    script = args[2]
    assert args[:2] == ["sh", "-c"] and "acme" not in script and args[4] == "github.com/acme/api"
    assert "--no-verification" in script and "--no-update" in script
    assert '[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}' in script  # hash-shaped values are marked low confidence
    assert ".Raw[0:4]" in script and "Redacted" not in script.replace('"Redacted" field', "")
    assert "/tmp/raw.jsonl" in script and '"$2/secrets.json"' in script  # the full report stays inside the container
    out = json.dumps([{"rule": "aws", "name": "AWS credential", "repo": "github.com/acme/api", "file": "cfg/prod.env",
                       "line": 7, "commit": "abc123", "date": "2026-01-01", "hint": "AKIA...", "length": 20, "confidence": "normal",
                       "location": "github.com/acme/api/blob/abc123/cfg/prod.env#L7"}]).encode()
    parsed = JsonParser().parse(out, tool.mapping, source="trufflehog")
    secret = next(e for e in parsed.entities if e.type == "secret")
    assert secret.value == "aws AKIA... @ github.com/acme/api/blob/abc123/cfg/prod.env#L7"
    assert secret.attrs["tool"] == "trufflehog" and secret.attrs["confidence"] == "normal"
    assert parsed.relations[0].type == "exposes_secret"


def test_cloudenum_uses_the_first_label_and_maps_name_matches():
    tool = _tool("cloudenum")
    args, _ = tool.build_args([Entity(type="domain", value="example.com")])
    assert args[:2] == ["sh", "-c"] and "example" not in args[2] and args[4] == "example.com"
    assert 'k="${1%%.*}"' in args[2]
    raw = (b"\n\n#### CLOUD_ENUM 20/12/2026 03:30:00 ####\n"
           b'{"platform": "aws", "msg": "OPEN S3 BUCKET", "target": "http://example-backup.s3.amazonaws.com/", "access": "public"}\n'
           b'{"platform": "azure", "msg": "HTTP-OK Storage Account", "target": "http://example.blob.core.windows.net/", "access": "public"}\n')
    parsed = JsonlParser().parse(raw, tool.mapping, source="cloudenum")
    found = {e.value: e for e in parsed.entities}
    assert set(found) == {"http://example-backup.s3.amazonaws.com/", "http://example.blob.core.windows.net/"}
    assert all(e.type == "cloud" for e in found.values())
    assert found["http://example-backup.s3.amazonaws.com/"].attrs == {
        "platform": "aws", "state": "OPEN S3 BUCKET", "access": "public", "tool": "cloud_enum"}
    # a name match is not proof of ownership: it is never in scope, so no tool is ever pointed at it
    assert ScopeRules(domains=["example.com"]).classify(found["http://example.blob.core.windows.net/"]) == Scope.UNKNOWN


class _Graph:
    def __init__(self, entities):  # noqa: ANN001
        self._e = entities

    def entities(self, type=None):  # noqa: ANN001, ANN201, A002
        return [e for e in self._e if type is None or e.type == type]


async def test_open_cloud_storage_is_a_finding_of_its_own():
    ents = [Entity(type="cloud", value="http://example-backup.s3.amazonaws.com/", attrs={"state": "OPEN S3 BUCKET"}),
            Entity(type="cloud", value="http://example.blob.core.windows.net/", attrs={"state": "HTTP-OK Storage Account"})]
    findings = await CloudResources().analyze(_Graph(ents), None)  # type: ignore[arg-type]
    by_title = {f.title: f for f in findings}
    assert by_title["Open cloud storage named after the target (1)"].severity == Severity.MEDIUM
    assert by_title["Cloud resources named after the target (1)"].severity == Severity.INFO
    assert all("does not prove" in f.description for f in findings)
    assert await CloudResources().analyze(_Graph([]), None) == []  # type: ignore[arg-type]


FIERCE_BRUTE = """DOMAIN: example.com
NS: ns1.example.com. ns2.example.com.
SOA: ns1.example.com. (192.0.2.1)
Zone: failure
Wildcard: failure
Found: mail.example.com. (192.0.2.25)
Found: vpn.example.com. (192.0.2.44)
"""


def test_fierce_reports_hosts_and_an_allowed_zone_transfer():
    tool = _tool("fierce")
    args, _ = tool.build_args([Entity(type="domain", value="example.com")])
    assert args[:2] == ["sh", "-c"] and "example" not in args[2] and args[-1] == "example.com"
    parsed = RegexParser().parse(FIERCE_BRUTE.encode(), tool.mapping, source="fierce")
    assert {e.value for e in parsed.entities if e.type == "subdomain"} == {"mail.example.com", "vpn.example.com"}
    assert {(r.src.value, r.dst.value) for r in parsed.relations} == {
        ("mail.example.com", "192.0.2.25"), ("vpn.example.com", "192.0.2.44")}
    assert not [e for e in parsed.entities if e.type == "vulnerability"]  # "Zone: failure" is not a finding

    allowed = "DOMAIN: example.com\nNS: ns1.example.com.\nSOA: ns1.example.com. (192.0.2.1)\nZone: success\n{<DNS name @>: '...'}\n"
    vuln = [e for e in RegexParser().parse(allowed.encode(), tool.mapping, source="fierce").entities if e.type == "vulnerability"]
    assert [v.value for v in vuln] == ["dns-zone-transfer @ example.com"] and vuln[0].attrs["severity"] == "medium"


DNSENUM = """dnsenum VERSION:1.3.1
-----   example.com   -----
Host's addresses:
__________________
example.com.                             7200     IN    A        192.0.2.10
Brute forcing with /usr/share/dnsenum/dns.txt:
_______________________________________________
dev.example.com.                         300      IN    A        192.0.2.11
shop.example.com.                        300      IN    CNAME    shops.thirdparty.net.
example.com.                             7200     IN    MX       10
"""


def test_dnsenum_switches_off_search_scraping_and_maps_records():
    tool = _tool("dnsenum")
    args, _ = tool.build_args([Entity(type="domain", value="example.com")])
    assert args[args.index("-s") + 1] == "0" and args[args.index("-p") + 1] == "0" and "--noreverse" in args
    parsed = RegexParser().parse(DNSENUM.encode(), tool.mapping, source="dnsenum")
    rels = {(r.src.value, r.type, r.dst.value) for r in parsed.relations}
    assert rels == {("example.com", "resolves_to", "192.0.2.10"), ("dev.example.com", "resolves_to", "192.0.2.11"),
                    ("shop.example.com", "cname_to", "shops.thirdparty.net")}


def test_subjack_reports_only_hosts_marked_vulnerable():
    tool = _tool("subjack")
    assert tool.consumes == {"domain", "subdomain"}
    raw = json.dumps([{"subdomain": "www.example.com", "vulnerable": False},
                      {"subdomain": "old.example.com", "vulnerable": True, "service": "github"}]).encode()
    parsed = JsonParser().parse(raw, tool.mapping, source="subjack")
    assert [e.value for e in parsed.entities] == ["subdomain-takeover @ old.example.com"]
    assert parsed.entities[0].attrs == {"name": "Subdomain points at an unclaimed third-party service",
                                        "severity": "high", "service": "github", "tool": "subjack"}
    assert ScopeRules(domains=["example.com"]).classify(parsed.entities[0]) == Scope.IN


def test_katana_stays_on_the_host_it_was_given():
    tool = _tool("katana")
    assert tool.accepts(Entity(type="url", value="https://www.example.com/"))
    assert not tool.accepts(Entity(type="url", value="https://www.example.com/app/login"))  # roots only
    args, _ = tool.build_args([Entity(type="url", value="https://www.example.com/")])
    assert args[args.index("-fs") + 1] == "fqdn" and args[args.index("-d") + 1] == "2" and "-duc" in args
    raw = (b'{"request":{"method":"GET","endpoint":"https://www.example.com/s.js","source":"https://www.example.com/"},'
           b'"response":{"status_code":200}}\n')
    parsed = JsonlParser().parse(raw, tool.mapping, source="katana")
    assert parsed.entities[0].value == "https://www.example.com/s.js"
    assert parsed.entities[0].attrs == {"status": 200, "linked_from": "https://www.example.com/", "found_by": "katana"}


def test_whatweb_checks_each_site_once_now_that_a_crawler_adds_paths():
    tool = _tool("whatweb")
    assert tool.accepts(Entity(type="url", value="https://www.example.com/"))
    assert not tool.accepts(Entity(type="url", value="https://www.example.com/s.js"))


# ---- third batch ---------------------------------------------------------------------------
def test_third_batch_levels_and_network_profiles():
    want = {"paramspider": (Mode.PASSIVE, "internet"), "s3scanner": (Mode.PASSIVE, "internet"),
            "massdns": (Mode.LIGHT, "dns"), "wpscan": (Mode.ACTIVE, "targets"), "sslyze": (Mode.ACTIVE, "targets"),
            "lbd": (Mode.ACTIVE, "targets"), "parsero": (Mode.ACTIVE, "targets")}
    for name, (mode, profile) in want.items():
        tool = _tool(name)
        assert (tool.mode, tool.tool.egress_profile) == (mode, profile), name


def test_scripts_never_contain_the_target():
    for name, ent in (("wpscan", Entity(type="url", value="https://blog.example.com/")),
                      ("paramspider", Entity(type="domain", value="example.com")),
                      ("s3scanner", Entity(type="domain", value="example.com")),
                      ("massdns", Entity(type="domain", value="example.com")),
                      ("lbd", Entity(type="url", value="https://www.example.com/")),
                      ("parsero", Entity(type="url", value="https://www.example.com/"))):
        args, _ = _tool(name).build_args([ent])
        assert args[:2] == ["sh", "-c"] and "example" not in args[2], name
        assert ent.value in args[3:], name


def test_wpscan_uses_the_baked_database_and_maps_a_wordpress_site():
    tool = _tool("wpscan")
    args, _ = tool.build_args([Entity(type="url", value="https://blog.example.com/")])
    assert "--no-update" in args[2] and "HOME=/opt/wpscan" in args[2] and "--api-token" not in args[2]
    assert not tool.accepts(Entity(type="url", value="https://blog.example.com/wp-login.php"))
    doc = {"target_url": "https://blog.example.com/", "version": {"number": "6.4.2", "status": "insecure"},
           "main_theme": {"slug": "twentytwentyfour"}, "plugins": {"akismet": {}, "contact-form-7": {}},
           "users": {"admin": {}, "editor1": {}},
           "interesting_findings": [{"url": "https://blog.example.com/xmlrpc.php", "type": "xmlrpc",
                                     "to_s": "XML-RPC seems to be enabled: https://blog.example.com/xmlrpc.php"}]}
    parsed = JsonParser().parse(json.dumps(doc).encode(), tool.mapping, source="wpscan")
    site = next(e for e in parsed.entities if e.type == "url")
    assert site.attrs == {"cms": "WordPress", "wordpress_version": "6.4.2", "wordpress_version_status": "insecure",
                          "wordpress_theme": "twentytwentyfour", "wordpress_plugins": ["akismet", "contact-form-7"],
                          "wordpress_users": ["admin", "editor1"]}
    vuln = next(e for e in parsed.entities if e.type == "vulnerability")
    assert vuln.value == "wordpress-xmlrpc @ https://blog.example.com/xmlrpc.php" and vuln.attrs["tool"] == "wpscan"
    # a site that is not WordPress yields nothing
    aborted = {"scan_aborted": "The remote website is up, but does not seem to be running WordPress.",
               "target_url": "https://www.example.com/"}
    assert JsonParser().parse(json.dumps(aborted).encode(), tool.mapping, source="wpscan").entities == []


def test_paramspider_lines_become_archived_urls():
    tool = _tool("paramspider")
    assert "head -n 300" in tool.build_args([Entity(type="domain", value="example.com")])[0][2]
    parsed = LinesParser().parse(b"https://example.com/item.php?id=FUZZ\n", tool.mapping, source="paramspider")
    assert parsed.entities[0].value == "https://example.com/item.php?id=FUZZ"
    assert parsed.entities[0].attrs == {"archived": True, "has_parameters": True, "found_by": "paramspider"}


def _sslyze_result(**scan):  # noqa: ANN003, ANN202
    base = {name: {"result": {"accepted_cipher_suites": []}} for name in
            ("ssl_2_0_cipher_suites", "ssl_3_0_cipher_suites", "tls_1_0_cipher_suites", "tls_1_1_cipher_suites")}
    base.update({"heartbleed": {"result": {"is_vulnerable_to_heartbleed": False}},
                 "openssl_ccs_injection": {"result": {"is_vulnerable_to_ccs_injection": False}},
                 "robot": {"result": {"robot_result": "NOT_VULNERABLE_NO_ORACLE"}},
                 "tls_compression": {"result": {"supports_compression": False}},
                 "session_renegotiation": {"result": {"supports_secure_renegotiation": True}}})
    base.update(scan)
    return {"server_location": {"hostname": "www.example.com", "port": 443}, "scan_result": base}


def test_sslyze_reports_only_what_is_weak():
    tool = _tool("sslyze")
    accepted = {"result": {"accepted_cipher_suites": [{"cipher_suite": {"name": "TLS_RSA_WITH_AES_256_CBC_SHA"}}]}}
    doc = {"server_scan_results": [
        _sslyze_result(),
        {**_sslyze_result(tls_1_0_cipher_suites=accepted, heartbleed={"result": {"is_vulnerable_to_heartbleed": True}},
                          robot={"result": {"robot_result": "VULNERABLE_STRONG_ORACLE"}}),
         "server_location": {"hostname": "old.example.com", "port": 443}},
        {"server_location": {"hostname": "down.example.com", "port": 443}, "scan_result": None}]}
    parsed = JsonParser().parse(json.dumps(doc).encode(), tool.mapping, source="sslyze")
    assert {e.value for e in parsed.entities} == {
        "tls-1.0-enabled @ old.example.com:443/tcp", "tls-heartbleed @ old.example.com:443/tcp",
        "tls-robot @ old.example.com:443/tcp"}
    sev = {e.value.split(" @ ")[0]: e.attrs["severity"] for e in parsed.entities}
    assert sev == {"tls-1.0-enabled": "medium", "tls-heartbleed": "high", "tls-robot": "medium"}
    assert ScopeRules(domains=["example.com"]).classify(parsed.entities[0]) == Scope.IN


def _bucket(name, exists, read=2, write=2):  # noqa: ANN001, ANN202
    return json.dumps({"bucket": {"name": name, "region": "us-east-1", "exists": exists, "perm_all_users_read": read,
                                  "perm_all_users_write": write, "perm_auth_users_read": 2}, "level": "info"})


async def test_s3scanner_marks_buckets_anyone_can_read_as_open():
    tool = _tool("s3scanner")
    raw = "\n".join([_bucket("example", 1, read=0), _bucket("example-backup", 1, read=1),
                     _bucket("example-dev", 0)]).encode()
    parsed = JsonlParser().parse(raw, tool.mapping, source="s3scanner")
    assert {e.value for e in parsed.entities} == {"http://example.s3.amazonaws.com/", "http://example-backup.s3.amazonaws.com/"}
    merged: dict[str, dict] = {}
    for e in parsed.entities:  # the store merges attributes of the same asset in this order
        merged.setdefault(e.value, {}).update(e.attrs)
    assert merged["http://example.s3.amazonaws.com/"]["state"] == "S3 bucket exists"
    assert merged["http://example-backup.s3.amazonaws.com/"]["state"] == "OPEN S3 BUCKET"
    ents = [Entity(type="cloud", value=v, attrs=a) for v, a in merged.items()]
    titles = {f.title for f in await CloudResources().analyze(_Graph(ents), None)}  # type: ignore[arg-type]
    assert titles == {"Open cloud storage named after the target (1)", "Cloud resources named after the target (1)"}


def test_massdns_skips_wildcard_domains_and_maps_a_records():
    tool = _tool("massdns")
    script = tool.build_args([Entity(type="domain", value="example.com")])[0][2]
    assert "rh-wildcard-check" in script and "the name search was skipped" in script
    rows = [{"name": "vpn.example.com.", "type": "A", "status": "NOERROR",
             "data": {"answers": [{"name": "vpn.example.com.", "type": "CNAME", "data": "gw.example.net."},
                                  {"name": "gw.example.net.", "type": "A", "data": "192.0.2.7"}]}},
            {"name": "nope.example.com.", "type": "A", "status": "NXDOMAIN", "data": {}}]
    parsed = JsonlParser().parse("\n".join(json.dumps(r) for r in rows).encode(), tool.mapping, source="massdns")
    assert {(r.src.value, r.type, r.dst.value) for r in parsed.relations} == {("vpn.example.com", "resolves_to", "192.0.2.7")}


def test_lbd_and_parsero_output():
    lbd = _tool("lbd")
    out = b"Checking for DNS-Loadbalancing: FOUND\nwww.example.com does Load-balancing. Found via Methods: DNS HTTP[Diff]\n"
    parsed = RegexParser().parse(out, lbd.mapping, source="lbd")
    assert parsed.entities[0].value == "www.example.com" and parsed.entities[0].attrs == {"load_balancing": "DNS HTTP[Diff]"}
    assert RegexParser().parse(b"www.example.com does NOT use Load-balancing.\n", lbd.mapping, source="lbd").entities == []

    parsero = _tool("parsero")
    out = (b"\x1b[92mhttp://www.example.com/admin/ 200 OK\x1b[0m\n\x1b[91mhttp://www.example.com/missing/ 404 Not Found\x1b[0m\n"
           b"\x1b[91mhttp://www.example.com/private/ 403 Forbidden\x1b[0m\n")
    parsed = RegexParser().parse(out, parsero.mapping, source="parsero")
    assert {(e.value, e.attrs["status"]) for e in parsed.entities} == {
        ("http://www.example.com/admin/", "200"), ("http://www.example.com/private/", "403")}
    assert all(e.attrs["robots_disallowed"] is True for e in parsed.entities)


def test_archived_urls_drop_query_values_dead_links_and_other_hosts():
    from reconharness.modules.analyzers.exposure import classify_access
    from reconharness.modules.collectors.web_sources import ArchiveUrlsCollector, archived_urls

    rows = [["original", "statuscode", "timestamp"],
            ["https://www.example.com/account?session=SECRET123&page=2", "200", "20260101000000"],
            ["http://www.example.com:80/account?lang=en", "200", "20200101000000"],
            ["https://www.example.com/gone", "404", "20260101000000"],
            ["http://www.example.com/mistyped-lin", "301", "20260101000000"],
            ["https://www.example.com/logo.png", "200", "20260101000000"],
            ["https://api.example.com/v1/users", "401", "20250601000000"],
            ["https://example.com.evil.net/x", "200", "20260101000000"],
            ["ftp://www.example.com/file", "200", "20260101000000"]]
    recs = archived_urls(rows, "example.com", 10)
    assert [(r["host"], r["path"], r["scheme"], r["status"]) for r in recs] == [
        ("www.example.com", "/account", "https", "200"), ("api.example.com", "/v1/users", "https", "401")]
    assert recs[0]["params"] == ["lang", "page", "session"] and "SECRET123" not in json.dumps(recs)
    assert len(archived_urls(rows, "example.com", 1)) == 1  # the cap keeps the newest
    assert ArchiveUrlsCollector.mode == Mode.PASSIVE and ArchiveUrlsCollector.consumes == {"domain"}
    archived = Entity(type="url", value="https://www.example.com/account", attrs={"archived": True})
    assert classify_access(archived)[0] == "archived"  # listed, and not counted as answering without sign-in
