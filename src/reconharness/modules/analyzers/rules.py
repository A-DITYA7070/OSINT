"""Built-in analyzers: graph rules that turn entities into findings.

Every finding names the entities it is based on, so it can be traced and verified.
"""

from __future__ import annotations

from typing import ClassVar

from reconharness.sdk import (
    Analyzer,
    Finding,
    GraphView,
    ModuleContext,
    ModuleKind,
    ModuleManifest,
    Severity,
)

# CNAME targets on services where a dangling record can often be claimed by someone else.
TAKEOVER_FINGERPRINTS = {
    "s3.amazonaws.com": "AWS S3", ".s3-website": "AWS S3 website", "cloudfront.net": "AWS CloudFront",
    "elasticbeanstalk.com": "AWS Elastic Beanstalk", "azurewebsites.net": "Azure App Service",
    "cloudapp.net": "Azure Cloud Services", "cloudapp.azure.com": "Azure", "trafficmanager.net": "Azure Traffic Manager",
    "blob.core.windows.net": "Azure Blob", "azureedge.net": "Azure CDN", "herokuapp.com": "Heroku",
    "herokudns.com": "Heroku", "github.io": "GitHub Pages", "netlify.app": "Netlify", "netlify.com": "Netlify",
    "vercel.app": "Vercel", "surge.sh": "Surge", "fastly.net": "Fastly", "ghost.io": "Ghost",
    "myshopify.com": "Shopify", "zendesk.com": "Zendesk", "readme.io": "ReadMe", "helpscoutdocs.com": "Help Scout",
    "unbouncepages.com": "Unbounce", "wordpress.com": "WordPress.com", "pantheonsite.io": "Pantheon",
    "bitbucket.io": "Bitbucket", "webflow.io": "Webflow", "fly.dev": "Fly.io", "onrender.com": "Render",
}

INTERESTING_WORDS = (
    "dev", "staging", "stage", "stg", "test", "qa", "uat", "preprod", "sandbox", "beta", "demo", "internal",
    "intranet", "corp", "admin", "vpn", "jenkins", "gitlab", "git", "jira", "confluence", "grafana", "kibana",
    "elastic", "prometheus", "backup", "old", "legacy", "db", "sql", "ftp", "sso", "auth", "api",
)

SENSITIVE_PANELS = {
    "jenkins": ("Jenkins", Severity.MEDIUM), "grafana": ("Grafana", Severity.LOW),
    "kibana": ("Kibana", Severity.MEDIUM), "phpmyadmin": ("phpMyAdmin", Severity.MEDIUM),
    "gitlab": ("GitLab", Severity.LOW), "jira": ("Jira", Severity.LOW), "confluence": ("Confluence", Severity.LOW),
    "swagger": ("Swagger / API docs", Severity.LOW), "index of /": ("Directory listing", Severity.MEDIUM),
    "elasticsearch": ("Elasticsearch", Severity.HIGH), "rabbitmq": ("RabbitMQ", Severity.MEDIUM),
    "sonarqube": ("SonarQube", Severity.LOW), "argo cd": ("Argo CD", Severity.MEDIUM),
    "portainer": ("Portainer", Severity.MEDIUM), "traefik": ("Traefik dashboard", Severity.MEDIUM),
    "adminer": ("Adminer", Severity.MEDIUM), "webmin": ("Webmin", Severity.MEDIUM),
}


class TakeoverCandidates(Analyzer):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="takeover-candidates", name="Subdomain takeover candidates", kind=ModuleKind.ANALYZER,
        description="In-scope hosts whose CNAME points at a service prone to takeover")

    async def analyze(self, graph: GraphView, ctx: ModuleContext) -> list[Finding]:
        out = []
        in_scope = {e.key: e for e in graph.entities(scope="in")}
        for rel in graph.relations("cname_to"):
            if rel.src.key not in in_scope:
                continue
            target = rel.dst.value
            service = next((name for fp, name in TAKEOVER_FINGERPRINTS.items() if fp in target), None)
            if not service:
                continue
            src = in_scope[rel.src.key]
            resolved = bool(graph.neighbors(src.key, "resolves_to"))
            sev = Severity.MEDIUM if not resolved else Severity.LOW
            out.append(Finding(
                rule_id=self.id, severity=sev,
                title=f"Possible takeover: {src.value} -> {target} ({service})",
                description=(f"{src.value} has a CNAME to {target} on {service}. "
                             + ("It does not resolve to an address, which often means the resource was deleted. "
                                if not resolved else "It still resolves; check the service's error page. ")
                             + "Verify manually before reporting."),
                entity_keys=[src.key, rel.dst.key],
            ))
        return out


class InterestingHosts(Analyzer):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="interesting-hosts", name="Interesting hostnames", kind=ModuleKind.ANALYZER,
        description="Hostnames that suggest non-production, admin or internal systems")

    async def analyze(self, graph: GraphView, ctx: ModuleContext) -> list[Finding]:
        hits: dict[str, list[str]] = {}
        for e in graph.entities(type="subdomain", scope="in"):
            labels = set(e.value.replace("-", ".").split(".")[:-2])
            for word in INTERESTING_WORDS:
                if word in labels:
                    hits.setdefault(word, []).append(e.key)
        return [
            Finding(rule_id=self.id, severity=Severity.INFO,
                    title=f"Hosts named '{word}' ({len(keys)})",
                    description="Worth a closer look: " + ", ".join(k.split(":", 1)[1] for k in keys[:25])
                    + (" ..." if len(keys) > 25 else ""),
                    entity_keys=keys)
            for word, keys in sorted(hits.items())
        ]


class ExposedPanels(Analyzer):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="exposed-panels", name="Exposed admin panels and services", kind=ModuleKind.ANALYZER,
        description="Live URLs whose title or technology matches sensitive software")

    async def analyze(self, graph: GraphView, ctx: ModuleContext) -> list[Finding]:
        out = []
        for e in graph.entities(type="url", scope="in"):
            status = e.attrs.get("status")
            if status not in (200, 401, 403):
                continue
            hay = " ".join([str(e.attrs.get("title") or ""), " ".join(map(str, e.attrs.get("tech") or [])),
                            str(e.attrs.get("whatweb_title") or ""),
                            " ".join(map(str, e.attrs.get("whatweb") or []))]).lower()
            for needle, (label, sev) in SENSITIVE_PANELS.items():
                if needle in hay:
                    if status in (401, 403):
                        sev = Severity.LOW if sev.rank > Severity.LOW.rank else Severity.INFO
                    out.append(Finding(
                        rule_id=self.id, severity=sev, title=f"{label} reachable at {e.value}",
                        description=f"HTTP {status}, title {e.attrs.get('title')!r}. "
                                    "Confirm it should be internet-facing and requires authentication.",
                        entity_keys=[e.key]))
                    break
        return out


class LookalikeDomains(Analyzer):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="lookalike-domains", name="Registered lookalike domains", kind=ModuleKind.ANALYZER,
        description="Typosquat and homoglyph domains registered by someone else, which could be used for phishing")

    async def analyze(self, graph: GraphView, ctx: ModuleContext) -> list[Finding]:
        hits = [e for e in graph.entities(type="subdomain") if e.attrs.get("lookalike") and e.scope.value != "in"]
        if not hits:
            return []
        mail = [e for e in hits if e.attrs.get("dns_mx")]
        names = ", ".join(e.value + (" (mail)" if e in mail else "") for e in hits[:25])
        return [Finding(
            rule_id=self.id, severity=Severity.LOW if mail else Severity.INFO,
            title=f"Registered lookalike domains ({len(hits)})",
            description=(f"{len(hits)} domains that resemble the target are registered; {len(mail)} have mail "
                         f"servers and could send or receive email as a near-match of the brand. {names}"
                         + (" ..." if len(hits) > 25 else "")
                         + " Many are legitimate or parked: check ownership before acting."),
            entity_keys=[e.key for e in hits])]


# Ports that should rarely face the internet: databases, remote administration, cleartext logins.
SENSITIVE_PORTS = {
    21: ("FTP", Severity.LOW), 23: ("Telnet", Severity.MEDIUM), 135: ("Windows RPC", Severity.MEDIUM),
    139: ("NetBIOS", Severity.MEDIUM), 445: ("SMB", Severity.MEDIUM), 1433: ("Microsoft SQL Server", Severity.MEDIUM),
    1521: ("Oracle database", Severity.MEDIUM), 2375: ("Docker API (no TLS)", Severity.HIGH),
    3306: ("MySQL", Severity.MEDIUM), 3389: ("Remote Desktop", Severity.MEDIUM), 5432: ("PostgreSQL", Severity.MEDIUM),
    5900: ("VNC", Severity.MEDIUM), 5985: ("WinRM", Severity.MEDIUM), 6379: ("Redis", Severity.HIGH),
    9200: ("Elasticsearch", Severity.HIGH), 11211: ("Memcached", Severity.MEDIUM), 27017: ("MongoDB", Severity.HIGH),
}


def _listing(values: list[str], limit: int = 20) -> str:
    return ", ".join(values[:limit]) + (" ..." if len(values) > limit else "")


class ExposedServices(Analyzer):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="exposed-services", name="Exposed network services", kind=ModuleKind.ANALYZER,
        description="Open ports found by a port scan, with databases and remote administration called out")

    async def analyze(self, graph: GraphView, ctx: ModuleContext) -> list[Finding]:
        services = [e for e in graph.entities(type="service", scope="in") if e.attrs.get("seen_by") == "nmap"
                    or "service" in e.attrs]
        if not services:
            return []
        out = []
        by_port: dict[int, list] = {}
        for e in services:
            by_port.setdefault(int(e.attrs.get("port", 0)), []).append(e)
        for port, (label, sev) in SENSITIVE_PORTS.items():
            hits = by_port.get(port)
            if hits:
                out.append(Finding(
                    rule_id=self.id, severity=sev, title=f"{label} reachable from the internet ({len(hits)})",
                    description=(f"Port {port} is open on: {_listing([e.value for e in hits])}. "
                                 "Confirm the exposure is intended and restricted to the sources that need it."),
                    entity_keys=[e.key for e in hits]))
        hosts = {e.value.rsplit(":", 1)[0] for e in services}
        ports = ", ".join(f"{p} ({len(v)})" for p, v in sorted(by_port.items())[:40])
        out.append(Finding(
            rule_id=self.id, severity=Severity.INFO,
            title=f"Open ports: {len(services)} service(s) on {len(hosts)} host(s)",
            description=f"Port (hosts): {ports}. The scan covered the 100 most common TCP ports.",
            entity_keys=[e.key for e in services]))
        return out


class WeakTls(Analyzer):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="weak-tls", name="Weak TLS configuration", kind=ModuleKind.ANALYZER,
        description="Deprecated TLS versions, weak ciphers and certificate problems reported by sslscan")

    async def analyze(self, graph: GraphView, ctx: ModuleContext) -> list[Finding]:
        checks = (
            ("tls_heartbleed", Severity.HIGH, "Heartbleed (CVE-2014-0160)",
             "The server leaks memory to anyone who asks. Patch OpenSSL and replace the certificate and keys."),
            ("cert_expired", Severity.MEDIUM, "Expired TLS certificate",
             "Visitors see a browser warning and cannot tell the real site from an impostor."),
            ("tls_weak_protocols", Severity.MEDIUM, "Deprecated TLS versions enabled",
             "SSLv2, SSLv3, TLS 1.0 and TLS 1.1 have known weaknesses. Allow TLS 1.2 and 1.3 only."),
            ("tls_weak_ciphers", Severity.LOW, "Weak TLS ciphers accepted",
             "Remove ciphers that sslscan rates weak or insecure from the server configuration."),
            ("cert_self_signed", Severity.LOW, "Self-signed TLS certificate",
             "Nobody outside can verify the certificate. Acceptable for internal systems only."),
        )
        services = graph.entities(type="service", scope="in")
        out = []
        for attr, sev, title, advice in checks:
            hits = [e for e in services if e.attrs.get(attr)]
            if not hits:
                continue
            detail = []
            for e in hits[:20]:
                value = e.attrs[attr]
                detail.append(e.value + (f" ({', '.join(map(str, value[:6]))})" if isinstance(value, list) else ""))
            out.append(Finding(rule_id=self.id, severity=sev, title=f"{title} ({len(hits)})",
                               description=f"{advice} Affected: {_listing(detail)}",
                               entity_keys=[e.key for e in hits]))
        return out


class ScannerResults(Analyzer):
    """Turns what nuclei, nikto and similar tools matched into findings, one per check."""

    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="scanner-results", name="Vulnerability scanner results", kind=ModuleKind.ANALYZER,
        description="Checks that matched in nuclei and nikto, grouped by check, at the severity the tool gave")

    async def analyze(self, graph: GraphView, ctx: ModuleContext) -> list[Finding]:
        rated: dict[tuple[str, str], list] = {}
        unrated: dict[str, list] = {}
        levels = {s.value: s for s in Severity}
        for e in graph.entities(type="vulnerability"):
            if e.scope.value == "out":
                continue
            tool = str(e.attrs.get("tool") or "scanner")
            sev = levels.get(str(e.attrs.get("severity") or "").lower())
            if sev and sev != Severity.INFO:
                rated.setdefault((tool, e.value.partition(" @ ")[0]), []).append(e)
            else:
                unrated.setdefault(tool, []).append(e)
        out = []
        for (tool, check), hits in sorted(rated.items()):
            first = hits[0]
            sev = max((levels[str(e.attrs["severity"]).lower()] for e in hits), key=lambda s: s.rank)
            name = str(first.attrs.get("name") or check)[:160]
            where = [e.value.partition(" @ ")[2] for e in hits]
            text = str(first.attrs.get("description") or "").strip()[:600]
            out.append(Finding(
                rule_id=self.id, severity=sev, title=f"{name} ({len(hits)})",
                description=(f"{tool} check {check} matched at: {_listing(where, 10)}. " + text
                             + " Scanner output needs manual confirmation before it is reported."),
                entity_keys=[e.key for e in hits]))
        for tool, hits in sorted(unrated.items()):
            notes = [f"{e.value.partition(' @ ')[2]}: {str(e.attrs.get('name') or e.value.partition(' @ ')[0])[:140]}"
                     for e in hits]
            out.append(Finding(
                rule_id=self.id, severity=Severity.INFO, title=f"{tool}: {len(hits)} items to review",
                description=("The tool gives these no severity; most are hardening notes. "
                             + "; ".join(notes[:15]) + (" ..." if len(notes) > 15 else "")),
                entity_keys=[e.key for e in hits]))
        return out


ANALYZERS = [TakeoverCandidates(), InterestingHosts(), ExposedPanels(), LookalikeDomains(), ExposedServices(),
             WeakTls(), ScannerResults()]
