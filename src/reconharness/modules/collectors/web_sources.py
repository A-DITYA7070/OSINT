"""Python collectors for passive HTTP data sources (no Docker needed)."""

from __future__ import annotations

import asyncio
from typing import ClassVar
from urllib.parse import parse_qsl, urlsplit

import httpx

from reconharness.sdk import (
    ENTITY_TYPES,
    Collector,
    CollectResult,
    Entity,
    EntityRef,
    Health,
    InvalidEntity,
    Mode,
    ModuleContext,
    ModuleKind,
    ModuleManifest,
    ParseResult,
    Relation,
)

UA = "reconharness/0.1 (+passive OSINT)"


async def _get_json(url: str, timeout: float = 60.0, retries: int = 3) -> tuple[object, bytes]:
    last: Exception | None = None
    async with httpx.AsyncClient(timeout=timeout, headers={"User-Agent": UA}, follow_redirects=True) as client:
        for attempt in range(retries):
            try:
                resp = await client.get(url)
                if resp.status_code in (429, 502, 503, 504):
                    raise httpx.HTTPStatusError("busy", request=resp.request, response=resp)
                resp.raise_for_status()
                return resp.json(), resp.content
            except (httpx.HTTPError, ValueError) as exc:
                last = exc
                await asyncio.sleep(2 * (attempt + 1))
    raise RuntimeError(f"GET {url} failed: {last}")


class CrtShCollector(Collector):
    """Certificate transparency logs via crt.sh."""

    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="crtsh", name="crt.sh certificate transparency", kind=ModuleKind.COLLECTOR,
        description="Subdomains from public certificate transparency logs")
    consumes: ClassVar[set[str]] = {"domain"}
    produces: ClassVar[set[str]] = {"subdomain", "email"}
    mode: ClassVar[Mode] = Mode.PASSIVE
    concurrency: ClassVar[int] = 1

    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult:
        domain = inputs[0].value
        data, raw = await _get_json(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=90)
        parsed = ParseResult()
        me = EntityRef(type="domain", value=domain)
        seen: set[str] = set()
        for row in data if isinstance(data, list) else []:
            for name in str(row.get("name_value", "")).split("\n"):
                name = name.strip().lower().removeprefix("*.")
                if not name or name in seen:
                    continue
                seen.add(name)
                if "@" in name:
                    parsed.entities.append(Entity(type="email", value=name))
                    continue
                parsed.entities.append(Entity(type="subdomain", value=name, attrs={"issuer": row.get("issuer_name")}))
                parsed.relations.append(Relation(src=me, dst=EntityRef(type="subdomain", value=name),
                                                 type="has_subdomain", source=self.id))
        return CollectResult(raw=raw, content_type="application/json", parsed=parsed)


class RdapCollector(Collector):
    """Registration data (registrar, dates, nameservers) via RDAP, the successor to WHOIS."""

    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="rdap", name="RDAP registration data", kind=ModuleKind.COLLECTOR,
        description="Registrar, creation/expiry dates and nameservers")
    consumes: ClassVar[set[str]] = {"domain"}
    produces: ClassVar[set[str]] = {"domain", "subdomain", "organization"}
    mode: ClassVar[Mode] = Mode.PASSIVE
    concurrency: ClassVar[int] = 2

    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult:
        domain = inputs[0].value
        data, raw = await _get_json(f"https://rdap.org/domain/{domain}")
        assert isinstance(data, dict)
        attrs: dict[str, object] = {}
        for ev in data.get("events", []):
            action = ev.get("eventAction")
            if action in ("registration", "expiration", "last changed"):
                attrs[action.replace(" ", "_")] = ev.get("eventDate")
        registrar = None
        for ent in data.get("entities", []):
            if "registrar" in ent.get("roles", []):
                for field in (ent.get("vcardArray") or [None, []])[1]:
                    if field and field[0] == "fn":
                        registrar = field[3]
        if registrar:
            attrs["registrar"] = registrar
        nameservers = sorted({ns.get("ldhName", "").lower() for ns in data.get("nameservers", []) if ns.get("ldhName")})
        attrs["nameservers"] = nameservers
        attrs["status"] = data.get("status", [])
        me = EntityRef(type="domain", value=domain)
        parsed = ParseResult(entities=[Entity(type="domain", value=domain, attrs=attrs)])
        for ns in nameservers:
            parsed.entities.append(Entity(type="subdomain", value=ns, attrs={"role": "nameserver"}))
            parsed.relations.append(Relation(src=me, dst=EntityRef(type="subdomain", value=ns),
                                             type="nameserver", source=self.id))
        if registrar:
            parsed.entities.append(Entity(type="organization", value=registrar))
            parsed.relations.append(Relation(src=me, dst=EntityRef(type="organization", value=registrar),
                                             type="registered_with", source=self.id))
        return CollectResult(raw=raw, content_type="application/json", parsed=parsed)

    async def health(self, runner: object = None) -> Health:
        return Health(ok=True, detail="HTTPS to rdap.org")


# File types that are never an endpoint worth listing.
_STATIC = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp", ".css", ".map", ".woff", ".woff2",
           ".ttf", ".eot", ".otf", ".mp3", ".mp4", ".avi", ".mov", ".webm")


# Content, or a refusal that shows something is there. Redirects are left out: a site that redirects every
# address makes each mistyped link in the archive look like a page.
_ANSWERED = {"200", "401", "403"}


def archived_urls(rows: list[object], domain: str, limit: int) -> list[dict[str, object]]:
    """Turn Wayback Machine index rows into one record per host and path, newest first.

    Query strings are not kept: an archived address can carry a session id, a token or an email. The
    parameter names are kept, since they say what the endpoint accepts.
    """
    best: dict[tuple[str, str], dict[str, object]] = {}
    for row in rows:
        if not isinstance(row, list) or len(row) < 3 or row[0] == "original":
            continue
        original, status, stamp = str(row[0]), str(row[1]), str(row[2])
        if status not in _ANSWERED:
            continue  # "not found", an error or a redirect says nothing about what the site serves
        try:
            parts = urlsplit(original)
            host = (parts.hostname or "").lower().rstrip(".")
        except ValueError:
            continue
        if parts.scheme not in ("http", "https") or not (host == domain or host.endswith("." + domain)):
            continue
        path = parts.path or "/"
        if path.lower().endswith(_STATIC) or len(path) > 300:
            continue
        key = (host, path)
        params = sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})[:20]
        seen = best.get(key)
        if seen is None:
            best[key] = {"host": host, "path": path, "scheme": parts.scheme, "status": status, "stamp": stamp,
                         "params": params}
            continue
        seen["params"] = sorted(set(seen["params"]) | set(params))[:20]  # type: ignore[call-overload]
        if stamp > str(seen["stamp"]):
            seen.update(scheme=parts.scheme, status=status, stamp=stamp)
    newest = sorted(best.values(), key=lambda r: str(r["stamp"]), reverse=True)
    return newest[:limit]


class ArchiveUrlsCollector(Collector):
    """Past URLs of the target from the Wayback Machine index.

    This does the job of gau: the version Kali packages (1.0.7) cannot read the current index format.
    """

    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="archiveurls", name="Archived URLs (Wayback Machine)", kind=ModuleKind.COLLECTOR,
        description="Pages and API paths the target served in the past, from the web archive's index")
    consumes: ClassVar[set[str]] = {"domain"}
    produces: ClassVar[set[str]] = {"url", "subdomain"}
    mode: ClassVar[Mode] = Mode.PASSIVE
    concurrency: ClassVar[int] = 1
    MAX_URLS: ClassVar[int] = 400
    INDEX_ROWS: ClassVar[int] = 5000

    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult:
        domain = inputs[0].value
        limit = int(ctx.config.get("max_urls", self.MAX_URLS))
        data, raw = await _get_json(
            f"https://web.archive.org/cdx/search/cdx?url={domain}&matchType=domain&output=json"
            f"&fl=original,statuscode,timestamp&collapse=urlkey&limit={self.INDEX_ROWS}"
            "&filter=!mimetype:image/.*&filter=!mimetype:font/.*&filter=!mimetype:text/css"
            "&filter=statuscode:(200|401|403)", timeout=120, retries=6)
        parsed = ParseResult()
        hosts: set[str] = set()
        for rec in archived_urls(data if isinstance(data, list) else [], domain, limit):
            host = str(rec["host"])
            try:
                value = ENTITY_TYPES.normalize("url", f"{rec['scheme']}://{host}{rec['path']}")
            except InvalidEntity:
                continue
            stamp = str(rec["stamp"])
            attrs: dict[str, object] = {"archived": True, "found_by": "wayback", "archive_status": rec["status"],
                                        "archive_last_seen": f"{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]}"}
            if rec["params"]:
                attrs["params"] = rec["params"]
            parsed.entities.append(Entity(type="url", value=value, attrs=attrs))
            owner = EntityRef(type="domain" if host == domain else "subdomain", value=host)
            if host != domain and host not in hosts:
                parsed.entities.append(Entity(type="subdomain", value=host, attrs={"seen_by": "wayback"}))
            hosts.add(host)
            parsed.relations.append(Relation(src=owner, dst=EntityRef(type="url", value=value),
                                             type="has_url", source=self.id))
        ctx.log(f"{self.id}: kept {sum(1 for e in parsed.entities if e.type == 'url')} archived URLs "
                f"on {len(hosts)} host(s)")
        return CollectResult(raw=raw, content_type="application/json", parsed=parsed)

    async def health(self, runner: object = None) -> Health:
        return Health(ok=True, detail="HTTPS to web.archive.org")


COLLECTORS = [CrtShCollector(), RdapCollector(), ArchiveUrlsCollector()]
