"""Python collectors for passive HTTP data sources (no Docker needed)."""

from __future__ import annotations

import asyncio
from typing import ClassVar

import httpx

from reconharness.sdk import (
    Collector,
    CollectResult,
    Entity,
    EntityRef,
    Health,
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


COLLECTORS = [CrtShCollector(), RdapCollector()]
