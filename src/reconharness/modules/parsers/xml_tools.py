"""Parsers for tools that only write XML: nmap and sslscan.

The XML is written by the tool, but values inside it (banners, certificate fields) come from
the target. Documents that declare entities are refused, and every value is treated as text.
"""

from __future__ import annotations

from typing import Any, ClassVar
from xml.etree import ElementTree as ET  # noqa: S405 - input is checked by _root() first

from reconharness.sdk import Entity, EntityRef, ModuleKind, ModuleManifest, Parser, ParseResult, Relation

MAX_XML = 20_000_000


def _root(raw: bytes) -> ET.Element | None:
    if not raw.strip() or len(raw) > MAX_XML or b"<!ENTITY" in raw.upper():
        return None
    try:
        return ET.fromstring(raw)  # noqa: S314 - entity declarations are rejected above
    except ET.ParseError:
        return None


def _host_ref(name: str) -> EntityRef:
    return EntityRef(type="subdomain", value=name)


def open_access(scripts: dict[str, str]) -> str | None:
    """Why a service counts as answering without authentication, from nmap script output (None if it does not)."""
    refused = ("noauth", "authentication required", "not authorized", "requires authentication", "unauthorized")
    for script, output in scripts.items():
        text = (output or "").lower()
        if not text.strip() or any(r in text for r in refused):
            continue
        if script == "ftp-anon" and "anonymous ftp login allowed" in text:
            return "FTP accepts an anonymous login"
        if script == "redis-info" and "version" in text:
            return "Redis answers without a password"
        if script == "mongodb-info" and "version" in text:
            return "MongoDB answers without a password"
        if script == "memcached-info" and ("uptime" in text or "process id" in text):
            return "memcached answers without a password"
    return None


class NmapXmlParser(Parser):
    """nmap -oX: one `service` entity per open port, linked to the host it was found on."""

    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="nmap-xml", name="nmap XML", kind=ModuleKind.PARSER, description="Open ports and services from nmap -oX")
    formats: ClassVar[set[str]] = {"nmap-xml"}

    def parse(self, raw: bytes, mapping: list[dict[str, Any]], *, source: str) -> ParseResult:
        result = ParseResult()
        root = _root(raw)
        if root is None:
            return result
        for host in root.iter("host"):
            addr = next((a.get("addr") for a in host.iter("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
            names = [h.get("name") for h in host.iter("hostname") if h.get("type") == "user" and h.get("name")]
            name = names[0] if names else addr
            if not name:
                continue
            for port in host.iter("port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                svc = port.find("service")
                info = {} if svc is None else svc.attrib
                attrs = {"port": int(port.get("portid", "0")), "protocol": port.get("protocol", "tcp"),
                         "service": info.get("name"), "product": info.get("product"),
                         "version": info.get("version"), "extra": info.get("extrainfo"),
                         "tunnel": info.get("tunnel"), "ip": addr, "seen_by": source}
                opened = open_access({s.get("id", ""): s.get("output", "") for s in port.findall("script")})
                if opened:
                    attrs["open_access"] = opened
                ent = Entity(type="service", value=f"{name}:{attrs['port']}/{attrs['protocol']}",
                             attrs={k: v for k, v in attrs.items() if v not in (None, "")})
                result.entities.append(ent)
                if names:
                    result.relations.append(Relation(src=_host_ref(name), dst=ent.ref, type="has_service",
                                                     source=source))
        return result


WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"}


class SslscanXmlParser(Parser):
    """sslscan --xml: one `service` entity per TLS endpoint with its protocol and certificate facts."""

    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="sslscan-xml", name="sslscan XML", kind=ModuleKind.PARSER,
        description="TLS versions, weak ciphers and certificate state from sslscan --xml")
    formats: ClassVar[set[str]] = {"sslscan-xml"}

    def parse(self, raw: bytes, mapping: list[dict[str, Any]], *, source: str) -> ParseResult:
        result = ParseResult()
        root = _root(raw)
        if root is None:
            return result
        for test in root.iter("ssltest"):
            host, port = test.get("sniname") or test.get("host"), test.get("port")
            if not host or not port or not port.isdigit():
                continue
            protocols = []
            for p in test.iter("protocol"):
                if p.get("enabled") == "1":
                    kind = (p.get("type") or "").upper()
                    protocols.append(("SSLv" if kind == "SSL" else "TLSv") + (p.get("version") or ""))
            ciphers = [c for c in test.iter("cipher") if c.get("status") in ("accepted", "preferred")]
            if not protocols and not ciphers:
                continue  # nothing answered TLS on this port
            weak_ciphers = sorted({c.get("cipher", "") for c in ciphers
                                   if c.get("strength") in ("weak", "insecure", "anonymous", "null")})
            cert = test.find(".//certificate")

            def text(tag: str, cert: ET.Element | None = cert) -> str | None:
                node = cert.find(tag) if cert is not None else None
                return node.text.strip() if node is not None and node.text else None

            attrs: dict[str, Any] = {
                "port": int(port), "protocol": "tcp", "tunnel": "ssl", "tls_protocols": protocols,
                "tls_weak_protocols": [p for p in protocols if p in WEAK_PROTOCOLS],
                "tls_weak_ciphers": weak_ciphers[:20],
                "tls_heartbleed": any(h.get("vulnerable") == "1" for h in test.iter("heartbleed")),
                "cert_subject": text("subject"), "cert_issuer": text("issuer"),
                "cert_not_after": text("not-valid-after"), "cert_expired": text("expired") == "true",
                "cert_self_signed": text("self-signed") == "true",
                "cert_signature": text("signature-algorithm"), "seen_by": source,
            }
            ent = Entity(type="service", value=f"{host}:{port}/tcp",
                         attrs={k: v for k, v in attrs.items() if v not in (None, "", [])})
            result.entities.append(ent)
            result.relations.append(Relation(src=_host_ref(host), dst=ent.ref, type="has_service", source=source))
        return result


XML_PARSERS = [NmapXmlParser(), SslscanXmlParser()]
