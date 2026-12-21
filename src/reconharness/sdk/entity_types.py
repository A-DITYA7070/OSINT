"""Entity type registry: validation and normalisation per type.

New types are added by registering an EntityType (an "entity type pack" module).
Normalisation is what makes deduplication work: the same host found by five tools
must collapse to one key.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class InvalidEntity(ValueError):
    pass


def normalize_hostname(value: str) -> str:
    v = value.strip().lower().rstrip(".")
    if v.startswith("*."):
        v = v[2:]
    if not v or len(v) > 253:
        raise InvalidEntity(f"bad hostname: {value!r}")
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidEntity(f"bad hostname: {value!r}") from exc
    labels = v.split(".")
    if len(labels) < 2 or not all(_LABEL.match(lbl) for lbl in labels):
        raise InvalidEntity(f"bad hostname: {value!r}")
    if labels[-1].isdigit():
        raise InvalidEntity(f"hostname looks like an IP: {value!r}")
    return v


def normalize_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise InvalidEntity(f"bad ip: {value!r}") from exc


def normalize_cidr(value: str) -> str:
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError as exc:
        raise InvalidEntity(f"bad cidr: {value!r}") from exc


def normalize_url(value: str) -> str:
    parts = urlsplit(value.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise InvalidEntity(f"bad url: {value!r}")
    host = normalize_hostname(parts.hostname) if not _is_ip(parts.hostname) else normalize_ip(parts.hostname)
    port = parts.port
    default = {"http": 80, "https": 443}[parts.scheme]
    netloc = host if port in (None, default) else f"{host}:{port}"
    path = parts.path or "/"
    return urlunsplit((parts.scheme, netloc, path, parts.query, ""))


def normalize_email(value: str) -> str:
    v = value.strip().lower()
    if v.count("@") != 1:
        raise InvalidEntity(f"bad email: {value!r}")
    local, domain = v.split("@")
    if not local:
        raise InvalidEntity(f"bad email: {value!r}")
    return f"{local}@{normalize_hostname(domain)}"


def normalize_asn(value: str) -> str:
    v = value.strip().upper().removeprefix("AS")
    if not v.isdigit():
        raise InvalidEntity(f"bad asn: {value!r}")
    return f"AS{int(v)}"


def normalize_text(value: str) -> str:
    v = value.strip()
    if not v:
        raise InvalidEntity("empty value")
    return v


_SERVICE = re.compile(r"^(?P<host>.+):(?P<port>\d{1,5})/(?P<proto>tcp|udp)$")


def normalize_service(value: str) -> str:
    """A listening network service, written host:port/protocol (www.example.com:443/tcp)."""
    m = _SERVICE.match(value.strip().lower())
    if not m or not 0 < int(m["port"]) < 65536:
        raise InvalidEntity(f"bad service: {value!r}")
    host = normalize_ip(m["host"]) if _is_ip(m["host"]) else normalize_hostname(m["host"])
    return f"{host}:{int(m['port'])}/{m['proto']}"


def normalize_vulnerability(value: str) -> str:
    """One check that matched at one place, written '<check id> @ <url or host:port/proto>'."""
    v = " ".join(value.split())
    check, sep, where = v.partition(" @ ")
    if not sep or not check or not where or len(where) > 400:
        raise InvalidEntity(f"bad vulnerability: {value[:80]!r}")
    return f"{check[:200]} @ {where}"


_REPO = re.compile(r"^github\.com/[a-z0-9](?:[a-z0-9-]{0,38})/[a-z0-9._-]{1,100}$")


def normalize_repository(value: str) -> str:
    """A public source repository, written github.com/<owner>/<name>."""
    v = value.strip().lower()
    v = re.sub(r"^(?:https?://|git@)", "", v).replace("github.com:", "github.com/").removesuffix(".git").rstrip("/")
    if not _REPO.match(v) or v.endswith(("/.", "/..")):
        raise InvalidEntity(f"bad repository: {value[:80]!r}")
    return v


def normalize_secret(value: str) -> str:
    """An exposed key or credential, written '<kind> <redacted hint> @ <where it was found>'.

    Only a redacted hint is ever stored: the first characters and nothing more."""
    v = " ".join(value.split())
    what, sep, where = v.partition(" @ ")
    if not sep or not what or not where or len(where) > 600:
        raise InvalidEntity(f"bad secret: {value[:60]!r}")
    return f"{what[:120]} @ {where}"


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def host_of(entity_type: str, value: str) -> str | None:
    """The hostname an entity refers to, if any (used by scope checks)."""
    if entity_type in ("domain", "subdomain"):
        return value
    if entity_type == "url":
        return urlsplit(value).hostname
    if entity_type == "email":
        return value.split("@", 1)[1]
    if entity_type == "vulnerability":
        value = value.partition(" @ ")[2]
        if "://" in value:
            return urlsplit(value).hostname
        return value.split("/", 1)[0].rsplit(":", 1)[0] or None
    if entity_type == "service":
        return value.rsplit(":", 1)[0]
    if entity_type == "secret":
        where = value.partition(" @ ")[2]
        return urlsplit(where).hostname if "://" in where else None
    return None


@dataclass(frozen=True)
class EntityType:
    name: str
    normalize: Callable[[str], str]
    description: str = ""
    display: tuple[str, ...] = ()  # attribute names the UI/report should show as columns


class EntityTypeRegistry:
    def __init__(self) -> None:
        self._types: dict[str, EntityType] = {}

    def register(self, et: EntityType) -> None:
        self._types[et.name] = et

    def get(self, name: str) -> EntityType:
        try:
            return self._types[name]
        except KeyError as exc:
            raise InvalidEntity(f"unknown entity type: {name}") from exc

    def normalize(self, type_name: str, value: str) -> str:
        return self.get(type_name).normalize(value)

    def names(self) -> list[str]:
        return sorted(self._types)


ENTITY_TYPES = EntityTypeRegistry()
for _et in (
    EntityType("domain", normalize_hostname, "Root domain given as a target"),
    EntityType("subdomain", normalize_hostname, "Any other hostname", ("sources",)),
    EntityType("ip", normalize_ip, "IPv4/IPv6 address"),
    EntityType("cidr", normalize_cidr, "Network range"),
    EntityType("asn", normalize_asn, "Autonomous system"),
    EntityType("url", normalize_url, "HTTP(S) URL", ("status", "title", "tech", "webserver")),
    EntityType("email", normalize_email, "Email address"),
    EntityType("service", normalize_service, "Open network port on a host",
               ("service", "product", "version", "tls_protocols")),
    EntityType("vulnerability", normalize_vulnerability, "A check from a scanning tool that matched",
               ("severity", "name", "tool")),
    EntityType("repository", normalize_repository, "Public source code repository",
               ("ownership", "description", "pushed_at", "files")),
    EntityType("secret", normalize_secret, "Exposed key or credential (redacted)",
               ("name", "hint", "file", "line", "commit")),
    EntityType("cloud", normalize_text, "Cloud storage or app whose name matches the target (ownership not confirmed)",
               ("platform", "state", "access")),
    EntityType("organization", normalize_text, "Organisation name"),
    EntityType("artifact", normalize_text, "Unmapped tool output, kept so nothing is lost"),
):
    ENTITY_TYPES.register(_et)


def validate_target(value: str) -> str:
    """Strict validation of a user-supplied root target. Raises InvalidEntity."""
    v = value.strip()
    if "://" in v:
        host = urlsplit(v).hostname or ""
        v = host
    return normalize_hostname(v)
