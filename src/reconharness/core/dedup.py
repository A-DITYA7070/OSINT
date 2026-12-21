"""One row per real-world thing, and a record of which tool found it.

The store already keeps one entity per exact (type, value) and merges the tools that reported it. This
module goes one step further for what people read (reports, the UI, the model's view): values that
differ only in spelling are folded into one row, duplicate findings are merged, and every row and
finding carries the tools behind it. Stored data is never changed; this is a view.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from reconharness.sdk.models import Entity, Finding, Relation, Scope

AI_SOURCE = "ai-review"
_DEFAULT_PORT = {"http": 80, "https": 443}
_COUNT_SUFFIX = re.compile(r"\s*\(\d+\)\s*$")


def _host(value: str) -> str:
    return value.strip().lower().rstrip(".").removeprefix("*.")


def _url_parts(value: str) -> tuple[str, str]:
    """(scheme, the rest) with the spelling differences removed: case of scheme and host, default
    port, fragment, trailing slash."""
    try:
        u = urlsplit(value.strip())
        port = u.port
    except ValueError:
        return "", value.strip()
    scheme = u.scheme.lower()
    host = (u.hostname or "").rstrip(".")
    if port and port != _DEFAULT_PORT.get(scheme):
        host += f":{port}"
    path = u.path.rstrip("/")
    return scheme, f"//{host}{path}" + (f"?{u.query}" if u.query else "")


def canonical(e: Entity) -> str:
    """The key two rows share when they are the same thing written differently."""
    v, a = e.value, e.attrs
    if e.type == "url":
        scheme, rest = _url_parts(v)
        # an archived address was never requested: http and https copies of it are one lead
        archived_only = a.get("archived") and a.get("status") is None
        return "url:" + (rest if archived_only else f"{scheme}:{rest}")
    if e.type in ("domain", "subdomain"):
        return f"host:{_host(v)}"  # a name listed both as the domain and as a subdomain is one host
    if e.type == "email":
        return f"email:{v.strip().lower()}"
    if e.type == "ip":
        try:
            return f"ip:{ipaddress.ip_address(v.strip())}"
        except ValueError:
            return f"ip:{v.strip()}"
    if e.type == "secret":
        # the same redacted value in the same file is one secret, whichever scanner or commit showed it
        where = a.get("repository") or a.get("url") or ""
        if a.get("hint") and (where or a.get("file")):
            return "secret:" + "|".join(str(x).lower() for x in (where, a.get("file") or "", a.get("hint"),
                                                                 a.get("length") or ""))
        return f"secret:{v}"
    if e.type == "vulnerability":
        check, sep, where = v.partition(" @ ")
        if sep:
            scheme, rest = _url_parts(where)
            return f"vulnerability:{check.strip().lower()} @ {scheme}:{rest}"
        return f"vulnerability:{v.strip().lower()}"
    if e.type in ("service", "repository", "cloud"):
        return f"{e.type}:{v.strip().lower().rstrip('/')}"
    return f"{e.type}:{v.strip()}"


def _rank(e: Entity) -> tuple[Any, ...]:
    """Which spelling stays as the row: in scope, actually requested, https, most tools, shortest."""
    return (e.scope != Scope.IN, e.attrs.get("status") is None, not e.value.lower().startswith("https://"),
            e.type == "subdomain", -len(e.sources), len(e.value), e.value)


def _merge(group: list[Entity]) -> Entity:
    group = sorted(group, key=_rank)
    first = group[0]
    if len(group) == 1:
        return first
    attrs = dict(first.attrs)
    for other in group[1:]:
        for k, v in other.attrs.items():
            if attrs.get(k) in (None, "", [], {}) and v not in (None, "", [], {}):
                attrs[k] = v
    if first.attrs.get("status") is not None:  # the row was requested by this scan: it is not archive-only
        attrs.pop("archived", None)
    tools = sorted({str(e.attrs["tool"]) for e in group if e.attrs.get("tool")})
    if len(tools) > 1:
        attrs["tool"] = ", ".join(tools)
    attrs["also_seen_as"] = [e.value for e in group[1:]][:10]
    attrs["merged_rows"] = len(group)
    return first.model_copy(update={
        "attrs": attrs, "sources": sorted({s for e in group for s in e.sources}),
        "first_seen": min(e.first_seen for e in group), "last_seen": max(e.last_seen for e in group)})


@dataclass
class Consolidated:
    entities: list[Entity]
    findings: list[Finding]
    relations: list[Relation] = field(default_factory=list)
    attribution: list[dict[str, Any]] = field(default_factory=list)
    merged: dict[str, int] = field(default_factory=dict)  # duplicates folded away, per kind
    key_map: dict[str, str] = field(default_factory=dict)  # stored entity key -> key of the row it became


def merge_entities(entities: list[Entity]) -> tuple[list[Entity], dict[str, str]]:
    groups: dict[str, list[Entity]] = defaultdict(list)
    for e in entities:
        groups[canonical(e)].append(e)
    # an archived address that this scan also requested belongs to the requested row
    for key in [k for k in groups if k.startswith("url://")]:
        rest = key.removeprefix("url:")
        live = next((k for k in (f"url:https:{rest}", f"url:http:{rest}") if k in groups), None)
        if live:
            groups[live].extend(groups.pop(key))
    out, key_map = [], {}
    for group in groups.values():
        row = _merge(group)
        out.append(row)
        for e in group:
            key_map[e.key] = row.key
    return out, key_map


def _title_key(f: Finding) -> str:
    return " ".join(_COUNT_SUFFIX.sub("", f.title).lower().split())


def merge_findings(findings: list[Finding], key_map: dict[str, str], by_key: dict[str, Entity]) -> list[Finding]:
    """Findings that say the same thing become one, at the higher severity, with every asset and
    every piece of evidence from both. Each finding is marked with the tools behind its assets."""
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        keys = list(dict.fromkeys(key_map.get(k, k) for k in f.entity_keys))
        f = f.model_copy(update={"entity_keys": keys})
        # review summaries are separate runs on purpose; everything else merges on its wording
        key = f.id if f.rule_id.endswith(".summary") else _title_key(f)
        groups.setdefault(key, []).append(f)
    out = []
    for group in groups.values():
        group.sort(key=lambda f: (-f.severity.rank, f.ts))
        first = group[0]
        keys = list(dict.fromkeys(k for f in group for k in f.entity_keys))
        tools = {s for k in keys if k in by_key for s in by_key[k].sources}
        if any(f.rule_id.startswith("ai.review") for f in group):
            tools.add(AI_SOURCE)
        rules = list(dict.fromkeys(f.rule_id for f in group))
        desc = max((f.description for f in group), key=len)
        out.append(first.model_copy(update={
            "entity_keys": keys, "rule_id": ", ".join(rules), "description": desc,
            "evidence_ids": list(dict.fromkeys(i for f in group for i in f.evidence_ids)),
            "found_by": sorted(tools) or rules}))
    return sorted(out, key=lambda f: (-f.severity.rank, f.ts))


def attribute(entities: list[Entity], findings: list[Finding],
              jobs: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Per tool: what it found, by kind, and how much of that no other tool found."""
    rows: dict[str, dict[str, Any]] = {}

    def row(tool: str) -> dict[str, Any]:
        return rows.setdefault(tool, {"tool": tool, "assets": 0, "only_this_tool": 0, "by_type": Counter(),
                                      "findings": 0, "jobs": 0, "failed": 0})

    for j in jobs or []:
        r = row(str(j["module"]))
        r["jobs"], r["failed"] = int(j.get("jobs", 0)), int(j.get("failed", 0))
    for e in entities:
        for s in e.sources:
            r = row(s)
            r["assets"] += 1
            r["by_type"][e.type] += 1
            r["only_this_tool"] += len(e.sources) == 1
    for f in findings:
        for s in f.found_by:
            if s in rows or s == AI_SOURCE:
                row(s)["findings"] += 1
    out = [{**r, "by_type": dict(sorted(r["by_type"].items(), key=lambda kv: -kv[1]))} for r in rows.values()]
    return sorted(out, key=lambda r: (-r["assets"], -r["findings"], r["tool"]))


def consolidate(entities: list[Entity], findings: list[Finding], relations: list[Relation] | None = None,
                jobs: list[dict[str, Any]] | None = None) -> Consolidated:
    rows, key_map = merge_entities(entities)
    by_key = {e.key: e for e in rows}
    merged_findings = merge_findings(findings, key_map, by_key)
    rels: dict[tuple[str, str, str], Relation] = {}
    for r in relations or []:
        src, dst = by_key.get(key_map.get(r.src.key, "")), by_key.get(key_map.get(r.dst.key, ""))
        fixed = r.model_copy(update={"src": src.ref if src else r.src, "dst": dst.ref if dst else r.dst})
        rels.setdefault((fixed.src.key, fixed.dst.key, fixed.type), fixed)
    return Consolidated(
        entities=rows, findings=merged_findings, relations=list(rels.values()),
        attribution=attribute(rows, merged_findings, jobs),
        merged={"assets": len(entities) - len(rows), "findings": len(findings) - len(merged_findings)},
        key_map=key_map)


__all__ = ["AI_SOURCE", "Consolidated", "attribute", "canonical", "consolidate", "merge_entities",
           "merge_findings"]
