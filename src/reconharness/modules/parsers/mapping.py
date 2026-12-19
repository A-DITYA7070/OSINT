"""Field mapping shared by the generic parsers.

A mapping item turns one output record into entities and relations:

    - entity: subdomain          # entity type
      value: "$.host"            # path into the record; a list yields several entities
      attrs: {source: "$.source", seen_by: subfinder}   # "$..." = path, anything else = constant
      relations:
        - type: has_subdomain
          entity: domain
          value: "$.input"
          direction: in          # in: other -> this, out (default): this -> other

Paths support dotted keys, [n] indexes, [*] to fan out over lists and [keys] for the key
names of an object (e.g. "$.plugins[keys]" when a tool keys its results by name).

Optional `transform` cleans a value before use, e.g. theHarvester's "host:ip" strings:
    transform: {split: ":", index: 0}      # also: {strip: "."}, {lower: true}
A value can also be built from several fields:
    value: {join: ["$.template-id", "$.matched-at"], sep: " @ "}     # skipped if any part is missing
A part may itself be a join, and `skip_missing: true` leaves out absent parts instead.
Optional `each` walks a list inside the record; every item becomes a record of its own, with
the outer record reachable as `_parent`:
    each: "$.results[*]"
Optional `where` keeps only records where a field equals a value (or is one of a list),
e.g. where: {type: A}. `where_not` is the opposite: it drops records that match.
"""

from __future__ import annotations

import re
from typing import Any

from reconharness.sdk import Entity, EntityRef, ParseResult, Relation

_TOKEN = re.compile(r"([^.\[\]]+)|\[(\d+|\*|keys)\]")


def resolve(record: Any, path: str) -> list[Any]:
    """Return all values at `path` (always a flat list, Nones removed)."""
    if not isinstance(path, str) or not path.startswith("$"):
        return [path]
    current: list[Any] = [record]
    for name, idx in _TOKEN.findall(path[1:]):
        nxt: list[Any] = []
        for item in current:
            if name:
                if isinstance(item, dict) and name in item:
                    nxt.append(item[name])
            elif idx == "*":
                if isinstance(item, list):
                    nxt.extend(item)
            elif idx == "keys":
                if isinstance(item, dict) and item:
                    nxt.append(list(item))
            elif isinstance(item, list) and int(idx) < len(item):
                nxt.append(item[int(idx)])
        current = nxt
    out: list[Any] = []
    for v in current:
        if isinstance(v, list):
            if v:
                out.append(v)  # list-valued attribute kept intact; use [*] to fan out
        elif v is not None and v != "":
            out.append(v)
    return out


def first(record: Any, path: str) -> Any:
    vals = resolve(record, path)
    return vals[0] if vals else None


def _transform(value: Any, spec: dict[str, Any] | None) -> Any:
    if not spec or not isinstance(value, str):
        return value
    if "split" in spec:
        parts = value.split(spec["split"])
        idx = int(spec.get("index", 0))
        value = parts[idx] if -len(parts) <= idx < len(parts) else ""
    if "strip" in spec:
        value = value.strip(spec["strip"])
    if spec.get("lower"):
        value = value.lower()
    return value.strip()


def _field_is(record: Any, key: str, want: Any) -> bool:
    got = first(record, key if key.startswith("$") else f"$.{key}")
    return got in want if isinstance(want, list) else got == want


def _matches(record: Any, where: dict[str, Any] | None, where_not: dict[str, Any] | None = None) -> bool:
    if where and not all(_field_is(record, k, want) for k, want in where.items()):
        return False
    return not (where_not and any(_field_is(record, k, want) for k, want in where_not.items()))


def _values(record: Any, spec: Any) -> list[Any]:
    if isinstance(spec, dict) and "join" in spec:
        parts = [(_values(record, p) or [None])[0] if isinstance(p, dict) else first(record, p)
                 for p in spec["join"]]
        if spec.get("skip_missing"):
            parts = [p for p in parts if p is not None]
        if not parts or any(p is None or isinstance(p, (dict, list)) for p in parts):
            return []
        return [str(spec.get("sep", " ")).join(str(p) for p in parts)]
    return resolve(record, spec)


def _expand(records: list[Any], each: str | None) -> list[Any]:
    if not each:
        return records
    out: list[Any] = []
    for rec in records:
        for sub in resolve(rec, each):
            for one in sub if isinstance(sub, list) else [sub]:
                out.append({**one, "_parent": rec} if isinstance(one, dict) else one)
    return out


def apply_mapping(records: list[Any], mapping: list[dict[str, Any]], source: str) -> ParseResult:
    result = ParseResult()
    if not mapping:
        for rec in records:
            result.entities.append(Entity(type="artifact", value=str(rec)[:2000], attrs={"tool": source}))
        return result
    for item in mapping:
        for rec in _expand(records, item.get("each")):
            if not _matches(rec, item.get("where"), item.get("where_not")):
                continue
            etype = item["entity"]
            attrs_spec: dict[str, Any] = item.get("attrs", {})
            for value in _values(rec, item["value"]):
                value = _transform(value, item.get("transform"))
                if isinstance(value, (dict, list)) or value in ("", None):
                    continue
                attrs = {k: first(rec, v) if isinstance(v, str) and v.startswith("$") else v
                         for k, v in attrs_spec.items()}
                attrs = {k: v for k, v in attrs.items() if v is not None}
                ent = Entity(type=etype, value=str(value), attrs=attrs)
                result.entities.append(ent)
                me = EntityRef(type=etype, value=str(value))
                for rel in item.get("relations", []):
                    for other_val in _values(rec, rel["value"]):
                        other_val = _transform(other_val, rel.get("transform"))
                        if isinstance(other_val, (dict, list)) or other_val in ("", None):
                            continue
                        other = EntityRef(type=rel["entity"], value=str(other_val))
                        result.entities.append(Entity(type=other.type, value=other.value))
                        src, dst = (other, me) if rel.get("direction") == "in" else (me, other)
                        result.relations.append(Relation(src=src, dst=dst, type=rel["type"], source=source))
    return result
