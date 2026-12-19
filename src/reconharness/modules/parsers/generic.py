"""Generic parsers: jsonl, json, lines, regex. Most tools need nothing else."""

from __future__ import annotations

import json
import re
from typing import Any, ClassVar

from reconharness.modules.parsers.mapping import apply_mapping
from reconharness.sdk import ModuleKind, ModuleManifest, Parser, ParseResult


class JsonlParser(Parser):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="jsonl", name="JSON Lines", kind=ModuleKind.PARSER, description="One JSON object per line")
    formats: ClassVar[set[str]] = {"jsonl"}

    def parse(self, raw: bytes, mapping: list[dict[str, Any]], *, source: str) -> ParseResult:
        records = []
        for line in raw.decode(errors="replace").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return apply_mapping(records, mapping, source)


class JsonParser(Parser):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="json", name="JSON document", kind=ModuleKind.PARSER, description="A JSON array or object")
    formats: ClassVar[set[str]] = {"json"}

    def parse(self, raw: bytes, mapping: list[dict[str, Any]], *, source: str) -> ParseResult:
        try:
            doc = json.loads(raw.decode(errors="replace") or "null")
        except json.JSONDecodeError:
            return ParseResult()
        records = doc if isinstance(doc, list) else [doc] if doc is not None else []
        return apply_mapping(records, mapping, source)


class LinesParser(Parser):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="lines", name="Plain lines", kind=ModuleKind.PARSER, description="Each line is a record {line: ...}")
    formats: ClassVar[set[str]] = {"lines"}

    def parse(self, raw: bytes, mapping: list[dict[str, Any]], *, source: str) -> ParseResult:
        records = [{"line": ln.strip()} for ln in raw.decode(errors="replace").splitlines() if ln.strip()]
        return apply_mapping(records, mapping or [{"entity": "artifact", "value": "$.line"}], source)


class RegexParser(Parser):
    """Each mapping item carries `pattern` with named groups; each match is a record."""

    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="regex", name="Regex", kind=ModuleKind.PARSER, description="Named-group regex over the output")
    formats: ClassVar[set[str]] = {"regex"}

    def parse(self, raw: bytes, mapping: list[dict[str, Any]], *, source: str) -> ParseResult:
        text = raw.decode(errors="replace")
        result = ParseResult()
        for item in mapping:
            pattern = re.compile(item["pattern"], re.MULTILINE)
            records = [m.groupdict() for m in pattern.finditer(text)]
            sub = {k: v for k, v in item.items() if k != "pattern"}
            result.extend(apply_mapping(records, [sub], source))
        return result


PARSERS = [JsonlParser(), JsonParser(), LinesParser(), RegexParser()]
