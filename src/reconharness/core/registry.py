"""Module registry: discovers, validates and holds modules.

Sources: Python objects registered directly, YAML tool manifests in directories,
and third-party packages via the `reconharness.modules` entry point group.
"""

from __future__ import annotations

import logging
from importlib.metadata import entry_points
from pathlib import Path

import yaml
from pydantic import ValidationError

from reconharness.core.manifest_collector import ManifestCollector
from reconharness.sdk.manifest import ToolManifest
from reconharness.sdk.module import SDK_VERSION, Analyzer, Collector, Module, Parser, Reporter

log = logging.getLogger(__name__)


class RegistryError(Exception):
    pass


def _sdk_compatible(spec: str) -> bool:
    """Tiny check for specs like '>=1.0,<2'."""
    major, minor = (int(x) for x in SDK_VERSION.split("."))
    cur = (major, minor)
    for part in [p.strip() for p in spec.split(",") if p.strip()]:
        for op in (">=", "<=", "==", "<", ">"):
            if part.startswith(op):
                nums = [int(x) for x in part[len(op):].split(".")]
                want = (nums[0], nums[1] if len(nums) > 1 else 0)
                ok = {">=": cur >= want, "<=": cur <= want, "==": cur == want, "<": cur < want,
                      ">": cur > want}[op]
                if not ok:
                    return False
                break
    return True


class Registry:
    def __init__(self) -> None:
        self.collectors: dict[str, Collector] = {}
        self.parsers: dict[str, Parser] = {}
        self.analyzers: dict[str, Analyzer] = {}
        self.reporters: dict[str, Reporter] = {}
        self.errors: dict[str, str] = {}

    def register(self, module: Module) -> None:
        mid = module.manifest.id
        if not _sdk_compatible(module.manifest.requires_sdk):
            raise RegistryError(f"{mid} needs SDK {module.manifest.requires_sdk}, have {SDK_VERSION}")
        target: dict[str, Module]
        if isinstance(module, Collector):
            target = self.collectors  # type: ignore[assignment]
        elif isinstance(module, Parser):
            target = self.parsers  # type: ignore[assignment]
        elif isinstance(module, Analyzer):
            target = self.analyzers  # type: ignore[assignment]
        elif isinstance(module, Reporter):
            target = self.reporters  # type: ignore[assignment]
        else:
            raise RegistryError(f"{mid}: unknown module kind {type(module).__name__}")
        if mid in self.all_ids():
            raise RegistryError(f"duplicate module id {mid}")
        target[mid] = module

    def all_ids(self) -> set[str]:
        return {*self.collectors, *self.parsers, *self.analyzers, *self.reporters}

    def load_manifest_file(self, path: Path) -> ManifestCollector | None:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            tool = ToolManifest.model_validate(data)
        except (yaml.YAMLError, ValidationError) as exc:
            self.errors[str(path)] = str(exc)
            log.warning("invalid manifest %s: %s", path, exc)
            return None
        if self.parsers and tool.output.format not in self.parsers:
            self.errors[str(path)] = f"{tool.id}: no parser named {tool.output.format!r}"
            log.warning("manifest %s not loaded: unknown parser %s", path, tool.output.format)
            return None
        mc = ManifestCollector(tool)
        try:
            self.register(mc)
        except RegistryError as exc:  # e.g. a user manifest reusing a built-in id: skip it, keep starting
            self.errors[str(path)] = str(exc)
            log.warning("manifest %s not loaded: %s", path, exc)
            return None
        return mc

    def load_manifest_dir(self, directory: Path) -> int:
        if not directory.is_dir():
            return 0
        n = 0
        for p in sorted([*directory.glob("*.yaml"), *directory.glob("*.yml")]):
            if self.load_manifest_file(p):
                n += 1
        return n

    def load_entry_points(self, group: str = "reconharness.modules") -> int:
        n = 0
        for ep in entry_points(group=group):
            try:
                obj = ep.load()
                self.register(obj() if isinstance(obj, type) else obj)
                n += 1
            except Exception as exc:  # third-party code: record, don't crash
                self.errors[ep.name] = repr(exc)
                log.warning("failed to load module %s: %s", ep.name, exc)
        return n

    def collectors_for(self, entity_type: str) -> list[Collector]:
        return [c for c in self.collectors.values() if entity_type in c.consumes and c.manifest.enabled]
