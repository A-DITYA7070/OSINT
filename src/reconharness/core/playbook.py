"""Playbooks: which modules a scan may use, how deep and how hard."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from reconharness.sdk.models import Mode


class Playbook(BaseModel):
    id: str
    name: str
    description: str = ""
    max_mode: Mode = Mode.PASSIVE
    max_depth: int = 3
    job_budget: int = 500  # hard cap on jobs per scan
    time_budget: int = 3600  # seconds for the collection phase
    collectors: list[str] | str = "all"  # "all" or explicit ids
    analyzers: list[str] | str = "all"
    disabled: list[str] = Field(default_factory=list)

    def allows_collector(self, module_id: str) -> bool:
        if module_id in self.disabled:
            return False
        return self.collectors == "all" or module_id in self.collectors

    def allows_analyzer(self, module_id: str) -> bool:
        if module_id in self.disabled:
            return False
        return self.analyzers == "all" or module_id in self.analyzers


def load_playbooks(*dirs: Path) -> dict[str, Playbook]:
    out: dict[str, Playbook] = {}
    for d in dirs:
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.y*ml")):
            pb = Playbook.model_validate(yaml.safe_load(p.read_text(encoding="utf-8")))
            out[pb.id] = pb
    return out
