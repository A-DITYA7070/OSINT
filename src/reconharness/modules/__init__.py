"""Built-in modules. Each imports only from reconharness.sdk."""

from __future__ import annotations

from pathlib import Path

from reconharness.sdk import Module

MANIFEST_DIR = Path(__file__).parent / "manifests"
PLAYBOOK_DIR = Path(__file__).parent / "playbooks"
DOCKER_DIR = Path(__file__).parent / "docker"  # bundled Dockerfiles, one folder per image


def builtin_modules() -> list[Module]:
    from reconharness.modules.analyzers.exposure import EXPOSURE_ANALYZERS
    from reconharness.modules.analyzers.rules import ANALYZERS
    from reconharness.modules.collectors.github import COLLECTORS as GITHUB
    from reconharness.modules.collectors.web_sources import COLLECTORS
    from reconharness.modules.parsers.generic import PARSERS
    from reconharness.modules.parsers.xml_tools import XML_PARSERS
    from reconharness.modules.reporters.reports import REPORTERS

    return [*PARSERS, *XML_PARSERS, *COLLECTORS, *GITHUB, *ANALYZERS, *EXPOSURE_ANALYZERS, *REPORTERS]
