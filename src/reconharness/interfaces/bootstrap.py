"""Wires the kernel together with built-in and user modules. Shared by CLI and MCP."""

from __future__ import annotations

import logging
from dataclasses import dataclass

from reconharness.core.audit import AuditLog
from reconharness.core.auth import AuthService
from reconharness.core.bus import EventBus
from reconharness.core.config import Settings, load_secrets
from reconharness.core.engine import Engine
from reconharness.core.playbook import Playbook, load_playbooks
from reconharness.core.registry import Registry
from reconharness.core.runner import ProcessRunner
from reconharness.core.store import EvidenceStore, SqlStore, open_store
from reconharness.modules import MANIFEST_DIR, PLAYBOOK_DIR, builtin_modules


@dataclass
class App:
    settings: Settings
    registry: Registry
    store: SqlStore
    runner: ProcessRunner
    playbooks: dict[str, Playbook]
    engine: Engine
    bus: EventBus
    evidence: EvidenceStore
    audit: AuditLog
    auth: AuthService
    llm_api_key: str | None = None  # for the assistant's model provider only
    search_api_key: str | None = None  # for the web search engine only


def build_app(settings: Settings | None = None, interface: str = "cli") -> App:
    settings = settings or Settings.load()
    settings.home.mkdir(parents=True, exist_ok=True)
    registry = Registry()
    for m in builtin_modules():
        registry.register(m)
    registry.load_manifest_dir(MANIFEST_DIR)
    for d in [settings.user_module_dir, *settings.extra_module_dirs]:
        registry.load_manifest_dir(d)
    registry.load_entry_points()
    for path, err in registry.errors.items():
        logging.getLogger(__name__).warning("module not loaded: %s: %s", path, err)
    playbooks = load_playbooks(PLAYBOOK_DIR, settings.user_playbook_dir, *settings.extra_playbook_dirs)
    secrets = load_secrets(settings)
    db_password = secrets.pop("db_password", None)  # for the database only; never handed to a module
    llm_api_key = secrets.pop("llm_api_key", None)  # for the model provider only; never handed to a module
    search_api_key = secrets.pop("search_api_key", None)  # for the search engine only
    store = open_store(settings.database_url, settings.db_path, db_password)
    runner = ProcessRunner(settings.docker_bin, settings.docker_network,
                           egress_image=settings.egress_image if settings.egress == "enforce" else None,
                           egress_allow_private=settings.egress_allow_private)
    bus = EventBus()
    evidence = EvidenceStore(settings.evidence_dir)
    audit = AuditLog(store, interface=interface)  # actor: the OS user running this interface
    engine = Engine(registry, store, evidence, runner, playbooks, bus=bus,
                    secrets=secrets, max_workers=settings.max_workers,
                    module_config=settings.module_config, audit=audit,
                    allow_active=settings.allow_active)
    return App(settings, registry, store, runner, playbooks, engine, bus, evidence, audit, AuthService(store, audit),
               llm_api_key, search_api_key)
