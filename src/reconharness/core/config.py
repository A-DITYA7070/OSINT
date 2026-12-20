"""Runtime settings. Read from ~/.reconharness/config.yaml and RH_* environment variables."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

from reconharness.sdk.models import Mode


def _default_home() -> Path:
    return Path(os.environ.get("RH_HOME", Path.home() / ".reconharness"))


class Settings(BaseModel):
    home: Path = Field(default_factory=_default_home)
    max_workers: int = 8
    docker_bin: str = "docker"
    docker_network: str | None = None  # Docker network the tool containers attach to (default bridge if unset)
    # Egress guard: every tool container gets a firewall that limits where it can connect.
    egress: Literal["enforce", "off"] = "enforce"
    egress_image: str = "reconharness/egress:latest"
    egress_allow_private: bool = False  # true: private and loopback addresses are reachable (internal tests, labs)
    # Database. Unset: one SQLite file under `home`. Set: PostgreSQL, e.g.
    # postgresql://reconharness@127.0.0.1:54329/reconharness (the password comes from the db_password secret).
    database_url: str | None = None
    default_playbook: str = "standard-domain"
    mcp_max_mode: Mode = Mode.PASSIVE  # most intrusive playbook an MCP client may start
    allow_active: bool = True  # false: nobody can start an active scan from this installation
    ui_host: str = "127.0.0.1"
    ui_port: int = 8765
    extra_module_dirs: list[Path] = Field(default_factory=list)
    extra_playbook_dirs: list[Path] = Field(default_factory=list)
    module_config: dict[str, dict[str, Any]] = Field(default_factory=dict)

    @property
    def db_path(self) -> Path:
        return self.home / "reconharness.db"

    @property
    def evidence_dir(self) -> Path:
        return self.home / "evidence"

    @property
    def reports_dir(self) -> Path:
        return self.home / "reports"

    @property
    def user_module_dir(self) -> Path:
        return self.home / "modules"

    @property
    def user_playbook_dir(self) -> Path:
        return self.home / "playbooks"

    @classmethod
    def load(cls) -> Settings:
        home = _default_home()
        data: dict[str, Any] = {}
        cfg = home / "config.yaml"
        if cfg.exists():
            data = yaml.safe_load(cfg.read_text(encoding="utf-8")) or {}
        data.setdefault("home", home)
        if "RH_MAX_WORKERS" in os.environ:
            data["max_workers"] = int(os.environ["RH_MAX_WORKERS"])
        if "RH_DOCKER_NETWORK" in os.environ:
            data["docker_network"] = os.environ["RH_DOCKER_NETWORK"]
        if "RH_DATABASE_URL" in os.environ:
            data["database_url"] = os.environ["RH_DATABASE_URL"] or None
        if "RH_EGRESS" in os.environ:
            data["egress"] = os.environ["RH_EGRESS"]
        if "RH_EGRESS_ALLOW_PRIVATE" in os.environ:
            data["egress_allow_private"] = os.environ["RH_EGRESS_ALLOW_PRIVATE"].lower() in ("1", "true", "yes")
        return cls.model_validate(data)


def load_secrets(settings: Settings) -> dict[str, str]:
    """Secrets come from RH_SECRET_<NAME> env vars or ~/.reconharness/secrets.yaml (chmod 600)."""
    secrets: dict[str, str] = {}
    f = settings.home / "secrets.yaml"
    if f.exists():
        secrets.update({str(k): str(v) for k, v in (yaml.safe_load(f.read_text(encoding="utf-8")) or {}).items()})
    for k, v in os.environ.items():
        if k.startswith("RH_SECRET_"):
            # lower-cased: Windows upper-cases variable names, and secret names are lower case everywhere else
            secrets[k.removeprefix("RH_SECRET_").lower()] = v
    return secrets
