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


class AiSettings(BaseModel):
    """The model behind `reconharness ask` and `reconharness chat`. Swap it here; nothing else changes."""

    # local: a model on this machine (Ollama by default). openai: any OpenAI-compatible endpoint, hosted or
    # self-hosted. anthropic: Claude. No provider is required by the rest of the platform.
    provider: Literal["local", "openai", "anthropic"] = "local"
    model: str | None = None  # unset: the provider's default (local: llama3.1:8b)
    base_url: str | None = None  # local default: http://127.0.0.1:11434/v1 (LM Studio: http://127.0.0.1:1234/v1)
    max_result_chars: int | None = None  # longest tool result handed to the model (local: 12000, others: 60000)
    effort: Literal["low", "medium", "high", "xhigh", "max"] = "high"  # anthropic provider only
    max_tokens: int = 16000
    max_steps: int = 40  # model turns per request before the assistant stops and reports
    refusal_fallback: bool = True  # anthropic provider: let the API retry a declined request on a fallback model
    timeout: float = 600.0


class SearchSettings(BaseModel):
    """Web search for the assistant and the AI review (search-engine reconnaissance)."""

    enabled: bool = True
    # duckduckgo needs no key but often blocks automated queries. brave and google take the search_api_key
    # secret (google also needs google_cx, a Programmable Search Engine id). searxng takes base_url.
    engine: Literal["duckduckgo", "brave", "google", "searxng"] = "duckduckgo"
    google_cx: str | None = None
    base_url: str | None = None


class McpServerSettings(BaseModel):
    """An external MCP server whose tools the assistant and the AI review may call (stdio transport)."""

    command: str  # the program to start, for example docker
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)  # added to a minimal environment, not to ours
    enabled: bool = True
    # ask: the assessor approves each call. always: calls run without a prompt. External tools run outside
    # the scope check and the egress guard, so the assessor's approval is the control.
    approve: Literal["ask", "always"] = "ask"
    exclude: list[str] = Field(default_factory=list)  # tool names not offered to the model
    timeout: float = 300.0  # seconds per call
    start_timeout: float = 60.0  # seconds to start the server and list its tools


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
    # The assessor picks the scan level for each scan. These two are optional installation limits; both are open
    # by default.
    mcp_max_mode: Mode = Mode.ACTIVE  # most intrusive playbook an MCP client may start
    allow_active: bool = True  # false: nobody can start an active scan from this installation
    ai: AiSettings = Field(default_factory=AiSettings)
    search: SearchSettings = Field(default_factory=SearchSettings)
    mcp_servers: dict[str, McpServerSettings] = Field(default_factory=dict)  # name -> external MCP server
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
        ai = dict(data.get("ai") or {})
        for env, key in (("RH_AI_PROVIDER", "provider"), ("RH_AI_MODEL", "model"), ("RH_AI_BASE_URL", "base_url")):
            if os.environ.get(env):
                ai[key] = os.environ[env]
        if ai:
            data["ai"] = ai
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
