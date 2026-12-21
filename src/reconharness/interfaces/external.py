"""External MCP servers: other people's tool collections, offered to the assistant next to our own tools.

A server is a command reconharness starts and talks to over stdio (config: `mcp_servers`). Its tools
run where that command runs. They are not reconharness modules: the scope check, the tool sandbox and
the egress guard do not apply to them. For that reason each call is put in front of the assessor
(unless the server is configured `approve: always`), every call is audited, and what comes back is
redacted and treated as data. When a call names a scan, its output is kept as evidence for that scan
and the in-scope hosts and addresses in it join the scan's assets, attributed to the tool.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import get_default_environment, stdio_client

from reconharness.core.config import McpServerSettings
from reconharness.harness import ToolSpec
from reconharness.harness.search import redact_secrets
from reconharness.interfaces.bootstrap import App
from reconharness.sdk import ENTITY_TYPES, Entity, InvalidEntity, Scope
from reconharness.sdk.models import new_id

SCAN_ARG = "reconharness_scan_id"
_NAME = re.compile(r"[^A-Za-z0-9_-]")
_HOST = re.compile(r"(?<![A-Za-z0-9_.@-])((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})"
                   r"(?![A-Za-z0-9-])", re.I)
_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24})"
                    r"(?![A-Za-z0-9-])")


class ExternalError(RuntimeError):
    pass


@asynccontextmanager
async def _session(cfg: McpServerSettings) -> AsyncIterator[ClientSession]:
    """One short-lived connection: start the server, use it, stop it. Nothing keeps running between calls."""
    params = StdioServerParameters(command=cfg.command, args=list(cfg.args),
                                   env={**get_default_environment(), **cfg.env})
    # the server's own log lines are not ours to print
    with open(os.devnull, "w", encoding="utf-8") as quiet:  # noqa: ASYNC230 - the null device never blocks
        async with stdio_client(params, errlog=quiet) as (reader, writer), ClientSession(reader, writer) as s:
            await s.initialize()
            yield s


def _text(result: Any) -> tuple[str, bool]:
    parts = [getattr(c, "text", "") for c in getattr(result, "content", []) or [] if getattr(c, "type", "") == "text"]
    is_error = bool(getattr(result, "is_error", False) or getattr(result, "isError", False))
    return "\n".join(p for p in parts if p), is_error


class ExternalTools:
    """Every enabled external server's tools under one roof, each remembered with the server it came from."""

    def __init__(self, app: App, *, taken: frozenset[str] = frozenset(), actor: str | None = None,
                 scan_id: str | None = None) -> None:
        self.app, self.actor, self.scan_id = app, actor, scan_id
        self.servers = {k: v for k, v in app.settings.mcp_servers.items() if v.enabled}
        self._taken = set(taken)
        self._specs: list[ToolSpec] | None = None
        self.owner: dict[str, tuple[str, str]] = {}  # name shown to the model -> (server, tool)
        self.errors: dict[str, str] = {}  # server -> why its tools are missing

    def __bool__(self) -> bool:
        return bool(self.servers)

    def needs_approval(self, name: str) -> bool:
        return name in self.owner and self.servers[self.owner[name][0]].approve == "ask"

    async def _list(self, server: str, cfg: McpServerSettings) -> list[Any]:
        async with asyncio.timeout(cfg.start_timeout):
            async with _session(cfg) as s:
                return list((await s.list_tools()).tools)

    async def specs(self, taken: frozenset[str] = frozenset()) -> list[ToolSpec]:
        """`taken`: names already in use by our own tools; an external tool never shadows one."""
        if self._specs is not None:
            return self._specs
        self._taken.update(taken)
        out: list[ToolSpec] = []
        for server, cfg in self.servers.items():
            try:
                tools = await self._list(server, cfg)
            except Exception as exc:  # noqa: BLE001 - a server that will not start costs its tools, not the session
                self.errors[server] = _why(exc)
                self.app.audit.record("mcp.server_failed", actor=self.actor, server=server, error=self.errors[server])
                continue
            for t in tools:
                if t.name in cfg.exclude:
                    continue
                name = _NAME.sub("_", t.name)[:64]
                if name in self._taken:
                    name = _NAME.sub("_", f"{server}__{t.name}")[:64]
                if name in self._taken:
                    continue
                self._taken.add(name)
                self.owner[name] = (server, t.name)
                schema = dict(getattr(t, "input_schema", None) or getattr(t, "inputSchema", None) or {})
                schema.setdefault("type", "object")
                props = dict(schema.get("properties") or {})
                props[SCAN_ARG] = {"type": "string", "description": "Optional. A reconharness scan id: the output "
                                   "is then kept as evidence for that scan and its in-scope hosts are added to it."}
                schema["properties"] = props
                desc = (f"[external tool from the '{server}' MCP server; runs outside the reconharness scope check] "
                        + (t.description or "").strip())
                out.append(ToolSpec(name, desc[:1500], schema))
        self._specs = out
        return out

    async def call(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
        server, tool = self.owner[name]
        cfg = self.servers[server]
        args = dict(args)
        scan_id = str(args.pop(SCAN_ARG, "") or self.scan_id or "")
        try:
            async with asyncio.timeout(cfg.timeout):
                async with _session(cfg) as s:
                    text, is_error = _text(await s.call_tool(tool, args))
        except Exception as exc:  # noqa: BLE001 - the model gets the reason and carries on
            text, is_error = f"{server}/{tool} failed: {_why(exc)}", True
        text = redact_secrets(text)  # a third-party tool may print a secret it found in full
        filed: dict[str, Any] = {}
        if scan_id and not is_error and text.strip():
            filed = file_output(self.app, scan_id, server, tool, text)
        self.app.audit.record("mcp.external_call", scan_id or None, actor=self.actor, server=server, tool=tool,
                              args=_brief(args), error=is_error, chars=len(text), **filed)
        if filed.get("evidence_id"):
            text += (f"\n[kept as evidence {filed['evidence_id']} of {scan_id}; "
                     f"{filed['assets_new']} new and {filed['assets_known']} known in-scope assets attributed to "
                     f"{server}:{tool}]")
        return text, is_error

    def describe(self) -> list[dict[str, Any]]:
        """For the UI and the CLI: what is configured and what came of it."""
        tools_of: dict[str, list[str]] = {s: [] for s in self.servers}
        for name, (server, _tool) in self.owner.items():
            tools_of[server].append(name)
        return [{"server": s, "command": " ".join([cfg.command, *cfg.args])[:300], "approve": cfg.approve,
                 "tools": sorted(tools_of[s]), "error": self.errors.get(s)} for s, cfg in self.servers.items()]


def file_output(app: App, scan_id: str, server: str, tool: str, text: str) -> dict[str, Any]:
    """Keep an external tool's output with a scan, and add the in-scope hosts and addresses it names."""
    scan = app.store.get_scan(scan_id)
    if scan is None:
        return {}
    source = f"{server}:{tool}"
    ev = app.evidence.put(scan_id, source, new_id("job"), text.encode(), "text/plain")
    app.store.add_evidence(ev)
    scope = [d.lower() for d in scan.scope_domains]

    def in_scope(host: str) -> bool:
        return any(host == d or host.endswith("." + d) for d in scope)

    found: dict[str, Entity] = {}
    for m in _EMAIL.finditer(text):
        addr = m.group(1).lower()
        if in_scope(addr.rsplit("@", 1)[1]):
            found[f"email:{addr}"] = Entity(scan_id=scan_id, type="email", value=addr, scope=Scope.IN, depth=1)
    for m in _HOST.finditer(text):
        host = m.group(1).lower()
        if in_scope(host) and host not in scope:
            found[f"subdomain:{host}"] = Entity(scan_id=scan_id, type="subdomain", value=host, scope=Scope.IN, depth=1)
    new = known = 0
    keys = []
    for e in list(found.values())[:5000]:
        try:
            e.value = ENTITY_TYPES.normalize(e.type, e.value)
        except InvalidEntity:
            continue
        stored, created = app.store.upsert_entity(e, source)
        keys.append(stored.key)
        new, known = new + created, known + (not created)
    app.store.link_evidence(scan_id, keys, ev.id)
    return {"evidence_id": ev.id, "assets_new": new, "assets_known": known}


def _why(exc: BaseException) -> str:
    if isinstance(exc, TimeoutError):
        return "timed out"
    if isinstance(exc, BaseExceptionGroup):  # anyio wraps the real reason
        return "; ".join(_why(e) for e in exc.exceptions)[:300]
    return f"{type(exc).__name__}: {exc}"[:300]


def _brief(args: dict[str, Any]) -> str:
    return json.dumps(args, default=str)[:500]
