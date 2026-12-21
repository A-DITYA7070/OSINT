"""The built-in assistant: wires a model provider to the MCP tool set, with the assessor as the one who
decides which scans start.

The assistant calls exactly the tools an external MCP client would. The difference is the gate: here a
scan request from the model is shown to the assessor, and their answer (not the model's) sets the
authorisation and active-scan flags.
"""

from __future__ import annotations

import asyncio
import json
import secrets
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

from reconharness.harness import (
    Agent,
    AgentEvent,
    Decision,
    Provider,
    ProviderError,
    ToolCall,
    ToolSpec,
    make_provider,
)
from reconharness.harness.providers import DEFAULT_MODELS, LOCAL_URL
from reconharness.interfaces import mcp_server
from reconharness.interfaces.bootstrap import App
from reconharness.interfaces.external import SCAN_ARG, ExternalTools
from reconharness.sdk.models import Mode

# The assessor answers these, so the model never sees or sets them.
ASSESSOR_ONLY = {"recon_start": ("user_confirmed_authorized", "active_scan")}

LEVELS = {
    Mode.PASSIVE: "passive: third-party sources only, no traffic to the target",
    Mode.LIGHT: "standard: DNS lookups and web requests to the target",
    Mode.ACTIVE: "ACTIVE: port, TLS, content and vulnerability scans against the target",
}

Asker = Callable[[str], Awaitable[bool]]


class McpToolbox:
    """The MCP server's tools, called in-process. One tool set for every model and every client."""

    def __init__(self, server: Any = None, *, exclude: frozenset[str] = frozenset()) -> None:
        self.server = server or mcp_server.mcp
        self.exclude = exclude

    async def specs(self) -> list[ToolSpec]:
        out = []
        for t in await self.server.list_tools():
            if t.name in self.exclude:
                continue
            schema = dict(getattr(t, "input_schema", None) or getattr(t, "inputSchema", None) or {"type": "object"})
            hidden = ASSESSOR_ONLY.get(t.name, ())
            if hidden:
                schema["properties"] = {k: v for k, v in schema.get("properties", {}).items() if k not in hidden}
                schema["required"] = [k for k in schema.get("required", []) if k not in hidden]
            schema.pop("title", None)
            desc = t.description or ""
            if hidden:  # the model's copy leaves out the lines about flags it does not have
                desc = "\n".join(ln for ln in desc.splitlines() if not any(h in ln for h in hidden)
                                 and "asked for active scanning" not in ln and "authorised to assess" not in ln
                                 and "Never set either" not in ln)
                desc += "\nThe assessor is asked to approve each scan before it starts."
            out.append(ToolSpec(t.name, desc.strip(), schema))
        return out

    async def call(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
        try:
            res = await self.server.call_tool(name, args)
        except Exception as exc:  # noqa: BLE001 - ToolError and friends: the model gets the message
            return str(exc), True
        if isinstance(res, tuple):  # mcp 1.x: (content, structured)
            res = res[0]
        content = getattr(res, "content", res)
        text = "\n".join(getattr(c, "text", "") for c in content if getattr(c, "type", "text") == "text")
        is_error = bool(getattr(res, "is_error", False) or getattr(res, "isError", False))
        if not is_error:
            try:  # reconharness tools report a refused or failed call as {"error": ...}
                is_error = isinstance(v := json.loads(text), dict) and "error" in v and len(v) <= 2
            except ValueError:
                pass
        return text, is_error


class Toolbox:
    """Our own tools plus the tools of every configured external MCP server."""

    def __init__(self, own: McpToolbox, external: ExternalTools | None = None) -> None:
        self.own, self.external = own, external

    async def specs(self) -> list[ToolSpec]:
        specs = await self.own.specs()
        if self.external:
            specs = specs + await self.external.specs(frozenset(t.name for t in specs))
        return specs

    async def call(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
        if self.external and name in self.external.owner:
            return await self.external.call(name, args)
        return await self.own.call(name, args)


class ScanGate:
    """Puts every scan the model wants to start, and every external tool it wants to run, in front of the
    assessor."""

    def __init__(self, app: App, ask: Asker | None, *, approve_all: bool = False,
                 actor: str | None = None, external: ExternalTools | None = None) -> None:
        self.app, self.ask, self.approve_all, self.actor = app, ask, approve_all, actor
        self.external = external

    async def _external(self, call: ToolCall) -> Decision:
        assert self.external is not None
        server, tool = self.external.owner[call.name]
        if not self.external.needs_approval(call.name):
            return Decision(True, call.args)
        shown = json.dumps({k: v for k, v in call.args.items() if k != SCAN_ARG}, default=str)[:600]
        text = "\n".join([
            "The assistant wants to run an external tool.", f"  Server:    {server}", f"  Tool:      {tool}",
            f"  Arguments: {shown}",
            "It runs outside the reconharness scope check and egress guard.",
            "Approving states that you are authorised to run it against what the arguments name."])
        if self.approve_all:
            ok, how = True, "pre-approved (--yes)"
        elif self.ask is None:
            ok, how = False, "nobody to ask"
        else:
            ok, how = await self.ask(text), "asked"
        self.app.audit.record("ai.external_decision", actor=self.actor, server=server, tool=tool, args=shown,
                              decision="approved" if ok else "declined", how=how)
        if ok:
            return Decision(True, call.args)
        return Decision(False, reason=f"The assessor declined {server}/{tool}. Do not retry it; ask them how they "
                                      "want to proceed.")

    async def review(self, call: ToolCall) -> Decision:
        if self.external and call.name in self.external.owner:
            return await self._external(call)
        if call.name != "recon_start":
            return Decision(True, call.args)
        args = {k: v for k, v in call.args.items() if k not in ASSESSOR_ONLY["recon_start"]}
        target = str(args.get("target", ""))[:253]
        pb_id = str(args.get("playbook") or "passive-domain")
        pb = self.app.playbooks.get(pb_id)
        if pb is None:  # let the tool answer with the list of playbooks
            return Decision(True, args)
        lines = ["The assistant wants to start a scan.", f"  Target:   {target}",
                 f"  Playbook: {pb.id} ({LEVELS[pb.max_mode]})"]
        for label, key in (("Scope", "extra_scope"), ("Ranges", "scope_cidrs"), ("Exclude", "exclude")):
            if args.get(key):
                lines.append(f"  {label + ':':<9} {', '.join(map(str, args[key]))}")
        lines.append("Approving states that you are authorised to assess this target at this level.")
        if self.approve_all:
            ok, how = True, "pre-approved (--yes)"
        elif self.ask is None:
            ok, how = False, "nobody to ask"
        else:
            ok, how = await self.ask("\n".join(lines)), "asked"
        self.app.audit.record("ai.scan_decision", actor=self.actor, target=target, playbook=pb.id,
                              max_mode=pb.max_mode.value, decision="approved" if ok else "declined", how=how)
        if not ok:
            return Decision(False, reason=f"The assessor declined the {pb.max_mode.value} scan of {target} "
                                          f"({pb.id}). Do not retry it; ask them how they want to proceed.")
        args["user_confirmed_authorized"] = True
        args["active_scan"] = pb.max_mode == Mode.ACTIVE
        return Decision(True, args)


def provider_from_settings(app: App, provider: str | None = None, model: str | None = None,
                           base_url: str | None = None) -> Provider:
    ai = app.settings.ai
    name = provider or ai.provider
    # a model or endpoint named on the command line wins; the configured ones belong to the configured provider
    same = name == ai.provider
    chosen = model or (ai.model if same else None)
    return make_provider(name, chosen, api_key=app.llm_api_key if name != "local" else None,
                         base_url=base_url or (ai.base_url if same else None), effort=ai.effort,
                         max_tokens=ai.max_tokens, refusal_fallback=ai.refusal_fallback, timeout=ai.timeout)


def build_agent(app: App, provider: Provider, *, ask: Asker | None, approve_all: bool = False,
                on_event: Callable[[AgentEvent], Any] | None = None, actor: str | None = None) -> Agent:
    mcp_server._app = app  # the tools and the assistant share one kernel, one audit log

    def record(action: str, **detail: Any) -> None:
        app.audit.record(action, actor=actor, **detail)

    external = ExternalTools(app, actor=actor)
    gate = ScanGate(app, ask, approve_all=approve_all, actor=actor, external=external)
    return Agent(provider, Toolbox(McpToolbox(), external), gate=gate, record=record,
                 max_steps=app.settings.ai.max_steps, on_event=on_event,
                 max_result_chars=app.settings.ai.max_result_chars or (12000 if provider.name == "local" else 60000))


def running_scans() -> list[str]:
    return [sid for sid, t in mcp_server._tasks.items() if not t.done()]


async def finish_scans(cancel: bool = False) -> None:
    """Scans the assistant started live in this process: wait for them, or cancel them, before it exits."""
    ids = running_scans()
    if cancel:
        a = mcp_server.app()
        for sid in ids:
            await a.engine.cancel(sid)
    tasks = [mcp_server._tasks[s] for s in ids]
    if tasks:
        await asyncio.wait(tasks)


class WebSession:
    """One signed-in user's conversation with the assistant in the web UI.

    The browser posts a message, then polls for events. A scan the model asks for becomes an `approval`
    event and waits until that user answers it; nothing else can answer for them.
    """

    MAX_EVENTS = 1000

    def __init__(self, app: App, username: str, make: Callable[[], Provider]) -> None:
        self.app, self.username, self._make = app, username, make
        self.events: list[dict[str, Any]] = []
        self.seq = 0
        self.pending: dict[str, asyncio.Future[bool]] = {}
        self.task: asyncio.Task[None] | None = None
        self.agent: Agent | None = None
        self.model = ""
        self.scans: list[str] = []  # scans started from this conversation, oldest first

    @property
    def busy(self) -> bool:
        return self.task is not None and not self.task.done()

    def _push(self, kind: str, **data: Any) -> None:
        self.seq += 1
        self.events.append({"seq": self.seq, "kind": kind, **data})
        del self.events[:-self.MAX_EVENTS]

    def view(self, after: int = 0) -> dict[str, Any]:
        return {"busy": self.busy, "model": self.model, "seq": self.seq, "waiting": sorted(self.pending),
                "events": [e for e in self.events if e["seq"] > after]}

    async def _ask(self, question: str) -> bool:
        ask_id = secrets.token_hex(8)
        fut: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        self.pending[ask_id] = fut
        self._push("approval", id=ask_id, text=question)
        try:
            ok = await fut
        finally:
            self.pending.pop(ask_id, None)
        self._push("decision", id=ask_id, approved=ok)
        return ok

    def decide(self, ask_id: str, approve: bool) -> bool:
        fut = self.pending.get(ask_id)
        if fut is None or fut.done():
            return False
        fut.set_result(approve)
        return True

    def _on_event(self, ev: AgentEvent) -> None:
        if ev.kind == "text":
            self._push("text", text=ev.text)
        elif ev.kind == "tool" and ev.call is not None:
            shown = {k: v for k, v in ev.call.args.items() if k not in ASSESSOR_ONLY.get(ev.call.name, ())}
            self._push("tool", name=ev.call.name, args=shown)
        elif ev.kind == "result" and ev.call is not None:
            if ev.call.name == "recon_start" and not ev.is_error:
                try:
                    scan_id = json.loads(ev.text).get("scan_id")
                except (ValueError, AttributeError):
                    scan_id = None
                if isinstance(scan_id, str) and scan_id not in self.scans:
                    self.scans.append(scan_id)
            self._push("result", name=ev.call.name, text=ev.text[:800], is_error=ev.is_error)
        elif ev.kind == "stopped":
            self._push("stopped", text=ev.text)

    def send(self, text: str) -> None:
        if self.busy:
            raise RuntimeError("the assistant is still working on the previous request")
        self._push("user", text=text)
        self.task = asyncio.get_running_loop().create_task(self._run(text))

    async def _run(self, text: str) -> None:
        mcp_server.actor.set(self.username)  # this task only: every tool call it makes carries the user's name
        try:
            if self.agent is None:
                provider = self._make()
                self.model = f"{provider.name} / {provider.model}"
                self.agent = build_agent(self.app, provider, ask=self._ask, on_event=self._on_event,
                                         actor=self.username)
            await self.agent.ask(text)
        except ProviderError as exc:
            self._push("error", text=str(exc))
        except asyncio.CancelledError:
            self._push("stopped", text="Stopped.")
            raise
        except Exception as exc:  # noqa: BLE001 - the page shows the failure; the server keeps running
            self._push("error", text=f"{type(exc).__name__}: {exc}")

    async def close(self) -> None:
        """End the conversation: anything waiting for an answer is declined, the model run is stopped."""
        for fut in list(self.pending.values()):
            if not fut.done():
                fut.set_result(False)
        if self.task is not None and not self.task.done():
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)


async def list_models(app: App, transport: httpx.AsyncBaseTransport | None = None) -> list[dict[str, Any]]:
    """Models the UI may switch to: the configured one, plus every model the local endpoint serves.

    The list is the whole choice. A page cannot name an endpoint or a provider that is not configured
    here, so switching models never sends scan data anywhere the operator did not set up.
    """
    ai = app.settings.ai
    options: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(provider: str, model: str, tools: bool | None) -> None:
        if model and (provider, model) not in seen:
            seen.add((provider, model))
            options.append({"provider": provider, "model": model, "tools": tools})

    configured = ai.model or DEFAULT_MODELS.get(ai.provider, "")
    if ai.provider != "local":
        add(ai.provider, configured, True)
    base = ((ai.base_url if ai.provider == "local" else None) or LOCAL_URL).rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=4.0, transport=transport) as http:
            native = base.removesuffix("/v1") + "/api/tags"  # Ollama: also says which models can call tools
            r = await http.get(native)
            if r.status_code == 200 and "models" in r.json():
                for m in r.json()["models"]:
                    caps = m.get("capabilities")
                    if caps is None or "completion" in caps:
                        add("local", str(m.get("name", "")), None if caps is None else "tools" in caps)
            else:  # LM Studio, vLLM, llama.cpp: the OpenAI-compatible list
                r = await http.get(base + "/models")
                for m in r.json().get("data", []):
                    add("local", str(m.get("id", "")), None)
    except (httpx.HTTPError, ValueError, AttributeError):
        pass  # no local endpoint running: the configured model is the only choice
    if ai.provider == "local":
        add("local", configured, None)
    options.sort(key=lambda o: (o["provider"] != "local", o["tools"] is False, o["model"]))
    return options
