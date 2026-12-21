"""The AI harness: provider adapters, the agent loop, the assessor's gate, and the shared tool set."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from reconharness.core.config import Settings
from reconharness.harness import (
    Agent,
    AnthropicProvider,
    Decision,
    OpenAICompatProvider,
    ProviderError,
    ToolCall,
    ToolResult,
    ToolSpec,
    Turn,
    make_provider,
)

SPEC = ToolSpec("echo", "Echo the text back.", {"type": "object", "properties": {"text": {"type": "string"}},
                                                "required": ["text"]})


# ---- a scripted model: the loop is under test, not a vendor ---------------------------------
class ScriptedConversation:
    def __init__(self, turns: list[Turn]) -> None:
        self.turns, self.users, self.results = list(turns), [], []

    def add_user(self, text: str) -> None:
        self.users.append(text)

    def add_results(self, results: list[ToolResult]) -> None:
        self.results.append(results)

    async def step(self) -> Turn:
        return self.turns.pop(0)


class ScriptedProvider:
    name, model = "scripted", "test-model"

    def __init__(self, turns: list[Turn]) -> None:
        self.conv = ScriptedConversation(turns)
        self.tools: list[ToolSpec] = []

    def start(self, system: str, tools: list[ToolSpec]) -> ScriptedConversation:
        self.system, self.tools = system, tools
        return self.conv


class EchoBox:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def specs(self) -> list[ToolSpec]:
        return [SPEC]

    async def call(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
        self.calls.append((name, args))
        if args.get("text") == "boom":
            raise RuntimeError("tool broke")
        return json.dumps(args), False


def _call(text: str, name: str = "echo", cid: str = "c1") -> ToolCall:
    return ToolCall(cid, name, {"text": text})


async def test_loop_runs_tools_and_returns_the_final_answer():
    prov = ScriptedProvider([Turn("Checking.", [_call("hi"), _call("boom", cid="c2")], "tools"),
                             Turn("Done: hi.", [], "end")])
    box, log, events = EchoBox(), [], []
    agent = Agent(prov, box, record=lambda action, **d: log.append((action, d)), on_event=events.append)
    out = await agent.ask("say hi")
    assert out == "Checking.\n\nDone: hi."
    assert box.calls == [("echo", {"text": "hi"}), ("echo", {"text": "boom"})]
    first, second = prov.conv.results[0]  # both results of one turn go back together
    assert first.text == '{"text": "hi"}' and not first.is_error
    assert second.is_error and "tool broke" in second.text  # a failing tool is reported, the session goes on
    actions = [a for a, _ in log]
    assert actions == ["ai.session", "ai.request", "ai.tool_call", "ai.tool_call"]
    assert log[0][1] == {"provider": "scripted", "model": "test-model", "tools": ["echo"]}
    assert [e.kind for e in events] == ["text", "tool", "result", "tool", "result", "text"]


async def test_loop_rejects_unknown_tools_bad_arguments_and_stops_at_the_step_limit():
    prov = ScriptedProvider([Turn("", [ToolCall("a", "rm_rf", {}), ToolCall("b", "echo", {}, "not JSON")], "tools")]
                            + [Turn("", [_call("again")], "tools")] * 3)
    box = EchoBox()
    out = await Agent(prov, box, max_steps=3).ask("go")
    unknown, bad = prov.conv.results[0]
    assert unknown.is_error and "Unknown tool rm_rf" in unknown.text
    assert bad.is_error and "not JSON" in bad.text
    assert len(box.calls) == 2 and "Stopped after 3 steps" in out


async def test_loop_reports_a_refusal_and_a_cut_off_reply():
    out = await Agent(ScriptedProvider([Turn("", [], "refusal", "cyber")]), EchoBox()).ask("x")
    assert "declined this request: cyber" in out
    out = await Agent(ScriptedProvider([Turn("partial", [], "length", "hit max_tokens")]), EchoBox()).ask("x")
    assert out.startswith("partial") and "cut off" in out


async def test_gate_decides_and_can_replace_the_arguments():
    class OnlyHello:
        async def review(self, call: ToolCall) -> Decision:
            if call.args["text"] == "hello":
                return Decision(True, {"text": "hello", "approved_by": "assessor"})
            return Decision(False, reason="The assessor declined.")

    prov = ScriptedProvider([Turn("", [_call("hello"), _call("other", cid="c2")], "tools"), Turn("ok", [], "end")])
    box, log = EchoBox(), []
    await Agent(prov, box, gate=OnlyHello(), record=lambda a, **d: log.append((a, d))).ask("go")
    assert box.calls == [("echo", {"text": "hello", "approved_by": "assessor"})]  # the declined call never ran
    declined = prov.conv.results[0][1]
    assert declined.is_error and declined.text == "The assessor declined."
    assert ("ai.tool_declined", {"tool": "echo", "args": {"text": "other"}, "reason": "The assessor declined."}) in log


# ---- OpenAI-compatible adapter --------------------------------------------------------------
async def test_openai_compatible_adapter_round_trip():
    seen: list[dict[str, Any]] = []
    replies = [
        {"choices": [{"finish_reason": "tool_calls", "message": {"role": "assistant", "content": None, "tool_calls": [
            {"id": "call_1", "type": "function", "function": {"name": "echo", "arguments": '{"text": "hi"}'}},
            {"id": "call_2", "type": "function", "function": {"name": "echo", "arguments": "{broken"}}]}}],
         "usage": {"prompt_tokens": 10, "completion_tokens": 5}},
        {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "All done."}}]},
    ]

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append({"url": str(req.url), "auth": req.headers.get("authorization"), "body": json.loads(req.content)})
        return httpx.Response(200, json=replies[len(seen) - 1])

    p = OpenAICompatProvider("local-model", base_url="http://127.0.0.1:11434/v1/", api_key="k",
                             transport=httpx.MockTransport(handler))
    conv = p.start("SYSTEM", [SPEC])
    conv.add_user("say hi")
    turn = await conv.step()
    assert turn.stop == "tools" and turn.usage == {"input": 10, "output": 5}
    assert turn.calls[0] == ToolCall("call_1", "echo", {"text": "hi"})
    assert turn.calls[1].bad_args == "arguments were not valid JSON"
    conv.add_results([ToolResult(turn.calls[0], "hi"), ToolResult(turn.calls[1], "bad call", True)])
    assert (await conv.step()) == Turn("All done.", [], "end", "", {"input": 0, "output": 0})

    first, second = seen[0]["body"], seen[1]["body"]
    assert seen[0]["url"] == "http://127.0.0.1:11434/v1/chat/completions" and seen[0]["auth"] == "Bearer k"
    assert first["model"] == "local-model" and first["messages"][0] == {"role": "system", "content": "SYSTEM"}
    assert first["tools"] == [{"type": "function", "function": {"name": "echo", "description": SPEC.description,
                                                              "parameters": SPEC.schema}}]
    assert [m["role"] for m in second["messages"]] == ["system", "user", "assistant", "tool", "tool"]
    assert second["messages"][3] == {"role": "tool", "tool_call_id": "call_1", "content": "hi"}
    assert second["messages"][4]["content"] == "ERROR: bad call"


async def test_openai_compatible_adapter_names_the_failure():
    def conv_for(status: int, text: str = "{}"):  # noqa: ANN202
        p = OpenAICompatProvider("m", base_url="http://x/v1",
                                 transport=httpx.MockTransport(lambda r: httpx.Response(status, text=text)))
        c = p.start("s", [])
        c.add_user("q")
        return c

    for status, word in ((401, "credentials"), (404, "ollama pull m"), (500, "error 500")):
        with pytest.raises(ProviderError, match=word):
            await conv_for(status).step()
    with pytest.raises(ProviderError, match="not a chat completion"):
        await conv_for(200, '{"unexpected": true}').step()
    with pytest.raises(ProviderError, match="unknown provider"):
        make_provider("nope", "m")


# ---- Anthropic adapter (the SDK client is replaced, so no network and no key) ---------------
class FakeMessages:
    def __init__(self, replies: list[Any]) -> None:
        self.replies, self.requests = list(replies), []

    async def create(self, **kw: Any) -> Any:
        self.requests.append(kw)
        return self.replies.pop(0)


def _msg(content: list[Any], stop: str, **extra: Any) -> SimpleNamespace:
    return SimpleNamespace(content=content, stop_reason=stop,
                           usage=SimpleNamespace(input_tokens=7, output_tokens=3, cache_read_input_tokens=2), **extra)


async def test_anthropic_adapter_builds_the_request_and_keeps_the_whole_reply():
    thinking = SimpleNamespace(type="thinking", thinking="", signature="sig")
    use = SimpleNamespace(type="tool_use", id="toolu_1", name="echo", input={"text": "hi"})
    beta = FakeMessages([_msg([thinking, SimpleNamespace(type="text", text="Looking."), use], "tool_use"),
                         _msg([SimpleNamespace(type="text", text="Done.")], "end_turn")])
    plain = FakeMessages([_msg([], "refusal", stop_details=SimpleNamespace(category="cyber", explanation="no"))])
    client = SimpleNamespace(messages=plain, beta=SimpleNamespace(messages=beta))

    p = AnthropicProvider("claude-opus-5-5", effort="high", client=client)
    conv = p.start("SYSTEM", [SPEC])
    conv.add_user("say hi")
    turn = await conv.step()
    assert turn.text == "Looking." and turn.calls == [ToolCall("toolu_1", "echo", {"text": "hi"})]
    assert turn.usage == {"input": 7, "output": 3, "cached": 2}
    conv.add_results([ToolResult(turn.calls[0], "hi")])
    assert (await conv.step()).text == "Done."

    req = beta.requests[1]
    assert req["model"] == "claude-opus-5-5" and req["system"] == "SYSTEM"
    assert req["output_config"] == {"effort": "high"} and req["fallbacks"] == "default"
    assert req["betas"] == ["server-side-fallback-2026-07-01"]
    assert "thinking" not in req and "temperature" not in req and "tool_choice" not in req
    assert req["tools"] == [{"name": "echo", "description": SPEC.description, "input_schema": SPEC.schema}]
    roles = [m["role"] for m in req["messages"]][:3]  # the list is live: the second reply was appended since
    assert roles == ["user", "assistant", "user"]
    assert req["messages"][1]["content"][0] is thinking  # the reply goes back unchanged, reasoning blocks included
    assert req["messages"][2]["content"] == [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "hi",
                                              "is_error": False}]

    # fallback switched off: the plain endpoint, and a refusal is reported with its category
    conv = AnthropicProvider("claude-opus-5-5", refusal_fallback=False, client=client).start("S", [])
    conv.add_user("x")
    turn = await conv.step()
    assert turn.stop == "refusal" and turn.detail == "cyber / no"
    assert "fallbacks" not in plain.requests[0] and "betas" not in plain.requests[0]


# ---- settings -------------------------------------------------------------------------------
def test_the_model_is_a_setting(tmp_path, monkeypatch):
    monkeypatch.setenv("RH_HOME", str(tmp_path))
    for var in ("RH_AI_PROVIDER", "RH_AI_MODEL", "RH_AI_BASE_URL"):
        monkeypatch.delenv(var, raising=False)
    s = Settings.load()
    assert (s.ai.provider, s.ai.model) == ("local", None)  # out of the box: a model on this machine
    local = make_provider(s.ai.provider, s.ai.model)
    assert (local.name, local.model, local.base_url) == ("local", "llama3.1:8b", "http://127.0.0.1:11434/v1")
    assert "Authorization" not in local.http.headers  # no key, no hosted service
    assert make_provider("anthropic", None, api_key="k").model == "claude-opus-5-5"  # optional, never required
    with pytest.raises(ProviderError, match="name a model"):
        make_provider("openai", None, base_url="http://x/v1")
    with pytest.raises(ProviderError, match="needs the endpoint"):
        make_provider("openai", "m")
    (tmp_path / "config.yaml").write_text("ai:\n  provider: openai\n  model: llama3.3\n"
                                          "  base_url: http://127.0.0.1:11434/v1\n")
    s = Settings.load()
    assert (s.ai.provider, s.ai.model, s.ai.base_url) == ("openai", "llama3.3", "http://127.0.0.1:11434/v1")
    monkeypatch.setenv("RH_AI_MODEL", "other-model")
    assert Settings.load().ai.model == "other-model"


# ---- the assistant on the real tool set -----------------------------------------------------
@pytest.fixture
def assistant(tmp_path, monkeypatch):  # noqa: ANN001, ANN201
    monkeypatch.setenv("RH_HOME", str(tmp_path))
    monkeypatch.setenv("RH_EGRESS", "off")
    monkeypatch.setenv("RH_SECRET_LLM_API_KEY", "model-key")
    monkeypatch.setenv("RH_SECRET_SHODAN_API_KEY", "module-key")
    import reconharness.interfaces.mcp_server as m
    from reconharness.interfaces.bootstrap import build_app

    app = build_app(interface="assistant")

    async def idle(scan_id, exclude=None):  # noqa: ANN001, ANN202 - decisions are under test, not scans
        return None

    monkeypatch.setattr(app.engine, "run_scan", idle)
    yield app
    m._tasks.clear()
    m._app = None


def test_the_model_key_never_reaches_scan_modules(assistant):  # noqa: ANN001
    assert assistant.llm_api_key == "model-key"
    assert "llm_api_key" not in assistant.engine.secrets and assistant.engine.secrets["shodan_api_key"] == "module-key"


async def test_toolbox_is_the_mcp_tool_set_minus_the_assessors_flags(assistant):  # noqa: ANN001
    import reconharness.interfaces.mcp_server as m
    from reconharness.interfaces.assistant import McpToolbox

    m._app = assistant
    specs = {t.name: t for t in await McpToolbox().specs()}
    assert set(specs) == {t.name for t in await m.mcp.list_tools()}
    assert {"recon_start", "recon_wait", "list_scans", "graph_query", "get_findings", "get_evidence",
            "report_generate"} <= set(specs)
    start = specs["recon_start"]
    assert {"target", "playbook", "extra_scope", "scope_cidrs", "exclude", "name",
            "description"} == set(start.schema["properties"])
    assert "user_confirmed_authorized" not in start.description and "active_scan" not in start.description
    assert "approve each scan" in start.description

    text, is_error = await McpToolbox().call("list_playbooks", {})
    assert not is_error and "active-domain" in text
    text, is_error = await McpToolbox().call("recon_status", {"scan_id": "nope"})
    assert is_error and "unknown scan" in text
    text, is_error = await McpToolbox().call("recon_status", {})  # arguments that fail validation
    assert is_error and "scan_id" in text


async def _start(app, playbook: str, answer: bool | None, *, approve_all: bool = False,  # noqa: ANN001
                 smuggled: dict[str, Any] | None = None) -> tuple[ToolResult, list[str]]:
    from reconharness.interfaces.assistant import build_agent

    args = {"target": "example.com", "playbook": playbook, **(smuggled or {})}
    prov = ScriptedProvider([Turn("", [ToolCall("c1", "recon_start", args)], "tools"), Turn("ok", [], "end")])
    asked: list[str] = []

    async def ask(question: str) -> bool:
        asked.append(question)
        return bool(answer)

    await build_agent(app, prov, ask=None if answer is None else ask, approve_all=approve_all).ask("scan it")
    return prov.conv.results[0][0], asked


async def test_the_assessor_decides_every_scan_the_model_asks_for(assistant):  # noqa: ANN001
    # approved: an active scan starts, with the flags set from the assessor's answer
    res, asked = await _start(assistant, "active-domain", True)
    out = json.loads(res.text)
    assert not res.is_error and out["max_mode"] == "active" and out["status"] == "running"
    assert "example.com" in asked[0] and "ACTIVE" in asked[0] and "authorised" in asked[0]
    entries = assistant.audit.entries()
    decision = next(e for e in entries if e.action == "ai.scan_decision")
    assert decision.detail == {"target": "example.com", "playbook": "active-domain", "max_mode": "active",
                               "decision": "approved", "how": "asked"}
    assert decision.interface == "assistant"
    created = next(e for e in entries if e.action == "scan.created")
    assert created.detail["active_opt_in"] is True and created.detail["attested_authorized"] is True

    # declined: nothing starts, even when the model tries to set the flags itself
    before = len(assistant.store.list_scans())
    res, asked = await _start(assistant, "active-domain", False,
                              smuggled={"user_confirmed_authorized": True, "active_scan": True})
    assert res.is_error and "declined" in res.text and len(asked) == 1
    assert len(assistant.store.list_scans()) == before
    assert assistant.audit.entries()[-1].action == "ai.tool_declined"

    # nobody to ask (no terminal): the scan waits for a person
    res, _ = await _start(assistant, "passive-domain", None)
    assert res.is_error and len(assistant.store.list_scans()) == before

    # --yes: the assessor approved in advance, and the log says so
    res, asked = await _start(assistant, "standard-domain", None, approve_all=True)
    assert not res.is_error and asked == [] and json.loads(res.text)["max_mode"] == "light"
    assert [e for e in assistant.audit.entries() if e.action == "ai.scan_decision"][-1].detail["how"] \
        == "pre-approved (--yes)"


def test_cli_has_the_assistant_commands():
    from typer.testing import CliRunner

    from reconharness.interfaces.cli import app

    out = CliRunner().invoke(app, ["ask", "--help"]).output
    assert "--provider" in out and "--model" in out and "--yes" in out
    assert CliRunner().invoke(app, ["chat", "--help"]).exit_code == 0


# ---- the assistant in the web UI ------------------------------------------------------------
PASSWORD = "correct horse battery"
H = {"X-RH-Request": "1"}


def _web(app, turns: list[Turn], username: str = "tess", role: str = "tester"):  # noqa: ANN001, ANN202
    from fastapi.testclient import TestClient

    from reconharness.core.auth import Role
    from reconharness.interfaces.api import create_api

    api = create_api(app)
    prov = ScriptedProvider(turns)
    api.state.make_provider = lambda choice=None: prov
    app.settings.ai.base_url = "http://127.0.0.1:9/v1"  # no local model endpoint in tests
    if app.store.get_user(username) is None:
        app.auth.create_user(username, PASSWORD, Role(role), by="setup")
    client = TestClient(api, follow_redirects=False)
    client.__enter__()
    assert client.post("/auth/login", json={"username": username, "password": PASSWORD}, headers=H).status_code == 200
    return api, client, prov


def _until(client, test, tries: int = 200) -> dict[str, Any]:  # noqa: ANN001
    import time

    for _ in range(tries):
        view = client.get("/api/assistant").json()
        if test(view):
            return view
        time.sleep(0.02)
    raise AssertionError(f"timed out: {view}")


def test_web_assistant_scan_waits_for_the_signed_in_user(assistant):  # noqa: ANN001
    start = ToolCall("c1", "recon_start", {"target": "example.com", "playbook": "active-domain",
                                           "user_confirmed_authorized": True, "active_scan": True})
    api, client, prov = _web(assistant, [Turn("Requesting an active scan.", [start], "tools"),
                                         Turn("Started.", [], "end"),
                                         Turn("", [ToolCall("c2", "recon_start", {"target": "example.com"})], "tools"),
                                         Turn("Understood, nothing started.", [], "end")])
    try:
        meta = client.get("/api/meta").json()
        assert meta["assistant"] == {"provider": "local", "model": "llama3.1:8b"}
        assert client.get("/api/assistant").json() == {"busy": False, "model": "", "seq": 0, "waiting": [],
                                                       "events": [], "scans": []}
        assert client.post("/api/assistant/message", json={"text": "active scan of example.com"},
                           headers=H).status_code == 202
        view = _until(client, lambda v: v["waiting"])
        ask = next(e for e in view["events"] if e["kind"] == "approval")
        assert "example.com" in ask["text"] and "ACTIVE" in ask["text"]
        assert view["busy"] and not assistant.store.list_scans()  # nothing runs while the question is open
        # busy: a second message waits its turn; an unknown or reused id answers nothing
        assert client.post("/api/assistant/message", json={"text": "x"}, headers=H).status_code == 409
        decide = "/api/assistant/decision"
        assert client.post(decide, json={"id": "nope", "approve": True}, headers=H).status_code == 404
        assert client.post(decide, json={"id": ask["id"], "approve": True}, headers=H).status_code == 200
        view = _until(client, lambda v: not v["busy"])
        kinds = [e["kind"] for e in view["events"]]
        assert kinds == ["user", "text", "approval", "decision", "tool", "result", "text"]
        tool = next(e for e in view["events"] if e["kind"] == "tool")
        assert tool["args"] == {"target": "example.com", "playbook": "active-domain"}  # flags are not the model's
        assert view["model"] == "scripted / test-model"

        scan = assistant.store.list_scans()[0]
        # the page gets the live state of the scan this conversation started, without asking the model
        (row,) = view["scans"]
        assert (row["id"], row["target"], row["mode"], row["created_by"]) == (scan.id, "example.com", "active", "tess")
        assert {"status", "running", "counts", "findings", "created", "finished"} <= set(row)
        assert scan.created_by == "tess" and scan.max_mode.value == "active"  # the person, not the OS account
        assert scan.id in api.state.tasks  # tracked with scans started from the form
        entries = assistant.audit.entries()
        for action in ("ai.session", "ai.request", "ai.scan_decision", "ai.tool_call", "scan.created"):
            assert next(e for e in entries if e.action == action).actor == "tess", action
        # polling from a point returns only what is new
        assert [e["seq"] for e in client.get(f"/api/assistant?after={view['seq'] - 1}").json()["events"]] \
            == [view["seq"]]

        # declined: no scan, and the model is told
        client.post("/api/assistant/message", json={"text": "another"}, headers=H)
        view = _until(client, lambda v: v["waiting"])
        client.post("/api/assistant/decision", json={"id": view["waiting"][0], "approve": False}, headers=H)
        view = _until(client, lambda v: not v["busy"])
        assert view["events"][-1]["text"] == "Understood, nothing started." and len(assistant.store.list_scans()) == 1
        assert prov.conv.results[-1][0].is_error and "declined" in prov.conv.results[-1][0].text

        # a new conversation clears the page
        assert client.post("/api/assistant/reset", headers=H).status_code == 200
        fresh = client.get("/api/assistant").json()
        assert fresh["events"] == [] and fresh["scans"] == []
    finally:
        client.__exit__(None, None, None)


def test_web_assistant_is_per_user_and_closed_to_viewers(assistant):  # noqa: ANN001
    api, tess, _ = _web(assistant, [Turn("", [ToolCall("c1", "recon_start", {"target": "example.com"})], "tools"),
                                    Turn("ok", [], "end")])
    try:
        from fastapi.testclient import TestClient

        from reconharness.core.auth import Role

        assistant.auth.create_user("omar", PASSWORD, Role.TESTER, by="setup")
        assistant.auth.create_user("vera", PASSWORD, Role.VIEWER, by="setup")
        omar, vera, anon = (TestClient(api, follow_redirects=False) for _ in range(3))
        for c, name in ((omar, "omar"), (vera, "vera")):
            assert c.post("/auth/login", json={"username": name, "password": PASSWORD}, headers=H).status_code == 200

        tess.post("/api/assistant/message", json={"text": "scan"}, headers=H)
        ask_id = _until(tess, lambda v: v["waiting"])["waiting"][0]
        # another tester sees their own empty conversation and cannot answer tess's question
        assert omar.get("/api/assistant").json()["events"] == []
        assert omar.post("/api/assistant/decision", json={"id": ask_id, "approve": True}, headers=H).status_code == 404
        assert not assistant.store.list_scans()
        # viewers and signed-out visitors get nothing; a request without the page's header is refused
        assert vera.get("/api/assistant").status_code == 403
        assert vera.post("/api/assistant/message", json={"text": "scan"}, headers=H).status_code == 403
        assert anon.get("/api/assistant").status_code == 401
        assert tess.post("/api/assistant/message", json={"text": "x"}).status_code == 403
        assert tess.post("/api/assistant/message", json={"text": ""}, headers=H).status_code == 422
        # leaving the conversation declines what was waiting
        assert tess.post("/api/assistant/reset", headers=H).status_code == 200
        assert not assistant.store.list_scans()
    finally:
        tess.__exit__(None, None, None)


def test_web_assistant_reports_a_model_that_cannot_be_reached(assistant):  # noqa: ANN001
    api, client, _ = _web(assistant, [])

    def broken(choice=None):  # noqa: ANN001, ANN202
        raise ProviderError("could not reach the model endpoint")

    api.state.make_provider = broken
    try:
        client.post("/api/assistant/message", json={"text": "hello"}, headers=H)
        view = _until(client, lambda v: not v["busy"] and len(v["events"]) > 1)
        assert view["events"][-1] == {"seq": 2, "kind": "error", "text": "could not reach the model endpoint"}
    finally:
        client.__exit__(None, None, None)


# ---- web search, AI findings and the AI review ------------------------------------------------
DDG_PAGE = """
<div class="result"><a rel="nofollow" class="result__a"
 href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fbackup.sql&amp;rut=x">
<b>Index</b> of /backup</a><a class="result__snippet" href="x">db dump &amp; <b>logs</b></a></div>
<div class="result"><a class="result__a" href="https://duckduckgo.com/y.js?ad=1">Advert</a></div>
<div class="result"><a class="result__a" href="https://dev.example.com/login">Login</a>
<a class="result__snippet" href="x">Sign in</a></div>
"""


async def test_web_search_engines_and_errors():
    from reconharness.harness.search import SearchError, SearchResult, WebSearch, parse_duckduckgo

    rows = parse_duckduckgo(DDG_PAGE, 10)
    assert rows[0] == SearchResult("Index of /backup", "https://example.com/backup.sql", "db dump & logs")
    assert [r.url for r in rows] == ["https://example.com/backup.sql", "https://dev.example.com/login"]  # no adverts

    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if "duckduckgo" in req.url.host:
            return httpx.Response(202, text="<div class=anomaly-modal>")
        if "brave" in req.url.host:
            return httpx.Response(200, json={"web": {"results": [{"title": "<b>T</b>", "url": "https://a/x",
                                                                  "description": "d"}]}})
        if "googleapis" in req.url.host:
            return httpx.Response(200, json={"items": [{"title": "G", "link": "https://g/x", "snippet": "s\nn"}]})
        return httpx.Response(200, json={"results": [{"title": "S", "url": "https://s/x", "content": "c"}]})

    t = httpx.MockTransport(handler)
    with pytest.raises(SearchError, match="rate limiting"):  # a block is reported, never worked around
        await WebSearch("duckduckgo", transport=t).search("site:example.com")
    assert await WebSearch("brave", api_key="k", transport=t).search("q") == [SearchResult("T", "https://a/x", "d")]
    assert seen[-1].headers["x-subscription-token"] == "k"
    assert (await WebSearch("google", api_key="k", google_cx="cx", transport=t).search("q"))[0].snippet == "s n"
    assert seen[-1].url.params["cx"] == "cx" and seen[-1].url.params["q"] == "q"
    assert (await WebSearch("searxng", base_url="http://sx/", transport=t).search("q"))[0].url == "https://s/x"
    for engine, word in (("brave", "search_api_key"), ("google", "google_cx"), ("searxng", "base_url")):
        with pytest.raises(SearchError, match=word):
            await WebSearch(engine, transport=t).search("q")
    with pytest.raises(SearchError, match="unknown search engine"):
        WebSearch("altavista")


def test_secret_shapes_are_cut_but_addresses_and_prose_stay():
    from reconharness.harness.search import redact_secrets

    out = redact_secrets("AWS key AKIAIOSFODNN7EXAMPLE and token ghp_abcdefghijklmnopqrstuvwxyz0123456789 found at "
                         "https://example.com/assets/app.0123456789abcdef0123456789abcdef0123456789.js in production")
    assert "AKIA...[redacted, 20 chars]" in out and "ghp_...[redacted, 40 chars]" in out
    assert "IOSFODNN7EXAMPLE" not in out and "abcdefghijklmnopqrstuvwxyz" not in out
    assert "https://example.com/assets/app.0123456789abcdef0123456789abcdef0123456789.js" in out
    assert out.endswith("in production")


class FakeSearch:
    def __init__(self) -> None:
        self.queries: list[str] = []

    async def search(self, query: str, limit: int = 10):  # noqa: ANN201
        from reconharness.harness.search import SearchResult

        self.queries.append(query)
        return [SearchResult("Index of /backup", "https://example.com/backup/", "db.sql 2024")]


def _seed_scan(app) -> str:  # noqa: ANN001
    from reconharness.sdk import Entity, Finding, Scan, Scope, Severity

    scan = Scan(target="example.com", playbook="passive-domain", scope_domains=["example.com"])
    app.store.create_scan(scan)
    for value in ("dev.example.com", "www.example.com"):
        app.store.upsert_entity(Entity(scan_id=scan.id, type="subdomain", value=value, scope=Scope.IN,
                                       attrs={"title": "Login"}), "subfinder")
    app.store.add_finding(Finding(scan_id=scan.id, rule_id="exposure.open", severity=Severity.LOW, title="Open pages"))
    return scan.id


async def test_tools_for_searching_and_recording_findings(assistant):  # noqa: ANN001
    import reconharness.interfaces.mcp_server as m

    m._app, m._search = assistant, FakeSearch()
    try:
        scan_id = _seed_scan(assistant)
        out = await m.web_search('site:example.com intitle:"index of"', 5)
        assert out["results"] == [{"title": "Index of /backup", "url": "https://example.com/backup/",
                                   "snippet": "db.sql 2024"}] and "note" in out
        logged = assistant.audit.entries()[-1]
        assert logged.action == "web.search" and logged.detail["query"].startswith("site:example.com")

        out = await m.record_finding(
            scan_id, "Database dump listed in a public directory", "High",
            "Search results list db.sql. The key AKIAIOSFODNN7EXAMPLE appears in the snippet.",
            entity_keys=["subdomain:dev.example.com", "subdomain:not-in-this-scan.example.com"],
            sources=["https://example.com/backup/", "javascript:alert(1)"], next_step="Confirm with the owner.")
        assert out["severity"] == "high" and out["entities_linked"] == 1  # unknown assets are not linked
        f = next(x for x in assistant.store.findings(scan_id) if x.rule_id == "ai.review")
        assert f.entity_keys == ["subdomain:dev.example.com"]
        assert "AKIA...[redacted" in f.description and "IOSFODNN7EXAMPLE" not in f.description
        assert "Sources: https://example.com/backup/" in f.description and "javascript:" not in f.description
        assert "Suggested next step: Confirm with the owner." in f.description and "AI-assessed" in f.description
        assert "already exists" in (await m.record_finding(scan_id, "Database dump listed in a public directory",
                                                           "high", "again"))["error"]
        assert "unknown severity" in (await m.record_finding(scan_id, "t", "urgent", "d"))["error"]
        assert (await m.record_finding("scan_nope", "t", "low", "d"))["error"] == "unknown scan"

        assistant.settings.search.enabled = False
        assert "switched off" in (await m.web_search("q"))["error"]
    finally:
        m._search = None


async def test_ai_review_reads_the_scan_records_findings_and_cannot_start_scans(assistant):  # noqa: ANN001
    import reconharness.interfaces.mcp_server as m
    from reconharness.interfaces.review import digest, run_review

    m._app, m._search = assistant, FakeSearch()
    try:
        scan_id = _seed_scan(assistant)
        text = digest(assistant, scan_id)
        assert "target example.com" in text and "[low] Open pages" in text
        assert "subdomain: 2 (2 in scope)" in text and "dev.example.com" in text

        prov = ScriptedProvider([
            Turn("Reading.", [ToolCall("a", "graph_query", {"scan_id": scan_id, "entity_type": "subdomain"}),
                              ToolCall("b", "web_search", {"query": "site:example.com filetype:sql"}),
                              ToolCall("c", "recon_start", {"target": "example.com", "playbook": "active-domain"})],
                 "tools"),
            Turn("", [ToolCall("d", "record_finding", {
                "scan_id": scan_id, "title": "Backup directory indexed by search engines", "severity": "medium",
                "description": "A directory listing with db.sql is indexed.",
                "entity_keys": ["subdomain:www.example.com"], "sources": ["https://example.com/backup/"],
                "next_step": "Run a standard scan to confirm the listing is live."})], "tools"),
            Turn("Reviewed 2 subdomains. Recorded 1 finding.\nNext steps:\n1. Standard scan of example.com.", [],
                 "end")])
        res = await run_review(assistant, scan_id, prov, actor="tess")

        offered = {t.name for t in prov.tools}
        assert {"graph_query", "get_findings", "get_evidence", "web_search", "record_finding"} <= offered
        assert not offered & {"recon_start", "recon_cancel", "list_scans"}  # a review adds findings, never traffic
        assert "Review scan" in prov.conv.users[0] and "dev.example.com" in prov.conv.users[0]
        blocked = prov.conv.results[0][2]
        assert blocked.is_error and "Unknown tool recon_start" in blocked.text
        assert len(assistant.store.list_scans()) == 1 and m._search.queries == ["site:example.com filetype:sql"]

        assert res.recorded == ["Backup directory indexed by search engines"] and res.searches == 1 and res.steps == 3
        by_rule = {f.rule_id: f for f in assistant.store.findings(scan_id)}
        assert by_rule["ai.review"].severity.value == "medium"
        summary = by_rule["ai.review.summary"]
        assert summary.title == "AI review 1: summary and next steps (scripted / test-model)"
        assert "Next steps:" in summary.description and summary.id == res.summary_finding
        ev = assistant.store.get_evidence(summary.evidence_ids[0])
        assert assistant.evidence.verify(ev) == "ok"
        assert b"record_finding" in assistant.evidence.read(ev) and b"web_search" in assistant.evidence.read(ev)
        actions = {e.action: e for e in assistant.audit.entries(scan_id)}
        assert actions["ai.review.started"].actor == "tess" and actions["ai.review.finished"].detail["searches"] == 1
        assert actions["finding.recorded"].actor == "tess"
        md = (await assistant.engine.report(scan_id, "md")).decode()
        assert "Backup directory indexed by search engines" in md  # the report carries it

        # without search: the tool is not offered at all
        prov2 = ScriptedProvider([Turn("Nothing more.", [], "end"), Turn("Still nothing.", [], "end")])
        await run_review(assistant, scan_id, prov2, search=False)
        assert "web_search" not in {t.name for t in prov2.tools} and "not available" in prov2.conv.users[0]
        assert sum(f.rule_id == "ai.review.summary" for f in assistant.store.findings(scan_id)) == 2
    finally:
        m._search = None


def test_web_model_picker_and_ai_review(assistant):  # noqa: ANN001
    import asyncio

    from reconharness.interfaces import assistant as assistant_mod

    scan_id = _seed_scan(assistant)
    review = [Turn("", [ToolCall("d", "record_finding", {"scan_id": scan_id, "title": "Two login pages", "severity":
                                                           "low", "description": "Both subdomains show a login."})],
                   "tools"), Turn("Recorded 1 finding. Next steps: check both logins.", [], "end")]
    api, client, _ = _web(assistant, review)

    async def models(app, transport=None):  # noqa: ANN001, ANN202 - stands in for the local endpoint's model list
        return [{"provider": "local", "model": "qwen3:8b", "tools": True},
                {"provider": "local", "model": "tinyllama:latest", "tools": False}]

    assistant_mod_list, api_mod = assistant_mod.list_models, __import__("reconharness.interfaces.api", fromlist=["x"])
    api_mod.list_models = models
    try:
        got = client.get("/api/assistant/models").json()
        assert got["current"] == {"provider": "local", "model": "llama3.1:8b"} and len(got["options"]) == 2
        assert got["search"] == {"enabled": True, "engine": "duckduckgo"}
        pick = "/api/assistant/model"
        # only a listed model can be chosen: a page cannot point the assistant somewhere else
        assert client.post(pick, json={"provider": "openai", "model": "evil"}, headers=H).status_code == 400
        assert client.post(pick, json={"provider": "local", "model": "qwen3:8b"}, headers=H).status_code == 200
        assert client.get("/api/assistant/models").json()["current"] == {"provider": "local", "model": "qwen3:8b"}
        assert json.loads((assistant.settings.home / "assistant_models.json").read_text()) == \
            {"tess": ["local", "qwen3:8b"]}
        assert assistant.audit.entries()[-1].action == "ai.model_selected"

        assert client.get(f"/api/scans/{scan_id}").json()["review"] is None
        started = client.post(f"/api/scans/{scan_id}/ai-review", json={"search": False}, headers=H)
        assert started.status_code == 202 and started.json()["state"] == "running"
        for _ in range(200):
            state = client.get(f"/api/scans/{scan_id}").json()["review"]
            if state["state"] != "running":
                break
            asyncio.run(asyncio.sleep(0.02))
        assert state["state"] == "done" and state["recorded"] == ["Two login pages"] and state["by"] == "tess"
        assert state["model"] == "scripted / test-model" and "Next steps" in state["summary"]
        assert state["log"] and state["log"][0].startswith("record_finding(")
        rules = [f["rule_id"] for f in client.get(f"/api/scans/{scan_id}/findings").json()["findings"]]
        assert "ai.review" in rules and "ai.review.summary" in rules
        assert client.post("/api/scans/scan_000000000000/ai-review", json={}, headers=H).status_code == 404
    finally:
        api_mod.list_models = assistant_mod_list
        client.__exit__(None, None, None)


async def test_model_list_comes_from_the_local_endpoint(assistant):  # noqa: ANN001
    from reconharness.interfaces.assistant import list_models

    def ollama(req: httpx.Request) -> httpx.Response:
        assert str(req.url) == "http://127.0.0.1:11434/api/tags"
        return httpx.Response(200, json={"models": [
            {"name": "qwen3:8b", "capabilities": ["completion", "tools"]},
            {"name": "tinyllama:latest", "capabilities": ["completion"]},
            {"name": "nomic-embed-text:latest", "capabilities": ["embedding"]}]})

    opts = await list_models(assistant, httpx.MockTransport(ollama))
    assert opts == [{"provider": "local", "model": "llama3.1:8b", "tools": None},
                    {"provider": "local", "model": "qwen3:8b", "tools": True},
                    {"provider": "local", "model": "tinyllama:latest", "tools": False}]  # embedding models left out
    down = await list_models(assistant, httpx.MockTransport(lambda r: httpx.Response(500)))
    assert down == [{"provider": "local", "model": "llama3.1:8b", "tools": None}]
