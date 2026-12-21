"""Model providers. Each one turns the same four things (system prompt, tools, user text, tool results)
into its own API's request and hands back the same `Turn`.

Adding a model family means adding one class here. Nothing outside this file knows which API is in use.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

import httpx


class ProviderError(RuntimeError):
    """The model API could not be used: no credentials, wrong model name, network failure."""


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    schema: dict[str, Any]  # JSON Schema of the arguments


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    args: dict[str, Any]
    bad_args: str | None = None  # set when the model sent arguments that are not a JSON object


@dataclass(frozen=True)
class ToolResult:
    call: ToolCall
    text: str
    is_error: bool = False


@dataclass
class Turn:
    text: str
    calls: list[ToolCall] = field(default_factory=list)
    stop: Literal["end", "tools", "length", "refusal"] = "end"
    detail: str = ""  # why, for length and refusal
    usage: dict[str, int] = field(default_factory=dict)


class Conversation(Protocol):
    """One conversation with one model. It keeps the history in the API's own format."""

    def add_user(self, text: str) -> None: ...
    def add_results(self, results: list[ToolResult]) -> None: ...
    async def step(self) -> Turn: ...


class Provider(Protocol):
    name: str
    model: str

    def start(self, system: str, tools: list[ToolSpec]) -> Conversation: ...


# ---- Anthropic (Claude), through the official SDK -------------------------------------------
class AnthropicProvider:
    name = "anthropic"

    def __init__(self, model: str = "claude-opus-5-5", *, api_key: str | None = None, effort: str = "high",
                 max_tokens: int = 16000, refusal_fallback: bool = True, timeout: float = 600.0,
                 client: Any = None) -> None:
        self.model, self.effort, self.max_tokens, self.refusal_fallback = model, effort, max_tokens, refusal_fallback
        if client is None:
            try:
                import anthropic  # type: ignore[import-not-found,unused-ignore]
            except ImportError as exc:
                raise ProviderError("the Anthropic SDK is not installed: pip install 'reconharness[anthropic]'") \
                    from exc
            # no key given: the SDK finds ANTHROPIC_API_KEY or an `ant auth login` profile itself
            client = anthropic.AsyncAnthropic(api_key=api_key, timeout=timeout) if api_key \
                else anthropic.AsyncAnthropic(timeout=timeout)
        self.client = client

    def start(self, system: str, tools: list[ToolSpec]) -> Conversation:
        return _AnthropicConversation(self, system, tools)


class _AnthropicConversation:
    def __init__(self, p: AnthropicProvider, system: str, tools: list[ToolSpec]) -> None:
        self.p = p
        self.system = system
        self.tools = [{"name": t.name, "description": t.description, "input_schema": t.schema} for t in tools]
        self.messages: list[dict[str, Any]] = []

    def add_user(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})

    def add_results(self, results: list[ToolResult]) -> None:
        # every result of one model turn goes back in a single user message
        self.messages.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": r.call.id, "content": r.text, "is_error": r.is_error}
            for r in results]})

    async def step(self) -> Turn:
        import anthropic  # type: ignore[import-not-found,unused-ignore]

        req: dict[str, Any] = {
            "model": self.p.model, "max_tokens": self.p.max_tokens, "system": self.system, "tools": self.tools,
            "messages": self.messages, "output_config": {"effort": self.p.effort},
            "cache_control": {"type": "ephemeral"},  # the tool list and the history so far are reused each step
        }
        try:
            if self.p.refusal_fallback:
                # a request the model declines is re-run by the API on a fallback model inside the same call
                msg = await self.p.client.beta.messages.create(
                    betas=["server-side-fallback-2026-07-01"], fallbacks="default", **req)
            else:
                msg = await self.p.client.messages.create(**req)
        except anthropic.AuthenticationError as exc:
            raise ProviderError("the Anthropic API rejected the credentials: run `ant auth login`, or set "
                                "ANTHROPIC_API_KEY or the llm_api_key secret") from exc
        except anthropic.NotFoundError as exc:
            raise ProviderError(f"the Anthropic API does not know the model {self.p.model!r}") from exc
        except anthropic.RateLimitError as exc:
            raise ProviderError("the Anthropic API is rate limiting this account; try again shortly") from exc
        except anthropic.APIStatusError as exc:
            raise ProviderError(f"Anthropic API error {exc.status_code}: {exc.message}") from exc
        except anthropic.APIConnectionError as exc:
            raise ProviderError(f"could not reach the Anthropic API: {exc}") from exc
        except TypeError as exc:  # no credentials at all surfaces here in the SDK
            raise ProviderError(f"the Anthropic client could not send the request: {exc}") from exc

        # the whole content goes back unchanged: it carries the tool calls and the model's own reasoning blocks
        self.messages.append({"role": "assistant", "content": msg.content})
        text = "".join(b.text for b in msg.content if b.type == "text")
        calls = [ToolCall(b.id, b.name, b.input if isinstance(b.input, dict) else {},
                          None if isinstance(b.input, dict) else "arguments were not a JSON object")
                 for b in msg.content if b.type == "tool_use"]
        usage = {"input": getattr(msg.usage, "input_tokens", 0) or 0,
                 "output": getattr(msg.usage, "output_tokens", 0) or 0,
                 "cached": getattr(msg.usage, "cache_read_input_tokens", 0) or 0}
        if msg.stop_reason == "refusal":
            d = getattr(msg, "stop_details", None)
            why = " / ".join(x for x in (getattr(d, "category", None), getattr(d, "explanation", None)) if x)
            return Turn(text, [], "refusal", why or "the model declined the request", usage)
        if msg.stop_reason == "max_tokens":
            return Turn(text, [], "length", "the reply hit max_tokens before it finished", usage)
        return Turn(text, calls, "tools" if calls else "end", "", usage)


# ---- Any OpenAI-compatible chat-completions endpoint ----------------------------------------
class OpenAICompatProvider:
    """OpenAI, Azure OpenAI, Ollama, LM Studio, vLLM, Groq, Mistral, OpenRouter: one wire format."""

    name: str = "openai"

    def __init__(self, model: str, *, base_url: str | None = None, api_key: str | None = None,
                 max_tokens: int = 16000, timeout: float = 600.0,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.model, self.max_tokens = model, max_tokens
        self.base_url = (base_url or "https://api.openai.com/v1").rstrip("/")
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self.http = httpx.AsyncClient(headers=headers, timeout=timeout, transport=transport)

    def start(self, system: str, tools: list[ToolSpec]) -> Conversation:
        return _OpenAIConversation(self, system, tools)


class _OpenAIConversation:
    def __init__(self, p: OpenAICompatProvider, system: str, tools: list[ToolSpec]) -> None:
        self.p = p
        self.tools = [{"type": "function", "function": {"name": t.name, "description": t.description,
                                                        "parameters": t.schema}} for t in tools]
        self.messages: list[dict[str, Any]] = [{"role": "system", "content": system}]

    def add_user(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})

    def add_results(self, results: list[ToolResult]) -> None:
        for r in results:
            self.messages.append({"role": "tool", "tool_call_id": r.call.id,
                                  "content": ("ERROR: " + r.text) if r.is_error else r.text})

    async def step(self) -> Turn:
        body: dict[str, Any] = {"model": self.p.model, "messages": self.messages, "tools": self.tools,
                                "max_completion_tokens": self.p.max_tokens}
        url = f"{self.p.base_url}/chat/completions"
        try:
            resp = await self.p.http.post(url, json=body)
            if resp.status_code == 400 and "max_completion_tokens" in resp.text:  # older servers use the old name
                body["max_tokens"] = body.pop("max_completion_tokens")
                resp = await self.p.http.post(url, json=body)
        except httpx.HTTPError as exc:
            raise ProviderError(f"could not reach the model endpoint {self.p.base_url}: {exc or type(exc).__name__}. "
                                "For a local model, check that Ollama or LM Studio is running") from exc
        if resp.status_code in (401, 403):
            raise ProviderError(f"{self.p.base_url} rejected the credentials: set the llm_api_key secret")
        if resp.status_code == 404:
            raise ProviderError(f"{self.p.base_url} does not know the model {self.p.model!r} (or the URL is wrong). "
                                f"For a local Ollama: ollama pull {self.p.model}")
        if resp.status_code == 400 and "does not support tools" in resp.text:
            raise ProviderError(f"the model {self.p.model!r} cannot call tools; pick one that can "
                                "(for example llama3.1, qwen3, mistral-small, gpt-oss)")
        if resp.status_code >= 400:
            raise ProviderError(f"model endpoint error {resp.status_code}: {resp.text[:300]}")
        try:
            data = resp.json()
            choice = data["choices"][0]
            m = choice["message"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ProviderError(f"{self.p.base_url} sent a reply that is not a chat completion") from exc

        raw_calls = m.get("tool_calls") or []
        keep: dict[str, Any] = {"role": "assistant", "content": m.get("content")}
        if raw_calls:
            keep["tool_calls"] = raw_calls
        self.messages.append(keep)
        calls = []
        for i, c in enumerate(raw_calls):
            fn = c.get("function") or {}
            args, bad = _json_args(fn.get("arguments"))
            calls.append(ToolCall(c.get("id") or f"call_{i}", fn.get("name") or "", args, bad))
        u = data.get("usage") or {}
        usage = {"input": u.get("prompt_tokens", 0) or 0, "output": u.get("completion_tokens", 0) or 0}
        text = m.get("content") or ""
        if m.get("refusal"):
            return Turn(text, [], "refusal", str(m["refusal"]), usage)
        if choice.get("finish_reason") == "length" and not calls:
            return Turn(text, [], "length", "the reply hit the token limit before it finished", usage)
        return Turn(text, calls, "tools" if calls else "end", "", usage)


def _json_args(raw: Any) -> tuple[dict[str, Any], str | None]:
    if isinstance(raw, dict):
        return raw, None
    if raw in (None, ""):
        return {}, None
    try:
        v = json.loads(raw)
    except (TypeError, ValueError):
        return {}, "arguments were not valid JSON"
    return (v, None) if isinstance(v, dict) else ({}, "arguments were not a JSON object")


LOCAL_URL = "http://127.0.0.1:11434/v1"  # Ollama's OpenAI-compatible endpoint
DEFAULT_MODELS = {"local": "llama3.1:8b", "anthropic": "claude-opus-5-5"}  # openai: name one, there are many


def make_provider(provider: str, model: str | None, *, api_key: str | None = None, base_url: str | None = None,
                  effort: str = "high", max_tokens: int = 16000, refusal_fallback: bool = True,
                  timeout: float = 600.0) -> Provider:
    model = model or DEFAULT_MODELS.get(provider)
    if provider not in ("local", "openai", "anthropic"):
        raise ProviderError(f"unknown provider {provider!r}; use local, openai or anthropic")
    if not model:
        raise ProviderError(f"name a model for the {provider} provider: --model <id>")
    if provider == "local":  # runs on this machine: no key, and no scan data leaves it
        p = OpenAICompatProvider(model, base_url=base_url or LOCAL_URL, max_tokens=max_tokens, timeout=timeout)
        p.name = "local"
        return p
    if provider == "anthropic":
        return AnthropicProvider(model, api_key=api_key, effort=effort, max_tokens=max_tokens,
                                 refusal_fallback=refusal_fallback, timeout=timeout)
    if provider == "openai":
        if not base_url:
            raise ProviderError("the openai provider needs the endpoint: --base-url or ai.base_url")
        return OpenAICompatProvider(model, base_url=base_url, api_key=api_key, max_tokens=max_tokens,
                                    timeout=timeout)
    raise AssertionError(provider)
