"""Web search for the model: the tool behind search-engine reconnaissance ("dorking").

A model has no search of its own unless its vendor supplies one, so the harness supplies it. The engine
is a setting, like the model. Queries support the usual operators (site:, inurl:, intitle:, filetype:,
quoted phrases) as far as the chosen engine honours them.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

import httpx


class SearchError(RuntimeError):
    """The search could not be run: engine not configured, blocked, or unreachable."""


@dataclass(frozen=True)
class SearchResult:
    title: str
    url: str
    snippet: str


_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
_TAG = re.compile(r"<[^>]+>")
_DDG_LINK = re.compile(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.S)
_DDG_SNIP = re.compile(r'class="result__snippet"[^>]*>(.*?)</a>', re.S)


def _text(fragment: str) -> str:
    return " ".join(html.unescape(_TAG.sub("", fragment)).split())


def _ddg_target(href: str) -> str:
    """DuckDuckGo wraps each result in a redirect; the real address is in its uddg parameter."""
    href = html.unescape(href)
    if href.startswith("//"):
        href = "https:" + href
    q = parse_qs(urlparse(href).query)
    return unquote(q["uddg"][0]) if "uddg" in q else href


def parse_duckduckgo(page: str, limit: int) -> list[SearchResult]:
    snippets = [_text(s) for s in _DDG_SNIP.findall(page)]
    out: list[SearchResult] = []
    for i, (href, title) in enumerate(_DDG_LINK.findall(page)):
        url = _ddg_target(href)
        if not url.startswith(("http://", "https://")) or "duckduckgo.com/y.js" in url:  # adverts
            continue
        out.append(SearchResult(_text(title), url, snippets[i] if i < len(snippets) else ""))
        if len(out) >= limit:
            break
    return out


class WebSearch:
    """One search engine behind one call. engine: duckduckgo (no key), brave, google (Programmable Search), searxng."""

    ENGINES = ("duckduckgo", "brave", "google", "searxng")

    def __init__(self, engine: str = "duckduckgo", *, api_key: str | None = None, google_cx: str | None = None,
                 base_url: str | None = None, timeout: float = 30.0,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        if engine not in self.ENGINES:
            raise SearchError(f"unknown search engine {engine!r}; use one of {', '.join(self.ENGINES)}")
        self.engine, self.api_key, self.google_cx = engine, api_key, google_cx
        self.base_url = (base_url or "").rstrip("/")
        self.http = httpx.AsyncClient(timeout=timeout, transport=transport, follow_redirects=True,
                                      headers={"User-Agent": _UA})

    async def search(self, query: str, limit: int = 10) -> list[SearchResult]:
        query = " ".join(query.split())[:400]
        if not query:
            raise SearchError("empty query")
        limit = max(1, min(limit, 20))
        try:
            return await getattr(self, f"_{self.engine}")(query, limit)
        except httpx.HTTPError as exc:
            raise SearchError(f"could not reach the {self.engine} search engine: {exc or type(exc).__name__}") from exc

    async def _duckduckgo(self, query: str, limit: int) -> list[SearchResult]:
        r = await self.http.post("https://html.duckduckgo.com/html/", data={"q": query, "kl": "wt-wt"})
        if r.status_code == 202 or "anomaly" in r.text[:4000].lower():
            raise SearchError("DuckDuckGo is rate limiting this address; wait a minute, or configure the brave, "
                              "google or searxng engine (search.engine in config.yaml)")
        if r.status_code >= 400:
            raise SearchError(f"DuckDuckGo answered {r.status_code}")
        return parse_duckduckgo(r.text, limit)

    async def _brave(self, query: str, limit: int) -> list[SearchResult]:
        if not self.api_key:
            raise SearchError("the brave engine needs the search_api_key secret")
        r = await self.http.get("https://api.search.brave.com/res/v1/web/search", params={"q": query, "count": limit},
                                headers={"X-Subscription-Token": self.api_key, "Accept": "application/json"})
        rows = self._json(r).get("web", {}).get("results", [])
        return [SearchResult(_text(x.get("title", "")), x.get("url", ""), _text(x.get("description", "")))
                for x in rows[:limit] if x.get("url")]

    async def _google(self, query: str, limit: int) -> list[SearchResult]:
        if not (self.api_key and self.google_cx):
            raise SearchError("the google engine needs the search_api_key secret and search.google_cx "
                              "(a Programmable Search Engine id)")
        r = await self.http.get("https://www.googleapis.com/customsearch/v1",
                                params={"key": self.api_key, "cx": self.google_cx, "q": query, "num": min(limit, 10)})
        return [SearchResult(x.get("title", ""), x.get("link", ""), " ".join(x.get("snippet", "").split()))
                for x in self._json(r).get("items", [])[:limit] if x.get("link")]

    async def _searxng(self, query: str, limit: int) -> list[SearchResult]:
        if not self.base_url:
            raise SearchError("the searxng engine needs search.base_url (your SearXNG instance)")
        r = await self.http.get(f"{self.base_url}/search", params={"q": query, "format": "json"})
        return [SearchResult(x.get("title", ""), x.get("url", ""), " ".join(x.get("content", "").split()))
                for x in self._json(r).get("results", [])[:limit] if x.get("url")]

    def _json(self, r: httpx.Response) -> dict[str, Any]:
        if r.status_code in (401, 403):
            raise SearchError(f"the {self.engine} engine rejected the key")
        if r.status_code == 429:
            raise SearchError(f"the {self.engine} engine is rate limiting this key")
        if r.status_code >= 400:
            raise SearchError(f"the {self.engine} engine answered {r.status_code}: {r.text[:200]}")
        try:
            data = r.json()
        except ValueError as exc:
            raise SearchError(f"the {self.engine} engine sent a reply that is not JSON") from exc
        return data if isinstance(data, dict) else {}


# Secrets are stored and shown redacted everywhere in reconharness. Text a model writes into a finding gets
# the same treatment: anything shaped like a credential is cut to its first four characters and its length.
_SECRET_SHAPES = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b"
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}\b"
    r"|\bsk-[A-Za-z0-9_-]{20,}\b"
    r"|\bAIza[0-9A-Za-z_-]{35}\b"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"
    r"|(?<![A-Za-z0-9/+_-])(?=[A-Za-z0-9/+_-]*[0-9])(?=[A-Za-z0-9/+_-]*[A-Za-z])[A-Za-z0-9/+_-]{40,}={0,2}(?![A-Za-z0-9/+_-])",
    re.S)
_URLISH = re.compile(r"https?://\S+")


def redact_secrets(text: str) -> str:
    def cut(m: re.Match[str]) -> str:
        v = m.group(0)
        return f"{v[:4]}...[redacted, {len(v)} chars]"

    # addresses stay readable (a long path is not a secret); everything else is checked
    out, last = [], 0
    for m in _URLISH.finditer(text):
        out.append(_SECRET_SHAPES.sub(cut, text[last:m.start()]))
        out.append(m.group(0))
        last = m.end()
    out.append(_SECRET_SHAPES.sub(cut, text[last:]))
    return "".join(out)
