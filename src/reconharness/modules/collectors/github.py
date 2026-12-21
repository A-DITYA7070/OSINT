"""GitHub: the target's public repositories, and other public code that mentions the target.

Passive: every request goes to api.github.com, none to the target.

Ownership is decided strictly. An organisation counts as the target's only when its own profile
names an in-scope domain as its website or email domain. A similar name is not enough: scanning
someone else's repositories and reporting their secrets as the client's would be a serious error.
Repositories that merely mention the target are listed with the matching files and left alone.

Of the target's own repositories, the 40 most recently pushed that are not forks are marked for
secret scanning (ownership "target"). Forks and older ones are listed as "target-unscanned": a fork
is mostly someone else's history, and an unbounded number of clones would eat the scan's job budget.

A token (secret `github_token`, a classic or fine-grained token with no scopes) is optional. Without
one GitHub allows 60 requests an hour and no code search, so only the organisation lookup runs.
"""

from __future__ import annotations

import json
import re
from typing import Any, ClassVar
from urllib.parse import quote, urlsplit

import httpx

from reconharness.sdk import (
    Collector,
    CollectResult,
    Entity,
    EntityRef,
    Health,
    Mode,
    ModuleContext,
    ModuleKind,
    ModuleManifest,
    ParseResult,
    Relation,
)

API = "https://api.github.com"
UA = "reconharness-osint"
MAX_REPOS = 200
MAX_SCANNED = 40  # owned repositories handed on for secret scanning (module_config: github.max_scanned_repos)
MAX_CODE_HITS = 100
MAX_FILES_PER_REPO = 25
_LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")


def _host(value: str | None) -> str:
    """The hostname in a profile's website or email field ('' when there is none)."""
    v = (value or "").strip().lower()
    if not v:
        return ""
    if "@" in v and "://" not in v:
        return v.rsplit("@", 1)[1]
    return urlsplit(v if "://" in v else "https://" + v).hostname or ""


def owns(org: dict[str, Any], domains: list[str]) -> str | None:
    """The in-scope domain this organisation's profile points at, if any."""
    for field in ("blog", "email"):
        host = _host(org.get(field))
        for d in domains:
            if host and (host == d or host.endswith("." + d)):
                return d
    return None


def candidates(domain: str) -> list[str]:
    """Organisation names worth checking for a domain: its registrable label, with and without dashes."""
    label = domain.split(".")[0]
    out = [label, label.replace("-", "")]
    return [c for i, c in enumerate(out) if _LOGIN.match(c) and c not in out[:i]]


class GitHubCollector(Collector):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="github", name="GitHub repositories and code", kind=ModuleKind.COLLECTOR,
        description="The target's public repositories, and public code elsewhere that mentions its domains",
        secrets=["github_token"])
    consumes: ClassVar[set[str]] = {"domain"}
    produces: ClassVar[set[str]] = {"repository", "organization"}
    mode: ClassVar[Mode] = Mode.PASSIVE
    concurrency: ClassVar[int] = 1

    async def _get(self, client: httpx.AsyncClient, path: str, notes: list[str]) -> Any:
        try:
            resp = await client.get(API + path)
        except httpx.HTTPError as exc:
            notes.append(f"{path.split('?')[0]}: {type(exc).__name__}")
            return None
        if resp.status_code == 404:
            return None
        if resp.status_code in (401, 403, 422, 429):
            limited = resp.headers.get("x-ratelimit-remaining") == "0" or resp.status_code == 429
            notes.append(f"{path.split('?')[0]}: " + ("rate limit reached" if limited else f"HTTP {resp.status_code}"))
            return None
        if resp.status_code >= 400:
            notes.append(f"{path.split('?')[0]}: HTTP {resp.status_code}")
            return None
        try:
            return resp.json()
        except ValueError:
            return None

    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult:
        domain = inputs[0].value
        scope = sorted({domain, *ctx.scan.scope_domains})
        token = ctx.secrets.get("github_token")
        headers = {"User-Agent": UA, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        notes: list[str] = []
        record: dict[str, Any] = {"domain": domain, "authenticated": bool(token), "organisations": [],
                                  "repositories": [], "code_mentions": []}
        parsed = ParseResult()
        me = EntityRef(type="domain", value=domain)
        repos: dict[str, Entity] = {}

        async with httpx.AsyncClient(timeout=30, headers=headers, follow_redirects=False) as client:
            # 1. organisations whose own profile names the target's domain
            logins = list(candidates(domain))
            label = quote(domain.split(".")[0])
            found = await self._get(client, f"/search/users?q={label}+type:org&per_page=10", notes)
            for item in (found or {}).get("items", []):
                login = str(item.get("login", ""))
                if _LOGIN.match(login) and login.lower() not in {x.lower() for x in logins}:
                    logins.append(login)
            for login in logins[:12]:
                org = await self._get(client, f"/orgs/{login}", notes)
                if not isinstance(org, dict):
                    continue
                matched = owns(org, scope)
                record["organisations"].append({"login": org.get("login"), "blog": org.get("blog"),
                                                "verified": org.get("is_verified"), "matched_domain": matched})
                if not matched:
                    continue
                name = str(org.get("login"))
                parsed.entities.append(Entity(type="organization", value=f"GitHub: {name}", attrs={
                    "url": org.get("html_url"), "website": org.get("blog"), "public_repos": org.get("public_repos"),
                    "verified": org.get("is_verified"), "matched_domain": matched}))
                for page in (1, 2):
                    listing = await self._get(
                        client, f"/orgs/{name}/repos?type=public&sort=pushed&per_page=100&page={page}", notes)
                    if not isinstance(listing, list) or not listing:
                        break
                    for r in listing:
                        full = str(r.get("full_name", "")).lower()
                        if not full or len(repos) >= MAX_REPOS:
                            continue
                        record["repositories"].append(full)
                        scanned = sum(1 for e in repos.values() if e.attrs.get("ownership") == "target")
                        scan_it = not r.get("fork") and scanned < int(ctx.config.get("max_scanned_repos", MAX_SCANNED))
                        repos[full] = Entity(type="repository", value=f"github.com/{full}", attrs={
                            "ownership": "target" if scan_it else "target-unscanned", "org": name,
                            "url": r.get("html_url"),
                            "description": r.get("description"), "language": r.get("language"),
                            "stars": r.get("stargazers_count"), "fork": r.get("fork"), "archived": r.get("archived"),
                            "pushed_at": r.get("pushed_at"), "size_kb": r.get("size")})
                    if len(listing) < 100:
                        break

            # 2. public code anywhere that mentions an in-scope domain (GitHub requires a token for this)
            if token:
                for d in scope[:5]:
                    hits = await self._get(client, f"/search/code?q=%22{quote(d)}%22&per_page={MAX_CODE_HITS}", notes)
                    for item in (hits or {}).get("items", []):
                        full = str((item.get("repository") or {}).get("full_name", "")).lower()
                        path = str(item.get("path", ""))
                        if not full or not path:
                            continue
                        record["code_mentions"].append({"repository": full, "path": path, "domain": d})
                        ent = repos.get(full)
                        if ent is None:
                            if len(repos) >= MAX_REPOS * 2:
                                continue
                            ent = repos[full] = Entity(type="repository", value=f"github.com/{full}", attrs={
                                "ownership": "mentions", "url": (item.get("repository") or {}).get("html_url"),
                                "description": (item.get("repository") or {}).get("description")})
                        files = ent.attrs.setdefault("files", [])
                        if path not in files and len(files) < MAX_FILES_PER_REPO:
                            files.append(path)
            else:
                notes.append("code search skipped: it needs a github_token secret")

        for ent in repos.values():
            ent.attrs = {k: v for k, v in ent.attrs.items() if v not in (None, "", [])}
            parsed.entities.append(ent)
            parsed.relations.append(Relation(src=me, dst=ent.ref, source=self.id,
                                             type="has_repository" if ent.attrs["ownership"].startswith("target")
                                             else "mentioned_in"))
        for n in notes:
            ctx.log(f"github: {n}")
        record["notes"] = notes
        return CollectResult(raw=json.dumps(record, indent=1).encode(), content_type="application/json", parsed=parsed)

    async def health(self, runner: object = None) -> Health:
        return Health(ok=True, detail="HTTPS to api.github.com (token optional, set secret github_token)")


COLLECTORS = [GitHubCollector()]
