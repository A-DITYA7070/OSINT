"""Web UI and REST API: one FastAPI app, served to the operator's own browser.

Security model, enforced here in code:
  * Listens on 127.0.0.1 unless the operator chooses otherwise.
  * Every /api call needs a signed-in user. Sign-in is username and password; the session is
    a random cookie whose hash is stored in the database (see core/auth.py for the rules).
  * Roles are checked on the server for every call: viewers read, testers also start and cancel
    scans, admins also manage users. Hiding a button in the page is never the control.
  * Sign-in attempts are limited per client address, and accounts lock after repeated failures.
  * State-changing calls also need a custom header and a same-origin Origin, so another web
    page open in the same browser cannot start or cancel a scan.
  * Host header is checked (DNS rebinding), and a strict Content-Security-Policy is sent.
  * Scan results contain text the target controls. The API returns it as JSON data only, and
    the page writes it with textContent, never as HTML. Reports open in a sandboxed context.
  * The policy gate is the engine's: authorisation and the active-scanning switch are checked
    again on the server, whatever the page sends.
The CLI and the MCP server do not sign in: they run as the operating-system user on the
machine that holds the database credentials, and the audit log records them that way.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import time
from collections import defaultdict, deque
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from reconharness import __version__
from reconharness.core.auth import AuthError, Role, User
from reconharness.core.bus import Event
from reconharness.core.dedup import consolidate, merge_entities
from reconharness.core.policy import PolicyDenied
from reconharness.harness.providers import DEFAULT_MODELS
from reconharness.interfaces import mcp_server
from reconharness.interfaces.assistant import WebSession, list_models, provider_from_settings
from reconharness.interfaces.bootstrap import App, build_app
from reconharness.interfaces.review import run_review
from reconharness.sdk import ENTITY_TYPES, InvalidEntity, JobStatus, Mode, ScanStatus, Severity
from reconharness.sdk.entity_types import normalize_cidr, normalize_hostname

WEB_DIR = Path(__file__).parent / "web"
COOKIE = "rh_session"
CSRF_HEADER = "x-rh-request"
LEVELS = {"passive": "passive-domain", "standard": "standard-domain"}
ACTIVE_PLAYBOOK = "active-domain"
_SCAN_ID = re.compile(r"^scan_[0-9a-f]{12}$")
_EVIDENCE_ID = re.compile(r"^ev_[0-9a-f]{12}$")
MAX_EVENTS = 400
_USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
LOGIN_WINDOW, LOGIN_MAX = 60.0, 10  # sign-in attempts per client address per minute

SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
# A report is a self-contained document built from scan data: no scripts, no network, no forms.
REPORT_CSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'"


class ScanRequest(BaseModel):
    target: str = Field(min_length=1, max_length=253)
    name: str = Field(default="", max_length=120)  # the assessor's label for the scan
    description: str = Field(default="", max_length=2000)
    level: Literal["passive", "standard"] = "passive"
    active: bool = False  # the tester's decision, for this one scan, to run active tools
    authorized: bool = False
    extra_scope: list[str] = Field(default_factory=list, max_length=50)
    cidrs: list[str] = Field(default_factory=list, max_length=50)
    exclude: list[str] = Field(default_factory=list, max_length=200)
    ai_review: bool = False  # when the scan finishes, have the model review everything it found
    ai_search: bool = True  # the review may use web search


class ScanLabel(BaseModel):
    name: str = Field(default="", max_length=120)
    description: str = Field(default="", max_length=2000)


class AssistantMessage(BaseModel):
    text: str = Field(min_length=1, max_length=8000)


class ModelChoice(BaseModel):
    provider: str = Field(min_length=1, max_length=32)
    model: str = Field(min_length=1, max_length=200)


class ReviewRequest(BaseModel):
    search: bool = True
    external: bool = False  # the review may run the tools of the configured external MCP servers


class AssistantDecision(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    approve: bool


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class PasswordChange(BaseModel):
    current: str = Field(min_length=1, max_length=256)
    new: str = Field(min_length=1, max_length=256)


class NewUser(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    role: Role = Role.TESTER


class UserChange(BaseModel):
    role: Role | None = None
    disabled: bool | None = None
    password: str | None = Field(default=None, min_length=1, max_length=256)


def current_user(request: Request) -> User:
    user: User | None = getattr(request.state, "user", None)
    if user is None:
        raise HTTPException(401, "Sign in first.")
    return user


def scan_user(user: User = Depends(current_user)) -> User:  # noqa: B008
    if not user.role.can_scan:
        raise HTTPException(403, "Your role can view results but not start or stop scans.")
    return user


def admin_user(user: User = Depends(current_user)) -> User:  # noqa: B008
    if not user.role.can_manage_users:
        raise HTTPException(403, "Only an admin can manage users.")
    return user


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def create_api(app: App | None = None, *, host: str = "127.0.0.1") -> FastAPI:
    core = app or build_app(interface="ui")
    attempts: dict[str, deque[float]] = defaultdict(deque)
    tasks: dict[str, asyncio.Task[Any]] = {}
    events: dict[str, deque[dict[str, Any]]] = defaultdict(lambda: deque(maxlen=MAX_EVENTS))
    counters: dict[str, int] = defaultdict(int)
    health_cache: dict[str, Any] = {"at": 0.0, "rows": []}

    def on_event(ev: Event) -> None:
        counters[ev.scan_id] += 1
        events[ev.scan_id].append({"seq": counters[ev.scan_id], "ts": ev.ts.isoformat(), "type": ev.type,
                                   "payload": ev.payload})

    core.bus.subscribe("*", on_event)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        # stop scans cleanly so their containers are removed and their status is recorded
        for s in list(sessions.values()):
            await s.close()
        for t in review_tasks.values():
            t.cancel()
        await asyncio.gather(*review_tasks.values(), return_exceptions=True)
        for scan_id in list(tasks):
            await core.engine.cancel(scan_id)
        await asyncio.gather(*tasks.values(), return_exceptions=True)

    api = FastAPI(title="reconharness", version=__version__, docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)
    api.state.core = core
    api.state.tasks = tasks
    # The assistant: one conversation per signed-in user. Its tools are the MCP tool set, running on this
    # kernel, and the scans it starts are tracked with the ones started from the New scan form.
    sessions: dict[str, WebSession] = {}
    # Which model each user picked on the Assistant page. Unset: the configured one. Kept across restarts.
    choice_file = core.settings.home / "assistant_models.json"
    try:
        choices: dict[str, list[str]] = json.loads(choice_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        choices = {}

    def make_provider(choice: list[str] | None = None) -> Any:
        return provider_from_settings(core, *(choice or (None, None)))

    api.state.make_provider = make_provider

    def current_choice(user: User) -> dict[str, str]:
        c = choices.get(user.username)
        ai = core.settings.ai
        return {"provider": c[0], "model": c[1]} if c else \
            {"provider": ai.provider, "model": ai.model or DEFAULT_MODELS.get(ai.provider, "")}

    # AI reviews: one at a time per scan
    reviews: dict[str, dict[str, Any]] = {}
    review_tasks: dict[str, asyncio.Task[None]] = {}

    def start_review(scan_id: str, username: str, search: bool, external: bool = False) -> dict[str, Any]:
        state: dict[str, Any] = {"state": "running", "by": username, "model": "", "search": search,
                                 "external": external, "log": [],
                                 "summary": "", "recorded": [], "error": None,
                                 "started": datetime.now(UTC).isoformat(), "finished": None}
        reviews[scan_id] = state

        def on_event(ev: Any) -> None:
            if ev.kind == "tool" and ev.call is not None:
                args = ", ".join(f"{k}={json.dumps(v, default=str)}" for k, v in ev.call.args.items())
                state["log"].append(f"{ev.call.name}({args[:200]})")
                del state["log"][:-40]

        async def go() -> None:
            try:
                provider = api.state.make_provider(choices.get(username))
                state["model"] = f"{provider.name} / {provider.model}"
                res = await run_review(core, scan_id, provider, actor=username, search=search, external=external,
                                       on_event=on_event)
                state.update(state="done", summary=res.summary, recorded=res.recorded)
            except asyncio.CancelledError:
                state.update(state="failed", error="Stopped: the server shut down.")
                raise
            except Exception as exc:  # noqa: BLE001 - the page shows why; the server keeps running
                state.update(state="failed", error=f"{exc}"[:500] or type(exc).__name__)
            finally:
                state["finished"] = datetime.now(UTC).isoformat()

        review_tasks[scan_id] = asyncio.get_running_loop().create_task(go())
        return state

    def reviewing(scan_id: str) -> bool:
        return scan_id in review_tasks and not review_tasks[scan_id].done()
    mcp_server._app = core
    mcp_server._tasks = tasks

    def session_of(user: User) -> WebSession:
        if user.username not in sessions:
            sessions[user.username] = WebSession(core, user.username,
                                                 lambda: api.state.make_provider(choices.get(user.username)))
        return sessions[user.username]
    allowed = ["127.0.0.1", "localhost", "[::1]", "testserver"] if _is_loopback(host) else ["*"]
    api.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed)

    @api.middleware("http")
    async def guard(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        path = request.url.path
        guarded = path.startswith(("/api/", "/auth/"))
        if guarded and request.method not in ("GET", "HEAD"):
            origin = request.headers.get("origin")
            own = f"{request.url.scheme}://{request.headers.get('host', '')}"
            if request.headers.get(CSRF_HEADER) != "1" or (origin is not None and origin != own):
                return JSONResponse({"error": "Request did not come from the reconharness page."}, 403)
        if path.startswith("/api/") or path in ("/", "/auth/logout"):
            request.state.user = core.auth.resolve(request.cookies.get(COOKIE))
            if request.state.user is None and path.startswith("/api/"):
                return JSONResponse({"error": "Sign in to continue."}, 401)
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if guarded:
            response.headers.setdefault("Cache-Control", "no-store")
        elif path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-cache"  # always revalidate, so an upgrade is picked up
        return response

    # sign-in and static page ---------------------------------------------------
    def client_of(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    @api.get("/login")
    async def login_page() -> Response:
        return FileResponse(WEB_DIR / "login.html", headers={"Cache-Control": "no-store"})

    @api.post("/auth/login")
    async def login(body: LoginRequest, request: Request) -> Response:
        client = client_of(request)
        recent = attempts[client]
        now = time.monotonic()
        while recent and now - recent[0] > LOGIN_WINDOW:
            recent.popleft()
        if len(recent) >= LOGIN_MAX:
            return JSONResponse({"error": "Too many sign-in attempts. Wait a minute and try again."}, 429)
        recent.append(now)
        try:
            # scrypt is slow on purpose; keep it off the event loop so running scans are not held up
            user, token = await asyncio.to_thread(core.auth.login, body.username, body.password, source=client)
        except AuthError as exc:
            return JSONResponse({"error": str(exc)}, 401)
        resp = JSONResponse({"username": user.username, "role": user.role.value})
        resp.set_cookie(COOKIE, token, httponly=True, samesite="strict", path="/",
                        secure=request.url.scheme == "https", max_age=12 * 3600)
        return resp

    @api.post("/auth/logout")
    async def logout(request: Request) -> Response:
        user: User | None = getattr(request.state, "user", None)
        if user is not None:
            core.auth.logout(request.cookies.get(COOKIE), by=user.username)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE, path="/")
        return resp

    @api.get("/")
    async def index(request: Request) -> Response:
        if getattr(request.state, "user", None) is None:
            return RedirectResponse("/login", status_code=303)
        return FileResponse(WEB_DIR / "index.html", headers={"Cache-Control": "no-store"})

    api.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

    # helpers -------------------------------------------------------------------
    def need_scan(scan_id: str):  # type: ignore[no-untyped-def]
        scan = core.store.get_scan(scan_id) if _SCAN_ID.match(scan_id) else None
        if scan is None:
            raise HTTPException(404, "No scan with that id.")
        return scan

    def scan_row(scan) -> dict[str, Any]:  # type: ignore[no-untyped-def]
        sev: dict[str, int] = defaultdict(int)
        for f in core.store.findings(scan.id):
            sev[f.severity.value] += 1
        here = scan.id in tasks and not tasks[scan.id].done()
        status = scan.status.value
        if status in (ScanStatus.RUNNING.value, ScanStatus.ANALYZING.value, ScanStatus.PENDING.value) and not here:
            status = "interrupted"  # started by another process, or that process stopped before it finished
        return {"id": scan.id, "target": scan.target, "playbook": scan.playbook, "mode": scan.max_mode.value,
                "status": status, "running": here, "created": scan.created.isoformat(),
                "created_by": scan.created_by, "name": scan.name, "description": scan.description,
                "finished": scan.finished.isoformat() if scan.finished else None, "error": scan.error,
                "scope_domains": scan.scope_domains, "scope_cidrs": scan.scope_cidrs,
                "counts": core.store.counts(scan.id), "findings": dict(sev)}

    async def collectors() -> list[dict[str, Any]]:
        if time.monotonic() - health_cache["at"] > 30 or not health_cache["rows"]:
            async def one(c: Any) -> dict[str, Any]:
                try:
                    h = await c.health(core.runner)
                    ready, detail = h.ok, h.detail
                except Exception as exc:  # a broken health check must not take the page down
                    ready, detail = False, repr(exc)
                tool = getattr(c, "tool", None)  # declarative tools run in containers behind the egress guard
                return {"id": c.id, "name": c.manifest.name, "description": c.manifest.description,
                        "mode": c.mode.value, "consumes": sorted(c.consumes), "produces": sorted(c.produces),
                        "ready": ready, "detail": detail, "egress": tool.egress_profile if tool else "host"}

            rows = list(await asyncio.gather(*(one(c) for c in core.registry.collectors.values()
                                               if c.manifest.enabled)))
            rows.sort(key=lambda r: (Mode(str(r["mode"])).rank, str(r["id"])))
            health_cache.update(at=time.monotonic(), rows=rows)
        return list(health_cache["rows"])

    # API -----------------------------------------------------------------------
    @api.get("/api/meta")
    async def meta(user: User = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        return {"version": __version__, "user": {"username": user.username, "role": user.role.value,
                                                 "can_scan": user.role.can_scan,
                                                 "can_manage_users": user.role.can_manage_users},
                "database": core.store.backend,
                "allow_active": core.settings.allow_active and ACTIVE_PLAYBOOK in core.playbooks,
                "egress": core.settings.egress, "egress_allow_private": core.settings.egress_allow_private,
                "levels": {k: core.playbooks[v].description for k, v in LEVELS.items() if v in core.playbooks},
                "active_description": core.playbooks[ACTIVE_PLAYBOOK].description
                if ACTIVE_PLAYBOOK in core.playbooks else "",
                "assistant": {"provider": core.settings.ai.provider,
                              "model": core.settings.ai.model or DEFAULT_MODELS.get(core.settings.ai.provider, "")},
                "external_servers": sorted(k for k, v in core.settings.mcp_servers.items() if v.enabled),
                "entity_types": ENTITY_TYPES.names(), "tools": await collectors()}

    @api.get("/api/assistant")
    async def assistant_state(after: int = 0, user: User = Depends(scan_user)) -> dict[str, Any]:  # noqa: B008
        s = session_of(user)
        out = s.view(max(0, after))
        # live state of every scan this conversation started, so the page shows progress without asking the model
        out["scans"] = [scan_row(x) for x in (core.store.get_scan(i) for i in s.scans[-10:]) if x is not None]
        return out

    @api.get("/api/assistant/models")
    async def assistant_models(user: User = Depends(scan_user)) -> dict[str, Any]:  # noqa: B008
        return {"current": current_choice(user), "options": await list_models(core),
                "search": {"enabled": core.settings.search.enabled, "engine": core.settings.search.engine}}

    @api.post("/api/assistant/model")
    async def assistant_model(body: ModelChoice, user: User = Depends(scan_user)) -> dict[str, Any]:  # noqa: B008
        # the choice must be on the list: a page cannot point the assistant at an endpoint of its own
        if not any((o["provider"], o["model"]) == (body.provider, body.model) for o in await list_models(core)):
            raise HTTPException(400, "That model is not available on this installation.")
        choices[user.username] = [body.provider, body.model]
        try:
            choice_file.write_text(json.dumps(choices, indent=1), encoding="utf-8")
        except OSError:
            pass  # still applies until the server restarts
        old = sessions.pop(user.username, None)  # a conversation belongs to the model that held it
        if old is not None:
            await old.close()
        core.audit.record("ai.model_selected", actor=user.username, provider=body.provider, model=body.model)
        return {"current": current_choice(user)}

    @api.post("/api/assistant/message", status_code=202)
    async def assistant_message(body: AssistantMessage, user: User = Depends(scan_user)) -> dict[str, Any]:  # noqa: B008
        s = session_of(user)
        if s.busy:
            raise HTTPException(409, "The assistant is still working on your previous request.")
        s.send(body.text.strip())
        return {"seq": s.seq}

    @api.post("/api/assistant/decision")
    async def assistant_decision(body: AssistantDecision, user: User = Depends(scan_user)) -> dict[str, Any]:  # noqa: B008
        # only the user whose conversation asked can answer: the lookup is in their own session
        if not session_of(user).decide(body.id, body.approve):
            raise HTTPException(404, "That request is no longer waiting for an answer.")
        return {"ok": True}

    @api.post("/api/assistant/reset")
    async def assistant_reset(user: User = Depends(scan_user)) -> dict[str, Any]:  # noqa: B008
        s = sessions.pop(user.username, None)
        if s is not None:
            await s.close()
        return {"ok": True}

    @api.get("/api/scans")
    async def list_scans(limit: int = 50) -> dict[str, Any]:
        return {"scans": [scan_row(s) for s in core.store.list_scans(max(1, min(limit, 200)))]}

    @api.post("/api/scans", status_code=201)
    async def start_scan(body: ScanRequest, user: User = Depends(scan_user)) -> dict[str, Any]:  # noqa: B008
        playbook = ACTIVE_PLAYBOOK if body.active else LEVELS[body.level]
        try:
            exclude = [normalize_hostname(h) for h in body.exclude if h.strip()]
            cidrs = [normalize_cidr(c) for c in body.cidrs if c.strip()]
            scan = core.engine.create_scan(
                body.target, playbook, extra_domains=[d for d in body.extra_scope if d.strip()], cidrs=cidrs,
                attested_authorized=body.authorized, active_opt_in=body.active, actor=user.username,
                name=body.name, description=body.description)
        except PolicyDenied as exc:
            raise HTTPException(403, str(exc)) from exc
        except (InvalidEntity, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc
        tasks[scan.id] = asyncio.get_running_loop().create_task(core.engine.run_scan(scan.id, exclude=exclude))
        if body.ai_review:
            def then_review(t: asyncio.Task[Any], sid: str = scan.id, who: str = user.username,
                            search: bool = body.ai_search) -> None:
                done = core.store.get_scan(sid)
                if not t.cancelled() and done is not None and done.status == ScanStatus.COMPLETED:
                    start_review(sid, who, search)

            tasks[scan.id].add_done_callback(then_review)
        return scan_row(scan)

    @api.get("/api/scans/{scan_id}")
    async def get_scan(scan_id: str) -> dict[str, Any]:
        scan = need_scan(scan_id)
        modules: dict[str, dict[str, Any]] = {}
        for j in core.store.jobs(scan_id):
            m = modules.setdefault(j.module, {"module": j.module, "jobs": 0, "running": 0, "queued": 0, "failed": 0,
                                              "produced": 0, "seconds": 0.0, "last_error": None})
            m["jobs"] += 1
            m["running"] += j.status == JobStatus.RUNNING
            m["queued"] += j.status == JobStatus.QUEUED
            m["produced"] += j.produced
            if j.status == JobStatus.FAILED:
                m["failed"] += 1
                m["last_error"] = (j.error or "")[:300]
            if j.started and j.finished:
                m["seconds"] += (j.finished - j.started).total_seconds()
        for mid, mode in ((c.id, c.mode.value) for c in core.registry.collectors.values()):
            if mid in modules:
                modules[mid]["mode"] = mode
        # the tiles count what the lists show: one row per asset and per finding, duplicates merged
        raw = core.store.entities(scan_id)
        by_type: dict[str, list[Any]] = defaultdict(list)
        for e in raw:
            by_type[e.type].append(e)
        sev: dict[str, int] = defaultdict(int)
        for f in consolidate(raw, core.store.findings(scan_id)).findings:
            sev[f.severity.value] += 1
        return {**scan_row(scan), "counts": {t: len(merge_entities(rows)[0]) for t, rows in by_type.items()},
                "findings": dict(sev), "modules": sorted(modules.values(), key=lambda m: m["module"]),
                "live": core.engine.live_state(scan_id), "review": reviews.get(scan_id)}

    @api.put("/api/scans/{scan_id}/label")
    async def label_scan(scan_id: str, body: ScanLabel, user: User = Depends(scan_user)) -> dict[str, Any]:  # noqa: B008
        """Name a scan or change its description, at any time."""
        need_scan(scan_id)
        return scan_row(core.engine.describe_scan(scan_id, body.name, body.description, actor=user.username))

    @api.post("/api/scans/{scan_id}/ai-review", status_code=202)
    async def ai_review(scan_id: str, body: ReviewRequest, user: User = Depends(scan_user)) -> dict[str, Any]:  # noqa: B008
        need_scan(scan_id)
        if reviewing(scan_id):
            raise HTTPException(409, "An AI review of this scan is already running.")
        return start_review(scan_id, user.username, body.search, body.external and bool(core.settings.mcp_servers))

    @api.post("/api/scans/{scan_id}/cancel")
    async def cancel_scan(scan_id: str, user: User = Depends(scan_user)) -> dict[str, Any]:  # noqa: B008
        need_scan(scan_id)
        return {"cancelled": await core.engine.cancel(scan_id, actor=user.username)}

    @api.get("/api/scans/{scan_id}/entities")
    async def entities(scan_id: str, type: str | None = None, scope: str | None = None, q: str = "",
                       limit: int = 200, offset: int = 0, source: str = "") -> dict[str, Any]:
        need_scan(scan_id)
        if type is not None and type not in ENTITY_TYPES.names():
            raise HTTPException(400, "Unknown entity type.")
        if scope not in (None, "in", "out", "unknown"):
            raise HTTPException(400, "Scope must be in, out or unknown.")
        raw = core.store.entities(scan_id, type, scope)
        ents = merge_entities(raw)[0]  # one row per asset; `sources` lists every tool that found it
        if source:  # only what this tool found
            ents = [e for e in ents if source[:100] in e.sources]
        if q:
            needle = q.lower()[:200]
            ents = [e for e in ents if needle in e.value.lower()]
        limit, offset = max(1, min(limit, 1000)), max(0, offset)
        return {"total": len(ents), "offset": offset, "duplicates_merged": len(raw) - len(ents),
                "items": [{"type": e.type, "value": e.value, "scope": e.scope.value, "sources": e.sources,
                           "attrs": e.attrs, "depth": e.depth} for e in ents[offset: offset + limit]]}

    @api.get("/api/scans/{scan_id}/findings")
    async def findings(scan_id: str) -> dict[str, Any]:
        need_scan(scan_id)
        c = consolidate(core.store.entities(scan_id), core.store.findings(scan_id, Severity.INFO))
        return {"findings": [f.model_dump(mode="json", exclude={"scan_id"}) for f in c.findings],
                "duplicates_merged": c.merged["findings"]}

    @api.get("/api/scans/{scan_id}/tools")
    async def tools_found(scan_id: str) -> dict[str, Any]:
        """Which tool found what: assets per tool by kind, and how many only that tool found."""
        need_scan(scan_id)
        data = core.engine.report_data(scan_id)
        return {"tools": data.attribution, "duplicates_merged": data.merged}

    @api.get("/api/scans/{scan_id}/events")
    async def scan_events(scan_id: str, after: int = 0) -> dict[str, Any]:
        need_scan(scan_id)
        return {"events": [e for e in events.get(scan_id, ()) if e["seq"] > after]}

    @api.get("/api/scans/{scan_id}/evidence")
    async def evidence(scan_id: str) -> dict[str, Any]:
        need_scan(scan_id)
        return {"evidence": [{"id": ev.id, "module": ev.module, "job_id": ev.job_id, "sha256": ev.sha256,
                              "bytes": ev.size, "ts": ev.ts.isoformat(), "integrity": core.evidence.verify(ev)}
                             for ev in core.store.evidence(scan_id)]}

    @api.get("/api/scans/{scan_id}/evidence/{evidence_id}")
    async def evidence_text(scan_id: str, evidence_id: str, max_chars: int = 40000,
                            user: User = Depends(current_user)) -> dict[str, Any]:  # noqa: B008
        need_scan(scan_id)
        ev = core.store.get_evidence(evidence_id) if _EVIDENCE_ID.match(evidence_id) else None
        if ev is None or ev.scan_id != scan_id:
            raise HTTPException(404, "No such evidence for that scan.")
        integrity = core.evidence.verify(ev)
        out: dict[str, Any] = {"id": ev.id, "module": ev.module, "sha256": ev.sha256, "bytes": ev.size,
                               "integrity": integrity, "text": "", "truncated": False}
        if integrity != "missing":
            max_chars = max(1, min(max_chars, 200000))
            text = core.evidence.read(ev, max_bytes=max_chars * 4).decode(errors="replace")
            out.update(text=text[:max_chars], truncated=len(text) > max_chars or ev.size > max_chars * 4)
        core.audit.record("evidence.read", scan_id, actor=user.username, evidence_id=ev.id, integrity=integrity)
        return out

    @api.get("/api/scans/{scan_id}/report.{fmt}")
    async def report(scan_id: str, fmt: Literal["html", "md", "json"],
                     user: User = Depends(current_user)) -> Response:  # noqa: B008
        scan = need_scan(scan_id)
        data = await core.engine.report(scan_id, fmt, actor=user.username)
        name = f"reconharness-{scan.target}-{scan.id}.{fmt}"
        if fmt == "html":
            return Response(data, media_type="text/html; charset=utf-8",
                            headers={"Content-Security-Policy": REPORT_CSP})
        media = "application/json" if fmt == "json" else "text/markdown; charset=utf-8"
        return Response(data, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @api.get("/api/audit")
    async def audit(scan: str | None = None, limit: int = 100, verify: bool = False) -> dict[str, Any]:
        if scan is not None and not _SCAN_ID.match(scan):
            raise HTTPException(400, "Bad scan id.")
        entries = core.audit.entries(scan, max(1, min(limit, 1000)))
        out: dict[str, Any] = {"entries": [e.model_dump(mode="json", exclude={"prev_hash"}) for e in entries]}
        if verify:
            out["chain"] = core.audit.verify().model_dump()
        return out

    # account and users ---------------------------------------------------------
    def fail(exc: AuthError) -> HTTPException:
        return HTTPException(400, str(exc))

    @api.post("/api/me/password")
    async def change_password(body: PasswordChange, user: User = Depends(current_user)) -> Response:  # noqa: B008
        try:
            await asyncio.to_thread(core.auth.change_own_password, user, body.current, body.new)
        except AuthError as exc:
            raise fail(exc) from exc
        resp = JSONResponse({"ok": True})  # every session of this user has ended, this one included
        resp.delete_cookie(COOKIE, path="/")
        return resp

    @api.get("/api/users")
    async def list_users(_: User = Depends(admin_user)) -> dict[str, Any]:  # noqa: B008
        return {"users": [u.public() for u in core.store.list_users()]}

    @api.post("/api/users", status_code=201)
    async def add_user(body: NewUser, admin: User = Depends(admin_user)) -> dict[str, Any]:  # noqa: B008
        try:
            created = await asyncio.to_thread(core.auth.create_user, body.username, body.password, body.role,
                                              by=admin.username)
        except AuthError as exc:
            raise fail(exc) from exc
        return created.public()

    @api.patch("/api/users/{username}")
    async def change_user(username: str, body: UserChange,
                          admin: User = Depends(admin_user)) -> dict[str, Any]:  # noqa: B008
        if not _USERNAME.match(username) or core.store.get_user(username) is None:
            raise HTTPException(404, "No user with that name.")
        if username == admin.username and (body.disabled or (body.role is not None and body.role != admin.role)):
            raise HTTPException(400, "You cannot disable yourself or change your own role.")
        try:
            if body.role is not None and body.role != core.store.get_user(username).role:  # type: ignore[union-attr]
                core.auth.set_role(username, body.role, by=admin.username)
            if body.disabled is not None:
                core.auth.set_disabled(username, body.disabled, by=admin.username)
            if body.password is not None:
                await asyncio.to_thread(core.auth.set_password, username, body.password, by=admin.username)
        except AuthError as exc:
            raise fail(exc) from exc
        return core.store.get_user(username).public()  # type: ignore[union-attr]

    return api


def run_server(host: str | None, port: int | None, open_browser: bool, say: Callable[[str], None]) -> None:
    import uvicorn

    core = build_app(interface="ui")
    host = host or core.settings.ui_host
    port = port or core.settings.ui_port
    api = create_api(core, host=host)
    shown = "127.0.0.1" if host in ("0.0.0.0", "::") else host  # noqa: S104 - comparing, not binding
    link = f"http://{shown}:{port}/"
    say(f"reconharness UI: {link}  (database: {core.store.backend} at {core.store.location})")
    if not core.auth.has_users():
        say("No user accounts exist yet. Create the first admin in another terminal, then sign in:")
        say("  reconharness user add <name> --role admin")
    say("Sign in with your username and password. Press Ctrl+C to stop.")
    if not _is_loopback(host):
        say("Warning: listening beyond this machine. Traffic is not encrypted, so passwords and session cookies "
            "can be read on the network; put it behind a VPN or a TLS proxy.")
    if open_browser:
        import threading
        import webbrowser

        threading.Timer(1.0, webbrowser.open, args=(link,)).start()
    uvicorn.run(api, host=host, port=port, log_level="warning", access_log=False)
