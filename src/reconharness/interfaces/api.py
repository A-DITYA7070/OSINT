"""Web UI and REST API: one FastAPI app, served to the operator's own browser.

Security model, enforced here in code:
  * Listens on 127.0.0.1 unless the operator chooses otherwise.
  * Every /api call needs a session cookie, issued in exchange for the sign-in code that
    `reconharness serve` prints. The code and the cookie are random and die with the process.
  * State-changing calls also need a custom header and a same-origin Origin, so another web
    page open in the same browser cannot start or cancel a scan.
  * Host header is checked (DNS rebinding), and a strict Content-Security-Policy is sent.
  * Scan results contain text the target controls. The API returns it as JSON data only, and
    the page writes it with textContent, never as HTML. Reports open in a sandboxed context.
  * The policy gate is the engine's: authorisation and the active-scanning switch are checked
    again on the server, whatever the page sends.
There is one operator and no roles: anyone holding the session can do everything.
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import re
import secrets
import time
from collections import defaultdict, deque
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from reconharness import __version__
from reconharness.core.bus import Event
from reconharness.core.policy import PolicyDenied
from reconharness.interfaces.bootstrap import App, build_app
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
    level: Literal["passive", "standard"] = "passive"
    active: bool = False  # the tester's decision, for this one scan, to run active tools
    authorized: bool = False
    extra_scope: list[str] = Field(default_factory=list, max_length=50)
    cidrs: list[str] = Field(default_factory=list, max_length=50)
    exclude: list[str] = Field(default_factory=list, max_length=200)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def create_api(app: App | None = None, *, login_code: str | None = None, host: str = "127.0.0.1") -> FastAPI:
    core = app or build_app(interface="ui")
    code = login_code or secrets.token_urlsafe(32)
    session = secrets.token_urlsafe(32)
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
        for scan_id in list(tasks):
            await core.engine.cancel(scan_id)
        await asyncio.gather(*tasks.values(), return_exceptions=True)

    api = FastAPI(title="reconharness", version=__version__, docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)
    api.state.login_code = code
    api.state.core = core
    api.state.tasks = tasks
    allowed = ["127.0.0.1", "localhost", "[::1]", "testserver"] if _is_loopback(host) else ["*"]
    api.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed)

    @api.middleware("http")
    async def guard(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        path = request.url.path
        if path.startswith("/api/"):
            if not hmac.compare_digest(request.cookies.get(COOKIE, ""), session):
                return JSONResponse({"error": "Sign in with the link printed by 'reconharness serve'."}, 401)
            if request.method not in ("GET", "HEAD"):
                origin = request.headers.get("origin")
                own = f"{request.url.scheme}://{request.headers.get('host', '')}"
                if request.headers.get(CSRF_HEADER) != "1" or (origin is not None and origin != own):
                    return JSONResponse({"error": "Request did not come from the reconharness page."}, 403)
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        elif path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-cache"  # always revalidate, so an upgrade is picked up
        return response

    # sign-in and static page ---------------------------------------------------
    @api.get("/login")
    async def login(code: str = "") -> Response:
        if not hmac.compare_digest(code, api.state.login_code):
            return JSONResponse({"error": "That sign-in link is not valid for this run."}, 401)
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie(COOKIE, session, httponly=True, samesite="strict", path="/")
        return resp

    @api.get("/")
    async def index() -> Response:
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
    async def meta() -> dict[str, Any]:
        return {"version": __version__, "actor": core.audit.actor,
                "allow_active": core.settings.allow_active and ACTIVE_PLAYBOOK in core.playbooks,
                "egress": core.settings.egress, "egress_allow_private": core.settings.egress_allow_private,
                "levels": {k: core.playbooks[v].description for k, v in LEVELS.items() if v in core.playbooks},
                "active_description": core.playbooks[ACTIVE_PLAYBOOK].description
                if ACTIVE_PLAYBOOK in core.playbooks else "",
                "entity_types": ENTITY_TYPES.names(), "tools": await collectors()}

    @api.get("/api/scans")
    async def list_scans(limit: int = 50) -> dict[str, Any]:
        return {"scans": [scan_row(s) for s in core.store.list_scans(max(1, min(limit, 200)))]}

    @api.post("/api/scans", status_code=201)
    async def start_scan(body: ScanRequest) -> dict[str, Any]:
        playbook = ACTIVE_PLAYBOOK if body.active else LEVELS[body.level]
        try:
            exclude = [normalize_hostname(h) for h in body.exclude if h.strip()]
            cidrs = [normalize_cidr(c) for c in body.cidrs if c.strip()]
            scan = core.engine.create_scan(
                body.target, playbook, extra_domains=[d for d in body.extra_scope if d.strip()], cidrs=cidrs,
                attested_authorized=body.authorized, active_opt_in=body.active)
        except PolicyDenied as exc:
            raise HTTPException(403, str(exc)) from exc
        except (InvalidEntity, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc
        tasks[scan.id] = asyncio.get_running_loop().create_task(core.engine.run_scan(scan.id, exclude=exclude))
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
        return {**scan_row(scan), "modules": sorted(modules.values(), key=lambda m: m["module"]),
                "live": core.engine.live_state(scan_id)}

    @api.post("/api/scans/{scan_id}/cancel")
    async def cancel_scan(scan_id: str) -> dict[str, Any]:
        need_scan(scan_id)
        return {"cancelled": await core.engine.cancel(scan_id)}

    @api.get("/api/scans/{scan_id}/entities")
    async def entities(scan_id: str, type: str | None = None, scope: str | None = None, q: str = "",
                       limit: int = 200, offset: int = 0) -> dict[str, Any]:
        need_scan(scan_id)
        if type is not None and type not in ENTITY_TYPES.names():
            raise HTTPException(400, "Unknown entity type.")
        if scope not in (None, "in", "out", "unknown"):
            raise HTTPException(400, "Scope must be in, out or unknown.")
        ents = core.store.entities(scan_id, type, scope)
        if q:
            needle = q.lower()[:200]
            ents = [e for e in ents if needle in e.value.lower()]
        limit, offset = max(1, min(limit, 1000)), max(0, offset)
        return {"total": len(ents), "offset": offset,
                "items": [{"type": e.type, "value": e.value, "scope": e.scope.value, "sources": e.sources,
                           "attrs": e.attrs, "depth": e.depth} for e in ents[offset: offset + limit]]}

    @api.get("/api/scans/{scan_id}/findings")
    async def findings(scan_id: str) -> dict[str, Any]:
        need_scan(scan_id)
        return {"findings": [f.model_dump(mode="json", exclude={"scan_id"})
                             for f in core.store.findings(scan_id, Severity.INFO)]}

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
    async def evidence_text(scan_id: str, evidence_id: str, max_chars: int = 40000) -> dict[str, Any]:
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
        core.audit.record("evidence.read", scan_id, evidence_id=ev.id, integrity=integrity)
        return out

    @api.get("/api/scans/{scan_id}/report.{fmt}")
    async def report(scan_id: str, fmt: Literal["html", "md", "json"]) -> Response:
        scan = need_scan(scan_id)
        data = await core.engine.report(scan_id, fmt)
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

    return api


def run_server(host: str | None, port: int | None, open_browser: bool, say: Callable[[str], None]) -> None:
    import uvicorn

    core = build_app(interface="ui")
    host = host or core.settings.ui_host
    port = port or core.settings.ui_port
    api = create_api(core, host=host)
    shown = "127.0.0.1" if host in ("0.0.0.0", "::") else host  # noqa: S104 - comparing, not binding
    link = f"http://{shown}:{port}/login?code={api.state.login_code}"
    say(f"reconharness UI: {link}")
    say("The link signs this browser in and stops working when the server stops. Press Ctrl+C to stop.")
    if not _is_loopback(host):
        say("Warning: listening beyond this machine. Traffic is not encrypted and there is one shared session; "
            "put it behind a VPN or a TLS proxy.")
    if open_browser:
        import threading
        import webbrowser

        threading.Timer(1.0, webbrowser.open, args=(link,)).start()
    # no access log: it would write the sign-in code to the terminal history on every request
    uvicorn.run(api, host=host, port=port, log_level="warning", access_log=False)
