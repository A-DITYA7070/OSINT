"""Command-line interface."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from reconharness import __version__
from reconharness.core.bus import Event, Events
from reconharness.core.manifest_collector import ManifestCollector
from reconharness.core.policy import PolicyDenied
from reconharness.interfaces.bootstrap import build_app
from reconharness.sdk import InvalidEntity, Severity

app = typer.Typer(no_args_is_help=True, help="reconharness: modular OSINT recon")
ACTIVE_PLAYBOOK = "active-domain"
console = Console()


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(level=logging.INFO if verbose else logging.WARNING, format="%(levelname)s %(message)s")


@app.command()
def version() -> None:
    """Show the version."""
    console.print(f"reconharness {__version__}")


@app.command()
def scan(
    target: Annotated[str, typer.Argument(help="Root domain, e.g. example.com")],
    playbook: Annotated[str | None, typer.Option("--playbook", "-p", help="Playbook id")] = None,
    scope: Annotated[list[str] | None, typer.Option("--scope", help="Extra in-scope root domain (repeatable)")] = None,
    exclude: Annotated[list[str] | None, typer.Option("--exclude", help="Host to leave out (repeatable)")] = None,
    cidr: Annotated[list[str] | None, typer.Option("--cidr", help="In-scope network range (repeatable)")] = None,
    fmt: Annotated[str, typer.Option("--format", "-f", help="Comma-separated: md,html,json")] = "md,html",
    out: Annotated[Path | None, typer.Option("--out", "-o", help="Report folder")] = None,
    authorized: Annotated[bool, typer.Option("--i-am-authorized", help="Confirm you may assess this target")] = False,
    active: Annotated[bool, typer.Option("--active", help="Switch on active scanning: port, TLS, content and "
                                                          "vulnerability scans (uses the active-domain playbook)")]
    = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
) -> None:
    """Run a scan and write reports."""
    _setup_logging(verbose)
    a = build_app()
    pb_id = playbook or (ACTIVE_PLAYBOOK if active else a.settings.default_playbook)
    pb = a.playbooks.get(pb_id)
    if pb is None:
        console.print(f"[red]Unknown playbook {pb_id}.[/] Available: {', '.join(sorted(a.playbooks))}")
        raise typer.Exit(2)
    if pb.max_mode.value != "passive" and not authorized:
        console.print(f"[yellow]Playbook '{pb.id}' sends traffic to the target ({pb.max_mode.value}).[/] "
                      "Re-run with --i-am-authorized if you have permission, or use -p passive-domain.")
        raise typer.Exit(2)
    if pb.max_mode.value == "active" and not active:
        console.print(f"[yellow]Playbook '{pb.id}' runs port, content and vulnerability scans.[/] "
                      "Re-run with --active to switch active scanning on for this scan.")
        raise typer.Exit(2)
    if active and pb.max_mode.value != "active":
        console.print(f"[yellow]--active has no effect with playbook '{pb.id}'[/] ({pb.max_mode.value}). "
                      f"Drop -p or use -p {ACTIVE_PLAYBOOK}.")
        raise typer.Exit(2)
    try:
        s = a.engine.create_scan(target, pb_id, extra_domains=scope, cidrs=cidr, attested_authorized=authorized,
                                 active_opt_in=active)
    except (InvalidEntity, ValueError, PolicyDenied) as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc

    counts = {"entities": 0, "jobs": 0, "failed": 0}

    def on_event(ev: Event) -> None:
        p = ev.payload
        if ev.type == Events.SCAN_STARTED and p.get("unavailable"):
            for mid, why in p["unavailable"].items():
                console.print(f"[yellow]- skipping {mid}:[/] {why} (run 'reconharness pull')")
        elif ev.type == Events.ENTITY_DISCOVERED:
            counts["entities"] += 1
            if verbose:
                console.print(f"  [dim]+ {p['type']}[/] {p['value']} [dim]({p['scope']}, via {p['source']})[/]")
        elif ev.type == Events.JOB_STARTED:
            counts["jobs"] += 1
            console.print(f"[cyan]▶ {p['module']}[/] on {p['inputs']} input(s)")
        elif ev.type == Events.JOB_COMPLETED:
            console.print(f"[green]✔ {p['module']}[/] +{p['produced']} new")
        elif ev.type == Events.JOB_FAILED:
            counts["failed"] += 1
            console.print(f"[red]✖ {p['module']}[/] {p['error'][:200]}")
        elif ev.type == Events.FINDING_CREATED:
            console.print(f"[magenta]! {p['severity']}[/] {p['title']}")

    a.bus.subscribe("*", on_event)
    console.print(f"[bold]Scan {s.id}[/] target={s.target} playbook={pb_id} scope={', '.join(s.scope_domains)}")

    async def go() -> None:
        result = await a.engine.run_scan(s.id, exclude=exclude)
        folder = out or (a.settings.reports_dir / s.id)
        folder.mkdir(parents=True, exist_ok=True)
        for f in [x.strip() for x in fmt.split(",") if x.strip()]:
            data = await a.engine.report(s.id, f)
            path = folder / f"report.{ 'md' if f in ('md', 'markdown') else f}"
            path.write_bytes(data)
            console.print(f"Report: {path}")
        console.print(f"[bold]{result.status.value}[/] · {sum(a.store.counts(s.id).values())} entities · "
                      f"{counts['jobs']} jobs ({counts['failed']} failed) · "
                      f"{len(a.store.findings(s.id))} findings")

    asyncio.run(go())


@app.command()
def modules() -> None:
    """List modules and whether their tools are ready."""
    a = build_app()

    async def health() -> list[tuple[str, str, str, str, str]]:
        rows = []
        for c in a.registry.collectors.values():
            h = await c.health(a.runner)
            kind = "tool" if isinstance(c, ManifestCollector) else "python"
            rows.append((c.id, f"collector/{kind}", c.mode.value, ",".join(sorted(c.consumes)),
                         ("[green]ready[/] " if h.ok else "[red]not ready[/] ") + h.detail))
        for group, mods in (("parser", a.registry.parsers), ("analyzer", a.registry.analyzers),
                            ("reporter", a.registry.reporters)):
            for m in mods.values():
                rows.append((m.id, group, "-", "-", "[green]ready[/]"))
        return rows

    t = Table("id", "kind", "mode", "consumes", "status")
    for r in asyncio.run(health()):
        t.add_row(*r)
    console.print(t)
    console.print("Egress guard: " + ("[green]enforced[/]" if a.settings.egress == "enforce"
                                      else "[red]off[/] (tool containers have unrestricted network access)"))
    for path, err in a.registry.errors.items():
        console.print(f"[red]Failed to load {path}:[/] {err[:300]}")


@app.command()
def playbooks() -> None:
    """List playbooks."""
    a = build_app()
    t = Table("id", "max mode", "depth", "job budget", "description")
    for pb in a.playbooks.values():
        t.add_row(pb.id, pb.max_mode.value, str(pb.max_depth), str(pb.job_budget), pb.description)
    console.print(t)


@app.command()
def pull(
    rebuild: Annotated[bool, typer.Option("--rebuild", help="Rebuild local images (e.g. the Kali image) from scratch")]
    = False,
) -> None:
    """Pull or build the Docker images for all enabled tool modules (builds the Kali image locally)."""
    from reconharness.modules import DOCKER_DIR

    a = build_app()
    images: dict[str, str | None] = {}
    if a.settings.egress == "enforce":
        images[a.settings.egress_image] = "egress"  # the guard every tool container runs behind
    for c in a.registry.collectors.values():
        if isinstance(c, ManifestCollector) and c.tool.runtime.image and c.manifest.enabled:
            images.setdefault(c.tool.runtime.image, c.tool.runtime.build)

    async def go() -> None:
        for image, build in images.items():
            if build:
                context = DOCKER_DIR / build
                if not (context / "Dockerfile").is_file():
                    console.print(f"[red]No bundled Dockerfile for {build}[/]")
                    continue
                if not rebuild and await a.runner.image_present(image):
                    console.print(f"{image}: [green]present[/] (use --rebuild to update tools)")
                    continue
                console.print(f"Building {image} from {context} (first build takes several minutes) ...")
                ok = await a.runner.build(image, context, no_cache=rebuild)
            else:
                console.print(f"Pulling {image} ...")
                ok = await a.runner.pull(image)
            console.print(f"{image}: " + ("[green]ok[/]" if ok else "[red]failed[/]"))

    asyncio.run(go())


@app.command()
def scans(limit: int = 20) -> None:
    """List recent scans."""
    a = build_app()
    t = Table("id", "target", "playbook", "status", "created", "entities", "findings")
    for s in a.store.list_scans(limit):
        t.add_row(s.id, s.target, s.playbook, s.status.value, f"{s.created:%Y-%m-%d %H:%M}",
                  str(sum(a.store.counts(s.id).values())), str(len(a.store.findings(s.id))))
    console.print(t)


@app.command()
def findings(scan_id: str, min_severity: Severity = Severity.INFO) -> None:
    """Show findings for a scan."""
    a = build_app()
    for f in a.store.findings(scan_id, min_severity):
        console.print(f"[bold]{f.severity.value.upper():8}[/] {f.title}\n         [dim]{f.description}[/]")


@app.command()
def report(scan_id: str, fmt: str = "md", out: Path | None = None) -> None:
    """(Re)generate a report for a finished scan."""
    a = build_app()
    data = asyncio.run(a.engine.report(scan_id, fmt))
    if out:
        out.write_bytes(data)
        console.print(f"Wrote {out}")
    else:
        console.print(data.decode(), markup=False, highlight=False)


@app.command()
def evidence(
    scan_id: str,
    verify: Annotated[bool, typer.Option("--verify", help="Re-hash every file and compare with the record")] = False,
) -> None:
    """List the raw tool output kept for a scan; --verify checks nothing was changed or lost."""
    a = build_app()
    items = a.store.evidence(scan_id)
    if not items:
        console.print("No evidence recorded for that scan.")
        return
    t = Table("id", "module", "job", "bytes", "sha256", *(["integrity"] if verify else []))
    bad = 0
    for ev in items:
        row = [ev.id, ev.module, ev.job_id, str(ev.size), ev.sha256]
        if verify:
            state = a.evidence.verify(ev)
            bad += state != "ok"
            row.append("[green]ok[/]" if state == "ok" else f"[red]{state}[/]")
        t.add_row(*row)
    console.print(t)
    if verify:
        console.print(f"[red]{bad} of {len(items)} files failed the check.[/]" if bad
                      else f"[green]All {len(items)} files match their recorded hash.[/]")
        if bad:
            raise typer.Exit(1)


@app.command()
def audit(
    scan: Annotated[str | None, typer.Option("--scan", help="Only entries for this scan id")] = None,
    limit: Annotated[int, typer.Option("--limit", "-n", help="Most recent entries to show")] = 50,
    verify: Annotated[bool, typer.Option("--verify", help="Check the hash chain of the whole log")] = False,
) -> None:
    """Show the audit log: who ran what, on which target, and when."""
    a = build_app()
    t = Table("#", "time (UTC)", "actor", "via", "action", "scan", "detail")
    for e in a.audit.entries(scan, limit):
        detail = json.dumps(e.detail, sort_keys=True)
        cells = [str(e.seq), f"{e.ts:%Y-%m-%d %H:%M:%S}", e.actor, e.interface, e.action, e.scan_id or "-",
                 detail[:160] + ("…" if len(detail) > 160 else "")]
        t.add_row(*(Text(c) for c in cells))  # Text: entry contents are data, never console markup
    console.print(t)
    if verify:
        check = a.audit.verify()
        if check.ok:
            console.print(f"[green]Chain intact:[/] {check.entries} entries.")
        else:
            console.print(f"[red]Chain broken at entry {check.bad_seq}:[/] {check.reason}.")
            raise typer.Exit(1)


@app.command()
def serve(
    host: Annotated[str | None, typer.Option("--host", help="Address to listen on (default 127.0.0.1)")] = None,
    port: Annotated[int | None, typer.Option("--port", help="Port to listen on (default 8765)")] = None,
    open_browser: Annotated[bool, typer.Option("--open/--no-open", help="Open the UI in your browser")] = True,
) -> None:
    """Start the web UI. It prints a sign-in link that is valid for this run only."""
    from reconharness.interfaces.api import run_server

    run_server(host, port, open_browser, lambda msg: console.print(msg, soft_wrap=True, highlight=False, markup=False))


@app.command()
def mcp() -> None:
    """Start the MCP server on stdio (for Claude Desktop, Cursor and other MCP clients)."""
    from reconharness.interfaces.mcp_server import main

    main()


if __name__ == "__main__":
    app()
