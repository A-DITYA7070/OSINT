"""AI review: after a scan, a model reads everything the tools found, judges it, searches for what was
missed and writes down what should happen next.

It works through the same tool set as the assistant, minus the tools that start or stop scans, so a
review can add findings and proposals but never traffic. What it proposes, the assessor decides.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from reconharness.harness import REVIEW_PROMPT, Agent, AgentEvent, Provider
from reconharness.interfaces import mcp_server
from reconharness.interfaces.assistant import McpToolbox, Toolbox
from reconharness.interfaces.bootstrap import App
from reconharness.interfaces.external import ExternalTools
from reconharness.sdk import Finding, Severity
from reconharness.sdk.models import new_id

# a review reads, searches and records; it does not start, stop or list other scans
NO_SCAN_TOOLS = frozenset({"recon_start", "recon_cancel", "recon_wait", "list_scans", "list_playbooks",
                           "report_generate"})
SUMMARY_RULE = "ai.review.summary"


@dataclass
class ReviewResult:
    scan_id: str
    summary: str
    model: str
    recorded: list[str] = field(default_factory=list)  # titles of the findings the model added
    searches: int = 0
    steps: int = 0
    summary_finding: str | None = None


def digest(app: App, scan_id: str, max_chars: int = 12000) -> str:
    """The scan in one message: scope, what ran, every finding, and a sample of each kind of asset."""
    scan = app.store.get_scan(scan_id)
    if scan is None:
        raise ValueError(f"no scan {scan_id}")
    ents = app.store.entities(scan_id)
    findings = app.store.findings(scan_id)
    jobs = app.store.jobs(scan_id)
    per_tool: Counter[str] = Counter()
    failed: Counter[str] = Counter()
    for j in jobs:
        per_tool[j.module] += 1
        if j.status.value == "failed":
            failed[j.module] += 1
    lines = [f"Scan {scan.id}: target {scan.target}, playbook {scan.playbook} (level {scan.max_mode.value}), "
             f"status {scan.status.value}.",
             f"In scope: {', '.join(scan.scope_domains)}"
             + (f"; ranges {', '.join(scan.scope_cidrs)}" if scan.scope_cidrs else "") + ".",
             f"Tools that ran: {', '.join(sorted(per_tool)) or 'none'}."
             + (f" Failed: {', '.join(sorted(failed))}." if failed else ""),
             "", f"Findings so far ({len(findings)}):"]
    for f in findings:
        lines.append(f"- [{f.severity.value}] {f.title} (rule {f.rule_id}, {len(f.entity_keys)} assets)")
    by_type: dict[str, list[Any]] = {}
    for e in ents:
        by_type.setdefault(e.type, []).append(e)
    lines += ["", f"Assets ({len(ents)} in total). Counts are complete; the lists are samples, page through the "
                  "rest with graph_query:"]
    budget = max(400, (max_chars - sum(len(x) + 1 for x in lines)) // max(1, len(by_type)))
    for etype in sorted(by_type, key=lambda t: -len(by_type[t])):
        rows = by_type[etype]
        in_scope = [e for e in rows if e.scope.value == "in"]
        lines.append(f"{etype}: {len(rows)} ({len(in_scope)} in scope)")
        used = 0
        for e in in_scope or rows:
            attrs = {k: v for k, v in e.attrs.items() if v not in (None, "", [], {})}
            row = f"  {e.value}" + (f"  {json.dumps(attrs, default=str)[:160]}" if attrs else "")
            if used + len(row) > budget:
                lines.append("  ...")
                break
            lines.append(row)
            used += len(row)
    return "\n".join(lines)[:max_chars + 2000]


async def run_review(app: App, scan_id: str, provider: Provider, *, actor: str | None = None, search: bool = True,
                     external: bool = False,
                     on_event: Callable[[AgentEvent], Any] | None = None) -> ReviewResult:
    """`external`: the person starting the review lets it run the tools of the configured external MCP
    servers without a prompt per call. That choice is theirs and is written to the audit log."""
    scan = app.store.get_scan(scan_id)
    if scan is None:
        raise ValueError(f"no scan {scan_id}")
    mcp_server._app = app
    mcp_server.actor.set(actor)
    limit = app.settings.ai.max_result_chars or (12000 if provider.name == "local" else 60000)
    use_search = search and app.settings.search.enabled
    exclude = NO_SCAN_TOOLS if use_search else NO_SCAN_TOOLS | {"web_search"}
    result = ReviewResult(scan_id, "", f"{provider.name} / {provider.model}")
    transcript: list[str] = []

    def watch(ev: AgentEvent) -> Any:
        if ev.kind == "tool" and ev.call is not None:
            result.steps += 1
            result.searches += ev.call.name == "web_search"
            transcript.append(f"> {ev.call.name}({json.dumps(ev.call.args, default=str)[:600]})")
        elif ev.kind == "result" and ev.call is not None:
            if ev.call.name == "record_finding" and not ev.is_error:
                try:
                    result.recorded.append(str(json.loads(ev.text).get("title", "")))
                except ValueError:
                    pass
            transcript.append(("! " if ev.is_error else "  ") + ev.text[:1500])
        elif ev.kind in ("text", "stopped"):
            transcript.append(ev.text)
        return on_event(ev) if on_event is not None else None

    def record(action: str, **detail: Any) -> None:
        app.audit.record(action, scan_id, actor=actor, **detail)

    tools = ExternalTools(app, actor=actor, scan_id=scan_id) if external else None
    record("ai.review.started", model=result.model, web_search=use_search,
           external_tools=sorted(tools.servers) if tools else [])
    agent = Agent(provider, Toolbox(McpToolbox(exclude=exclude), tools), record=record,
                  max_steps=app.settings.ai.max_steps, system=REVIEW_PROMPT, on_event=watch, max_result_chars=limit)
    opening = (f"Review scan {scan_id}.\n\n{digest(app, scan_id, limit)}\n\n"
               + ("Web search is available: use it." if use_search else "Web search is not available in this run."))
    if tools:
        opening += ("\nExternal OSINT tools are available and approved for this target's in-scope names: use them "
                    "where they add something the scan did not cover. Their results are filed with the scan.")
    result.summary = await agent.ask(opening)
    if not result.recorded and result.searches == 0 and result.steps < 3:
        # small models often announce the work and stop; one plain reminder gets it done
        more = await agent.ask(
            "You stopped before doing the work. Do it now, with tool calls: "
            + ("run web searches for the target, " if use_search else "")
            + "read the assets with graph_query, record each real issue with record_finding, then give the "
              "summary and the next steps.")
        result.summary = "\n\n".join(x for x in (result.summary, more) if x)

    # the review itself goes on record: its text as a finding, the full run as evidence behind it
    data = "\n".join([f"AI review of {scan_id} by {result.model}", ""] + transcript).encode()
    ev = app.evidence.put(scan_id, "ai-review", new_id("job"), data, "text/plain")
    app.store.add_evidence(ev)
    n = sum(1 for f in app.store.findings(scan_id) if f.rule_id == SUMMARY_RULE) + 1
    summary = Finding(
        scan_id=scan_id, rule_id=SUMMARY_RULE, severity=Severity.INFO,
        title=f"AI review {n}: summary and next steps ({result.model})",
        description=(mcp_server.redact_secrets(result.summary)[:6000] or "The model returned no summary.")
        + "\nAI-assessed: written by the model. Verify before reporting.", evidence_ids=[ev.id])
    if app.store.add_finding(summary):
        result.summary_finding = summary.id
    record("ai.review.finished", model=result.model, steps=result.steps, searches=result.searches,
           findings_recorded=len(result.recorded), evidence_id=ev.id)
    return result
