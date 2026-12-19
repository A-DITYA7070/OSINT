"""Reporters: Markdown, HTML and JSON.

All scan data is attacker-influenced (titles, banners, DNS records), so every value is
escaped: HTML through Jinja autoescape, Markdown by neutralising table/markup characters.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Any, ClassVar

from jinja2 import Environment, select_autoescape

from reconharness.sdk import Entity, ModuleKind, ModuleManifest, ReportData, Reporter, Severity


def _md(v: Any, limit: int = 120) -> str:
    s = " ".join(str(v if v is not None else "").split())
    for ch in "\\|`*_[]<>#":
        s = s.replace(ch, "\\" + ch)
    return s[:limit] + ("…" if len(s) > limit else "")


def _code(v: Any) -> str:
    """An identifier (evidence id, file name) as a Markdown code span. Backslash escapes show up
    literally inside code spans, so unsafe characters are dropped instead of escaped."""
    return "`" + re.sub(r"[^A-Za-z0-9_.:-]", "", str(v))[:120] + "`"


def _assets(data: ReportData) -> dict[str, Any]:
    by_type: dict[str, list[Entity]] = defaultdict(list)
    for e in data.entities:
        by_type[e.type].append(e)
    resolves: dict[str, list[str]] = defaultdict(list)
    cnames: dict[str, list[str]] = defaultdict(list)
    for r in data.relations:
        if r.type == "resolves_to":
            resolves[r.src.value].append(r.dst.value)
        elif r.type == "cname_to":
            cnames[r.src.value].append(r.dst.value)
    in_scope_subs = [e for e in by_type.get("subdomain", []) if e.scope.value == "in"]
    live = sorted((e for e in by_type.get("url", []) if e.scope.value == "in"),
                  key=lambda e: (str(e.attrs.get("status")), e.value))
    sev_counts = {s.value: 0 for s in Severity}
    for f in data.findings:
        sev_counts[f.severity.value] += 1
    root = next((e for e in by_type.get("domain", []) if e.value == data.scan.target), None)
    services = sorted((e for e in by_type.get("service", []) if e.scope.value == "in"),
                      key=lambda e: (e.value.rsplit(":", 1)[0], int(e.attrs.get("port", 0))))
    return {"services": services, "by_type": by_type, "resolves": resolves, "cnames": cnames, "subs": in_scope_subs, "live": live,
            "sev_counts": sev_counts, "root": root}


def _evidence_refs(ids: list[str], limit: int = 8) -> tuple[list[str], int]:
    """The first few evidence ids for a finding, and how many were left out."""
    return ids[:limit], max(0, len(ids) - limit)


class MarkdownReporter(Reporter):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="report-markdown", name="Markdown report", kind=ModuleKind.REPORTER)
    formats: ClassVar[set[str]] = {"md", "markdown"}

    async def render(self, report: ReportData, fmt: str) -> bytes:
        d = report
        a = _assets(d)
        s = d.scan
        lines = [
            f"# Recon report: {_md(s.target)}", "",
            f"- **Scan:** `{s.id}`  ",
            f"- **Playbook:** {_md(s.playbook)} (max mode: {s.max_mode.value})  ",
            f"- **Status:** {s.status.value}  ",
            f"- **Started:** {s.created:%Y-%m-%d %H:%M UTC}  ",
            f"- **Duration:** {d.stats.get('duration_seconds') or 0:.0f}s  ",
            f"- **Scope:** {', '.join(_md(x) for x in s.scope_domains)}"
            + (f"; {', '.join(s.scope_cidrs)}" if s.scope_cidrs else ""), "",
            "## Summary", "",
            f"- In-scope subdomains: **{len(a['subs'])}**",
            f"- Live web endpoints: **{len(a['live'])}**",
            f"- IP addresses: **{len(a['by_type'].get('ip', []))}**",
            "- Findings: " + ", ".join(f"{k} {v}" for k, v in a["sev_counts"].items() if v) if d.findings
            else "- Findings: none", "",
        ]
        if a["root"] and a["root"].attrs:
            r = a["root"].attrs
            lines += ["## Registration", "",
                      f"- Registrar: {_md(r.get('registrar'))}",
                      f"- Registered: {_md(r.get('registration'))}",
                      f"- Expires: {_md(r.get('expiration'))}",
                      f"- Nameservers: {_md(', '.join(r.get('nameservers') or []), 300)}", ""]
        lines += ["## Findings", ""]
        if not d.findings:
            lines += ["No findings from the enabled analyzers.", ""]
        for f in d.findings:
            lines += [f"### [{f.severity.value.upper()}] {_md(f.title, 200)}", "", _md(f.description, 2000), "",
                      "Based on: " + ", ".join(f"`{_md(k, 100)}`" for k in f.entity_keys[:20]), ""]
            shown, more = _evidence_refs(f.evidence_ids)
            if shown:
                lines += ["Evidence: " + ", ".join(_code(i) for i in shown)
                          + (f" and {more} more" if more else ""), ""]
        lines += ["## Live web endpoints", ""]
        if a["live"]:
            lines += ["| URL | Status | Title | Tech | Server |", "|---|---|---|---|---|"]
            for e in a["live"]:
                lines.append(f"| {_md(e.value, 80)} | {_md(e.attrs.get('status'))} | {_md(e.attrs.get('title'), 60)} | "
                             f"{_md(', '.join(map(str, e.attrs.get('tech') or [])), 60)} | "
                             f"{_md(e.attrs.get('webserver'), 30)} |")
        else:
            lines.append("None found (or HTTP probing not enabled in this playbook).")
        if a["services"]:
            lines += ["", "## Open services", "", "| Service | Name | Product | TLS versions |", "|---|---|---|---|"]
            for e in a["services"]:
                product = " ".join(str(e.attrs.get(k) or "") for k in ("product", "version")).strip()
                lines.append(f"| {_md(e.value, 80)} | {_md(e.attrs.get('service'), 30)} | {_md(product, 60)} | "
                             f"{_md(', '.join(e.attrs.get('tls_protocols') or []), 60)} |")
        lines += ["", "## Subdomains (in scope)", "", "| Host | Resolves to | CNAME | Sources |", "|---|---|---|---|"]
        for e in a["subs"]:
            lines.append(f"| {_md(e.value, 80)} | {_md(', '.join(a['resolves'].get(e.value, [])), 60)} | "
                         f"{_md(', '.join(a['cnames'].get(e.value, [])), 60)} | {_md(', '.join(e.sources), 60)} |")
        lines += ["", "## Modules run", "", "| Module | Jobs | Failed | New entities | Seconds |", "|---|---|---|---|---|"]
        for j in d.jobs:
            lines.append(f"| {j['module']} | {j['jobs']} | {j['failed']} | {j['produced']} | {j['seconds']:.0f} |")
        lines += ["", "## Entity counts", ""]
        lines += [f"- {k}: {v}" for k, v in sorted(d.stats.get("counts", {}).items())]
        lines += ["", "## Evidence", ""]
        if d.evidence:
            lines += ["Raw tool output behind this report. Check a file against its SHA-256 with "
                      f"`reconharness evidence {s.id} --verify`.", "",
                      "| ID | Module | SHA-256 | Bytes | File |", "|---|---|---|---|---|"]
            for ev in d.evidence:
                lines.append(f"| {_code(ev.id)} | {_md(ev.module)} | {_code(ev.sha256)} | {ev.size} | {_code(ev.path)} |")
        else:
            lines.append("No raw output was recorded for this scan.")
        lines += ["", "---", "Generated by reconharness. Findings are leads to verify, not confirmed vulnerabilities.", ""]
        return "\n".join(lines).encode()


_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Recon report: {{ s.target }}</title>
<style>
body{font:14px/1.5 system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1d1d1f}
h1{font-size:1.6rem}h2{margin-top:2rem;border-bottom:1px solid #ddd;padding-bottom:.3rem}
table{border-collapse:collapse;width:100%;font-size:13px}td,th{border:1px solid #e3e3e3;padding:4px 6px;
text-align:left;vertical-align:top;word-break:break-word}th{background:#f6f6f6}
.sev{display:inline-block;padding:1px 6px;border-radius:4px;font-size:12px;font-weight:600}
.critical,.high{background:#fde2e1;color:#8a1c1c}.medium{background:#fff1d6;color:#7a4b00}
.low{background:#e4f0ff;color:#1b4b8a}.info{background:#eee;color:#444}.muted{color:#666}
.cards{display:flex;gap:1rem;flex-wrap:wrap}.card{border:1px solid #e3e3e3;border-radius:8px;padding:.6rem 1rem}
.card b{display:block;font-size:1.4rem}
</style></head><body>
<h1>Recon report: {{ s.target }}</h1>
<p class="muted">Scan {{ s.id }} · playbook {{ s.playbook }} (max mode {{ s.max_mode.value }}) · {{ s.status.value }}
 · {{ s.created.strftime('%Y-%m-%d %H:%M UTC') }} · {{ '%.0f'|format(duration) }}s<br>
Scope: {{ s.scope_domains|join(', ') }}{% if s.scope_cidrs %}; {{ s.scope_cidrs|join(', ') }}{% endif %}</p>
<div class="cards">
<div class="card"><b>{{ a.subs|length }}</b>subdomains in scope</div>
<div class="card"><b>{{ a.live|length }}</b>live web endpoints</div>
<div class="card"><b>{{ a.by_type.get('ip', [])|length }}</b>IP addresses</div>
<div class="card"><b>{{ findings|length }}</b>findings</div></div>
{% if a.root and a.root.attrs %}<h2>Registration</h2><table>
<tr><th>Registrar</th><td>{{ a.root.attrs.get('registrar', '') }}</td></tr>
<tr><th>Registered</th><td>{{ a.root.attrs.get('registration', '') }}</td></tr>
<tr><th>Expires</th><td>{{ a.root.attrs.get('expiration', '') }}</td></tr>
<tr><th>Nameservers</th><td>{{ (a.root.attrs.get('nameservers') or [])|join(', ') }}</td></tr></table>{% endif %}
<h2>Findings</h2>{% if not findings %}<p>No findings from the enabled analyzers.</p>{% endif %}
{% for f in findings %}<p><span class="sev {{ f.severity.value }}">{{ f.severity.value }}</span>
<b>{{ f.title }}</b><br>{{ f.description }}<br><span class="muted">Based on: {{ f.entity_keys[:20]|join(', ') }}</span>
{% if f.evidence_ids %}<br><span class="muted">Evidence: {{ f.evidence_ids[:8]|join(', ') }}{% if f.evidence_ids|length > 8 %} and {{ f.evidence_ids|length - 8 }} more{% endif %}</span>{% endif %}</p>
{% endfor %}
<h2>Live web endpoints</h2>{% if a.live %}<table><tr><th>URL</th><th>Status</th><th>Title</th><th>Tech</th><th>Server</th></tr>
{% for e in a.live %}<tr><td>{{ e.value }}</td><td>{{ e.attrs.get('status', '') }}</td><td>{{ e.attrs.get('title', '') }}</td>
<td>{{ (e.attrs.get('tech') or [])|join(', ') }}</td><td>{{ e.attrs.get('webserver', '') }}</td></tr>{% endfor %}</table>
{% else %}<p>None found (or HTTP probing not enabled in this playbook).</p>{% endif %}
{% if a.services %}<h2>Open services</h2><table><tr><th>Service</th><th>Name</th><th>Product</th><th>TLS versions</th></tr>
{% for e in a.services %}<tr><td>{{ e.value }}</td><td>{{ e.attrs.get('service', '') }}</td>
<td>{{ e.attrs.get('product', '') }} {{ e.attrs.get('version', '') }}</td>
<td>{{ (e.attrs.get('tls_protocols') or [])|join(', ') }}</td></tr>{% endfor %}</table>{% endif %}
<h2>Subdomains in scope</h2><table><tr><th>Host</th><th>Resolves to</th><th>CNAME</th><th>Sources</th></tr>
{% for e in a.subs %}<tr><td>{{ e.value }}</td><td>{{ a.resolves.get(e.value, [])|join(', ') }}</td>
<td>{{ a.cnames.get(e.value, [])|join(', ') }}</td><td>{{ e.sources|join(', ') }}</td></tr>{% endfor %}</table>
<h2>Modules run</h2><table><tr><th>Module</th><th>Jobs</th><th>Failed</th><th>New entities</th><th>Seconds</th></tr>
{% for j in jobs %}<tr><td>{{ j.module }}</td><td>{{ j.jobs }}</td><td>{{ j.failed }}</td><td>{{ j.produced }}</td>
<td>{{ '%.0f'|format(j.seconds) }}</td></tr>{% endfor %}</table>
<h2>Evidence</h2>{% if evidence %}<p class="muted">Raw tool output behind this report. Check a file against its SHA-256 with
<code>reconharness evidence {{ s.id }} --verify</code>.</p>
<table><tr><th>ID</th><th>Module</th><th>SHA-256</th><th>Bytes</th><th>File</th></tr>
{% for ev in evidence %}<tr><td>{{ ev.id }}</td><td>{{ ev.module }}</td><td><code>{{ ev.sha256 }}</code></td><td>{{ ev.size }}</td>
<td>{{ ev.path }}</td></tr>{% endfor %}</table>{% else %}<p>No raw output was recorded for this scan.</p>{% endif %}
<p class="muted">Generated by reconharness. Findings are leads to verify, not confirmed vulnerabilities.</p>
</body></html>"""


class HtmlReporter(Reporter):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="report-html", name="HTML report", kind=ModuleKind.REPORTER)
    formats: ClassVar[set[str]] = {"html"}

    def __init__(self) -> None:
        self._tpl = Environment(autoescape=select_autoescape(default=True, default_for_string=True)).from_string(_HTML)

    async def render(self, report: ReportData, fmt: str) -> bytes:
        return self._tpl.render(s=report.scan, a=_assets(report), findings=report.findings, jobs=report.jobs,
                                evidence=report.evidence,
                                duration=report.stats.get("duration_seconds") or 0).encode()


class JsonReporter(Reporter):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="report-json", name="JSON export", kind=ModuleKind.REPORTER)
    formats: ClassVar[set[str]] = {"json"}

    async def render(self, report: ReportData, fmt: str) -> bytes:
        return json.dumps(report.model_dump(mode="json"), indent=2).encode()


REPORTERS = [MarkdownReporter(), HtmlReporter(), JsonReporter()]
