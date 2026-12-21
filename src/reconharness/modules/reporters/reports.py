"""Reporters: Markdown, HTML and JSON.

The report is an inventory, not only a list of findings: every subdomain, endpoint, address, email,
repository, secret and scanner match the scan recorded appears in a table of its own. Secrets are
stored redacted, so a report never carries a usable key.

All scan data is attacker-influenced (titles, banners, DNS records), so every value is
escaped: HTML through Jinja autoescape, Markdown by neutralising table/markup characters.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Any, ClassVar

from jinja2 import Environment, select_autoescape

from reconharness.modules.analyzers.exposure import ACCESS_LABEL, classify_access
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
    # A URL known only from a web archive was never requested by this scan: it gets a table of its own.
    archived = sorted((e for e in by_type.get("url", [])
                       if e.scope.value == "in" and e.attrs.get("archived") and e.attrs.get("status") is None),
                      key=lambda e: e.value)
    live = sorted((e for e in by_type.get("url", []) if e.scope.value == "in" and e not in archived),
                  key=lambda e: (str(e.attrs.get("status")), e.value))
    sev_counts = {s.value: 0 for s in Severity}
    for f in data.findings:
        sev_counts[f.severity.value] += 1
    root = next((e for e in by_type.get("domain", []) if e.value == data.scan.target), None)
    services = sorted((e for e in by_type.get("service", []) if e.scope.value == "in"),
                      key=lambda e: (e.value.rsplit(":", 1)[0], int(e.attrs.get("port", 0))))
    hosts_of_ip: dict[str, list[str]] = defaultdict(list)
    for host, addrs in resolves.items():
        for ip in addrs:
            hosts_of_ip[ip].append(host)
    ips = sorted(by_type.get("ip", []), key=lambda e: e.value)
    access = {e.value: classify_access(e) for e in live}
    open_urls = [e for e in live if access[e.value][0] == "open"]
    open_services = [e for e in services if e.attrs.get("open_access")]
    emails = sorted(by_type.get("email", []), key=lambda e: (e.scope.value != "in", e.value))
    repos = sorted(by_type.get("repository", []), key=lambda e: (_repo_relation(e), e.value))
    secrets = sorted((e for e in by_type.get("secret", []) if e.scope.value != "out"),
                     key=lambda e: (e.attrs.get("confidence") == "low", str(e.attrs.get("found_in")),
                                    str(e.attrs.get("repository") or e.attrs.get("file")),
                                    str(e.attrs.get("detector"))))
    vulns = sorted((e for e in by_type.get("vulnerability", []) if e.scope.value != "out"), key=lambda e: e.value)
    other_hosts = sorted((e for t in ("domain", "subdomain") for e in by_type.get(t, []) if e.scope.value != "in"),
                         key=lambda e: e.value)
    return {"services": services, "by_type": by_type, "resolves": resolves, "cnames": cnames, "subs": in_scope_subs,
            "live": live, "archived": archived, "sev_counts": sev_counts, "root": root, "ips": ips, "hosts_of_ip": hosts_of_ip,
            "access": access, "access_label": ACCESS_LABEL, "open_urls": open_urls, "open_services": open_services,
            "emails": emails, "repos": repos, "clouds": sorted(by_type.get("cloud", []), key=lambda e: ("OPEN" not in str(e.attrs.get("state")), e.value)),
            "secrets": secrets, "weak_secrets": sum(1 for e in secrets if e.attrs.get("confidence") == "low"), "vulns": vulns, "other_hosts": other_hosts,
            "orgs": sorted(by_type.get("organization", []), key=lambda e: e.value)}


def _repo_relation(e: Entity) -> str:
    return {"target": "Owned by the target, searched for secrets",
            "target-unscanned": "Owned by the target, not searched"}.get(str(e.attrs.get("ownership")),
                                                                         "Third party, mentions the target")


def _secret_confidence(e: Entity) -> str:
    return "Looks like plain text" if e.attrs.get("confidence") == "low" else "Key or credential format"


def _secret_where(e: Entity) -> str:
    a = e.attrs
    if a.get("found_in") == "repository":
        return f"{a.get('repository', '')} : {a.get('file', '')} line {a.get('line', '?')}"
    return f"{a.get('file', '')} line {a.get('line', '?')}"


def _evidence_refs(ids: list[str], limit: int = 8) -> tuple[list[str], int]:
    """The first few evidence ids for a finding, and how many were left out."""
    return ids[:limit], max(0, len(ids) - limit)


def _found_by(e: Entity) -> str:
    """The tools that reported this row, after duplicates were folded together."""
    return ", ".join(e.sources) or str(e.attrs.get("tool") or "")


def _by(e: Entity) -> str:
    return _md(_found_by(e), 60)


def _breakdown(row: dict[str, Any]) -> str:
    return ", ".join(f"{n} {t}" for t, n in row["by_type"].items())


def _tool_table_md(d: ReportData) -> list[str]:
    if not d.attribution:
        return []
    lines = ["## Which tool found what", "",
             "Each asset is counted for every tool that reported it. \"Only this tool\" counts the assets no other "
             "tool reported.", "",
             "| Tool | Assets | Only this tool | By kind | Findings | Runs | Failed |", "|---|---|---|---|---|---|---|"]
    for r in d.attribution:
        lines.append(f"| {_md(r['tool'])} | {r['assets']} | {r['only_this_tool']} | {_md(_breakdown(r), 200)} | "
                     f"{r['findings']} | {r['jobs']} | {r['failed']} |")
    return [*lines, ""]


class MarkdownReporter(Reporter):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="report-markdown", name="Markdown report", kind=ModuleKind.REPORTER)
    formats: ClassVar[set[str]] = {"md", "markdown"}

    async def render(self, report: ReportData, fmt: str) -> bytes:
        d = report
        a = _assets(d)
        s = d.scan
        lines = [
            f"# Recon report: {_md(s.name or s.target)}", "",
            *([f"- **Target:** {_md(s.target)}  "] if s.name else []),
            *([f"- **Description:** {_md(s.description, 2000)}  "] if s.description else []),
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
            f"- Archived URLs (not requested by this scan): **{len(a['archived'])}**",
            f"- IP addresses: **{len(a['ips'])}**",
            f"- Open services: **{len(a['services'])}**",
            f"- Endpoints answering without sign-in: **{len(a['open_urls'])}**; "
            f"services without a password: **{len(a['open_services'])}**",
            f"- Exposed secrets (redacted): **{len(a['secrets']) - a['weak_secrets']}**"
            + (f"; matches that look like plain text: **{a['weak_secrets']}**" if a["weak_secrets"] else ""),
            f"- Public repositories: **{len(a['repos'])}**",
            f"- Cloud resources named after the target: **{len(a['clouds'])}**",
            f"- Email addresses: **{len(a['emails'])}**",
            f"- Scanner matches: **{len(a['vulns'])}**",
            "- Findings: " + ", ".join(f"{k} {v}" for k, v in a["sev_counts"].items() if v) if d.findings
            else "- Findings: none", "",
        ]
        if any(d.merged.values()):
            lines[-1:] = [f"- Duplicates folded into one row: **{d.merged.get('assets', 0)}** assets, "
                          f"**{d.merged.get('findings', 0)}** findings", ""]
        lines += _tool_table_md(d)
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
                      "Based on: " + ", ".join(f"`{_md(k, 100)}`" for k in f.entity_keys[:20]), "",
                      f"Found by: **{_md(', '.join(f.found_by) or f.rule_id, 200)}**", ""]
            shown, more = _evidence_refs(f.evidence_ids)
            if shown:
                lines += ["Evidence: " + ", ".join(_code(i) for i in shown)
                          + (f" and {more} more" if more else ""), ""]
        lines += ["## Exposed keys and credentials", ""]
        if a["secrets"]:
            lines += ["Values are redacted: the hint is the first characters only. Treat each as compromised, "
                      "except rows marked as looking like plain text, which need one look to confirm.", "",
                      "| Kind | Hint | Length | Where | Commit | Found by | Confidence |", "|---|---|---|---|---|---|---|"]
            for e in a["secrets"]:
                lines.append(f"| {_md(e.attrs.get('name') or e.attrs.get('detector'), 50)} | {_md(e.attrs.get('hint'), 12)} | "
                             f"{_md(e.attrs.get('length'))} | {_md(_secret_where(e), 140)} | "
                             f"{_md(str(e.attrs.get('commit') or '')[:10])} | {_by(e)} | "
                             f"{_secret_confidence(e)} |")
        else:
            lines.append("None found in the repositories and pages this scan read.")
        lines += ["", "## Access without sign-in", ""]
        if a["open_urls"] or a["open_services"]:
            lines += ["| Endpoint or service | Why it is listed |", "|---|---|"]
            for e in a["open_services"]:
                lines.append(f"| {_md(e.value, 90)} | {_md(e.attrs.get('open_access'), 80)} |")
            for e in a["open_urls"]:
                lines.append(f"| {_md(e.value, 90)} | {_md(a['access'][e.value][1], 80)} |")
            lines += ["", "A web endpoint is listed when one anonymous request returned content with no sign-in "
                          "prompt. That is expected for public websites."]
        else:
            lines.append("No endpoint or service answered without sign-in (or probing was not enabled in this playbook).")
        lines += ["", "## Web endpoints", ""]
        if a["live"]:
            lines += ["| URL | Status | Access | Title | Tech | Server | Found by |", "|---|---|---|---|---|---|---|"]
            for e in a["live"]:
                lines.append(f"| {_md(e.value, 80)} | {_md(e.attrs.get('status'))} | "
                             f"{_md(ACCESS_LABEL[a['access'][e.value][0]])} | {_md(e.attrs.get('title'), 60)} | "
                             f"{_md(', '.join(map(str, e.attrs.get('tech') or [])), 60)} | "
                             f"{_md(e.attrs.get('webserver'), 30)} | {_by(e)} |")
        else:
            lines.append("None found (or HTTP probing not enabled in this playbook).")
        if a["archived"]:
            lines += ["", "## Archived URLs", "",
                      "Addresses the target served in the past, from the Wayback Machine. This scan did not request "
                      "them, so they may no longer exist. Query values are not kept; parameter names are.", "",
                      "| URL | Archived status | Last seen | Parameters | Source |", "|---|---|---|---|---|"]
            for e in a["archived"]:
                lines.append(f"| {_md(e.value, 110)} | {_md(e.attrs.get('archive_status') or '-')} | "
                             f"{_md(e.attrs.get('archive_last_seen') or '-')} | "
                             f"{_md(', '.join(map(str, e.attrs.get('params') or [])), 80)} | "
                             f"{_md(e.attrs.get('found_by'))} |")
        if a["services"]:
            lines += ["", "## Open services", "", "| Service | Name | Product | TLS versions | Access | Found by |",
                      "|---|---|---|---|---|---|"]
            for e in a["services"]:
                product = " ".join(str(e.attrs.get(k) or "") for k in ("product", "version")).strip()
                lines.append(f"| {_md(e.value, 80)} | {_md(e.attrs.get('service'), 30)} | {_md(product, 60)} | "
                             f"{_md(', '.join(e.attrs.get('tls_protocols') or []), 60)} | "
                             f"{_md(e.attrs.get('open_access') or '', 60)} | {_by(e)} |")
        lines += ["", "## Subdomains (in scope)", "", "| Host | Resolves to | CNAME | Found by |", "|---|---|---|---|"]
        for e in a["subs"]:
            lines.append(f"| {_md(e.value, 80)} | {_md(', '.join(a['resolves'].get(e.value, [])), 60)} | "
                         f"{_md(', '.join(a['cnames'].get(e.value, [])), 60)} | {_md(', '.join(e.sources), 60)} |")
        lines += ["", "## IP addresses", ""]
        if a["ips"]:
            lines += ["| Address | Hostnames | Scope | Found by |", "|---|---|---|---|"]
            for e in a["ips"]:
                lines.append(f"| {_md(e.value)} | {_md(', '.join(sorted(a['hosts_of_ip'].get(e.value, []))), 160)} | "
                             f"{e.scope.value} | {_md(', '.join(e.sources), 60)} |")
        else:
            lines.append("None recorded (DNS resolution is not part of a passive scan).")
        lines += ["", "## Email addresses", ""]
        if a["emails"]:
            lines += ["| Address | At an in-scope domain | Found by |", "|---|---|---|"]
            for e in a["emails"]:
                lines.append(f"| {_md(e.value, 100)} | {'yes' if e.scope.value == 'in' else 'no'} | "
                             f"{_md(', '.join(e.sources), 60)} |")
        else:
            lines.append("None found.")
        lines += ["", "## Public repositories", ""]
        if a["repos"]:
            lines += ["| Repository | Relation | Last push | Description | Files that mention the target | Found by |",
                      "|---|---|---|---|---|---|"]
            for e in a["repos"]:
                lines.append(f"| {_md(e.value, 90)} | {_repo_relation(e)} | {_md(str(e.attrs.get('pushed_at') or '')[:10])} | "
                             f"{_md(e.attrs.get('description'), 80)} | "
                             f"{_md(', '.join(e.attrs.get('files') or []), 300)} | {_by(e)} |")
        else:
            lines.append("None found (the GitHub collector did not run, or matched no organisation or code).")
        lines += ["", "## Cloud storage and apps", ""]
        if a["clouds"]:
            lines += ["Name matches on AWS, Azure and Google Cloud. A match shows the name exists, not who owns it.", "",
                      "| Address | Platform | State | Access | Found by |", "|---|---|---|---|---|"]
            for e in a["clouds"]:
                lines.append(f"| {_md(e.value, 120)} | {_md(e.attrs.get('platform'))} | {_md(e.attrs.get('state'), 60)} | "
                             f"{_md(e.attrs.get('access'))} | {_by(e)} |")
        else:
            lines.append("None found (the cloud search did not run, or no resource carries the target's name).")
        if a["vulns"]:
            lines += ["", "## Scanner matches", "", "| Check | Where | Severity | Found by |", "|---|---|---|---|"]
            for e in a["vulns"]:
                check, _, where = e.value.partition(" @ ")
                lines.append(f"| {_md(e.attrs.get('name') or check, 90)} | {_md(where, 90)} | "
                             f"{_md(e.attrs.get('severity') or '-')} | {_by(e)} |")
        if a["other_hosts"]:
            lines += ["", "## Other domains seen (out of scope, not contacted)", "", "| Host | Found by |", "|---|---|"]
            for e in a["other_hosts"]:
                lines.append(f"| {_md(e.value, 100)} | {_md(', '.join(e.sources), 60)} |")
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
<title>Recon report: {{ s.name or s.target }}</title>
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
<h1>Recon report: {{ s.name or s.target }}</h1>
{% if s.name %}<p><b>Target:</b> {{ s.target }}</p>{% endif %}
{% if s.description %}<p style="white-space:pre-wrap">{{ s.description }}</p>{% endif %}
<p class="muted">Scan {{ s.id }} · playbook {{ s.playbook }} (max mode {{ s.max_mode.value }}) · {{ s.status.value }}
 · {{ s.created.strftime('%Y-%m-%d %H:%M UTC') }} · {{ '%.0f'|format(duration) }}s<br>
Scope: {{ s.scope_domains|join(', ') }}{% if s.scope_cidrs %}; {{ s.scope_cidrs|join(', ') }}{% endif %}</p>
<div class="cards">
<div class="card"><b>{{ a.subs|length }}</b>subdomains in scope</div>
<div class="card"><b>{{ a.live|length }}</b>live web endpoints</div>
<div class="card"><b>{{ a.archived|length }}</b>archived URLs</div>
<div class="card"><b>{{ a.ips|length }}</b>IP addresses</div>
<div class="card"><b>{{ a.services|length }}</b>open services</div>
<div class="card"><b>{{ a.open_urls|length + a.open_services|length }}</b>without sign-in</div>
<div class="card"><b>{{ a.secrets|length - a.weak_secrets }}</b>exposed secrets</div>
<div class="card"><b>{{ a.repos|length }}</b>public repositories</div>
<div class="card"><b>{{ a.clouds|length }}</b>cloud resources</div>
<div class="card"><b>{{ a.emails|length }}</b>email addresses</div>
<div class="card"><b>{{ a.vulns|length }}</b>scanner matches</div>
<div class="card"><b>{{ findings|length }}</b>findings</div></div>
{% if a.root and a.root.attrs %}<h2>Registration</h2><table>
<tr><th>Registrar</th><td>{{ a.root.attrs.get('registrar', '') }}</td></tr>
<tr><th>Registered</th><td>{{ a.root.attrs.get('registration', '') }}</td></tr>
<tr><th>Expires</th><td>{{ a.root.attrs.get('expiration', '') }}</td></tr>
<tr><th>Nameservers</th><td>{{ (a.root.attrs.get('nameservers') or [])|join(', ') }}</td></tr></table>{% endif %}
{% if merged.get('assets') or merged.get('findings') %}<p class="muted">Duplicates folded into one row: {{ merged.get('assets', 0) }} assets, {{ merged.get('findings', 0) }} findings.</p>{% endif %}
{% if attribution %}<h2>Which tool found what</h2>
<p class="muted">Each asset is counted for every tool that reported it. "Only this tool" counts the assets no other tool reported.</p>
<table><tr><th>Tool</th><th>Assets</th><th>Only this tool</th><th>By kind</th><th>Findings</th><th>Runs</th><th>Failed</th></tr>
{% for r in attribution %}<tr><td><b>{{ r.tool }}</b></td><td>{{ r.assets }}</td><td>{{ r.only_this_tool }}</td><td>{{ breakdown(r) }}</td>
<td>{{ r.findings }}</td><td>{{ r.jobs }}</td><td>{{ r.failed }}</td></tr>{% endfor %}</table>{% endif %}
<h2>Findings</h2>{% if not findings %}<p>No findings from the enabled analyzers.</p>{% endif %}
{% for f in findings %}<p><span class="sev {{ f.severity.value }}">{{ f.severity.value }}</span>
<b>{{ f.title }}</b><br>{{ f.description }}<br><span class="muted">Based on: {{ f.entity_keys[:20]|join(', ') }}</span>
<br><span class="muted">Found by: <b>{{ f.found_by|join(', ') or f.rule_id }}</b></span>
{% if f.evidence_ids %}<br><span class="muted">Evidence: {{ f.evidence_ids[:8]|join(', ') }}{% if f.evidence_ids|length > 8 %} and {{ f.evidence_ids|length - 8 }} more{% endif %}</span>{% endif %}</p>
{% endfor %}
<h2>Exposed keys and credentials</h2>{% if a.secrets %}
<p class="muted">Values are redacted: the hint is the first characters only. Treat each as compromised, except rows marked as looking like plain text, which need one look to confirm.</p>
<table><tr><th>Kind</th><th>Hint</th><th>Length</th><th>Where</th><th>Commit</th><th>Found by</th><th>Confidence</th></tr>
{% for e in a.secrets %}<tr><td>{{ e.attrs.get('name') or e.attrs.get('detector', '') }}</td><td><code>{{ e.attrs.get('hint', '') }}</code></td>
<td>{{ e.attrs.get('length', '') }}</td><td>{{ where(e) }}</td><td><code>{{ (e.attrs.get('commit') or '')[:10] }}</code></td>
<td>{{ by(e) }}</td><td>{{ confidence(e) }}</td></tr>{% endfor %}</table>
{% else %}<p>None found in the repositories and pages this scan read.</p>{% endif %}
<h2>Access without sign-in</h2>{% if a.open_urls or a.open_services %}
<table><tr><th>Endpoint or service</th><th>Why it is listed</th></tr>
{% for e in a.open_services %}<tr><td>{{ e.value }}</td><td>{{ e.attrs.get('open_access', '') }}</td></tr>{% endfor %}
{% for e in a.open_urls %}<tr><td>{{ e.value }}</td><td>{{ a.access[e.value][1] }}</td></tr>{% endfor %}</table>
<p class="muted">A web endpoint is listed when one anonymous request returned content with no sign-in prompt. That is expected for public websites.</p>
{% else %}<p>No endpoint or service answered without sign-in (or probing was not enabled in this playbook).</p>{% endif %}
<h2>Web endpoints</h2>{% if a.live %}<table><tr><th>URL</th><th>Status</th><th>Access</th><th>Title</th><th>Tech</th><th>Server</th><th>Found by</th></tr>
{% for e in a.live %}<tr><td>{{ e.value }}</td><td>{{ e.attrs.get('status', '') }}</td><td>{{ a.access_label[a.access[e.value][0]] }}</td>
<td>{{ e.attrs.get('title', '') }}</td>
<td>{{ (e.attrs.get('tech') or [])|join(', ') }}</td><td>{{ e.attrs.get('webserver', '') }}</td><td>{{ by(e) }}</td></tr>{% endfor %}</table>
{% else %}<p>None found (or HTTP probing not enabled in this playbook).</p>{% endif %}
{% if a.archived %}<h2>Archived URLs</h2>
<p class="muted">Addresses the target served in the past, from the Wayback Machine. This scan did not request them, so they may no longer exist. Query values are not kept; parameter names are.</p>
<table><tr><th>URL</th><th>Archived status</th><th>Last seen</th><th>Parameters</th><th>Source</th></tr>
{% for e in a.archived %}<tr><td>{{ e.value }}</td><td>{{ e.attrs.get('archive_status') or '-' }}</td>
<td>{{ e.attrs.get('archive_last_seen') or '-' }}</td><td>{{ (e.attrs.get('params') or [])|join(', ') }}</td>
<td>{{ e.attrs.get('found_by', '') }}</td></tr>{% endfor %}</table>{% endif %}
{% if a.services %}<h2>Open services</h2><table><tr><th>Service</th><th>Name</th><th>Product</th><th>TLS versions</th><th>Access</th><th>Found by</th></tr>
{% for e in a.services %}<tr><td>{{ e.value }}</td><td>{{ e.attrs.get('service', '') }}</td>
<td>{{ e.attrs.get('product', '') }} {{ e.attrs.get('version', '') }}</td>
<td>{{ (e.attrs.get('tls_protocols') or [])|join(', ') }}</td><td>{{ e.attrs.get('open_access', '') }}</td><td>{{ by(e) }}</td></tr>{% endfor %}</table>{% endif %}
<h2>Subdomains in scope</h2><table><tr><th>Host</th><th>Resolves to</th><th>CNAME</th><th>Found by</th></tr>
{% for e in a.subs %}<tr><td>{{ e.value }}</td><td>{{ a.resolves.get(e.value, [])|join(', ') }}</td>
<td>{{ a.cnames.get(e.value, [])|join(', ') }}</td><td>{{ e.sources|join(', ') }}</td></tr>{% endfor %}</table>
<h2>IP addresses</h2>{% if a.ips %}<table><tr><th>Address</th><th>Hostnames</th><th>Scope</th><th>Found by</th></tr>
{% for e in a.ips %}<tr><td>{{ e.value }}</td><td>{{ a.hosts_of_ip.get(e.value, [])|sort|join(', ') }}</td><td>{{ e.scope.value }}</td>
<td>{{ e.sources|join(', ') }}</td></tr>{% endfor %}</table>
{% else %}<p>None recorded (DNS resolution is not part of a passive scan).</p>{% endif %}
<h2>Email addresses</h2>{% if a.emails %}<table><tr><th>Address</th><th>At an in-scope domain</th><th>Found by</th></tr>
{% for e in a.emails %}<tr><td>{{ e.value }}</td><td>{{ 'yes' if e.scope.value == 'in' else 'no' }}</td>
<td>{{ e.sources|join(', ') }}</td></tr>{% endfor %}</table>{% else %}<p>None found.</p>{% endif %}
<h2>Public repositories</h2>{% if a.repos %}<table><tr><th>Repository</th><th>Relation</th><th>Last push</th><th>Description</th><th>Files that mention the target</th><th>Found by</th></tr>
{% for e in a.repos %}<tr><td>{{ e.value }}</td><td>{{ repo_relation(e) }}</td>
<td>{{ (e.attrs.get('pushed_at') or '')[:10] }}</td><td>{{ e.attrs.get('description', '') }}</td>
<td>{{ (e.attrs.get('files') or [])|join(', ') }}</td><td>{{ by(e) }}</td></tr>{% endfor %}</table>
{% else %}<p>None found (the GitHub collector did not run, or matched no organisation or code).</p>{% endif %}
<h2>Cloud storage and apps</h2>{% if a.clouds %}
<p class="muted">Name matches on AWS, Azure and Google Cloud. A match shows the name exists, not who owns it.</p>
<table><tr><th>Address</th><th>Platform</th><th>State</th><th>Access</th><th>Found by</th></tr>
{% for e in a.clouds %}<tr><td>{{ e.value }}</td><td>{{ e.attrs.get('platform', '') }}</td><td>{{ e.attrs.get('state', '') }}</td>
<td>{{ e.attrs.get('access', '') }}</td><td>{{ by(e) }}</td></tr>{% endfor %}</table>
{% else %}<p>None found (the cloud search did not run, or no resource carries the target's name).</p>{% endif %}
{% if a.vulns %}<h2>Scanner matches</h2><table><tr><th>Check</th><th>Where</th><th>Severity</th><th>Found by</th></tr>
{% for e in a.vulns %}<tr><td>{{ e.attrs.get('name') or e.value.partition(' @ ')[0] }}</td><td>{{ e.value.partition(' @ ')[2] }}</td>
<td>{{ e.attrs.get('severity') or '-' }}</td><td>{{ by(e) }}</td></tr>{% endfor %}</table>{% endif %}
{% if a.other_hosts %}<h2>Other domains seen (out of scope, not contacted)</h2><table><tr><th>Host</th><th>Found by</th></tr>
{% for e in a.other_hosts %}<tr><td>{{ e.value }}</td><td>{{ e.sources|join(', ') }}</td></tr>{% endfor %}</table>{% endif %}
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
                                where=_secret_where, confidence=_secret_confidence, repo_relation=_repo_relation,
                                evidence=report.evidence, by=_found_by, breakdown=_breakdown,
                                attribution=report.attribution, merged=report.merged,
                                duration=report.stats.get("duration_seconds") or 0).encode()


class JsonReporter(Reporter):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="report-json", name="JSON export", kind=ModuleKind.REPORTER)
    formats: ClassVar[set[str]] = {"json"}

    async def render(self, report: ReportData, fmt: str) -> bytes:
        return json.dumps(report.model_dump(mode="json"), indent=2).encode()


REPORTERS = [MarkdownReporter(), HtmlReporter(), JsonReporter()]
