# reconharness

Modular, model-agnostic OSINT recon platform. A small kernel loads plug-in modules, runs open-source
recon tools in hardened Docker containers **in parallel**, builds an entity graph, turns it into
evidence-backed findings, and writes reports. Drive it from the **web UI**, the **CLI** or any
**MCP client** (Claude Desktop, Cursor, local agents).

> Milestone 3: SDK + kernel + web UI + CLI + MCP server, 37 collectors (30 run inside a Kali image:
> 16 passive, 10 standard, 11 active), 12 analyzers, Markdown/HTML/JSON reports, an egress guard on every
> tool container, PostgreSQL or SQLite storage, and user accounts with roles. The job queue, the AI
> harness and web search come later.

## Quick start (Linux server)

Requirements: Python 3.12+, [uv](https://docs.astral.sh/uv/), Docker.

```bash
cd reconharness
uv sync --extra dev          # creates .venv with all dependencies
uv run reconharness pull     # pulls ProjectDiscovery images and builds the reconharness Kali image
uv run reconharness modules  # shows which modules are ready

# Passive only: third-party data, nothing sent to the target
uv run reconharness scan example.com -p passive-domain

# Standard: passive + DNS resolution + one HTTP request per host (needs permission)
uv run reconharness scan example.com --i-am-authorized

# Active: standard + port scan, TLS checks, content discovery and vulnerability scans
uv run reconharness scan example.com --i-am-authorized --active

# PostgreSQL (optional; without it data goes to one SQLite file)
uv run reconharness db up                 # local PostgreSQL in Docker, config switched to it
uv run reconharness db migrate-sqlite     # copy existing SQLite data across (once)

# Web UI on http://127.0.0.1:8765: create the first admin, then sign in
uv run reconharness user add <name> --role admin
uv run reconharness serve
```

Reports land in `~/.reconharness/reports/<scan_id>/` (`report.md`, `report.html`; add `-f md,html,json`).

Other commands: `scans`, `findings <scan_id>`, `report <scan_id> --fmt html --out r.html`, `playbooks`, `mcp`,
`evidence <scan_id> [--verify]`, `audit [--scan <scan_id>] [--verify]`, `db status|up|stop|migrate-sqlite`,
`user add|list|passwd|role|disable|enable`.

## How a scan runs

1. The target is validated strictly (IDNA hostname, no shell metacharacters ever reach a command).
2. The root domain enters the graph as an in-scope `domain` entity.
3. The scheduler queues every collector that consumes that entity type, if the playbook allows it,
   the policy allows its mode (passive < light < active), and it hasn't already run on that entity.
4. Jobs run **in parallel** under a global worker limit and per-module concurrency limits.
   Batch tools (dnsx, httpx) collect inputs for 1.5 s or up to their batch size, then run once.
5. Raw output is saved as evidence (content-addressed, under `~/.reconharness/evidence/`), parsed into
   entities and relations, normalised and deduplicated.
6. New **in-scope** entities trigger the next collectors (up to the playbook's `max_depth` and
   `job_budget`). Out-of-scope entities (CDN IPs, third-party CNAME targets) are stored but never expanded.
7. When nothing is pending, analyzers turn the graph into findings; reporters render them.

## Evidence and audit

Every entity is linked to the raw tool output it was parsed from, and every finding carries the evidence ids
of the entities it is based on. Reports list each evidence file with its SHA-256;
`reconharness evidence <scan_id> --verify` re-hashes the files and flags anything missing or modified.

Every scan, job, policy denial, cancel, report and MCP evidence read is written to an audit log with the OS
user and interface (`cli`, `mcp`) that caused it. Entries are hash-chained, so an edited or removed entry is
detected by `reconharness audit --verify`. The log is tamper-evident, not tamper-proof: someone who can write
to the database can still drop the newest entries or rebuild the chain, so forward it to an external sink if
you need stronger guarantees. Scans run before this feature have no evidence links or audit entries.

## What the report contains

The report is an inventory of everything the scan recorded, not only the findings. Markdown, HTML and
JSON carry the same data.

| Section | Contents |
|---|---|
| Findings | Analyzer results, with the entities and evidence each is based on |
| Exposed keys and credentials | Kind, redacted hint, length, file, line and commit of every secret found |
| Access without sign-in | Endpoints that answered an anonymous request with content; services that accept a connection without a password |
| Web endpoints | Every in-scope URL with status, sign-in state, title, technology. Archived URLs are listed and marked as not requested by the scan |
| Open services | Every open port with product, TLS versions, and whether it answers without a password |
| Subdomains, IP addresses, Email addresses | Every one recorded, with what it resolves to and which sources reported it |
| Public repositories | The target's own repositories, and third-party code that mentions its domains with the matching files |
| Cloud storage and apps | AWS, Azure and Google Cloud resources named after the target, and whether each is open. Name matches: ownership is not confirmed |
| Scanner matches | Every nuclei and nikto match with where it matched, plus allowed zone transfers and subdomains open to takeover |
| Other domains seen | Out-of-scope and look-alike domains, listed and never contacted |

**Secrets are redacted before they are stored.** The scanners keep the first four characters and the
length; the full value never leaves the tool container, so the database, the evidence files and the
report cannot leak a usable key. Found keys are not tested against the provider.

**Sign-in state** is judged from one ordinary response: status code, where a redirect points, the page
title, and whether the page has a password field. "Answers without sign-in" is normal for a public
website; the report lists every such endpoint so each can be confirmed as intended, and raises the ones
whose name or title suggests they are not public (admin, staging, dashboard and similar).

**GitHub.** An organisation counts as the target's only when its own profile names an in-scope domain
as its website or email. Of its repositories, the 40 most recently pushed non-forks are searched for
secrets (`module_config: {github: {max_scanned_repos: 40}}`); the rest are listed. Third-party
repositories that mention the target are listed with the matching files and are not scanned. Code
search needs a token: add `github_token: <token>` to `secrets.yaml` (a token with no scopes is
enough). Without one, only the organisation lookup runs, at 60 requests an hour.

Not covered: passwords from breach data (needs a licensed source), secrets in third-party
repositories, and repositories larger than the 256 MB work area.

## Scan depth and the active switch

| Depth | What reaches the target | Needs |
|---|---|---|
| Passive | Nothing. Third-party data only. | – |
| Standard | DNS lookups and one ordinary web request per host. | "I am authorised" |
| Active | Port scan, TLS handshakes, thousands of crafted web requests per site. | "I am authorised" **and** active scanning switched on for that scan |

Active scanning is one switch on the New scan form in the UI and one flag (`--active`) in the CLI. It is off
by default and is decided per scan. The engine checks both conditions when the scan is created, so no
interface can skip them; a refused start is written to the audit log as `scan.denied`, and an accepted one
records `active_opt_in: true` with who started it. MCP clients can never start an active scan, whatever
`mcp_max_mode` says. Set `allow_active: false` in the config to switch it off for the whole installation.

Active tools exclude denial-of-service, brute-force and fuzzing checks, but they are loud: expect entries
in the target's logs and alerts from its monitoring. Scanner output is a lead to confirm by hand.

## Web UI

`reconharness serve` starts one FastAPI app on `127.0.0.1:8765`. Sign in with a username and password.
Pages: **Scans**, **New scan** (target, scope, depth, the active switch, the permission box), a scan page
(findings, assets, live activity per tool, raw evidence with integrity state, reports), **Tools**,
**Audit log**, **Users** (admins) and your account (change password).

- Every API call needs a signed-in session; state-changing calls also need a custom header and a
  same-origin `Origin`, so another site open in the browser cannot start a scan.
- Host header check (DNS rebinding), strict Content-Security-Policy, no inline script or style.
- Scan data is target-controlled text: the page writes it with `textContent` only, and HTML reports open
  with a `sandbox` policy.
- Scans run inside the server process: stopping the server stops them (their containers are removed and
  the scan is marked cancelled). `--host 0.0.0.0` exposes it to the network without TLS, so passwords
  and session cookies cross the network in clear text; keep it behind a VPN or a TLS proxy.

### Users and roles

| Role | Can do |
|---|---|
| `viewer` | Read scans, findings, evidence, reports, tools and the audit log. |
| `tester` | Everything a viewer can, plus start and stop scans (passive, standard and active). |
| `admin` | Everything a tester can, plus add users, change roles, reset passwords, disable accounts. |

Create the first admin on the server with `reconharness user add <name> --role admin` (it asks for the
password); after that admins manage users from the **Users** page. The rules are enforced on the server
for every call:

- Passwords: at least 12 characters, stored as salted scrypt hashes (N=2^17), never logged.
- Five wrong passwords lock the account for 15 minutes; sign-in attempts are also limited to 10 a minute
  per client address.
- Sessions are random tokens in an `HttpOnly`, `SameSite=Strict` cookie. The database stores only the
  token's SHA-256. A session ends after 12 hours, or after 2 hours without use.
- Changing a password, changing a role or disabling a user ends that user's sessions at once.
- The last enabled admin cannot be disabled or demoted.
- Sign-ins, failures, sign-outs and every account change are in the audit log, and a scan's audit
  entries carry the name of the user who started it.

The CLI and the MCP server do not sign in. They run as the operating-system user on the machine that
holds the database credentials, and the audit log records them under that name. Anyone with a shell on
that machine and read access to `secrets.yaml` has full access; the roles above govern the web UI.

## Database

Without configuration, everything is stored in one SQLite file (`~/.reconharness/reconharness.db`):
no server, right for one tester on one machine. Set `database_url` to use PostgreSQL, which lets the
UI, the CLI and several testers share one set of results.

```bash
reconharness db up               # start a local PostgreSQL 16 container and write database_url
reconharness db migrate-sqlite   # copy the SQLite data into the (empty) PostgreSQL database
reconharness db status           # backend, schema version, row counts, audit chain check
reconharness db stop             # stop the container; data stays in the reconharness-pgdata volume
```

- `db up` binds PostgreSQL to `127.0.0.1:54329` only, generates its password into `secrets.yaml`
  (`db_password`) and never prints it. The container restarts with Docker.
- For a shared server, set `database_url: postgresql://user@host:5432/dbname` yourself and put the
  password in `secrets.yaml` as `db_password` (or `RH_SECRET_DB_PASSWORD`). Use TLS (`?sslmode=require`)
  when the server is on another machine.
- `migrate-sqlite` reads a snapshot of the SQLite file and never changes it, copies everything in one
  transaction, then checks row counts and the audit hash chain. It refuses a database that already holds
  data. Sessions are not copied. The SQLite file stays as a backup.
- The schema is versioned (`schema_version` table); upgrades are applied on start, under a lock.
- Evidence files stay on disk under `~/.reconharness/evidence`; the database holds their paths and
  hashes. Back up the database and that folder together.
- Timestamps and JSON are stored as text in both databases so that audit hashes stay valid across a move.

## Built-in modules

| Module | Kind | Mode | Consumes → produces |
|---|---|---|---|
| `crtsh` | Python collector | passive | domain → subdomain, email |
| `rdap` | Python collector | passive | domain → registrar, dates, nameservers |
| `archiveurls` | Python collector | passive | domain → pages and API paths the target served in the past, from the Wayback Machine index (does the job of gau, whose Kali package cannot read the current index). Query values are dropped; parameter names are kept |
| `github` | Python collector | passive | domain → the target's public repositories, and other public code that mentions its domains |
| `gitleaks` | Kali image | passive | the target's own repository → secrets in its full history (redacted) |
| `websecrets` | Kali image | light | site root url → keys and credentials in the page and its scripts (redacted) |
| `trufflehog` | Kali image | passive | the target's own repository → secrets by a second scanner (redacted, never verified against the provider) |
| `findomain` | Kali image | passive | domain → subdomains |
| `cloudenum` | Kali image | passive | domain → cloud storage and apps named after the target |
| `fierce` | Kali image | light | domain → hosts from about 1,600 common names; reports an allowed zone transfer |
| `dnsenum` | Kali image | light | domain → name servers, mail servers, zone transfer contents, common host names |
| `subjack` | Kali image | light | domain, subdomain → hosts pointing at an unclaimed third-party service |
| `katana` | Kali image | active | site root url → pages, files and API paths, two links deep |
| `paramspider` | Kali image | passive | domain → archived URLs that carried query parameters |
| `s3scanner` | Kali image | passive | domain → S3 buckets named after the target, and what anyone can read or write |
| `massdns` | Kali image | light | domain → hosts from 20,000 common names (skipped on wildcard DNS) |
| `wpscan` | Kali image | active | site root url → WordPress version, theme, plugins, user names, exposed backups (no API token: no vulnerability lookup) |
| `sslyze` | Kali image | active | domain, subdomain → old TLS versions and known TLS weaknesses on port 443 |
| `lbd` | Kali image | active | site root url → whether the site is load balanced |
| `parsero` | Kali image | active | site root url → paths listed in robots.txt that answer |
| `subfinder` | Docker tool | passive | domain → subdomain |
| `dnsx` | Docker tool | light | domain/subdomain → ip, CNAME |
| `httpx` | Docker tool | light | domain/subdomain → url (status, title, tech) |
| `amass` | Kali image | light | domain → subdomain (slow; resolves names through public DNS, so not passive). Switched off in the standard playbook because of its runtime; runs in active scans |
| `theharvester` | Kali image | passive | domain → subdomain, email, ip |
| `assetfinder` | Kali image | passive | domain → subdomain |
| `dnsrecon` | Kali image | light | domain → A/AAAA/CNAME/NS/MX records |
| `wafw00f` | Kali image | active | url → WAF vendor (sends attack-style test strings, so active scans only) |
| `whois` | Kali image | passive | domain → registrant organisation, contact emails, nameservers |
| `sublist3r` | Kali image | passive | domain → subdomain |
| `dnstwist` | Kali image | passive | domain → registered lookalike domains (kept out of scope) |
| `whatweb` | Kali image | light | url → web technologies |
| `nmap` | Kali image | **active** | domain/subdomain → service (top 100 TCP ports, connect scan, service banners) |
| `sslscan` | Kali image | **active** | domain/subdomain → service (TLS versions, weak ciphers, certificate state) |
| `ffuf` | Kali image | **active** | site root url → url (about 4,600 common paths, 40 requests a second) |
| `nikto` | Kali image | **active** | site root url → vulnerability (web server checks, 10 minutes per site) |
| `nuclei` | Kali image | **active** | site root url → vulnerability (templates baked into the image, low severity and up) |
| `takeover-candidates` | analyzer | – | CNAMEs to takeover-prone services |
| `interesting-hosts` | analyzer | – | dev/staging/admin/vpn-style hostnames |
| `exposed-panels` | analyzer | – | Jenkins, Kibana, phpMyAdmin, directory listings… |
| `lookalike-domains` | analyzer | – | Registered typosquat / homoglyph domains |
| `exposed-services` | analyzer | – | Open ports; databases and remote administration called out |
| `weak-tls` | analyzer | – | Deprecated TLS versions, weak ciphers, expired or self-signed certificates |
| `scanner-results` | analyzer | – | nuclei and nikto matches grouped by check, at the tool's severity |
| `report-markdown`, `report-html`, `report-json` | reporters | – | – |

## The Kali image

Kali tools run in `reconharness/kali:latest`, built locally from
`src/reconharness/modules/docker/kali/Dockerfile` (`kalilinux/kali-rolling` + the tool packages,
unprivileged user). `reconharness pull` builds it the first time; `reconharness pull --rebuild` refreshes
the tools. Each job still gets its own throwaway, locked-down container. To add another Kali tool, add its
package to the Dockerfile and write a manifest with `image: reconharness/kali:latest` and `build: kali`,
and state its network needs with `egress:` (see Egress guard).

Tools that write results to a file use `{{output_dir}}` in the command and `output.file` in the manifest.

The image also holds the active tools and a copy of the nuclei templates, so a scan never downloads code
at run time; `reconharness pull --rebuild` refreshes both. masscan is not included: it needs raw sockets,
which the sandbox removes (`--cap-drop=ALL`). nmap runs as a TCP connect scan for the same reason.
`input.match` in a manifest narrows a tool to some values of a type (the site scanners take root URLs only).

## Adding a tool without code

Drop a YAML manifest in `~/.reconharness/modules/`. Example:

```yaml
id: my-assetfinder                        # must not reuse a built-in id
name: assetfinder
mode: passive
runtime: {type: docker, image: your-registry/assetfinder:1.0}
input: {type: domain}
command: ["--subs-only", "{{target}}"]     # argv list, never a shell string
produces: [subdomain]
output:
  format: lines                           # jsonl | json | lines | regex
  map:
    - entity: subdomain
      value: "$.line"
limits: {timeout: 600, memory: 256m, concurrency: 2}
```

Placeholders: `{{target}}` (single input), `{{input_file}}` (batch, one value per line; set
`input.batch: true`) and `{{output_dir}}` (for tools that write a result file; set `output.file`).
Mapping items can use `where: {type: A}` (or `where_not`) to filter records, `transform: {split: ":", index: 0}`
to clean values and `"$.plugins[keys]"` to take the key names of an object. Unmapped output is still kept as `artifact` entities, so nothing is lost.

Python modules: subclass `Collector`, `Parser`, `Analyzer` or `Reporter` from `reconharness.sdk` and
register them through the `reconharness.modules` entry point in your package.

## MCP

```json
{
  "mcpServers": {
    "reconharness": { "command": "uv", "args": ["--directory", "/opt/reconharness", "run", "reconharness", "mcp"] }
  }
}
```

Tools: `list_playbooks`, `list_modules`, `recon_start`, `recon_status`, `recon_cancel`, `graph_query`,
`get_findings`, `get_evidence`, `report_generate`. Scans run in the background; poll with `recon_status`.
MCP clients can only start playbooks up to `mcp_max_mode` (default **passive**), set by you in
`~/.reconharness/config.yaml`; a model cannot raise it. Above passive, `recon_start` also needs
`user_confirmed_authorized=true`. Active scans cannot be started over MCP at all.

## Configuration

`~/.reconharness/config.yaml` (all optional):

```yaml
max_workers: 8
database_url: null           # unset: SQLite file. postgresql://user@host:port/dbname for PostgreSQL
default_playbook: standard-domain
mcp_max_mode: passive        # passive | light | active (active scans still cannot start over MCP)
allow_active: true           # false: nobody can start an active scan from this installation
ui_host: 127.0.0.1
ui_port: 8765
docker_network: null         # Docker network the tool containers attach to (default bridge if unset)
egress: enforce              # enforce | off (off: tool containers get unrestricted network access)
egress_allow_private: false  # true: private addresses are reachable (internal tests, labs)
extra_module_dirs: []
extra_playbook_dirs: []
```

Secrets: `~/.reconharness/secrets.yaml` (chmod 600) or `RH_SECRET_<NAME>` environment variables.
A module only receives the secrets its manifest declares (enforced by the kernel for every module kind);
tool containers get them as environment variables, never on the command line. `db_password` is used
for the database connection only and is never passed to a module. `secrets.yaml` is plain text:
protect it with file permissions and disk encryption.

## Security model

- Argv-only process execution; targets validated before use.
- Every tool container: `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, PID/memory/CPU limits,
  tmpfs `/tmp`, input mounted read-only. Output size and run time are capped.
- Scope enforced in code: only in-scope entities are expanded; shared IPs need an explicit `--cidr`.
- Cancelling a scan, hitting the time budget or the output cap removes the running tool containers.
- Reports escape all scan data (HTML autoescape + CSP; Markdown neutralised), because titles and DNS
  records are attacker-controlled.
- MCP responses label scan data as untrusted.
- Scans that touch the target need an authorisation statement; active scans need a second, per-scan
  decision. Both are checked by the engine and audited.
- Egress guard on every tool container: scope is enforced on the network too, not only by what the
  engine hands each tool (see below).
- Web UI access needs a user account; roles are checked on the server for every call (see Users and roles).

## Egress guard

Every tool container runs behind a firewall that the kernel sets up for that one job. A small guard
container (`reconharness/egress`, built by `reconharness pull`) owns the network namespace and installs
iptables rules with default deny; the tool container joins that namespace with every capability dropped,
so it cannot change them. If the guard cannot be put in place, the tool is not started.

Each manifest declares what its tool may reach (`egress:`):

| Profile | Reaches | Used by |
|---|---|---|
| `internet` | Any public address. | Passive data-source tools, amass, subjack |
| `dns` | Port 53 only, to any public resolver or nameserver. | dnsx, dnsrecon |
| `targets` | Only the addresses of the in-scope hosts that job was given, plus in-scope `--cidr` ranges. | httpx, whatweb and all eleven active tools |

- **Built from the job's inputs.** The guard resolves the job's hosts itself, allows exactly those
  addresses and pins them in the container's hosts file, so the tool and the firewall agree. A redirect,
  a template or a banner cannot send a tool to another host.
- **Private addresses are refused** for every profile: RFC 1918, loopback, link-local (cloud metadata)
  and carrier-grade NAT. An in-scope name that points at `10.x` or at this machine is not contacted
  unless its range is in scope (`--cidr`) or `egress_allow_private: true` is set.
- **Audited.** Each `job.finished` entry records the profile, the addresses that were allowed, names
  that did not resolve, and the packets and destinations the guard blocked. Blocked traffic also shows
  in the scan's live activity.
- **Limits.** The four Python collectors (`crtsh`, `rdap`, `archiveurls`, `github`) run in the reconharness process and call one
  fixed service each; they are not behind the guard. Passive tools may reach any public address, which
  includes the target's own: "passive" is a property of the tool, not something the network can prove.
  A tool run as a local binary instead of in Docker cannot be guarded, so only `internet`-profile tools
  may run that way. Allowed addresses are fixed when the job starts; a host whose address changes
  mid-run is missed. Rules are per IP address, so another site on the same address is reachable.
- `egress: off` in the config removes the guard. The UI then shows a warning on the New scan page and
  every scan's audit entry records it.

## Layout

```
src/reconharness/
  sdk/          public contracts: models, entity types, module interfaces, tool manifest schema
  core/         kernel: registry, event bus, scheduler/engine, policy, store (SQLite + PostgreSQL),
                auth (users, roles, sessions), audit, runner, config
  modules/      built-in modules (import only from sdk): collectors, parsers, analyzers, reporters,
                manifests/*.yaml, playbooks/*.yaml
  interfaces/   CLI, MCP server, REST API (api.py), database admin (dbadmin.py) and the web UI (web/)
tests/
```

Dependency rule (enforced with import-linter): `modules → sdk ← core`; the kernel never imports modules.

## Development

```bash
uv sync --extra dev
uv run pytest                    # SQLite
# the same suite against PostgreSQL (a database whose name contains "test"; it is emptied per test):
RH_TEST_DATABASE_URL=postgresql://reconharness@127.0.0.1:54329/reconharness_test \
  RH_TEST_DATABASE_PASSWORD=... uv run pytest
uv run ruff check src tests
```

Only scan targets you are authorised to assess.
