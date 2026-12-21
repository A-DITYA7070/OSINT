# reconharness

reconharness is an OSINT and reconnaissance platform for authorised security assessments. Give it a
root domain and it maps what that organisation exposes to the internet, then reports every asset and
exposure it found with the evidence behind it.

**What it finds**

- Subdomains, IP addresses, DNS records and registration details
- Web endpoints, with status, technology and whether they answer without sign-in
- Open services and scanner matches (active scans only)
- Exposed keys and credentials in public repositories and served pages, stored redacted
- Public repositories, cloud storage named after the target, email addresses, archived URLs

**How it works**

- **37 built-in collectors** run open-source recon tools in hardened Docker containers, in parallel.
  30 run inside a Kali image. Each is passive, standard or active.
- **The assessor sets the scan level.** Passive sends nothing to the target. Standard adds DNS lookups
  and one web request per host. Active adds port, TLS, content and vulnerability scans. The choice is
  made per scan and written to the audit log.
- **One row per asset.** Results from overlapping tools are merged, and every asset and finding shows
  which tools found it.
- **Evidence and audit.** Raw tool output is kept content-addressed; every action is in a hash-chained
  audit log.
- **AI assistant, any model.** A local model (Ollama by default), any OpenAI-compatible endpoint, or
  Claude drives the same tool set in plain language, reviews finished scans, and runs search-engine
  reconnaissance. No model is required for scanning.
- **Open to other tools.** A tool is added with one YAML manifest. External MCP servers such as
  osint-mcp plug into the assistant.
- **Three ways in:** web UI with user accounts and roles, CLI, and an MCP server for any MCP client.
- **Storage:** PostgreSQL or a single SQLite file.

Use it only on targets you are authorised to assess.

## Quick start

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

Other commands: `ask`, `chat`, `scans`, `findings <scan_id>`, `report <scan_id> --fmt html --out r.html`, `playbooks`, `mcp`,
`evidence <scan_id> [--verify]`, `audit [--scan <scan_id>] [--verify]`, `db status|up|stop|migrate-sqlite`,
`user add|list|passwd|role|disable|enable`.

## How to use

### 1. Set up (once)

Requirements: Python 3.12+, [uv](https://docs.astral.sh/uv/) and Docker (Docker Desktop on Windows).
For the AI assistant, [Ollama](https://ollama.com) with a tool-capable model.

```bash
uv sync --extra dev                         # Python dependencies into .venv
uv run reconharness pull                    # tool images; builds the Kali image (several minutes)
uv run reconharness db up                   # optional: PostgreSQL in Docker instead of SQLite
uv run reconharness user add <name> --role admin   # your account; you choose the password
ollama pull llama3.1:8b                     # optional: a local model for the assistant
```

On Windows, run the same commands in a terminal in the project folder, or call the program directly:
`.venv\Scripts\reconharness.exe <command>`.

### 2. Start the server

```bash
uv run reconharness serve                   # web UI on http://127.0.0.1:8765
```

Docker must be running. Sign in with the account from step 1.

### 3. Run a scan

In the UI, open **New scan**:

1. Give the scan a name and description (optional), and enter the root domain.
2. Add extra in-scope domains or hosts to leave out, if any.
3. Choose the depth: **Passive** or **Standard**, and switch on **Active scanning** when the
   engagement allows it. Standard and active scans ask you to confirm you are authorised.
4. Optionally tick **AI review when the scan finishes**.
5. Start. The scan page updates live.

The same from the command line:

```bash
uv run reconharness scan example.com -p passive-domain --name "Q1 external review"
uv run reconharness scan example.com --i-am-authorized             # standard
uv run reconharness scan example.com --i-am-authorized --active    # active
```

### 4. Read the results

On the scan page:

- **Tiles** count each kind of asset; select one to list every item.
- **Findings** lists what the analyzers and the AI review flagged, highest severity first.
- **Assets** lists everything found, one row per asset, with a filter by type, scope, text and tool.
- **Found by tool** shows what each tool contributed and what only that tool found.
- **Activity** and **Evidence** show what ran and the raw output behind each result.
- **Open report**, **Markdown** and **JSON** export the full inventory.

Command line: `reconharness scans`, `findings <scan_id>`, `report <scan_id> --fmt html --out r.html`.

### 5. Use the assistant (optional)

Open **Assistant**, pick a model, and ask in plain language:

- "Run a passive scan of example.com and list every exposed secret."
- "Which hosts in the last scan answer without sign-in?"

Each scan the model wants to start, and each external tool it wants to run, appears as an approval
card first. **AI review** on a scan page has the model read everything the tools found, record what
they missed and propose next steps. Command line: `reconharness ask "..."`, `reconharness chat`,
`reconharness review <scan_id>`.

### 6. Connect an MCP client (optional)

Point Claude Desktop, Cursor or another MCP client at `reconharness mcp` (see [MCP](#mcp)). To give
the assistant more tools, add an external MCP server (see [External MCP servers](#external-mcp-servers)).

### 7. Check the record

`reconharness audit --verify` checks the audit log's hash chain; `reconharness evidence <scan_id> --verify`
checks every piece of raw output against its hash. The **Audit log** page shows the same entries.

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
| Which tool found what | Per tool: assets reported, assets only that tool reported, the breakdown by kind, findings, runs and failures |
| Findings | Analyzer results, with the entities and evidence each is based on and the tools that found them |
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

### One row per asset, and who found it

Tools overlap: five subdomain tools report the same host, two secret scanners flag the same key, an
archive lists the `http://` and `https://` copy of one page. The report, the UI and the MCP tools show
each asset once and list every tool that reported it in a **Found by** column.

- Rows that differ only in spelling are folded into one: letter case, a trailing dot or slash, a default
  port, a fragment. An archived address that was never requested counts once for `http` and `https`; an
  archived address the scan also requested joins the requested row. A secret with the same redacted
  value in the same file is one secret, whichever scanner or commit showed it.
- Findings with the same wording are merged at the higher severity, with the assets and evidence of both.
- The summary states how many duplicates were folded. Stored data is untouched: the raw rows, the
  evidence and the audit log stay as the tools wrote them.
- In the UI, the **Found by tool** tab on a scan lists each tool's share. Selecting a tool lists what it
  found; the same filter is `GET /api/scans/<id>/entities?source=<tool>`.

## Scan depth and the active switch

| Depth | What reaches the target | Needs |
|---|---|---|
| Passive | Nothing. Third-party data only. | – |
| Standard | DNS lookups and one ordinary web request per host. | "I am authorised" |
| Active | Port scan, TLS handshakes, thousands of crafted web requests per site. | "I am authorised" **and** active scanning switched on for that scan |

Active scanning is one switch on the New scan form in the UI and one flag (`--active`) in the CLI. It is off
by default and is decided per scan. The engine checks both conditions when the scan is created, so no
interface can skip them; a refused start is written to the audit log as `scan.denied`, and an accepted one
records `active_opt_in: true` with who started it. The same two decisions apply on every interface: the
web UI, the CLI, MCP clients and the built-in assistant. The code does not pick a level for the assessor.
An installation can set its own limits in the config (`allow_active: false`, `mcp_max_mode`); both are
open by default.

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

### Naming a scan

A scan takes an optional name and description: on the New scan form, with `--name` and `--description`
on `reconharness scan`, and as `name` and `description` on the `recon_start` MCP tool. Both show in the
scan list, on the scan page and at the top of the report. **Name this scan** on a scan page changes
them at any time; the change is written to the audit log and the scan's data is untouched.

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

## AI assistant

A model plans the work, calls the reconharness tools and reports back. The assessor stays in charge of
what runs.

```bash
uv run reconharness ask "Run a passive scan of example.com and list every exposed secret and open endpoint"
uv run reconharness chat                      # a conversation; type exit to leave
```

In the web UI the same assistant is the **Assistant** page (admins and testers). Each signed-in user has
their own conversation; a scan the model requests appears as a card with **Approve and start** and
**Decline**, and only that user can answer it. Scans it starts show up on the Scans page under that
user's name. A strip at the top of the page lists every scan started from the conversation with its
live state (running, completed), asset and finding counts and elapsed time, updating on its own.

Every scan the model wants to start is shown to you first (target, playbook, level, scope). Your answer
sets the authorisation and active-scan flags; the model has no way to set them. Passive, standard and
active are all available: you decide per scan. `--yes` approves every scan in advance for unattended
runs. Each request, tool call and scan decision is written to the audit log: under the `assistant`
interface and the OS user from the command line, under `ui` and the signed-in user from the web page.

**The model is a setting, and no vendor is required.** Out of the box the assistant uses an
open-source model running on this machine, so no account, no key and no scan data leaving the host. The
agent loop, the tools, the approval step and the audit trail are the same for every model; one adapter
per API family lives in `harness/providers.py`.

| Provider | Covers | Setup |
|---|---|---|
| `local` (default) | Open-source models on this machine through Ollama, LM Studio, vLLM or llama.cpp | `ollama pull llama3.1:8b` (the default model) |
| `openai` | Any OpenAI-compatible endpoint, self-hosted or hosted | `base_url`, a model name, and a key if the endpoint needs one |
| `anthropic` | Claude models, optional | `pip install 'reconharness[anthropic]'`, then `ant auth login` or `ANTHROPIC_API_KEY` |

```yaml
# ~/.reconharness/config.yaml (all optional)
ai:
  provider: local              # local | openai | anthropic
  model: llama3.1:8b           # any local model that supports tool calling: qwen3, mistral-small, gpt-oss ...
  # base_url: http://127.0.0.1:1234/v1     # LM Studio; the default is Ollama on http://127.0.0.1:11434/v1
  max_steps: 40                # model turns per request
  # max_result_chars: 12000    # longest tool result handed to the model (local default 12000)
```

Per run: `--provider`, `--model`, `--base-url`, or `RH_AI_PROVIDER`, `RH_AI_MODEL`, `RH_AI_BASE_URL`.

Notes for local models:
- The model must support tool calling. `ollama show <model>` lists `tools` under capabilities.
- Larger models plan better. An 8B model handles single requests; use a 20B+ model for multi-step work.
- Give the model room: the tool definitions and results need a context window of 16k tokens or more
  (`OLLAMA_CONTEXT_LENGTH=16384` for Ollama).

For a hosted endpoint, the API key goes in the `llm_api_key` secret (`secrets.yaml` or
`RH_SECRET_LLM_API_KEY`); it is used for the model only and is never passed to a scan module. With a
hosted model, the tool results the model reads (asset names, findings, redacted secrets) are sent to
that provider.

### AI review, web search and the model picker

- **Model picker**: the Assistant page lists the configured model and every tool-capable model the local
  endpoint serves. Each user's choice is kept; `--model` does the same on the command line.
- **AI review**: `reconharness review <scan_id>` or the **AI review** button on a scan. The model reads
  everything the tools found, triages it, searches for what the scan missed and records its own
  findings, marked **AI-assessed**, with a summary and next steps. A review never starts a scan.
  A scan started with "AI review when the scan finishes" runs it automatically.
- **Web search**: the `web_search` tool gives the model search-engine reconnaissance (dorking).

```yaml
search:
  enabled: true
  engine: duckduckgo      # duckduckgo | brave | google | searxng
  # google_cx: <id>       # google: Programmable Search Engine id
  # base_url: http://127.0.0.1:8888   # searxng
```

`duckduckgo` needs no key but answers automated queries with a challenge from many networks;
reconharness reports that as an error and does not work around it. For dependable results use `brave`
or `google` (API key in the `search_api_key` secret) or your own `searxng` instance.

### External MCP servers

The assistant and the AI review can also call tools from other MCP servers, for example
[osint-mcp](https://pypi.org/project/osint-mcp/). A server is a command reconharness starts and talks
to over stdio, once per call.

```yaml
mcp_servers:
  osint:
    command: docker
    args: [run, -i, --rm, --cap-drop=ALL, --security-opt, no-new-privileges, reconharness/osint-mcp:latest]
    approve: ask            # ask: the assessor approves each call. always: no prompt
    exclude: [osint_config_set, osint_config_get, osint_config_list]   # tools not offered to the model
    # env: { SHODAN_KEY: "..." }   # passed to the server only
    timeout: 300
```

Build the osint-mcp image once (it runs the package in a container on top of the Kali image, pinned to
a reviewed version, with its installer switched off):

```bash
reconharness pull
docker build -t reconharness/osint-mcp:latest src/reconharness/modules/docker/osint-mcp
reconharness mcp-servers      # lists each server and its tools
```

What to know before switching one on:

- External tools are not reconharness modules. They run outside the scope check and the egress guard,
  and some send traffic to the target (`osint_port_scan` runs nmap). The control is the assessor: each
  call shows the server, tool and arguments and waits for approval. An AI review runs them only when the
  person starting it allows it (`--external`, or the prompt in the UI). Every call is in the audit log.
- Output is treated as data. Key-shaped values are redacted before the model or the store sees them.
- When a call names a scan, the output is kept as evidence and the in-scope hosts and addresses in it
  join the scan's assets, attributed to `<server>:<tool>` in the Found by column.
- A server that fails to start costs only its own tools; the assistant carries on.

## MCP

```json
{
  "mcpServers": {
    "reconharness": { "command": "uv", "args": ["--directory", "/opt/reconharness", "run", "reconharness", "mcp"] }
  }
}
```

Tools: `list_playbooks`, `list_modules`, `list_scans`, `recon_start`, `recon_status`, `recon_wait`,
`recon_cancel`, `graph_query`, `get_findings`, `get_evidence`, `report_generate`, `web_search`,
`record_finding`. The built-in assistant
calls this same tool set. The server speaks standard MCP over stdio, so any MCP client can drive it
with any model: Claude Desktop, Cursor, LM Studio, Open WebUI, or your own agent. Scans run in the background; `recon_wait` blocks until a scan finishes or a
timeout passes.

Every level is available over MCP. `recon_start` carries the assessor's decision in two parameters:
`user_confirmed_authorized=true` for standard and active playbooks, plus `active_scan=true` for active
ones. An MCP client sets them on the assessor's instruction, so keep the client's tool-approval prompt
on for `recon_start`. `mcp_max_mode` in the config lowers the ceiling for an installation that wants one.

## Configuration

`~/.reconharness/config.yaml` (all optional):

```yaml
max_workers: 8
database_url: null           # unset: SQLite file. postgresql://user@host:port/dbname for PostgreSQL
default_playbook: standard-domain
mcp_max_mode: active         # passive | light | active: highest level an MCP client may start
allow_active: true           # false: nobody can start an active scan from this installation
ui_host: 127.0.0.1
ui_port: 8765
docker_network: null         # Docker network the tool containers attach to (default bridge if unset)
egress: enforce              # enforce | off (off: tool containers get unrestricted network access)
egress_allow_private: false  # true: private addresses are reachable (internal tests, labs)
extra_module_dirs: []
extra_playbook_dirs: []
mcp_servers: {}              # external MCP servers for the assistant, see "External MCP servers"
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
  harness/      AI harness: model providers (Anthropic, OpenAI-compatible), agent loop, approval gate
  modules/      built-in modules (import only from sdk): collectors, parsers, analyzers, reporters,
                manifests/*.yaml, playbooks/*.yaml
  interfaces/   CLI, MCP server, REST API (api.py), database admin (dbadmin.py) and the web UI (web/)
tests/
```

Dependency rule (enforced with import-linter): `modules → sdk ← core`; the kernel never imports modules,
and the AI harness imports no interface and no module.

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
