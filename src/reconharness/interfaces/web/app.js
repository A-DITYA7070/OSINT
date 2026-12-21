"use strict";
// Scan results contain text chosen by the target (page titles, banners, DNS records).
// Every value is written with textContent through el(); nothing here builds HTML from data.

const view = document.getElementById("view");
const state = { meta: null, metaPromise: null, timer: null, tab: "findings", gen: 0 };

function el(tag, props, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (k === "checked" || k === "disabled" || k === "hidden" || k === "value") node[k] = v;
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    node.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return node;
}

async function api(path, options) {
  const opts = Object.assign({ credentials: "same-origin", headers: {} }, options || {});
  if (opts.body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }
  if (opts.method && opts.method !== "GET") opts.headers["X-RH-Request"] = "1";
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch (e) { data = null; }
  if (res.status === 401) { location.replace("/login"); return new Promise(() => {}); }  // session ended
  if (!res.ok) {
    const err = new Error((data && (data.error || data.detail)) || ("Request failed (" + res.status + ")"));
    err.status = res.status;
    throw err;
  }
  return data;
}

function toast(msg, bad) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.className = "toast" + (bad ? " bad" : "");
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, 5000);
}

// A slow request must never paint over a page the tester has since moved on to: every render
// carries the navigation number it belongs to and is dropped if a newer one has started.
function show(gen, ...nodes) { if (gen === state.gen) view.replaceChildren(...nodes); }
function when(iso) { return iso ? new Date(iso).toLocaleString() : ""; }
function span(seconds) {
  seconds = Math.round(seconds);
  if (seconds < 60) return seconds + "s";
  if (seconds < 3600) return Math.floor(seconds / 60) + "m " + (seconds % 60) + "s";
  return Math.floor(seconds / 3600) + "h " + Math.floor((seconds % 3600) / 60) + "m";
}
const MODE_LABEL = { passive: "Passive", light: "Standard", active: "Active" };
function modeBadge(mode) { return el("span", { class: "badge " + mode }, MODE_LABEL[mode] || mode); }
function statusBadge(status) { return el("span", { class: "badge " + status }, status); }
const SEVS = ["critical", "high", "medium", "low", "info"];
function sevChips(counts) {
  const chips = SEVS.filter((s) => counts[s]).map((s) => el("span", { class: "sev " + s }, counts[s] + " " + s));
  return chips.length ? el("div", { class: "chips" }, chips) : el("span", { class: "muted" }, "none");
}
function total(counts) { return Object.values(counts || {}).reduce((a, b) => a + b, 0); }

// ---- scans list ---------------------------------------------------------------
async function scansView(gen) {
  const data = await api("/api/scans");
  const head = el("div", { class: "row spread" },
    el("div", {}, el("h1", {}, "Scans"), el("p", { class: "muted" }, "Every scan run from this installation.")),
    state.meta.user.can_scan ? el("a", { class: "btn", href: "#/new" }, "New scan") : null);
  if (!data.scans.length) {
    show(gen, head, el("div", { class: "panel empty" }, state.meta.user.can_scan ? "No scans yet. Start one from New scan." : "No scans yet."));
    return;
  }
  const rows = data.scans.map((s) => el("tr", { class: "click", onclick: () => { location.hash = "#/scan/" + s.id; } },
    el("td", {}, el("a", { href: "#/scan/" + s.id, class: "wrap" }, s.name || s.target),
      s.name ? el("div", { class: "kv wrap" }, s.target) : null,
      s.description ? el("div", { class: "kv wrap", title: s.description }, s.description.length > 90 ? s.description.slice(0, 90) + "..." : s.description) : null,
      el("div", { class: "kv mono" }, s.id)),
    el("td", {}, modeBadge(s.mode)),
    el("td", {}, statusBadge(s.status)),
    el("td", {}, when(s.created), el("div", { class: "kv wrap" }, s.created_by ? "by " + s.created_by : "")),
    el("td", {}, total(s.counts)),
    el("td", {}, sevChips(s.findings))));
  show(gen, head, el("div", { class: "panel" }, el("table", {},
    el("thead", {}, el("tr", {}, ["Scan", "Depth", "Status", "Started", "Assets", "Findings"].map((h) => el("th", {}, h)))),
    el("tbody", {}, rows))));
  if (gen === state.gen && data.scans.some((s) => s.running)) state.timer = setTimeout(route, 5000);
}

// ---- new scan -----------------------------------------------------------------
function listOf(text) { return text.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean); }

async function newView(gen) {
  const meta = state.meta;
  if (!meta.user.can_scan) {
    show(gen, el("div", { class: "panel" }, el("h1", {}, "New scan"),
      el("p", {}, "Your role (" + meta.user.role + ") can view results but not start scans. Ask an admin for the tester role.")));
    return;
  }
  const form = { level: "passive", active: false };
  const target = el("input", { type: "text", placeholder: "example.com", autocomplete: "off", spellcheck: "false" });
  const scanName = el("input", { type: "text", placeholder: "Q1 external review", autocomplete: "off", maxlength: "120" });
  const scanDesc = el("textarea", { rows: "3", placeholder: "Engagement, ticket, what this run is for", maxlength: "2000" });
  const extra = el("input", { type: "text", placeholder: "example.org, example.net", autocomplete: "off" });
  const exclude = el("input", { type: "text", placeholder: "legacy.example.com", autocomplete: "off" });
  const attest = el("input", { type: "checkbox", id: "attest" });
  const attestText = el("label", { for: "attest" });
  const attestRow = el("div", { class: "attest" }, attest, attestText);
  const aiReview = el("input", { type: "checkbox", id: "aireview" });
  const aiSearch = el("input", { type: "checkbox", id: "aisearch", checked: true });
  const aiRow = el("div", { class: "attest" }, aiReview, el("label", { for: "aireview" },
    "AI review when the scan finishes: the model reads everything the tools found, records what they missed and proposes next steps."));
  const aiSearchRow = el("div", { class: "attest", hidden: true }, aiSearch, el("label", { for: "aisearch" },
    "Let the review use web search (search-engine reconnaissance for exposed files, pages and mentions)."));
  aiReview.addEventListener("change", () => { aiSearchRow.hidden = !aiReview.checked; });
  const error = el("p", { class: "error", hidden: true });
  const submit = el("button", { class: "primary", type: "submit" });
  const activeTools = meta.tools.filter((t) => t.mode === "active");

  const levelCards = {};
  function levelCard(id, title, text) {
    const radio = el("input", { type: "radio", name: "level", value: id, checked: form.level === id,
      onchange: () => { form.level = id; paint(); } });
    levelCards[id] = { card: el("label", { class: "choice" }, radio, el("div", {}, el("b", {}, title), el("small", {}, text))), radio };
    return levelCards[id].card;
  }
  const activeSwitch = el("input", { type: "checkbox", id: "active", disabled: !meta.allow_active,
    onchange: (e) => { form.active = e.target.checked; attest.checked = false; paint(); } });
  const activeDetail = el("div", { class: "detail", hidden: true },
    el("div", {}, "These tools will run against every in-scope host and site:"),
    el("ul", {}, activeTools.map((t) => el("li", {}, el("b", {}, t.id), " \u2014 " + t.description,
      t.ready ? null : el("span", { class: "badge notready" }, "not installed")))),
    el("div", {}, "Expect thousands of requests per site, entries in the target's logs and alerts, and a run time of " +
      "hours on a large scope. Denial-of-service and brute-force checks are excluded. Only start this with written " +
      "permission from the owner."));
  const activeHint = el("div", { class: "muted" });
  const activeBox = el("div", { class: "activebox" },
    el("div", { class: "head" },
      el("span", { class: "switch" }, activeSwitch, el("i", {})),
      el("label", { for: "active", class: "grow" }, el("b", {}, "Active scanning"),
        activeHint)),
    activeDetail);

  function paint() {
    for (const [id, c] of Object.entries(levelCards)) {
      const on = form.active ? id === "standard" : form.level === id;
      c.radio.checked = on;
      c.radio.disabled = form.active;
      c.card.className = "choice" + (on ? " on" : "") + (form.active && !on ? " off" : "");
    }
    activeBox.className = "activebox" + (form.active ? " on" : "");
    activeDetail.hidden = !form.active;
    activeHint.textContent = !meta.allow_active
      ? "Switched off for this installation (allow_active: false in config.yaml)."
      : (form.active ? "On: port, TLS, content and vulnerability scans will run in this scan."
        : "Off: no port, vulnerability or content scans. Switch on to add them to this scan.");
    const touches = form.active || form.level === "standard";
    attestRow.hidden = !touches;
    attestText.textContent = form.active
      ? "I have written permission from the owner of this target to run active scans against it."
      : "I have permission from the owner of this target to assess it.";
    submit.textContent = form.active ? "Start active scan" : (form.level === "standard" ? "Start standard scan" : "Start passive scan");
    submit.className = form.active ? "danger" : "primary";
  }

  async function onSubmit(e) {
    e.preventDefault();
    error.hidden = true;
    const touches = form.active || form.level === "standard";
    if (!target.value.trim()) { error.textContent = "Enter a target domain."; error.hidden = false; return; }
    if (touches && !attest.checked) {
      error.textContent = "Confirm you have permission before starting a scan that contacts the target.";
      error.hidden = false;
      return;
    }
    submit.disabled = true;
    try {
      const scan = await api("/api/scans", { method: "POST", body: {
        target: target.value.trim(), name: scanName.value.trim(), description: scanDesc.value.trim(),
        level: form.active ? "standard" : form.level, active: form.active,
        authorized: touches && attest.checked, extra_scope: listOf(extra.value), exclude: listOf(exclude.value),
        ai_review: aiReview.checked, ai_search: aiSearch.checked } });
      location.hash = "#/scan/" + scan.id;
    } catch (err) {
      error.textContent = err.message;
      error.hidden = false;
      submit.disabled = false;
    }
  }

  show(gen, el("h1", {}, "New scan"),
    el("p", { class: "muted" }, "Choose how far the scan may go. Nothing is sent to the target unless you choose it."),
    meta.egress === "enforce" ? null : el("div", { class: "banner red" }, "Egress guard is off (egress: off in config.yaml). Tool containers have unrestricted network access; scope is not enforced at the network level."),
    el("form", { class: "form", onsubmit: onSubmit },
      el("label", { class: "field" }, el("span", {}, "Scan name"),
        el("small", {}, "Optional. A label for this scan in lists and the report."), scanName),
      el("label", { class: "field" }, el("span", {}, "Description"),
        el("small", {}, "Optional. What this scan is for. Both can be changed later."), scanDesc),
      el("label", { class: "field" }, el("span", {}, "Target domain"),
        el("small", {}, "The root domain. Its subdomains are in scope."), target),
      el("label", { class: "field" }, el("span", {}, "Additional in-scope domains"),
        el("small", {}, "Optional. Other root domains the same owner has approved."), extra),
      el("label", { class: "field" }, el("span", {}, "Hosts to leave out"),
        el("small", {}, "Optional. These hosts and their subdomains are never contacted."), exclude),
      el("h2", {}, "Scan depth"),
      levelCard("passive", "Passive", meta.levels.passive || "Third-party data only."),
      levelCard("standard", "Standard", meta.levels.standard || "Adds DNS lookups and one web request per host."),
      activeBox, attestRow, el("h2", {}, "After the scan"), aiRow, aiSearchRow, error,
      el("div", { class: "row" }, submit, el("a", { class: "btn", href: "#/" }, "Cancel"))));
  paint();
  scanName.focus();
}

// ---- scan detail --------------------------------------------------------------
async function scanView(id, gen) {
  const scan = await api("/api/scans/" + id);
  const counts = scan.counts || {};
  const header = el("div", { class: "row spread" },
    el("div", {},
      el("h1", { class: "wrap" }, scan.name || scan.target),
      scan.name ? el("div", { class: "kv wrap" }, "Target: " + scan.target) : null,
      scan.description ? el("p", { class: "wrap pre scan-desc" }, scan.description) : null,
      el("div", { class: "row" }, modeBadge(scan.mode), statusBadge(scan.status),
        el("span", { class: "kv mono" }, scan.id),
        el("span", { class: "kv" }, "Started " + when(scan.created)),
        scan.finished ? el("span", { class: "kv" }, "Took " + span((new Date(scan.finished) - new Date(scan.created)) / 1000)) : null)),
    el("div", { class: "row" },
      scan.running && state.meta.user.can_scan ? el("button", { class: "ghost-danger", onclick: () => cancel(id) }, "Stop scan") : null,
      state.meta.user.can_scan ? el("button", { title: "Change this scan's name and description", onclick: () => editLabel(scan) }, scan.name || scan.description ? "Edit name" : "Name this scan") : null,
      state.meta.user.can_scan && !(scan.review && scan.review.state === "running")
        ? el("button", { title: "The model reads everything this scan found, records what the tools missed and proposes next steps", onclick: () => aiReviewStart(id) }, scan.review ? "Run AI review again" : "AI review") : null,
      el("a", { class: "btn", href: "/api/scans/" + id + "/report.html", target: "_blank", rel: "noopener" }, "Open report"),
      el("a", { class: "btn", href: "/api/scans/" + id + "/report.md" }, "Markdown"),
      el("a", { class: "btn", href: "/api/scans/" + id + "/report.json" }, "JSON")));
  const notes = [];
  if (scan.mode === "active") notes.push(el("div", { class: "banner red" }, "Active scan: port, TLS, content and vulnerability tools " + (scan.running ? "are running" : "ran") + " against the in-scope hosts."));
  if (scan.status === "interrupted") notes.push(el("div", { class: "banner" }, "This scan is not running in this server. It was started elsewhere or stopped before it finished. Results collected so far are shown."));
  if (scan.error) notes.push(el("div", { class: "banner red wrap" }, "Scan failed: " + scan.error));
  if (scan.live && Object.keys(scan.live.unavailable_modules || {}).length) {
    notes.push(el("div", { class: "banner" }, "Tools skipped because they are not installed: " + Object.keys(scan.live.unavailable_modules).join(", ") + ". Run 'reconharness pull'."));
  }
  if (scan.review) notes.push(reviewPanel(scan.review));
  // Every count is a link: it opens the full list of that kind of asset below.
  function openAssets(type) { state.tab = "assets"; assetFilter.type = type; assetFilter.scope = ""; assetFilter.q = ""; assetFilter.tool = ""; route(); }
  const tiles = el("div", { class: "tiles" },
    el("button", { class: "tile" + (state.tab === "findings" ? " on" : ""), title: "Show the findings",
      onclick: () => { state.tab = "findings"; route(); } }, el("b", {}, total(scan.findings)), el("span", {}, "Findings")),
    ASSET_TILES.map(([type, label]) => el("button", {
      class: "tile" + (state.tab === "assets" && assetFilter.type === type ? " on" : ""),
      title: "List every one of these", onclick: () => openAssets(type) }, el("b", {}, counts[type] || 0), el("span", {}, label))));
  const body = el("div", {});
  const tabs = el("div", { class: "tabs", role: "tablist" }, [["findings", "Findings"], ["assets", "Assets"], ["tools", "Found by tool"], ["activity", "Activity"], ["evidence", "Evidence"]]
    .map(([key, label]) => el("button", { class: state.tab === key ? "on" : "", role: "tab", onclick: () => { state.tab = key; route(); } }, label)));
  show(gen, header, ...notes, tiles, tabs, body);
  if (gen !== state.gen) return;
  if (state.tab === "findings") await findingsTab(id, body);
  else if (state.tab === "assets") await assetsTab(id, body);
  else if (state.tab === "tools") await foundByTab(id, body);
  else if (state.tab === "activity") await activityTab(id, scan, body);
  else await evidenceTab(id, body);
  // refresh while it runs, but never while the tester is typing in the asset search or reading raw output
  const working = scan.running || (scan.review && scan.review.state === "running");
  if (gen === state.gen && working && state.tab !== "assets" && !document.querySelector("pre.raw") && !document.querySelector("dialog[open]")) {
    state.timer = setTimeout(route, 4000);
  }
}

function reviewPanel(r) {
  const head = el("div", { class: "row" }, r.state === "running" ? el("span", { class: "pulse" }) : null, el("b", {}, "AI review"),
    el("span", { class: "badge " + (r.state === "done" ? "completed" : r.state === "failed" ? "failed" : "running") }, r.state),
    el("span", { class: "muted" }, [r.model, "started by " + r.by, r.search ? "web search on" : "web search off", r.external ? "external tools on" : ""].filter(Boolean).join(" \u00b7 ")));
  const box = el("div", { class: "panel review" }, head);
  if (r.state === "running") box.append(el("div", { class: "kv mono wrap" }, r.log.length ? "Last step: " + r.log[r.log.length - 1] : "Reading the scan..."),
    el("div", { class: "muted" }, r.log.length + " step(s) so far. Findings it records appear below as it works."));
  if (r.error) box.append(el("div", { class: "error wrap" }, r.error));
  if (r.state === "done") box.append(
    el("div", { class: "kv" }, r.recorded.length ? "Recorded " + r.recorded.length + " finding(s): " + r.recorded.join("; ") : "Recorded no new findings."),
    el("details", { open: true }, el("summary", {}, "Summary and next steps"), el("div", { class: "wrap pre" }, r.summary)));
  return box;
}

// Name and description of a scan, editable at any time. The scan's data does not change.
function editLabel(scan) {
  const name = el("input", { type: "text", value: scan.name || "", maxlength: "120", placeholder: "Q1 external review", "aria-label": "Scan name" });
  const desc = el("textarea", { rows: "4", maxlength: "2000", placeholder: "Engagement, ticket, what this run is for", "aria-label": "Description" });
  desc.value = scan.description || "";
  const dlg = el("dialog", { class: "panel dlg" });
  async function save(e) {
    e.preventDefault();
    try {
      await api("/api/scans/" + scan.id + "/label", { method: "PUT", body: { name: name.value.trim(), description: desc.value.trim() } });
      dlg.close(); dlg.remove(); toast("Saved."); route();
    } catch (err) { toast(err.message, true); }
  }
  dlg.append(el("form", { class: "form", onsubmit: save }, el("h2", {}, "Name this scan"),
    el("label", { class: "field" }, el("span", {}, "Scan name"), name),
    el("label", { class: "field" }, el("span", {}, "Description"), desc),
    el("div", { class: "row" }, el("button", { class: "primary", type: "submit" }, "Save"),
      el("button", { type: "button", onclick: () => { dlg.close(); dlg.remove(); } }, "Cancel"))));
  document.body.append(dlg);
  clearTimeout(state.timer);
  dlg.showModal();
  name.focus();
}

async function aiReviewStart(id) {
  const search = confirm("Start an AI review of this scan?\n\nOK: with web search (search-engine reconnaissance).\nCancel: choose again without it.");
  if (!search && !confirm("Run the AI review without web search?")) return;
  const servers = (state.meta && state.meta.external_servers) || [];
  const external = servers.length > 0 && confirm("Also let the review run the external MCP tools (" + servers.join(", ") + ")?\n\n"
    + "They send their own traffic and run outside the scope check and egress guard. OK states that you are authorised to use them on this target.\nCancel: review without them.");
  try { await api("/api/scans/" + id + "/ai-review", { method: "POST", body: { search, external } }); toast("AI review started."); state.tab = "findings"; route(); }
  catch (err) { toast(err.message, true); }
}

async function cancel(id) {
  if (!window.confirm("Stop this scan? Running tools are stopped and results so far are kept.")) return;
  try { await api("/api/scans/" + id + "/cancel", { method: "POST" }); toast("Stopping the scan."); route(); }
  catch (err) { toast(err.message, true); }
}

async function findingsTab(id, body) {
  const data = await api("/api/scans/" + id + "/findings");
  if (!data.findings.length) {
    body.replaceChildren(el("div", { class: "panel empty" }, "No findings yet. They are written when collection finishes."));
    return;
  }
  body.replaceChildren(el("div", { class: "panel" },
    data.duplicates_merged ? el("p", { class: "kv" }, data.duplicates_merged + " duplicate finding(s) merged into the ones below.") : null,
    data.findings.map((f) => el("div", { class: "finding" },
    el("div", {}, el("span", { class: "sev " + f.severity }, f.severity), el("span", { class: "title wrap" }, f.title),
      f.rule_id.startsWith("ai.") ? el("span", { class: "badge ai", title: "Written by the model, not by a rule. Verify before reporting." }, "AI-assessed") : null),
    el("p", { class: "wrap pre" }, f.description),
    el("div", { class: "kv wrap" }, "Found by ", toolChips(f.found_by && f.found_by.length ? f.found_by : [f.rule_id])),
    el("div", { class: "kv wrap" }, "Based on " + f.entity_keys.length + " asset(s): " + f.entity_keys.slice(0, 6).join(", ") + (f.entity_keys.length > 6 ? " ..." : "")),
    f.entity_keys.length ? el("div", {}, el("button", { class: "linkish", onclick: () => {
      state.tab = "assets"; assetFilter.type = f.entity_keys[0].split(":")[0]; assetFilter.scope = ""; assetFilter.q = ""; assetFilter.tool = ""; route();
    } }, "List the " + f.entity_keys[0].split(":")[0] + " assets")) : null,
    f.evidence_ids.length ? el("div", { class: "kv mono wrap" }, "Evidence: " + f.evidence_ids.slice(0, 6).join(", ") + (f.evidence_ids.length > 6 ? " ..." : "")) : null))));
}

// One chip per tool. A click lists everything that tool found in this scan.
function toolChips(tools) {
  return (tools || []).map((t) => el("button", { class: "chip tool", title: "List what " + t + " found", onclick: () => {
    state.tab = "assets"; assetFilter.tool = t; assetFilter.type = ""; assetFilter.scope = ""; assetFilter.q = ""; route();
  } }, t));
}
async function foundByTab(id, body) {
  const data = await api("/api/scans/" + id + "/tools");
  if (!data.tools.length) { body.replaceChildren(el("div", { class: "panel empty" }, "No tool has reported anything yet.")); return; }
  const merged = data.duplicates_merged || {};
  body.replaceChildren(el("div", { class: "panel" },
    el("p", { class: "kv" }, "Each asset counts for every tool that reported it. \"Only this tool\" counts the assets no other tool reported. "
      + "Duplicates merged into one row: " + (merged.assets || 0) + " asset(s), " + (merged.findings || 0) + " finding(s)."),
    el("table", {}, el("thead", {}, el("tr", {}, ["Tool", "Assets", "Only this tool", "By kind", "Findings", "Runs", "Failed"].map((h) => el("th", {}, h)))),
      el("tbody", {}, data.tools.map((t) => el("tr", {},
        el("td", {}, t.assets ? toolChips([t.tool]) : t.tool), el("td", {}, t.assets),
        el("td", {}, t.only_this_tool ? el("b", {}, t.only_this_tool) : "0"),
        el("td", { class: "kv wrap" }, Object.entries(t.by_type).map(([k, n]) => n + " " + k).join(", ") || "nothing"),
        el("td", {}, t.findings), el("td", {}, t.jobs), el("td", {}, t.failed ? el("span", { class: "badge failed" }, t.failed) : "0")))))));
}

const assetFilter = { type: "", scope: "in", q: "", tool: "" };
const ASSET_TILES = [["subdomain", "Subdomains"], ["url", "Web endpoints"], ["service", "Open services"], ["ip", "IP addresses"],
  ["vulnerability", "Scanner matches"], ["repository", "GitHub repositories"], ["secret", "Exposed secrets"], ["cloud", "Cloud resources"], ["email", "Email addresses"]];
// The address an assessor would open to look at an asset. Only http and https addresses become links.
function assetLink(e) {
  let href = "";
  if (e.type === "url") href = e.value;
  else if (e.type === "subdomain" || e.type === "domain") href = "https://" + e.value;
  else if (e.type === "repository") href = "https://" + e.value;
  else if (e.type === "cloud") href = e.value;
  else if (e.type === "secret") { const at = e.value.split(" @ ")[1] || ""; href = /^https?:/i.test(at) ? at : (at ? "https://" + at : ""); }
  else if (e.type === "vulnerability" && e.attrs && typeof e.attrs.url === "string") href = e.attrs.url;
  if (!/^https?:\/\/[^\s]+$/i.test(href)) return e.value;
  return el("a", { href, target: "_blank", rel: "noopener noreferrer", title: "Opens " + href + " in a new tab" }, e.value);
}
function attrText(attrs) {
  return Object.entries(attrs || {}).filter(([k]) => k !== "seen_by" && k !== "description")
    .map(([k, v]) => (k === "also_seen_as" ? "also seen as" : k === "merged_rows" ? "rows merged" : k) + ": " + (Array.isArray(v) ? v.join(", ") : String(v))).join(" \u00b7 ").slice(0, 400);
}
async function assetsTab(id, body) {
  const table = el("div", {});
  async function load() {
    const q = new URLSearchParams({ limit: "300" });
    if (assetFilter.type) q.set("type", assetFilter.type);
    if (assetFilter.scope) q.set("scope", assetFilter.scope);
    if (assetFilter.q) q.set("q", assetFilter.q);
    if (assetFilter.tool) q.set("source", assetFilter.tool);
    const data = await api("/api/scans/" + id + "/entities?" + q.toString());
    if (!data.items.length) { table.replaceChildren(el("div", { class: "panel empty" }, "Nothing matches.")); return; }
    table.replaceChildren(el("div", { class: "panel" },
      el("p", { class: "kv" }, "Showing " + data.items.length + " of " + data.total
        + (assetFilter.tool ? " found by " + assetFilter.tool : "")
        + (data.duplicates_merged ? " \u00b7 " + data.duplicates_merged + " duplicate(s) merged" : ""),
        assetFilter.tool ? el("button", { class: "linkish", onclick: () => { assetFilter.tool = ""; load(); } }, " Show all tools") : null),
      el("table", {}, el("thead", {}, el("tr", {}, ["Type", "Value", "Scope", "Found by", "Details"].map((h) => el("th", {}, h)))),
        el("tbody", {}, data.items.map((e) => el("tr", {},
          el("td", {}, e.type), el("td", { class: "wrap mono" }, assetLink(e)),
          el("td", {}, el("span", { class: "badge" }, e.scope)), el("td", { class: "kv" }, toolChips(e.sources)),
          el("td", { class: "kv wrap" }, attrText(e.attrs))))))));
  }
  const typeSel = el("select", { "aria-label": "Asset type", onchange: (e) => { assetFilter.type = e.target.value; load(); } },
    el("option", { value: "" }, "All types"), state.meta.entity_types.map((t) => el("option", { value: t }, t)));
  if (assetFilter.type && !state.meta.entity_types.includes(assetFilter.type)) assetFilter.type = "";
  typeSel.value = assetFilter.type;
  const scopeSel = el("select", { "aria-label": "Scope", onchange: (e) => { assetFilter.scope = e.target.value; load(); } },
    el("option", { value: "in" }, "In scope"), el("option", { value: "" }, "All"), el("option", { value: "out" }, "Out of scope"),
    el("option", { value: "unknown" }, "Unknown scope"));
  scopeSel.value = assetFilter.scope;
  const search = el("input", { type: "text", placeholder: "Filter by value", value: assetFilter.q, "aria-label": "Filter assets",
    oninput: (e) => { assetFilter.q = e.target.value; clearTimeout(search.t); search.t = setTimeout(load, 250); } });
  body.replaceChildren(el("div", { class: "row", style: null }, typeSel, scopeSel, el("div", { class: "grow" }, search),
    el("button", { onclick: load }, "Refresh")), table);
  table.className = "gap";
  await load();
}

function eventLine(ev) {
  const p = ev.payload || {};
  const t = new Date(ev.ts).toLocaleTimeString();
  if (ev.type === "job.started") return t + "  started " + p.module + " on " + p.inputs + " input(s)";
  if (ev.type === "job.completed") return t + "  finished " + p.module + ", " + p.produced + " new";
  if (ev.type === "job.failed") return t + "  failed " + p.module + ": " + String(p.error || "").slice(0, 160);
  if (ev.type === "finding.created") return t + "  finding (" + p.severity + ") " + p.title;
  if (ev.type === "scan.completed") return t + "  scan " + p.status;
  if (ev.type === "scan.collection_done") return t + "  collection finished, analysing";
  if (ev.type === "log") return t + "  " + p.message;
  return null;
}
async function activityTab(id, scan, body) {
  const rows = scan.modules.map((m) => el("tr", {},
    el("td", {}, el("b", {}, m.module), m.last_error ? el("div", { class: "kv wrap" }, m.last_error) : null),
    el("td", {}, m.mode ? modeBadge(m.mode) : ""),
    el("td", {}, m.running ? statusBadge("running") : (m.failed ? statusBadge("failed") : statusBadge("completed"))),
    el("td", {}, m.jobs), el("td", {}, m.failed), el("td", {}, m.produced), el("td", {}, span(m.seconds))));
  const data = await api("/api/scans/" + id + "/events?after=0");
  const lines = data.events.map(eventLine).filter(Boolean).slice(-150).reverse();
  body.replaceChildren(
    scan.modules.length ? el("div", { class: "panel" }, el("table", {},
      el("thead", {}, el("tr", {}, ["Tool", "Kind", "State", "Jobs", "Failed", "New assets", "Time"].map((h) => el("th", {}, h)))),
      el("tbody", {}, rows))) : el("div", { class: "panel empty" }, "No tool has started yet."),
    el("h2", {}, "Live activity"),
    lines.length ? el("div", { class: "panel feed mono" }, lines.map((l) => el("div", { class: "wrap" }, l)))
      : el("div", { class: "panel empty" }, "Live activity is kept only while the server that ran the scan is up."));
}

async function evidenceTab(id, body) {
  const data = await api("/api/scans/" + id + "/evidence");
  if (!data.evidence.length) { body.replaceChildren(el("div", { class: "panel empty" }, "No raw tool output recorded yet.")); return; }
  const viewer = el("div", {});
  async function open(ev) {
    try {
      const d = await api("/api/scans/" + id + "/evidence/" + ev.id);
      viewer.replaceChildren(el("h2", {}, "Raw output of " + d.module + (d.truncated ? " (first part)" : "")),
        el("pre", { class: "raw mono" }, d.text || "(empty)"));
      viewer.scrollIntoView({ behavior: "smooth" });
    } catch (err) { toast(err.message, true); }
  }
  body.replaceChildren(el("div", { class: "panel" },
    el("p", { class: "kv" }, "Raw output of every tool run, with its SHA-256. Integrity compares the file on disk with the recorded hash."),
    el("table", {}, el("thead", {}, el("tr", {}, ["Tool", "ID", "Bytes", "SHA-256", "Integrity", ""].map((h) => el("th", {}, h)))),
      el("tbody", {}, data.evidence.map((ev) => el("tr", {},
        el("td", {}, ev.module), el("td", { class: "mono" }, ev.id), el("td", {}, ev.bytes),
        el("td", { class: "mono wrap" }, ev.sha256), el("td", {}, statusBadge(ev.integrity)),
        el("td", {}, el("button", { onclick: () => open(ev) }, "View"))))))), viewer);
}

// ---- tools and audit ----------------------------------------------------------
const EGRESS_LABEL = { internet: "Public internet only", dns: "DNS only", targets: "In-scope hosts only",
  host: "Runs on this machine, fixed data source" };
async function toolsView(gen) {
  const meta = await api("/api/meta");
  state.meta = meta;
  show(gen, el("h1", {}, "Tools"),
    el("p", { class: "muted" }, "Passive tools never contact the target. Standard tools make ordinary DNS and web requests. Active tools scan it and run only when active scanning is switched on for a scan. Network access is what the egress guard lets each tool's container reach."),
    el("div", { class: "panel" }, el("table", {},
      el("thead", {}, el("tr", {}, ["Tool", "Kind", "What it does", "Network access", "Reads", "Finds", "State"].map((h) => el("th", {}, h)))),
      el("tbody", {}, meta.tools.map((t) => el("tr", {},
        el("td", {}, el("b", {}, t.id)), el("td", {}, modeBadge(t.mode)), el("td", { class: "wrap" }, t.description),
        el("td", { class: "kv" }, meta.egress === "enforce" || t.egress === "host" ? (EGRESS_LABEL[t.egress] || t.egress) : "Unrestricted (guard off)"),
        el("td", { class: "kv" }, t.consumes.join(", ")), el("td", { class: "kv" }, t.produces.join(", ")),
        el("td", {}, t.ready ? el("span", { class: "badge ready" }, "ready") : el("span", { class: "badge notready", title: t.detail }, "not installed"))))))));
}

async function auditView(gen) {
  const data = await api("/api/audit?limit=200&verify=true");
  const chain = data.chain;
  show(gen, el("h1", {}, "Audit log"),
    el("p", { class: "muted" }, "Who started what, on which target, and when. Each entry carries the hash of the one before it."),
    chain.ok ? el("div", { class: "banner good" }, "Chain intact: " + chain.entries + " entries verified.")
      : el("div", { class: "banner red" }, "Chain broken at entry " + chain.bad_seq + ": " + chain.reason + "."),
    el("div", { class: "panel" }, el("table", {},
      el("thead", {}, el("tr", {}, ["#", "Time", "Who", "Via", "Action", "Scan", "Detail"].map((h) => el("th", {}, h)))),
      el("tbody", {}, data.entries.slice().reverse().map((e) => el("tr", {},
        el("td", {}, e.seq), el("td", {}, when(e.ts)), el("td", { class: "wrap" }, e.actor), el("td", {}, e.interface),
        el("td", {}, el("b", {}, e.action)),
        el("td", { class: "mono" }, e.scan_id ? el("a", { href: "#/scan/" + e.scan_id }, e.scan_id) : ""),
        el("td", { class: "kv wrap mono" }, JSON.stringify(e.detail).slice(0, 260))))))));
}

// ---- assistant ------------------------------------------------------------------
// The page is built once and then fed by polling, so what the assessor is typing is never repainted.
// Model text and tool output are third-party data like everything else here: textContent only.
const SCAN_ID = /\bscan_[0-9a-f]{12}\b/g;
function withScanLinks(text) {
  const out = [];
  let last = 0;
  for (const m of text.matchAll(SCAN_ID)) {
    out.push(text.slice(last, m.index), el("a", { href: "#/scan/" + m[0] }, m[0]));
    last = m.index + m[0].length;
  }
  out.push(text.slice(last));
  return out;
}

async function assistantView(gen) {
  const cfg = state.meta.assistant;
  const log = el("div", { class: "chat", "aria-live": "polite" });
  const strip = el("div", { class: "scanstrip", hidden: true });
  const status = el("span", { class: "muted" }, "");
  const input = el("textarea", { rows: 3, maxlength: 8000, placeholder: "Ask for a scan, or ask about results. Example: run a passive scan of example.com and list every exposed secret." });
  const send = el("button", { class: "primary", type: "submit" }, "Send");
  const model = el("span", { class: "mono" }, cfg.provider + " / " + cfg.model);
  const picker = el("select", { title: "Model behind the assistant and the AI review", "aria-label": "Model" });
  const searchNote = el("span", { class: "muted" }, "");
  api("/api/assistant/models").then((m) => {
    if (gen !== state.gen) return;
    const key = (o) => o.provider + "|" + o.model;
    picker.replaceChildren(...m.options.map((o) => el("option", { value: key(o), disabled: o.tools === false },
      o.provider + " / " + o.model + (o.tools === false ? " (cannot call tools)" : ""))));
    if (!m.options.some((o) => key(o) === key(m.current))) picker.prepend(el("option", { value: key(m.current) }, m.current.provider + " / " + m.current.model));
    picker.value = key(m.current);
    searchNote.textContent = m.search.enabled ? "Web search: " + m.search.engine + "." : "Web search: off.";
  }).catch(() => { picker.hidden = true; });
  picker.addEventListener("change", async () => {
    const [provider, name] = [picker.value.slice(0, picker.value.indexOf("|")), picker.value.slice(picker.value.indexOf("|") + 1)];
    if (after > 0 && !confirm("Switch to " + name + "? This starts a new conversation.")) { route(); return; }
    stopped = true;
    try { await api("/api/assistant/model", { method: "POST", body: { provider, model: name } }); toast("Model set to " + name + "."); }
    catch (err) { toast(err.message, true); }
    route();
  });
  let after = 0, busy = false, stopped = false;

  function add(node) {
    const atEnd = window.innerHeight + window.scrollY >= document.body.scrollHeight - 80;
    log.append(node);
    if (atEnd) window.scrollTo(0, document.body.scrollHeight);
  }
  async function decide(card, id, approve) {
    for (const b of card.querySelectorAll("button")) b.disabled = true;
    try { await api("/api/assistant/decision", { method: "POST", body: { id, approve } }); }
    catch (err) { toast(err.message, true); }
    poll();
  }
  function render(ev) {
    if (ev.kind === "user") add(el("div", { class: "msg you" }, el("span", { class: "who2" }, "You"), el("div", { class: "wrap pre" }, ev.text)));
    else if (ev.kind === "text") add(el("div", { class: "msg ai" }, el("span", { class: "who2" }, "Assistant"), el("div", { class: "wrap pre" }, withScanLinks(ev.text))));
    else if (ev.kind === "tool") add(el("div", { class: "msg step mono" }, "> " + ev.name + "(" + Object.entries(ev.args).map(([k, v]) => k + "=" + JSON.stringify(v)).join(", ").slice(0, 300) + ")"));
    else if (ev.kind === "result") add(el("details", { class: "msg step" + (ev.is_error ? " bad" : "") },
      el("summary", {}, ev.is_error ? ev.name + " reported a problem" : ev.name + " returned"), el("pre", { class: "raw" }, ev.text)));
    else if (ev.kind === "approval") {
      const card = el("div", { class: "msg ask", id: "ask-" + ev.id }, el("b", {}, "Your decision"), el("div", { class: "wrap pre mono" }, ev.text));
      card.append(el("div", { class: "row" },
        el("button", { class: "primary", type: "button", onclick: () => decide(card, ev.id, true) }, "Approve and start"),
        el("button", { type: "button", onclick: () => decide(card, ev.id, false) }, "Decline")));
      add(card);
    } else if (ev.kind === "decision") {
      const card = document.getElementById("ask-" + ev.id);
      if (card) { const row = card.querySelector(".row"); if (row) row.replaceWith(el("span", { class: "badge " + (ev.approved ? "completed" : "cancelled") }, ev.approved ? "approved" : "declined")); }
    } else if (ev.kind === "error" || ev.kind === "stopped") add(el("div", { class: "banner" + (ev.kind === "error" ? " red" : "") }, ev.text));
  }
  async function poll() {
    clearTimeout(state.timer);
    if (stopped || gen !== state.gen) return;
    let data;
    try { data = await api("/api/assistant?after=" + after); }
    catch (err) { if (gen === state.gen) { status.textContent = err.message; state.timer = setTimeout(poll, 5000); } return; }
    if (gen !== state.gen) return;
    for (const ev of data.events) { render(ev); after = ev.seq; }
    busy = data.busy;
    if (data.model) model.textContent = data.model;
    send.disabled = busy;
    const running = data.scans.filter((s) => s.running).length;
    status.textContent = data.waiting.length ? "Waiting for your decision." : busy ? "Working..."
      : running ? running + " scan" + (running > 1 ? "s" : "") + " running in the background." : "";
    strip.hidden = !data.scans.length;
    strip.replaceChildren(el("b", {}, "Scans from this conversation"), ...data.scans.slice().reverse().map((s) => {
      const end = s.finished ? new Date(s.finished) : new Date();
      return el("div", { class: "row" }, s.running ? el("span", { class: "pulse", title: "Running" }) : null,
        el("a", { class: "mono", href: "#/scan/" + s.id }, s.id), el("span", {}, s.target), modeBadge(s.mode), statusBadge(s.status),
        el("span", { class: "muted" }, total(s.counts) + " assets \u00b7 " + total(s.findings) + " findings \u00b7 " + span((end - new Date(s.created)) / 1000)),
        s.error ? el("span", { class: "error wrap" }, s.error) : null);
    }));
    // keep watching while the model works or a scan from this chat is still running
    if (busy) state.timer = setTimeout(poll, 1200);
    else if (running) state.timer = setTimeout(poll, 3000);
  }
  const form = el("form", { class: "panel chatbox", onsubmit: async (e) => {
    e.preventDefault();
    const text = input.value.trim();
    if (!text || busy) return;
    send.disabled = true;
    try { await api("/api/assistant/message", { method: "POST", body: { text } }); input.value = ""; }
    catch (err) { toast(err.message, true); }
    poll();
  } }, input, el("div", { class: "row spread" }, status, el("div", { class: "row" },
    el("button", { type: "button", onclick: async () => {
      if (!confirm("Start a new conversation? The current one is cleared. Scans already running keep running.")) return;
      stopped = true;
      try { await api("/api/assistant/reset", { method: "POST" }); } catch (err) { toast(err.message, true); }
      route();
    } }, "New conversation"), send)));
  input.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) form.requestSubmit(); });

  show(gen, el("h1", {}, "Assistant"),
    el("p", { class: "muted" }, "A model plans the work and runs the reconharness tools. You decide which scans start: each one is shown to you first, at any level."),
    el("div", { class: "row" }, el("span", { class: "muted" }, "Model"), picker, searchNote),
    strip, log, form);
  await poll();
  if (gen === state.gen) input.focus();
}

// ---- account and users ----------------------------------------------------------
function passwordField(label, autocomplete) {
  const input = el("input", { type: "password", autocomplete, maxlength: "256", required: true });
  return { input, field: el("label", { class: "field" }, el("span", {}, label), input) };
}

async function accountView(gen) {
  const user = state.meta.user;
  const current = passwordField("Current password", "current-password");
  const fresh = passwordField("New password", "new-password");
  const again = passwordField("New password again", "new-password");
  const error = el("p", { class: "error", hidden: true });
  const submit = el("button", { class: "primary", type: "submit" }, "Change password");
  async function onSubmit(e) {
    e.preventDefault();
    error.hidden = true;
    if (fresh.input.value !== again.input.value) { error.textContent = "The two new passwords do not match."; error.hidden = false; return; }
    submit.disabled = true;
    try {
      await api("/api/me/password", { method: "POST", body: { current: current.input.value, new: fresh.input.value } });
      location.replace("/login");
    } catch (err) {
      error.textContent = err.message;
      error.hidden = false;
      submit.disabled = false;
    }
  }
  show(gen, el("h1", {}, "Your account"),
    el("p", { class: "muted" }, "Signed in as " + user.username + " with the " + user.role + " role."),
    el("form", { class: "panel narrow gap", onsubmit: onSubmit }, el("h2", {}, "Change password"),
      el("p", { class: "muted" }, "At least 12 characters. Changing it signs you out everywhere."),
      current.field, fresh.field, again.field, error, submit));
}

const ROLE_HELP = { admin: "Everything, plus managing users", tester: "Start and stop scans, view everything", viewer: "View only" };
async function usersView(gen) {
  if (!state.meta.user.can_manage_users) {
    show(gen, el("div", { class: "panel" }, el("h1", {}, "Users"), el("p", {}, "Only an admin can manage users.")));
    return;
  }
  const data = await api("/api/users");
  const me = state.meta.user.username;
  async function change(username, body, done) {
    try { await api("/api/users/" + encodeURIComponent(username), { method: "PATCH", body }); toast(done); }
    catch (err) { toast(err.message, true); }
    route();
  }
  function roleSelect(u) {
    const sel = el("select", { disabled: u.username === me, "aria-label": "Role for " + u.username,
      onchange: () => change(u.username, { role: sel.value }, u.username + " is now " + sel.value + ".") },
      ["admin", "tester", "viewer"].map((r) => el("option", { value: r }, r)));
    sel.value = u.role;
    return sel;
  }
  function resetPassword(u) {
    const input = el("input", { type: "password", autocomplete: "new-password", maxlength: "256", placeholder: "New password (12+ characters)" });
    const box = el("form", { class: "row gap", onsubmit: (e) => { e.preventDefault(); change(u.username, { password: input.value }, "Password set for " + u.username + ". They are signed out."); } },
      input, el("button", { class: "primary", type: "submit" }, "Set"), el("button", { type: "button", onclick: route }, "Cancel"));
    return box;
  }
  const rows = data.users.map((u) => {
    const actions = el("div", { class: "row" });
    const cell = el("td", {}, actions);
    actions.append(el("button", { onclick: () => { cell.replaceChildren(resetPassword(u)); cell.querySelector("input").focus(); } }, "Reset password"));
    if (u.username !== me) {
      actions.append(u.disabled || u.locked
        ? el("button", { onclick: () => change(u.username, { disabled: false }, u.username + " can sign in again.") }, u.disabled ? "Enable" : "Unlock")
        : el("button", { class: "ghost-danger", onclick: () => change(u.username, { disabled: true }, u.username + " is disabled and signed out.") }, "Disable"));
    }
    return el("tr", {},
      el("td", {}, el("b", {}, u.username), u.username === me ? el("span", { class: "kv" }, " (you)") : null),
      el("td", {}, roleSelect(u)),
      el("td", {}, el("span", { class: "badge " + (u.disabled ? "failed" : u.locked ? "pending" : "ok") }, u.disabled ? "disabled" : u.locked ? "locked" : "active")),
      el("td", {}, u.last_login ? when(u.last_login) : el("span", { class: "muted" }, "never")), cell);
  });

  const name = el("input", { type: "text", autocomplete: "off", spellcheck: "false", maxlength: "32", required: true });
  const pass = el("input", { type: "password", autocomplete: "new-password", maxlength: "256", required: true });
  const role = el("select", {}, ["tester", "viewer", "admin"].map((r) => el("option", { value: r }, r + " - " + ROLE_HELP[r])));
  const error = el("p", { class: "error", hidden: true });
  async function add(e) {
    e.preventDefault();
    error.hidden = true;
    try {
      const u = await api("/api/users", { method: "POST", body: { username: name.value, password: pass.value, role: role.value } });
      toast("Created " + u.username + ".");
      route();
    } catch (err) { error.textContent = err.message; error.hidden = false; }
  }
  show(gen, el("h1", {}, "Users"),
    el("p", { class: "muted" }, "Who can sign in to this installation, and what each person may do."),
    el("div", { class: "panel" }, el("table", {},
      el("thead", {}, el("tr", {}, ["User", "Role", "State", "Last sign-in", ""].map((h) => el("th", {}, h)))),
      el("tbody", {}, rows))),
    el("form", { class: "panel narrow gap", onsubmit: add }, el("h2", {}, "Add a user"),
      el("label", { class: "field" }, el("span", {}, "Username"), el("small", {}, "3 to 32 characters: letters, digits, dot, dash or underscore."), name),
      el("label", { class: "field" }, el("span", {}, "Initial password"), el("small", {}, "At least 12 characters. Give it to the person privately; they can change it under their account."), pass),
      el("label", { class: "field" }, el("span", {}, "Role"), role), error,
      el("button", { class: "primary", type: "submit" }, "Add user")));
}

// ---- router -------------------------------------------------------------------
async function route() {
  clearTimeout(state.timer);
  const hash = location.hash || "#/";
  const name = hash.startsWith("#/scan/") ? "scans" : (hash.slice(2) || "scans");
  for (const a of document.querySelectorAll("#nav a")) a.className = a.dataset.nav === name ? "on" : "";
  const gen = ++state.gen;
  try {
    if (!state.meta) {
      state.metaPromise = state.metaPromise || api("/api/meta");
      try { state.meta = await state.metaPromise; } finally { state.metaPromise = null; }
      document.getElementById("who").textContent = state.meta.user.username + " (" + state.meta.user.role + ") \u00b7 v" + state.meta.version;
      document.getElementById("nav-users").hidden = !state.meta.user.can_manage_users;
      for (const a of document.querySelectorAll("#nav a[data-nav=new], #nav a[data-nav=assistant]")) a.hidden = !state.meta.user.can_scan;
    }
    if (gen !== state.gen) return;
    if (hash.startsWith("#/scan/")) await scanView(hash.slice(7), gen);
    else if (hash === "#/new") await newView(gen);
    else if (hash === "#/assistant") await assistantView(gen);
    else if (hash === "#/tools") await toolsView(gen);
    else if (hash === "#/audit") await auditView(gen);
    else if (hash === "#/users") await usersView(gen);
    else if (hash === "#/account") await accountView(gen);
    else await scansView(gen);
  } catch (err) {
    if (gen !== state.gen) return;
    show(gen, el("div", { class: "panel" }, el("h1", {}, "Something went wrong"), el("p", { class: "error wrap" }, err.message),
      el("button", { onclick: route }, "Try again")));
  }
}
window.addEventListener("hashchange", () => { if (!location.hash.startsWith("#/scan/")) state.tab = "findings"; route(); });
document.getElementById("signout").addEventListener("click", async () => {
  try { await api("/auth/logout", { method: "POST" }); } catch (err) { /* signed out either way */ }
  location.replace("/login");
});
route();
