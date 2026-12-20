"""Exposure analyzers: what an outsider can reach or read without being let in.

  * which web endpoints ask for sign-in and which answer without it
  * services that answer without a password
  * keys and credentials found in public code and web pages (always redacted)
  * the target's public repositories, and other public code that names it
  * email addresses that can be collected from public sources
"""

from __future__ import annotations

from collections import defaultdict
from typing import ClassVar
from urllib.parse import urlsplit

from reconharness.sdk import (
    Analyzer,
    Entity,
    Finding,
    GraphView,
    ModuleContext,
    ModuleKind,
    ModuleManifest,
    Severity,
)

LOGIN_WORDS = ("login", "log-in", "logon", "signin", "sign-in", "sign_in", "sso", "saml", "oauth", "openid",
               "authorize", "adfs", "auth/", "/auth", "account/", "cas/")
LOGIN_HOSTS = ("login.microsoftonline.com", "accounts.google.com", "okta.com", "auth0.com", "onelogin.com",
               "pingidentity.com", "login.live.com", "duosecurity.com", "zoho.com/accounts", "amazoncognito.com")
LOGIN_TITLES = ("log in", "login", "sign in", "signin", "sign-in", "single sign-on", "authentication", "logon")
# Hostname labels and page titles that suggest something other than a public website.
SENSITIVE_HINTS = ("admin", "internal", "intranet", "staging", "stage", "dev", "test", "uat", "qa", "vpn", "jenkins",
                   "grafana", "kibana", "gitlab", "jira", "confluence", "dashboard", "console", "portal", "api",
                   "swagger", "phpmyadmin", "backup", "db", "sql", "monitor", "metrics", "tableau", "elastic")

ACCESS_LABEL = {
    "open": "Answers without sign-in",
    "login-page": "Shows a sign-in page",
    "login-redirect": "Redirects to sign-in",
    "auth-required": "Requires sign-in (HTTP 401)",
    "denied": "Access denied (HTTP 403)",
    "redirect": "Redirects elsewhere",
    "error": "Error response",
    "archived": "Archived, not requested by this scan",
    "unknown": "Not determined",
}


def classify_access(e: Entity) -> tuple[str, str]:
    """How a web endpoint treats a visitor who has not signed in: (state, reason).

    Judged from one ordinary response: the status code, where a redirect points, the page title and
    whether the page has a password field. 'open' means no sign-in was asked for on that request,
    which is normal for a public website and a finding for anything meant to be private.
    """
    a = e.attrs
    try:
        status = int(a.get("status"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        if a.get("archived"):
            return "archived", "seen in a web archive; this scan sent it no request"
        return "unknown", "no response was recorded"
    where = str(a.get("location") or "").lower()
    if not where and 300 <= status < 400:
        where = str(a.get("final_url") or "").lower()
    title = str(a.get("title") or "").lower()
    if status in (401, 407):
        return "auth-required", f"HTTP {status}"
    if status == 403:
        return "denied", "HTTP 403"
    if 300 <= status < 400:
        if where and (any(h in where for h in LOGIN_HOSTS) or any(w in where for w in LOGIN_WORDS)):
            return "login-redirect", f"HTTP {status} to {urlsplit(where).hostname or where[:60]}"
        return "redirect", f"HTTP {status}" + (f" to {urlsplit(where).hostname or where[:60]}" if where else "")
    if 200 <= status < 300:
        final = str(a.get("final_url") or "").lower()
        if a.get("password_field"):
            return "login-page", "the page has a password field"
        if any(t in title for t in LOGIN_TITLES) or any(w in urlsplit(final or e.value).path.lower()
                                                        for w in ("login", "signin", "logon", "sso")):
            return "login-page", "the title or address says sign-in"
        return "open", f"HTTP {status}, no sign-in asked for"
    return "error", f"HTTP {status}"


def looks_sensitive(e: Entity) -> str | None:
    """The word that suggests this endpoint is not meant to be a public website, if any."""
    host = urlsplit(e.value).hostname or ""
    labels = set(host.replace("-", ".").split(".")[:-2])
    hay = " ".join([str(e.attrs.get("title") or ""), urlsplit(e.value).path]).lower()
    for word in SENSITIVE_HINTS:
        if word in labels or (len(word) > 3 and word in hay):
            return word
    return None


def _listing(values: list[str], limit: int = 12) -> str:
    return ", ".join(values[:limit]) + (f" and {len(values) - limit} more" if len(values) > limit else "")


class OpenAccess(Analyzer):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="open-access", name="Endpoints and services without sign-in", kind=ModuleKind.ANALYZER,
        description="Web endpoints that answer without asking for sign-in, and services that accept "
                    "a connection without a password")

    async def analyze(self, graph: GraphView, ctx: ModuleContext) -> list[Finding]:
        out: list[Finding] = []
        sensitive: list[tuple[Entity, str]] = []
        plain: list[Entity] = []
        for e in graph.entities(type="url", scope="in"):
            state, _ = classify_access(e)
            if state != "open":
                continue
            word = looks_sensitive(e)
            if word:
                sensitive.append((e, word))
            else:
                plain.append(e)
        if sensitive:
            out.append(Finding(
                rule_id=self.id, severity=Severity.MEDIUM,
                title=f"Sensitive-looking endpoints answer without sign-in ({len(sensitive)})",
                description=("These returned content to an anonymous request, and their name or title suggests "
                             "they are not public websites: "
                             + _listing([f"{e.value} ('{w}')" for e, w in sensitive])
                             + ". Open each one and confirm what an anonymous visitor can see or do."),
                entity_keys=[e.key for e, _ in sensitive]))
        if plain:
            out.append(Finding(
                rule_id=self.id, severity=Severity.INFO,
                title=f"Endpoints that answer without sign-in ({len(plain)})",
                description=("Normal for public websites. Listed so each can be confirmed as intended: "
                             + _listing([e.value for e in plain]) + "."),
                entity_keys=[e.key for e in plain]))
        services = [e for e in graph.entities(type="service", scope="in") if e.attrs.get("open_access")]
        if services:
            out.append(Finding(
                rule_id=self.id, severity=Severity.HIGH,
                title=f"Services that answer without a password ({len(services)})",
                description=("Anyone on the internet can read from, and often write to, these services: "
                             + _listing([f"{e.value} ({e.attrs['open_access']})" for e in services])
                             + ". Require authentication and restrict the port to the sources that need it."),
                entity_keys=[e.key for e in services]))
        return out


class ExposedSecrets(Analyzer):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="exposed-secrets", name="Exposed keys and credentials", kind=ModuleKind.ANALYZER,
        description="Keys, tokens and passwords found in public repositories and web pages (shown redacted)")
    # Formats that are frequently public by design or are not a credential on their own.
    LOW_SIGNAL: ClassVar[set[str]] = {"google-api-key", "aws-access-key-id", "generic-api-key"}

    async def analyze(self, graph: GraphView, ctx: ModuleContext) -> list[Finding]:
        groups: dict[tuple[str, str, bool], list[Entity]] = defaultdict(list)
        for e in graph.entities(type="secret"):
            if e.scope.value == "out":
                continue
            groups[(str(e.attrs.get("found_in") or "source"), str(e.attrs.get("detector") or "secret"),
                    e.attrs.get("confidence") == "low")].append(e)
        out = []
        for (found_in, detector, weak), hits in sorted(groups.items()):
            name = str(hits[0].attrs.get("name") or detector)[:120]
            places = sorted({str(e.attrs.get("repository") or e.attrs.get("file") or "") for e in hits} - {""})
            where = "public repository history" if found_in == "repository" else "pages served to every visitor"
            sev = Severity.MEDIUM if detector in self.LOW_SIGNAL else Severity.HIGH
            note = str(hits[0].attrs.get("note") or "")
            if weak:
                # The scanner matched on nearby wording, and the value has the shape of ordinary text.
                out.append(Finding(
                    rule_id=self.id, severity=Severity.INFO,
                    title=f"Scanner matches that look like plain text: {name} ({len(hits)})",
                    description=(f"Found in {where}: {_listing(places, 8)}. The scanner flagged these because of the "
                                 "words around them. "
                                 + ("The values have the exact shape of a file hash (MD5, SHA-1 or SHA-256). "
                                    if hits[0].attrs.get("tool") == "trufflehog" else
                                    "The values hold no digits, which generated keys nearly always do. ")
                                 + "Open each location once to confirm before leaving it out of a report."),
                    entity_keys=[e.key for e in hits]))
                continue
            out.append(Finding(
                rule_id=self.id, severity=sev, title=f"Exposed secret: {name} ({len(hits)})",
                description=(f"Found in {where}: {_listing(places, 8)}. Values are redacted here; the exact file, "
                             "line and commit are in the secrets table. Treat each as compromised: revoke and "
                             "replace it, then remove it from the source. Deleting the line does not remove it "
                             "from repository history. " + note).strip(),
                entity_keys=[e.key for e in hits]))
        return out


class CloudResources(Analyzer):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="cloud-resources", name="Cloud storage and apps", kind=ModuleKind.ANALYZER,
        description="Cloud storage and apps whose names match the target, and which of them are open to anyone")

    async def analyze(self, graph: GraphView, ctx: ModuleContext) -> list[Finding]:
        found = graph.entities(type="cloud")
        is_open = [e for e in found if "OPEN" in str(e.attrs.get("state") or "")]
        rest = [e for e in found if e not in is_open]
        caveat = ("These are name matches: a resource with this name exists, which does not prove the target "
                  "owns it. Confirm ownership before reporting.")
        out = []
        if is_open:
            out.append(Finding(
                rule_id=self.id, severity=Severity.MEDIUM,
                title=f"Open cloud storage named after the target ({len(is_open)})",
                description=("Anyone can list or read these without signing in: "
                             + _listing([e.value for e in is_open], 8) + ". " + caveat),
                entity_keys=[e.key for e in is_open]))
        if rest:
            out.append(Finding(
                rule_id=self.id, severity=Severity.INFO,
                title=f"Cloud resources named after the target ({len(rest)})",
                description=("These exist and did not answer as open: " + _listing([e.value for e in rest], 8)
                             + ". " + caveat),
                entity_keys=[e.key for e in rest]))
        return out


class PublicCode(Analyzer):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="public-code", name="Public source code", kind=ModuleKind.ANALYZER,
        description="The target's public repositories, and other public code that names its domains")

    async def analyze(self, graph: GraphView, ctx: ModuleContext) -> list[Finding]:
        repos = graph.entities(type="repository")
        own = [e for e in repos if str(e.attrs.get("ownership", "")).startswith("target")]
        other = [e for e in repos if not str(e.attrs.get("ownership", "")).startswith("target")]
        unscanned = sum(1 for e in own if e.attrs.get("ownership") != "target")
        out = []
        if own:
            out.append(Finding(
                rule_id=self.id, severity=Severity.INFO, title=f"Public repositories owned by the target ({len(own)})",
                description=("Review each for internal hostnames, configuration and anything not meant to be public: "
                             + _listing([e.value for e in own]) + "."
                             + (f" {unscanned} of them (forks, or beyond the scan limit) were not searched for secrets."
                                if unscanned else "")),
                entity_keys=[e.key for e in own]))
        if other:
            files = sum(len(e.attrs.get("files") or []) for e in other)
            out.append(Finding(
                rule_id=self.id, severity=Severity.LOW,
                title=f"Third-party public code mentions the target ({len(other)} repositories, {files} files)",
                description=("Code outside the target's control that names its domains. This is where staff and "
                             "contractors leak internal addresses, configuration and credentials: "
                             + _listing([e.value for e in other]) + ". The matching files are in the "
                             "repositories table; these repositories were not scanned."),
                entity_keys=[e.key for e in other]))
        return out


class ExposedEmails(Analyzer):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(
        id="exposed-emails", name="Exposed email addresses", kind=ModuleKind.ANALYZER,
        description="Email addresses at the target's domains that public sources reveal")

    async def analyze(self, graph: GraphView, ctx: ModuleContext) -> list[Finding]:
        emails = graph.entities(type="email", scope="in")
        if not emails:
            return []
        return [Finding(
            rule_id=self.id, severity=Severity.INFO, title=f"Email addresses exposed in public sources ({len(emails)})",
            description=("Usable for phishing and password-guessing: " + _listing([e.value for e in emails], 20)
                         + ". Check them against breach data and make sure each account has multi-factor sign-in."),
            entity_keys=[e.key for e in emails])]


EXPOSURE_ANALYZERS = [OpenAccess(), ExposedSecrets(), CloudResources(), PublicCode(), ExposedEmails()]
