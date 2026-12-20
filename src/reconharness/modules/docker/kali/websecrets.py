#!/usr/bin/env python3
"""Look for exposed keys and credentials in what a website serves to every visitor.

For each site root given, this fetches the page and the scripts it loads from the same host, and
matches the text against well-known key formats. It prints one JSON line per match.

Rules it keeps to:
  * Only ordinary GET requests, the same ones a browser makes when it opens the page.
  * Same host only: a redirect or a script on another host is not followed or fetched.
  * The full secret is never printed. Output carries the first four characters and the length.
Standard library only, so the image needs nothing extra.
"""

import json
import re
import ssl
import sys
import urllib.error
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

MAX_PAGE = 2_000_000
MAX_SCRIPT = 4_000_000
MAX_SCRIPTS = 20
TIMEOUT = 10
UA = "Mozilla/5.0 (compatible; reconharness-websecrets/1.0)"

DETECTORS = [
    ("aws-access-key-id", "AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("github-token", "GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
    ("slack-token", "Slack token", r"\bxox[baprs]-[A-Za-z0-9-]{10,250}\b"),
    ("slack-webhook", "Slack webhook URL", r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"),
    ("stripe-live-key", "Stripe live secret key", r"\b[sr]k_live_[0-9A-Za-z]{20,250}\b"),
    ("sendgrid-key", "SendGrid API key", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
    ("private-key", "Private key block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    ("google-api-key", "Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("url-credentials", "Username and password inside a URL",
     r"\b[a-z][a-z0-9+.-]{1,15}://[^\s/:@\"'<>]{1,64}:[^\s/:@\"'<>]{3,64}@[A-Za-z0-9.-]{3,253}"),
]
COMPILED = [(i, n, re.compile(p)) for i, n, p in DETECTORS]
# Shown in the report so a reader does not over-read a match.
NOTES = {
    "google-api-key": "Often public by design (Maps, Firebase). Check which APIs and referrers it is restricted to.",
    "aws-access-key-id": "The ID alone is not a credential; look for the matching secret key nearby.",
}


class _SameHost(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201
        if urlsplit(newurl).hostname != urlsplit(req.full_url).hostname:
            return None  # leaving the host: stop here
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _Scripts(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.srcs: list[str] = []

    def handle_starttag(self, tag, attrs):  # noqa: ANN001, ANN201
        if tag == "script":
            src = dict(attrs).get("src")
            if src:
                self.srcs.append(src)


def fetch(opener, url: str, limit: int) -> str:  # noqa: ANN001
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})  # noqa: S310
    with opener.open(req, timeout=TIMEOUT) as resp:
        return resp.read(limit).decode("utf-8", errors="replace")


def redact(value: str) -> str:
    return value[:4] + "..." if len(value) > 8 else "..."


def scan(text: str, where: str, page: str) -> list[dict]:
    out = []
    seen = set()
    for det_id, name, rx in COMPILED:
        for m in rx.finditer(text):
            value = m.group(0)
            if det_id == "url-credentials":
                value = value.split("://", 1)[1].split("@", 1)[0]  # user:password
                if value.split(":", 1)[1].lower() in ("password", "pass", "passwd", "xxx", "****", "secret", "port"):
                    continue  # documentation placeholders
            if (det_id, value) in seen:
                continue
            seen.add((det_id, value))
            out.append({"detector": det_id, "name": name, "url": where, "page": page,
                        "line": text.count("\n", 0, m.start()) + 1, "hint": redact(value), "length": len(value),
                        "note": NOTES.get(det_id, "")})
    return out


def main() -> int:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False  # a broken certificate must not hide an exposed key
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(_SameHost, urllib.request.HTTPSHandler(context=ctx))
    with open(sys.argv[1], encoding="utf-8") as fh:
        pages = [line.strip() for line in fh if line.strip().startswith(("http://", "https://"))]
    for page in pages:
        host = urlsplit(page).hostname
        try:
            html = fetch(opener, page, MAX_PAGE)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print(f"skip {page}: {exc}", file=sys.stderr)
            continue
        results = scan(html, page, page)
        parser = _Scripts()
        try:
            parser.feed(html)
        except Exception:  # noqa: BLE001, S110 - malformed markup: keep what was parsed
            pass
        done: set[str] = set()
        for src in parser.srcs:
            url = urljoin(page, src)
            if urlsplit(url).hostname != host or url in done or len(done) >= MAX_SCRIPTS:
                continue
            done.add(url)
            try:
                results += scan(fetch(opener, url, MAX_SCRIPT), url, page)
            except (urllib.error.URLError, OSError, ValueError) as exc:
                print(f"skip {url}: {exc}", file=sys.stderr)
        for r in results:
            print(json.dumps(r), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
