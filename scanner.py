#!/usr/bin/env python3
"""
PageSourceAnalyzer - authorized bug-bounty recon scanner.

Fetches HTML + linked JS (and optionally source maps), scans deterministically
for likely-sensitive artifacts, optionally crawls same-origin pages, stores
findings in SQLite for run-over-run diffing, and can hand a masked summary
to an OpenAI model for triage.

Only use on targets you are explicitly authorized to test.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sqlite3
import sys
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse
from xml.etree import ElementTree as ET

import requests
import tldextract
from bs4 import BeautifulSoup, Comment
from dotenv import load_dotenv

load_dotenv()

USER_AGENT = os.getenv(
    "SCANNER_USER_AGENT",
    "PageSourceAnalyzer/1.0 (+authorized-bugbounty-recon)",
)
DEFAULT_TIMEOUT = 12
DEFAULT_MODEL = os.getenv("OPENAI_MODEL", "gpt-4.1-mini")


# ---------------------------------------------------------------------------
# Detection rules
# ---------------------------------------------------------------------------

SECRET_PATTERNS: Dict[str, str] = {
    "aws_access_key_id": r"\bAKIA[0-9A-Z]{16}\b",
    "aws_temp_access_key_id": r"\bASIA[0-9A-Z]{16}\b",
    "google_api_key": r"\bAIza[0-9A-Za-z\-_]{35}\b",
    "slack_token": r"\bxox[baprs]-[0-9A-Za-z-]{10,100}\b",
    "github_token": r"\bgh[pousr]_[A-Za-z0-9_]{36,255}\b",
    "stripe_secret_key": r"\bsk_(?:live|test)_[0-9a-zA-Z]{24,99}\b",
    "stripe_publishable_key": r"\bpk_(?:live|test)_[0-9a-zA-Z]{24,99}\b",
    "twilio_sid": r"\bAC[a-f0-9]{32}\b",
    "sendgrid_api_key": r"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\b",
    "mailgun_api_key": r"\bkey-[0-9a-zA-Z]{32}\b",
    "jwt": r"\beyJ[A-Za-z0-9_\-]+?\.[A-Za-z0-9_\-]+?\.[A-Za-z0-9_\-]+?\b",
    "bearer_token": r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{20,}\b",
    "basic_auth_header": r"(?i)\bbasic\s+[A-Za-z0-9+/=]{20,}\b",
    "private_key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
    "generic_secret_assignment": (
        r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|client[_-]?secret|"
        r"auth[_-]?token|access[_-]?token|refresh[_-]?token)\b\s*[:=]\s*"
        r"['\"][^'\"]{6,}['\"]"
    ),
    "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "ipv4_internal": (
        r"\b(?:10|172\.(?:1[6-9]|2[0-9]|3[0-1])|192\.168)\.\d{1,3}\.\d{1,3}\b"
    ),
    "url": r"https?://[^\s\"'<>]+",
    "endpoint_path": (
        r"['\"](\/(?:api|admin|internal|debug|dev|staging|test|graphql|v[0-9]+)"
        r"\/[^'\"\s]+)['\"]"
    ),
    "source_map_ref": r"sourceMappingURL=([^\s\"'*]+\.map)",
    "firebase_url": r"https?:\/\/[a-z0-9-]+\.firebaseio\.com",
    "s3_bucket_url": r"https?:\/\/[a-z0-9.\-]+\.s3[a-z0-9.\-]*\.amazonaws\.com",
}

COMMENT_KEYWORDS = re.compile(
    r"(?i)\b(todo|fixme|hack|xxx|password|passwd|secret|token|api[_-]?key|"
    r"debug|admin|internal|staging|dev|deprecated|temporary|"
    r"remove before prod|do not commit)\b"
)

# DOM-XSS / HTML-injection sinks. These are JavaScript constructs that turn
# strings into live DOM, code, or navigation. Dangerous when fed untrusted data.
DOM_XSS_SINKS: Dict[str, str] = {
    "innerHTML_assignment": r"\.\s*(?:innerHTML|outerHTML)\s*\+?=",
    "insert_adjacent_html": r"\.\s*insertAdjacentHTML\s*\(",
    "document_write": r"\bdocument\s*\.\s*write(?:ln)?\s*\(",
    "eval_call": r"(?<![A-Za-z0-9_$.])eval\s*\(",
    "function_constructor": r"\bnew\s+Function\s*\(",
    "settimeout_string": r"\bset(?:Timeout|Interval)\s*\(\s*['\"`]",
    "jquery_html_sink": (
        r"\$\s*\([^)]{0,200}\)\s*\.\s*"
        r"(?:html|append|prepend|after|before|replaceWith|wrap|wrapAll|wrapInner)\s*\("
    ),
    "jquery_selector_concat": r"\$\s*\(\s*['\"][^'\"]*['\"]?\s*\+",
    "react_dangerously_set_inner_html": r"\bdangerouslySetInnerHTML\b",
    "vue_v_html": r"(?:\s|\")v-html\s*=",
    "angular_inner_html_binding": r"\[innerHTML\]\s*=",
    "angular_bypass_security_trust": (
        r"\bbypassSecurityTrust(?:Html|Script|Url|ResourceUrl|Style)\s*\("
    ),
    "location_assignment": r"\b(?:window\s*\.\s*)?location(?:\s*\.\s*href)?\s*=(?!=)",
}

# Common DOM sources: user-controllable strings the browser exposes to JS.
DOM_XSS_SOURCES: Dict[str, str] = {
    "location_hash": r"\blocation\s*\.\s*hash\b",
    "location_search": r"\blocation\s*\.\s*search\b",
    "location_href_read": r"\blocation\s*\.\s*href\b",
    "location_pathname": r"\blocation\s*\.\s*pathname\b",
    "document_url": r"\bdocument\s*\.\s*(?:URL|documentURI|baseURI)\b",
    "document_referrer": r"\bdocument\s*\.\s*referrer\b",
    "document_cookie_read": r"\bdocument\s*\.\s*cookie\b",
    "window_name": r"\bwindow\s*\.\s*name\b",
    "storage_get_item": r"\b(?:local|session)Storage\s*\.\s*getItem\s*\(",
    "url_search_params": r"\bnew\s+URLSearchParams\s*\(|\.\s*searchParams\b",
    "post_message_listener": (
        r"addEventListener\s*\(\s*['\"]message['\"]"
    ),
}

# Default proximity (in characters) for correlating a source to a sink in the
# same file. Tuned to roughly one short function body's worth of distance.
DOM_XSS_PROXIMITY_CHARS = 600

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    source_url: str
    location: str
    finding_type: str
    severity_hint: str
    match: str
    context: str

    def key(self) -> Tuple[str, str, str, str]:
        return (self.source_url, self.location, self.finding_type, self.match)


@dataclass
class ScanResult:
    target: str
    started_at: str
    finished_at: str = ""
    fetched_assets: List[str] = field(default_factory=list)
    script_urls: List[str] = field(default_factory=list)
    discovered_urls: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    ai_triage: Optional[str] = None
    ai_report_path: Optional[str] = None
    new_findings_vs_previous: Optional[int] = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def mask_secret(value: str) -> str:
    value = value.strip()
    if len(value) <= 12:
        return value
    return f"{value[:6]}...{value[-4:]}"


def severity_for(finding_type: str) -> str:
    critical = {
        "private_key",
        "aws_access_key_id",
        "aws_temp_access_key_id",
        "github_token",
        "slack_token",
        "google_api_key",
        "stripe_secret_key",
        "sendgrid_api_key",
        "mailgun_api_key",
        "jwt",
        "bearer_token",
        "basic_auth_header",
    }
    medium = {
        "generic_secret_assignment",
        "source_map_ref",
        "endpoint_path",
        "stripe_publishable_key",
        "twilio_sid",
        "firebase_url",
        "s3_bucket_url",
        "ipv4_internal",
    }
    if finding_type in critical:
        return "high"
    if finding_type in medium:
        return "medium"
    if finding_type in {"email", "url"}:
        return "info"
    return "low"


def context_snippet(text: str, start: int, end: int, radius: int = 80) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    snippet = text[left:right]
    return " ".join(snippet.split())


def same_registered_domain(a: str, b: str) -> bool:
    ea, eb = tldextract.extract(a), tldextract.extract(b)
    return (ea.domain, ea.suffix) == (eb.domain, eb.suffix) and ea.domain != ""


class ProgressReporter:
    def __init__(self, enabled: bool = True):
        self.enabled = enabled

    def start(self, target: str) -> None:
        if not self.enabled:
            return
        print(
            r"""
   ____                  _____                              ___                __
  / __ \____ _____ ____ / ___/____  __  _____________     /   |  ____  ____ _/ /_  ______  ___  _____
 / /_/ / __ `/ __ `/ _ \\__ \/ __ \/ / / / ___/ ___/ _ \   / /| | / __ \/ __ `/ / / / / / /_  / / _ \/ ___/
/ ____/ /_/ / /_/ /  __/__/ / /_/ / /_/ / /  / /__/  __/  / ___ |/ / / / /_/ / / /_/ /_/ / / /_/  __/ /
/_/    \__,_/\__, /\___/____/ .___/\__,_/_/   \___/\___/  /_/  |_/_/ /_/\__,_/_/\__, /\__, / /___/\___/_/
            /____/         /_/                                                  /____//____/
"""
        )
        print(f"[>] Target: {target}", flush=True)

    def step(self, message: str) -> None:
        if self.enabled:
            print(f"[>] {message}", flush=True)

    def done(self, message: str) -> None:
        if self.enabled:
            print(f"[+] {message}", flush=True)


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------


class HttpClient:
    def __init__(self, timeout: int = DEFAULT_TIMEOUT, delay_seconds: float = 0.0):
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": USER_AGENT,
                "Accept": (
                    "text/html,application/xhtml+xml,application/javascript,"
                    "text/javascript,application/json,*/*"
                ),
            }
        )
        self.timeout = timeout
        self.delay_seconds = delay_seconds

    def get(self, url: str) -> requests.Response:
        if self.delay_seconds:
            time.sleep(self.delay_seconds)
        return self.session.get(url, timeout=self.timeout, allow_redirects=True)


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------


def scan_text(source_url: str, location: str, text: str) -> List[Finding]:
    findings: List[Finding] = []

    for finding_type, pattern in SECRET_PATTERNS.items():
        for match in re.finditer(pattern, text):
            raw = match.group(0)
            findings.append(
                Finding(
                    source_url=source_url,
                    location=location,
                    finding_type=finding_type,
                    severity_hint=severity_for(finding_type),
                    match=mask_secret(raw),
                    context=context_snippet(text, match.start(), match.end()),
                )
            )

    for candidate in re.findall(r"['\"]([A-Za-z0-9_\-+/=]{24,})['\"]", text):
        if shannon_entropy(candidate) >= 4.2:
            findings.append(
                Finding(
                    source_url=source_url,
                    location=location,
                    finding_type="high_entropy_string",
                    severity_hint="medium",
                    match=mask_secret(candidate),
                    context="High-entropy string. Needs manual validation.",
                )
            )

    return findings


def extract_html_comments(source_url: str, html: str) -> List[Finding]:
    soup = BeautifulSoup(html, "lxml")
    findings: List[Finding] = []
    for comment in soup.find_all(string=lambda t: isinstance(t, Comment)):
        text = str(comment).strip()
        if not text:
            continue
        if COMMENT_KEYWORDS.search(text):
            findings.append(
                Finding(
                    source_url=source_url,
                    location="html_comment",
                    finding_type="suspicious_comment",
                    severity_hint="low",
                    match=mask_secret(text[:200]),
                    context=text[:500],
                )
            )
        findings.extend(scan_text(source_url, "html_comment", text))
    return findings


def extract_inline_scripts(source_url: str, html: str) -> List[Finding]:
    soup = BeautifulSoup(html, "lxml")
    findings: List[Finding] = []
    for index, script in enumerate(soup.find_all("script")):
        if script.get("src"):
            continue
        inline_js = script.string or script.get_text() or ""
        if inline_js.strip():
            findings.extend(scan_text(source_url, f"inline_script_{index}", inline_js))
    return findings


def iter_inline_scripts(html: str) -> Iterable[Tuple[int, str]]:
    """Yield (index, script_text) for each inline <script> in the document."""
    soup = BeautifulSoup(html, "lxml")
    for index, script in enumerate(soup.find_all("script")):
        if script.get("src"):
            continue
        inline_js = script.string or script.get_text() or ""
        if inline_js.strip():
            yield index, inline_js


def _has_dynamic_argument(text: str, sink_end: int, lookahead: int = 200) -> bool:
    """Heuristic: does the sink look like it's being fed a dynamic value?"""
    snippet = text[sink_end : sink_end + lookahead]
    head = snippet[: min(120, len(snippet))]
    return bool(re.search(r"\+|\$\{|`", head))


def scan_dom_xss(
    source_url: str,
    location: str,
    text: str,
    proximity: int = DOM_XSS_PROXIMITY_CHARS,
) -> List[Finding]:
    """Detect DOM-XSS / HTML-injection sinks and correlate them to nearby sources.

    Severity model:
      - high  : a sink occurs within `proximity` characters of a known source
                (likely a tainted data flow worth manual review).
      - medium: a sink is fed something that looks dynamic (string
                concatenation, template literal) but no source is nearby.
      - Standalone sources or standalone sinks without either signal are
        intentionally NOT emitted to keep noise down on bundled JS.
    """
    sinks: List[Tuple[str, int, int]] = []
    for name, pattern in DOM_XSS_SINKS.items():
        for match in re.finditer(pattern, text):
            sinks.append((name, match.start(), match.end()))

    sources: List[Tuple[str, int, int]] = []
    for name, pattern in DOM_XSS_SOURCES.items():
        for match in re.finditer(pattern, text):
            sources.append((name, match.start(), match.end()))

    findings: List[Finding] = []
    correlated_sink_keys: Set[Tuple[int, int]] = set()

    for sink_name, sink_start, sink_end in sinks:
        for source_name, source_start, source_end in sources:
            distance = min(
                abs(sink_start - source_end),
                abs(source_start - sink_end),
            )
            if distance > proximity:
                continue
            correlated_sink_keys.add((sink_start, sink_end))
            lo = min(sink_start, source_start)
            hi = max(sink_end, source_end)
            findings.append(
                Finding(
                    source_url=source_url,
                    location=location,
                    finding_type="dom_xss_sink_with_source",
                    severity_hint="high",
                    match=f"{sink_name} <- {source_name}",
                    context=context_snippet(text, lo, hi, radius=80)[:600],
                )
            )
            break

    for sink_name, sink_start, sink_end in sinks:
        if (sink_start, sink_end) in correlated_sink_keys:
            continue
        if not _has_dynamic_argument(text, sink_end):
            continue
        findings.append(
            Finding(
                source_url=source_url,
                location=location,
                finding_type="dom_xss_dynamic_sink",
                severity_hint="medium",
                match=sink_name,
                context=context_snippet(text, sink_start, sink_end, radius=100)[:500],
            )
        )

    return findings


def scan_security_headers(source_url: str, headers: Dict[str, str]) -> List[Finding]:
    """Flag missing/weak security headers that aggravate HTML injection / XSS."""
    findings: List[Finding] = []
    csp = headers.get("Content-Security-Policy") or headers.get(
        "content-security-policy"
    )
    if not csp:
        findings.append(
            Finding(
                source_url=source_url,
                location="response_headers",
                finding_type="missing_csp_header",
                severity_hint="medium",
                match="Content-Security-Policy header not set",
                context=(
                    "No CSP header was returned for this page. Successful HTML "
                    "injection / DOM-XSS has fewer browser-level mitigations."
                ),
            )
        )
        return findings

    lowered = csp.lower()
    snippet = csp[:300]
    if "'unsafe-inline'" in lowered and (
        "script-src" in lowered or "default-src" in lowered
    ):
        findings.append(
            Finding(
                source_url=source_url,
                location="response_headers",
                finding_type="csp_unsafe_inline",
                severity_hint="medium",
                match="unsafe-inline in script-src/default-src",
                context=f"CSP value: {snippet}",
            )
        )
    if "'unsafe-eval'" in lowered:
        findings.append(
            Finding(
                source_url=source_url,
                location="response_headers",
                finding_type="csp_unsafe_eval",
                severity_hint="medium",
                match="unsafe-eval present",
                context=f"CSP value: {snippet}",
            )
        )
    return findings


def extract_script_urls(base_url: str, html: str) -> List[str]:
    soup = BeautifulSoup(html, "lxml")
    urls: Set[str] = set()
    for script in soup.find_all("script"):
        src = script.get("src")
        if not src:
            continue
        absolute = urljoin(base_url, src)
        parsed = urlparse(absolute)
        if parsed.scheme in {"http", "https"}:
            urls.add(absolute)
    return sorted(urls)


def extract_same_origin_links(base_url: str, html: str) -> List[str]:
    soup = BeautifulSoup(html, "lxml")
    base_host = urlparse(base_url).netloc
    out: Set[str] = set()
    for anchor in soup.find_all("a"):
        href = anchor.get("href")
        if not href:
            continue
        absolute = urljoin(base_url, href)
        parsed = urlparse(absolute)
        if parsed.scheme not in {"http", "https"}:
            continue
        if parsed.netloc != base_host:
            continue
        clean = parsed._replace(fragment="").geturl()
        out.add(clean)
    return sorted(out)


# ---------------------------------------------------------------------------
# Discovery: robots.txt, sitemap.xml, source maps
# ---------------------------------------------------------------------------


def discover_from_robots(http: HttpClient, base_url: str) -> List[str]:
    parsed = urlparse(base_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    discovered: Set[str] = set()
    try:
        response = http.get(robots_url)
        if response.status_code != 200:
            return []
        for line in response.text.splitlines():
            line = line.strip()
            lower = line.lower()
            if lower.startswith(("disallow:", "allow:")):
                path = line.split(":", 1)[1].strip()
                if path and path != "/":
                    discovered.add(urljoin(robots_url, path))
            elif lower.startswith("sitemap:"):
                discovered.add(line.split(":", 1)[1].strip())
    except requests.RequestException:
        return []
    return sorted(discovered)


def discover_from_sitemap(http: HttpClient, base_url: str) -> List[str]:
    parsed = urlparse(base_url)
    sitemap_url = f"{parsed.scheme}://{parsed.netloc}/sitemap.xml"
    discovered: Set[str] = set()
    try:
        response = http.get(sitemap_url)
        if response.status_code != 200:
            return []
        root = ET.fromstring(response.text)
        for loc in root.iter():
            if loc.tag.endswith("loc") and loc.text:
                discovered.add(loc.text.strip())
    except (requests.RequestException, ET.ParseError):
        return []
    return sorted(discovered)


def fetch_source_map(
    http: HttpClient, js_url: str, js_text: str
) -> Optional[Tuple[str, str, List[str]]]:
    """Return (map_url, raw_map_text, original_sources) if a source map is reachable."""
    match = re.search(r"sourceMappingURL=([^\s\"'*]+\.map)", js_text)
    if not match:
        return None
    map_url = urljoin(js_url, match.group(1).strip())
    try:
        response = http.get(map_url)
        if response.status_code != 200:
            return None
        data = response.json()
    except (requests.RequestException, ValueError):
        return None
    sources = data.get("sources", []) if isinstance(data, dict) else []
    return map_url, response.text, list(sources)


# ---------------------------------------------------------------------------
# Dedup / sort
# ---------------------------------------------------------------------------


def dedupe_and_sort(findings: Iterable[Finding]) -> List[Finding]:
    seen: Set[Tuple[str, str, str, str]] = set()
    unique: List[Finding] = []
    for finding in findings:
        if finding.key() in seen:
            continue
        seen.add(finding.key())
        unique.append(finding)
    unique.sort(key=lambda item: SEVERITY_ORDER.get(item.severity_hint, 99))
    return unique


# ---------------------------------------------------------------------------
# Scope guard
# ---------------------------------------------------------------------------


def load_scope(scope_file: Optional[str]) -> Optional[Set[str]]:
    if not scope_file:
        return None
    if not os.path.exists(scope_file):
        raise FileNotFoundError(f"Scope file not found: {scope_file}")
    hosts: Set[str] = set()
    with open(scope_file, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            hosts.add(line.lower())
    return hosts


def host_in_scope(url: str, scope: Optional[Set[str]]) -> bool:
    if scope is None:
        return True
    host = urlparse(url).netloc.lower()
    if host in scope:
        return True
    return any(host.endswith("." + entry) for entry in scope)


# ---------------------------------------------------------------------------
# SQLite history
# ---------------------------------------------------------------------------


def open_db(path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS findings (
            target TEXT NOT NULL,
            source_url TEXT NOT NULL,
            location TEXT NOT NULL,
            finding_type TEXT NOT NULL,
            severity_hint TEXT NOT NULL,
            match TEXT NOT NULL,
            context TEXT,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            PRIMARY KEY (target, source_url, location, finding_type, match)
        )
        """
    )
    connection.commit()
    return connection


def persist_findings(
    connection: sqlite3.Connection, target: str, findings: List[Finding]
) -> int:
    now = datetime.now(timezone.utc).isoformat()
    new_count = 0
    cursor = connection.cursor()
    for finding in findings:
        cursor.execute(
            "SELECT 1 FROM findings WHERE target=? AND source_url=? AND location=? "
            "AND finding_type=? AND match=?",
            (
                target,
                finding.source_url,
                finding.location,
                finding.finding_type,
                finding.match,
            ),
        )
        if cursor.fetchone() is None:
            new_count += 1
            cursor.execute(
                "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    target,
                    finding.source_url,
                    finding.location,
                    finding.finding_type,
                    finding.severity_hint,
                    finding.match,
                    finding.context,
                    now,
                    now,
                ),
            )
        else:
            cursor.execute(
                "UPDATE findings SET last_seen=? WHERE target=? AND source_url=? "
                "AND location=? AND finding_type=? AND match=?",
                (
                    now,
                    target,
                    finding.source_url,
                    finding.location,
                    finding.finding_type,
                    finding.match,
                ),
            )
    connection.commit()
    return new_count


# ---------------------------------------------------------------------------
# AI triage
# ---------------------------------------------------------------------------


def ai_triage(findings: List[Finding], model: str = DEFAULT_MODEL) -> str:
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return "AI triage skipped: OPENAI_API_KEY is not set."
    try:
        from openai import OpenAI
    except ImportError:
        return "AI triage skipped: openai package not installed."

    client = OpenAI(api_key=api_key)
    safe = [
        {
            "source_url": f.source_url,
            "location": f.location,
            "finding_type": f.finding_type,
            "severity_hint": f.severity_hint,
            "match_masked": f.match,
            "context": f.context[:500],
        }
        for f in findings[:80]
    ]
    prompt = f"""
You are assisting with an AUTHORIZED bug-bounty source-code exposure review.

Below are masked findings extracted from HTML and linked JavaScript.
The raw secret values are NOT included; only masked previews.

Return, in markdown:
1. Executive summary (2-3 sentences).
2. Likely reportable findings (with reasoning).
3. Likely false positives (with reasoning).
4. A manual validation checklist the researcher should run BEFORE filing.
5. A suggested responsible-disclosure report skeleton.

Do not provide exploitation steps or any guidance that would abuse the access.
Focus on defensive validation and responsible disclosure.

Findings JSON:
{json.dumps(safe, indent=2)}
"""
    response = client.responses.create(model=model, input=prompt)
    return response.output_text


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def scan_page(
    http: HttpClient,
    page_url: str,
    fetch_maps: bool,
    scope: Optional[Set[str]],
    dom_xss: bool = True,
    header_checks: bool = True,
    progress: Optional[ProgressReporter] = None,
) -> Tuple[List[Finding], List[str], List[str]]:
    findings: List[Finding] = []
    fetched: List[str] = []
    scripts: List[str] = []

    try:
        if progress:
            progress.step(f"Fetching HTML page: {page_url}")
        response = http.get(page_url)
        response.raise_for_status()
        html = response.text
    except requests.RequestException as error:
        if progress:
            progress.step(f"Fetch failed for page: {page_url}")
        return (
            [
                Finding(
                    source_url=page_url,
                    location="page",
                    finding_type="fetch_error",
                    severity_hint="info",
                    match=str(error)[:200],
                    context="Could not fetch page.",
                )
            ],
            [],
            [],
        )

    fetched.append(page_url)
    if progress:
        progress.step("Scanning HTML source, inline scripts, and comments")
    findings.extend(scan_text(page_url, "html_source", html))
    findings.extend(extract_html_comments(page_url, html))
    findings.extend(extract_inline_scripts(page_url, html))

    if header_checks:
        if progress:
            progress.step("Checking response security headers (CSP)")
        findings.extend(scan_security_headers(page_url, dict(response.headers)))

    if dom_xss:
        if progress:
            progress.step("Scanning inline scripts for DOM-XSS sinks/sources")
        for script_index, inline_js in iter_inline_scripts(html):
            findings.extend(
                scan_dom_xss(
                    page_url,
                    f"inline_script_{script_index}",
                    inline_js,
                )
            )

    scripts = extract_script_urls(page_url, html)
    if progress:
        progress.step(f"Found {len(scripts)} linked script asset(s)")
    for index, script_url in enumerate(scripts, start=1):
        if not host_in_scope(script_url, scope):
            if progress:
                progress.step(f"Skipping out-of-scope script asset: {script_url}")
            continue
        try:
            if progress:
                progress.step(
                    f"Fetching JavaScript asset {index}/{len(scripts)}: {script_url}"
                )
            js_response = http.get(script_url)
            js_response.raise_for_status()
            js_text = js_response.text
        except requests.RequestException as error:
            if progress:
                progress.step(f"Fetch failed for JavaScript asset: {script_url}")
            findings.append(
                Finding(
                    source_url=script_url,
                    location="external_javascript",
                    finding_type="fetch_error",
                    severity_hint="info",
                    match=str(error)[:200],
                    context="Could not fetch linked JavaScript asset.",
                )
            )
            continue

        fetched.append(script_url)
        if progress:
            progress.step(f"Scanning JavaScript asset {index}/{len(scripts)}")
        findings.extend(scan_text(script_url, "external_javascript", js_text))
        if dom_xss:
            findings.extend(
                scan_dom_xss(script_url, "external_javascript", js_text)
            )

        if fetch_maps:
            if progress:
                progress.step(f"Checking source-map reference for asset {index}")
            map_info = fetch_source_map(http, script_url, js_text)
            if map_info:
                map_url, map_text, sources = map_info
                fetched.append(map_url)
                if progress:
                    progress.step(f"Source map reachable: {map_url}")
                findings.append(
                    Finding(
                        source_url=map_url,
                        location="source_map",
                        finding_type="source_map_exposed",
                        severity_hint="medium",
                        match=mask_secret(map_url),
                        context=(
                            f"Source map reachable with {len(sources)} original "
                            f"sources, e.g. {sources[:3]}"
                        ),
                    )
                )
                findings.extend(scan_text(map_url, "source_map", map_text))

    return findings, fetched, scripts


def scan_target(
    target: str,
    use_ai: bool = False,
    fetch_maps: bool = True,
    crawl: bool = False,
    max_pages: int = 1,
    max_depth: int = 1,
    delay_seconds: float = 0.0,
    discover: bool = True,
    scope: Optional[Set[str]] = None,
    db_path: Optional[str] = None,
    dom_xss: bool = True,
    header_checks: bool = True,
    progress: Optional[ProgressReporter] = None,
) -> ScanResult:
    http = HttpClient(delay_seconds=delay_seconds)
    started = datetime.now(timezone.utc).isoformat()
    result = ScanResult(target=target, started_at=started)

    if progress:
        progress.start(target)
        progress.step("Checking scope allowlist")
    if not host_in_scope(target, scope):
        raise PermissionError(f"Target {target} is not in scope file.")
    if progress:
        progress.done("Scope check passed")

    seen_pages: Set[str] = set()
    queue: deque = deque([(target, 0)])

    if discover:
        if progress:
            progress.step("Discovering URLs from robots.txt")
        for url in discover_from_robots(http, target):
            if host_in_scope(url, scope) and same_registered_domain(url, target):
                result.discovered_urls.append(url)
        if progress:
            progress.step("Discovering URLs from sitemap.xml")
        for url in discover_from_sitemap(http, target):
            if host_in_scope(url, scope) and same_registered_domain(url, target):
                result.discovered_urls.append(url)
        if progress:
            progress.done(
                f"Discovery complete: {len(result.discovered_urls)} URL(s) found"
            )
        if crawl:
            for url in result.discovered_urls:
                queue.append((url, 1))

    all_findings: List[Finding] = []

    while queue and len(seen_pages) < max_pages:
        page_url, depth = queue.popleft()
        if page_url in seen_pages:
            continue
        if depth > max_depth:
            continue
        seen_pages.add(page_url)

        if progress:
            progress.step(
                f"Scanning page {len(seen_pages)}/{max_pages} at depth {depth}: {page_url}"
            )
        page_findings, fetched, scripts = scan_page(
            http,
            page_url,
            fetch_maps,
            scope,
            dom_xss=dom_xss,
            header_checks=header_checks,
            progress=progress,
        )
        all_findings.extend(page_findings)
        result.fetched_assets.extend(fetched)
        for script_url in scripts:
            if script_url not in result.script_urls:
                result.script_urls.append(script_url)

        if crawl and depth < max_depth:
            try:
                if progress:
                    progress.step(f"Extracting same-origin links from: {page_url}")
                response = http.get(page_url)
                if response.ok and "html" in response.headers.get(
                    "Content-Type", ""
                ).lower():
                    for link in extract_same_origin_links(page_url, response.text):
                        if link not in seen_pages and host_in_scope(link, scope):
                            queue.append((link, depth + 1))
            except requests.RequestException:
                pass

    if progress:
        progress.step("Deduplicating and sorting findings")
    result.findings = dedupe_and_sort(all_findings)
    result.finished_at = datetime.now(timezone.utc).isoformat()

    if db_path:
        if progress:
            progress.step(f"Persisting findings to SQLite: {db_path}")
        connection = open_db(db_path)
        try:
            result.new_findings_vs_previous = persist_findings(
                connection, target, result.findings
            )
        finally:
            connection.close()

    if use_ai and result.findings:
        if progress:
            progress.step("Running AI triage on masked findings")
        result.ai_triage = ai_triage(result.findings)
        if progress:
            progress.done("AI triage complete")

    if progress:
        progress.done(
            f"Scan complete: {len(result.findings)} finding(s), "
            f"{len(result.fetched_assets)} asset(s) fetched"
        )

    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def result_to_dict(result: ScanResult) -> Dict:
    payload = asdict(result)
    payload["findings"] = [asdict(f) for f in result.findings]
    return payload


def strip_markdown_fence(markdown: str) -> str:
    text = markdown.strip()
    if text.startswith("```markdown") and text.endswith("```"):
        return text[len("```markdown") : -3].strip()
    if text.startswith("```") and text.endswith("```"):
        return text[3:-3].strip()
    return text


def ai_report_path_for_json(output_path: str, ai_report_dir: Optional[str]) -> str:
    base_name = os.path.splitext(os.path.basename(output_path))[0]
    if ai_report_dir:
        report_dir = ai_report_dir
    else:
        report_dir = os.path.join(os.path.dirname(os.path.abspath(output_path)), "ai")
    os.makedirs(report_dir, exist_ok=True)
    return os.path.join(report_dir, f"{base_name}-ai-triage.md")


def save_ai_report(
    result: ScanResult,
    output_path: str,
    ai_report_dir: Optional[str] = None,
) -> Optional[str]:
    if not result.ai_triage:
        return None

    report_path = ai_report_path_for_json(output_path, ai_report_dir)
    generated_at = datetime.now(timezone.utc).isoformat()
    markdown = strip_markdown_fence(result.ai_triage)
    contents = f"""# AI Triage Report

Target: `{result.target}`  
Generated: `{generated_at}`  
Findings reviewed: `{len(result.findings)}`

{markdown}
"""
    with open(report_path, "w", encoding="utf-8") as handle:
        handle.write(contents)
    result.ai_report_path = report_path
    return report_path


def print_summary(
    result: ScanResult,
    preview: int = 20,
    show_ai: bool = False,
) -> None:
    print(f"[+] Target: {result.target}")
    print(f"[+] Started: {result.started_at}")
    print(f"[+] Finished: {result.finished_at}")
    print(f"[+] Pages/assets fetched: {len(result.fetched_assets)}")
    print(f"[+] External scripts: {len(result.script_urls)}")
    print(f"[+] Discovered URLs (robots/sitemap): {len(result.discovered_urls)}")
    print(f"[+] Findings: {len(result.findings)}")

    by_severity: Dict[str, int] = {}
    for finding in result.findings:
        by_severity[finding.severity_hint] = (
            by_severity.get(finding.severity_hint, 0) + 1
        )
    for level in ("high", "medium", "low", "info"):
        print(f"    {level:<6} {by_severity.get(level, 0)}")

    if result.new_findings_vs_previous is not None:
        print(f"[+] New findings vs previous runs: {result.new_findings_vs_previous}")

    for finding in result.findings[:preview]:
        print()
        print(f"- [{finding.severity_hint.upper()}] {finding.finding_type}")
        print(f"  Source:   {finding.source_url}")
        print(f"  Location: {finding.location}")
        print(f"  Match:    {finding.match}")

    if result.ai_triage:
        print()
        if result.ai_report_path:
            print(f"[+] AI triage report saved to: {result.ai_report_path}")
        else:
            print("[+] AI triage generated.")
        if show_ai:
            print()
            print("========== AI TRIAGE ==========")
            print(result.ai_triage)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Authorized HTML/JS source scanner for exposed secrets, endpoints, "
            "and suspicious comments. Use only on targets you are authorized "
            "to test."
        )
    )
    parser.add_argument("url", help="Target URL, e.g. https://example.com")
    parser.add_argument(
        "--ai", action="store_true", help="Run OpenAI triage on masked findings."
    )
    parser.add_argument(
        "--no-source-maps",
        action="store_true",
        help="Skip downloading and parsing .map files.",
    )
    parser.add_argument(
        "--no-discover",
        action="store_true",
        help="Skip robots.txt and sitemap.xml discovery.",
    )
    parser.add_argument(
        "--no-dom-xss",
        action="store_true",
        help=(
            "Skip HTML-injection / DOM-XSS sink/source detection in JavaScript."
        ),
    )
    parser.add_argument(
        "--no-header-checks",
        action="store_true",
        help="Skip response security-header checks (Content-Security-Policy).",
    )
    parser.add_argument(
        "--crawl",
        action="store_true",
        help="Recursively crawl same-origin pages within --max-pages / --max-depth.",
    )
    parser.add_argument("--max-pages", type=int, default=1)
    parser.add_argument("--max-depth", type=int, default=1)
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Seconds to sleep between HTTP requests (rate-limit politeness).",
    )
    parser.add_argument(
        "--scope",
        default=None,
        help=(
            "Path to a scope file (one host per line, comments with #). "
            "Subdomains of listed hosts are allowed."
        ),
    )
    parser.add_argument(
        "--db",
        default=None,
        help=(
            "Path to a SQLite file. When set, findings are deduped across runs "
            "and a 'new findings' count is reported."
        ),
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Output JSON file. Defaults to reports/<host>-<timestamp>.json",
    )
    parser.add_argument(
        "--preview",
        type=int,
        default=20,
        help="How many findings to print to stdout.",
    )
    parser.add_argument(
        "--ai-report-dir",
        default=None,
        help=(
            "Directory for standalone AI triage Markdown reports. "
            "Defaults to reports/ai next to the JSON report."
        ),
    )
    parser.add_argument(
        "--show-ai",
        action="store_true",
        help="Also print the full AI triage report to stdout.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Hide progress/loading output and only print the final summary.",
    )
    return parser


def default_output_path(target: str) -> str:
    host = urlparse(target).netloc.replace(":", "_") or "target"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    reports_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
    os.makedirs(reports_dir, exist_ok=True)
    return os.path.join(reports_dir, f"{host}-{stamp}.json")


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    scope = load_scope(args.scope)
    progress = ProgressReporter(enabled=not args.quiet)

    try:
        result = scan_target(
            target=args.url,
            use_ai=args.ai,
            fetch_maps=not args.no_source_maps,
            crawl=args.crawl,
            max_pages=args.max_pages,
            max_depth=args.max_depth,
            delay_seconds=args.delay,
            discover=not args.no_discover,
            scope=scope,
            db_path=args.db,
            dom_xss=not args.no_dom_xss,
            header_checks=not args.no_header_checks,
            progress=progress,
        )
    except PermissionError as error:
        print(f"[!] {error}", file=sys.stderr)
        return 2
    except Exception as error:
        print(f"[!] Scan failed: {error}", file=sys.stderr)
        return 1

    output_path = args.output or default_output_path(args.url)
    os.makedirs(os.path.dirname(os.path.abspath(output_path)) or ".", exist_ok=True)
    ai_report_path = save_ai_report(
        result,
        output_path=output_path,
        ai_report_dir=args.ai_report_dir,
    )
    with open(output_path, "w", encoding="utf-8") as handle:
        json.dump(result_to_dict(result), handle, indent=2)

    print_summary(result, preview=args.preview, show_ai=args.show_ai)
    print()
    print(f"[+] Full report saved to: {output_path}")
    if ai_report_path:
        print(f"[+] AI Markdown report saved to: {ai_report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
