"""Core RFC 9309 robots.txt AI-crawler matrix, llmstxt.org validator, and HTML token-bloat analyzer."""

from __future__ import annotations

import hashlib
import html as html_mod
import math
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from . import __version__
from .ssrf import validate_url

AI_BOTS: list[tuple[str, str]] = [
    ("GPTBot", "OpenAI (Training)"),
    ("OAI-SearchBot", "OpenAI (ChatGPT Search)"),
    ("ChatGPT-User", "OpenAI (User Browse)"),
    ("ClaudeBot", "Anthropic (Training)"),
    ("Claude-SearchBot", "Anthropic (Search)"),
    ("PerplexityBot", "Perplexity AI"),
    ("Google-Extended", "Google Gemini / AI"),
    ("CCBot", "Common Crawl"),
    ("Bytespider", "ByteDance AI"),
    ("Amazonbot", "Amazon / Alexa AI"),
]

_HTML_DETECT_RE = re.compile(r"<!doctype\s+html|<html[\s>]", re.I)
_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(https?://[^)]+\)")
_TITLE_RE = re.compile(r"<title[^>]*>([\s\S]*?)</title>", re.I)
_SCRIPT_TAG_RE = re.compile(r"<script\b", re.I)
_JS_SHELL_RE = re.compile(r'enable javascript|__next_data__|id="__nuxt"|id="root"></div>', re.I)


@dataclass
class FetchResult:
    status: int
    body: str
    content_type: str
    elapsed_ms: int
    bytes_read: int


def parse_robots_txt(robots_text: str) -> list[dict[str, Any]]:
    """Evaluate 10 major AI crawlers against RFC 9309 User-agent/Allow/Disallow groups."""
    groups: list[dict[str, list[str]]] = []
    current: dict[str, list[str]] | None = None
    seen_rule = False

    for raw_line in (robots_text or "").splitlines():
        line = re.sub(r"#.*$", "", raw_line).strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip().lower()
        val = val.strip()
        if key == "user-agent":
            if current is None or seen_rule:
                current = {"agents": [], "allow": [], "disallow": []}
                groups.append(current)
                seen_rule = False
            current["agents"].append(val.lower())
        elif current is not None and key == "disallow":
            seen_rule = True
            if val != "":
                current["disallow"].append(val)
        elif current is not None and key == "allow":
            seen_rule = True
            if val != "":
                current["allow"].append(val)

    matrix: list[dict[str, Any]] = []
    for name, vendor in AI_BOTS:
        lower = name.lower()
        exact = [g for g in groups if lower in g["agents"]]
        wildcard = [g for g in groups if "*" in g["agents"]]
        applicable = exact if exact else wildcard
        matched_agent = name if exact else ("*" if wildcard else "none")
        disallows = [d for g in applicable for d in g["disallow"]]
        allows = [a for g in applicable for a in g["allow"]]

        status = "allowed"
        if any(d in ("/", "/*") for d in disallows):
            status = "partial" if allows else "blocked"
        elif disallows:
            status = "partial"

        matrix.append(
            {
                "bot": name,
                "vendor": vendor,
                "status": status,
                "matchedAgent": matched_agent,
                "disallows": disallows[:6],
            }
        )
    return matrix


def validate_llms_txt(text: str) -> dict[str, Any]:
    """Validate an /llms.txt document against the llmstxt.org specification."""
    raw = text or ""
    warnings: list[str] = []
    h1_title: str | None = None
    has_blockquote = False
    h2_sections = 0

    for line in raw.splitlines():
        t = line.strip()
        if h1_title is None and re.match(r"^#\s+\S+", t):
            h1_title = re.sub(r"^#\s+", "", t).strip()
        elif t.startswith("> "):
            has_blockquote = True
        elif re.match(r"^##\s+\S+", t):
            h2_sections += 1

    md_links = len(_MD_LINK_RE.findall(raw))
    looks_like_html = bool(_HTML_DETECT_RE.search(raw[:500]))
    if looks_like_html:
        warnings.append("Endpoint returned HTML instead of plain-text Markdown (soft-404 redirect trap).")
    if not h1_title:
        warnings.append("Missing required top-level '# Project Name' H1 heading per llmstxt.org spec.")
    if not has_blockquote:
        warnings.append("Missing recommended '> Summary' blockquote immediately after H1.")
    if h2_sections == 0:
        warnings.append("No '## Section' H2 categories found.")
    if md_links == 0:
        warnings.append("No Markdown links '[Title](https://...)' detected.")

    estimated_tokens = math.ceil(len(raw) / 4) if raw else 0
    valid = (not looks_like_html) and bool(h1_title) and md_links > 0

    return {
        "valid": valid,
        "hasH1": bool(h1_title),
        "hasBlockquoteSummary": has_blockquote,
        "h2Sections": h2_sections,
        "markdownLinks": md_links,
        "estimatedTokens": estimated_tokens,
        "warnings": warnings,
        "h1Title": h1_title,
    }


def analyze_html_to_markdown(html: str) -> dict[str, Any]:
    """Strip non-content markup and estimate HTML-to-Markdown token bloat and SPA risk."""
    raw = html or ""
    raw_bytes = len(raw.encode("utf-8"))
    title_m = _TITLE_RE.search(raw)
    title = re.sub(r"\s+", " ", html_mod.unescape(title_m.group(1))).strip()[:140] if title_m else None

    stripped = re.sub(r"<script\b[^>]*>[\s\S]*?</script>", " ", raw, flags=re.I)
    stripped = re.sub(r"<style\b[^>]*>[\s\S]*?</style>", " ", stripped, flags=re.I)
    stripped = re.sub(r"<noscript\b[^>]*>[\s\S]*?</noscript>", " ", stripped, flags=re.I)
    stripped = re.sub(r"<svg\b[^>]*>[\s\S]*?</svg>", " ", stripped, flags=re.I)
    stripped = re.sub(r"<!--[\s\S]*?-->", " ", stripped)

    def _heading_repl(m: re.Match[str]) -> str:
        lvl = int(m.group(1)[1:])
        inner = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", m.group(2))).strip()
        return f"\n{'#' * lvl} {inner}\n" if inner else "\n"

    stripped = re.sub(r"<(h[1-6])\b[^>]*>([\s\S]*?)</\1>", _heading_repl, stripped, flags=re.I)
    stripped = re.sub(r"<(p|li|tr|div|section|article|br)\b[^>]*>", "\n", stripped, flags=re.I)
    stripped = re.sub(r"<[^>]+>", " ", stripped)
    stripped = html_mod.unescape(stripped)
    stripped = re.sub(r"[ \t]+", " ", stripped)
    stripped = re.sub(r"\n{3,}", "\n\n", stripped).strip()

    raw_tokens = max(1, math.ceil(len(raw) / 4))
    clean_tokens = max(0, math.ceil(len(stripped) / 4))
    bloat_pct = max(0, round(((raw_tokens - clean_tokens) / raw_tokens) * 100)) if raw_tokens > 0 else 0

    script_count = len(_SCRIPT_TAG_RE.findall(raw))
    js_heavy = (
        (len(stripped) < 400 and raw_bytes > 12_000)
        or (script_count >= 12 and len(stripped) < 800)
        or bool(_JS_SHELL_RE.search(raw[:8000]))
    )

    return {
        "rawHtmlBytes": raw_bytes,
        "cleanTextChars": len(stripped),
        "rawHtmlTokens": raw_tokens,
        "cleanMarkdownTokens": clean_tokens,
        "bloatReductionPct": bloat_pct,
        "jsHeavyWarning": js_heavy,
        "title": title,
    }


def _default_get(url: str, timeout_s: float, max_bytes: int) -> FetchResult:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"ai-crawler-check/{__version__} (+https://tools.cuhuuhoang.com/ai-crawler-readiness)",
            "Accept": "text/plain, text/markdown, text/html;q=0.9, */*;q=0.8",
        },
        method="GET",
    )
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read(max_bytes + 1)[:max_bytes]
            return FetchResult(
                status=int(resp.status),
                body=raw.decode("utf-8", errors="replace"),
                content_type=resp.headers.get("Content-Type", ""),
                elapsed_ms=int((time.monotonic() - t0) * 1000),
                bytes_read=len(raw),
            )
    except urllib.error.HTTPError as err:
        raw = err.read(min(max_bytes, 32768)) if err.fp else b""
        return FetchResult(
            status=int(err.code),
            body=raw.decode("utf-8", errors="replace"),
            content_type=err.headers.get("Content-Type", "") if err.headers else "",
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            bytes_read=len(raw),
        )


def compute_score(
    bot_matrix: list[dict[str, Any]],
    llms_report: dict[str, Any],
    llms_full_found: bool,
    page_analysis: dict[str, Any] | None,
) -> int:
    allowed = sum(1 for b in bot_matrix if b["status"] == "allowed")
    score = round((allowed / len(AI_BOTS)) * 40)
    if llms_report.get("valid"):
        score += 30
    if llms_full_found:
        score += 10
    if page_analysis and not page_analysis.get("jsHeavyWarning") and page_analysis.get("cleanTextChars", 0) >= 300:
        score += 20
    return min(100, int(score))


def audit_offline(
    *,
    robots_text: str | None = None,
    llms_text: str | None = None,
    llms_full_text: str | None = None,
    html_text: str | None = None,
) -> dict[str, Any]:
    """Run deterministic AI-crawler readiness audit on local files (zero network required)."""
    bot_matrix = parse_robots_txt(robots_text or "")
    llms_report = (
        {"found": True, **validate_llms_txt(llms_text)}
        if llms_text is not None
        else {
            "found": False,
            "valid": False,
            "hasH1": False,
            "hasBlockquoteSummary": False,
            "h2Sections": 0,
            "markdownLinks": 0,
            "estimatedTokens": 0,
            "warnings": ["No llms.txt provided."],
            "h1Title": None,
        }
    )
    llms_full_found = bool(llms_full_text and not _HTML_DETECT_RE.search(llms_full_text[:400]))
    page_analysis = analyze_html_to_markdown(html_text) if html_text is not None else None
    score = compute_score(bot_matrix, llms_report, llms_full_found, page_analysis)
    return {
        "ok": True,
        "mode": "offline",
        "readinessScore": score,
        "robots": {"found": robots_text is not None, "aiBots": bot_matrix},
        "llmsTxt": llms_report,
        "llmsFullTxtFound": llms_full_found,
        "page": page_analysis,
    }


def audit_url(
    raw_url: str,
    *,
    timeout_s: float = 8.0,
    allow_private: bool = False,
    resolve_dns: bool = True,
    get_fn=_default_get,
) -> dict[str, Any]:
    """Audit a live website's robots.txt, /llms.txt, /llms-full.txt, and HTML token density."""
    target = validate_url(raw_url, allow_private=allow_private, resolve_dns=resolve_dns)
    parsed = urlparse(target)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    def _safe_get(u: str, cap: int) -> FetchResult | None:
        try:
            return get_fn(u, timeout_s, cap)
        except Exception:
            return None

    robots_res = _safe_get(f"{origin}/robots.txt", 128 * 1024)
    llms_res = _safe_get(f"{origin}/llms.txt", 128 * 1024)
    llms_full_res = _safe_get(f"{origin}/llms-full.txt", 64 * 1024)
    page_res = _safe_get(target, 384 * 1024)

    robots_ok = robots_res is not None and robots_res.status == 200
    bot_matrix = parse_robots_txt(robots_res.body if robots_ok else "")

    llms_ok = llms_res is not None and llms_res.status == 200
    llms_report = (
        {"found": True, "status": llms_res.status, **validate_llms_txt(llms_res.body)}
        if llms_ok
        else {
            "found": False,
            "status": llms_res.status if llms_res else 0,
            "valid": False,
            "hasH1": False,
            "hasBlockquoteSummary": False,
            "h2Sections": 0,
            "markdownLinks": 0,
            "estimatedTokens": 0,
            "warnings": ["No /llms.txt file found at domain root."],
            "h1Title": None,
        }
    )

    llms_full_found = bool(
        llms_full_res is not None
        and llms_full_res.status == 200
        and not _HTML_DETECT_RE.search(llms_full_res.body[:400])
    )
    page_analysis = (
        {
            "status": page_res.status,
            "elapsedMs": page_res.elapsed_ms,
            "contentType": page_res.content_type,
            **analyze_html_to_markdown(page_res.body),
        }
        if page_res is not None
        else None
    )

    score = compute_score(bot_matrix, llms_report, llms_full_found, page_analysis)
    return {
        "ok": True,
        "mode": "live",
        "targetUrl": target,
        "origin": origin,
        "readinessScore": score,
        "robots": {
            "found": robots_ok,
            "status": robots_res.status if robots_res else 0,
            "bytes": robots_res.bytes_read if robots_ok else 0,
            "aiBots": bot_matrix,
        },
        "llmsTxt": llms_report,
        "llmsFullTxtFound": llms_full_found,
        "page": page_analysis,
    }


def _normalize_artifact_uri(path_str: str, fallback: str) -> str:
    if not path_str:
        return fallback
    raw = str(path_str)
    if "://" in raw:
        return fallback
    if os.path.isabs(raw):
        try:
            raw = os.path.relpath(raw, os.getcwd())
        except ValueError:
            raw = os.path.basename(raw)
    cleaned = raw.replace("\\", "/").lstrip("./").lstrip("/")
    if not cleaned or cleaned.startswith(".."):
        return os.path.basename(raw) or fallback
    return cleaned


def to_sarif(
    report: dict[str, Any],
    *,
    robots_path: str = "",
    llms_path: str = "",
    html_path: str = "",
) -> dict[str, Any]:
    """Emit GitHub Code Scanning compatible SARIF 2.1.0 findings."""
    target = str(report.get("targetUrl") or "local-site")
    robots_uri = _normalize_artifact_uri(robots_path, "robots.txt")
    llms_uri = _normalize_artifact_uri(llms_path, "llms.txt")
    html_uri = _normalize_artifact_uri(html_path, "index.html")
    results: list[dict[str, Any]] = []
    rules: dict[str, dict[str, Any]] = {}

    def _add(rule_id: str, level: str, text: str, artifact_uri: str) -> None:
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f"AI crawler readiness check ({rule_id})"},
                "defaultConfiguration": {"level": level},
            }
        fp = hashlib.sha256(f"{rule_id}|{target}|{artifact_uri}|{text}".encode("utf-8")).hexdigest()
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "name": rule_id,
                                "fullyQualifiedName": target,
                                "kind": "resource",
                            }
                        ],
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fp},
            }
        )

    llms = report.get("llmsTxt") or {}
    if not llms.get("valid"):
        for w in llms.get("warnings") or ["Invalid or missing /llms.txt"]:
            _add("AI-LLMS-TXT", "warning", w, llms_uri)
    blocked = [b["bot"] for b in (report.get("robots") or {}).get("aiBots", []) if b["status"] == "blocked"]
    if blocked:
        _add("AI-ROBOTS-BLOCKED", "note", f"robots.txt blocks AI crawlers: {', '.join(blocked)}", robots_uri)
    page = report.get("page") or {}
    if page.get("jsHeavyWarning"):
        _add(
            "AI-JS-SPA-RISK",
            "warning",
            "Page appears JS-heavy/SPA with minimal static HTML body text for AI crawlers.",
            html_uri,
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ai-crawler-check",
                        "version": __version__,
                        "informationUri": "https://tools.cuhuuhoang.com/ai-crawler-readiness",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def to_markdown(report: dict[str, Any]) -> str:
    """Format a Markdown readiness summary suitable for PR comments or GitHub Step Summaries."""
    target = report.get("targetUrl") or "Offline Local Audit"
    llms = report.get("llmsTxt") or {}
    page = report.get("page") or {}
    lines = [
        f"## AI Crawler Readiness Audit — `{target}`",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Readiness Score | **`{report.get('readinessScore', 0)}/100`** |",
        f"| `/llms.txt` Valid | `{'PASS' if llms.get('valid') else 'FAIL'}` (links: {llms.get('markdownLinks', 0)}, ~{llms.get('estimatedTokens', 0)} tokens) |",
        f"| `/llms-full.txt` | `{'FOUND' if report.get('llmsFullTxtFound') else 'MISSING'}` |",
    ]
    if page:
        lines.append(
            f"| HTML Token Bloat | `{page.get('bloatReductionPct', 0)}%` ({page.get('rawHtmlTokens', 0)} raw -> {page.get('cleanMarkdownTokens', 0)} clean tokens) |"
        )
    lines.extend(["", "### AI Crawler Matrix (`robots.txt`)", "", "| Bot | Vendor | Status | Matched Agent |", "| :--- | :--- | :---: | :--- |"])
    for b in (report.get("robots") or {}).get("aiBots", []):
        lines.append(f"| `{b['bot']}` | {b['vendor']} | `{b['status']}` | `{b['matchedAgent']}` |")
    if llms.get("warnings"):
        lines.extend(["", "### `/llms.txt` Warnings", ""])
        for w in llms["warnings"]:
            lines.append(f"- {w}")
    lines.extend(
        [
            "",
            "> **Want instant live edge auditing, `/llms.txt` generation, or 2027 AI scraping benchmarks?**",
            "> Run zero-install audits at **[AI Crawler Readiness Auditor](https://tools.cuhuuhoang.com/ai-crawler-readiness)** · "
            "Auto-build spec-compliant manifests with **[/llms.txt Generator](https://tools.cuhuuhoang.com/llms-txt-generator)** · "
            "Read our live-benchmarked **[2027 AI Scraping & Crawler APIs Comparison](https://tools.cuhuuhoang.com/compare/scraping-apis-2027)**.",
            "",
        ]
    )
    return "\n".join(lines)
