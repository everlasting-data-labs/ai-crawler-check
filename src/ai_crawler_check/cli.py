"""Command-line entrypoint for ai-crawler-check."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .audit import audit_offline, audit_url, to_markdown, to_sarif
from .ssrf import SsrfBlockedError


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ai-crawler-check",
        description="Audit robots.txt AI-crawler access, validate /llms.txt (llmstxt.org), and measure HTML-to-Markdown token bloat.",
    )
    p.add_argument("url", nargs="?", help="Target website URL (omit when using --robots / --llms / --html offline files)")
    p.add_argument("--version", action="version", version=f"ai-crawler-check {__version__}")
    p.add_argument("--robots", default="", help="Path to local robots.txt for offline CI auditing")
    p.add_argument("--llms", default="", help="Path to local llms.txt for offline CI auditing")
    p.add_argument("--llms-full", default="", help="Path to local llms-full.txt for offline CI auditing")
    p.add_argument("--html", default="", help="Path to local HTML file for offline token-bloat auditing")
    p.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds (default: 8.0)")
    p.add_argument("--allow-private", action="store_true", help="Allow localhost/RFC1918 targets for local dev testing")
    p.add_argument("--min-score", type=int, default=0, help="Fail with exit code 1 if readinessScore is below this threshold (0-100)")
    p.add_argument("--require-llms", action="store_true", help="Fail with exit code 1 if /llms.txt is missing or invalid")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report to stdout")
    p.add_argument("--markdown", action="store_true", help="Emit Markdown table to stdout")
    p.add_argument("--json-out", default="", help="Write structured JSON audit report to file path")
    p.add_argument("--summary-out", default="", help="Write Markdown step summary to file path")
    p.add_argument("--sarif-out", default="", help="Write SARIF 2.1.0 report to file path")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    offline_mode = bool(args.robots or args.llms or args.llms_full or args.html)
    if not args.url and not offline_mode:
        parser.print_help()
        return 2

    try:
        if offline_mode:
            report = audit_offline(
                robots_text=Path(args.robots).read_text(encoding="utf-8") if args.robots else None,
                llms_text=Path(args.llms).read_text(encoding="utf-8") if args.llms else None,
                llms_full_text=Path(args.llms_full).read_text(encoding="utf-8") if args.llms_full else None,
                html_text=Path(args.html).read_text(encoding="utf-8") if args.html else None,
            )
        else:
            report = audit_url(args.url, timeout_s=args.timeout, allow_private=args.allow_private)
    except SsrfBlockedError as exc:
        print(f"SSRF_BLOCKED: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"AUDIT_ERROR: {exc}", file=sys.stderr)
        return 1

    if args.sarif_out:
        sarif_path = Path(args.sarif_out)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_doc = to_sarif(
            report,
            robots_path=args.robots,
            llms_path=args.llms,
            html_path=args.html,
        )
        sarif_path.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")

    if args.json_out:
        json_path = Path(args.json_out)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.summary_out:
        summary_path = Path(args.summary_out)
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        summary_path.write_text(to_markdown(report), encoding="utf-8")

    if args.as_json:
        print(json.dumps(report, indent=2))
    elif args.markdown:
        print(to_markdown(report), end="")
    else:
        target = report.get("targetUrl") or "offline-files"
        llms = report.get("llmsTxt") or {}
        print(f"AI Crawler Readiness [{report['readinessScore']}/100] -> {target}")
        print(f"  /llms.txt: {'VALID' if llms.get('valid') else 'INVALID/MISSING'} (links={llms.get('markdownLinks', 0)}, tokens~{llms.get('estimatedTokens', 0)})")
        allowed = sum(1 for b in report["robots"]["aiBots"] if b["status"] == "allowed")
        blocked = [b["bot"] for b in report["robots"]["aiBots"] if b["status"] == "blocked"]
        print(f"  AI Bots:   {allowed}/{len(report['robots']['aiBots'])} allowed" + (f" | blocked={', '.join(blocked)}" if blocked else ""))
        if report.get("page"):
            p = report["page"]
            print(f"  HTML:      {p['bloatReductionPct']}% bloat ({p['rawHtmlTokens']} raw -> {p['cleanMarkdownTokens']} clean tokens, jsHeavy={p['jsHeavyWarning']})")

    if args.require_llms and not report["llmsTxt"].get("valid"):
        return 1
    if report["readinessScore"] < args.min_score:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
