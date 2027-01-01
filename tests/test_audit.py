"""Zero-dependency unit & mock-HTTP tests for ai-crawler-check."""

from __future__ import annotations

import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from ai_crawler_check.audit import (
    analyze_html_to_markdown,
    audit_offline,
    parse_robots_txt,
    to_markdown,
    to_sarif,
    validate_llms_txt,
)
from ai_crawler_check.cli import main
from ai_crawler_check.ssrf import SsrfBlockedError, validate_url

SAMPLE_ROBOTS = """\
User-agent: *
Allow: /
Disallow: /api/

User-agent: GPTBot
Disallow: /

User-agent: OAI-SearchBot
Allow: /
"""

SAMPLE_LLMS = """\
# Demo Docs

> Concise developer documentation index.

## Guides
- [Quickstart](https://example.com/docs/quickstart): Getting started guide.
- [API Reference](https://example.com/docs/api): HTTP endpoints.
"""

SAMPLE_HTML = """\
<!doctype html>
<html>
<head><title>Demo Docs</title><style>body{margin:0;color:#111;}</style></head>
<body>
  <script>console.log("analytics noise ".repeat(80));</script>
  <h1>Demo Docs</h1>
  <p>This documentation explains how to configure AI crawler policies, robots.txt directives, and clean Markdown llms.txt manifests for retrieval-augmented generation and search grounding without HTML boilerplate.</p>
  <p>Every endpoint supports deterministic JSON and SARIF outputs so teams can enforce AI search discoverability directly inside pull request checks and static site builds.</p>
</body>
</html>
"""


class TestRobotsLlmsHtml(unittest.TestCase):
    def test_robots_matrix_resolution(self) -> None:
        matrix = {b["bot"]: b for b in parse_robots_txt(SAMPLE_ROBOTS)}
        self.assertEqual(matrix["GPTBot"]["status"], "blocked")
        self.assertEqual(matrix["GPTBot"]["matchedAgent"], "GPTBot")
        self.assertEqual(matrix["OAI-SearchBot"]["status"], "allowed")
        self.assertEqual(matrix["ClaudeBot"]["status"], "partial")
        self.assertEqual(matrix["ClaudeBot"]["matchedAgent"], "*")

    def test_llms_validation_and_soft_404(self) -> None:
        good = validate_llms_txt(SAMPLE_LLMS)
        self.assertTrue(good["valid"])
        self.assertEqual(good["h1Title"], "Demo Docs")
        self.assertTrue(good["hasBlockquoteSummary"])
        self.assertEqual(good["markdownLinks"], 2)

        soft404 = validate_llms_txt("<!doctype html><html><body><h1>Not Found</h1></body></html>")
        self.assertFalse(soft404["valid"])
        self.assertTrue(any("soft-404" in w for w in soft404["warnings"]))

    def test_html_bloat_and_spa_detection(self) -> None:
        clean = analyze_html_to_markdown(SAMPLE_HTML)
        self.assertEqual(clean["title"], "Demo Docs")
        self.assertFalse(clean["jsHeavyWarning"])
        self.assertGreater(clean["cleanTextChars"], 250)

        spa = analyze_html_to_markdown('<!doctype html><html><body><div id="root"></div><script>/* __NEXT_DATA__ */</script></body></html>')
        self.assertTrue(spa["jsHeavyWarning"])

    def test_ssrf_blocks_private_targets(self) -> None:
        for bad in ("http://127.0.0.1/", "http://169.254.169.254/", "http://localhost/", "file:///etc/hosts"):
            with self.assertRaises(SsrfBlockedError):
                validate_url(bad, resolve_dns=False)


class TestCliOfflineAndLocalHttp(unittest.TestCase):
    def test_offline_cli_sarif_and_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "robots.txt").write_text("User-agent: *\nAllow: /\n", encoding="utf-8")
            (p / "llms.txt").write_text(SAMPLE_LLMS, encoding="utf-8")
            (p / "index.html").write_text(SAMPLE_HTML, encoding="utf-8")
            sarif_file = p / "out.sarif"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main([
                    "--robots", str(p / "robots.txt"),
                    "--llms", str(p / "llms.txt"),
                    "--html", str(p / "index.html"),
                    "--require-llms",
                    "--min-score", "80",
                    "--json",
                    "--sarif-out", str(sarif_file),
                ])
            self.assertEqual(rc, 0)
            rep = json.loads(buf.getvalue())
            self.assertEqual(rep["readinessScore"], 90)
            self.assertTrue(rep["llmsTxt"]["valid"])
            sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            md = to_markdown(rep)
            self.assertIn("tools.cuhuuhoang.com/ai-crawler-readiness", md)

            # Score gate failure check
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_fail = main(["--robots", str(p / "robots.txt"), "--require-llms"])
            self.assertEqual(rc_fail, 1)

    def test_live_local_http_audit_and_ssrf_block(self) -> None:
        class MockSite(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_GET(self) -> None:
                routes = {
                    "/robots.txt": ("text/plain", "User-agent: *\nAllow: /\n"),
                    "/llms.txt": ("text/markdown", SAMPLE_LLMS),
                    "/llms-full.txt": ("text/markdown", SAMPLE_LLMS + "\nFull text."),
                    "/": ("text/html", SAMPLE_HTML),
                }
                ctype, body = routes.get(self.path, ("text/plain", "not found"))
                code = 200 if self.path in routes else 404
                raw = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = HTTPServer(("127.0.0.1", 0), MockSite)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{port}/"
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                self.assertEqual(main([url]), 1)
            self.assertIn("SSRF_BLOCKED", err_buf.getvalue())

            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = main([url, "--allow-private", "--require-llms", "--min-score", "100", "--json"])
            self.assertEqual(rc, 0)
            rep = json.loads(out_buf.getvalue())
            self.assertEqual(rep["readinessScore"], 100)
            self.assertTrue(rep["llmsFullTxtFound"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_offline_helper_direct(self) -> None:
        rep = audit_offline(robots_text=SAMPLE_ROBOTS, llms_text=SAMPLE_LLMS, html_text=SAMPLE_HTML)
        self.assertGreaterEqual(rep["readinessScore"], 50)
        self.assertEqual(to_sarif(rep)["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
