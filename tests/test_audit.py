"""Zero-dependency unit & mock-HTTP tests for ai-crawler-check."""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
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
        sarif = to_sarif(rep, robots_path="public/robots.txt", llms_path="public/llms.txt", html_path="public/index.html")
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        loc = results[0]["locations"][0]
        self.assertEqual(loc["physicalLocation"]["artifactLocation"]["uri"], "public/robots.txt")
        self.assertEqual(loc["physicalLocation"]["region"]["startLine"], 1)
        self.assertIn("primaryLocationLineHash", results[0]["partialFingerprints"])

    def test_action_yml_schema_and_composite_step_summary(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        action_text = (repo_root / "action.yml").read_text(encoding="utf-8")

        desc_match = re.search(r'^description:\s*"([^"]+)"', action_text, re.M)
        self.assertIsNotNone(desc_match)
        self.assertLessEqual(len(desc_match.group(1)), 125)
        self.assertIn('icon: "search"', action_text)
        self.assertIn('color: "green"', action_text)
        self.assertIn('using: "composite"', action_text)

        py_match = re.search(r"python3 - <<'PY'\n(.*?)\n        PY", action_text, re.S)
        self.assertIsNotNone(py_match)
        py_body = "\n".join(line[8:] if line.startswith("        ") else line for line in py_match.group(1).splitlines())
        self.assertNotIn("${{", py_body)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            robots_file = p / "robots.txt"
            llms_file = p / "llms.txt"
            html_file = p / "index.html"
            robots_file.write_text(SAMPLE_ROBOTS, encoding="utf-8")
            llms_file.write_text(SAMPLE_LLMS, encoding="utf-8")
            html_file.write_text(SAMPLE_HTML, encoding="utf-8")

            summary_path = p / "step-summary.md"
            output_path = p / "github-output.txt"
            sarif_path = p / "out" / "ai-readiness.sarif"
            json_path = p / "out" / "ai-readiness.json"

            env = os.environ.copy()
            env.update(
                {
                    "ACTION_SRC": str(repo_root / "src"),
                    "INPUT_URL": "",
                    "INPUT_ROBOTS": str(robots_file),
                    "INPUT_LLMS": str(llms_file),
                    "INPUT_LLMS_FULL": "",
                    "INPUT_HTML": str(html_file),
                    "INPUT_TIMEOUT": "5.0",
                    "INPUT_ALLOW_PRIVATE": "false",
                    "INPUT_MIN_SCORE": "50",
                    "INPUT_REQUIRE_LLMS": "true",
                    "INPUT_SARIF_FILE": str(sarif_path),
                    "INPUT_JSON_FILE": str(json_path),
                    "INPUT_UPLOAD_SARIF": "false",
                    "GITHUB_STEP_SUMMARY": str(summary_path),
                    "GITHUB_OUTPUT": str(output_path),
                }
            )
            proc = subprocess.run([sys.executable, "-c", py_body], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertTrue(sarif_path.is_file())
            self.assertTrue(json_path.is_file())

            sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")
            self.assertEqual(len(sarif_doc["runs"][0]["results"]), 1)
            self.assertNotIn("://", sarif_doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])

            summary_text = summary_path.read_text(encoding="utf-8")
            self.assertIn("https://tools.cuhuuhoang.com/ai-crawler-readiness", summary_text)
            self.assertIn("https://tools.cuhuuhoang.com/llms-txt-generator", summary_text)
            self.assertIn("https://tools.cuhuuhoang.com/compare/scraping-apis-2027", summary_text)
            self.assertIn("GPTBot", summary_text)

            outputs = dict(
                line.split("=", 1) for line in output_path.read_text(encoding="utf-8").splitlines() if "=" in line
            )
            self.assertEqual(outputs["status"], "PASS")
            self.assertEqual(outputs["llms-valid"], "true")
            self.assertEqual(outputs["blocked-bots"], "GPTBot")
            self.assertEqual(outputs["sarif-file"], str(sarif_path))

            # Also verify upload-sarif=true defers exit on failing --require-llms gate while still emitting SARIF
            summary_fail = p / "step-summary-fail.md"
            output_fail = p / "github-output-fail.txt"
            sarif_fail = p / "out" / "fail.sarif"
            env_fail = env.copy()
            env_fail.update(
                {
                    "INPUT_LLMS": "",
                    "INPUT_REQUIRE_LLMS": "true",
                    "INPUT_SARIF_FILE": str(sarif_fail),
                    "INPUT_JSON_FILE": "",
                    "INPUT_UPLOAD_SARIF": "true",
                    "GITHUB_STEP_SUMMARY": str(summary_fail),
                    "GITHUB_OUTPUT": str(output_fail),
                }
            )
            proc_fail = subprocess.run([sys.executable, "-c", py_body], env=env_fail, capture_output=True, text=True, check=False)
            self.assertEqual(proc_fail.returncode, 0, msg=proc_fail.stderr)
            self.assertTrue(sarif_fail.is_file())
            fail_outputs = dict(
                line.split("=", 1) for line in output_fail.read_text(encoding="utf-8").splitlines() if "=" in line
            )
            self.assertEqual(fail_outputs["status"], "FAIL")
            self.assertEqual(fail_outputs["llms-valid"], "false")
            self.assertEqual(fail_outputs["deferred-exit-code"], "1")
            self.assertEqual(fail_outputs["sarif-file"], str(sarif_fail))
            self.assertIn("https://tools.cuhuuhoang.com/compare/scraping-apis-2027", summary_fail.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
