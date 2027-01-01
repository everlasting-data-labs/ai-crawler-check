# `ai-crawler-check` — AI Crawler & `/llms.txt` Readiness Auditor

[![CI Status](https://github.com/everlasting-data-labs/ai-crawler-check/actions/workflows/ci.yml/badge.svg)](https://github.com/everlasting-data-labs/ai-crawler-check/actions/workflows/ci.yml)
[![GitHub Actions Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-AI%20Crawler%20%26%20llms.txt%20Check-2DA44E?logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/ai-crawler-llms-txt-readiness-check)
[![PyPI version](https://img.shields.io/pypi/v/ai-crawler-audit.svg)](https://pypi.org/project/ai-crawler-audit/)
[![SARIF 2.1.0](https://img.shields.io/badge/GitHub%20Code%20Scanning-SARIF%202.1.0-6E40C9)](https://tools.cuhuuhoang.com/ai-crawler-readiness)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://github.com/everlasting-data-labs/ai-crawler-check/blob/main/LICENSE)

Zero-dependency Python 3.10+ CLI (`pip install ai-crawler-audit`) and Composite GitHub Action to audit **`robots.txt` AI crawler access** (`GPTBot`, `OAI-SearchBot`, `ChatGPT-User`, `ClaudeBot`, `Claude-SearchBot`, `PerplexityBot`, `Google-Extended`, `CCBot`, `Bytespider`, `Amazonbot`), validate **`/llms.txt`** against the [`llmstxt.org`](https://llmstxt.org) spec, measure **HTML-to-Markdown token bloat**, and emit **SARIF 2.1.0** + `$GITHUB_STEP_SUMMARY` reports in CI or against live origins.

> **Prefer a zero-install browser auditor?** Run instant edge audits at **[tools.cuhuuhoang.com/ai-crawler-readiness](https://tools.cuhuuhoang.com/ai-crawler-readiness)**, auto-generate `/llms.txt` at **[tools.cuhuuhoang.com/llms-txt-generator](https://tools.cuhuuhoang.com/llms-txt-generator)**, or read our live-benchmarked **[2027 AI Scraping & Crawler APIs Comparison](https://tools.cuhuuhoang.com/compare/scraping-apis-2027)**.

---

## Features

- **Zero Runtime Dependencies:** Pure Python 3.10+ standard library for fast CI/CD execution in GitHub Actions or air-gapped Docker runners.
- **RFC 9309 AI Bot Matrix:** Resolves exact `User-agent` blocks before falling back to wildcard `*` across 10 major AI training & search bots.
- **`llmstxt.org` Spec Validator:** Verifies required `# H1` heading, recommended `> Summary` blockquote, `##` sections, Markdown links, token budget, and catches SPA HTML soft-404 traps.
- **HTML-to-Markdown Token Bloat & SPA Risk:** Estimates raw HTML vs. stripped Markdown token counts and flags client-rendered SPA shells that hide documentation from AI crawlers.
- **Offline CI Mode + Live SSRF-Safe Mode:** Audit local build output (`--robots public/robots.txt --llms public/llms.txt --html public/index.html`) completely offline, or scan live origins with SSRF protection enabled by default.
- **CI & GitHub Code Scanning Native:** Supports `--json`, `--json-out`, `--markdown`, `--summary-out`, `--sarif-out report.sarif`, `--require-llms`, and `--min-score 70`.

---

## GitHub Action (Offline Build Gate + Live Site Monitor + SARIF 2.1.0)

Enforce AI search discoverability on every pull request (100% offline against your static build folder) or on a schedule against production, with automatic `$GITHUB_STEP_SUMMARY` tables and **GitHub Security -> Code Scanning Alerts**:

```yaml
name: AI Crawler & llms.txt Readiness Gate
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write # Required for GitHub Code Scanning SARIF upload

jobs:
  ai-readiness:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Audit static build robots.txt, llms.txt & HTML token density
        id: crawler
        uses: everlasting-data-labs/ai-crawler-check@v0.1.1
        with:
          robots: "public/robots.txt"
          llms: "public/llms.txt"
          html: "public/index.html"
          require-llms: "true"
          min-score: "80"
          sarif-file: "ai-readiness.sarif"
          json-file: "ai-readiness.json"
          upload-sarif: "true"
          sarif-category: "ai-crawler-check"
```

To audit a live production or preview URL instead of local files, replace `robots`/`llms`/`html` with `url: "https://docs.example.com"`.

### Action Inputs & Outputs

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `url` | No | `""` | Target website URL for live SSRF-safe auditing |
| `robots` | No | `""` | Path to local `robots.txt` for offline CI auditing |
| `llms` | No | `""` | Path to local `llms.txt` for offline CI auditing |
| `llms-full` | No | `""` | Path to local `llms-full.txt` for offline CI auditing |
| `html` | No | `""` | Path to local HTML file for offline token-bloat auditing |
| `timeout` | No | `"8.0"` | HTTP request timeout in seconds for live URL audits |
| `allow-private` | No | `"false"` | Allow `localhost` / RFC1918 targets for local preview servers |
| `min-score` | No | `"0"` | Fail with exit code `1` if readiness score is below threshold (`0`–`100`) |
| `require-llms` | No | `"false"` | Fail with exit code `1` if `/llms.txt` is missing or invalid |
| `sarif-file` | No | `""` | Path to write GitHub Code Scanning compatible SARIF 2.1.0 report |
| `json-file` | No | `""` | Path to write structured JSON audit report |
| `upload-sarif` | No | `"false"` | Automatically upload SARIF 2.1.0 to GitHub Code Scanning |
| `sarif-category` | No | `"ai-crawler-check"` | Category identifier for Code Scanning SARIF uploads |

**Outputs:** `readiness-score` (`0`–`100`), `status` (`PASS` | `FAIL`), `llms-valid` (`true` | `false`), `allowed-bots`, `blocked-bots`, `sarif-file`.

---

## CLI Quick Start

> **PyPI Package Name:** Distributed on PyPI as **`ai-crawler-audit`**, which installs the **`ai-crawler-check`** CLI command.

```bash
# Install from PyPI (zero runtime dependencies)
pip install ai-crawler-audit

# Or install directly from GitHub
pip install git+https://github.com/everlasting-data-labs/ai-crawler-check.git

# Live audit of a public website
ai-crawler-check https://tools.cuhuuhoang.com

# Offline CI check against static build output (zero network)
ai-crawler-check \
  --robots public/robots.txt \
  --llms public/llms.txt \
  --html public/index.html \
  --require-llms \
  --min-score 80 \
  --sarif-out ai-readiness.sarif \
  --json-out ai-readiness.json \
  --summary-out ai-readiness.md
```

## Related Live Edge Tools & Guides

- Interactive AI Crawler & `/llms.txt` Auditor: [tools.cuhuuhoang.com/ai-crawler-readiness](https://tools.cuhuuhoang.com/ai-crawler-readiness)
- Automatic `/llms.txt` Generator: [tools.cuhuuhoang.com/llms-txt-generator](https://tools.cuhuuhoang.com/llms-txt-generator)
- Live-Benchmarked 2027 Guide: [AI Scraping & Crawler APIs Comparison (`tools.cuhuuhoang.com/compare/scraping-apis-2027`)](https://tools.cuhuuhoang.com/compare/scraping-apis-2027)
- Full Free Developer Suite: [Everlasting Dev Tools Hub (`tools.cuhuuhoang.com`)](https://tools.cuhuuhoang.com)

## License

[MIT](./LICENSE) © Everlasting Data Labs
