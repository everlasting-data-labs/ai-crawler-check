# `ai-crawler-check`

Zero-dependency Python 3.10+ CLI to audit **`robots.txt` AI crawler access** (`GPTBot`, `OAI-SearchBot`, `ChatGPT-User`, `ClaudeBot`, `Claude-SearchBot`, `PerplexityBot`, `Google-Extended`, `CCBot`, `Bytespider`, `Amazonbot`), validate **`/llms.txt`** against the [`llmstxt.org`](https://llmstxt.org) spec, and measure **HTML-to-Markdown token bloat** in CI or against live origins.

> **Prefer a zero-install browser auditor?** Run instant edge audits at **[tools.cuhuuhoang.com/ai-crawler-readiness](https://tools.cuhuuhoang.com/ai-crawler-readiness)** or auto-generate `/llms.txt` at **[tools.cuhuuhoang.com/llms-txt-generator](https://tools.cuhuuhoang.com/llms-txt-generator)** (part of the free [Everlasting Dev Tools Hub](https://tools.cuhuuhoang.com)).

---

## Features

- **Zero Runtime Dependencies:** Pure Python 3.10+ standard library for fast CI/CD execution.
- **RFC 9309 AI Bot Matrix:** Resolves exact `User-agent` blocks before falling back to wildcard `*` across 10 major AI training & search bots.
- **`llmstxt.org` Spec Validator:** Verifies required `# H1` heading, recommended `> Summary` blockquote, `##` sections, Markdown links, token budget, and catches SPA HTML soft-404 traps.
- **HTML-to-Markdown Token Bloat & SPA Risk:** Estimates raw HTML vs. stripped Markdown token counts and flags client-rendered SPA shells that hide documentation from AI crawlers.
- **Offline CI Mode + Live SSRF-Safe Mode:** Audit local build output (`--robots public/robots.txt --llms public/llms.txt --html public/index.html`) completely offline, or scan live origins with SSRF protection enabled by default.
- **Flexible Outputs & CI Gates:** Supports `--json`, `--markdown`, `--sarif-out report.sarif`, `--require-llms`, and `--min-score 70`.

---

## Quick Start

```bash
# Install from source (zero external dependencies)
pip install git+https://github.com/everlasting-data-labs/ai-crawler-check.git

# Live audit of a public website
ai-crawler-check https://tools.cuhuuhoang.com

# Offline CI check against static build output (zero network)
ai-crawler-check --robots public/robots.txt --llms public/llms.txt --html public/index.html --require-llms --min-score 80

# Emit JSON or Markdown + SARIF 2.1.0 for GitHub Actions
ai-crawler-check https://docs.example.com --markdown --sarif-out ai-readiness.sarif
```

## Related Live Edge Tools

- Interactive AI Crawler & `/llms.txt` Auditor: [tools.cuhuuhoang.com/ai-crawler-readiness](https://tools.cuhuuhoang.com/ai-crawler-readiness)
- Automatic `/llms.txt` Generator: [tools.cuhuuhoang.com/llms-txt-generator](https://tools.cuhuuhoang.com/llms-txt-generator)
- Full Free Developer Suite: [Everlasting Dev Tools Hub (`tools.cuhuuhoang.com`)](https://tools.cuhuuhoang.com)

## License

[MIT](./LICENSE) © Everlasting Data Labs
