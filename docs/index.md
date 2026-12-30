# Sophon MCP (`io.github.Sophon-LLC/sophon-mcp`)

**Sophon MCP** is a zero-dependency, MIT-licensed **Model Context Protocol (MCP `2025-06-18` + SEP-1865 MCP Apps)** server (`Node.js >= 20`) published on the [Official Model Context Protocol Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.Sophon-LLC%2Fsophon-mcp/versions/latest) (`v1.14.5`).

It supports **stdio**, **MCPB desktop bundles (`.mcpb`)**, **Streamable HTTP** (`--http --port 3333` plus live hosted production endpoint [`https://mcp.cueoffice.ai/mcp`](https://mcp.cueoffice.ai/)), and **Google Antigravity Partner Plugin** ([`Sophon-LLC/cue-office-antigravity`](https://github.com/Sophon-LLC/cue-office-antigravity)) with **17 read-only tools**, **4 MCP Resources** (including the interactive zero-egress SEP-1865 + ChatGPT Apps SDK workbench `ui://cue-office/inspector.html`), and **12 MCP Prompts** so AI coding agents and desktop assistants can deterministically sanitize OOXML copies safely (`sanitize_ooxml_for_sharing`), audit contract redlines & comments (`audit_document_revisions_and_comments`), prepare documents safely for LLMs in one unified pre-flight gate (`prepare_document_for_llm`), audit PDF redaction/metadata leaks (with ISO 32000-1 `/ToUnicode` CMap decoding), audit OOXML (`.docx`/`.xlsx`/`.pptx`) security, extract progressive `L0`–`L2` OOXML context, diff OOXML revisions semantically (`L3`), run deterministic OOXML quality & Excel formula-graph verification (`SOPHON-VERIFY-001`–`014`), trace multi-hop formula/defined-term/slide lineage (`trace_ooxml_lineage`), reconcile numeric figures & embedded charts across decks/memos against Excel models (`reconcile_ooxml_numbers`), scan visible & hidden layers for PII/secrets with Zero-Echo Masking (`scan_document_pii_and_secrets`), firewall documents against hidden prompt injections & steganographic concealment with Zero-Reinjection Defanged Output (`scan_document_prompt_injection`), and scan invisible Unicode prompt injections with zero persistence.

## Installation & Quick Start

### 1. Hosted Production Remote MCP (ChatGPT Apps / Claude Connectors / Antigravity)

- **Recommended Core Endpoint (`?toolset=core`, 8 flagship tools, >55% fewer schema tokens):** `https://mcp.cueoffice.ai/mcp?toolset=core`
- **Full / Security Endpoints (`17` / `7` tools, Zero Persistence):** `https://mcp.cueoffice.ai/mcp` · `https://mcp.cueoffice.ai/mcp?toolset=security`
- **Status Page / Health JSON:** `https://mcp.cueoffice.ai/` · `https://mcp.cueoffice.ai/health`
- **SEP-1649 Server Card:** `https://mcp.cueoffice.ai/.well-known/mcp/server-card.json`
- **Security Architecture & Real-World Benchmark Evidence:** [`https://cueoffice.ai/docs/security`](https://cueoffice.ai/docs/security) (Markdown: [`/docs/security.md`](https://cueoffice.ai/docs/security.md))
- **Google Antigravity Partner Plugin:** [`https://github.com/Sophon-LLC/cue-office-antigravity`](https://github.com/Sophon-LLC/cue-office-antigravity)

### 2. Tag-Pinned `npx` (Zero Clone, Local `stdio`)

```json
{
  "mcpServers": {
    "sophon-mcp": {
      "command": "npx",
      "args": [
        "-y",
        "https://github.com/Sophon-LLC/sophon-mcp/archive/refs/tags/v1.14.5.tar.gz"
      ]
    }
  }
}
```

### 3. Official `.mcpb` Desktop Bundle

Download the SHA-256 verified desktop bundle from [GitHub Releases (`v1.14.5`)](https://github.com/Sophon-LLC/sophon-mcp/releases/tag/v1.14.5):

- `https://github.com/Sophon-LLC/sophon-mcp/releases/download/v1.14.5/sophon-mcp.mcpb`

### 4. Local Stateless Streamable HTTP Server

```bash
git clone https://github.com/Sophon-LLC/sophon-mcp.git
cd sophon-mcp
node --test
node src/index.mjs --http --port 3333
```

- Health endpoint: `GET http://127.0.0.1:3333/health`
- MCP JSON-RPC endpoint: `POST http://127.0.0.1:3333/mcp`

## Sophon LLC Open Benchmarks & Products

Built and maintained by [Sophon LLC](https://sophoninc.com/) ([Verification Portal](https://sophon-llc.github.io/)):

- **[Cue by Sophon](https://heycue.io/)** — Cross-platform desktop voice workspace (macOS & Windows) with push-to-talk dictation, consent-first bot-free meeting notes, and on-device Gemma 4 text polish featured in [Google DeepMind Gemmaverse](https://deepmind.google/models/gemma/gemmaverse/cue-ai/) ([Security Overview](https://heycue.io/security) · [Pricing](https://heycue.io/pricing) · [G2](https://www.g2.com/products/sophon-llc-cue/reviews) · [Capterra](https://www.capterra.com/p/10285873/Cue/) · [GetApp](https://www.getapp.com/all-software/a/cue-7/) · [Software Advice](https://www.softwareadvice.com/product/793193-Cue/)).
- **[Cue Office](https://cueoffice.ai/)** — Local desktop Word, Excel, PowerPoint, and PDF productivity suite ([Terms](https://cueoffice.ai/terms) · [G2](https://www.g2.com/products/cue-office/reviews) · [Capterra](https://www.capterra.com/p/10285602/Cue-Office/) · [GetApp](https://www.getapp.com/all-software/a/cue-office/) · [Software Advice](https://www.softwareadvice.com/product/792924-Cue-Office/)).
- **[PDF AI: Podcast, Notes & Visual Digest](https://sophoninc.com/pdf-ai)** — Turns PDFs, notes, and slides into two-host AI audio podcasts, mind maps, and interactive Q&A on iOS and Android.
- **Companion Open Documentation & Skill Hubs**:
  - [Cue Office 15-Locale Zero-Upload Browser Tools Hub](https://cueoffice.ai/tools) · [Security Architecture & Real-World Benchmark Evidence](https://cueoffice.ai/docs/security)
  - [Multi-Harness MIT Agent Skills & Plugin Marketplace (`Sophon-LLC/agent-plugins`, 16 Skills)](https://github.com/Sophon-LLC/agent-plugins) · [Cue Office Agent & Developer Docs (CLI / MCP / Skills)](https://cueoffice.ai/docs)
  - [Zero-Upload Browser PDF Redaction Checker (Live, 15 locales)](https://cueoffice.ai/tools/pdf-redaction-checker) · [Zero-Upload OOXML Security Checker (Live, 15 locales)](https://cueoffice.ai/tools/ooxml-security-checker) · [Office & PDF Local Fidelity Benchmark Docs](https://office-pdf-local-fidelity-benchmark.readthedocs.io/en/latest/)
  - [Voice-Agent Benchmark Landscape Docs](https://voice-agent-benchmark-landscape.readthedocs.io/en/latest/) · [Zenodo DOI `10.5281/zenodo.25570051`](https://doi.org/10.5281/zenodo.25570051)
  - [`pdf-redaction-audit` Agent Skill in `sickn33/agentic-awesome-skills` (54k★)](https://github.com/sickn33/agentic-awesome-skills/blob/main/skills/pdf-redaction-audit/SKILL.md)

## Ecosystem Integrations (CLI, GitHub Action + SARIF 2.1.0, pre-commit, n8n, Open WebUI & RAG)

- **Standalone CLIs (`--json`, `--sarif`, `--summary-file`):** `npx --yes --package=https://github.com/Sophon-LLC/sophon-mcp/archive/refs/tags/v1.14.5.tar.gz sophon-ooxml-sanitize input.docx --out input.sanitized.docx`, `sophon-doc-prepare --policy rag_ingest --fail-on block --sarif prepare.sarif ./docs/`, `sophon-doc-redline`, `sophon-pdf-audit`, `sophon-ooxml-audit`, `sophon-ooxml-context`, `sophon-ooxml-diff`, `sophon-ooxml-verify`, `sophon-ooxml-trace`, `sophon-ooxml-reconcile`, `sophon-doc-pii-scan`, and `sophon-doc-injection-scan`
- **Zero-Dependency Python Stdlib CLIs (`python/`):** Pure Python 3.9+ package (`sophon-ooxml-sanitize`, `sophon-pdf-audit`, `sophon-ooxml-audit`, `sophon-ooxml-context`, `sophon-ooxml-diff`, `sophon-ooxml-verify`, `sophon-ooxml-trace`, `sophon-ooxml-reconcile`, `sophon-doc-pii-scan`, `sophon-doc-injection-scan`, `sophon-doc-prepare`, `sophon-doc-redline`) with single-pass `O(N)` PDF & OOXML auditing, L0–L3 progressive context & diffing, deterministic formula-graph verification, cross-doc numeric reconciliation, layer-aware PII/secret scanning, layer-aware prompt-injection & steganographic concealment firewalling, Safe LLM document ingestion & unified pre-flight gating, fail-closed exit codes `0/1/2`, and PyPI OIDC Trusted Publishing workflow (`.github/workflows/publish-pypi.yml`)
- **Stateless Remote MCP (Cloudflare Workers):** [`examples/remote-mcp-worker/`](https://github.com/Sophon-LLC/sophon-mcp/tree/main/examples/remote-mcp-worker) (`POST /mcp`, `GET /health`, `GET /.well-known/mcp/server-card.json`, `GET /.well-known/mcp.json`, zero persistence, `file_path` disabled over HTTP)
- **Composite Multi-Mode GitHub Action (`action.yml`) + GitHub Code Scanning:** `uses: Sophon-LLC/sophon-mcp@main` with `mode: 'pdf' | 'ooxml' | 'verify' | 'reconcile' | 'diff' | 'pii' | 'injection' | 'prepare' | 'redline'` and `sarif-file` + `github/codeql-action/upload-sarif@v3` (zero external dependencies, standard OASIS SARIF 2.1.0 rules `SOPHON-GATE-001`, `SOPHON-REDLINE-001`–`006`, `SOPHON-DIFF-001`–`004`, `SOPHON-PDF-001`–`006`, `SOPHON-OOXML-001`–`006`, `SOPHON-VERIFY-001`–`014`, `SOPHON-RECONCILE-001`–`003`, `SOPHON-PII-001`–`008`, `SOPHON-INJ-001`–`006`, Markdown table in `$GITHUB_STEP_SUMMARY`)
- **`pre-commit` Hooks (`.pre-commit-hooks.yaml`):** `sophon-pdf-redaction-audit`, `sophon-ooxml-leak-audit`, `sophon-ooxml-quality-gate`, `sophon-doc-pii-secret-scan`, `sophon-doc-prompt-injection-scan`, `sophon-doc-safe-prepare`, and `sophon-doc-redline-gate`
- **Pure-Python RAG Pre-Ingestion Gate:** [`examples/integrations/rag_pdf_redaction_guard.py`](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/rag_pdf_redaction_guard.py) & [`rag-pre-ingestion-gate.md`](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/rag-pre-ingestion-gate.md) (Docling, RAGFlow, Dify, Open WebUI, LlamaIndex, LangChain)
- **Self-Hosted `n8n` Workflow & Open WebUI Native Tool:** [`n8n-pdf-redaction-gate-workflow.json`](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/n8n-pdf-redaction-gate-workflow.json) (built-in nodes, HTTP 200/422 gate) & [`open-webui-pdf-redaction-audit-tool.py`](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/open-webui-pdf-redaction-audit-tool.py) (stdlib-only Python)
- **Detector + Remediator Loop:** [`examples/integrations/remediation-loop-qpdf-mat2.md`](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/remediation-loop-qpdf-mat2.md) (`qpdf`, `mat2`, `Dangerzone`, `Stirling-PDF`)

## Discovery Metadata, Security Disclosure & Cue Office Plans

- **MCP `2025-06-18` Discovery**: Both local stdio and `https://mcp.cueoffice.ai/mcp` emit `initialize.result.instructions` and top-level SEP-1649 `instructions` on `/.well-known/mcp/server-card.json`; `smithery.yaml` is bundled alongside the Alpine Node 22 `Dockerfile`.
- **RFC 9116 Security Disclosure**: [`https://mcp.cueoffice.ai/.well-known/security.txt`](https://mcp.cueoffice.ai/.well-known/security.txt) · [`https://cueoffice.ai/.well-known/security.txt`](https://cueoffice.ai/.well-known/security.txt) · [Security Architecture](https://cueoffice.ai/docs/security)
- **Plans & Desktop Suite**: Open-source MIT stdio/CLI and browser checkers remain free forever. For the unified Windows/macOS desktop Office & PDF suite, Cue AI sidebar, and hosted tiers, see [Cue Office Pro & Team Pricing](https://cueoffice.ai/pricing) and [Hosted Quotas & Roadmap](https://cueoffice.ai/docs/mcp#hosted-tiers).
