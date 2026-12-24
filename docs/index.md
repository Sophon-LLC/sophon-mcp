# Sophon MCP (`io.github.Sophon-LLC/sophon-mcp`)

**Sophon MCP** is a zero-dependency, MIT-licensed **Model Context Protocol (MCP)** server (`Node.js >= 20`) published on the [Official Model Context Protocol Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.Sophon-LLC%2Fsophon-mcp/versions/latest) (`v1.0.6`).

It supports **stdio**, **MCPB desktop bundles (`.mcpb`)**, and **Streamable HTTP** (`--http --port 3333`) so AI coding agents and desktop assistants can audit PDF redaction & metadata leaks locally with zero file uploads and query open voice-agent and document-fidelity benchmarks.

## Installation & Quick Start

### 1. Commit-Pinned `npx` (Zero Clone, `stdio`)

```json
{
  "mcpServers": {
    "sophon-mcp": {
      "command": "npx",
      "args": [
        "-y",
        "https://github.com/Sophon-LLC/sophon-mcp/archive/24b3b0ddccbc7fd92409361b3b13872e0d965c4b.tar.gz"
      ]
    }
  }
}
```

### 2. Official `.mcpb` Desktop Bundle

Download the SHA-256 verified desktop bundle from [GitHub Releases (`v1.0.6`)](https://github.com/Sophon-LLC/sophon-mcp/releases/tag/v1.0.6):

- `https://github.com/Sophon-LLC/sophon-mcp/releases/download/v1.0.6/sophon-mcp.mcpb`

### 3. Stateless Streamable HTTP Server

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

- **[Cue by Sophon](https://heycue.io/)** — Cross-platform real-time AI meeting assistant with on-device speech recognition, featured in [Google DeepMind Gemmaverse](https://deepmind.google/models/gemma/gemmaverse/cue-ai/) ([Security Overview](https://heycue.io/security) · [Pricing](https://heycue.io/pricing)).
- **[Cue Office](https://cueoffice.ai/)** — Local desktop Word, Excel, PowerPoint, and PDF productivity suite ([Terms](https://cueoffice.ai/terms)).
- **[PDF AI: Podcast, Notes & Visual Digest](https://sophoninc.com/pdf-ai)** — Turns PDFs, notes, and slides into two-host AI audio podcasts, mind maps, and interactive Q&A on iOS and Android.
- **Companion Open Documentation Hubs**:
  - [Office & PDF Local Fidelity Benchmark Docs](https://office-pdf-local-fidelity-benchmark.readthedocs.io/en/latest/) · [Zero-Upload Browser Checker](https://sophon-llc.github.io/office-pdf-local-fidelity-benchmark/)
  - [Voice-Agent Benchmark Landscape Docs](https://voice-agent-benchmark-landscape.readthedocs.io/en/latest/) · [Zenodo DOI `10.5281/zenodo.25570051`](https://doi.org/10.5281/zenodo.25570051)

## Ecosystem Integrations (CLI, GitHub Action, pre-commit, RAG & Remediation)

- **Standalone CLI:** `npx --yes --package=@sophon-llc/sophon-mcp sophon-pdf-audit --fail-on high ./docs/`
- **Composite GitHub Action (`action.yml`):** `uses: Sophon-LLC/sophon-mcp@main` (zero external dependencies, writes a Markdown table to `$GITHUB_STEP_SUMMARY`)
- **`pre-commit` Hook (`.pre-commit-hooks.yaml`):** `id: sophon-pdf-redaction-audit` (`types: [pdf]`)
- **RAG Pre-Ingestion Gate:** [`examples/integrations/rag-pre-ingestion-gate.md`](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/rag-pre-ingestion-gate.md) (Docling, RAGFlow, Dify, Open WebUI, LlamaIndex, LangChain)
- **Detector + Remediator Loop:** [`examples/integrations/remediation-loop-qpdf-mat2.md`](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/remediation-loop-qpdf-mat2.md) (`qpdf`, `mat2`, `Dangerzone`, `Stirling-PDF`)
