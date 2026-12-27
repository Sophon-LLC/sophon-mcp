# Pre-Ingestion PDF Redaction Gate for RAG & Document Pipelines

When teams index PDFs into **Docling**, **RAGFlow**, **Dify**, **Open WebUI**, **AnythingLLM**, **LlamaIndex**, or **LangChain**, a common enterprise leak happens **before chunking**: someone drew a solid black rectangle over sensitive text in a PDF viewer without stripping the underlying text stream, so the vector store indexes the "redacted" text verbatim.

## Option A — CLI Preflight Gate (Zero Dependencies, Offline)

Run before your ingestion script (`--fail-on high` exits `1` on black-box overlay risk; `--fail-on medium` also flags residual `/Info`/XMP metadata and incremental `%%EOF` revisions):

```bash
npx --yes --package=https://github.com/Sophon-LLC/sophon-mcp/archive/refs/tags/v1.14.2.tar.gz sophon-pdf-audit --fail-on high --json ./incoming-pdfs/
```

In Python (before calling `Docling`, `Unstructured`, `PyMuPDF`, or `LlamaIndex`):

```python
import json, subprocess, sys

res = subprocess.run(
    ["npx", "--yes", "--package=https://github.com/Sophon-LLC/sophon-mcp/archive/refs/tags/v1.14.2.tar.gz", "sophon-pdf-audit", "--fail-on", "high", "--json", "./incoming-pdfs"],
    capture_output=True, text=True,
)
report = json.loads(res.stdout)
if res.returncode != 0:
    blocked = [r["file"] for r in report["results"] if r["failed"]]
    sys.exit(f"Blocked {len(blocked)} PDF(s) from RAG ingestion due to redaction risk: {blocked}")
```

## Option A2 — Pure Python Drop-In Guard (Zero Node/npm Required)

For Python-only **Docling**, **LlamaIndex**, **LangChain**, **Unstructured**, or **RAGFlow** workers, import [`rag_pdf_redaction_guard.py`](rag_pdf_redaction_guard.py):

```python
from rag_pdf_redaction_guard import filter_safe_pdfs

safe_pdfs, quarantined = filter_safe_pdfs('./incoming-pdfs', fail_on='high')
# Only pass safe_pdfs to Docling / SimpleDirectoryReader / PyPDFLoader
```

## Option B — Agentic MCP Preflight

Connect `npx -y https://github.com/Sophon-LLC/sophon-mcp/archive/refs/tags/v1.14.2.tar.gz --toolset core` to any MCP-compatible host (Claude Code, Codex, OpenClaw, Cursor, Windsurf, Dify/Open WebUI MCP bridge) and instruct the agent to call `audit_pdf_bytes_locally` before summarizing or indexing sensitive PDFs.

## Scope & Limitations

`sophon-pdf-audit` is a **read-only static auditor** (raw bytes + built-in `node:zlib` single-stage `/FlateDecode`). Encrypted streams, multi-filter streams, and scanned image-only PDFs are flagged rather than decoded; pair static checks with `pdftotext` and visual review for regulated disclosures.
