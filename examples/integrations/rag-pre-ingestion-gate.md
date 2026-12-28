# Pre-Ingestion PDF & OOXML Firewall Gate for RAG & Document Pipelines

When teams index PDFs or Office documents (`.docx`, `.xlsx`, `.pptx`) into **Docling**, **RAGFlow**, **Dify**, **Open WebUI**, **AnythingLLM**, **LlamaIndex**, or **LangChain**, two common enterprise failures happen **before chunking**:
1. Someone drew a solid black rectangle over sensitive text in a PDF viewer (or left `<w:del>` tracked deletions / `veryHidden` tabs / speaker notes in OOXML), so the vector store indexes "redacted" secrets verbatim.
2. An untrusted vendor file hides indirect prompt-injection payloads in PDF `3 Tr` invisible text, white-on-white runs, `<=2pt` micro-text, off-slide PowerPoint shapes, or Unicode Tags (`U+E0000`–`U+E007F`).

## Option A — Unified Pre-RAG Firewall (`sophon-doc-prepare`) or PDF Gate (`sophon-pdf-audit`)

Run offline with zero npm dependencies (`--sarif` supported in both Node.js and pure-Python stdlib across all 9 audit/diff/gate CLIs on `main`):

```bash
# Unified multi-format pre-RAG firewall (.docx / .xlsx / .pptx / .pdf) — drops hidden layers, masks PII, neutralizes injections
npx --yes --package=https://github.com/Sophon-LLC/sophon-mcp/archive/refs/tags/v1.14.2.tar.gz sophon-doc-prepare --policy rag_ingest --fail-on block --sarif prepare.sarif ./incoming-docs/

# Dedicated PDF redaction & metadata gate (--fail-on medium also catches /Info, XMP & incremental %%EOF)
npx --yes --package=https://github.com/Sophon-LLC/sophon-mcp/archive/refs/tags/v1.14.2.tar.gz sophon-pdf-audit --fail-on high --sarif pdf.sarif --json ./incoming-pdfs/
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

## Option A2 — Pure Python Stdlib CLI & Drop-In Guard (Zero Node/npm Required)

Install the pure-Python stdlib package directly from the pinned commit archive (12 CLIs, 100% 8/8 OASIS SARIF 2.1.0 parity):

```bash
pip install "https://github.com/Sophon-LLC/sophon-mcp/archive/74cfd39748e81943ae9edadd81e63100cc0a610f.tar.gz#subdirectory=python"
sophon-doc-prepare --policy rag_ingest --fail-on block --sarif prepare.sarif ./incoming-docs/
sophon-pdf-audit --fail-on high --sarif pdf.sarif ./incoming-pdfs/
```

Or import [`rag_pdf_redaction_guard.py`](rag_pdf_redaction_guard.py) directly inside **Docling**, **LlamaIndex**, **LangChain**, **Unstructured**, or **RAGFlow** workers:

```python
from rag_pdf_redaction_guard import filter_safe_pdfs

safe_pdfs, quarantined = filter_safe_pdfs('./incoming-pdfs', fail_on='high')
# Only pass safe_pdfs to Docling / SimpleDirectoryReader / PyPDFLoader
```

## Option B — Agentic MCP Preflight (Local Offline Stdio or Stateless Remote Edge)

- **Local Offline Stdio (unlimited, zero upload):** `npx -y https://github.com/Sophon-LLC/sophon-mcp/archive/refs/tags/v1.14.2.tar.gz --toolset core` (accepts `file_path` or base64).
- **Stateless Remote Streamable HTTP (Cloudflare Workers, zero persistence):** `https://mcp.cueoffice.ai/mcp?toolset=core` (accepts `document_base64` / `pdf_base64`; Edge LLMs Index: `https://mcp.cueoffice.ai/llms.txt`).
- Instruct the agent to call `prepare_document_for_llm` (or `audit_pdf_bytes_locally`) before summarizing or indexing sensitive documents.

## Scope & Security Docs

`sophon-pdf-audit` and `sophon-doc-prepare` are **read-only static gates** (raw bytes + ISO 32000-1 `/ToUnicode` CMap + single-stage `/FlateDecode`). Encrypted streams, multi-filter streams, and scanned image-only PDFs are flagged rather than decoded; pair static checks with `pdftotext` and visual review for regulated disclosures. Full security architecture & interactive gate builder: https://cueoffice.ai/docs/security
