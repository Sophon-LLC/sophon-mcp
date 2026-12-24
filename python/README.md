# sophon-pdf-audit

Zero-dependency pure-Python offline auditor for PDF fake black-box overlay redactions, residual `/Info`/XMP metadata, incremental `%%EOF` save history, unflattened `/AcroForm` fields, and redacted canary strings — designed as a CLI and RAG pre-ingestion guard before documents reach LLMs or external recipients.

- **Zero runtime dependencies** (Python stdlib `re` + `zlib` only; zero file uploads)
- **CLI**: `sophon-pdf-audit --fail-on high docs/`
- **Python RAG guard**: `from sophon_pdf_audit import assert_pdf_safe_for_rag, filter_safe_pdfs`
- **Full MCP Server, GitHub Action (OASIS SARIF 2.1.0), pre-commit & Agent Skill**: https://github.com/Sophon-LLC/sophon-mcp
- **Docs**: https://sophon-mcp.readthedocs.io/en/latest/
