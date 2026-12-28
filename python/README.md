# sophon-pdf-audit (Pure Python Stdlib Office & PDF Security Suite — v1.14.2)

Zero-dependency pure-Python stdlib offline suite of **12 deterministic document security, redline, RAG-firewall & OOXML engineering CLIs** (with **100% OASIS SARIF 2.1.0 parity** across all 9 audit, diff & PR gate CLIs matching Node.js):

- **Zero runtime dependencies** (Python stdlib only; zero uploads, fail-closed exit codes `0`/`1`/`2`)
- **9 OASIS SARIF 2.1.0 Audit, Diff & PR Gate CLIs (`--sarif PATH`, `--summary-file PATH`, `--json`):**
  - `sophon-pdf-audit` (`SOPHON-PDF-001..006`) — PDF fake black-box overlays (ISO 32000-1 `/ToUnicode` CMap), `/ObjStm`, `/Info`+XMP metadata & incremental `%%EOF`
  - `sophon-ooxml-audit` (`SOPHON-OOXML-001..006`) — OOXML macros, DDE/web formulas, external beacons, XXE, Zip-Slip, hidden sheets/slides & invisible Unicode
  - `sophon-ooxml-verify` (`SOPHON-VERIFY-001..014`) — 14-rule Excel formula-graph & deliverable quality gate
  - `sophon-ooxml-reconcile` (`SOPHON-RECONCILE-001..003`) — Cross-document Excel → PPTX/DOCX KPI & embedded `<c:chart>` reconciler
  - `sophon-doc-pii-scan` (`SOPHON-PII-001..008`) — Layer-aware OOXML & PDF PII/secret scanner (Zero-Echo masked)
  - `sophon-doc-injection-scan` (`SOPHON-INJ-001..006`) — Layer-aware prompt-injection & visual-concealment firewall (Zero-Reinjection defanged)
  - `sophon-doc-prepare` (`SOPHON-GATE-001`) — Unified pre-RAG safe document ingestion gate (`rag_ingest`, `strict_zero_trust`, `external_share_gate`)
  - `sophon-doc-redline` (`SOPHON-REDLINE-001..006`) — Contract redline, track-changes & EN/ZH polarity-flip sign-off gate
  - `sophon-ooxml-diff` (`SOPHON-DIFF-001..004`) — L3 semantic OOXML revision & PR regression gate (`--fail-on none|regression|security|any`)
- **3 Structural Context, Lineage & Copy-Only Sanitizer CLIs:** `sophon-ooxml-context`, `sophon-ooxml-trace`, `sophon-ooxml-sanitize`
- **Python RAG guard API:** `from sophon_pdf_audit import assert_pdf_safe_for_rag, filter_safe_pdfs`
- **Install directly from pinned GitHub commit archive (includes 8/8 Python SARIF 2.1.0 parity, no PyPI wait):**
  `pip install "https://github.com/Sophon-LLC/sophon-mcp/archive/74cfd39748e81943ae9edadd81e63100cc0a610f.tar.gz#subdirectory=python"`
- **Full MCP Server, GitHub Action, Pre-Commit & Agent Skills:** https://github.com/Sophon-LLC/sophon-mcp
- **Developer & Security Docs:** https://cueoffice.ai/docs/cli · https://cueoffice.ai/docs/security · https://cueoffice.ai/tools
