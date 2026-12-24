# MCP Tool Reference

Every tool exposed by **Sophon MCP** declares explicit read-only MCP safety annotations:

- `readOnlyHint: true`
- `destructiveHint: false`
- `idempotentHint: true`
- `openWorldHint: false`

## 1. `audit_pdf_bytes_locally`

Inspects a PDF locally in memory (zero network upload, 5 MiB safety cap) across raw PDF bytes and single-stage `/FlateDecode` content streams using built-in `node:zlib`. Detects geometric text-under-dark-box overlays (`0 g`, `0 0 0 rg`, `0 0 0 1 k`, ignoring `<4pt` thin table rules and `1.0 g` white boxes), unflattened `/Annots` `/Contents` strings (`signals.annotation_contents_count`), `/Info` + XMP metadata, `/AcroForm` fields, and incremental `%%EOF` revisions.

- **`pdf_base64`** *(string, optional)* — Base64-encoded PDF bytes (supported over both `stdio` and Streamable HTTP).
- **`file_path`** *(string, optional)* — Local PDF path (`stdio` only; strictly disabled over HTTP transport for security).
- **`canary`** *(string, optional)* — Redacted string to verify does not remain verbatim in raw or decompressed PDF streams.

## 2. `search_voice_agent_benchmarks`

Searches and filters the 16 source-audited public voice-agent, ASR, diarization, full-duplex, and spoken tool-use benchmarks archived under [Zenodo DOI `10.5281/zenodo.25570051`](https://doi.org/10.5281/zenodo.25570051).

- Filters: `query`, `tool_use`, `multi_turn`, `real_time`, `meeting_or_long_form`, `limit` (`1–50`).

## 3. `get_voice_benchmark_by_id`

Returns the complete 9-axis rubric, license, and source-audited links for one voice-agent benchmark by ID (e.g. `voiceagentbench`).

## 4. `list_pdf_ooxml_fixtures`

Lists and filters the 25 deterministic MIT/CC0 benchmark fixtures covering PDF redaction text leaks, `/Info` + XMP metadata hygiene, and local `DOCX`/`XLSX`/`PPTX` fidelity from [Sophon-LLC/office-pdf-local-fidelity-benchmark](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark).
