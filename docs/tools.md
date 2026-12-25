# MCP Tool, Resource & Prompt Reference (`v1.1.0` · MCP `2025-06-18`)

Every tool exposed by **Sophon MCP** declares explicit read-only MCP safety annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`). Protocol negotiation supports both `2025-06-18` and `2025-03-26`.

## 1. `audit_pdf_bytes_locally`

Inspects a PDF locally in memory (zero network upload, 5 MiB safety cap) across raw PDF bytes and single-stage `/FlateDecode` content streams using built-in `node:zlib`. Detects geometric text-under-dark-box overlays (`0 g`, `0 0 0 rg`, `0 0 0 1 k`, rotated polygons, dark `/Redact`/`/Square` annotations; ignoring `<4pt` thin table rules and `1.0 g` white boxes), unflattened `/Annots` `/Contents`, `/Info` + XMP metadata (incl. `/ObjStm`), `/AcroForm` fields, incremental `%%EOF` revisions, and unclosed delimiter recovery.

- **`pdf_base64`** *(string, optional)* — Base64-encoded PDF bytes (`stdio` + Streamable HTTP).
- **`file_path`** *(string, optional)* — Local PDF path (`stdio` only; strictly disabled over HTTP).
- **`canary`** *(string, optional)* — Redacted string to verify does not remain verbatim in PDF streams.

## 2. `audit_ooxml_locally`

Inspects a `.docx`, `.xlsx`, `.pptx`, `.docm`, `.xlsm`, or `.pptm` package locally in memory (zero network upload, built-in `node:zlib`, 10 MiB stdio / 5 MiB HTTP cap, 4 MiB/entry & 20 MiB total XML inflation caps). Detects VBA/XLM/ActiveX macros, Word split-run/CDATA DDE & `INCLUDETEXT` fields, Excel DDE & `WEBSERVICE`/`FILTERXML`/`RTD` formulas, external relationship beacons/remote templates/UNC targets, XML `<!DOCTYPE`/`<!ENTITY` XXE, Zip-Slip & duplicate ZIP shadowing, unaccepted tracked deletions (`<w:del>`/`<w:delText>`), vanished text (`<w:vanish>`), `veryHidden`/hidden sheets, hidden slides, speaker notes, comments, embedded files, metadata/`customXml`, dangling internal rels, cached Excel formula errors, and embedded invisible Unicode Tag/Bidi prompt injections.

- **`ooxml_base64`** *(string, optional)* — Base64-encoded OOXML archive (`stdio` + Streamable HTTP).
- **`file_path`** *(string, optional)* — Local OOXML path (`stdio` only; strictly disabled over HTTP).
- **`canary`** *(string, optional)* — Redacted string to verify does not remain inside XML parts or properties.

## 3. `scan_invisible_unicode`

Scans UTF-8 text or a local UTF-8 file (max 2 MiB) offline for zero-width formatters (`U+200B..U+200F`, `U+FEFF`), Bidi Trojan Source overrides (`U+202A..U+202E`, `U+2066..U+2069`), and hidden Unicode Tag payloads (`U+E0000..U+E007F`) with automatic ASCII Tag payload decoding.

- **`text`** *(string, optional)* — UTF-8 string (`stdio` + Streamable HTTP).
- **`file_path`** *(string, optional)* — Local UTF-8 file path (`stdio` only; strictly disabled over HTTP).
- **`include_cleaned`** *(boolean, optional)* — When `true`, returns `cleaned_text` with invisible controls removed.

## 4. `search_voice_agent_benchmarks`

Searches and filters the 17 source-audited public voice-agent, ASR, diarization, full-duplex, and spoken tool-use benchmarks archived under [Zenodo DOI `10.5281/zenodo.25570051`](https://doi.org/10.5281/zenodo.25570051).

- Filters: `query`, `tool_use`, `multi_turn`, `real_time`, `meeting_or_long_form`, `limit` (`1–50`).

## 5. `get_voice_benchmark_by_id`

Returns the complete 9-axis rubric, license, and source-audited links for one voice-agent benchmark by ID (e.g. `voiceagentbench`, `aicc-bench`).

## 6. `list_pdf_ooxml_fixtures`

Lists and filters the 25 deterministic MIT/CC0 benchmark fixtures covering PDF redaction text leaks, `/Info` + XMP metadata hygiene, and local `DOCX`/`XLSX`/`PPTX` fidelity from [Sophon-LLC/office-pdf-local-fidelity-benchmark](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark).

## MCP Resources (`resources/list`, `resources/read`)

- `sophon://catalog/voice-agent-benchmarks` (`application/json`) — Full 17-benchmark voice-agent dataset.
- `sophon://catalog/pdf-ooxml-fixtures` (`application/json`) — Full 25-fixture PDF & OOXML catalog.
- `sophon://guides/outbound-document-audit` (`text/markdown`) — Concise agent playbook for pre-share / pre-RAG auditing.

## MCP Prompts (`prompts/list`, `prompts/get`)

- `audit-outbound-office-file` (`file_path`, optional `canary`) — Guides an agent through auditing a local PDF/DOCX/XLSX/PPTX document.
- `compare-voice-agent-benchmarks` (optional `focus`) — Guides structured comparison across the 17 benchmarks.
