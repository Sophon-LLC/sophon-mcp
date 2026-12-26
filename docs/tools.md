# MCP Tool, Resource & Prompt Reference (`v1.11.0` · MCP `2025-06-18` + SEP-1865 + OpenAI ChatGPT Apps SDK)

Every tool exposed by **Sophon MCP** declares explicit read-only MCP safety annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`). Protocol negotiation supports both `2025-06-18` and `2025-03-26`, plus JSON-RPC 2.0 batching (capped at 20 requests) and strict Streamable HTTP (`202 Accepted` on notifications, `405 Method Not Allowed` on non-POST `/mcp`). All 12 inspection/workbench tools emit dual **SEP-1865** (`_meta.ui.resourceUri`) and **OpenAI ChatGPT Apps SDK** (`openai/outputTemplate`, `openai/widgetAccessible`, `openai/widgetCSP`, `openai/toolInvocation/*`) metadata.

In `stdio` mode, all local `file_path` reads canonicalize symlinks via `fs.realpathSync`, enforce format extensions, reject sensitive system/credential paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `.env*`, `*.pem`/`*.key`), and honor optional workspace confinement via `SOPHON_MCP_ALLOWED_ROOTS`. Over Streamable HTTP, `file_path` is strictly disabled.

## 1. `audit_pdf_bytes_locally`

Inspects a PDF locally in memory (zero network upload, 5 MiB safety cap) across raw PDF bytes and single-stage `/FlateDecode` content streams using built-in `node:zlib`. Detects geometric text-under-dark-box overlays (`0 g`, `0 0 0 rg`, `0 0 0 1 k`, rotated polygons, dark `/Redact`/`/Square` annotations; ignoring `<4pt` thin table rules and `1.0 g` white boxes), unflattened `/Annots` `/Contents`, `/Info` + XMP metadata (incl. `/ObjStm`), `/AcroForm` fields, incremental `%%EOF` revisions, and unclosed delimiter recovery.

- **`pdf_base64`** *(string, optional)* — Base64-encoded PDF bytes (`stdio` + Streamable HTTP).
- **`file_path`** *(string, optional)* — Local PDF path (`stdio` only; strictly disabled over HTTP).
- **`canary`** *(string, optional)* — Redacted string to verify does not remain verbatim in PDF streams.

## 2. `audit_ooxml_locally`

Inspects a `.docx`, `.xlsx`, `.pptx`, `.docm`, `.xlsm`, or `.pptm` package locally in memory (zero network upload, built-in `node:zlib`, 10 MiB stdio / 5 MiB HTTP cap, 4 MiB/entry & 20 MiB total XML inflation caps). Detects VBA/XLM/ActiveX macros, Word split-run/CDATA DDE & `INCLUDETEXT` fields, Excel DDE & `WEBSERVICE`/`FILTERXML`/`RTD` formulas, external relationship beacons/remote templates/UNC targets (redacted in SARIF/findings), XML `<!DOCTYPE`/`<!ENTITY` XXE, Zip-Slip & duplicate ZIP shadowing, unaccepted tracked deletions (`<w:del>`/`<w:delText>`), vanished text (`<w:vanish>`), `veryHidden`/hidden sheets, hidden slides, speaker notes, comments, embedded files, metadata/`customXml`, dangling internal rels, cached Excel formula errors, and embedded invisible Unicode Tag/Bidi prompt injections (including sheet names, comment attributes, `<dimension ref>`, non-standard `<c r>`, and `<v>`).

- **`ooxml_base64`** *(string, optional)* — Base64-encoded OOXML archive (`stdio` + Streamable HTTP).
- **`file_path`** *(string, optional)* — Local OOXML path (`stdio` only; strictly disabled over HTTP).
- **`canary`** *(string, optional)* — Redacted string to verify does not remain inside XML parts or properties.

## 3. `inspect_ooxml_context`

Extracts token-budgeted Progressive OOXML Context (`L0` Manifest + inline security preflight, `L1` Structural Outline / Sheet Schema / Slide Outline, `L2` Targeted Anchor Slice: `sec:N`, `tbl:N`, `para:A-B`, `comments`, `sheet:Name[!A1:F30|!1-25]`, `slide:N[-M]`, `notes:N`, `all`). Fails closed on Zip-Slip / duplicate ZIP shadowing, enforces `include_hidden: false` strictly across explicit hidden anchors and Word comments, strips invisible Unicode controls by default, and enforces strict Unicode-codepoint `max_tokens` budgets.

- **`ooxml_base64`** / **`file_path`** — Input OOXML archive.
- **`level`** *(enum `L0|L1|L2`, default `L0`)*, **`anchor`**, **`max_tokens`** (`100..16000`), **`include_hidden`** *(default `false`)*, **`strip_invisible_unicode`** *(default `true`)*.

## 4. `diff_ooxml_documents`

Compares two revisions of a `.docx`, `.xlsx`, or `.pptx` offline (`L3` Structural & Semantic Diff) without RSID/XML formatting noise: DOCX paragraph LCS + table + comment diffs, XLSX sheet/cell/formula diffs with explicit **`formula_hardcoded_override`** & formula-error regression detection, PPTX slide/visibility/notes diffs, and inline `security_delta` (`risk_escalated`, `new_risks`).

- **`before_base64`** & **`after_base64`** (max 3 MiB each over HTTP) or **`before_file_path`** & **`after_file_path`** (`stdio` only).
- **`max_tokens`** (`100..16000`, default `2000`), **`include_hidden`** *(default `false`)*, **`strip_invisible_unicode`** *(default `true`)*.

## 5. `verify_ooxml_quality`

Runs deterministic offline quality and financial-model formula-graph invariants (`SOPHON-VERIFY-001`–`014`) across `.xlsx` (shared-formula expansion, iterative DFS circular reference cycle detection, missing `<v>` formula caches & `fullCalcOnLoad` check, dangling worksheet references, vertical & horizontal R1C1 hardcoded-plug overrides and formula pattern breaks, broken `<definedNames>` & external workbook links, cached errors with precedents, volatile functions), `.docx` (unresolved template placeholders, broken internal bookmark & `REF`/`PAGEREF` field links, duplicate quoted defined terms, heading skips, ragged/empty tables), and `.pptx` (unresolved placeholders incl. PowerPoint defaults, missing titles, empty slides, word/bullet density overflow, WCAG image alt-text, `<10pt` micro-text, brand font drift & broken slide-jump links).

- **`ooxml_base64`** / **`file_path`** — Input OOXML archive.
- **`max_tokens`** (`100..16000`, default `2000`), **`max_words_per_slide`** (`30..1000`, default `120`), **`max_bullets_per_slide`** (`3..50`, default `8`), **`include_hidden`** *(default `false`)*, **`strip_invisible_unicode`** *(default `true`)*.

## 6. `trace_ooxml_lineage`

Traces deterministic intra-document lineage and impact offline across `.xlsx` (multi-hop BFS formula precedents & downstream dependents resolving shared formulas and `<definedNames>`, cross-sheet dependency graph, top input drivers & KPI outputs, external workbook links), `.docx` (quoted defined-term definitions & usages, `REF`/`PAGEREF`/hyperlink cross-references, footnotes/endnotes), and `.pptx` (internal slide-jump navigation graph, brand font families, WCAG image alt-text & `<10pt` micro-text).

- **`ooxml_base64`** / **`file_path`** — Input OOXML archive.
- **`target`** *(string, optional)* — `"Summary!B4"`, `"TaxRate"`, `"Effective Date"`, `"bookmark:sec1"`, or `"slide:2"`.
- **`direction`** *(enum `both|precedents|dependents`, default `both`)*, **`max_depth`** (`1..6`, default `3`), **`max_tokens`** (`100..16000`, default `2000`), **`include_hidden`** *(default `false`)*, **`strip_invisible_unicode`** *(default `true`)*.

## 7. `reconcile_ooxml_numbers`

Deterministically reconciles currency figures, percentages, basis points, table cells, and embedded `<c:chart>` series in a PowerPoint deck or Word memo against a source-of-truth Excel model (`SOPHON-RECONCILE-001`–`003`), resolving `xl/styles.xml` number formats, `($M)`/`($K)`/`($B)` header scales, and period-conflict-aware labels with strict hidden-content fencing.

- **`source_base64`** & **`target_base64`** (max 3 MiB each over HTTP) or **`source_file_path`** & **`target_file_path`** (`stdio` only).
- **`tolerance_pct`** (`0..10`, default `0.5`), **`max_tokens`** (`100..16000`, default `2000`), **`include_hidden`** *(default `false`)*, **`strip_invisible_unicode`** *(default `true`)*.

## 8. `scan_document_pii_and_secrets`

Layer-Aware OOXML & PDF PII, Secret & Credential Scanner (`SOPHON-PII-001`–`008`) scanning both visible and hidden/residual document layers (`<w:del>`, `<w:vanish>`, `veryHidden` sheets, hidden slides, notes, comments, OOXML/PDF metadata, `/Annots`, `/AcroForm`, and text under PDF dark overlays) with mathematical validation (Luhn cards, Mod-97 IBAN, SSA SSN, GB 11643-1999 China ID, JWT headers, PEM/API keys & credentialed URIs) and **Zero-Echo Masked Output**.

- **`document_base64`** / **`file_path`** — Input `.docx`, `.xlsx`, `.pptx`, or `.pdf`.
- **`categories`** *(optional array)*, **`include_hidden`** *(default `false`)*, **`max_tokens`** (`100..16000`, default `2000`).

## 9. `scan_document_prompt_injection`

Layer-Aware OOXML & PDF Prompt-Injection & Steganographic Concealment Firewall (`SOPHON-INJ-001`–`006`) across `.docx`, `.xlsx`, `.pptx`, and `.pdf`: detects multilingual instruction overrides & system-role hijacks, tool/shell/secret exfiltration & Markdown beacons, visually concealed text (`3 Tr` invisible PDF text on digital PDFs with OCR exemption, white-on-white & matching-background text, `<=2pt` micro-font, PPTX off-slide shapes/tables, opaque overlays), invisible Unicode Tag (`U+E0000..U+E007F`), Variation Selector & Bidi Trojan Source payloads, chat-template/XML trust-boundary spoofing, and ATS/LLM-judge bias hijacks across visible + hidden layers, with guaranteed **Zero-Reinjection Defanged Output (`defanged_output: true`)**.

- **`document_base64`** / **`file_path`** — Input `.docx`, `.xlsx`, `.pptx`, or `.pdf`.
- **`include_hidden`** *(default `false`)*, **`max_tokens`** (`100..16000`, default `2000`).

## 10. `prepare_document_for_llm`

Zero-dependency **Safe LLM Document Ingestion & Unified Pre-Flight Firewall** (`sophon-doc-prepare` Node + Python stdlib, `SOPHON-GATE-001` + `SOPHON-INJ-001`–`006` + `SOPHON-PII-001`–`008`) across `.docx`, `.xlsx`, `.pptx`, and `.pdf`. Runs security audit, prompt-injection & steganographic concealment firewall, and layer-aware PII/secret scanning in one strictly read-only pass; drops hidden/concealed layers (`<w:del>`, `<w:vanish>`, `veryHidden` sheets, hidden/orphaned slides, charts, formulas, metadata, PDF `3 Tr` & cross-stream fake black-box overlays); strips invisible Unicode splitters; simultaneously neutralizes visible injections (`[STRIPPED_INJECTION:...]`) and inline-masks PII/secrets (`[REDACTED:...]`) with Zero-Echo & Zero-Reinjection guarantees; enforces policy verdicts (`rag_ingest`, `strict_zero_trust`, `external_share_gate` -> `ALLOW | ALLOW_WITH_SANITIZATION | BLOCK_RECOMMENDED`); and returns token-budgeted anchor-cited `safe_chunks[]`, fenced `safe_markdown`, and Zero-Echo `redaction_ledger`.

- **`document_base64`** / **`file_path`** — Input `.docx`, `.xlsx`, `.pptx`, or `.pdf`.
- **`policy`** *(enum `rag_ingest|strict_zero_trust|external_share_gate`, default `rag_ingest`)*, **`max_tokens`** (`256..16000`, default `4000`), **`mask_pii`** *(default `true`)*, **`strip_injections`** *(default `true`)*, **`include_safe_markdown`** *(default `true`)*, **`preserve_ocr_layer`** *(default `false`)*.

## 11. `scan_invisible_unicode`

Scans UTF-8 text or a local UTF-8 file (max 2 MiB) offline for zero-width formatters (`U+200B..U+200F`, `U+FEFF`), Bidi Trojan Source overrides (`U+202A..U+202E`, `U+2066..U+2069`), and hidden Unicode Tag payloads (`U+E0000..U+E007F`) with automatic ASCII Tag payload decoding.

## 12. `search_voice_agent_benchmarks`

Searches and filters the 17 source-audited public voice-agent, ASR, diarization, full-duplex, and spoken tool-use benchmarks archived under [Zenodo DOI `10.5281/zenodo.25570051`](https://doi.org/10.5281/zenodo.25570051).

## 13. `get_voice_benchmark_by_id`

Returns the complete 9-axis rubric, license, and source-audited links for one voice-agent benchmark by ID (e.g. `voiceagentbench`, `aicc-bench`).

## 14. `list_pdf_ooxml_fixtures`

Lists and filters the 25 deterministic MIT/CC0 benchmark fixtures covering PDF redaction text leaks, `/Info` + XMP metadata hygiene, and local `DOCX`/`XLSX`/`PPTX` fidelity from [Sophon-LLC/office-pdf-local-fidelity-benchmark](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark).

## 15. `open_cue_office_inspector`

Zero-argument interactive entrypoint opening the self-contained, zero-egress **Cue Office Inspector** workbench (`ui://cue-office/inspector.html`, MIME `text/html;profile=mcp-app`) in Google Antigravity (`aux_pane` + `global`), Claude, and ChatGPT. Supports 9 one-click live demos (Safe LLM Document Prep & Gate, Excel circular cycle & R1C1 plug, Excel EBITDA lineage & TaxRate trace, L3 formula override diff, Cross-Doc Numeric/Chart Reconcile, Layer-Aware PII & Secret Leak Audit, Prompt-Injection & Steganographic Concealment Firewall, fake black-box PDF redaction, Trojan Source Unicode scan), interactive click-to-trace lineage navigation, local `.docx`/`.xlsx`/`.pptx`/`.pdf` dropzone + dual-file L3 diff & reconcile pickers, L0-L2 anchor drill-down, and live Unicode text scanning via `callServerTool()`.

## MCP Resources (`resources/list`, `resources/read`)

- `sophon://catalog/voice-agent-benchmarks` (`application/json`) — Full 17-benchmark voice-agent dataset.
- `sophon://catalog/pdf-ooxml-fixtures` (`application/json`) — Full 25-fixture PDF & OOXML catalog.
- `sophon://guides/outbound-document-audit` (`text/markdown`) — Concise agent playbook for pre-share / pre-RAG auditing & verification.
- `ui://cue-office/inspector.html` (`text/html;profile=mcp-app`) — Self-contained interactive SEP-1865 + OpenAI Apps SDK HTML workbench (`0` external network requests, `0` `.innerHTML`, `0` `eval`/`new Function`, explicit empty zero-egress CSP).

## MCP Prompts (`prompts/list`, `prompts/get`)

- `audit-outbound-office-file` (`file_path`, optional `canary`) — Guides an agent through auditing a local PDF/DOCX/XLSX/PPTX document.
- `read-office-document-safely` (`file_path`, optional `question`) — Guides progressive L0 -> L1 -> L2 reading with untrusted-data isolation.
- `diff-office-revisions-safely` (`before_file_path`, `after_file_path`, optional `focus`) — Guides L3 revision diffing & security-delta triage.
- `verify-office-deliverable-before-delivery` (`file_path`, optional `profile`) — Guides deterministic formula-graph & deliverable quality gating before sharing.
- `trace-office-impact-and-lineage` (`file_path`, optional `target`) — Guides tracing formula precedents, downstream impact blast radius, defined terms, or slide links before editing.
- `reconcile-deck-or-memo-against-model` (`source_file_path`, `target_file_path`) — Guides deterministic cross-document numeric and chart reconciliation before client/board delivery.
- `scan-document-for-pii-and-secrets` (`file_path`, optional `include_hidden`) — Guides layer-aware PII, credential & secret auditing with Zero-Echo Masking.
- `scan-document-for-prompt-injection` (`file_path`, optional `include_hidden`) — Guides pre-RAG / pre-agent firewalling against hidden prompt injections & steganographic concealment with Zero-Reinjection Defanged Output.
- `prepare-document-safely-for-llm` (`file_path`, optional `policy`, optional `max_tokens`) — Guides end-to-end Safe LLM Document Ingestion & Unified Pre-Flight Gate (`ALLOW | ALLOW_WITH_SANITIZATION | BLOCK_RECOMMENDED`) returning quarantined, zero-echo, zero-reinjection fenced Markdown & chunks.
- `compare-voice-agent-benchmarks` (optional `focus`) — Guides structured comparison across the 17 benchmarks.
