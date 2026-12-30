# PDF Parser Architecture & Static Security Scope

## Single-Pass `O(N)` Forward PDF Lexical Scanner

`src/pdf-audit.mjs` uses a single-pass `O(N)` forward lexical scanner with zero external npm dependencies:

1. **Multiline Literal Strings & PDF Comments**: Tracks parenthesized literal strings `(...)` (with `\` escapes and nested parentheses) and `% ...` comments across line breaks so `%` or `stream` tokens inside strings or comments never corrupt parsing.
2. **Balanced Stream Dictionaries & `/Length N` Boundaries**: Captures arbitrarily padded or nested `<< ... >>` stream dictionaries and honors direct integer `/Length N` byte lengths (ignoring indirect `N 0 R` references) so embedded attachment bytes containing literal `endstream` text do not prematurely terminate a stream.
3. **Bounded `node:zlib` `/FlateDecode` Decompression**: Inflates single-stage `/FlateDecode` streams with strict per-stream (`2 MiB`), aggregate (`8 MiB`), and stream-count (`64`) zip-bomb guards.
4. **Geometric Text-to-Dark-Box Overlap (`0 g` / `0 0 0 rg` / `0 0 0 1 k`)**: Extracts positioned `BT ... ET` (`Tm` / `Td` / `TD`) text spans and checks real bounding-box overlap against dark fill rectangles (`re f` / `f*` / `B` / `B*`) across grayscale (`0 g`), RGB (`0 0 0 rg`), and CMYK (`0 0 0 1 k`). Strict token boundaries prevent `1.0 g` white boxes from matching `0 g`, and degenerate `<4pt` fills (table borders / underlines) are ignored to avoid false positives on financial or legal tables.
5. **Unflattened Annotation `/Contents` & ISO 32000-1 `/ToUnicode` CMap / `/ObjStm` Decoding**: Flags unflattened `/Annots` dictionaries carrying readable `/Contents (...)` strings as `medium` findings (`signals.annotation_contents_count`), decodes standard `/ToUnicode` CMap & PDF 1.5+ compressed `/ObjStm` streams, and elevates SARIF rule `SOPHON-PDF-005` to `warning` in CI Code Scanning.
6. **Honest Uninspected-Stream Reporting & Real-World Corpus CI**: Flags multi-stage filter chains (e.g. `/Filter [/FlateDecode /FlateDecode]`), `/Encrypt` dictionaries, non-FlateDecode filters, and unclassifiable streams in `signals.uninspected_streams`. Verified continuously in CI across `235` automated tests (`171` Node+Worker + `64` Python stdlib, 100% 4-surface Browser RAM + UI + Node + Python OASIS SARIF 2.1.0 parity across all 9 audit/diff/gate rule families + Wave 48–58 R1–R30 zero-echo/zero-reinjection/$O(N)$ hardening) including real Chrome/LibreOffice/qpdf/pdftotext fixtures.

## Static Scope Boundaries & Full Security Architecture

A `risk_level: "clean"` static result does **not** by itself guarantee safe redaction:

- Encrypted PDFs (`/Encrypt`), multi-filter or non-FlateDecode streams, exotic custom CID encodings, and rasterized image-only pages are not decoded by the static scanner.
- Always pair static checks with `pdftotext` text extraction and visual review — or inspect our [Security Architecture & Real-World Benchmark Evidence Hub](https://cueoffice.ai/docs/security), [15-Locale Zero-Upload Browser Tools Hub](https://cueoffice.ai/tools), and [Cue Office Pro & Team](https://cueoffice.ai/pricing) local desktop workflow before sharing sensitive documents.
- **RFC 9116 Security Disclosure (`security.txt`)**: [cueoffice.ai/.well-known/security.txt](https://cueoffice.ai/.well-known/security.txt) · [mcp.cueoffice.ai/.well-known/security.txt](https://mcp.cueoffice.ai/.well-known/security.txt) · [sophon-llc.github.io/.well-known/security.txt](https://sophon-llc.github.io/.well-known/security.txt) (`mailto:feedback@sophoninc.com`).
