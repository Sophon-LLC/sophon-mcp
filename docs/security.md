# PDF Parser Architecture & Static Security Scope

## Single-Pass `O(N)` Forward PDF Lexical Scanner

`src/pdf-audit.mjs` uses a single-pass `O(N)` forward lexical scanner with zero external npm dependencies:

1. **Multiline Literal Strings & PDF Comments**: Tracks parenthesized literal strings `(...)` (with `\` escapes and nested parentheses) and `% ...` comments across line breaks so `%` or `stream` tokens inside strings or comments never corrupt parsing.
2. **Balanced Stream Dictionaries & `/Length N` Boundaries**: Captures arbitrarily padded or nested `<< ... >>` stream dictionaries and honors direct integer `/Length N` byte lengths (ignoring indirect `N 0 R` references) so embedded attachment bytes containing literal `endstream` text do not prematurely terminate a stream.
3. **Bounded `node:zlib` `/FlateDecode` Decompression**: Inflates single-stage `/FlateDecode` streams with strict per-stream (`2 MiB`), aggregate (`8 MiB`), and stream-count (`64`) zip-bomb guards.
4. **Honest Uninspected-Stream Reporting**: Flags multi-stage filter chains (e.g. `/Filter [/FlateDecode /FlateDecode]`), `/Encrypt` dictionaries, non-FlateDecode filters, and unclassifiable streams in `signals.uninspected_streams`.

## Static Scope Boundaries

A `risk_level: "clean"` static result does **not** by itself guarantee safe redaction:

- Encrypted PDFs (`/Encrypt`), multi-filter or non-FlateDecode streams, and rasterized image-only pages are not decoded by the static scanner.
- Always pair static checks with `pdftotext` text extraction and visual review — or use our [Zero-Upload Browser PDF Redaction Checker](https://sophon-llc.github.io/office-pdf-local-fidelity-benchmark/) and [Cue Office](https://cueoffice.ai/) local desktop workflow before sharing sensitive documents.
