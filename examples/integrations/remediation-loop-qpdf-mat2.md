# Closed-Loop PDF Redaction Verification: Detect (Sophon) → Remediate (qpdf / mat2 / Dangerzone / Stirling-PDF) → Re-Verify

`sophon-mcp` and `sophon-pdf-audit` are intentionally **read-only detectors**: they never mutate your PDFs. They pair naturally with open-source PDF sanitizers and re-renderers:

| Step | Tool | Role |
| :--- | :--- | :--- |
| **1. Detect** | `sophon-pdf-audit` / `audit_pdf_bytes_locally` | Flag black-box overlay text, residual `/Info` & XMP metadata, `/AcroForm` fields, and multiple `%%EOF` incremental updates offline |
| **2. Remediate** | [`qpdf`](https://github.com/qpdf/qpdf) / [`mat2`](https://0xacab.org/jvoisin/mat2) / [`Dangerzone`](https://dangerzone.rocks/) / [`Stirling-PDF`](https://github.com/Stirling-Tools/Stirling-PDF) | Strip metadata (`mat2`), linearize/rewrite away incremental revisions (`qpdf`), or rasterize-to-safe-PDF (`Dangerzone`) |
| **3. Re-Verify** | `sophon-pdf-audit --fail-on medium` + `pdftotext` | Confirm zero residual metadata, single `%%EOF`, and zero leaked canary strings before release |

## Example Shell Pipeline

```bash
# 1. Inspect before cleanup (expect non-zero exit if risky)
npx --yes --package=https://github.com/Sophon-LLC/sophon-mcp/archive/refs/tags/v1.14.5.tar.gz sophon-pdf-audit --fail-on medium draft-redacted.pdf

# 2. Strip metadata and rewrite incremental revisions with mat2 + qpdf
# (Note: if black-box overlays still have underlying text, apply true content-stream redaction
# or rasterize via Dangerzone before running mat2/qpdf.)
mat2 --inplace draft-redacted.pdf
qpdf --linearize draft-redacted.pdf clean-output.pdf

# 3. Re-verify the output is clean
npx --yes --package=https://github.com/Sophon-LLC/sophon-mcp/archive/refs/tags/v1.14.5.tar.gz sophon-pdf-audit --fail-on medium clean-output.pdf
pdftotext clean-output.pdf - | grep -i "CONFIDENTIAL" || echo "No plain-text match"
```

## OOXML (`.docx` / `.xlsx` / `.pptx`) Copy-Only Remediation Loop

For Office Open XML files, `sophon-mcp` also ships a **copy-only deterministic OOXML sanitizer** (`sophon-ooxml-sanitize` / `sanitize_ooxml_for_sharing`) with built-in Before→After verification (source file never modified):

```bash
npx --yes --package=https://github.com/Sophon-LLC/sophon-mcp/archive/refs/tags/v1.14.5.tar.gz sophon-ooxml-sanitize --preset external_share --redline-mode accept_all --out clean-copy.docx draft.docx
```

## Test Your Own Pipeline Against 25 Synthetic Fixtures

Run the same loop against the MIT-licensed 25-fixture corpus (including `SYNTH-CANARY-OVERLAY-9942`):
- Repository: https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark
- Zero-upload browser checkers (15 locales, `connect-src 'none'`): https://cueoffice.ai/tools/pdf-redaction-checker · https://cueoffice.ai/tools/ooxml-security-checker · GitHub Pages Mirror: https://sophon-llc.github.io/office-pdf-local-fidelity-benchmark/
- Security Architecture & Gate Builder: https://cueoffice.ai/docs/security · RFC 9116 `security.txt`: https://cueoffice.ai/.well-known/security.txt
- Cue Office Desktop (True Visual Editing, Scanned PDF OCR & Pro/Team Plans): https://cueoffice.ai/pricing · Download: https://cueoffice.ai/download
