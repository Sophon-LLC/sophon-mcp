const INFO_KEYS = ['Author', 'Creator', 'Producer', 'Title', 'Subject', 'Keywords', 'CreationDate', 'ModDate'];
const MAX_PDF_BYTES = 5 * 1024 * 1024; // 5 MiB safety cap

/**
 * Deterministic in-memory PDF security & metadata hygiene audit.
 * Performs zero external network calls and never mutates input bytes.
 * @param {Buffer} buf
 * @param {{ canary?: string }} [opts]
 */
export function auditPdfBuffer(buf, opts = {}) {
  if (!Buffer.isBuffer(buf) || buf.length === 0) {
    throw new Error('PDF input buffer must be non-empty.');
  }
  if (buf.length > MAX_PDF_BYTES) {
    throw new Error(`PDF exceeds ${MAX_PDF_BYTES} byte local audit limit.`);
  }

  const latin1 = buf.toString('latin1');
  const headerMatch = latin1.slice(0, 1024).match(/%PDF-(\d+\.\d+)/);
  if (!headerMatch) {
    return {
      valid_pdf_header: false,
      bytes: buf.length,
      risk_level: 'invalid',
      findings: ['Missing %PDF-x.y header within first 1024 bytes.'],
      remediation: ['Verify the input is a valid PDF file before auditing.'],
    };
  }

  const pdfVersion = headerMatch[1];
  const eofCount = (latin1.match(/%%EOF/g) || []).length;
  const hasIncrementalUpdates = eofCount > 1;
  const hasXmpMetadata = /<x:xmpmeta\b/i.test(latin1) || /\/Subtype\s*\/XML/i.test(latin1);
  const hasAcroForm = /\/AcroForm\b/.test(latin1);
  const hasAnnotations = /\/Annots\b/.test(latin1);
  const hasOptionalContent = /\/OCProperties\b/.test(latin1);
  const hasCropBox = /\/CropBox\b/.test(latin1);
  const hasMediaBox = /\/MediaBox\b/.test(latin1);

  const infoMetadata = {};
  for (const key of INFO_KEYS) {
    const m = latin1.match(new RegExp(`\\/${key}\\s*\\(([^)\\r\\n]{1,200})\\)`));
    if (m && m[1].trim()) {
      infoMetadata[key] = m[1].trim();
    }
  }

  // Detect simple black-box overlay pattern (0 0 0 rg ... re f) co-occurring with BT ... ET text streams
  const hasBlackFillRect = /(?:0\s+0\s+0\s+rg|0\s+g)[\s\S]{0,120}\bre\b[\s\S]{0,20}\bf\b/.test(latin1);
  const hasTextOperators = /\bBT\b[\s\S]{0,2000}\bT[jJ]\b/.test(latin1);
  const possibleOverlayRedactionRisk = hasBlackFillRect && hasTextOperators;

  let canaryFound = null;
  if (opts.canary && typeof opts.canary === 'string' && opts.canary.trim().length > 0) {
    canaryFound = latin1.includes(opts.canary);
  }

  const findings = [];
  if (canaryFound === true) {
    findings.push('CRITICAL: Supplied redacted canary string is still present verbatim in PDF byte stream.');
  }
  if (possibleOverlayRedactionRisk) {
    findings.push('HIGH: Black filled rectangle drawing operators co-occur with plaintext PDF text operators (verify redaction was burned/removed rather than drawn as an overlay).');
  }
  if (Object.keys(infoMetadata).length > 0) {
    findings.push(`MEDIUM: Residual /Info metadata keys detected (${Object.keys(infoMetadata).join(', ')}).`);
  }
  if (hasXmpMetadata) {
    findings.push('MEDIUM: Embedded XMP XML metadata packet detected (<x:xmpmeta or /Subtype /XML).');
  }
  if (hasIncrementalUpdates) {
    findings.push(`MEDIUM: Multiple %%EOF markers (${eofCount}) indicate incremental saves that may retain pre-redaction revisions.`);
  }
  if (hasAcroForm) {
    findings.push('MEDIUM: Unflattened /AcroForm interactive fields detected (field values may remain editable or extractable).');
  }
  if (hasOptionalContent) {
    findings.push('LOW: Optional Content Groups (/OCProperties) detected — hidden layers may contain unrendered text.');
  }
  if (hasCropBox && hasMediaBox) {
    findings.push('INFO: Both /MediaBox and /CropBox present — verify sensitive text outside /CropBox margins was purged.');
  }

  let riskLevel = 'clean';
  if (canaryFound === true || possibleOverlayRedactionRisk) {
    riskLevel = 'high';
  } else if (Object.keys(infoMetadata).length > 0 || hasXmpMetadata || hasIncrementalUpdates || hasAcroForm) {
    riskLevel = 'medium';
  } else if (hasOptionalContent || (hasCropBox && hasMediaBox)) {
    riskLevel = 'low';
  }

  return {
    valid_pdf_header: true,
    pdf_version: pdfVersion,
    bytes: buf.length,
    risk_level: riskLevel,
    signals: {
      eof_markers: eofCount,
      incremental_updates: hasIncrementalUpdates,
      info_metadata: infoMetadata,
      has_xmp_metadata: hasXmpMetadata,
      has_acroform: hasAcroForm,
      has_annotations: hasAnnotations,
      has_optional_content_layers: hasOptionalContent,
      has_cropbox_and_mediabox: hasCropBox && hasMediaBox,
      possible_overlay_redaction_risk: possibleOverlayRedactionRisk,
      canary_found_in_bytes: canaryFound,
    },
    findings,
    remediation: findings.length === 0
      ? ['No static byte-level metadata, incremental-save, or overlay redaction warnings detected.']
      : [
          'Use true content-stream redaction (not visual black rectangles) and verify extracted text via pdftotext.',
          'Rewrite or linearize PDFs to eliminate incremental %%EOF revisions and strip /Info + XMP metadata.',
          'Flatten interactive AcroForm fields and verify /CropBox margins before external sharing.',
          'Interactive zero-upload browser checker: https://sophon-llc.github.io/office-pdf-local-fidelity-benchmark/',
        ],
  };
}
