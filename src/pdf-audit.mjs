import zlib from 'node:zlib';

const INFO_KEYS = ['Author', 'Creator', 'Producer', 'Title', 'Subject', 'Keywords', 'CreationDate', 'ModDate'];
const MAX_PDF_BYTES = 5 * 1024 * 1024; // 5 MiB safety cap
const MAX_FLATE_STREAMS = 64;
const MAX_INFLATED_PER_STREAM = 2 * 1024 * 1024; // 2 MiB per-stream zip-bomb guard
const MAX_TOTAL_INFLATED = 8 * 1024 * 1024; // 8 MiB aggregate cap

function isPdfWhitespace(ch) {
  return ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f' || ch === '\0';
}

function isPdfDelimiter(ch) {
  return (
    isPdfWhitespace(ch) ||
    ch === '(' || ch === ')' || ch === '<' || ch === '>' ||
    ch === '[' || ch === ']' || ch === '{' || ch === '}' ||
    ch === '/' || ch === '%'
  );
}

/**
 * Single-pass O(N) forward PDF lexical scanner that tracks multiline literal
 * strings `(...)`, `% ...` comments, and balanced `<< ... >>` dictionaries to
 * classify and safely inflate single-stage `/FlateDecode` streams via built-in
 * `node:zlib` (zero external dependencies).
 * @param {Buffer} buf
 * @param {string} latin1
 */
function inspectPdfStreams(buf, latin1) {
  const decodedParts = [];
  let flateDecompressed = 0;
  let uninspectedStreams = 0;
  let totalInflatedBytes = 0;

  const n = latin1.length;
  let i = 0;
  let dictDepth = 0;
  let currentDictStart = -1;
  let lastDictStr = null;

  while (i < n) {
    const ch = latin1[i];

    // 1. Whitespace preserves the most recently completed top-level dictionary
    if (isPdfWhitespace(ch)) {
      i += 1;
      continue;
    }

    // 2. PDF comment `% ...` to end-of-line (outside strings) preserves lastDictStr
    if (ch === '%') {
      i += 1;
      while (i < n && latin1[i] !== '\n' && latin1[i] !== '\r') {
        i += 1;
      }
      continue;
    }

    // 3. Multiline literal string `(...)` with `\` escapes and nested parens
    if (ch === '(') {
      let depth = 1;
      i += 1;
      while (i < n && depth > 0) {
        const sc = latin1[i];
        if (sc === '\\') {
          i += 2;
          continue;
        }
        if (sc === '(') depth += 1;
        else if (sc === ')') depth -= 1;
        i += 1;
      }
      if (dictDepth === 0) lastDictStr = null;
      continue;
    }

    // 4. Dictionary delimiters `<<` and `>>`
    if (ch === '<' && i + 1 < n && latin1[i + 1] === '<') {
      if (dictDepth === 0) {
        currentDictStart = i;
        lastDictStr = null;
      }
      dictDepth += 1;
      i += 2;
      continue;
    }
    if (ch === '>' && i + 1 < n && latin1[i + 1] === '>') {
      if (dictDepth > 0) {
        dictDepth -= 1;
        if (dictDepth === 0 && currentDictStart !== -1) {
          lastDictStr = latin1.slice(currentDictStart, i + 2);
          currentDictStart = -1;
        }
      }
      i += 2;
      continue;
    }

    // 5. Hex string `<...>` (not `<<`)
    if (ch === '<') {
      i += 1;
      while (i < n && latin1[i] !== '>') i += 1;
      if (i < n) i += 1;
      if (dictDepth === 0) lastDictStr = null;
      continue;
    }

    // 6. Top-level `stream` keyword followed by `\r\n` or `\n`
    if (
      dictDepth === 0 &&
      latin1.startsWith('stream', i) &&
      (i === 0 || isPdfDelimiter(latin1[i - 1]))
    ) {
      const afterKw = i + 6;
      let dataStart = -1;
      if (afterKw + 1 < n && latin1[afterKw] === '\r' && latin1[afterKw + 1] === '\n') {
        dataStart = afterKw + 2;
      } else if (afterKw < n && latin1[afterKw] === '\n') {
        dataStart = afterKw + 1;
      }
      if (dataStart !== -1) {
        const dictStr = lastDictStr;
        lastDictStr = null;

        // Respect direct integer `/Length N` (ignoring indirect `N 0 R` refs) so
        // embedded attachment payloads containing literal `endstream` bytes do not
        // prematurely terminate the stream and desynchronize the lexical scanner.
        let searchStart = dataStart;
        let declaredLen = -1;
        if (dictStr) {
          const lenMatch = dictStr.match(/\/Length\s+(\d+)\b(?!\s+\d+\s+R)/);
          if (lenMatch) {
            const parsed = Number(lenMatch[1]);
            if (Number.isSafeInteger(parsed) && parsed >= 0 && dataStart + parsed <= n) {
              declaredLen = parsed;
              searchStart = dataStart + parsed;
            }
          }
        }
        let endIdx = latin1.indexOf('endstream', searchStart);
        if (endIdx === -1 && searchStart !== dataStart) {
          endIdx = latin1.indexOf('endstream', dataStart);
        }
        if (endIdx === -1) break;
        i = endIdx + 'endstream'.length;

        if (dictStr === null) {
          uninspectedStreams += 1;
          continue;
        }

        const hasFilter = /\/Filter\b/.test(dictStr);
        const flateCount = (dictStr.match(/\/FlateDecode\b/g) || []).length;
        const hasOtherFilter = /\/(ASCII85Decode|ASCIIHexDecode|LZWDecode|RunLengthDecode|CCITTFaxDecode|JBIG2Decode|DCTDecode|JPXDecode|Crypt)\b/.test(dictStr);

        if (!hasFilter) {
          continue;
        }

        if (flateCount !== 1 || hasOtherFilter || flateDecompressed >= MAX_FLATE_STREAMS || totalInflatedBytes >= MAX_TOTAL_INFLATED) {
          uninspectedStreams += 1;
          continue;
        }

        let dataEnd = declaredLen >= 0 && dataStart + declaredLen <= endIdx ? dataStart + declaredLen : endIdx;
        if (declaredLen < 0) {
          if (dataEnd > dataStart && buf[dataEnd - 1] === 0x0a) dataEnd -= 1;
          if (dataEnd > dataStart && buf[dataEnd - 1] === 0x0d) dataEnd -= 1;
        }
        if (dataEnd <= dataStart) continue;

        const rawSlice = buf.subarray(dataStart, dataEnd);
        const remainingBudget = Math.min(MAX_INFLATED_PER_STREAM, MAX_TOTAL_INFLATED - totalInflatedBytes);
        let inflated = null;
        try {
          inflated = zlib.inflateSync(rawSlice, { maxOutputLength: remainingBudget });
        } catch {
          try {
            inflated = zlib.inflateRawSync(rawSlice, { maxOutputLength: remainingBudget });
          } catch {
            uninspectedStreams += 1;
          }
        }
        if (inflated) {
          flateDecompressed += 1;
          totalInflatedBytes += inflated.length;
          decodedParts.push(inflated.toString('latin1'));
        }
        continue;
      }
    }

    // 7. Any other top-level token invalidates lastDictStr
    if (dictDepth === 0) {
      lastDictStr = null;
    }
    i += 1;
  }

  return { decodedParts, flateDecompressed, uninspectedStreams };
}

/**
 * Deterministic in-memory PDF security & metadata hygiene audit.
 * Performs zero external network calls and never mutates input bytes.
 * Inspects both raw PDF bytes and standard /FlateDecode streams via built-in node:zlib.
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
  const isEncrypted = /\/Encrypt\b/.test(latin1);
  const hasXmpMetadata = /<x:xmpmeta\b/i.test(latin1) || /\/Subtype\s*\/XML/i.test(latin1);
  const hasAcroForm = /\/AcroForm\b/.test(latin1);
  const hasAnnotations = /\/Annots\b/.test(latin1);
  const hasOptionalContent = /\/OCProperties\b/.test(latin1);
  const hasCropBox = /\/CropBox\b/.test(latin1);
  const hasMediaBox = /\/MediaBox\b/.test(latin1);

  const { decodedParts, flateDecompressed, uninspectedStreams } = inspectPdfStreams(buf, latin1);
  const corpora = [latin1, ...decodedParts];

  const infoMetadata = {};
  for (const key of INFO_KEYS) {
    const m = latin1.match(new RegExp(`\\/${key}\\s*\\(([^)\\r\\n]{1,200})\\)`));
    if (m && m[1].trim()) {
      infoMetadata[key] = m[1].trim();
    }
  }

  // Detect black-box overlay pattern (0 0 0 rg ... re f) co-occurring with BT ... ET text operators
  // across raw PDF bytes and decompressed /FlateDecode content streams
  const hasBlackFillRect = corpora.some((txt) => /(?:0\s+0\s+0\s+rg|0\s+g)[\s\S]{0,120}\bre\b[\s\S]{0,20}\bf\b/.test(txt));
  const hasTextOperators = corpora.some((txt) => /\bBT\b[\s\S]{0,2000}\bT[jJ]\b/.test(txt));
  const possibleOverlayRedactionRisk = hasBlackFillRect && hasTextOperators;

  let canaryFound = null;
  if (opts.canary && typeof opts.canary === 'string' && opts.canary.trim().length > 0) {
    canaryFound = corpora.some((txt) => txt.includes(opts.canary));
  }

  const findings = [];
  if (canaryFound === true) {
    findings.push('CRITICAL: Supplied redacted canary string is still present verbatim in raw or FlateDecode-decompressed PDF streams.');
  }
  if (possibleOverlayRedactionRisk) {
    findings.push('HIGH: Black filled rectangle drawing operators co-occur with PDF text operators (verify redaction was burned/removed rather than drawn as an overlay).');
  }
  if (isEncrypted) {
    findings.push('MEDIUM: PDF /Encrypt dictionary detected — encrypted streams cannot be statically audited and require decryption before redaction verification.');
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
  if (uninspectedStreams > 0) {
    findings.push(`INFO: ${uninspectedStreams} stream(s) used non-FlateDecode filters, failed inflation, or exceeded static decode caps — inspect with qpdf/pdftotext for full coverage.`);
  }
  if (hasCropBox && hasMediaBox) {
    findings.push('INFO: Both /MediaBox and /CropBox present — verify sensitive text outside /CropBox margins was purged.');
  }

  let riskLevel = 'clean';
  if (canaryFound === true || possibleOverlayRedactionRisk) {
    riskLevel = 'high';
  } else if (isEncrypted || Object.keys(infoMetadata).length > 0 || hasXmpMetadata || hasIncrementalUpdates || hasAcroForm) {
    riskLevel = 'medium';
  } else if (hasOptionalContent || uninspectedStreams > 0 || (hasCropBox && hasMediaBox)) {
    riskLevel = 'low';
  }

  const scopeNote =
    'Static audit inspects raw PDF bytes and standard /FlateDecode streams via built-in node:zlib. Encrypted streams, non-FlateDecode/multi-filter streams, and rasterized image text are not decoded; a clean static result does not alone guarantee safe redaction.';

  return {
    valid_pdf_header: true,
    pdf_version: pdfVersion,
    bytes: buf.length,
    risk_level: riskLevel,
    scope_note: scopeNote,
    signals: {
      eof_markers: eofCount,
      incremental_updates: hasIncrementalUpdates,
      is_encrypted: isEncrypted,
      flate_streams_decompressed: flateDecompressed,
      uninspected_streams: uninspectedStreams,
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
      ? [
          'No static byte-level, FlateDecode-stream, metadata, or incremental-save warnings detected. Always pair static checks with pdftotext and visual verification before sharing sensitive files.',
        ]
      : [
          'Use true content-stream redaction (not visual black rectangles) and verify extracted text via pdftotext.',
          'Rewrite or linearize PDFs to eliminate incremental %%EOF revisions and strip /Info + XMP metadata.',
          'Flatten interactive AcroForm fields and verify /CropBox margins before external sharing.',
          'Interactive zero-upload browser checker: https://sophon-llc.github.io/office-pdf-local-fidelity-benchmark/',
        ],
  };
}
