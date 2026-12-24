import zlib from 'node:zlib';

const INFO_KEYS = ['Author', 'Creator', 'Producer', 'Title', 'Subject', 'Keywords', 'CreationDate', 'ModDate'];
const MAX_PDF_BYTES = 5 * 1024 * 1024; // 5 MiB safety cap
const MAX_FLATE_STREAMS = 64;
const MAX_INFLATED_PER_STREAM = 2 * 1024 * 1024; // 2 MiB per-stream zip-bomb guard
const MAX_TOTAL_INFLATED = 8 * 1024 * 1024; // 8 MiB aggregate cap

/**
 * Locate the first unquoted PDF `%` comment delimiter on a single line range
 * `[lineStart, endInclusive]`, ignoring `%` inside parenthesized string literals.
 * @param {string} latin1
 * @param {number} lineStart
 * @param {number} endInclusive
 */
function findUnquotedPercent(latin1, lineStart, endInclusive) {
  let parenDepth = 0;
  for (let i = lineStart; i <= endInclusive; i += 1) {
    const c = latin1[i];
    if (parenDepth > 0) {
      if (c === '\\') {
        i += 1;
      } else if (c === '(') {
        parenDepth += 1;
      } else if (c === ')') {
        parenDepth -= 1;
      }
    } else if (c === '(') {
      parenDepth = 1;
    } else if (c === '%') {
      return i;
    }
  }
  return -1;
}

/**
 * Extract the full balanced PDF dictionary (`<< ... >>`) immediately preceding
 * a `stream` keyword (skipping arbitrary whitespace and `% ...` PDF comments
 * between `>>` and `stream`). Bounded by `minPos` (the previous `endstream`
 * offset) so total scan work across the entire PDF is strictly O(N).
 * Returns null if no valid balanced dictionary precedes the stream.
 * @param {string} latin1
 * @param {number} streamIdx
 * @param {number} minPos
 */
function extractPrecedingStreamDict(latin1, streamIdx, minPos) {
  let cursor = streamIdx - 1;
  // Skip arbitrary whitespace and PDF `% ...` comments between `>>` and `stream`
  while (cursor >= minPos) {
    const ch = latin1[cursor];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f' || ch === '\0') {
      cursor -= 1;
      continue;
    }
    let lineStart = cursor;
    while (lineStart > minPos && latin1[lineStart - 1] !== '\n' && latin1[lineStart - 1] !== '\r') {
      lineStart -= 1;
    }
    const commentIdx = findUnquotedPercent(latin1, lineStart, cursor);
    if (commentIdx !== -1) {
      cursor = commentIdx - 1;
      continue;
    }
    break;
  }
  if (cursor < minPos + 1 || latin1[cursor] !== '>' || latin1[cursor - 1] !== '>') {
    return null;
  }
  const dictEnd = cursor + 1;
  let depth = 1;
  cursor -= 2;
  while (cursor >= minPos + 1 && depth > 0) {
    if (latin1[cursor] === '>' && latin1[cursor - 1] === '>') {
      depth += 1;
      cursor -= 2;
    } else if (latin1[cursor] === '<' && latin1[cursor - 1] === '<') {
      depth -= 1;
      if (depth === 0) {
        return latin1.slice(cursor - 1, dictEnd);
      }
      cursor -= 2;
    } else {
      cursor -= 1;
    }
  }
  return null;
}

/**
 * Extract and safely inflate single-stage `/FlateDecode` PDF streams in memory
 * using Node's built-in zlib (zero external dependencies).
 * Bounded O(N) backward scanning parses full balanced `<< ... >>` dictionaries
 * (including intervening `%` comments) and flags multi-filter chains or
 * unclassifiable streams in `uninspectedStreams` rather than skipping silently.
 * @param {Buffer} buf
 * @param {string} latin1
 */
function inspectPdfStreams(buf, latin1) {
  const decodedParts = [];
  let flateDecompressed = 0;
  let uninspectedStreams = 0;
  let totalInflatedBytes = 0;
  let minScanPos = 0;

  const streamRe = /\bstream(?:\r\n|\n)/g;
  let match;
  while ((match = streamRe.exec(latin1)) !== null) {
    // Ignore `stream` occurring inside a PDF `%` comment line
    let lineStart = match.index;
    while (lineStart > minScanPos && latin1[lineStart - 1] !== '\n' && latin1[lineStart - 1] !== '\r') {
      lineStart -= 1;
    }
    if (findUnquotedPercent(latin1, lineStart, match.index - 1) !== -1) {
      continue;
    }

    const dataStart = match.index + match[0].length;
    const endIdx = latin1.indexOf('endstream', dataStart);
    if (endIdx === -1) break;
    const nextMinPos = endIdx + 'endstream'.length;
    streamRe.lastIndex = nextMinPos;

    const dictStr = extractPrecedingStreamDict(latin1, match.index, minScanPos);
    minScanPos = nextMinPos;
    if (dictStr === null) {
      // Cannot classify stream dictionary reliably; flag as uninspected rather than skipping silently
      uninspectedStreams += 1;
      continue;
    }

    const hasFilter = /\/Filter\b/.test(dictStr);
    const flateCount = (dictStr.match(/\/FlateDecode\b/g) || []).length;
    const hasOtherFilter = /\/(ASCII85Decode|ASCIIHexDecode|LZWDecode|RunLengthDecode|CCITTFaxDecode|JBIG2Decode|DCTDecode|JPXDecode|Crypt)\b/.test(dictStr);

    if (!hasFilter) {
      // Uncompressed stream is already visible in latin1
      continue;
    }

    if (flateCount !== 1 || hasOtherFilter || flateDecompressed >= MAX_FLATE_STREAMS || totalInflatedBytes >= MAX_TOTAL_INFLATED) {
      uninspectedStreams += 1;
      continue;
    }

    let dataEnd = endIdx;
    if (dataEnd > dataStart && buf[dataEnd - 1] === 0x0a) dataEnd -= 1;
    if (dataEnd > dataStart && buf[dataEnd - 1] === 0x0d) dataEnd -= 1;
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
