import crypto from 'node:crypto';
import zlib from 'node:zlib';
import {
  buildPdfFontContext,
  decodePdfBytesWithFont,
  decodePdfNameToken,
  indexPdfObjects,
  isPdfBinaryAssetStreamDict,
  isSafeToSkipBinaryStream,
  parsePdfDictEntries,
} from './pdf-cmap.mjs';

const INFO_KEYS = ['Author', 'Creator', 'Producer', 'Title', 'Subject', 'Keywords', 'CreationDate', 'ModDate'];
const MAX_PDF_BYTES = 5 * 1024 * 1024; // 5 MiB safety cap
const MAX_FLATE_STREAMS = 512;
const MAX_INFLATED_PER_STREAM = 2 * 1024 * 1024; // 2 MiB per-stream zip-bomb guard
const MAX_TOTAL_INFLATED = 16 * 1024 * 1024; // 16 MiB aggregate cap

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
 * ISO 32000-1 §7.3.5: Decode `#XX` hex escapes inside PDF `/Name` tokens while leaving
 * `(...)` literal strings, valid `<...>` hex strings, and `% ...` comments untouched.
 */
function normalizePdfDictNames(text) {
  if (!text || !text.includes('#')) return text;
  const out = [];
  const n = text.length;
  let i = 0;
  let hitUnclosedParen = false;
  while (i < n) {
    const ch = text[i];
    if (ch === '%') {
      const start = i;
      i += 1;
      while (i < n && text[i] !== '\n' && text[i] !== '\r') i += 1;
      out.push(text.slice(start, i));
      continue;
    }
    if (ch === '(' && !hitUnclosedParen) {
      const start = i;
      let j = i + 1;
      let depth = 1;
      while (j < n && depth > 0) {
        if (text[j] === '\\' && j + 1 < n) {
          j += 2;
          continue;
        }
        if (text[j] === '(') depth += 1;
        else if (text[j] === ')') depth -= 1;
        j += 1;
      }
      if (depth === 0) {
        out.push(text.slice(start, j));
        i = j;
        continue;
      }
      hitUnclosedParen = true;
    }
    if (ch === '<' && !(i + 1 < n && text[i + 1] === '<')) {
      const start = i;
      const next = skipHexStringIfValid(text, i, n);
      out.push(text.slice(start, next));
      i = next;
      continue;
    }
    if (ch === '/') {
      const start = i;
      i += 1;
      while (i < n && !isPdfDelimiter(text[i])) i += 1;
      const rawName = text.slice(start, i);
      if (rawName.includes('#')) {
        out.push(
          rawName.replace(/#([0-9A-Fa-f]{2})/g, (_, hh) => {
            const code = parseInt(hh, 16);
            if (code >= 0x21 && code <= 0x7e) {
              const decoded = String.fromCharCode(code);
              if (!isPdfDelimiter(decoded) && decoded !== '#') return decoded;
            }
            return `#${hh}`;
          })
        );
      } else {
        out.push(rawName);
      }
      continue;
    }
    out.push(ch);
    i += 1;
  }
  return out.join('');
}

function stripPdfDictLiteralsForKeys(text) {
  const out = [];
  const n = text.length;
  let i = 0;
  while (i < n) {
    const ch = text[i];
    if (ch === '%') {
      i += 1;
      while (i < n && text[i] !== '\n' && text[i] !== '\r') i += 1;
      out.push(' ');
      continue;
    }
    if (ch === '(') {
      let depth = 1;
      i += 1;
      while (i < n && depth > 0) {
        if (text[i] === '\\' && i + 1 < n) {
          i += 2;
          continue;
        }
        if (text[i] === '(') depth += 1;
        else if (text[i] === ')') depth -= 1;
        i += 1;
      }
      out.push(' ');
      continue;
    }
    if (ch === '<') {
      if (i + 1 < n && text[i + 1] === '<') {
        out.push('<<');
        i += 2;
        continue;
      }
      const next = skipHexStringIfValid(text, i, n);
      if (next > i + 1) {
        out.push(' ');
        i = next;
        continue;
      }
      out.push('<');
      i += 1;
      continue;
    }
    out.push(ch);
    i += 1;
  }
  return out.join('');
}

function classifyStreamFilter(normDict) {
  const keyOnly = stripPdfDictLiteralsForKeys(normDict);
  const fm = /\/Filter(?=[ \t\r\n\f\0[/(<]|$)/.exec(keyOnly);
  if (!fm) return { hasFilter: false, isSingleFlate: false };
  let p = fm.index + fm[0].length;
  const n = keyOnly.length;
  while (p < n && isPdfWhitespace(keyOnly[p])) p += 1;
  if (p >= n) return { hasFilter: true, isSingleFlate: false };
  if (keyOnly[p] === '/') {
    let e = p + 1;
    while (e < n && !isPdfDelimiter(keyOnly[e])) e += 1;
    const fname = keyOnly.slice(p + 1, e);
    return { hasFilter: true, isSingleFlate: fname === 'FlateDecode' || fname === 'Fl' };
  }
  if (keyOnly[p] === '[') {
    const close = keyOnly.indexOf(']', p + 1);
    if (close === -1) return { hasFilter: true, isSingleFlate: false };
    const body = keyOnly.slice(p + 1, close).trim();
    const names = [];
    let q = 0;
    while (q < body.length) {
      while (q < body.length && isPdfWhitespace(body[q])) q += 1;
      if (q >= body.length) break;
      if (body[q] !== '/') return { hasFilter: true, isSingleFlate: false };
      let e = q + 1;
      while (e < body.length && !isPdfDelimiter(body[e])) e += 1;
      names.push(body.slice(q + 1, e));
      q = e;
    }
    return {
      hasFilter: true,
      isSingleFlate: names.length === 1 && (names[0] === 'FlateDecode' || names[0] === 'Fl'),
    };
  }
  return { hasFilter: true, isSingleFlate: false };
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
  const decodedEntries = [];
  const uncompressedParts = [];
  const orderedStreams = [];
  const streamEntries = [];
  const streamByObj = new Map();
  const streamMeta = [];
  const filteredRanges = [];
  const allStreamRanges = [];
  let flateDecompressed = 0;
  let uninspectedStreams = 0;
  let nonStreamUninspected = 0;
  let totalInflatedBytes = 0;
  let malformedParenResyncs = 0;

  const n = latin1.length;
  let i = 0;
  let dictDepth = 0;
  let currentDictStart = -1;
  let lastDictStr = null;
  let currentObjKey = null;
  let tokPrev2 = '';
  let tokPrev1 = '';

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

    // 3. Multiline literal string `(...)` with `\` escapes, nested parens & fail-safe unclosed recovery
    if (ch === '(') {
      const openPos = i;
      const scanLimit = Math.min(n, openPos + 65536);
      let depth = 1;
      i += 1;
      while (i < scanLimit && depth > 0) {
        const sc = latin1[i];
        if (sc === '\\') {
          i += 2;
          continue;
        }
        if (sc === '(') depth += 1;
        else if (sc === ')') depth -= 1;
        i += 1;
      }
      if (depth > 0) {
        uninspectedStreams += 1;
        nonStreamUninspected += 1;
        if (malformedParenResyncs < 8) {
          malformedParenResyncs += 1;
          i = openPos + 1;
        } else {
          i = scanLimit;
        }
      }
      if (dictDepth === 0) {
        lastDictStr = null;
        tokPrev2 = '';
        tokPrev1 = '';
      }
      continue;
    }

    // 4. Dictionary delimiters `<<` and `>>`
    if (ch === '<' && i + 1 < n && latin1[i + 1] === '<') {
      if (dictDepth === 0) {
        currentDictStart = i;
        lastDictStr = null;
        tokPrev2 = '';
        tokPrev1 = '';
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

    // 5. Hex string `<...>` (not `<<`) — non-hex unclosed `<` never blinds downstream streams
    if (ch === '<') {
      i = skipHexStringIfValid(latin1, i, n);
      if (dictDepth === 0) {
        lastDictStr = null;
        tokPrev2 = '';
        tokPrev1 = '';
      }
      continue;
    }

    // 6. Top-level `stream` keyword followed by optional horizontal spaces/tabs + EOL (`\r\n`, `\n`, or `\r`)
    if (
      dictDepth === 0 &&
      latin1.startsWith('stream', i) &&
      (i === 0 || isPdfDelimiter(latin1[i - 1]))
    ) {
      let afterKw = i + 6;
      const trailCap = Math.min(n, afterKw + 64);
      while (afterKw < trailCap && (latin1[afterKw] === ' ' || latin1[afterKw] === '\t')) {
        afterKw += 1;
      }
      let dataStart = -1;
      if (afterKw + 1 < n && latin1[afterKw] === '\r' && latin1[afterKw + 1] === '\n') {
        dataStart = afterKw + 2;
      } else if (afterKw < n && (latin1[afterKw] === '\n' || latin1[afterKw] === '\r')) {
        dataStart = afterKw + 1;
      }
      if (dataStart !== -1) {
        const dictStr = lastDictStr;
        lastDictStr = null;
        tokPrev2 = '';
        tokPrev1 = '';

        // Respect direct integer `/Length N` (ignoring indirect `N 0 R` refs) using a
        // bounded O(1) ISO 32000-1 whitespace probe so embedded `endstream` bytes don't
        // desync streams AND an overshooting `/Length` can never cause O(N^2) rescanning.
        let endIdx = -1;
        let declaredLen = -1;
        const normDict = dictStr ? normalizePdfDictNames(dictStr) : null;
        if (normDict) {
          const lenMatch = normDict.match(/\/Length[ \t\r\n]{1,16}(\d{1,12})\b(?![ \t\r\n]{1,16}\d{1,12}[ \t\r\n]{1,16}R)/);
          if (lenMatch) {
            const parsed = Number(lenMatch[1]);
            if (Number.isSafeInteger(parsed) && parsed >= 0 && dataStart + parsed <= n) {
              let ws = dataStart + parsed;
              const wsCap = Math.min(n, ws + 32);
              while (ws < wsCap && isPdfWhitespace(latin1[ws])) ws += 1;
              if (latin1.startsWith('endstream', ws)) {
                declaredLen = parsed;
                endIdx = ws;
              }
            }
          }
        }
        if (endIdx === -1) {
          endIdx = latin1.indexOf('endstream', dataStart);
        }
        if (endIdx === -1) {
          if (normDict === null || classifyStreamFilter(normDict).hasFilter) {
            uninspectedStreams += 1;
            if (normDict === null) {
              nonStreamUninspected += 1;
            } else {
              streamMeta.push({ objKey: currentObjKey, dict: normDict, uninspected: true });
            }
          }
          break;
        }
        i = endIdx + 'endstream'.length;
        allStreamRanges.push([dataStart, endIdx]);

        if (normDict === null) {
          uninspectedStreams += 1;
          nonStreamUninspected += 1;
          if (endIdx > dataStart) {
            const rawStreamStr = latin1.slice(dataStart, endIdx);
            uncompressedParts.push(rawStreamStr);
            orderedStreams.push(rawStreamStr);
            const entry = {
              objKey: currentObjKey,
              dict: '',
              content: rawStreamStr,
              isFiltered: false,
              isBinaryAsset: false,
            };
            streamEntries.push(entry);
            if (currentObjKey) streamByObj.set(currentObjKey, entry);
          }
          continue;
        }

        const isBinaryAsset = isPdfBinaryAssetStreamDict(normDict);
        const metaRec = { objKey: currentObjKey, dict: normDict, uninspected: false };
        streamMeta.push(metaRec);
        const filterInfo = classifyStreamFilter(normDict);
        if (!filterInfo.hasFilter) {
          if (endIdx > dataStart) {
            const rawStreamStr = latin1.slice(dataStart, endIdx);
            uncompressedParts.push(rawStreamStr);
            orderedStreams.push(rawStreamStr);
            const entry = {
              objKey: currentObjKey,
              dict: normDict,
              content: rawStreamStr,
              isFiltered: false,
              isBinaryAsset,
            };
            streamEntries.push(entry);
            if (currentObjKey) streamByObj.set(currentObjKey, entry);
          }
          continue;
        }
        filteredRanges.push([dataStart, endIdx]);

        if (!filterInfo.isSingleFlate || flateDecompressed >= MAX_FLATE_STREAMS || totalInflatedBytes >= MAX_TOTAL_INFLATED) {
          uninspectedStreams += 1;
          metaRec.uninspected = true;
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
            metaRec.uninspected = true;
          }
        }
        if (inflated) {
          flateDecompressed += 1;
          totalInflatedBytes += inflated.length;
          const decStr = inflated.toString('latin1');
          decodedParts.push(decStr);
          orderedStreams.push(decStr);
          const entry = {
            objKey: currentObjKey,
            dict: normDict,
            content: decStr,
            isFiltered: true,
            isBinaryAsset,
          };
          decodedEntries.push(entry);
          streamEntries.push(entry);
          if (currentObjKey) streamByObj.set(currentObjKey, entry);
        }
        continue;
      }
    }

    // 7. Track top-level `N G obj` / `endobj` boundaries; any other top-level token invalidates lastDictStr
    if (dictDepth === 0) {
      lastDictStr = null;
      if (!isPdfDelimiter(ch)) {
        const tStart = i;
        while (i < n && !isPdfDelimiter(latin1[i])) i += 1;
        const tok = latin1.slice(tStart, i);
        if (tok === 'obj' && /^\d+$/.test(tokPrev2) && /^\d+$/.test(tokPrev1)) {
          currentObjKey = `${tokPrev2} ${tokPrev1}`;
          tokPrev2 = '';
          tokPrev1 = '';
        } else if (tok === 'endobj') {
          currentObjKey = null;
          tokPrev2 = '';
          tokPrev1 = '';
        } else {
          tokPrev2 = tokPrev1;
          tokPrev1 = tok;
        }
        continue;
      }
      tokPrev2 = '';
      tokPrev1 = '';
    }
    i += 1;
  }

  const stripRanges = (ranges) => {
    if (ranges.length === 0) return latin1;
    const chunks = [];
    let pos = 0;
    for (const [rs, re] of ranges) {
      if (rs > pos) chunks.push(latin1.slice(pos, rs));
      chunks.push('\n');
      pos = re;
    }
    if (pos < latin1.length) chunks.push(latin1.slice(pos));
    return chunks.join('');
  };

  const strippedLatin1 = stripRanges(filteredRanges);
  const nonStreamLatin1 = stripRanges(allStreamRanges);

  return {
    decodedParts,
    decodedEntries,
    uncompressedParts,
    orderedStreams,
    streamEntries,
    streamByObj,
    streamMeta,
    strippedLatin1,
    nonStreamLatin1,
    flateDecompressed,
    uninspectedStreams,
    nonStreamUninspected,
  };
}

export function ensureValidCache(cache, buf) {
  if (!cache || typeof cache !== 'object' || !Buffer.isBuffer(buf)) return null;
  const etag = crypto.createHash('sha256').update(buf).digest('hex');
  if (cache._etag && cache._etag !== etag) {
    for (const k of Object.keys(cache)) {
      delete cache[k];
    }
  }
  cache._etag = etag;
  cache.etag = etag;
  return cache;
}

function getPdfStreamsAndFonts(buf, cache = null) {
  const validCache = ensureValidCache(cache, buf);
  if (validCache && validCache.pdfParsed) return validCache.pdfParsed;
  const latin1 = buf.toString('latin1');
  const streams = inspectPdfStreams(buf, latin1);
  const fontCtx = buildPdfFontContext(streams.nonStreamLatin1, streams.streamEntries, streams.streamByObj);
  const parsed = { latin1, streams, fontCtx };
  if (validCache) validCache.pdfParsed = parsed;
  return parsed;
}

const MAX_SPANS_TOTAL = 25000;
const MAX_RECTS_TOTAL = 10000;
const MAX_GRID_INSERTIONS = 100000;
const MAX_LARGE_RECTS = 256;
const MAX_OVERLAP_CHECKS = 200000;
const UTF16BE_DECODER = new TextDecoder('utf-16be', { fatal: false });
const UTF16LE_DECODER = new TextDecoder('utf-16le', { fatal: false });
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });
const NUM_TOKEN_RE = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/;
const DARK_RESET_CS = new Set(['/DeviceGray', '/DeviceRGB', '/DeviceCMYK', '/CalGray', '/CalRGB', '/G', '/RGB', '/CMYK']);

function isHexChar(ch) {
  return (
    (ch >= '0' && ch <= '9') ||
    (ch >= 'a' && ch <= 'f') ||
    (ch >= 'A' && ch <= 'F')
  );
}

function decodePdfByteBuffer(bytes, trimResult = true, stripTabsNewlines = false) {
  if (!bytes || bytes.length === 0) return '';
  const ctrlRe = stripTabsNewlines ? /[\x00-\x1f\x7f]/g : /[\x00-\x08\x0b-\x1f\x7f]/g;
  let decoded = '';
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    const evenEnd = bytes.length - (bytes.length % 2);
    decoded = UTF16BE_DECODER.decode(bytes.subarray(2, evenEnd)).replace(ctrlRe, '');
  } else if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
    const evenEnd = bytes.length - (bytes.length % 2);
    decoded = UTF16LE_DECODER.decode(bytes.subarray(2, evenEnd)).replace(ctrlRe, '');
  } else {
    let hasHigh = false;
    for (let i = 0; i < bytes.length; i += 1) {
      if (bytes[i] >= 0x80) {
        hasHigh = true;
        break;
      }
    }
    if (hasHigh) {
      try {
        const start =
          bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf ? 3 : 0;
        decoded = UTF8_FATAL_DECODER.decode(bytes.subarray(start)).replace(ctrlRe, '');
      } catch {
        let ascii = '';
        for (let i = 0; i < bytes.length; i += 1) {
          const b = bytes[i];
          if ((b >= 0x20 && b <= 0x7e) || (!stripTabsNewlines && (b === 0x0a || b === 0x09))) {
            ascii += String.fromCharCode(b);
          }
        }
        decoded = ascii;
      }
    } else {
      let ascii = '';
      for (let i = 0; i < bytes.length; i += 1) {
        const b = bytes[i];
        if ((b >= 0x20 && b <= 0x7e) || (!stripTabsNewlines && (b === 0x0a || b === 0x09))) {
          ascii += String.fromCharCode(b);
        }
      }
      decoded = ascii;
    }
  }
  return trimResult ? decoded.trim() : decoded;
}

function decodeHexStringToken(rawHex, trimResult = true, activeFont = null) {
  let clean = '';
  for (let i = 0; i < rawHex.length; i += 1) {
    if (isHexChar(rawHex[i])) clean += rawHex[i];
  }
  if (!clean) return '';
  if (clean.length <= 32768) {
    const padded = clean.length % 2 === 1 ? clean + '0' : clean;
    const bytes = Buffer.from(padded, 'hex');
    if (activeFont) {
      const fontDec = decodePdfBytesWithFont(bytes, activeFont, trimResult);
      if (fontDec !== null) return fontDec;
    }
    if (bytes.length >= 2 && ((bytes[0] === 0xfe && bytes[1] === 0xff) || (bytes[0] === 0xff && bytes[1] === 0xfe))) {
      const dec = decodePdfByteBuffer(bytes, trimResult, false);
      if (dec) return dec;
    }
    if (bytes.length >= 4 && bytes.length % 2 === 0) {
      let hasTagSurrogate = false;
      for (let i = 0; i + 3 < bytes.length; i += 2) {
        if (bytes[i] === 0xdb && bytes[i + 1] === 0x40 && bytes[i + 2] === 0xdc && bytes[i + 3] <= 0x7f) {
          hasTagSurrogate = true;
          break;
        }
      }
      if (hasTagSurrogate) {
        const dec = UTF16BE_DECODER.decode(bytes).replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '');
        const out = trimResult ? dec.trim() : dec;
        if (out) return out;
      }
    }
    let allPrintable = bytes.length > 0;
    for (let i = 0; i < bytes.length; i += 1) {
      const b = bytes[i];
      if (b < 0x20 || b > 0x7e) {
        allPrintable = false;
        break;
      }
    }
    if (allPrintable) {
      const ascii = bytes.toString('ascii');
      return trimResult ? ascii.trim() : ascii;
    }
    let hasUtf8Tag = false;
    for (let i = 0; i + 3 < bytes.length; i += 1) {
      if (
        bytes[i] === 0xf3 &&
        bytes[i + 1] === 0xa0 &&
        (bytes[i + 2] === 0x80 || bytes[i + 2] === 0x81) &&
        bytes[i + 3] >= 0x80 &&
        bytes[i + 3] <= 0xbf
      ) {
        hasUtf8Tag = true;
        break;
      }
    }
    if (hasUtf8Tag || (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf)) {
      const dec = decodePdfByteBuffer(bytes, trimResult, false);
      if (dec) return dec;
    }
  }
  return '<hex>';
}

function scanPdfLiteralString(str, startIdx, endIdx, captureText, trimResult = true, activeFont = null) {
  let i = startIdx + 1; // skip '('
  let depth = 1;
  const bytes = captureText ? [] : null;
  while (i < endIdx && depth > 0) {
    const ch = str[i];
    if (ch === '\\' && i + 1 < endIdx) {
      const nxt = str[i + 1];
      if (nxt === '\r') {
        i += i + 2 < endIdx && str[i + 2] === '\n' ? 3 : 2;
        continue;
      }
      if (nxt === '\n') {
        i += 2;
        continue;
      }
      if (nxt >= '0' && nxt <= '7') {
        let oct = nxt;
        let step = 2;
        if (i + 2 < endIdx && str[i + 2] >= '0' && str[i + 2] <= '7') {
          oct += str[i + 2];
          step = 3;
          if (i + 3 < endIdx && str[i + 3] >= '0' && str[i + 3] <= '7') {
            oct += str[i + 3];
            step = 4;
          }
        }
        if (bytes && bytes.length < 8192) bytes.push(parseInt(oct, 8) & 0xff);
        i += step;
        continue;
      }
      if (bytes && bytes.length < 8192) {
        if (nxt === 'n') bytes.push(0x0a);
        else if (nxt === 'r') bytes.push(0x0d);
        else if (nxt === 't') bytes.push(0x09);
        else if (nxt === 'b') bytes.push(0x08);
        else if (nxt === 'f') bytes.push(0x0c);
        else bytes.push(nxt.charCodeAt(0) & 0xff);
      }
      i += 2;
      continue;
    }
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) {
        i += 1;
        break;
      }
    }
    if (bytes && bytes.length < 8192) bytes.push(ch.charCodeAt(0) & 0xff);
    i += 1;
  }
  let cleaned = '';
  if (bytes && bytes.length > 0) {
    const rawBuf = Buffer.from(bytes);
    const fontDec = activeFont ? decodePdfBytesWithFont(rawBuf, activeFont, trimResult) : null;
    cleaned = fontDec !== null ? fontDec : decodePdfByteBuffer(rawBuf, trimResult, false);
  }
  return { text: cleaned, next: i, closed: depth === 0 };
}

function applyCtm(ctm, x, y) {
  return [ctm[0] * x + ctm[2] * y + ctm[4], ctm[1] * x + ctm[3] * y + ctm[5]];
}

function concatCtm(m, c) {
  const next = [
    m[0] * c[0] + m[1] * c[2],
    m[0] * c[1] + m[1] * c[3],
    m[2] * c[0] + m[3] * c[2],
    m[2] * c[1] + m[3] * c[3],
    m[4] * c[0] + m[5] * c[2] + c[4],
    m[4] * c[1] + m[5] * c[3] + c[5],
  ];
  return next.every(Number.isFinite) ? next : c;
}

function getTrailingNums(opStack, count) {
  if (opStack.length < count) return null;
  const out = [];
  const start = opStack.length - count;
  for (let k = start; k < opStack.length; k += 1) {
    if (opStack[k].type !== 'num') return null;
    out.push(opStack[k].val);
  }
  return out;
}

function getAllTrailingNums(opStack) {
  const out = [];
  for (let k = opStack.length - 1; k >= 0; k -= 1) {
    if (opStack[k].type !== 'num') break;
    out.push(opStack[k].val);
  }
  out.reverse();
  return out;
}

/**
 * Unified single-pass O(N) lexical PDF content-stream scanner.
 * Tracks graphics state (`q`/`Q`, `cm`, default black DeviceGray fill + `g`/`rg`/`k`/`sc`/`scn`/`cs`),
 * lexical `BT`/`ET` text state with full 6-element `Tm`/`Tlm`/`Td`/`TD`/`TL`/`T*` projected through CTM,
 * and O(1)-memory unlimited-vertex path bounding boxes (`re`, `m`/`l`/`c`/`v`/`y`/`h`) in shared page space.
 */
const LIGHT_GRAY_CS = new Set(['/DeviceGray', '/CalGray', '/G']);
const LIGHT_RGB_CS = new Set(['/DeviceRGB', '/CalRGB', '/RGB']);
const LIGHT_CMYK_CS = new Set(['/DeviceCMYK', '/CMYK']);

function resolvePdfIndirectValue(val, objMap, depth = 0, seen = null) {
  if (!val || depth > 8) return null;
  const trimmed = String(val).trim();
  const rm = /^(\d+)\s+(\d+)\s+R$/.exec(trimmed);
  if (!rm) return trimmed;
  const key = `${rm[1]} ${rm[2]}`;
  const visited = seen || new Set();
  if (visited.has(key)) return null;
  visited.add(key);
  const body = objMap.get(key);
  if (!body) return null;
  return resolvePdfIndirectValue(body, objMap, depth + 1, visited);
}

function resolveDictNameValue(rawVal, objMap) {
  const resolved = resolvePdfIndirectValue(rawVal, objMap);
  if (!resolved || !resolved.startsWith('/')) return '';
  let e = 1;
  while (e < resolved.length && !isPdfDelimiter(resolved[e])) e += 1;
  return '/' + decodePdfNameToken(resolved.slice(1, e));
}

function extractIndirectRefsList(text) {
  const out = [];
  if (!text) return out;
  const re = /(\d+)\s+(\d+)\s+R\b/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    out.push(`${m[1]} ${m[2]}`);
    if (out.length >= 256) break;
  }
  return out;
}

function detectUnsafeExtGState(corpora) {
  for (let ci = 0; ci < corpora.length; ci += 1) {
    const raw = corpora[ci];
    if (!raw || (!raw.includes('/ca') && !raw.includes('/BM') && !raw.includes('/SMask') && !raw.includes('#'))) {
      continue;
    }
    const keyOnly = stripPdfDictLiteralsForKeys(normalizePdfDictNames(raw));
    // Check /ca (non-stroking fill opacity): fail-safe if not a direct number >= 0.5
    const caRe = /\/ca(?=[ \t\r\n\f\0()<>[\]{}/%]|$)/g;
    let m;
    while ((m = caRe.exec(keyOnly)) !== null) {
      let p = m.index + 3;
      while (p < keyOnly.length && isPdfWhitespace(keyOnly[p])) p += 1;
      const start = p;
      while (p < keyOnly.length && !isPdfDelimiter(keyOnly[p])) p += 1;
      const tok = keyOnly.slice(start, p);
      // Indirect ref `/ca 7 0 R` has two trailing tokens `0 R` — check next non-ws token too
      let q = p;
      while (q < keyOnly.length && isPdfWhitespace(keyOnly[q])) q += 1;
      let isRef = false;
      if (q < keyOnly.length && keyOnly[q] >= '0' && keyOnly[q] <= '9') {
        let q2 = q;
        while (q2 < keyOnly.length && keyOnly[q2] >= '0' && keyOnly[q2] <= '9') q2 += 1;
        while (q2 < keyOnly.length && isPdfWhitespace(keyOnly[q2])) q2 += 1;
        if (q2 < keyOnly.length && keyOnly[q2] === 'R' && (q2 + 1 >= keyOnly.length || isPdfDelimiter(keyOnly[q2 + 1]))) {
          isRef = true;
        }
      }
      if (isRef || !NUM_TOKEN_RE.test(tok)) return true;
      const v = Number(tok);
      if (!Number.isFinite(v) || v < 0.5) return true;
    }
    // Check /BM (blend mode): only /Normal and /Compatible preserve white-over-black visibility
    const bmRe = /\/BM(?=[ \t\r\n\f\0()<>[\]{}/%]|$)/g;
    while ((m = bmRe.exec(keyOnly)) !== null) {
      let p = m.index + 3;
      while (p < keyOnly.length && isPdfWhitespace(keyOnly[p])) p += 1;
      if (p >= keyOnly.length || keyOnly[p] !== '/') return true;
      const start = p;
      p += 1;
      while (p < keyOnly.length && !isPdfDelimiter(keyOnly[p])) p += 1;
      const bmName = keyOnly.slice(start, p);
      if (bmName !== '/Normal' && bmName !== '/Compatible') return true;
    }
    // Check /SMask (soft mask): anything other than /None can hide text alpha
    const smRe = /\/SMask(?=[ \t\r\n\f\0()<>[\]{}/%]|$)/g;
    while ((m = smRe.exec(keyOnly)) !== null) {
      let p = m.index + 6;
      while (p < keyOnly.length && isPdfWhitespace(keyOnly[p])) p += 1;
      if (p >= keyOnly.length || keyOnly[p] !== '/') return true;
      const start = p;
      p += 1;
      while (p < keyOnly.length && !isPdfDelimiter(keyOnly[p])) p += 1;
      if (keyOnly.slice(start, p) !== '/None') return true;
    }
  }
  return false;
}

function parseSingleIndirectRef(val) {
  if (!val) return null;
  const m = /^(\d+)\s+(\d+)\s+R$/.exec(String(val).trim());
  return m ? `${m[1]} ${m[2]}` : null;
}

function parseExtGStateSpec(rawVal, objMap) {
  const resolved = resolvePdfIndirectValue(rawVal, objMap);
  if (!resolved || !resolved.includes('<<')) {
    return { caSafe: false, bmSafe: false, smaskSafe: false };
  }
  const d = parsePdfDictEntries(resolved);
  let caSafe = null;
  let bmSafe = null;
  let smaskSafe = null;
  if (d.has('ca')) {
    const caVal = resolvePdfIndirectValue(d.get('ca'), objMap);
    if (!caVal || !NUM_TOKEN_RE.test(caVal)) {
      caSafe = false;
    } else {
      const num = Number(caVal);
      caSafe = Number.isFinite(num) && num >= 0.5;
    }
  }
  if (d.has('BM')) {
    const bmName = resolveDictNameValue(d.get('BM'), objMap);
    bmSafe = bmName === '/Normal' || bmName === '/Compatible';
  }
  if (d.has('SMask')) {
    const smName = resolveDictNameValue(d.get('SMask'), objMap);
    smaskSafe = smName === '/None';
  }
  return { caSafe, bmSafe, smaskSafe };
}

function mergeExtGStateSpec(a, b) {
  const mergeProp = (x, y) => {
    if (x === false || y === false) return false;
    if (x === null && y === null) return null;
    if (x === null) return y;
    if (y === null) return x;
    return x && y;
  };
  return {
    caSafe: mergeProp(a.caSafe, b.caSafe),
    bmSafe: mergeProp(a.bmSafe, b.bmSafe),
    smaskSafe: mergeProp(a.smaskSafe, b.smaskSafe),
  };
}

function extractExtGStateFromResources(resVal, objMap) {
  const map = new Map();
  const resBody = resolvePdfIndirectValue(resVal, objMap);
  if (!resBody || !resBody.includes('<<')) return map;
  const resDict = parsePdfDictEntries(resBody);
  const extVal = resDict.get('ExtGState');
  if (!extVal) return map;
  const extBody = resolvePdfIndirectValue(extVal, objMap);
  if (!extBody || !extBody.includes('<<')) return map;
  const extDict = parsePdfDictEntries(extBody);
  for (const [k, v] of extDict.entries()) {
    const normName = '/' + decodePdfNameToken(k);
    map.set(normName, parseExtGStateSpec(v, objMap));
  }
  return map;
}

function resolvePageExtGStateMap(pageDict, objMap) {
  const merged = new Map();
  const chain = [];
  let curDict = pageDict;
  const seenParents = new Set();
  for (let depth = 0; depth < 16 && curDict; depth += 1) {
    chain.push(curDict);
    const parentVal = curDict.get('Parent');
    if (!parentVal) break;
    const pRef = parseSingleIndirectRef(parentVal);
    if (!pRef || seenParents.has(pRef)) break;
    seenParents.add(pRef);
    const pBody = objMap.get(pRef);
    if (!pBody || !pBody.includes('<<')) break;
    curDict = parsePdfDictEntries(pBody);
  }
  for (let k = chain.length - 1; k >= 0; k -= 1) {
    const resVal = chain[k].get('Resources');
    if (resVal) {
      const m = extractExtGStateFromResources(resVal, objMap);
      for (const [gk, gv] of m.entries()) merged.set(gk, gv);
    }
  }
  return merged;
}

function extractContentSpansAndDarkRects(streamContent, state, fontTable = null, streamId = 0, scanOpts = null) {
  const spans = [];
  const rects = [];
  const rawParts = [];
  const allowBannerExemption = !scanOpts || scanOpts.allowBannerExemption !== false;
  const pdfHasUnsafeExtGState = Boolean(scanOpts && scanOpts.pdfHasUnsafeExtGState);
  const extGStateMap = scanOpts && scanOpts.extGStateMap ? scanOpts.extGStateMap : null;
  const pageId = scanOpts && scanOpts.pageId ? scanOpts.pageId : null;
  const n = streamContent.length;
  let i = 0;
  let dictDepth = 0;
  let darkFill = true; // ISO 32000-1 §8.4.1 Table 52 default non-stroking color is DeviceGray 0.0 (black)
  let lightFill = false;
  let fillCs = '/DeviceGray';
  let caSafe = true;
  let bmSafe = true;
  let smaskSafe = true;
  let textRenderMode = 0; // ISO 32000-1 §9.3.6 Table 106 default 0 (fill text)
  let textHorizScale = 100; // ISO 32000-1 §9.3.3 Tz default 100%
  let fontSize = 12;
  let paintOrder = 0;
  let segId = 0;
  let ctm = [1, 0, 0, 1, 0, 0];
  let activeFont = null;
  const gsStack = [];
  let inText = false;
  let canCoalesce = false;
  let tm = [1, 0, 0, 1, 0, 0];
  let tlm = [1, 0, 0, 1, 0, 0];
  let tl = 0;
  const opStack = [];
  let pendingPaths = [];
  let currentBbox = null;

  const pushOp = (item) => {
    if (opStack.length >= 16) opStack.shift();
    opStack.push(item);
  };

  const resetStreamState = () => {
    segId += 1;
    darkFill = true;
    lightFill = false;
    fillCs = '/DeviceGray';
    caSafe = true;
    bmSafe = true;
    smaskSafe = true;
    textRenderMode = 0;
    textHorizScale = 100;
    fontSize = 12;
    ctm = [1, 0, 0, 1, 0, 0];
    activeFont = null;
    gsStack.length = 0;
    inText = false;
    canCoalesce = false;
    tm = [1, 0, 0, 1, 0, 0];
    tlm = [1, 0, 0, 1, 0, 0];
    tl = 0;
    opStack.length = 0;
    pendingPaths = [];
    currentBbox = null;
  };

  const computeEffectiveFontPt = () => {
    const hz = Math.abs(textHorizScale) / 100;
    if (!Number.isFinite(hz) || hz < 0.1) return 0;
    const a = hz * (tm[0] * ctm[0] + tm[1] * ctm[2]);
    const b = hz * (tm[0] * ctm[1] + tm[1] * ctm[3]);
    const c = tm[2] * ctm[0] + tm[3] * ctm[2];
    const d = tm[2] * ctm[1] + tm[3] * ctm[3];
    const det = Math.abs(a * d - b * c);
    const maxLen = Math.max(Math.hypot(a, b), Math.hypot(c, d));
    const minPerpScale = maxLen > 0 ? det / maxLen : 0;
    const eff = Math.abs(fontSize) * minPerpScale;
    return Number.isFinite(eff) ? eff : 0;
  };

  const pushRawBreak = () => {
    if (rawParts.length > 0 && rawParts.length < 32768) {
      const last = rawParts[rawParts.length - 1];
      if (last && !/\s$/.test(last)) rawParts.push(' ');
    }
  };

  const hasUnicodeTagSurrogate = (s) => /[\udb40][\udc00-\udc7f]/.test(s);

  const emitTextSpan = (text) => {
    if (!text) return;
    if (text !== '<hex>' && rawParts.length < 32768) {
      rawParts.push(text);
    }
    const isTagSpan = hasUnicodeTagSurrogate(text);
    const isVisibleLightText =
      allowBannerExemption &&
      lightFill &&
      caSafe &&
      bmSafe &&
      smaskSafe &&
      textRenderMode === 0 &&
      computeEffectiveFontPt() > 2.0;
    const curStreamKey = `${streamId}:${segId}`;
    if (
      canCoalesce &&
      !isTagSpan &&
      spans.length > 0 &&
      text !== '<hex>' &&
      spans[spans.length - 1].text !== '<hex>' &&
      spans[spans.length - 1].isVisibleLightText === isVisibleLightText &&
      spans[spans.length - 1].streamId === curStreamKey &&
      !hasUnicodeTagSurrogate(spans[spans.length - 1].text)
    ) {
      const prev = spans[spans.length - 1];
      if (prev.text.length + text.length <= 16384) {
        prev.text += text;
        return;
      }
    }
    const [px, py] = applyCtm(ctm, tm[4], tm[5]);
    if (!Number.isFinite(px) || !Number.isFinite(py)) return;
    if (state.totalSpans >= MAX_SPANS_TOTAL) {
      state.hitCap = true;
      return;
    }
    state.totalSpans += 1;
    const order = paintOrder;
    paintOrder += 1;
    spans.push({ text, x: px, y: py, streamId: curStreamKey, order, isVisibleLightText, pageId });
    canCoalesce = !isTagSpan && text !== '<hex>';
  };

  while (i < n) {
    const ch = streamContent[i];
    if (isPdfWhitespace(ch)) {
      i += 1;
      continue;
    }
    if (ch === '%') {
      i += 1;
      while (i < n && streamContent[i] !== '\n' && streamContent[i] !== '\r') i += 1;
      continue;
    }
    if (ch === '(') {
      const res = scanPdfLiteralString(streamContent, i, n, dictDepth === 0 && inText, false, activeFont);
      if (dictDepth === 0) {
        if (inText) pushOp({ type: 'str', text: res.text });
        else opStack.length = 0;
      }
      i = res.next;
      continue;
    }
    if (ch === '<' && i + 1 < n && streamContent[i + 1] === '<') {
      dictDepth += 1;
      opStack.length = 0;
      i += 2;
      continue;
    }
    if (ch === '>' && i + 1 < n && streamContent[i + 1] === '>') {
      if (dictDepth > 0) dictDepth -= 1;
      opStack.length = 0;
      i += 2;
      continue;
    }
    if (ch === '<') {
      const close = streamContent.indexOf('>', i + 1);
      if (close === -1) {
        i = n;
        break;
      }
      if (dictDepth === 0) {
        if (inText) pushOp({ type: 'hex', text: decodeHexStringToken(streamContent.slice(i + 1, close), false, activeFont) });
        else opStack.length = 0;
      }
      i = close + 1;
      continue;
    }
    if (dictDepth > 0) {
      i += 1;
      continue;
    }
    if (ch === '[') {
      i += 1;
      if (inText) {
        let parts = '';
        let sawOpaqueHex = false;
        let arrDepth = 1;
        while (i < n && arrDepth > 0) {
          const ac = streamContent[i];
          if (ac === '(') {
            const res = scanPdfLiteralString(streamContent, i, n, true, false, activeFont);
            if (res.text && parts.length < 16384) parts += res.text;
            i = res.next;
          } else if (
            (ac === '<' && i + 1 < n && streamContent[i + 1] === '<') ||
            (ac === '>' && i + 1 < n && streamContent[i + 1] === '>')
          ) {
            i += 2;
          } else if (ac === '<') {
            const close = streamContent.indexOf('>', i + 1);
            if (close === -1) {
              i = n;
              break;
            }
            const dec = decodeHexStringToken(streamContent.slice(i + 1, close), false, activeFont);
            if (dec === '<hex>') {
              sawOpaqueHex = true;
            } else if (dec && parts.length < 16384) {
              parts += dec;
            }
            i = close + 1;
          } else if (ac === '%') {
            i += 1;
            while (i < n && streamContent[i] !== '\n' && streamContent[i] !== '\r') i += 1;
          } else if (ac === '[') {
            arrDepth += 1;
            i += 1;
          } else if (ac === ']') {
            arrDepth -= 1;
            i += 1;
          } else if (ac === '-' || ac === '+' || (ac >= '0' && ac <= '9') || ac === '.') {
            const ns = i;
            i += 1;
            while (i < n && !isPdfDelimiter(streamContent[i])) i += 1;
            const nTok = streamContent.slice(ns, i);
            if (nTok.length <= 32 && NUM_TOKEN_RE.test(nTok)) {
              const nv = Number(nTok);
              if (Number.isFinite(nv) && nv <= -180 && parts.length > 0 && parts.length < 16384 && !/\s$/.test(parts)) {
                parts += ' ';
              }
            }
          } else {
            i += 1;
          }
        }
        pushOp({ type: 'arr', text: parts || (sawOpaqueHex ? '<hex>' : '') });
      } else {
        let arrDepth = 1;
        while (i < n && arrDepth > 0) {
          const ac = streamContent[i];
          if (ac === '(') {
            i = scanPdfLiteralString(streamContent, i, n, false).next;
          } else if (
            (ac === '<' && i + 1 < n && streamContent[i + 1] === '<') ||
            (ac === '>' && i + 1 < n && streamContent[i + 1] === '>')
          ) {
            i += 2;
          } else if (ac === '<') {
            const close = streamContent.indexOf('>', i + 1);
            i = close === -1 ? n : close + 1;
          } else if (ac === '%') {
            i += 1;
            while (i < n && streamContent[i] !== '\n' && streamContent[i] !== '\r') i += 1;
          } else if (ac === '[') {
            arrDepth += 1;
            i += 1;
          } else if (ac === ']') {
            arrDepth -= 1;
            i += 1;
          } else {
            i += 1;
          }
        }
        opStack.length = 0;
      }
      continue;
    }
    if (ch === '/') {
      const start = i;
      i += 1;
      while (i < n && !isPdfDelimiter(streamContent[i])) i += 1;
      pushOp({ type: 'name', val: streamContent.slice(start, i) });
      continue;
    }
    if (ch === ']' || ch === '{' || ch === '}' || ch === ')' || ch === '>') {
      i += 1;
      opStack.length = 0;
      continue;
    }

    const start = i;
    while (i < n && !isPdfDelimiter(streamContent[i])) i += 1;
    const tok = streamContent.slice(start, i);

    if (tok.length <= 64 && NUM_TOKEN_RE.test(tok)) {
      const v = Number(tok);
      if (Number.isFinite(v)) {
        pushOp({ type: 'num', val: v });
      }
      continue;
    }

    if (tok === 'stream' || tok === 'endstream' || tok === 'endobj') {
      resetStreamState();
    } else if (tok === 'BT') {
      inText = true;
      canCoalesce = false;
      pushRawBreak();
      tm = [1, 0, 0, 1, 0, 0];
      tlm = [1, 0, 0, 1, 0, 0];
      opStack.length = 0;
    } else if (tok === 'ET') {
      inText = false;
      canCoalesce = false;
      opStack.length = 0;
    } else if (inText && tok === 'Tm') {
      const vals = getTrailingNums(opStack, 6);
      if (vals) {
        tm = vals;
        tlm = vals.slice();
        canCoalesce = false;
        pushRawBreak();
      }
      opStack.length = 0;
    } else if (inText && (tok === 'Td' || tok === 'TD')) {
      const vals = getTrailingNums(opStack, 2);
      if (vals) {
        if (tok === 'TD') tl = -vals[1];
        tlm = concatCtm([1, 0, 0, 1, vals[0], vals[1]], tlm);
        tm = tlm.slice();
        canCoalesce = false;
        pushRawBreak();
      }
      opStack.length = 0;
    } else if (tok === 'TL') {
      const vals = getTrailingNums(opStack, 1);
      if (vals) tl = vals[0];
      opStack.length = 0;
    } else if (inText && tok === 'T*') {
      tlm = concatCtm([1, 0, 0, 1, 0, -tl], tlm);
      tm = tlm.slice();
      canCoalesce = false;
      pushRawBreak();
      opStack.length = 0;
    } else if (inText && tok === 'Tj') {
      const top = opStack[opStack.length - 1];
      if (top && (top.type === 'str' || top.type === 'hex') && top.text) {
        emitTextSpan(top.text);
      }
      opStack.length = 0;
    } else if (inText && (tok === "'" || tok === '"')) {
      tlm = concatCtm([1, 0, 0, 1, 0, -tl], tlm);
      tm = tlm.slice();
      canCoalesce = false;
      pushRawBreak();
      const top = opStack[opStack.length - 1];
      if (top && (top.type === 'str' || top.type === 'hex') && top.text) {
        emitTextSpan(top.text);
      }
      opStack.length = 0;
    } else if (inText && tok === 'TJ') {
      const top = opStack[opStack.length - 1];
      if (top && top.type === 'arr' && top.text) {
        emitTextSpan(top.text);
      }
      opStack.length = 0;
    } else if (tok === 'Tf') {
      if (opStack.length >= 1 && opStack[opStack.length - 1].type === 'num') {
        const fs = opStack[opStack.length - 1].val;
        if (Number.isFinite(fs)) fontSize = fs;
      }
      if (fontTable && opStack.length >= 2) {
        const fNameItem = opStack[opStack.length - 2];
        if (fNameItem && fNameItem.type === 'name') {
          const normName = '/' + decodePdfNameToken(fNameItem.val.slice(1));
          activeFont = fontTable.get(normName) || null;
        }
      }
      opStack.length = 0;
    } else if (tok === 'Tr') {
      const vals = getTrailingNums(opStack, 1);
      if (vals && Number.isInteger(vals[0]) && vals[0] >= 0 && vals[0] <= 7) {
        textRenderMode = vals[0];
      }
      opStack.length = 0;
    } else if (tok === 'Tz') {
      const vals = getTrailingNums(opStack, 1);
      if (vals && Number.isFinite(vals[0])) {
        textHorizScale = vals[0];
      }
      opStack.length = 0;
    } else if (tok === 'gs') {
      const top = opStack[opStack.length - 1];
      if (top && top.type === 'name') {
        const gsName = '/' + decodePdfNameToken(top.val.slice(1));
        if (extGStateMap && extGStateMap.has(gsName)) {
          const spec = extGStateMap.get(gsName);
          if (spec.caSafe !== null) caSafe = spec.caSafe;
          if (spec.bmSafe !== null) bmSafe = spec.bmSafe;
          if (spec.smaskSafe !== null) smaskSafe = spec.smaskSafe;
        } else if (pdfHasUnsafeExtGState) {
          caSafe = false;
        }
      } else if (pdfHasUnsafeExtGState) {
        caSafe = false;
      }
      opStack.length = 0;
    } else if (tok === 'q') {
      canCoalesce = false;
      if (gsStack.length < 64) {
        gsStack.push({
          darkFill,
          lightFill,
          fillCs,
          caSafe,
          bmSafe,
          smaskSafe,
          textRenderMode,
          textHorizScale,
          fontSize,
          ctm: ctm.slice(),
          tl,
          activeFont,
        });
      } else {
        state.hitCap = true;
      }
      opStack.length = 0;
    } else if (tok === 'Q') {
      canCoalesce = false;
      if (gsStack.length > 0) {
        const prev = gsStack.pop();
        darkFill = prev.darkFill;
        lightFill = prev.lightFill;
        fillCs = prev.fillCs;
        caSafe = prev.caSafe;
        bmSafe = prev.bmSafe;
        smaskSafe = prev.smaskSafe;
        textRenderMode = prev.textRenderMode;
        textHorizScale = prev.textHorizScale;
        fontSize = prev.fontSize;
        ctm = prev.ctm;
        tl = prev.tl;
        activeFont = prev.activeFont;
      }
      opStack.length = 0;
    } else if (tok === 'cm') {
      canCoalesce = false;
      const vals = getTrailingNums(opStack, 6);
      if (vals) ctm = concatCtm(vals, ctm);
      opStack.length = 0;
    } else if (tok === 'cs') {
      const top = opStack[opStack.length - 1];
      if (top && top.type === 'name') {
        const csNorm = '/' + decodePdfNameToken(top.val.slice(1));
        fillCs = csNorm;
        if (DARK_RESET_CS.has(csNorm)) {
          darkFill = true;
          lightFill = false;
        } else {
          if (csNorm === '/Pattern') darkFill = false;
          lightFill = false;
        }
      }
      opStack.length = 0;
    } else if (tok === 'g') {
      const vals = getTrailingNums(opStack, 1);
      if (vals) {
        fillCs = '/DeviceGray';
        darkFill = vals[0] >= 0 && vals[0] <= 0.15;
        lightFill = vals[0] >= 0.65 && vals[0] <= 1.0;
      }
      opStack.length = 0;
    } else if (tok === 'rg') {
      const vals = getTrailingNums(opStack, 3);
      if (vals) {
        fillCs = '/DeviceRGB';
        const [r, g, b] = vals;
        darkFill = r >= 0 && r <= 0.15 && g >= 0 && g <= 0.15 && b >= 0 && b <= 0.15;
        const inRange = r >= 0 && r <= 1 && g >= 0 && g <= 1 && b >= 0 && b <= 1;
        lightFill = inRange && 0.2126 * r + 0.7152 * g + 0.0722 * b >= 0.55;
      }
      opStack.length = 0;
    } else if (tok === 'k') {
      const vals = getTrailingNums(opStack, 4);
      if (vals) {
        fillCs = '/DeviceCMYK';
        const [c, m, y, k] = vals;
        darkFill = k >= 0.85 || (c >= 0.7 && m >= 0.7 && y >= 0.7);
        const inRange = c >= 0 && c <= 1 && m >= 0 && m <= 1 && y >= 0 && y <= 1 && k >= 0 && k <= 1;
        lightFill = inRange && k <= 0.2 && c <= 0.3 && m <= 0.3 && y <= 0.3;
      }
      opStack.length = 0;
    } else if (tok === 'sc' || tok === 'scn') {
      const top = opStack[opStack.length - 1];
      if (top && top.type === 'name') {
        darkFill = false;
        lightFill = false;
      } else {
        const vals = getAllTrailingNums(opStack);
        if (vals.length === 1) {
          darkFill = vals[0] >= 0 && vals[0] <= 0.15;
          lightFill = LIGHT_GRAY_CS.has(fillCs) && vals[0] >= 0.65 && vals[0] <= 1.0;
        } else if (vals.length === 3) {
          const [r, g, b] = vals;
          darkFill = r >= 0 && r <= 0.15 && g >= 0 && g <= 0.15 && b >= 0 && b <= 0.15;
          const inRange = r >= 0 && r <= 1 && g >= 0 && g <= 1 && b >= 0 && b <= 1;
          lightFill = LIGHT_RGB_CS.has(fillCs) && inRange && 0.2126 * r + 0.7152 * g + 0.0722 * b >= 0.55;
        } else if (vals.length >= 4) {
          const [c, m, y, k] = vals.slice(-4);
          darkFill = k >= 0.85 || (c >= 0.7 && m >= 0.7 && y >= 0.7);
          const inRange = c >= 0 && c <= 1 && m >= 0 && m <= 1 && y >= 0 && y <= 1 && k >= 0 && k <= 1;
          lightFill = LIGHT_CMYK_CS.has(fillCs) && inRange && k <= 0.2 && c <= 0.3 && m <= 0.3 && y <= 0.3;
        } else {
          darkFill = false;
          lightFill = false;
        }
      }
      opStack.length = 0;
    } else if (tok === 're') {
      const vals = getTrailingNums(opStack, 4);
      if (vals) {
        if (pendingPaths.length < 256) {
          const [x, y, w, h] = vals;
          const p0 = applyCtm(ctm, x, y);
          const p1 = applyCtm(ctm, x + w, y);
          const p2 = applyCtm(ctm, x, y + h);
          const p3 = applyCtm(ctm, x + w, y + h);
          const pts = [p0, p1, p2, p3];
          let x1 = Infinity;
          let y1 = Infinity;
          let x2 = -Infinity;
          let y2 = -Infinity;
          let valid = true;
          for (const [px, py] of pts) {
            if (!Number.isFinite(px) || !Number.isFinite(py)) {
              valid = false;
              break;
            }
            if (px < x1) x1 = px;
            if (px > x2) x2 = px;
            if (py < y1) y1 = py;
            if (py > y2) y2 = py;
          }
          const edgeW = Math.hypot(p1[0] - p0[0], p1[1] - p0[1]);
          const edgeH = Math.hypot(p2[0] - p0[0], p2[1] - p0[1]);
          if (valid && edgeW >= 4 && edgeH >= 4) pendingPaths.push({ count: 4, x1, y1, x2, y2 });
        } else {
          state.hitCap = true;
        }
      }
      currentBbox = null;
      opStack.length = 0;
    } else if (tok === 'm') {
      const vals = getTrailingNums(opStack, 2);
      if (vals) {
        if (pendingPaths.length < 256) {
          const [px, py] = applyCtm(ctm, vals[0], vals[1]);
          if (Number.isFinite(px) && Number.isFinite(py)) {
            currentBbox = { count: 1, x1: px, y1: py, x2: px, y2: py, pts: [[px, py]], hasCurve: false, truncated: false };
            pendingPaths.push(currentBbox);
          } else {
            currentBbox = null;
          }
        } else {
          currentBbox = null;
          state.hitCap = true;
        }
      }
      opStack.length = 0;
    } else if (tok === 'l' || tok === 'c' || tok === 'v' || tok === 'y') {
      const vals = getTrailingNums(opStack, 2);
      if (currentBbox && vals) {
        const [px, py] = applyCtm(ctm, vals[0], vals[1]);
        if (Number.isFinite(px) && Number.isFinite(py)) {
          currentBbox.count += 1;
          if (px < currentBbox.x1) currentBbox.x1 = px;
          if (px > currentBbox.x2) currentBbox.x2 = px;
          if (py < currentBbox.y1) currentBbox.y1 = py;
          if (py > currentBbox.y2) currentBbox.y2 = py;
          if (tok === 'l') {
            if (currentBbox.pts.length < 256) {
              currentBbox.pts.push([px, py]);
            } else {
              currentBbox.truncated = true;
            }
          } else {
            currentBbox.hasCurve = true;
          }
        }
      }
      opStack.length = 0;
    } else if (tok === 'h') {
      currentBbox = null;
      opStack.length = 0;
    } else if (tok === 'f' || tok === 'F' || tok === 'f*' || tok === 'B' || tok === 'B*' || tok === 'b' || tok === 'b*') {
      canCoalesce = false;
      if (darkFill && pendingPaths.length > 0) {
        const curStreamKey = `${streamId}:${segId}`;
        for (const box of pendingPaths) {
          if (box.count < 3 || box.x2 - box.x1 < 4 || box.y2 - box.y1 < 4) continue;
          if (box.pts && !box.hasCurve && !box.truncated && polygonMinThickness(box.pts) < 3.99) continue;
          if (state.totalRects >= MAX_RECTS_TOTAL) {
            state.hitCap = true;
            break;
          }
          state.totalRects += 1;
          const order = paintOrder;
          paintOrder += 1;
          rects.push({ x1: box.x1, y1: box.y1, x2: box.x2, y2: box.y2, streamId: curStreamKey, order, isAnnot: false, pageId });
        }
      }
      pendingPaths = [];
      currentBbox = null;
      opStack.length = 0;
    } else if (tok === 'S' || tok === 's' || tok === 'n') {
      pendingPaths = [];
      currentBbox = null;
      opStack.length = 0;
    } else {
      opStack.length = 0;
    }
  }
  const finalSpans = [];
  for (let si = 0; si < spans.length; si += 1) {
    const trimmed = spans[si].text.trim();
    if (trimmed) {
      finalSpans.push({
        text: trimmed,
        x: spans[si].x,
        y: spans[si].y,
        streamId: spans[si].streamId,
        order: spans[si].order,
        isVisibleLightText: spans[si].isVisibleLightText,
        pageId: spans[si].pageId,
      });
    }
  }
  return { spans: finalSpans, rects, rawJoinedText: rawParts.join('') };
}

function polygonMinThickness(pts) {
  const n = pts.length;
  if (n < 3) return 0;
  let twiceArea = 0;
  let perimeter = 0;
  for (let i = 0; i < n; i += 1) {
    const [x1, y1] = pts[i];
    const [x2, y2] = pts[(i + 1) % n];
    twiceArea += x1 * y2 - x2 * y1;
    perimeter += Math.hypot(x2 - x1, y2 - y1);
  }
  const area = Math.abs(twiceArea) * 0.5;
  if (perimeter <= 0 || area <= 0) return 0;
  const h = perimeter * 0.5;
  const disc = h * h - 4 * area;
  return disc > 0 ? (h - Math.sqrt(disc)) * 0.5 : h * 0.5;
}

function skipHexStringIfValid(text, idx, limit) {
  let j = idx + 1;
  while (j < limit) {
    const c = text.charCodeAt(j);
    const isHex = (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
    const isWs = c === 32 || c === 9 || c === 10 || c === 13 || c === 12 || c === 0;
    if (isHex || isWs) {
      j += 1;
      continue;
    }
    if (c === 62) return j + 1; // '>'
    return idx + 1;
  }
  return idx + 1;
}

function stripNestedDictsAndLiterals(dict) {
  const out = [];
  const end = dict.length - 2;
  let i = 2;
  let depth = 0;
  while (i < end) {
    const ch = dict[i];
    if (ch === '%') {
      i += 1;
      while (i < end && dict[i] !== '\n' && dict[i] !== '\r') i += 1;
      if (depth === 0) out.push(' ');
      continue;
    }
    if (ch === '(') {
      i = scanPdfLiteralString(dict, i, end, false).next;
      if (depth === 0) out.push(' ');
      continue;
    }
    if (ch === '<') {
      if (i + 1 < end && dict[i + 1] === '<') {
        depth += 1;
        i += 2;
        if (depth === 1) out.push(' ');
        continue;
      }
      const nextHex = skipHexStringIfValid(dict, i, end);
      if (depth === 0) out.push(dict.slice(i, nextHex));
      i = nextHex;
      continue;
    }
    if (ch === '>' && i + 1 < end && dict[i + 1] === '>') {
      if (depth > 0) depth -= 1;
      i += 2;
      continue;
    }
    if (depth === 0) out.push(ch);
    i += 1;
  }
  return out.join('');
}

function parseAnnotColorArray(dict, key) {
  const re = new RegExp(`\\/${key}[ \\t\\r\\n]{0,16}\\[([ \\t\\r\\n+\\-\\d.]{0,120})\\]`);
  const m = dict.match(re);
  if (!m) return null;
  const parts = m[1].trim().split(/[ \t\r\n]+/).filter(Boolean);
  if (parts.length === 0) return [];
  if (parts.length !== 1 && parts.length !== 3 && parts.length !== 4) return null;
  const nums = parts.map(Number);
  return nums.every(Number.isFinite) ? nums : null;
}

function isDarkColorArray(nums) {
  if (!nums) return false;
  if (nums.length === 1) return nums[0] >= 0 && nums[0] <= 0.15;
  if (nums.length === 3) {
    return nums[0] >= 0 && nums[0] <= 0.15 && nums[1] >= 0 && nums[1] <= 0.15 && nums[2] >= 0 && nums[2] <= 0.15;
  }
  if (nums.length === 4) {
    return nums[3] >= 0.85 || (nums[0] >= 0.7 && nums[1] >= 0.7 && nums[2] >= 0.7);
  }
  return false;
}

function extractDarkAnnotationRects(text, state) {
  const rects = [];
  if (!/\/Subtype[ \t\r\n]{0,16}\/(Square|Redact|Highlight|Ink)\b/.test(text)) {
    return rects;
  }
  const subtypeRe = /\/Subtype[ \t\r\n]{0,16}\/(Square|Redact|Highlight|Ink)\b/g;
  const maxSpan = 16384;
  const fwdBudget = Math.max(text.length * 2, 65536);
  let fwdSpent = 0;
  let cursor = 0;
  let malformedParenResyncs = 0;
  const openStack = [];
  const triedDictStarts = new Set();
  const n = text.length;
  let m;
  while ((m = subtypeRe.exec(text)) !== null) {
    const subtype = m[1];
    const anchor = m.index;
    const anchorEnd = anchor + m[0].length;
    while (cursor < anchor) {
      const ch = text[cursor];
      if (ch === '%') {
        cursor += 1;
        while (cursor < n && text[cursor] !== '\n' && text[cursor] !== '\r') cursor += 1;
        continue;
      }
      if (ch === '(') {
        const openPos = cursor;
        const scanLimit = Math.min(n, openPos + 65536);
        const lit = scanPdfLiteralString(text, openPos, scanLimit, false);
        if (lit.closed) {
          cursor = lit.next;
        } else {
          state.hitCap = true;
          if (malformedParenResyncs < 8) {
            malformedParenResyncs += 1;
            cursor = openPos + 1;
          } else {
            cursor = scanLimit;
          }
        }
        continue;
      }
      if (ch === '<') {
        if (cursor + 1 < n && text[cursor + 1] === '<') {
          openStack.push(cursor);
          cursor += 2;
          continue;
        }
        cursor = skipHexStringIfValid(text, cursor, n);
        continue;
      }
      if (ch === '>' && cursor + 1 < n && text[cursor + 1] === '>') {
        if (openStack.length > 0) openStack.pop();
        cursor += 2;
        continue;
      }
      cursor += 1;
    }
    if (cursor > anchor || openStack.length === 0) continue;
    const dictStart = openStack[openStack.length - 1];
    if (anchor - dictStart > maxSpan) continue;
    if (triedDictStarts.has(dictStart)) continue;
    triedDictStarts.add(dictStart);

    const limit = Math.min(n, dictStart + maxSpan);
    let fwd = anchorEnd;
    let fwdDepth = 1;
    let dictEnd = -1;
    while (fwd < limit) {
      fwdSpent += 1;
      if (fwdSpent > fwdBudget) {
        state.hitCap = true;
        return rects;
      }
      const ch = text[fwd];
      if (ch === '%') {
        fwd += 1;
        while (fwd < limit && text[fwd] !== '\n' && text[fwd] !== '\r') fwd += 1;
        continue;
      }
      if (ch === '(') {
        const openPos = fwd;
        const lit = scanPdfLiteralString(text, openPos, limit, false);
        if (lit.closed) {
          fwd = lit.next;
        } else {
          state.hitCap = true;
          fwd = openPos + 1;
        }
        continue;
      }
      if (ch === '<') {
        if (fwd + 1 < limit && text[fwd + 1] === '<') {
          fwdDepth += 1;
          fwd += 2;
          continue;
        }
        fwd = skipHexStringIfValid(text, fwd, limit);
        continue;
      }
      if (ch === '>' && fwd + 1 < limit && text[fwd + 1] === '>') {
        fwdDepth -= 1;
        fwd += 2;
        if (fwdDepth === 0) {
          dictEnd = fwd;
          break;
        }
        continue;
      }
      fwd += 1;
    }
    if (dictEnd === -1) continue;
    const topDict = stripNestedDictsAndLiterals(text.slice(dictStart, dictEnd));
    const rm = topDict.match(
      /\/Rect[ \t\r\n]{0,16}\[[ \t\r\n]{0,16}([+\-\d.]{1,24})[ \t\r\n]{1,16}([+\-\d.]{1,24})[ \t\r\n]{1,16}([+\-\d.]{1,24})[ \t\r\n]{1,16}([+\-\d.]{1,24})[ \t\r\n]{0,16}\]/,
    );
    if (!rm) continue;
    const icNums = parseAnnotColorArray(topDict, 'IC');
    const cNums = icNums ? null : parseAnnotColorArray(topDict, 'C');
    const isDark = subtype === 'Redact' || (icNums ? isDarkColorArray(icNums) : isDarkColorArray(cNums));
    if (!isDark) continue;
    const r1 = Number(rm[1]);
    const r2 = Number(rm[2]);
    const r3 = Number(rm[3]);
    const r4 = Number(rm[4]);
    if (!Number.isFinite(r1) || !Number.isFinite(r2) || !Number.isFinite(r3) || !Number.isFinite(r4)) continue;
    const x1 = Math.min(r1, r3);
    const y1 = Math.min(r2, r4);
    const x2 = Math.max(r1, r3);
    const y2 = Math.max(r2, r4);
    if (x2 - x1 < 4 || y2 - y1 < 4) continue;
    if (state.totalRects >= MAX_RECTS_TOTAL) {
      state.hitCap = true;
      break;
    }
    state.totalRects += 1;
    rects.push({ x1, y1, x2, y2, streamId: 'annot', order: Infinity, isAnnot: true });
  }
  return rects;
}

function isBenignDarkBannerOverlap(sp, rc) {
  if (!sp || !rc || rc.isAnnot) return false;
  if (sp.streamId === undefined || rc.streamId === undefined || sp.streamId !== rc.streamId) return false;
  if (typeof sp.order !== 'number' || typeof rc.order !== 'number') return false;
  return Boolean(sp.isVisibleLightText) && rc.order < sp.order;
}

function hasAnySpanRectOverlap(spans, rects, state) {
  if (spans.length === 0 || rects.length === 0) return false;
  const CELL = 64;
  const gridByPage = new Map();
  const largeByPage = new Map();
  const gridAll = new Map();
  const largeAll = [];
  const hasPagelessSpans = spans.some((sp) => !sp.pageId);
  let insertions = 0;
  let allInsertions = 0;

  for (const rc of rects) {
    const pKey = rc.pageId || '';
    const gx1 = Math.floor((rc.x1 - 8) / CELL);
    const gx2 = Math.floor((rc.x2 + 4) / CELL);
    const gy1 = Math.floor((rc.y1 - 8) / CELL);
    const gy2 = Math.floor((rc.y2 + 8) / CELL);
    const cellCount = (gx2 - gx1 + 1) * (gy2 - gy1 + 1);
    if (cellCount > 32) {
      let lp = largeByPage.get(pKey);
      if (!lp) {
        lp = [];
        largeByPage.set(pKey, lp);
      }
      if (lp.length < MAX_LARGE_RECTS) {
        lp.push(rc);
      } else {
        state.hitCap = true;
      }
      if (hasPagelessSpans) {
        if (largeAll.length < MAX_LARGE_RECTS) largeAll.push(rc);
        else state.hitCap = true;
      }
      continue;
    }
    if (insertions + cellCount > MAX_GRID_INSERTIONS) {
      state.hitCap = true;
      break;
    }
    let pGrid = gridByPage.get(pKey);
    if (!pGrid) {
      pGrid = new Map();
      gridByPage.set(pKey, pGrid);
    }
    for (let gx = gx1; gx <= gx2; gx += 1) {
      for (let gy = gy1; gy <= gy2; gy += 1) {
        const key = `${gx},${gy}`;
        let arr = pGrid.get(key);
        if (!arr) {
          arr = [];
          pGrid.set(key, arr);
        }
        arr.push(rc);
        insertions += 1;
        if (hasPagelessSpans && allInsertions < MAX_GRID_INSERTIONS) {
          let aArr = gridAll.get(key);
          if (!aArr) {
            aArr = [];
            gridAll.set(key, aArr);
          }
          aArr.push(rc);
          allInsertions += 1;
        }
      }
    }
  }

  let checks = 0;
  const checkBucket = (sp, arr) => {
    if (!arr) return 0;
    for (let i = 0; i < arr.length; i += 1) {
      const rc = arr[i];
      checks += 1;
      if (spanOverlapsRect(sp, rc) && !isBenignDarkBannerOverlap(sp, rc)) return 1;
      if (checks >= MAX_OVERLAP_CHECKS) {
        state.hitCap = true;
        return -1;
      }
    }
    return 0;
  };

  const globalGrid = gridByPage.get('');
  const globalLarge = largeByPage.get('');

  for (const sp of spans) {
    if (isRedactionPlaceholder(sp.text)) continue;
    const cellKey = `${Math.floor(sp.x / CELL)},${Math.floor(sp.y / CELL)}`;
    if (sp.pageId) {
      const pGrid = gridByPage.get(sp.pageId);
      const r1 = checkBucket(sp, pGrid ? pGrid.get(cellKey) : null);
      if (r1 !== 0) return r1 > 0;
      const r2 = checkBucket(sp, largeByPage.get(sp.pageId));
      if (r2 !== 0) return r2 > 0;
      const r3 = checkBucket(sp, globalGrid ? globalGrid.get(cellKey) : null);
      if (r3 !== 0) return r3 > 0;
      const r4 = checkBucket(sp, globalLarge);
      if (r4 !== 0) return r4 > 0;
    } else {
      const r1 = checkBucket(sp, gridAll.get(cellKey));
      if (r1 !== 0) return r1 > 0;
      const r2 = checkBucket(sp, largeAll);
      if (r2 !== 0) return r2 > 0;
    }
  }
  return false;
}

function decodePdfHexMetadata(hexStr) {
  let clean = '';
  for (let i = 0; i < hexStr.length; i += 1) {
    if (isHexChar(hexStr[i])) clean += hexStr[i];
  }
  if (!clean) return '';
  if (clean.length % 2 === 1) clean += '0';
  const bytes = Buffer.from(clean, 'hex');
  return decodePdfByteBuffer(bytes, true, true);
}

function extractKeyStringValues(corpora, keyName, maxResults = 20) {
  const out = [];
  const keyRe = new RegExp(`\\/${keyName}(?=[\\s(<])`, 'g');
  for (const txt of corpora) {
    keyRe.lastIndex = 0;
    let nextCloseAngle = -2;
    let m;
    while ((m = keyRe.exec(txt)) !== null) {
      let p = m.index + keyName.length + 1;
      const wsCap = Math.min(txt.length, p + 32);
      while (p < wsCap && isPdfWhitespace(txt[p])) p += 1;
      if (p >= txt.length) break;

      let val = '';
      if (txt[p] === '(') {
        const res = scanPdfLiteralString(txt, p, txt.length, true);
        val = res.text;
        keyRe.lastIndex = Math.max(keyRe.lastIndex, res.next);
      } else if (txt[p] === '<' && txt[p + 1] !== '<') {
        if (nextCloseAngle !== -1 && nextCloseAngle <= p) {
          nextCloseAngle = txt.indexOf('>', p + 1);
        }
        if (nextCloseAngle !== -1 && nextCloseAngle - p <= 16384) {
          val = decodePdfHexMetadata(txt.slice(p + 1, nextCloseAngle));
          keyRe.lastIndex = Math.max(keyRe.lastIndex, nextCloseAngle + 1);
        }
      }
      if (val) {
        out.push(val);
        if (out.length >= maxResults) return out;
      }
    }
  }
  return out;
}

function spanOverlapsRect(sp, rc) {
  return sp.x >= rc.x1 - 8 && sp.x <= rc.x2 + 4 && sp.y >= rc.y1 - 8 && sp.y <= rc.y2 + 8;
}

function isRedactionPlaceholder(text) {
  return /^\[?\s*REDACTED\s*\]?$/i.test(String(text || '').trim());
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
  const hasCanary = Boolean(opts && typeof opts.canary === 'string' && opts.canary.trim().length > 0);
  const validCache = ensureValidCache(opts && opts._cache ? opts._cache : null, buf);
  if (!hasCanary && validCache && validCache.pdfAudit) {
    return validCache.pdfAudit;
  }

  const parsedPdf = getPdfStreamsAndFonts(buf, validCache);
  const { latin1, streams, fontCtx } = parsedPdf;
  const headerMatch = latin1.slice(0, 1024).match(/%PDF-(\d+\.\d+)/);
  if (!headerMatch) {
    const inv = {
      valid_pdf_header: false,
      bytes: buf.length,
      risk_level: 'invalid',
      findings: ['Missing %PDF-x.y header within first 1024 bytes.'],
      remediation: ['Verify the input is a valid PDF file before auditing.'],
    };
    if (!hasCanary && validCache) validCache.pdfAudit = inv;
    return inv;
  }

  const pdfVersion = headerMatch[1];
  const eofCount = (latin1.match(/%%EOF/g) || []).length;
  const hasIncrementalUpdates = eofCount > 1;

  const {
    decodedParts,
    streamEntries,
    streamByObj,
    streamMeta = [],
    nonStreamLatin1,
    flateDecompressed,
    uninspectedStreams: rawUninspected,
    nonStreamUninspected: rawNonStreamUninspected = 0,
  } = streams;
  const isEncrypted = /\/Encrypt\b/.test(latin1) || /\/Encrypt\b/.test(normalizePdfDictNames(nonStreamLatin1));
  let uninspectedStreams = rawUninspected;
  let uninspectedNonImageStreams = rawNonStreamUninspected;
  const corpora = [latin1, ...decodedParts];
  const annotCorpora = [nonStreamLatin1, ...decodedParts];
  const scanState = { hitCap: false, totalSpans: 0, totalRects: 0 };

  const hasXmpMetadata = corpora.some((txt) => /<x:xmpmeta\b|\/Subtype[ \t\r\n]{0,16}\/XML\b/i.test(txt));
  const hasAcroForm = corpora.some((txt) => /\/AcroForm\b/.test(txt));
  const hasAnnotations = corpora.some((txt) => /\/Annots\b/.test(txt));
  const hasOptionalContent = corpora.some((txt) => /\/OCProperties\b/.test(txt));
  const hasCropBox = corpora.some((txt) => /\/CropBox\b/.test(txt));
  const hasMediaBox = corpora.some((txt) => /\/MediaBox\b/.test(txt));

  const sanitizePdfInfoValue = (rawVal) => {
    let s = String(rawVal || '')
      .replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f]|[\udb40][\udc00-\udc7f]/g, '')
      .replace(/\s+/g, ' ')
      .trim();
    if (!s) return '';
    // Redact all RFC3986/WHATWG scheme:// (incl. single-slash/backslash special schemes & scheme:\\), file://, forward/backslash UNC, Windows C:/ or C:\, and POSIX home/temp paths
    s = s
      .replace(/(?<![A-Za-z0-9])(?:(?:https?|wss?|ftp|file):[\\/]+|[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2,})[^\s"'<>|)]+/gi, (u) => {
        const normU = u.replace(/\\/g, '/').replace(/^([A-Za-z][A-Za-z0-9+.-]{1,24}):\/+/, '$1://');
        if (/^file:/i.test(normU)) return 'file://[redacted]';
        try {
          const parsed = new URL(normU);
          if (parsed.protocol && parsed.hostname) {
            return `${parsed.protocol}//${parsed.hostname}${parsed.port ? `:${parsed.port}` : ''}`;
          }
        } catch {
          // fall through
        }
        return '[redacted-url]';
      })
      .replace(
        /(?<![A-Za-z0-9:/\\])\/\/(?:[^\s/?#"'<>|)\\]*@(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::\d+)?(?:[/?#\\][^\s"'<>|)]*)?|[A-Za-z0-9._-]+\/[^\s"'<>|)]+)/g,
        'UNC://[redacted]'
      )
      .replace(/(?<![A-Za-z0-9:/\\])\\\\(?:[^\s\\/"'<>|)]*@[^\s"'<>|)]+|[^\s\\/"'<>|)]+\\[^\s"'<>|)]*)/g, 'UNC://[redacted]')
      .replace(/(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/])(?:[^\\/\s"'<>|)]+[\\/])+([^\\/\s"'<>|)]+)/g, '[local-path]/$1')
      .replace(/(?<![A-Za-z0-9._-])\/(?:Users|home|root|private\/var|var\/folders|etc)\/[^\s"'<>|)]+/gi, (m) => {
        const base = m.split('/').filter(Boolean).pop() || 'redacted';
        return `[local-path]/${base.slice(0, 64)}`;
      });
    const chars = Array.from(s);
    return chars.length <= 200 ? s : chars.slice(0, 200).join('');
  };

  // Check /Info metadata across both raw PDF bytes and decompressed streams (e.g. PDF 1.5+ /ObjStm),
  // supporting escaped literal (...) strings and LibreOffice/Acrobat hex <FEFF...>/<FFFE...> strings.
  const infoMetadata = {};
  for (const key of INFO_KEYS) {
    const vals = extractKeyStringValues(corpora, key, 1);
    if (vals.length > 0) {
      const cleanedVal = sanitizePdfInfoValue(vals[0]);
      if (cleanedVal) infoMetadata[key] = cleanedVal;
    }
  }

  // Geometric overlap check: detect live text spans (literal, hex, and /ToUnicode CMap-decoded strings)
  // positioned underneath dark filled rectangles (grayscale 0 g, RGB 0 0 0 rg, CMYK 0 0 0 1 k,
  // ignoring <4pt table rules) or dark /Square|/Redact PDF annotations across raw & decompressed streams.
  const allSpans = [];
  const allDarkRects = [];
  const decodedStreamTexts = [];
  let possibleOverlayRedactionRisk = false;

  for (let ai = 0; ai < annotCorpora.length; ai += 1) {
    const annotRects = extractDarkAnnotationRects(annotCorpora[ai], scanState);
    for (const rc of annotRects) allDarkRects.push(rc);
  }

  const objCap = { hitCap: false };
  const objMap = fontCtx.objMap || indexPdfObjects(nonStreamLatin1, streamEntries, objCap);
  const pdfHasUnsafeExtGState = detectUnsafeExtGState(annotCorpora);

  const pageContentGroups = [];
  const groupedStreamObjKeys = new Set();
  const formObjKeys = new Set();
  const globalExtGStateMap = new Map();
  for (const [objKey, body] of objMap.entries()) {
    if (!body || !body.includes('<<')) continue;
    const d = parsePdfDictEntries(body);
    const typeName = resolveDictNameValue(d.get('Type'), objMap);
    const subtypeName = resolveDictNameValue(d.get('Subtype'), objMap);
    if (subtypeName === '/Form') {
      formObjKeys.add(objKey);
    }
    if (d.has('Resources')) {
      const m = extractExtGStateFromResources(d.get('Resources'), objMap);
      for (const [gk, gv] of m.entries()) {
        if (!globalExtGStateMap.has(gk)) globalExtGStateMap.set(gk, gv);
        else globalExtGStateMap.set(gk, mergeExtGStateSpec(globalExtGStateMap.get(gk), gv));
      }
    } else if (d.has('ExtGState')) {
      const m = extractExtGStateFromResources(body, objMap);
      for (const [gk, gv] of m.entries()) {
        if (!globalExtGStateMap.has(gk)) globalExtGStateMap.set(gk, gv);
        else globalExtGStateMap.set(gk, mergeExtGStateSpec(globalExtGStateMap.get(gk), gv));
      }
    }
    if (typeName === '/Page' || d.has('Contents')) {
      const contentsVal = d.get('Contents');
      if (contentsVal) {
        const resolvedContents = resolvePdfIndirectValue(contentsVal, objMap) || contentsVal;
        let refs = [];
        if (resolvedContents.trim().startsWith('[')) {
          refs = extractIndirectRefsList(resolvedContents);
        } else {
          const singleRef = parseSingleIndirectRef(contentsVal);
          if (singleRef) refs = [singleRef];
        }
        if (refs.length >= 1) {
          const pageExtGs = resolvePageExtGStateMap(d, objMap);
          pageContentGroups.push({ pageId: objKey, refs, extGStateMap: pageExtGs });
          for (const r of refs) groupedStreamObjKeys.add(r);
        }
      }
    }
  }

  let nextStreamId = 1;
  const scanOneStream = (content, fontTable, allowBannerExemption = true, extGStateMap = null, pageId = null) => {
    const sid = nextStreamId;
    nextStreamId += 1;
    const { spans, rects, rawJoinedText } = extractContentSpansAndDarkRects(content, scanState, fontTable, sid, {
      allowBannerExemption,
      pdfHasUnsafeExtGState,
      extGStateMap,
      pageId,
    });
    for (const sp of spans) allSpans.push(sp);
    if (hasCanary && (spans.length > 0 || rawJoinedText)) {
      if (rawJoinedText) decodedStreamTexts.push(rawJoinedText);
      if (spans.length > 0) {
        decodedStreamTexts.push(spans.map((s) => s.text).join(' '));
        decodedStreamTexts.push(spans.map((s) => s.text).join(''));
      }
    }
    for (const rc of rects) allDarkRects.push(rc);
    if (!possibleOverlayRedactionRisk && spans.length > 0 && rects.length > 0) {
      possibleOverlayRedactionRisk = hasAnySpanRectOverlap(spans, rects, scanState);
    }
  };

  if (nonStreamLatin1.includes('BT') || nonStreamLatin1.includes('re')) {
    scanOneStream(nonStreamLatin1, fontCtx.globalFonts, true, globalExtGStateMap, null);
  }
  for (let gi = 0; gi < pageContentGroups.length; gi += 1) {
    const { pageId, refs, extGStateMap } = pageContentGroups[gi];
    const parts = [];
    let allPresent = true;
    let groupFonts = fontCtx.globalFonts;
    for (const ref of refs) {
      const entry = streamByObj.get(ref);
      if (!entry || !entry.content || isSafeToSkipBinaryStream(entry, fontCtx)) {
        allPresent = false;
        continue;
      }
      if (fontCtx.streamFontsByObjKey.has(ref)) {
        groupFonts = fontCtx.streamFontsByObjKey.get(ref);
      }
      parts.push(entry.content);
    }
    if (parts.length > 0) {
      scanOneStream(parts.join('\n'), groupFonts, allPresent, extGStateMap, pageId);
    }
  }
  for (let ei = 0; ei < streamEntries.length; ei += 1) {
    const entry = streamEntries[ei];
    if (!entry || !entry.content || isSafeToSkipBinaryStream(entry, fontCtx)) continue;
    if (entry.objKey && groupedStreamObjKeys.has(entry.objKey)) continue;
    const ft = (entry.objKey && fontCtx.streamFontsByObjKey.get(entry.objKey)) || fontCtx.globalFonts;
    const isForm = Boolean(entry.objKey && formObjKeys.has(entry.objKey));
    scanOneStream(entry.content, ft, !isForm, globalExtGStateMap, null);
  }
  if (!possibleOverlayRedactionRisk && allSpans.length > 0 && allDarkRects.length > 0) {
    possibleOverlayRedactionRisk = hasAnySpanRectOverlap(allSpans, allDarkRects, scanState);
  }
  if (scanState.hitCap || fontCtx.hitCap || objCap.hitCap) {
    uninspectedStreams += 1;
    uninspectedNonImageStreams += 1;
  }

  const contentObjKeys = fontCtx && fontCtx.contentStreamObjKeys ? fontCtx.contentStreamObjKeys : new Set();
  let imageXObjectsCount = 0;
  for (let mi = 0; mi < streamMeta.length; mi += 1) {
    const sm = streamMeta[mi];
    let isRealImg = false;
    if (sm && sm.dict) {
      const d = parsePdfDictEntries(sm.dict);
      const subName = resolveDictNameValue(d.get('Subtype'), objMap);
      if (subName === '/Image' && !(sm.objKey && contentObjKeys.has(sm.objKey))) {
        isRealImg = true;
      }
    }
    if (isRealImg) {
      imageXObjectsCount += 1;
    } else if (sm && sm.uninspected) {
      uninspectedNonImageStreams += 1;
    }
  }
  const imageOnlyUnverifiedWithoutOcr =
    !isEncrypted && uninspectedNonImageStreams === 0 && imageXObjectsCount > 0 && allSpans.length === 0;

  // Extract unflattened annotation /Contents (...) (with escaped parens) and hex <FEFF...>/<FFFE...> strings
  const annotContents = extractKeyStringValues(corpora, 'Contents', 200);
  const annotationContentsCount = annotContents.length;

  let canaryFound = null;
  if (hasCanary) {
    canaryFound =
      corpora.some((txt) => txt.includes(opts.canary)) ||
      allSpans.some((sp) => sp.text && sp.text.includes(opts.canary)) ||
      decodedStreamTexts.some((txt) => txt.includes(opts.canary));
  }

  const findings = [];
  if (canaryFound === true) {
    findings.push('CRITICAL: Supplied redacted canary string is still present verbatim in raw or FlateDecode-decompressed PDF streams.');
  }
  if (possibleOverlayRedactionRisk) {
    findings.push('HIGH: Live PDF text coordinates overlap a dark filled rectangle or dark redaction annotation (verify true content removal rather than visual overlay).');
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
  if (annotationContentsCount > 0) {
    findings.push(`MEDIUM: Unflattened PDF annotation /Contents strings detected (${annotationContentsCount}).`);
  }
  if (hasOptionalContent) {
    findings.push('LOW: Optional Content Groups (/OCProperties) detected — hidden layers may contain unrendered text.');
  }
  if (uninspectedStreams > 0) {
    findings.push(`INFO: ${uninspectedStreams} stream(s) used non-FlateDecode filters, failed inflation, or exceeded static decode caps — inspect with qpdf/pdftotext for full coverage.`);
  }
  if (imageOnlyUnverifiedWithoutOcr) {
    findings.push(
      `INFO: Image-only PDF detected (${imageXObjectsCount} /Subtype /Image stream(s), 0 extractable text spans) — static non-OCR inspection cannot verify rasterized content; run OCR or visual inspection before sharing.`
    );
  }
  if (hasCropBox && hasMediaBox) {
    findings.push('INFO: Both /MediaBox and /CropBox present — verify sensitive text outside /CropBox margins was purged.');
  }

  let riskLevel = 'clean';
  if (canaryFound === true || possibleOverlayRedactionRisk) {
    riskLevel = 'high';
  } else if (
    isEncrypted ||
    Object.keys(infoMetadata).length > 0 ||
    hasXmpMetadata ||
    hasIncrementalUpdates ||
    hasAcroForm ||
    annotationContentsCount > 0
  ) {
    riskLevel = 'medium';
  } else if (hasOptionalContent || uninspectedStreams > 0 || (hasCropBox && hasMediaBox) || imageOnlyUnverifiedWithoutOcr) {
    riskLevel = 'low';
  }

  const scopeNote =
    'Static audit inspects raw PDF bytes and single-stage /FlateDecode streams (including PDF 1.5+ compressed /ObjStm objects and ISO 32000-1 /ToUnicode CMap + standard /Encoding font decoding) via built-in node:zlib, checking paint-order-aware geometric overlap between literal, hex, or CMap-decoded text spans (global cap 25,000) and dark rectangles/annotations (grayscale, RGB, CMYK; ignoring <4pt rules and visible light text painted after an earlier dark banner in the same stream; global cap 10,000; 2D spatial index with bounded comparison budget). Exceeding static caps, encrypted streams, non-FlateDecode/multi-filter streams, and image-only PDFs with zero extractable text spans are flagged rather than silently passed clean.';

  const report = {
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
      cmap_fonts_decoded: fontCtx.cmapFontsCount,
      image_xobjects_count: imageXObjectsCount,
      extracted_text_spans_count: allSpans.length,
      image_only_unverified_without_ocr: imageOnlyUnverifiedWithoutOcr,
      info_metadata: infoMetadata,
      has_xmp_metadata: hasXmpMetadata,
      has_acroform: hasAcroForm,
      has_annotations: hasAnnotations || annotationContentsCount > 0,
      annotation_contents_count: annotationContentsCount,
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
          'Interactive zero-upload browser checker: https://cueoffice.ai/tools/pdf-redaction-checker',
        ],
  };
  if (!hasCanary && validCache) validCache.pdfAudit = report;
  return report;
}

export {
  INFO_KEYS,
  MAX_PDF_BYTES,
  inspectPdfStreams,
  getPdfStreamsAndFonts,
  normalizePdfDictNames,
  skipHexStringIfValid,
  extractContentSpansAndDarkRects,
  extractDarkAnnotationRects,
  extractKeyStringValues,
  spanOverlapsRect,
};
