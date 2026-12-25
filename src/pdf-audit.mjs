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

        // Respect direct integer `/Length N` (ignoring indirect `N 0 R` refs) using a
        // bounded O(1) ISO 32000-1 whitespace probe so embedded `endstream` bytes don't
        // desync streams AND an overshooting `/Length` can never cause O(N^2) rescanning.
        let endIdx = -1;
        let declaredLen = -1;
        if (dictStr) {
          const lenMatch = dictStr.match(/\/Length\s+(\d+)\b(?!\s+\d+\s+R)/);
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

function decodePdfLiteralStrings(fragment) {
  const parts = [];
  let i = 0;
  while (i < fragment.length) {
    if (fragment[i] === '(') {
      let depth = 1;
      let buf = '';
      i += 1;
      while (i < fragment.length && depth > 0) {
        const ch = fragment[i];
        if (ch === '\\' && i + 1 < fragment.length) {
          const nxt = fragment[i + 1];
          if (nxt === 'n') buf += '\n';
          else if (nxt === 'r') buf += '\r';
          else if (nxt === 't') buf += '\t';
          else buf += nxt;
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
        buf += ch;
        i += 1;
      }
      const cleaned = buf.replace(/[^\x20-\x7e\n\t]/g, '').trim();
      if (cleaned) parts.push(cleaned);
    } else {
      i += 1;
    }
  }
  return parts;
}

function isWordChar(code) {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95
  );
}

function findTokenWithWordBounds(str, token, fromIndex) {
  let idx = fromIndex;
  while (idx <= str.length - token.length) {
    const pos = str.indexOf(token, idx);
    if (pos === -1) return -1;
    const beforeOk = pos === 0 || !isWordChar(str.charCodeAt(pos - 1));
    const afterPos = pos + token.length;
    const afterOk = afterPos >= str.length || !isWordChar(str.charCodeAt(afterPos));
    if (beforeOk && afterOk) return pos;
    idx = pos + 1;
  }
  return -1;
}

const MAX_SPANS_TOTAL = 25000;
const MAX_RECTS_TOTAL = 10000;
const MAX_GRID_INSERTIONS = 100000;
const MAX_LARGE_RECTS = 256;
const MAX_OVERLAP_CHECKS = 200000;
const NUM = '(?<![-\\d.])-?\\d{1,12}(?:\\.\\d{1,12})?';
const WS = '[ \\t\\r\\n]{1,32}';

function findCharBounded(str, ch, startIdx, endIdx) {
  let i = startIdx;
  while (i < endIdx) {
    if (str[i] === ch) return i;
    i += 1;
  }
  return -1;
}

function isHexChar(ch) {
  return (
    (ch >= '0' && ch <= '9') ||
    (ch >= 'a' && ch <= 'f') ||
    (ch >= 'A' && ch <= 'F')
  );
}

function decodeHexStringToken(rawHex) {
  let clean = '';
  for (let i = 0; i < rawHex.length; i += 1) {
    if (isHexChar(rawHex[i])) clean += rawHex[i];
  }
  if (!clean) return '';
  // Try printable ASCII decode when even-length single-byte hex; otherwise return non-empty marker
  if (clean.length >= 2 && clean.length % 2 === 0 && clean.length <= 512) {
    let ascii = '';
    let allPrintable = true;
    for (let i = 0; i < clean.length; i += 2) {
      const code = parseInt(clean.slice(i, i + 2), 16);
      if (code >= 0x20 && code <= 0x7e) {
        ascii += String.fromCharCode(code);
      } else {
        allPrintable = false;
        break;
      }
    }
    if (allPrintable && ascii.trim()) return ascii.trim();
  }
  return '<hex>';
}

function scanPdfLiteralString(str, startIdx, endIdx) {
  let i = startIdx + 1; // skip '('
  let depth = 1;
  let buf = '';
  while (i < endIdx && depth > 0) {
    const ch = str[i];
    if (ch === '\\' && i + 1 < endIdx) {
      const nxt = str[i + 1];
      if (nxt === 'n') buf += '\n';
      else if (nxt === 'r') buf += '\r';
      else if (nxt === 't') buf += '\t';
      else buf += nxt;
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
    if (buf.length < 4096) buf += ch;
    i += 1;
  }
  const cleaned = buf.replace(/[^\x20-\x7e\n\t]/g, '').trim();
  return { text: cleaned, next: i };
}

function extractPositionedTextSpans(streamContent, state) {
  const spans = [];
  let cursor = 0;
  while (cursor < streamContent.length) {
    const btPos = findTokenWithWordBounds(streamContent, 'BT', cursor);
    if (btPos === -1) break;
    const etPos = findTokenWithWordBounds(streamContent, 'ET', btPos + 2);
    if (etPos === -1) break;
    cursor = etPos + 2;

    let i = btPos + 2;
    let tx = 0;
    let ty = 0;
    const stack = [];
    const pushOp = (item) => {
      if (stack.length >= 16) stack.shift();
      stack.push(item);
    };

    while (i < etPos) {
      const ch = streamContent[i];
      if (isPdfWhitespace(ch)) {
        i += 1;
        continue;
      }
      if (ch === '%') {
        i += 1;
        while (i < etPos && streamContent[i] !== '\n' && streamContent[i] !== '\r') i += 1;
        continue;
      }
      if (ch === '(') {
        const res = scanPdfLiteralString(streamContent, i, etPos);
        pushOp({ type: 'str', text: res.text });
        i = res.next;
        continue;
      }
      if (ch === '<') {
        if (i + 1 < etPos && streamContent[i + 1] === '<') {
          i += 2;
          continue;
        }
        const close = findCharBounded(streamContent, '>', i + 1, etPos);
        if (close === -1) {
          i = etPos;
          break;
        }
        const rawHex = streamContent.slice(i + 1, close);
        pushOp({ type: 'hex', text: decodeHexStringToken(rawHex) });
        i = close + 1;
        continue;
      }
      if (ch === '>' && i + 1 < etPos && streamContent[i + 1] === '>') {
        i += 2;
        continue;
      }
      if (ch === '[') {
        i += 1;
        let parts = '';
        while (i < etPos && streamContent[i] !== ']') {
          const ac = streamContent[i];
          if (ac === '(') {
            const res = scanPdfLiteralString(streamContent, i, etPos);
            if (res.text && parts.length < 4096) parts += res.text;
            i = res.next;
          } else if (ac === '<' && (i + 1 >= etPos || streamContent[i + 1] !== '<')) {
            const close = findCharBounded(streamContent, '>', i + 1, etPos);
            if (close === -1) {
              i = etPos;
              break;
            }
            const dec = decodeHexStringToken(streamContent.slice(i + 1, close));
            if (dec && parts.length < 4096) parts += dec;
            i = close + 1;
          } else if (ac === '%') {
            i += 1;
            while (i < etPos && streamContent[i] !== '\n' && streamContent[i] !== '\r') i += 1;
          } else {
            i += 1;
          }
        }
        if (i < etPos && streamContent[i] === ']') i += 1;
        pushOp({ type: 'arr', text: parts.trim() });
        continue;
      }
      if (ch === '/' || ch === ']' || ch === '{' || ch === '}' || ch === ')' || ch === '>') {
        i += 1;
        if (ch === '/') {
          while (i < etPos && !isPdfDelimiter(streamContent[i])) i += 1;
        }
        continue;
      }

      const start = i;
      while (i < etPos && !isPdfDelimiter(streamContent[i])) i += 1;
      const tok = streamContent.slice(start, i);
      if (tok === 'Tm' && stack.length >= 6) {
        const a = stack[stack.length - 2];
        const b = stack[stack.length - 1];
        if (a.type === 'num' && b.type === 'num') {
          tx = a.val;
          ty = b.val;
        }
        stack.length = 0;
      } else if ((tok === 'Td' || tok === 'TD') && stack.length >= 2) {
        const a = stack[stack.length - 2];
        const b = stack[stack.length - 1];
        if (a.type === 'num' && b.type === 'num') {
          tx += a.val;
          ty += b.val;
        }
        stack.length = 0;
      } else if (tok === 'Tj' || tok === "'" || tok === '"') {
        const top = stack[stack.length - 1];
        if (top && (top.type === 'str' || top.type === 'hex') && top.text) {
          if (state.totalSpans >= MAX_SPANS_TOTAL) {
            state.hitCap = true;
            return spans;
          }
          state.totalSpans += 1;
          spans.push({ text: top.text, x: tx, y: ty });
        }
        stack.length = 0;
      } else if (tok === 'TJ') {
        const top = stack[stack.length - 1];
        if (top && top.type === 'arr' && top.text) {
          if (state.totalSpans >= MAX_SPANS_TOTAL) {
            state.hitCap = true;
            return spans;
          }
          state.totalSpans += 1;
          spans.push({ text: top.text, x: tx, y: ty });
        }
        stack.length = 0;
      } else if (tok.length <= 24 && /^-?(?:\d+(?:\.\d*)?|\.\d+)$/.test(tok)) {
        pushOp({ type: 'num', val: Number(tok) });
      } else {
        stack.length = 0;
      }
    }
  }
  return spans;
}

function extractDarkRectangles(streamContent, state) {
  const rects = [];
  // Strict leading boundary so white fill `1.0 g` never matches grayscale black `0 g`.
  // Supports grayscale (0 g), RGB (0 0 0 rg), and CMYK (0 0 0 1 k) dark fills with bounded quantifiers.
  const z = '0(?:\\.0{1,8})?';
  const o = '1(?:\\.0{1,8})?';
  const darkColor = `(?:${z}${WS}g|${z}${WS}${z}${WS}${z}${WS}rg|${z}${WS}${z}${WS}${z}${WS}${o}${WS}k)`;
  const reRect = new RegExp(
    `(?:^|[ \\t\\r\\n])${darkColor}` +
      `(?:${WS}(?:q${WS})?(${NUM})${WS}(${NUM})${WS}(${NUM})${WS}(${NUM})${WS}(${NUM})${WS}(${NUM})${WS}cm)?` +
      `${WS}(${NUM})${WS}(${NUM})${WS}(${NUM})${WS}(${NUM})${WS}re${WS}(?:f\\*?|B\\*?)\\b`,
    'gm',
  );
  let m;
  while ((m = reRect.exec(streamContent)) !== null) {
    const tx = m[5] !== undefined ? Number(m[5]) : 0;
    const ty = m[6] !== undefined ? Number(m[6]) : 0;
    const x = Number(m[7]) + tx;
    const y = Number(m[8]) + ty;
    const w = Number(m[9]);
    const h = Number(m[10]);
    // Ignore thin horizontal/vertical table rules (< 4pt in either dimension) before cap check
    if (Math.abs(w) < 4 || Math.abs(h) < 4) continue;
    if (state.totalRects >= MAX_RECTS_TOTAL) {
      state.hitCap = true;
      break;
    }
    state.totalRects += 1;
    rects.push({
      x1: Math.min(x, x + w),
      y1: Math.min(y, y + h),
      x2: Math.max(x, x + w),
      y2: Math.max(y, y + h),
    });
  }
  const rePoly = new RegExp(
    `(?:^|[ \\t\\r\\n])${darkColor}` +
      `${WS}(${NUM})${WS}(${NUM})${WS}m${WS}(${NUM})${WS}(${NUM})${WS}l${WS}(${NUM})${WS}(${NUM})${WS}l${WS}(${NUM})${WS}(${NUM})${WS}l${WS}h${WS}(?:f\\*?|B\\*?)\\b`,
    'gm',
  );
  while ((m = rePoly.exec(streamContent)) !== null) {
    const xs = [Number(m[1]), Number(m[3]), Number(m[5]), Number(m[7])];
    const ys = [Number(m[2]), Number(m[4]), Number(m[6]), Number(m[8])];
    const x1 = Math.min(...xs);
    const x2 = Math.max(...xs);
    const y1 = Math.min(...ys);
    const y2 = Math.max(...ys);
    if (x2 - x1 < 4 || y2 - y1 < 4) continue;
    if (state.totalRects >= MAX_RECTS_TOTAL) {
      state.hitCap = true;
      break;
    }
    state.totalRects += 1;
    rects.push({ x1, y1, x2, y2 });
  }
  return rects;
}

function extractDarkAnnotationRects(text, state) {
  const rects = [];
  const subtypeRe = /\/Subtype[ \t\r\n]{0,16}\/(Square|Redact|Highlight|Ink)\b/g;
  let m;
  while ((m = subtypeRe.exec(text)) !== null) {
    const subtype = m[1];
    const winStart = Math.max(0, m.index - 600);
    const relStart = text.slice(winStart, m.index).lastIndexOf('<<');
    if (relStart === -1) continue;
    const dictStart = winStart + relStart;
    const afterSubtype = m.index + m[0].length;
    const relEnd = text.slice(afterSubtype, Math.min(text.length, afterSubtype + 600)).indexOf('>>');
    if (relEnd === -1) continue;
    const dictEnd = afterSubtype + relEnd;
    const dict = text.slice(dictStart, dictEnd + 2);
    const rm = dict.match(
      /\/Rect[ \t\r\n]{0,16}\[[ \t\r\n]{0,16}([-\d.]{1,24})[ \t\r\n]{1,16}([-\d.]{1,24})[ \t\r\n]{1,16}([-\d.]{1,24})[ \t\r\n]{1,16}([-\d.]{1,24})[ \t\r\n]{0,16}\]/,
    );
    if (!rm) continue;
    const ic = dict.match(
      /\/(?:IC|C)[ \t\r\n]{0,16}\[[ \t\r\n]{0,16}([-\d.]{1,24})(?:[ \t\r\n]{1,16}([-\d.]{1,24})[ \t\r\n]{1,16}([-\d.]{1,24}))?[ \t\r\n]{0,16}\]/,
    );
    const isDark =
      subtype === 'Redact' ||
      (ic && Number(ic[1]) <= 0.15 && (ic[2] === undefined || (Number(ic[2]) <= 0.15 && Number(ic[3]) <= 0.15)));
    if (!isDark) continue;
    const x1 = Math.min(Number(rm[1]), Number(rm[3]));
    const y1 = Math.min(Number(rm[2]), Number(rm[4]));
    const x2 = Math.max(Number(rm[1]), Number(rm[3]));
    const y2 = Math.max(Number(rm[2]), Number(rm[4]));
    if (x2 - x1 < 4 || y2 - y1 < 4) continue;
    if (state.totalRects >= MAX_RECTS_TOTAL) {
      state.hitCap = true;
      break;
    }
    state.totalRects += 1;
    rects.push({ x1, y1, x2, y2 });
  }
  return rects;
}

function hasAnySpanRectOverlap(spans, rects, state) {
  if (spans.length === 0 || rects.length === 0) return false;
  const CELL = 64;
  const grid = new Map();
  const largeRects = [];
  let insertions = 0;

  for (const rc of rects) {
    const gx1 = Math.floor((rc.x1 - 8) / CELL);
    const gx2 = Math.floor((rc.x2 + 4) / CELL);
    const gy1 = Math.floor((rc.y1 - 8) / CELL);
    const gy2 = Math.floor((rc.y2 + 8) / CELL);
    const cellCount = (gx2 - gx1 + 1) * (gy2 - gy1 + 1);
    if (cellCount > 32) {
      if (largeRects.length < MAX_LARGE_RECTS) {
        largeRects.push(rc);
      } else {
        state.hitCap = true;
      }
      continue;
    }
    if (insertions + cellCount > MAX_GRID_INSERTIONS) {
      state.hitCap = true;
      break;
    }
    for (let gx = gx1; gx <= gx2; gx += 1) {
      for (let gy = gy1; gy <= gy2; gy += 1) {
        const key = `${gx},${gy}`;
        let arr = grid.get(key);
        if (!arr) {
          arr = [];
          grid.set(key, arr);
        }
        arr.push(rc);
        insertions += 1;
      }
    }
  }

  let checks = 0;
  for (const sp of spans) {
    if (isRedactionPlaceholder(sp.text)) continue;
    const key = `${Math.floor(sp.x / CELL)},${Math.floor(sp.y / CELL)}`;
    const arr = grid.get(key);
    if (arr) {
      for (const rc of arr) {
        checks += 1;
        if (spanOverlapsRect(sp, rc)) return true;
        if (checks >= MAX_OVERLAP_CHECKS) {
          state.hitCap = true;
          return false;
        }
      }
    }
    for (const rc of largeRects) {
      checks += 1;
      if (spanOverlapsRect(sp, rc)) return true;
      if (checks >= MAX_OVERLAP_CHECKS) {
        state.hitCap = true;
        return false;
      }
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
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    // UTF-16BE with BOM (LibreOffice / Acrobat standard)
    let out = '';
    for (let i = 2; i + 1 < bytes.length; i += 2) {
      const code = (bytes[i] << 8) | bytes[i + 1];
      if (code >= 0x20 && code !== 0x7f) out += String.fromCharCode(code);
    }
    return out.trim();
  }
  return bytes.toString('latin1').replace(/[^\x20-\x7e]/g, '').trim();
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

  const { decodedParts, flateDecompressed, uninspectedStreams: rawUninspected } = inspectPdfStreams(buf, latin1);
  let uninspectedStreams = rawUninspected;
  const corpora = [latin1, ...decodedParts];
  const scanState = { hitCap: false, totalSpans: 0, totalRects: 0 };

  // Check /Info metadata across both raw PDF bytes and decompressed streams (e.g. PDF 1.5+ /ObjStm),
  // supporting both literal (...) strings and LibreOffice/Acrobat hex <FEFF...> UTF-16BE strings.
  const infoMetadata = {};
  for (const key of INFO_KEYS) {
    const litRe = new RegExp(`\\/${key}[ \\t\\r\\n]{0,16}\\(([^)\\r\\n]{1,200})\\)`);
    const hexRe = new RegExp(`\\/${key}[ \\t\\r\\n]{0,16}<([0-9A-Fa-f \\t\\r\\n]{2,400})>`);
    for (const txt of corpora) {
      const m = txt.match(litRe);
      if (m && m[1].trim()) {
        infoMetadata[key] = m[1].trim();
        break;
      }
      const hm = txt.match(hexRe);
      if (hm) {
        const dec = decodePdfHexMetadata(hm[1]);
        if (dec) {
          infoMetadata[key] = dec;
          break;
        }
      }
    }
  }

  // Geometric overlap check: detect live text spans (literal and hex-encoded strings)
  // positioned underneath dark filled rectangles (grayscale 0 g, RGB 0 0 0 rg, CMYK 0 0 0 1 k,
  // ignoring <4pt table rules) or dark /Square|/Redact PDF annotations across raw & decompressed streams.
  const allSpans = [];
  const allDarkRects = [];
  let possibleOverlayRedactionRisk = false;
  for (const txt of corpora) {
    const spans = extractPositionedTextSpans(txt, scanState);
    const rects = extractDarkRectangles(txt, scanState);
    const annotRects = extractDarkAnnotationRects(txt, scanState);
    for (const sp of spans) allSpans.push(sp);
    for (const rc of rects) allDarkRects.push(rc);
    for (const rc of annotRects) allDarkRects.push(rc);
    if (!possibleOverlayRedactionRisk && spans.length > 0 && (rects.length > 0 || annotRects.length > 0)) {
      possibleOverlayRedactionRisk = hasAnySpanRectOverlap(spans, [...rects, ...annotRects], scanState);
    }
  }
  if (!possibleOverlayRedactionRisk && allSpans.length > 0 && allDarkRects.length > 0) {
    possibleOverlayRedactionRisk = hasAnySpanRectOverlap(allSpans, allDarkRects, scanState);
  }
  if (scanState.hitCap) {
    uninspectedStreams += 1;
  }

  // Extract unflattened annotation /Contents (...) strings across raw & decompressed streams
  const annotContents = [];
  for (const txt of corpora) {
    for (const m of txt.matchAll(/\/Contents[ \t\r\n]{0,16}\(([^)\r\n]{1,240})\)/g)) {
      const val = m[1].trim();
      if (val) annotContents.push(val);
    }
  }
  const annotationContentsCount = annotContents.length;

  let canaryFound = null;
  if (opts.canary && typeof opts.canary === 'string' && opts.canary.trim().length > 0) {
    canaryFound = corpora.some((txt) => txt.includes(opts.canary));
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
  } else if (hasOptionalContent || uninspectedStreams > 0 || (hasCropBox && hasMediaBox)) {
    riskLevel = 'low';
  }

  const scopeNote =
    'Static audit inspects raw PDF bytes and single-stage /FlateDecode streams (including PDF 1.5+ compressed /ObjStm literal and hex UTF-16BE metadata/annotations) via built-in node:zlib, checking geometric overlap between literal or hex-encoded text spans (global cap 25,000) and dark rectangles/annotations (grayscale, RGB, CMYK; ignoring <4pt rules; global cap 10,000; 2D spatial index with bounded comparison budget). Exceeding static caps, encrypted streams, non-FlateDecode/multi-filter streams, and rasterized image text are flagged as uninspected rather than silently passed clean.';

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
          'Interactive zero-upload browser checker: https://sophon-llc.github.io/office-pdf-local-fidelity-benchmark/',
        ],
  };
}
