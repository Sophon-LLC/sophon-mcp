/**
 * Zero-dependency ISO 32000-1 §9.10.3 PDF `/ToUnicode` CMap, `/ObjStm` object-stream,
 * Font `/Resources` inheritance, and standard `/Encoding` + `/Differences` decoder.
 *
 * Strictly O(N) linear, bounded against CMap bombs & reference cycles, fail-closed on caps,
 * read-only, with zero external runtime dependencies.
 * MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
 */

const MAX_INDEXED_OBJS = 8192;
const MAX_OBJ_BODY_CHARS = 65536;
const MAX_OBJSTM_ENTRIES = 2048;
const MAX_CMAP_BYTES = 512 * 1024;
const MAX_CMAPS_PER_PDF = 128;
const MAX_CMAP_MAPPINGS = 16384;
const MAX_BFRANGE_SPAN = 4096;
const MAX_REF_DEPTH = 8;
const MAX_PARENT_HOPS = 16;
const MAX_DECODED_CHARS = 16384;

const UTF16BE_DECODER = new TextDecoder('utf-16be', { fatal: false });

export const BASE14_PASSTHROUGH_FONT = Object.freeze({
  toUnicode: null,
  encoding: null,
  subtype: '',
  isIdentity: false,
  isPassthrough: true,
});

function isPdfWs(ch) {
  return ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f' || ch === '\0';
}

function isPdfDelim(ch) {
  return (
    isPdfWs(ch) ||
    ch === '(' || ch === ')' || ch === '<' || ch === '>' ||
    ch === '[' || ch === ']' || ch === '{' || ch === '}' ||
    ch === '/' || ch === '%'
  );
}

function isHexCh(ch) {
  return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
}

function decodePdfNameToken(raw) {
  if (!raw || !raw.includes('#')) return raw;
  return raw.replace(/#([0-9A-Fa-f]{2})/g, (_, hh) => {
    const code = parseInt(hh, 16);
    if (code >= 0x21 && code <= 0x7e) {
      const ch = String.fromCharCode(code);
      if (!isPdfDelim(ch) && ch !== '#') return ch;
    }
    return `#${hh.toUpperCase()}`;
  });
}

function skipWsAndComments(str, pos, end) {
  let i = pos;
  while (i < end) {
    const ch = str[i];
    if (isPdfWs(ch)) {
      i += 1;
      continue;
    }
    if (ch === '%') {
      i += 1;
      while (i < end && str[i] !== '\n' && str[i] !== '\r') i += 1;
      continue;
    }
    break;
  }
  return i;
}

function skipLiteralStr(str, start, end, resyncState = null) {
  let i = start + 1;
  let depth = 1;
  const cap = Math.min(end, start + 65536);
  while (i < cap && depth > 0) {
    const ch = str[i];
    if (ch === '\\' && i + 1 < cap) {
      i += 2;
      continue;
    }
    if (ch === '(') depth += 1;
    else if (ch === ')') depth -= 1;
    i += 1;
  }
  if (depth === 0) return i;
  if (resyncState && resyncState.count < 8) {
    resyncState.count += 1;
    return start + 1;
  }
  return cap;
}

function skipHexStr(str, start, end, resyncState = null) {
  let j = start + 1;
  const cap = Math.min(end, start + 65536);
  while (j < cap) {
    const ch = str[j];
    if (isHexCh(ch) || isPdfWs(ch)) j += 1;
    else break;
  }
  if (j < cap && str[j] === '>') return j + 1;
  if (j - start > 32) {
    if (resyncState && resyncState.count < 8) {
      resyncState.count += 1;
      return start + 1;
    }
    return j;
  }
  return start + 1;
}

function skipBalanced(str, start, end, resyncState = null) {
  if (start >= end) return start;
  const ch = str[start];
  if (ch === '<' && start + 1 < end && str[start + 1] === '<') {
    let i = start + 2;
    let depth = 1;
    while (i < end && depth > 0) {
      const c = str[i];
      if (c === '%') {
        i += 1;
        while (i < end && str[i] !== '\n' && str[i] !== '\r') i += 1;
      } else if (c === '(') {
        i = skipLiteralStr(str, i, end, resyncState);
      } else if (c === '<' && i + 1 < end && str[i + 1] === '<') {
        depth += 1;
        i += 2;
      } else if (c === '>' && i + 1 < end && str[i + 1] === '>') {
        depth -= 1;
        i += 2;
      } else if (c === '<') {
        i = skipHexStr(str, i, end, resyncState);
      } else {
        i += 1;
      }
    }
    return i;
  }
  if (ch === '[') {
    let i = start + 1;
    let depth = 1;
    while (i < end && depth > 0) {
      const c = str[i];
      if (c === '%') {
        i += 1;
        while (i < end && str[i] !== '\n' && str[i] !== '\r') i += 1;
      } else if (c === '(') {
        i = skipLiteralStr(str, i, end, resyncState);
      } else if (c === '<' && i + 1 < end && str[i + 1] === '<') {
        i = skipBalanced(str, i, end, resyncState);
      } else if (c === '<') {
        i = skipHexStr(str, i, end, resyncState);
      } else if (c === '[') {
        depth += 1;
        i += 1;
      } else if (c === ']') {
        depth -= 1;
        i += 1;
      } else {
        i += 1;
      }
    }
    return i;
  }
  if (ch === '(') return skipLiteralStr(str, start, end, resyncState);
  if (ch === '<') return skipHexStr(str, start, end, resyncState);
  if (ch === '/') {
    let i = start + 1;
    while (i < end && !isPdfDelim(str[i])) i += 1;
    return i;
  }
  let i = start;
  while (i < end && !isPdfDelim(str[i])) i += 1;
  return i > start ? i : start + 1;
}

/**
 * Parse top-level `/Key value` pairs from a PDF dictionary string `<< ... >>`.
 * Recognizes indirect references (`N G R`), sub-dicts, arrays, names, strings, and scalars.
 */
function parsePdfDictEntries(dictStr) {
  const entries = new Map();
  if (!dictStr || typeof dictStr !== 'string') return entries;
  const open = dictStr.indexOf('<<');
  if (open === -1) return entries;
  const end = skipBalanced(dictStr, open, dictStr.length);
  const innerEnd = end >= open + 4 && dictStr.slice(end - 2, end) === '>>' ? end - 2 : end;
  let i = open + 2;

  while (i < innerEnd) {
    i = skipWsAndComments(dictStr, i, innerEnd);
    if (i >= innerEnd) break;
    if (dictStr[i] !== '/') {
      i = skipBalanced(dictStr, i, innerEnd);
      continue;
    }
    const keyStart = i + 1;
    i += 1;
    while (i < innerEnd && !isPdfDelim(dictStr[i])) i += 1;
    const key = decodePdfNameToken(dictStr.slice(keyStart, i));
    i = skipWsAndComments(dictStr, i, innerEnd);
    if (i >= innerEnd) break;

    const valStart = i;
    const ch = dictStr[i];
    if (ch === '<' && i + 1 < innerEnd && dictStr[i + 1] === '<') {
      i = skipBalanced(dictStr, i, innerEnd);
      entries.set(key, dictStr.slice(valStart, i));
    } else if (ch === '[' || ch === '(' || ch === '<') {
      i = skipBalanced(dictStr, i, innerEnd);
      entries.set(key, dictStr.slice(valStart, i));
    } else if (ch === '/') {
      i = skipBalanced(dictStr, i, innerEnd);
      entries.set(key, '/' + decodePdfNameToken(dictStr.slice(valStart + 1, i)));
    } else {
      const t1End = skipBalanced(dictStr, i, innerEnd);
      const t1 = dictStr.slice(valStart, t1End);
      let nextPos = t1End;
      if (/^\d+$/.test(t1)) {
        const p2 = skipWsAndComments(dictStr, t1End, innerEnd);
        const t2End = skipBalanced(dictStr, p2, innerEnd);
        const t2 = dictStr.slice(p2, t2End);
        if (/^\d+$/.test(t2)) {
          const p3 = skipWsAndComments(dictStr, t2End, innerEnd);
          const t3End = skipBalanced(dictStr, p3, innerEnd);
          const t3 = dictStr.slice(p3, t3End);
          if (t3 === 'R') {
            entries.set(key, `${t1} ${t2} R`);
            i = t3End;
            continue;
          }
        }
      }
      entries.set(key, t1);
      i = nextPos;
    }
  }
  return entries;
}

function parseIndirectRef(val) {
  if (!val || typeof val !== 'string') return null;
  const m = /^\s*(\d+)\s+(\d+)\s+R\s*$/.exec(val);
  return m ? `${m[1]} ${m[2]}` : null;
}

function extractIndirectRefsFromStr(str) {
  const refs = [];
  if (!str) return refs;
  const n = str.length;
  const resync = { count: 0 };
  let i = 0;
  let prev2 = '';
  let prev1 = '';
  while (i < n && refs.length < 256) {
    const ch = str[i];
    if (isPdfWs(ch)) {
      i += 1;
      continue;
    }
    if (ch === '%') {
      i += 1;
      while (i < n && str[i] !== '\n' && str[i] !== '\r') i += 1;
      continue;
    }
    if (ch === '(') {
      i = skipLiteralStr(str, i, n, resync);
      prev2 = '';
      prev1 = '';
      continue;
    }
    if (ch === '<' && i + 1 < n && str[i + 1] === '<') {
      i += 2;
      prev2 = '';
      prev1 = '';
      continue;
    }
    if (ch === '>' && i + 1 < n && str[i + 1] === '>') {
      i += 2;
      prev2 = '';
      prev1 = '';
      continue;
    }
    if (ch === '<') {
      i = skipHexStr(str, i, n, resync);
      prev2 = '';
      prev1 = '';
      continue;
    }
    if (isPdfDelim(ch)) {
      i += 1;
      prev2 = '';
      prev1 = '';
      continue;
    }
    const start = i;
    while (i < n && !isPdfDelim(str[i])) i += 1;
    const tok = str.slice(start, i);
    if (tok === 'R' && /^\d+$/.test(prev2) && /^\d+$/.test(prev1)) {
      refs.push(`${prev2} ${prev1}`);
      prev2 = '';
      prev1 = '';
    } else {
      prev2 = prev1;
      prev1 = tok;
    }
  }
  return refs;
}

/**
 * Decode UTF-16BE hex string (ISO 32000-1 §9.10.3 destination string in `/ToUnicode` CMap).
 * Rejects lone unpaired surrogates consistently across Node and Python.
 */
function decodeCMapDestHex(hexStr) {
  const clean = hexStr.replace(/[^0-9A-Fa-f]/g, '');
  if (!clean) return '';
  if (clean.length === 2) {
    const code = parseInt(clean, 16);
    return code === 0 ? '' : String.fromCharCode(code);
  }
  const padded = clean.length % 2 === 1 ? clean + '0' : clean;
  const bytes = Buffer.from(padded, 'hex');
  if (bytes.length === 0) return '';
  const evenEnd = bytes.length - (bytes.length % 2);
  if (evenEnd === 0) return '';
  const str = UTF16BE_DECODER.decode(bytes.subarray(0, evenEnd));
  return str.replace(/\x00/g, '');
}

function incrementDestHex(hexStr, delta) {
  const clean = hexStr.replace(/[^0-9A-Fa-f]/g, '');
  if (!clean) return '';
  if (clean.length === 2) {
    const v = parseInt(clean, 16) + delta;
    if (v <= 0 || v > 0xffff) return '';
    return String.fromCharCode(v);
  }
  const padded = clean.length % 2 === 1 ? clean + '0' : clean;
  const bytes = Buffer.from(padded, 'hex');
  if (bytes.length < 2) return '';
  const evenEnd = bytes.length - (bytes.length % 2);
  const lastU16 = (bytes[evenEnd - 2] << 8) | bytes[evenEnd - 1];
  const nextU16 = lastU16 + delta;
  if (nextU16 > 0xffff) return '';
  const copy = Buffer.from(bytes.subarray(0, evenEnd));
  copy[evenEnd - 2] = (nextU16 >>> 8) & 0xff;
  copy[evenEnd - 1] = nextU16 & 0xff;
  return UTF16BE_DECODER.decode(copy).replace(/\x00/g, '');
}

/**
 * Parse an ISO 32000-1 §9.10.3 `/ToUnicode` CMap stream into a fast, strictly bounded lookup table.
 */
export function parseToUnicodeCMap(cmapText) {
  if (!cmapText || typeof cmapText !== 'string') return null;
  const src = cmapText.length > MAX_CMAP_BYTES ? cmapText.slice(0, MAX_CMAP_BYTES) : cmapText;
  if (!src.includes('bfchar') && !src.includes('bfrange') && !src.includes('codespacerange')) {
    return null;
  }

  const tokens = [];
  const n = src.length;
  let i = 0;
  while (i < n && tokens.length < 131072) {
    const ch = src[i];
    if (isPdfWs(ch)) {
      i += 1;
      continue;
    }
    if (ch === '%') {
      i += 1;
      while (i < n && src[i] !== '\n' && src[i] !== '\r') i += 1;
      continue;
    }
    if ((ch === '<' && i + 1 < n && src[i + 1] === '<') || (ch === '>' && i + 1 < n && src[i + 1] === '>')) {
      i += 2;
      continue;
    }
    if (ch === '<') {
      let j = i + 1;
      let hex = '';
      while (j < n && src[j] !== '>' && hex.length < 128) {
        if (isHexCh(src[j])) hex += src[j];
        else if (!isPdfWs(src[j])) break;
        j += 1;
      }
      if (j < n && src[j] === '>') {
        tokens.push({ t: 'hex', v: hex });
        i = j + 1;
      } else {
        i += 1;
      }
      continue;
    }
    if (ch === '[' || ch === ']') {
      tokens.push({ t: ch, v: ch });
      i += 1;
      continue;
    }
    if (ch === '(') {
      i = skipLiteralStr(src, i, n);
      continue;
    }
    const start = i;
    while (i < n && !isPdfDelim(src[i])) i += 1;
    if (i > start) tokens.push({ t: 'kw', v: src.slice(start, i) });
    else i += 1;
  }

  const codespaces = [];
  const mapByLen = new Map();
  let totalMappings = 0;

  const setMap = (byteLen, code, uni) => {
    if (!uni || totalMappings >= MAX_CMAP_MAPPINGS) return;
    let m = mapByLen.get(byteLen);
    if (!m) {
      m = new Map();
      mapByLen.set(byteLen, m);
    }
    if (!m.has(code)) totalMappings += 1;
    m.set(code, uni);
  };

  let idx = 0;
  while (idx < tokens.length) {
    const tk = tokens[idx];
    if (tk.t === 'kw' && tk.v === 'begincodespacerange') {
      idx += 1;
      while (idx + 1 < tokens.length) {
        if (tokens[idx].t === 'kw' && tokens[idx].v === 'endcodespacerange') {
          idx += 1;
          break;
        }
        if (tokens[idx].t === 'hex' && tokens[idx + 1].t === 'hex') {
          const loHex = tokens[idx].v;
          const hiHex = tokens[idx + 1].v;
          const byteLen = Math.max(1, Math.min(4, Math.ceil(Math.max(loHex.length, hiHex.length) / 2)));
          if (loHex.length <= 8 && hiHex.length <= 8) {
            const low = parseInt(loHex || '0', 16);
            const high = parseInt(hiHex || '0', 16);
            if (Number.isFinite(low) && Number.isFinite(high) && low <= high && codespaces.length < 64) {
              codespaces.push({ len: byteLen, low, high });
            }
          }
          idx += 2;
        } else {
          idx += 1;
        }
      }
      continue;
    }

    if (tk.t === 'kw' && tk.v === 'beginbfchar') {
      idx += 1;
      while (idx + 1 < tokens.length) {
        if (tokens[idx].t === 'kw' && tokens[idx].v === 'endbfchar') {
          idx += 1;
          break;
        }
        if (tokens[idx].t === 'hex' && tokens[idx + 1].t === 'hex') {
          const srcHex = tokens[idx].v;
          const dstHex = tokens[idx + 1].v;
          if (srcHex.length > 0 && srcHex.length <= 8) {
            const byteLen = Math.max(1, Math.min(4, Math.ceil(srcHex.length / 2)));
            const code = parseInt(srcHex, 16);
            const uni = decodeCMapDestHex(dstHex);
            if (Number.isFinite(code) && uni) setMap(byteLen, code, uni);
          }
          idx += 2;
        } else {
          idx += 1;
        }
      }
      continue;
    }

    if (tk.t === 'kw' && tk.v === 'beginbfrange') {
      idx += 1;
      while (idx + 2 < tokens.length) {
        if (tokens[idx].t === 'kw' && tokens[idx].v === 'endbfrange') {
          idx += 1;
          break;
        }
        if (tokens[idx].t === 'hex' && tokens[idx + 1].t === 'hex') {
          const sHex = tokens[idx].v;
          const eHex = tokens[idx + 1].v;
          const byteLen = Math.max(1, Math.min(4, Math.ceil(Math.max(sHex.length, eHex.length) / 2)));
          const sCode = sHex.length > 0 && sHex.length <= 8 ? parseInt(sHex, 16) : -1;
          const eCode = eHex.length > 0 && eHex.length <= 8 ? parseInt(eHex, 16) : -1;
          idx += 2;
          if (idx < tokens.length && tokens[idx].t === 'hex') {
            const dstHex = tokens[idx].v;
            idx += 1;
            if (sCode >= 0 && eCode >= sCode) {
              const span = Math.min(eCode - sCode + 1, MAX_BFRANGE_SPAN);
              for (let k = 0; k < span && totalMappings < MAX_CMAP_MAPPINGS; k += 1) {
                const uni = incrementDestHex(dstHex, k);
                if (uni) setMap(byteLen, sCode + k, uni);
              }
            }
          } else if (idx < tokens.length && tokens[idx].t === '[') {
            idx += 1;
            let k = 0;
            while (idx < tokens.length && tokens[idx].t !== ']') {
              if (tokens[idx].t === 'hex' && sCode >= 0 && eCode >= sCode && k < MAX_BFRANGE_SPAN) {
                if (sCode + k <= eCode) {
                  const uni = decodeCMapDestHex(tokens[idx].v);
                  if (uni) setMap(byteLen, sCode + k, uni);
                }
                k += 1;
              }
              idx += 1;
            }
            if (idx < tokens.length && tokens[idx].t === ']') idx += 1;
          }
        } else {
          idx += 1;
        }
      }
      continue;
    }

    idx += 1;
  }

  if (totalMappings === 0) return null;

  const lengthSet = new Set();
  for (const cs of codespaces) lengthSet.add(cs.len);
  for (const l of mapByLen.keys()) lengthSet.add(l);
  const lengths = Array.from(lengthSet).sort((a, b) => a - b);

  return { codespaces, mapByLen, lengths, totalMappings };
}

/**
 * Decode a raw byte sequence using a parsed `/ToUnicode` CMap with ISO 32000-1 §9.10.2 fallback
 * to `fallbackEncoding` (or standard ASCII for 1-byte non-Identity simple fonts) on unmapped codes.
 */
export function decodeCMapBytes(bytes, cmap, fallbackEncoding = null, allowAsciiSingleByteFallback = false) {
  if (!bytes || bytes.length === 0 || !cmap) return { text: '', matched: 0, fallbackCount: 0, total: 0 };
  const { codespaces, mapByLen, lengths } = cmap;
  const hasCodespaces = codespaces.length > 0;
  const out = [];
  let charLen = 0;
  let i = 0;
  let matched = 0;
  let fallbackCount = 0;
  let total = 0;
  const n = bytes.length;

  const appendOut = (s) => {
    if (!s || charLen >= MAX_DECODED_CHARS) return;
    const rem = MAX_DECODED_CHARS - charLen;
    const piece = s.length <= rem ? s : s.slice(0, rem);
    out.push(piece);
    charLen += piece.length;
  };

  while (i < n && charLen < MAX_DECODED_CHARS) {
    let consumed = 0;
    for (let li = 0; li < lengths.length; li += 1) {
      const len = lengths[li];
      if (allowAsciiSingleByteFallback && len > 1) continue;
      if (i + len > n) continue;
      let code = 0;
      for (let b = 0; b < len; b += 1) {
        code = (code * 256) + bytes[i + b];
      }
      const m = mapByLen.get(len);
      if (m && m.has(code)) {
        appendOut(m.get(code));
        matched += 1;
        total += 1;
        consumed = len;
        break;
      }
      if (hasCodespaces) {
        let inSpace = false;
        for (let ci = 0; ci < codespaces.length; ci += 1) {
          const cs = codespaces[ci];
          if (cs.len === len && code >= cs.low && code <= cs.high) {
            inSpace = true;
            break;
          }
        }
        if (inSpace) {
          total += 1;
          consumed = len;
          if (len === 1) {
            if (fallbackEncoding && fallbackEncoding[code]) {
              appendOut(fallbackEncoding[code]);
              fallbackCount += 1;
            } else if (allowAsciiSingleByteFallback && ((code >= 0x20 && code <= 0x7e) || code === 0x09 || code === 0x0a)) {
              appendOut(String.fromCharCode(code));
              fallbackCount += 1;
            }
          }
          break;
        }
      }
    }
    if (consumed > 0) {
      i += consumed;
    } else {
      const b0 = bytes[i];
      if (fallbackEncoding && fallbackEncoding[b0]) {
        appendOut(fallbackEncoding[b0]);
        fallbackCount += 1;
      } else if (allowAsciiSingleByteFallback && ((b0 >= 0x20 && b0 <= 0x7e) || b0 === 0x09 || b0 === 0x0a)) {
        appendOut(String.fromCharCode(b0));
        fallbackCount += 1;
      }
      total += 1;
      i += 1;
    }
  }
  return { text: out.join(''), matched, fallbackCount, total };
}

// --- Standard PDF Single-Byte Encodings (ISO 32000-1 Annex D) ---

const WIN_ANSI_80_9F = [
  0x20ac, 0x0081, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021,
  0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008d, 0x017d, 0x008f,
  0x0090, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
  0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0x009d, 0x017e, 0x0178,
];

const PDF_DOC_80_9F = [
  0x2022, 0x2020, 0x2021, 0x2026, 0x2014, 0x2013, 0x0192, 0x2044,
  0x2039, 0x203a, 0x2212, 0x2030, 0x201e, 0x201c, 0x201d, 0x2018,
  0x2019, 0x201a, 0x2122, 0xfb01, 0xfb02, 0x0141, 0x0152, 0x0160,
  0x0178, 0x017d, 0x0131, 0x0142, 0x0153, 0x0161, 0x017e, 0x0000,
];

const MAC_ROMAN_80_FF = [
  0x00c4, 0x00c5, 0x00c7, 0x00c9, 0x00d1, 0x00d6, 0x00dc, 0x00e1,
  0x00e0, 0x00e2, 0x00e4, 0x00e3, 0x00e5, 0x00e7, 0x00e9, 0x00e8,
  0x00ea, 0x00eb, 0x00ed, 0x00ec, 0x00ee, 0x00ef, 0x00f1, 0x00f3,
  0x00f2, 0x00f4, 0x00f6, 0x00f5, 0x00fa, 0x00f9, 0x00fb, 0x00fc,
  0x2020, 0x00b0, 0x00a2, 0x00a3, 0x00a7, 0x2022, 0x00b6, 0x00df,
  0x00ae, 0x00a9, 0x2122, 0x00b4, 0x00a8, 0x2260, 0x00c6, 0x00d8,
  0x221e, 0x00b1, 0x2264, 0x2265, 0x00a5, 0x00b5, 0x2202, 0x2211,
  0x220f, 0x03c0, 0x222b, 0x00aa, 0x00ba, 0x03a9, 0x00e6, 0x00f8,
  0x00bf, 0x00a1, 0x00ac, 0x221a, 0x0192, 0x2248, 0x2206, 0x00ab,
  0x00bb, 0x2026, 0x00a0, 0x00c0, 0x00c3, 0x00d5, 0x0152, 0x0153,
  0x2013, 0x2014, 0x201c, 0x201d, 0x2018, 0x2019, 0x00f7, 0x25ca,
  0x00ff, 0x0178, 0x2044, 0x20ac, 0x2039, 0x203a, 0xfb01, 0xfb02,
  0x2021, 0x00b7, 0x201a, 0x201e, 0x2030, 0x00c2, 0x00ca, 0x00c1,
  0x00cb, 0x00c8, 0x00cd, 0x00ce, 0x00cf, 0x00cc, 0x00d3, 0x00d4,
  0xf8ff, 0x00d2, 0x00da, 0x00db, 0x00d9, 0x0131, 0x02c6, 0x02dc,
  0x00af, 0x02d8, 0x02d9, 0x02da, 0x00b8, 0x02dd, 0x02db, 0x02c7,
];

const AGL_GLYPHS = Object.freeze({
  space: ' ', exclam: '!', quotedbl: '"', numbersign: '#', dollar: '$',
  percent: '%', ampersand: '&', quotesingle: "'", parenleft: '(', parenright: ')',
  asterisk: '*', plus: '+', comma: ',', hyphen: '-', minus: '-', period: '.',
  slash: '/', zero: '0', one: '1', two: '2', three: '3', four: '4', five: '5',
  six: '6', seven: '7', eight: '8', nine: '9', colon: ':', semicolon: ';',
  less: '<', equal: '=', greater: '>', question: '?', at: '@',
  bracketleft: '[', backslash: '\\', bracketright: ']', asciicircum: '^',
  underscore: '_', grave: '`', braceleft: '{', bar: '|', braceright: '}',
  asciitilde: '~', Euro: '\u20ac', sterling: '\u00a3', yen: '\u00a5', cent: '\u00a2',
  section: '\u00a7', paragraph: '\u00b6', copyright: '\u00a9', registered: '\u00ae',
  trademark: '\u2122', degree: '\u00b0', plusminus: '\u00b1', multiply: '\u00d7',
  divide: '\u00f7', endash: '\u2013', emdash: '\u2014', bullet: '\u2022',
  ellipsis: '\u2026', quoteleft: '\u2018', quoteright: '\u2019',
  quotedblleft: '\u201c', quotedblright: '\u201d', quotesinglbase: '\u201a',
  quotedblbase: '\u201e', guilsinglleft: '\u2039', guilsinglright: '\u203a',
  guillemotleft: '\u00ab', guillemotright: '\u00bb', dagger: '\u2020',
  daggerdbl: '\u2021', perthousand: '\u2030', fi: 'fi', fl: 'fl', ff: 'ff',
  ffi: 'ffi', ffl: 'ffl', nbspace: ' ', nonbreakingspace: ' ',
});

function buildBaseEncodingTable(baseName) {
  const table = new Array(256);
  for (let b = 0; b < 256; b += 1) {
    if (b >= 0x20 && b <= 0x7e) table[b] = String.fromCharCode(b);
    else if (b === 0x09 || b === 0x0a) table[b] = String.fromCharCode(b);
    else table[b] = '';
  }
  if (baseName === '/WinAnsiEncoding') {
    for (let b = 0x80; b <= 0x9f; b += 1) {
      const cp = WIN_ANSI_80_9F[b - 0x80];
      if (cp >= 0x20 && !(cp >= 0x80 && cp <= 0x9f)) table[b] = String.fromCharCode(cp);
    }
    for (let b = 0xa0; b <= 0xff; b += 1) table[b] = String.fromCharCode(b);
  } else if (baseName === '/PDFDocEncoding') {
    for (let b = 0x80; b <= 0x9f; b += 1) {
      const cp = PDF_DOC_80_9F[b - 0x80];
      if (cp >= 0x20) table[b] = String.fromCharCode(cp);
    }
    for (let b = 0xa1; b <= 0xff; b += 1) table[b] = String.fromCharCode(b);
    table[0xa0] = '\u20ac';
  } else if (baseName === '/MacRomanEncoding') {
    for (let b = 0x80; b <= 0xff; b += 1) {
      table[b] = String.fromCharCode(MAC_ROMAN_80_FF[b - 0x80]);
    }
  }
  return table;
}

/**
 * Decode Adobe Glyph List, `uniXXXX[YYYY]` (strictly validating UTF-16 surrogate pairs
 * identically between Node and Python), and `uXXXXX` glyph names.
 */
function glyphNameToUnicode(glyphName) {
  if (!glyphName) return '';
  const name = glyphName.startsWith('/') ? glyphName.slice(1) : glyphName;
  if (!name || name === '.notdef') return '';
  if (name.length === 1) return name;
  if (Object.prototype.hasOwnProperty.call(AGL_GLYPHS, name)) return AGL_GLYPHS[name];
  if (name.startsWith('uni') && name.length >= 7 && (name.length - 3) % 4 === 0 && /^[0-9A-Fa-f]+$/.test(name.slice(3))) {
    const units = [];
    for (let k = 3; k < name.length; k += 4) {
      units.push(parseInt(name.slice(k, k + 4), 16));
    }
    let out = '';
    for (let idx = 0; idx < units.length; idx += 1) {
      const u = units[idx];
      if (u >= 0xd800 && u <= 0xdbff) {
        if (idx + 1 < units.length && units[idx + 1] >= 0xdc00 && units[idx + 1] <= 0xdfff) {
          const cp = 0x10000 + (((u - 0xd800) << 10) | (units[idx + 1] - 0xdc00));
          out += String.fromCodePoint(cp);
          idx += 1;
        }
        // Reject lone high surrogate identically in Node & Python
      } else if (u >= 0xdc00 && u <= 0xdfff) {
        // Reject lone low surrogate identically in Node & Python
      } else if (u >= 0x20) {
        out += String.fromCharCode(u);
      }
    }
    return out;
  }
  const um = /^u([0-9A-Fa-f]{4,6})$/.exec(name);
  if (um) {
    const cp = parseInt(um[1], 16);
    if (cp >= 0x20 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) {
      return String.fromCodePoint(cp);
    }
  }
  return '';
}

function parseEncodingSpec(encVal, resolveObj) {
  if (!encVal) return null;
  if (
    encVal === '/WinAnsiEncoding' ||
    encVal === '/MacRomanEncoding' ||
    encVal === '/PDFDocEncoding' ||
    encVal === '/StandardEncoding'
  ) {
    return buildBaseEncodingTable(encVal);
  }
  if (encVal === '/Identity-H' || encVal === '/Identity-V') return null;

  const dictStr = encVal.startsWith('<<') ? encVal : resolveObj(encVal);
  if (!dictStr || !dictStr.includes('<<')) return null;
  const d = parsePdfDictEntries(dictStr);
  const baseName = d.get('BaseEncoding') || '/WinAnsiEncoding';
  const diffStr = d.get('Differences');
  if (!diffStr && !d.get('BaseEncoding')) return null;

  const table = buildBaseEncodingTable(baseName);
  if (diffStr && diffStr.startsWith('[')) {
    const inner = diffStr.slice(1, diffStr.endsWith(']') ? -1 : diffStr.length);
    let i = 0;
    const n = inner.length;
    let code = 0;
    let count = 0;
    while (i < n && count < 512) {
      i = skipWsAndComments(inner, i, n);
      if (i >= n) break;
      if (inner[i] === '/') {
        const s = i + 1;
        i += 1;
        while (i < n && !isPdfDelim(inner[i])) i += 1;
        const gName = decodePdfNameToken(inner.slice(s, i));
        if (code >= 0 && code <= 255) {
          const uni = glyphNameToUnicode(gName);
          if (uni) table[code] = uni;
        }
        code += 1;
        count += 1;
      } else {
        const s = i;
        while (i < n && !isPdfDelim(inner[i])) i += 1;
        const tok = inner.slice(s, i);
        if (/^\d+$/.test(tok)) {
          code = parseInt(tok, 10);
        } else if (i === s) {
          i += 1;
        }
      }
    }
  }
  return table;
}

/**
 * Index top-level `N G obj ... endobj` objects from `nonStreamLatin1` (supporting `%comment`
 * delimiters between tokens per ISO 32000-1) and unpack PDF 1.5+ `/Type /ObjStm` compressed
 * object streams (with comment-safe header parsing and non-monotonic offset sorting).
 */
function indexPdfObjects(nonStreamLatin1, streamEntries, capState = { hitCap: false }) {
  const objMap = new Map();
  const resyncState = { count: 0 };
  const n = nonStreamLatin1.length;
  let i = 0;

  while (i < n) {
    const ch = nonStreamLatin1[i];
    if (isPdfWs(ch)) {
      i += 1;
      continue;
    }
    if (ch === '%') {
      i += 1;
      while (i < n && nonStreamLatin1[i] !== '\n' && nonStreamLatin1[i] !== '\r') i += 1;
      continue;
    }
    if (ch === '(') {
      i = skipLiteralStr(nonStreamLatin1, i, n, resyncState);
      continue;
    }
    if (ch === '<' && i + 1 < n && nonStreamLatin1[i + 1] === '<') {
      i = skipBalanced(nonStreamLatin1, i, n, resyncState);
      continue;
    }
    if (ch === '<') {
      i = skipHexStr(nonStreamLatin1, i, n, resyncState);
      continue;
    }
    if (ch >= '0' && ch <= '9') {
      const nStart = i;
      while (i < n && nonStreamLatin1[i] >= '0' && nonStreamLatin1[i] <= '9') i += 1;
      if (i < n && (isPdfWs(nonStreamLatin1[i]) || nonStreamLatin1[i] === '%')) {
        const objNum = nonStreamLatin1.slice(nStart, i);
        const gStart = skipWsAndComments(nonStreamLatin1, i, n);
        let gEnd = gStart;
        while (gEnd < n && nonStreamLatin1[gEnd] >= '0' && nonStreamLatin1[gEnd] <= '9') gEnd += 1;
        if (gEnd > gStart && gEnd < n && (isPdfWs(nonStreamLatin1[gEnd]) || nonStreamLatin1[gEnd] === '%')) {
          const genNum = nonStreamLatin1.slice(gStart, gEnd);
          const kwStart = skipWsAndComments(nonStreamLatin1, gEnd, n);
          if (
            nonStreamLatin1.startsWith('obj', kwStart) &&
            (kwStart + 3 >= n || isPdfDelim(nonStreamLatin1[kwStart + 3]))
          ) {
            if (objMap.size >= MAX_INDEXED_OBJS) {
              capState.hitCap = true;
              break;
            }
            const bodyStart = skipWsAndComments(nonStreamLatin1, kwStart + 3, n);
            let p = bodyStart;
            const scanCap = Math.min(n, bodyStart + MAX_OBJ_BODY_CHARS);
            let bodyEnd = scanCap;
            let foundEndObj = false;
            while (p < scanCap) {
              const pc = nonStreamLatin1[p];
              if (pc === '%') {
                p += 1;
                while (p < scanCap && nonStreamLatin1[p] !== '\n' && nonStreamLatin1[p] !== '\r') p += 1;
                continue;
              }
              if (pc === '(') {
                p = skipLiteralStr(nonStreamLatin1, p, scanCap, resyncState);
                continue;
              }
              if (pc === '<' && p + 1 < scanCap && nonStreamLatin1[p + 1] === '<') {
                p = skipBalanced(nonStreamLatin1, p, scanCap, resyncState);
                continue;
              }
              if (pc === '<') {
                p = skipHexStr(nonStreamLatin1, p, scanCap, resyncState);
                continue;
              }
              if (
                nonStreamLatin1.startsWith('endobj', p) &&
                (p === bodyStart || isPdfDelim(nonStreamLatin1[p - 1])) &&
                (p + 6 >= n || isPdfDelim(nonStreamLatin1[p + 6]))
              ) {
                bodyEnd = p;
                foundEndObj = true;
                break;
              }
              p += 1;
            }
            if (!foundEndObj && scanCap < n) {
              capState.hitCap = true;
            }
            objMap.set(`${objNum} ${genNum}`, nonStreamLatin1.slice(bodyStart, bodyEnd).trim());
            i = foundEndObj ? bodyEnd + 6 : bodyEnd;
            continue;
          }
        }
      }
      continue;
    }
    i += 1;
  }

  // Unpack PDF 1.5+ /Type /ObjStm compressed object streams (dict-parsed, comment-safe & sorted offsets)
  if (Array.isArray(streamEntries)) {
    for (const se of streamEntries) {
      if (!se || !se.dict || !se.content) continue;
      if (!se.dict.includes('ObjStm') && !se.dict.includes('#')) continue;
      const d = parsePdfDictEntries(se.dict);
      if (d.get('Type') !== '/ObjStm') continue;
      const count = Number(d.get('N'));
      const first = Number(d.get('First'));
      if (
        !Number.isSafeInteger(count) || count <= 0 || count > MAX_OBJSTM_ENTRIES ||
        !Number.isSafeInteger(first) || first <= 0 || first > se.content.length
      ) {
        if (Number.isSafeInteger(count) && count > MAX_OBJSTM_ENTRIES) capState.hitCap = true;
        continue;
      }
      // Extract integer pairs from header [0, first) skipping %comments cleanly
      const hdrNums = [];
      let hi = 0;
      while (hi < first && hdrNums.length < count * 2) {
        hi = skipWsAndComments(se.content, hi, first);
        if (hi >= first) break;
        const hs = hi;
        while (hi < first && se.content[hi] >= '0' && se.content[hi] <= '9') hi += 1;
        if (hi > hs) {
          hdrNums.push(se.content.slice(hs, hi));
        } else {
          hi += 1;
        }
      }
      const pairs = [];
      for (let p = 0; p + 1 < hdrNums.length && pairs.length < count; p += 2) {
        pairs.push({ objNum: hdrNums[p], off: Number(hdrNums[p + 1]) });
      }
      // Sort offsets to derive accurate end boundaries even when ObjStm offsets are non-monotonic
      const sortedOffs = Array.from(new Set(pairs.map((x) => x.off))).sort((a, b) => a - b);
      const nextOffMap = new Map();
      for (let oi = 0; oi < sortedOffs.length; oi += 1) {
        nextOffMap.set(sortedOffs[oi], oi + 1 < sortedOffs.length ? first + sortedOffs[oi + 1] : se.content.length);
      }
      for (let k = 0; k < pairs.length; k += 1) {
        if (objMap.size >= MAX_INDEXED_OBJS) {
          capState.hitCap = true;
          break;
        }
        const startOff = first + pairs[k].off;
        const endOff = nextOffMap.get(pairs[k].off) ?? se.content.length;
        if (startOff >= first && endOff >= startOff && endOff <= se.content.length) {
          const body = se.content.slice(startOff, Math.min(endOff, startOff + MAX_OBJ_BODY_CHARS)).trim();
          if (body) objMap.set(`${pairs[k].objNum} 0`, body);
        }
      }
    }
  }

  return objMap;
}

/**
 * Build a per-document PDF font & `/ToUnicode` CMap context from already-scanned stream info.
 * Zero extra zlib inflation — reuses `streamEntries` & `streamByObj` from `inspectPdfStreams`.
 */
export function buildPdfFontContext(nonStreamLatin1, streamEntries, streamByObj) {
  const empty = {
    hasCMapFonts: false,
    cmapFontsCount: 0,
    encodedFontsCount: 0,
    hitCap: false,
    globalFonts: new Map(),
    streamFontsByObjKey: new Map(),
    contentStreamObjKeys: new Set(),
    objMap: new Map(),
  };
  if (!nonStreamLatin1) return empty;

  const capState = { hitCap: false };
  const objMap = indexPdfObjects(nonStreamLatin1, streamEntries, capState);

  const resolveObj = (val, depth = 0, seen = null) => {
    if (!val || depth > MAX_REF_DEPTH) return null;
    const ref = parseIndirectRef(val);
    if (!ref) return val;
    const visited = seen || new Set();
    if (visited.has(ref)) return null;
    visited.add(ref);
    const body = objMap.get(ref);
    if (!body) return null;
    const nested = parseIndirectRef(body);
    return nested ? resolveObj(body, depth + 1, visited) : body;
  };

  const fontCache = new Map();
  let parsedCMapsCount = 0;
  let cmapFontsCount = 0;
  let encodedFontsCount = 0;

  const parseFontDict = (fontVal, cacheKey = null) => {
    const ref = parseIndirectRef(fontVal);
    const key = cacheKey || ref;
    if (key && fontCache.has(key)) return fontCache.get(key);
    const body = ref ? objMap.get(ref) : fontVal;
    if (!body || !body.includes('<<')) {
      if (key) fontCache.set(key, BASE14_PASSTHROUGH_FONT);
      return BASE14_PASSTHROUGH_FONT;
    }
    const d = parsePdfDictEntries(body);
    let toUnicode = null;
    const tuVal = d.get('ToUnicode');
    if (tuVal) {
      const tuRef = parseIndirectRef(tuVal);
      if (tuRef && streamByObj && streamByObj.has(tuRef)) {
        if (parsedCMapsCount >= MAX_CMAPS_PER_PDF) {
          capState.hitCap = true;
        } else {
          const st = streamByObj.get(tuRef);
          if (st && st.content) {
            toUnicode = parseToUnicodeCMap(st.content);
            if (toUnicode) parsedCMapsCount += 1;
          }
        }
      }
    }
    const encVal = d.get('Encoding');
    const encoding = parseEncodingSpec(encVal, resolveObj);
    const subtype = d.get('Subtype') || '';
    const isIdentity = encVal === '/Identity-H' || encVal === '/Identity-V' || subtype === '/Type0';
    if (!toUnicode && !encoding) {
      if (key) fontCache.set(key, BASE14_PASSTHROUGH_FONT);
      return BASE14_PASSTHROUGH_FONT;
    }
    const decoder = {
      toUnicode,
      encoding,
      subtype,
      isIdentity,
      isPassthrough: false,
    };
    if (toUnicode) cmapFontsCount += 1;
    else if (encoding) encodedFontsCount += 1;
    if (key) fontCache.set(key, decoder);
    return decoder;
  };

  const extractFontsFromResources = (resVal) => {
    const fonts = new Map();
    if (!resVal) return fonts;
    const resBody = resolveObj(resVal);
    if (!resBody || !resBody.includes('<<')) return fonts;
    const resDict = parsePdfDictEntries(resBody);
    const fontVal = resDict.get('Font');
    if (!fontVal) return fonts;
    const fontBody = resolveObj(fontVal);
    if (!fontBody || !fontBody.includes('<<')) return fonts;
    const fontDict = parsePdfDictEntries(fontBody);
    for (const [fName, fRef] of fontDict.entries()) {
      fonts.set('/' + fName, parseFontDict(fRef));
    }
    return fonts;
  };

  const resolvePageFonts = (pageDict) => {
    const merged = new Map();
    const chain = [];
    let curDict = pageDict;
    const seenParents = new Set();
    for (let hop = 0; hop < MAX_PARENT_HOPS && curDict; hop += 1) {
      chain.push(curDict);
      const parentVal = curDict.get('Parent');
      const pRef = parseIndirectRef(parentVal);
      if (!pRef || seenParents.has(pRef)) break;
      seenParents.add(pRef);
      const pBody = objMap.get(pRef);
      if (!pBody || !pBody.includes('<<')) break;
      curDict = parsePdfDictEntries(pBody);
    }
    for (let k = chain.length - 1; k >= 0; k -= 1) {
      const resVal = chain[k].get('Resources');
      if (resVal) {
        const fMap = extractFontsFromResources(resVal);
        // Child page /Font overrides ancestor /Parent (including Base-14 passthrough resetting a CMap!)
        for (const [fk, fv] of fMap.entries()) merged.set(fk, fv);
      }
    }
    return merged;
  };

  const globalFonts = new Map();
  const streamFontsByObjKey = new Map();
  const contentStreamObjKeys = new Set();

  for (const [objKey, body] of objMap.entries()) {
    if (!body || !body.includes('<<')) continue;
    const d = parsePdfDictEntries(body);
    const type = d.get('Type') || '';
    const subtype = d.get('Subtype') || '';

    if (type === '/Page' || d.has('Contents')) {
      const pageFonts = resolvePageFonts(d);
      for (const [fk, fv] of pageFonts.entries()) {
        if (!fv.isPassthrough && !globalFonts.has(fk)) globalFonts.set(fk, fv);
      }
      const contentsVal = d.get('Contents');
      if (contentsVal) {
        const singleRef = parseIndirectRef(contentsVal);
        if (singleRef) {
          contentStreamObjKeys.add(singleRef);
          if (pageFonts.size > 0) streamFontsByObjKey.set(singleRef, pageFonts);
        } else {
          const resolvedContents = resolveObj(contentsVal) || contentsVal;
          const refs = extractIndirectRefsFromStr(resolvedContents);
          for (const r of refs) {
            contentStreamObjKeys.add(r);
            if (pageFonts.size > 0) streamFontsByObjKey.set(r, pageFonts);
          }
        }
      }
    } else if (subtype === '/Form') {
      contentStreamObjKeys.add(objKey);
      const resVal = d.get('Resources');
      if (resVal) {
        const formFonts = extractFontsFromResources(resVal);
        if (formFonts.size > 0) {
          streamFontsByObjKey.set(objKey, formFonts);
          for (const [fk, fv] of formFonts.entries()) {
            if (!fv.isPassthrough && !globalFonts.has(fk)) globalFonts.set(fk, fv);
          }
        }
      }
    } else if (d.has('AP')) {
      const apVal = resolveObj(d.get('AP')) || d.get('AP');
      const hop1 = extractIndirectRefsFromStr(apVal);
      for (const r of hop1) {
        contentStreamObjKeys.add(r);
        const sub = objMap.get(r);
        if (sub && sub.includes('<<')) {
          for (const r2 of extractIndirectRefsFromStr(sub)) {
            contentStreamObjKeys.add(r2);
          }
        }
      }
    } else if (d.has('Font')) {
      const fMap = extractFontsFromResources(body);
      for (const [fk, fv] of fMap.entries()) {
        if (!fv.isPassthrough && !globalFonts.has(fk)) globalFonts.set(fk, fv);
      }
    }
  }

  return {
    hasCMapFonts: cmapFontsCount > 0,
    cmapFontsCount,
    encodedFontsCount,
    hitCap: capState.hitCap,
    globalFonts,
    streamFontsByObjKey,
    contentStreamObjKeys,
    objMap,
  };
}

function hasBomOrUnicodeTagBytes(bytes) {
  if (!bytes || bytes.length < 2) return false;
  if ((bytes[0] === 0xfe && bytes[1] === 0xff) || (bytes[0] === 0xff && bytes[1] === 0xfe)) return true;
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) return true;
  for (let i = 0; i + 3 < bytes.length; i += 2) {
    if (bytes[i] === 0xdb && bytes[i + 1] === 0x40 && bytes[i + 2] === 0xdc && bytes[i + 3] <= 0x7f) return true;
  }
  for (let i = 0; i + 3 < bytes.length; i += 1) {
    if (
      bytes[i] === 0xf3 &&
      bytes[i + 1] === 0xa0 &&
      (bytes[i + 2] === 0x80 || bytes[i + 2] === 0x81) &&
      bytes[i + 3] >= 0x80 &&
      bytes[i + 3] <= 0xbf
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Decode a PDF content-stream string's raw byte array using the active `/Tf` font's
 * `/ToUnicode` CMap or `/Encoding` table. Returns `null` when no font-specific decoding
 * applies (or when BOM / Unicode-Tag steganography bytes are present) so callers fall back
 * to standard UTF-16BE / UTF-8 / ASCII / `<hex>` decoding.
 */
export function decodePdfBytesWithFont(bytes, activeFont, trimResult = true) {
  if (!activeFont || activeFont.isPassthrough || !bytes || bytes.length === 0) return null;
  if (hasBomOrUnicodeTagBytes(bytes)) return null;

  if (activeFont.toUnicode) {
    const allowAsciiFallback = !activeFont.isIdentity;
    const { text, matched, fallbackCount } = decodeCMapBytes(
      bytes,
      activeFont.toUnicode,
      activeFont.encoding || null,
      allowAsciiFallback
    );
    if (matched > 0 || fallbackCount > 0) {
      const cleaned = text.replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '');
      const out = trimResult ? cleaned.trim() : cleaned;
      if (out.length > 0) return out;
      // Never let a partial whitespace-only CMap erase a string containing printable bytes
      for (let k = 0; k < bytes.length; k += 1) {
        if (bytes[k] >= 0x21 && bytes[k] <= 0x7e) return null;
      }
      return out;
    }
    return null;
  }

  if (activeFont.encoding) {
    let out = '';
    for (let i = 0; i < bytes.length && out.length < MAX_DECODED_CHARS; i += 1) {
      const mapped = activeFont.encoding[bytes[i]] || '';
      if (mapped) {
        const rem = MAX_DECODED_CHARS - out.length;
        out += mapped.length <= rem ? mapped : mapped.slice(0, rem);
      }
    }
    return trimResult ? out.trim() : out;
  }

  return null;
}

/**
 * Check whether a PDF stream dictionary claims to be a binary font/image asset.
 * NEVER skip a stream solely from this dict flag — always combine with `isSafeToSkipBinaryStream`!
 */
export function isPdfBinaryAssetStreamDict(normDict) {
  if (!normDict) return false;
  if (/\/Type[ \t\r\n\f\0]{0,16}\/(?:ObjStm|Metadata|XRef)(?![A-Za-z0-9_])/.test(normDict)) return false;
  if (/\/Subtype[ \t\r\n\f\0]{0,16}\/(?:Form|XML)(?![A-Za-z0-9_])/.test(normDict)) return false;
  if (/\/Subtype[ \t\r\n\f\0]{0,16}\/(?:Image|Type1C|CIDFontType0C|OpenType)(?![A-Za-z0-9_])/.test(normDict)) return true;
  if (/\/Length1(?=[ \t\r\n\f\0]|$)/.test(normDict)) return true;
  return false;
}

/**
 * Strictly O(N) linear single-pass probe (zero regex backtracking, zero window truncation):
 * returns `true` if `content` contains PDF text-showing operators (`BT` followed anywhere by
 * `Tj`/`TJ`/`'`/`"`) or a filled rectangle path (`<num> re` followed anywhere by `f`/`F`/`f*`/`B`/`B*`/`b`/`b*`).
 */
export function hasPdfContentOperatorsLinear(content) {
  if (!content) return false;
  const n = content.length;
  const resync = { count: 0 };
  let i = 0;
  let sawBT = false;
  let sawNumRe = false;
  let prevTokWasNum = false;
  while (i < n) {
    const ch = content[i];
    if (isPdfWs(ch)) {
      i += 1;
      continue;
    }
    if (ch === '%') {
      i += 1;
      while (i < n && content[i] !== '\n' && content[i] !== '\r') i += 1;
      continue;
    }
    if (ch === '(') {
      i = skipLiteralStr(content, i, n, resync);
      prevTokWasNum = false;
      continue;
    }
    if (ch === '<' && i + 1 < n && content[i + 1] === '<') {
      i += 2;
      prevTokWasNum = false;
      continue;
    }
    if (ch === '>' && i + 1 < n && content[i + 1] === '>') {
      i += 2;
      prevTokWasNum = false;
      continue;
    }
    if (ch === '<') {
      i = skipHexStr(content, i, n, resync);
      prevTokWasNum = false;
      continue;
    }
    if (isPdfDelim(ch)) {
      i += 1;
      prevTokWasNum = false;
      continue;
    }
    const start = i;
    while (i < n && !isPdfDelim(content[i])) i += 1;
    const tok = content.slice(start, i);
    if (tok === 'BT') {
      sawBT = true;
      prevTokWasNum = false;
    } else if (sawBT && (tok === 'Tj' || tok === 'TJ' || tok === "'" || tok === '"')) {
      return true;
    } else if (tok === 're' && prevTokWasNum) {
      sawNumRe = true;
      prevTokWasNum = false;
    } else if (sawNumRe && (tok === 'f' || tok === 'F' || tok === 'f*' || tok === 'B' || tok === 'B*' || tok === 'b' || tok === 'b*')) {
      return true;
    } else {
      const c0 = tok.charCodeAt(0);
      prevTokWasNum = (c0 >= 48 && c0 <= 57) || c0 === 43 || c0 === 45 || c0 === 46;
    }
  }
  return false;
}

function hasBinaryBytesInPrefix(content) {
  const cap = Math.min(content.length, 4096);
  for (let i = 0; i < cap; i += 1) {
    const c = content.charCodeAt(i);
    if (c < 0x09 || (c >= 0x0e && c <= 0x1f) || c === 0x7f || c >= 0x80) {
      return true;
    }
  }
  return false;
}

/**
 * Defense-in-depth binary-asset skip guard (fixes QA-GATE-01 P0-01 & R2-P0-01):
 * A stream is ONLY skipped as a binary font/image blob when ALL hold:
 * 1) Dict declares binary font/image asset (`entry.isBinaryAsset`),
 * 2) Stream has a valid indirect `objKey` AND is NOT referenced as a `/Page /Contents`, `/Form`, or `/AP` stream,
 * 3) Stream actually contains binary bytes (pure printable-ASCII streams are never skipped), AND
 * 4) Linear O(N) scan finds zero PDF `BT ... (Tj|TJ|'|\")` or `<num> re ... f` content-stream operators.
 */
export function isSafeToSkipBinaryStream(entry, fontCtx) {
  if (!entry || !entry.isBinaryAsset) return false;
  if (!entry.objKey) return false;
  if (fontCtx && fontCtx.contentStreamObjKeys && fontCtx.contentStreamObjKeys.has(entry.objKey)) {
    return false;
  }
  const content = entry.content || '';
  if (!hasBinaryBytesInPrefix(content)) {
    return false;
  }
  if (hasPdfContentOperatorsLinear(content)) {
    return false;
  }
  return true;
}

export {
  decodePdfNameToken,
  parsePdfDictEntries,
  indexPdfObjects,
};
