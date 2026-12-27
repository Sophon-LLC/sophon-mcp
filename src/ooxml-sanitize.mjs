/**
 * Zero-dependency Deterministic OOXML (.docx / .xlsx / .pptx) Safe Sanitizer & Outbound Remediator.
 *
 * Copy-only, non-destructive, fail-closed, linear O(N) stack-based XML & OPC sanitizer with:
 * - Zero external runtime dependencies (built-in node:crypto & node:zlib only)
 * - Mandatory fail-closed pre-flight validation (rejects Zip-Slip, duplicate ZIP shadowing,
 *   encrypted OLE2/ZIP, ZIP bombs, and uninspected entries before writing a byte)
 * - Optional SHA-256 optimistic concurrency guard (`if_match_sha256`)
 * - Lossless byte-for-byte preservation of untouched media/theme/style/chart/binary parts
 * - Deterministic reproducible PKWARE ZIP output (fixed DOS timestamp, IEEE 802.3 CRC-32)
 * - Universal OPC consistency pass pruning orphaned `.rels` and `[Content_Types].xml` overrides
 * - Built-in closed-loop Before-vs-After security re-audit (`verify_after: true`)
 *
 * MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
 */

import crypto from 'node:crypto';
import zlib from 'node:zlib';
import {
  OOXML_ENGINE_VERSION,
  MAX_OOXML_BYTES,
  auditOoxmlBuffer,
  decodeXmlEntities,
  normalizeZipPath,
  resolveInternalRelTarget,
  parseTagAttrs,
  isActiveBooleanTag,
} from './ooxml-audit.mjs';

export const SANITIZE_ENGINE_VERSION = OOXML_ENGINE_VERSION;
export const VALID_SANITIZE_PRESETS = Object.freeze(['external_share', 'rag_clean', 'strict_clean']);
export const VALID_REDLINE_MODES = Object.freeze(['accept_all', 'reject_all', 'keep']);

const MAX_ZIP_ENTRIES = 2000;
const MAX_XML_ENTRY_BYTES = 4 * 1024 * 1024;
const MAX_BINARY_ENTRY_BYTES = 8 * 1024 * 1024;
const MAX_TOTAL_ARCHIVE_UNCOMPRESSED = 32 * 1024 * 1024;
const TEXT_PART_EXT_RE = /\.(xml|rels|vml|txt|csv|htm|html|json)$/i;

const DANGEROUS_WORD_FIELD_RE = /^\s*(?:DDEAUTO|DDE|INCLUDETEXT|INCLUDEPICTURE|IMPORT|LINK)\b/i;
const DANGEROUS_EXCEL_DDE_RE =
  /(?:^|[=+\-*/^&@(,\s])(?:cmd|powershell|pwsh|mshta|msexcel|winword|calc|rundll32|wscript|cscript|regsvr32|certutil|bitsadmin)\s*\||(?:(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{1,128}|'[^']{1,120}'|"[^"]{1,120}")\s*\|\s*(?:[A-Za-z0-9_./\\:-]{1,256}|'[^']{1,240}'|"[^"]{1,240}")\s*!/i;
const DANGEROUS_EXCEL_FUNC_RE = /\b(?:WEBSERVICE|FILTERXML|RTD|CALL|REGISTER\.ID)\s*\(/i;
const DANGEROUS_URI_SCHEME_RE = /^(?:file:|smb:|ftp:|javascript:|vbscript:|data:|ms-msdt:|mhtml:|search-ms:|cmd:|[/\\]{2})/i;

const CORE_META_PII_FIELDS = new Set([
  'creator',
  'lastmodifiedby',
  'title',
  'subject',
  'description',
  'keywords',
  'category',
  'contentstatus',
  'lastprinted',
]);
const APP_META_PII_FIELDS = new Set(['company', 'manager', 'template', 'hyperlinkbase']);

const WORD_CHANGE_META_DROP = new Set([
  'rprchange',
  'pprchange',
  'sectprchange',
  'tblprchange',
  'tcprchange',
  'trprchange',
  'tblgridchange',
  'numberingchange',
  'tblprexchange',
  'customxmldelrangestart',
  'customxmldelrangeend',
  'customxmlinsrangestart',
  'customxmlinsrangeend',
  'customxmlmovefromrangestart',
  'customxmlmovefromrangeend',
  'customxmlmovetorangestart',
  'customxmlmovetorangeend',
  'movefromrangestart',
  'movefromrangeend',
  'movetorangestart',
  'movetorangeend',
]);

const MACRO_CONTENT_TYPE_DOWNGRADE = Object.freeze({
  'application/vnd.ms-word.document.macroenabled.main+xml':
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml',
  'application/vnd.ms-word.template.macroenabledtemplate.main+xml':
    'application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml',
  'application/vnd.ms-excel.sheet.macroenabled.main+xml':
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml',
  'application/vnd.ms-excel.template.macroenabled.main+xml':
    'application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml',
  'application/vnd.ms-powerpoint.presentation.macroenabled.main+xml':
    'application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml',
  'application/vnd.ms-powerpoint.slideshow.macroenabled.main+xml':
    'application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml',
  'application/vnd.ms-powerpoint.template.macroenabled.main+xml':
    'application/vnd.openxmlformats-officedocument.presentationml.template.main+xml',
});

const INVISIBLE_STEALTH_RE =
  /[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]|[\udb40][\udc00-\udc7f]/g;

const NUMERIC_ENTITY_RE = /&#([xX][0-9a-fA-F]+|[0-9]+);/g;
const CUSTOM_NAMED_ENTITY_RE = /&([^#\s&;<>'"=][^\s&;<>'"=]*);/g;
const PREDEFINED_XML_ENTITIES = new Set(['amp', 'lt', 'gt', 'quot', 'apos']);

function isStealthCodepoint(cp) {
  return (
    cp === 0x00ad ||
    cp === 0x061c ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x2064) ||
    (cp >= 0x2066 && cp <= 0x2069) ||
    cp === 0xfeff ||
    (cp >= 0xe0000 && cp <= 0xe007f)
  );
}

function stripStealthNumericEntitiesLinear(str) {
  if (!str || !str.includes('&#')) return { text: str, removed: 0 };
  const outChars = [];
  const ampStack = []; // { pos, stage: 0=&, 1=&#, 2=&#x, 3=digits, isHex, value, sigLen, overflow }
  let removed = 0;

  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (ch === '&') {
      ampStack.push({ pos: outChars.length, stage: 0, isHex: false, value: 0, sigLen: 0, overflow: false });
      outChars.push(ch);
      continue;
    }
    outChars.push(ch);
    if (ampStack.length === 0) continue;

    const top = ampStack[ampStack.length - 1];
    if (top.stage === 0) {
      if (ch === '#') top.stage = 1;
      else ampStack.length = 0;
    } else if (top.stage === 1) {
      if (ch === 'x' || ch === 'X') {
        top.isHex = true;
        top.stage = 2;
      } else if (ch >= '0' && ch <= '9') {
        top.isHex = false;
        top.stage = 3;
        const d = ch.charCodeAt(0) - 48;
        if (d !== 0) {
          top.value = d;
          top.sigLen = 1;
        }
      } else {
        ampStack.length = 0;
      }
    } else if (ch === ';') {
      if (top.stage === 3 && !top.overflow && isStealthCodepoint(top.value)) {
        ampStack.pop();
        outChars.length = top.pos;
        removed += 1;
      } else {
        ampStack.length = 0;
      }
    } else {
      let d = -1;
      const code = ch.charCodeAt(0);
      if (code >= 48 && code <= 57) d = code - 48;
      else if (top.isHex && code >= 65 && code <= 70) d = code - 55;
      else if (top.isHex && code >= 97 && code <= 102) d = code - 87;

      if (d !== -1) {
        top.stage = 3;
        if (top.sigLen > 0 || d !== 0) {
          top.sigLen += 1;
          if (top.sigLen > (top.isHex ? 6 : 7)) {
            top.overflow = true;
          } else {
            top.value = top.value * (top.isHex ? 16 : 10) + d;
          }
        }
      } else {
        ampStack.length = 0;
      }
    }
  }
  return { text: removed > 0 ? outChars.join('') : str, removed };
}

function stripInvisibleStealthFromXmlFragment(str, stats, { decodeEntities = true } = {}) {
  if (!str) return str;
  let totalRemoved = 0;
  let out = str.replace(INVISIBLE_STEALTH_RE, () => {
    totalRemoved += 1;
    return '';
  });
  if (decodeEntities && out.includes('&#')) {
    const entRes = stripStealthNumericEntitiesLinear(out);
    out = entRes.text;
    totalRemoved += entRes.removed;
  }
  if (stats && totalRemoved > 0) stats.invisibleUnicodeStripped += totalRemoved;
  return out;
}

function escapeCoalescedCdataEndInText(xml) {
  if (!xml || !xml.includes(']]>')) return xml;
  const tokens = tokenizeXmlLinear(xml);
  const out = [];
  let pendingText = '';
  const flush = () => {
    if (!pendingText) return;
    out.push(pendingText.includes(']]>') ? pendingText.replace(/\]\]>/g, ']]&gt;') : pendingText);
    pendingText = '';
  };
  for (const tk of tokens) {
    if (tk.type === 'text') {
      pendingText += tk.raw;
    } else {
      flush();
      out.push(tk.raw);
    }
  }
  flush();
  return out.join('');
}

function escapeCustomNamedEntities(str) {
  if (!str || !str.includes('&')) return str;
  return str.replace(CUSTOM_NAMED_ENTITY_RE, (m, name) => (PREDEFINED_XML_ENTITIES.has(name) ? m : `&amp;${name};`));
}

function stripStealthInsideTagAttrValues(rawTag, stats, escapeCustomEnts = false) {
  if (!rawTag) return rawTag;
  return rawTag.replace(/"[^"]*"|'[^']*'/g, (quoted) => {
    const q = quoted[0];
    let inner = quoted.slice(1, -1);
    if (stats) inner = stripInvisibleStealthFromXmlFragment(inner, stats, { decodeEntities: true });
    if (escapeCustomEnts) inner = escapeCustomNamedEntities(inner);
    return q + inner + q;
  });
}

/* ==================== IEEE 802.3 CRC-32 & Zero-Dep PKWARE ZIP Reader/Writer ==================== */

const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32Buf(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function isUnsafeZipPath(rawName) {
  if (!rawName || rawName.includes('\0')) return true;
  if (rawName.startsWith('/') || rawName.startsWith('\\')) return true;
  if (/^[A-Za-z]:/.test(rawName)) return true;
  return rawName.split(/[\\/]+/).some((p) => p === '..');
}

function findEocdOffset(buf) {
  const minPos = Math.max(0, buf.length - 65557);
  for (let pos = buf.length - 22; pos >= minPos; pos -= 1) {
    if (buf.readUInt32LE(pos) === 0x06054b50) {
      const commentLen = buf.readUInt16LE(pos + 20);
      if (pos + 22 + commentLen === buf.length) return pos;
    }
  }
  return -1;
}

function readSafeBigU64(buf, offset) {
  const v = buf.readBigUInt64LE(offset);
  return v > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(v);
}

function parseZip64Extra(extraBuf, needUncomp, needComp, needLocalOff) {
  const res = {};
  let pos = 0;
  while (pos + 4 <= extraBuf.length) {
    const headerId = extraBuf.readUInt16LE(pos);
    const dataSize = extraBuf.readUInt16LE(pos + 2);
    pos += 4;
    if (pos + dataSize > extraBuf.length) break;
    if (headerId === 0x0001) {
      let p = pos;
      const end = pos + dataSize;
      if (needUncomp && p + 8 <= end) { res.uncompSize = readSafeBigU64(extraBuf, p); p += 8; }
      if (needComp && p + 8 <= end) { res.compSize = readSafeBigU64(extraBuf, p); p += 8; }
      if (needLocalOff && p + 8 <= end) { res.localOffset = readSafeBigU64(extraBuf, p); }
      break;
    }
    pos += dataSize;
  }
  return res;
}

function decodeXmlBytesToUtf8(buf) {
  if (!buf || buf.length === 0) return { text: '', wasUtf16: false };
  let txt;
  let wasUtf16 = false;
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    txt = buf.subarray(2).toString('utf16le');
    wasUtf16 = true;
  } else if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const body = buf.subarray(2);
    const swapped = Buffer.allocUnsafe(body.length - (body.length % 2));
    for (let i = 0; i + 1 < body.length; i += 2) {
      swapped[i] = body[i + 1];
      swapped[i + 1] = body[i];
    }
    txt = swapped.toString('utf16le');
    wasUtf16 = true;
  } else if (buf.length >= 4 && buf[0] === 0x3c && buf[1] === 0x00 && buf[3] === 0x00) {
    txt = buf.toString('utf16le');
    wasUtf16 = true;
  } else if (buf.length >= 4 && buf[0] === 0x00 && buf[1] === 0x3c && buf[2] === 0x00) {
    const swapped = Buffer.allocUnsafe(buf.length - (buf.length % 2));
    for (let i = 0; i + 1 < buf.length; i += 2) {
      swapped[i] = buf[i + 1];
      swapped[i + 1] = buf[i];
    }
    txt = swapped.toString('utf16le');
    wasUtf16 = true;
  } else {
    txt = buf.toString('utf8');
  }
  if (txt.charCodeAt(0) === 0xfeff) txt = txt.slice(1);
  if (wasUtf16) {
    txt = txt.replace(/(<\?xml\b[^?]*\bencoding\s*=\s*["'])utf-16(?:le|be)?(["'])/i, '$1UTF-8$2');
  }
  return { text: typeof txt.toWellFormed === 'function' ? txt.toWellFormed() : txt, wasUtf16 };
}

/**
 * Strictly extract ALL entries (both XML and binary media/styles) from an OOXML ZIP archive.
 * Fails closed on any Zip-Slip, duplicate collision, encryption, unsupported method, or cap breach.
 */
function readAllZipEntriesStrict(buf) {
  const eocdPos = findEocdOffset(buf);
  if (eocdPos === -1) return { ok: false, error: 'Corrupt or missing ZIP End of Central Directory.' };

  let totalEntries = buf.readUInt16LE(eocdPos + 10);
  let cdSize = buf.readUInt32LE(eocdPos + 12);
  let cdOffset = buf.readUInt32LE(eocdPos + 16);

  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    if (eocdPos >= 20 && buf.readUInt32LE(eocdPos - 20) === 0x07064b50) {
      const z64Off = readSafeBigU64(buf, eocdPos - 12);
      if (z64Off + 56 <= eocdPos && buf.readUInt32LE(z64Off) === 0x06064b50) {
        totalEntries = readSafeBigU64(buf, z64Off + 32);
        cdSize = readSafeBigU64(buf, z64Off + 40);
        cdOffset = readSafeBigU64(buf, z64Off + 48);
      } else {
        return { ok: false, error: 'Malformed ZIP64 End of Central Directory; fail-closed.' };
      }
    } else {
      return { ok: false, error: 'Unsupported ZIP64 archive structure; fail-closed.' };
    }
  }

  if (cdOffset > eocdPos || cdOffset + cdSize > eocdPos) {
    return { ok: false, error: 'Corrupt ZIP Central Directory bounds; fail-closed.' };
  }
  if (totalEntries > MAX_ZIP_ENTRIES) {
    return { ok: false, error: `Archive exceeds ${MAX_ZIP_ENTRIES} entry cap; fail-closed.` };
  }

  const entries = new Map();
  const seenLower = new Set();
  let totalUncompressed = 0;
  let ptr = cdOffset;
  const cdEnd = cdOffset + cdSize;
  let count = 0;

  while (ptr + 46 <= cdEnd && count < MAX_ZIP_ENTRIES) {
    if (buf.readUInt32LE(ptr) !== 0x02014b50) {
      return { ok: false, error: 'Corrupt ZIP Central Directory header signature; fail-closed.' };
    }
    const gpFlag = buf.readUInt16LE(ptr + 8);
    const method = buf.readUInt16LE(ptr + 10);
    const expectedCrc = buf.readUInt32LE(ptr + 16);
    let compSize = buf.readUInt32LE(ptr + 20);
    let uncompSize = buf.readUInt32LE(ptr + 24);
    const nameLen = buf.readUInt16LE(ptr + 28);
    const extraLen = buf.readUInt16LE(ptr + 30);
    const commentLen = buf.readUInt16LE(ptr + 32);
    let localOffset = buf.readUInt32LE(ptr + 42);

    const recordEnd = ptr + 46 + nameLen + extraLen + commentLen;
    if (recordEnd > cdEnd) return { ok: false, error: 'Truncated ZIP Central Directory entry; fail-closed.' };

    const rawName = buf.subarray(ptr + 46, ptr + 46 + nameLen).toString('utf8');
    const extraBuf = buf.subarray(ptr + 46 + nameLen, ptr + 46 + nameLen + extraLen);
    ptr = recordEnd;
    count += 1;

    if ((gpFlag & 0x0001) !== 0) {
      return { ok: false, error: 'Encrypted ZIP entry detected; cannot sanitize without decryption.' };
    }

    const needU = uncompSize === 0xffffffff;
    const needC = compSize === 0xffffffff;
    const needO = localOffset === 0xffffffff;
    if (needU || needC || needO) {
      const z64 = parseZip64Extra(extraBuf, needU, needC, needO);
      if (needU && z64.uncompSize !== undefined) uncompSize = z64.uncompSize;
      if (needC && z64.compSize !== undefined) compSize = z64.compSize;
      if (needO && z64.localOffset !== undefined) localOffset = z64.localOffset;
    }

    if (isUnsafeZipPath(rawName)) {
      return { ok: false, error: 'Zip-Slip path traversal detected; archive rejected (fail-closed).' };
    }
    const normName = normalizeZipPath(rawName);
    const lowerName = normName.toLowerCase();
    if (seenLower.has(lowerName)) {
      return { ok: false, error: 'Duplicate ZIP entry shadowing detected; archive rejected (fail-closed).' };
    }
    seenLower.add(lowerName);

    if (normName.endsWith('/')) continue;

    if (localOffset + 30 > cdOffset || buf.readUInt32LE(localOffset) !== 0x04034b50) {
      return { ok: false, error: `Corrupt local file header for '${normName}'; fail-closed.` };
    }
    const localFlag = buf.readUInt16LE(localOffset + 6);
    const localMethod = buf.readUInt16LE(localOffset + 8);
    const localCrc = buf.readUInt32LE(localOffset + 14);
    const localNameLen = buf.readUInt16LE(localOffset + 26);
    const localExtraLen = buf.readUInt16LE(localOffset + 28);
    if ((localFlag & 0x0001) !== 0) {
      return { ok: false, error: `Encrypted local file header on '${normName}'; fail-closed.` };
    }
    if (localMethod !== method) {
      return { ok: false, error: `Local/Central compression method mismatch on '${normName}'; fail-closed.` };
    }
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compSize;
    if (dataStart > cdOffset || dataEnd > cdOffset || dataEnd < dataStart) {
      return { ok: false, error: `Out-of-bounds compressed data range for '${normName}'; fail-closed.` };
    }
    const localRawName = buf.subarray(localOffset + 30, localOffset + 30 + localNameLen).toString('utf8');
    if (localRawName !== rawName) {
      return { ok: false, error: `Local/Central header filename mismatch on '${normName}'; fail-closed.` };
    }
    if ((gpFlag & 0x08) === 0 && (localFlag & 0x08) === 0 && localCrc !== 0 && expectedCrc !== 0 && localCrc !== expectedCrc) {
      return { ok: false, error: `Local/Central header CRC-32 mismatch on '${normName}'; fail-closed.` };
    }

    const isText = TEXT_PART_EXT_RE.test(normName) || lowerName === '[content_types].xml';
    const perCap = isText ? MAX_XML_ENTRY_BYTES : MAX_BINARY_ENTRY_BYTES;
    const remaining = MAX_TOTAL_ARCHIVE_UNCOMPRESSED - totalUncompressed;
    const budget = Math.min(perCap, remaining);
    if (budget <= 0 || uncompSize > budget) {
      return { ok: false, error: `Archive decompression budget exceeded on '${normName}'; fail-closed.` };
    }

    const compressed = buf.subarray(dataStart, dataEnd);
    let rawBytes;
    try {
      if (method === 0) {
        if (compressed.length > budget) return { ok: false, error: `Entry '${normName}' exceeds budget; fail-closed.` };
        rawBytes = Buffer.from(compressed);
      } else if (method === 8) {
        rawBytes = zlib.inflateRawSync(compressed, { maxOutputLength: budget });
      } else {
        return { ok: false, error: `Unsupported ZIP compression method ${method} on '${normName}'; fail-closed.` };
      }
    } catch {
      return { ok: false, error: `Failed to inflate ZIP entry '${normName}'; fail-closed.` };
    }

    // Verify CRC-32 when non-zero (standard PKWARE integrity check; synthetic minimal ZIP fixtures may pass 0)
    if (expectedCrc !== 0 && crc32Buf(rawBytes) !== expectedCrc) {
      return { ok: false, error: `CRC-32 mismatch on ZIP entry '${normName}'; fail-closed.` };
    }

    totalUncompressed += rawBytes.length;
    if (isText) {
      const dec = decodeXmlBytesToUtf8(rawBytes);
      entries.set(normName, { name: normName, isText: true, text: dec.text, rawBytes, modified: dec.wasUtf16 });
    } else {
      entries.set(normName, { name: normName, isText: false, text: null, rawBytes, modified: false });
    }
  }

  if (ptr < cdEnd) {
    return { ok: false, error: 'Archive Central Directory truncated or exceeded entry cap; fail-closed.' };
  }

  return { ok: true, entries };
}

/**
 * Deterministic PKWARE ZIP 2.0 writer (UTF-8 filenames, fixed DOS timestamp 1980-01-01, exact CRC-32).
 */
export function buildDeterministicZipBuffer(entryList) {
  const sorted = [...entryList].sort((a, b) => {
    const al = a.name.toLowerCase();
    const bl = b.name.toLowerCase();
    if (al === '[content_types].xml') return -1;
    if (bl === '[content_types].xml') return 1;
    if (al === '_rels/.rels') return -1;
    if (bl === '_rels/.rels') return 1;
    return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
  });

  const seenLower = new Set();
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const item of sorted) {
    const name = normalizeZipPath(item.name);
    if (isUnsafeZipPath(name)) throw new Error(`Refusing unsafe ZIP output path: ${name}`);
    const low = name.toLowerCase();
    if (seenLower.has(low)) throw new Error(`Refusing duplicate ZIP output path: ${name}`);
    seenLower.add(low);

    const nameBuf = Buffer.from(name, 'utf8');
    const rawBuf = Buffer.isBuffer(item.data) ? item.data : Buffer.from(item.data);
    const crc = crc32Buf(rawBuf);

    // Store small already-compressed raster images as-is; deflate XML, other parts,
    // and any large binary entry (>64 KiB) that compresses by >=10% to prevent STORED expansion bombs.
    const isMediaExt = /\.(png|jpe?g|gif|webp|mp4|mp3|zip)$/i.test(low);
    const skipDeflate = rawBuf.length < 32 || (isMediaExt && rawBuf.length <= 65536);
    let method = 0;
    let compBuf = rawBuf;
    if (!skipDeflate) {
      const deflated = zlib.deflateRawSync(rawBuf, { level: 6 });
      const worthCompressing = isMediaExt ? deflated.length * 10 < rawBuf.length * 9 : deflated.length < rawBuf.length;
      if (worthCompressing) {
        method = 8;
        compBuf = deflated;
      }
    }

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4); // version needed 2.0
    lh.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    lh.writeUInt16LE(method, 8);
    lh.writeUInt16LE(0x0000, 10); // DOS time 00:00:00
    lh.writeUInt16LE(0x0021, 12); // DOS date 1980-01-01
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(compBuf.length, 18);
    lh.writeUInt32LE(rawBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);
    localParts.push(lh, nameBuf, compBuf);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4); // version made by
    ch.writeUInt16LE(20, 6); // version needed
    ch.writeUInt16LE(0x0800, 8); // UTF-8 flag
    ch.writeUInt16LE(method, 10);
    ch.writeUInt16LE(0x0000, 12);
    ch.writeUInt16LE(0x0021, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(compBuf.length, 20);
    ch.writeUInt32LE(rawBuf.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt16LE(0, 30);
    ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34);
    ch.writeUInt16LE(0, 36);
    ch.writeUInt32LE(0, 38);
    ch.writeUInt32LE(offset, 42);
    centralParts.push(ch, nameBuf);

    offset += lh.length + nameBuf.length + compBuf.length;
  }

  const cdBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

/* ==================== Linear O(N) Quote-Aware XML Tokenizer ==================== */

function extractLocalName(rawName) {
  const idx = rawName.indexOf(':');
  return idx === -1 ? rawName : rawName.slice(idx + 1);
}

/**
 * Strictly O(N) quote-aware XML 1.0 tokenizer.
 * Emits exact raw slices: 'pi', 'comment', 'cdata', 'doctype', 'open', 'self', 'close', 'text'.
 */
function tokenizeXmlLinear(xml) {
  const tokens = [];
  const n = xml.length;
  let i = 0;

  while (i < n) {
    const lt = xml.indexOf('<', i);
    if (lt === -1) {
      tokens.push({ type: 'text', raw: xml.slice(i) });
      break;
    }
    if (lt > i) {
      tokens.push({ type: 'text', raw: xml.slice(i, lt) });
    }

    if (xml.startsWith('<!--', lt)) {
      const end = xml.indexOf('-->', lt + 4);
      if (end === -1) {
        // Unclosed comment: drop marker and continue linearly so hidden tags cannot hide behind it
        tokens.push({ type: 'comment', raw: xml.slice(lt, lt + 4), unclosed: true });
        i = lt + 4;
      } else {
        tokens.push({ type: 'comment', raw: xml.slice(lt, end + 3) });
        i = end + 3;
      }
      continue;
    }

    if (xml.startsWith('<![CDATA[', lt)) {
      const end = xml.indexOf(']]>', lt + 9);
      if (end === -1) {
        // Never swallow downstream markup on unclosed CDATA
        tokens.push({ type: 'text', raw: '<![CDATA[' });
        i = lt + 9;
        continue;
      }
      tokens.push({ type: 'cdata', raw: xml.slice(lt, end + 3), inner: xml.slice(lt + 9, end) });
      i = end + 3;
      continue;
    }

    if (xml.startsWith('<?', lt)) {
      const end = xml.indexOf('?>', lt + 2);
      if (end === -1) {
        // Never swallow downstream markup on unclosed PI
        tokens.push({ type: 'pi', raw: '<?', unclosed: true });
        i = lt + 2;
        continue;
      }
      tokens.push({ type: 'pi', raw: xml.slice(lt, end + 2) });
      i = end + 2;
      continue;
    }

    if (xml.startsWith('<!', lt)) {
      // Handle <!DOCTYPE ... [ ... ]> or <!ENTITY ...> cleanly in O(N)
      let p = lt + 2;
      let bracketDepth = 0;
      let quote = '';
      while (p < n) {
        if (!quote) {
          if (xml.startsWith('<!--', p)) {
            const cEnd = xml.indexOf('-->', p + 4);
            p = cEnd === -1 ? n : cEnd + 3;
            continue;
          }
          if (xml.startsWith('<?', p)) {
            const piEnd = xml.indexOf('?>', p + 2);
            p = piEnd === -1 ? n : piEnd + 2;
            continue;
          }
        }
        const c = xml[p];
        if (quote) {
          if (c === quote) quote = '';
        } else if (c === '"' || c === "'") {
          quote = c;
        } else if (c === '[') {
          bracketDepth += 1;
        } else if (c === ']' && bracketDepth > 0) {
          bracketDepth -= 1;
        } else if (c === '>' && bracketDepth === 0) {
          p += 1;
          break;
        }
        p += 1;
      }
      tokens.push({ type: 'doctype', raw: xml.slice(lt, p) });
      i = p;
      continue;
    }

    // Standard open / self-closing / close tag — quote-aware scan to '>'
    let p = lt + 1;
    let quote = '';
    while (p < n) {
      const c = xml[p];
      if (quote) {
        if (c === quote) quote = '';
      } else if (c === '"' || c === "'") {
        quote = c;
      } else if (c === '>') {
        p += 1;
        break;
      } else if (c === '<') {
        // Malformed unclosed tag; emit raw text up to next '<'
        break;
      }
      p += 1;
    }
    const raw = xml.slice(lt, p);
    if (!raw.endsWith('>')) {
      tokens.push({ type: 'text', raw });
      i = p;
      continue;
    }

    if (raw.startsWith('</')) {
      const nameM = /^<\/\s*([^\s/>]+)/.exec(raw);
      const qname = nameM ? nameM[1] : '';
      tokens.push({
        type: 'close',
        raw,
        qname,
        local: extractLocalName(qname),
        localLower: extractLocalName(qname).toLowerCase(),
      });
    } else {
      const selfClosing = raw.endsWith('/>');
      const nameM = /^<\s*([^\s/>]+)/.exec(raw);
      const qname = nameM ? nameM[1] : '';
      tokens.push({
        type: selfClosing ? 'self' : 'open',
        raw,
        qname,
        local: extractLocalName(qname),
        localLower: extractLocalName(qname).toLowerCase(),
      });
    }
    i = p;
  }
  return tokens;
}

function stripPiTerminatorLinear(str) {
  if (!str || !str.includes('?>')) return str;
  const stack = [];
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (ch === '>' && stack.length > 0 && stack[stack.length - 1] === '?') {
      stack.pop();
      continue;
    }
    stack.push(ch);
  }
  return stack.join('');
}

function parseStrictNonNegInt(raw) {
  const s = String(raw ?? '').trim();
  if (!/^[0-9]+$/.test(s)) return null;
  const norm = s.replace(/^0+/, '') || '0';
  if (norm.length > 16) return null;
  const n = Number(norm);
  return Number.isSafeInteger(n) ? n : null;
}

/* ==================== Part-Level Sanitizers ==================== */

function sanitizeCommonXmlSecurity(xml, opts, stats) {
  const tokens = tokenizeXmlLinear(xml);
  const out = [];
  let pendingText = '';
  let strippedDtdHere = false;

  const flushText = () => {
    if (!pendingText) return;
    let s = pendingText;
    pendingText = '';
    if (opts.strip_invisible_unicode) {
      s = stripInvisibleStealthFromXmlFragment(s, stats, { decodeEntities: true });
    }
    // Always escape any coalesced "]]>" in character data (e.g. from stripped comment between "]]" and ">")
    if (s.includes(']]>')) s = s.replace(/\]\]>/g, ']]&gt;');
    if (strippedDtdHere) s = escapeCustomNamedEntities(s);
    out.push(s);
  };

  for (const tk of tokens) {
    if (tk.type === 'doctype') {
      if (opts.strip_active_content) {
        stats.dtdStripped += 1;
        strippedDtdHere = true;
        continue;
      }
      flushText();
      out.push(tk.raw);
      continue;
    }
    if (tk.type === 'comment') {
      if (opts.strip_xml_comments || opts.strip_invisible_unicode) {
        stats.xmlCommentsStripped += 1;
        continue;
      }
      flushText();
      out.push(tk.raw);
      continue;
    }
    if (tk.type === 'text') {
      pendingText += tk.raw;
      continue;
    }
    flushText();
    if (tk.type === 'cdata') {
      if (opts.strip_invisible_unicode) {
        const cleanedInner = stripInvisibleStealthFromXmlFragment(tk.inner, stats, { decodeEntities: false });
        // Prevent CDATA breakout (e.g. "]]\u200B>" collapsing into "]]>")
        const safeInner = cleanedInner.replace(/\]\]>/g, ']]]]><![CDATA[>');
        out.push(`<![CDATA[${safeInner}]]>`);
      } else {
        out.push(tk.raw);
      }
      continue;
    }
    if (tk.type === 'pi') {
      if (tk.unclosed || !tk.raw.endsWith('?>')) {
        if (opts.strip_active_content || opts.strip_xml_comments || opts.strip_invisible_unicode) {
          stats.xmlCommentsStripped += 1;
          continue;
        }
        out.push(tk.raw);
        continue;
      }
      const isXmlDecl = /^<\?xml(?=[\s?])/i.test(tk.raw);
      if (!isXmlDecl && (opts.strip_active_content || opts.strip_xml_comments)) {
        // Strip arbitrary non-<?xml processing instructions (prevents PI DTD smuggling & hidden PI data)
        if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(tk.raw)) stats.dtdStripped += 1;
        else stats.xmlCommentsStripped += 1;
        continue;
      }
      if (opts.strip_invisible_unicode && tk.raw.startsWith('<?') && tk.raw.endsWith('?>')) {
        const inner = tk.raw.slice(2, -2);
        let cleaned = stripInvisibleStealthFromXmlFragment(inner, stats, { decodeEntities: true });
        // Strict O(N) stack strip of "?>" prevents quadratic DoS & PI breakout
        cleaned = stripPiTerminatorLinear(cleaned);
        if (!isXmlDecl && (/^\s*$/.test(cleaned) || /^xml(?=[\s?]|$)/i.test(cleaned.trimStart()))) {
          stats.xmlCommentsStripped += 1;
          continue;
        }
        out.push(`<?${cleaned}?>`);
      } else {
        out.push(tk.raw);
      }
      continue;
    }
    if (tk.type === 'open' || tk.type === 'self') {
      if (opts.strip_invisible_unicode || strippedDtdHere) {
        out.push(stripStealthInsideTagAttrValues(tk.raw, opts.strip_invisible_unicode ? stats : null, strippedDtdHere));
      } else {
        out.push(tk.raw);
      }
      continue;
    }
    out.push(tk.raw);
  }
  flushText();
  return out.join('');
}

function sanitizeMetadataXml(xml, fieldSet, stats) {
  const tokens = tokenizeXmlLinear(xml);
  const out = [];
  let dropDepth = 0;
  let dropLocal = '';
  for (const tk of tokens) {
    if (dropDepth > 0) {
      if (tk.type === 'open' && tk.localLower === dropLocal) dropDepth += 1;
      else if (tk.type === 'close' && tk.localLower === dropLocal) dropDepth -= 1;
      continue;
    }
    if ((tk.type === 'open' || tk.type === 'self') && fieldSet.has(tk.localLower)) {
      stats.metadataFieldsScrubbed += 1;
      if (tk.type === 'open') {
        dropDepth = 1;
        dropLocal = tk.localLower;
      }
      continue;
    }
    out.push(tk.raw);
  }
  return out.join('');
}

/**
 * Sanitize Word XML part (word/document.xml, header*.xml, footer*.xml, footnotes.xml, endnotes.xml, settings.xml).
 * Handles nested tracked changes, vanished runs (including nested textboxes), comments, dangerous fields,
 * and <w:tc> table-cell paragraph integrity in strict O(N) linear passes.
 */
function sanitizeWordXml(partName, xml, opts, stats, removedRelIdsForPart) {
  const low = partName.toLowerCase();

  // word/settings.xml: strip <w:trackRevisions/> when resolving redlines & strip removed <w:attachedTemplate/> / external XSLT/mailMerge refs
  if (low === 'word/settings.xml') {
    const tokens = tokenizeXmlLinear(xml);
    const out = [];
    let dropDepth = 0;
    let dropLocal = '';
    const settingsExtDrop = new Set(['attachedtemplate', 'savethroughxslt', 'datasource', 'headersource']);
    for (const tk of tokens) {
      if (dropDepth > 0) {
        if (tk.type === 'open' && tk.localLower === dropLocal) dropDepth += 1;
        else if (tk.type === 'close' && tk.localLower === dropLocal) dropDepth -= 1;
        continue;
      }
      if ((tk.type === 'open' || tk.type === 'self') && tk.localLower === 'trackrevisions' && opts.redline_mode !== 'keep') {
        stats.trackRevisionsDisabled += 1;
        if (tk.type === 'open') { dropDepth = 1; dropLocal = 'trackrevisions'; }
        continue;
      }
      if ((tk.type === 'open' || tk.type === 'self') && settingsExtDrop.has(tk.localLower)) {
        const attrs = parseTagAttrs(tk.raw);
        const rid = attrs['r:id'] || attrs.id || '';
        if (opts.strip_active_content || (removedRelIdsForPart && rid && removedRelIdsForPart.has(rid))) {
          stats.attachedTemplatesStripped += 1;
          if (tk.type === 'open') { dropDepth = 1; dropLocal = tk.localLower; }
          continue;
        }
      }
      out.push(tk.raw);
    }
    return out.join('');
  }

  // Pass 1: Tracked changes (accept_all / reject_all), comments anchors, dangling r:id elements, and dangerous fldSimple
  let tokens = tokenizeXmlLinear(xml);
  const pass1 = [];
  let dropDepth = 0;
  let dropLocal = '';

  const redlineMode = opts.redline_mode;
  const unwrapSet =
    redlineMode === 'accept_all'
      ? new Set(['ins', 'moveto'])
      : redlineMode === 'reject_all'
        ? new Set(['del', 'movefrom'])
        : new Set();
  const dropSet =
    redlineMode === 'accept_all'
      ? new Set(['del', 'movefrom', 'deltext', 'delinstrtext', ...WORD_CHANGE_META_DROP])
      : redlineMode === 'reject_all'
        ? new Set(['ins', 'moveto', ...WORD_CHANGE_META_DROP])
        : new Set();
  const unwrapStack = [];
  const hyperlinkStack = []; // explicit 'unwrap' | 'keep' frames for nested <w:hyperlink> safety
  const wordDanglingDrop = new Set(['control', 'oleobject', 'altchunk', 'subdoc', 'imagedata', 'hlinkclick', 'hlinkhover']);

  for (const tk of tokens) {
    if (dropDepth > 0) {
      if (tk.type === 'open' && tk.localLower === dropLocal) dropDepth += 1;
      else if (tk.type === 'close' && tk.localLower === dropLocal) dropDepth -= 1;
      continue;
    }

    if ((tk.type === 'open' || tk.type === 'self') && dropSet.has(tk.localLower)) {
      if (tk.localLower === 'del' || tk.localLower === 'movefrom' || tk.localLower === 'deltext' || tk.localLower === 'delinstrtext') {
        stats.trackedDeletionsResolved += 1;
      } else if (tk.localLower === 'ins' || tk.localLower === 'moveto') {
        stats.trackedInsertionsResolved += 1;
      } else {
        stats.revisionMetaStripped += 1;
      }
      if (tk.type === 'open') {
        dropDepth = 1;
        dropLocal = tk.localLower;
      }
      continue;
    }

    if (tk.type === 'open' && unwrapSet.has(tk.localLower)) {
      if (tk.localLower === 'ins' || tk.localLower === 'moveto') stats.trackedInsertionsResolved += 1;
      else stats.trackedDeletionsResolved += 1;
      unwrapStack.push(tk.localLower);
      continue;
    }
    if (tk.type === 'self' && unwrapSet.has(tk.localLower)) {
      if (tk.localLower === 'ins' || tk.localLower === 'moveto') stats.trackedInsertionsResolved += 1;
      else stats.trackedDeletionsResolved += 1;
      continue;
    }
    if (tk.type === 'close' && unwrapStack.length > 0 && unwrapStack[unwrapStack.length - 1] === tk.localLower) {
      unwrapStack.pop();
      continue;
    }

    // In reject_all mode, convert <w:delText> -> <w:t> and <w:delInstrText> -> <w:instrText>
    if (redlineMode === 'reject_all') {
      if ((tk.type === 'open' || tk.type === 'self') && tk.localLower === 'deltext') {
        const prefix = tk.qname.includes(':') ? tk.qname.slice(0, tk.qname.indexOf(':') + 1) : '';
        pass1.push(tk.raw.replace(/^<\s*[^\s/>]+/, `<${prefix}t`));
        continue;
      }
      if (tk.type === 'close' && tk.localLower === 'deltext') {
        const prefix = tk.qname.includes(':') ? tk.qname.slice(0, tk.qname.indexOf(':') + 1) : '';
        pass1.push(`</${prefix}t>`);
        continue;
      }
      if ((tk.type === 'open' || tk.type === 'self') && tk.localLower === 'delinstrtext') {
        const prefix = tk.qname.includes(':') ? tk.qname.slice(0, tk.qname.indexOf(':') + 1) : '';
        pass1.push(tk.raw.replace(/^<\s*[^\s/>]+/, `<${prefix}instrText`));
        continue;
      }
      if (tk.type === 'close' && tk.localLower === 'delinstrtext') {
        const prefix = tk.qname.includes(':') ? tk.qname.slice(0, tk.qname.indexOf(':') + 1) : '';
        pass1.push(`</${prefix}instrText>`);
        continue;
      }
    }

    // Unwrap <w:hyperlink r:id="..."> when its external relationship was stripped (nesting-safe stack + self-closing drop)
    if (tk.localLower === 'hyperlink') {
      if (tk.type === 'open') {
        const attrs = parseTagAttrs(tk.raw);
        const rid = attrs['r:id'] || attrs.id || '';
        if (rid && removedRelIdsForPart && removedRelIdsForPart.has(rid)) {
          hyperlinkStack.push('unwrap');
          continue;
        }
        hyperlinkStack.push('keep');
        pass1.push(tk.raw);
        continue;
      }
      if (tk.type === 'self') {
        const attrs = parseTagAttrs(tk.raw);
        const rid = attrs['r:id'] || attrs.id || '';
        if (rid && removedRelIdsForPart && removedRelIdsForPart.has(rid)) continue;
        pass1.push(tk.raw);
        continue;
      }
      if (tk.type === 'close' && hyperlinkStack.length > 0) {
        const frame = hyperlinkStack.pop();
        if (frame === 'unwrap') continue;
        pass1.push(tk.raw);
        continue;
      }
    }

    // Drop dangling r:id elements (<w:control>, <o:OLEObject>, <w:altChunk>, <w:subDoc>, <v:imagedata>) or strip r:link on <a:blip>
    if (removedRelIdsForPart && removedRelIdsForPart.size > 0 && (tk.type === 'open' || tk.type === 'self')) {
      if (wordDanglingDrop.has(tk.localLower)) {
        const attrs = parseTagAttrs(tk.raw);
        const rid = attrs['r:id'] || attrs['o:id'] || attrs.id || '';
        if (rid && removedRelIdsForPart.has(rid)) {
          if (tk.type === 'open') { dropDepth = 1; dropLocal = tk.localLower; }
          continue;
        }
      } else if (tk.localLower === 'blip') {
        const attrs = parseTagAttrs(tk.raw);
        let rawTag = tk.raw;
        if (attrs['r:link'] && removedRelIdsForPart.has(attrs['r:link'])) {
          rawTag = rawTag.replace(/\s+r:link\s*=\s*(?:"[^"]*"|'[^']*')/i, '');
        }
        if (attrs['r:embed'] && removedRelIdsForPart.has(attrs['r:embed'])) {
          rawTag = rawTag.replace(/\s+r:embed\s*=\s*(?:"[^"]*"|'[^']*')/i, '');
        }
        if (rawTag !== tk.raw) {
          pass1.push(rawTag);
          continue;
        }
      }
    }

    // Strip comment range markers & references when strip_comments is active
    if (
      opts.strip_comments &&
      (tk.type === 'open' || tk.type === 'self') &&
      (tk.localLower === 'commentrangestart' || tk.localLower === 'commentrangeend' || tk.localLower === 'commentreference')
    ) {
      stats.commentRefsStripped += 1;
      if (tk.type === 'open') {
        dropDepth = 1;
        dropLocal = tk.localLower;
      }
      continue;
    }

    // Strip dangerous <w:fldSimple w:instr="DDEAUTO ...">
    if (opts.strip_active_content && (tk.type === 'open' || tk.type === 'self') && tk.localLower === 'fldsimple') {
      const attrs = parseTagAttrs(tk.raw);
      const instr = attrs['w:instr'] || attrs.instr || '';
      if (DANGEROUS_WORD_FIELD_RE.test(instr)) {
        stats.dangerousFieldsNeutralized += 1;
        if (tk.type === 'open') {
          dropDepth = 1;
          dropLocal = 'fldsimple';
        }
        continue;
      }
    }

    pass1.push(tk.raw);
  }

  let curXml = pass1.join('');

  // Pass 2: Strip vanished/webHidden <w:r> runs (nesting-safe stack for runs inside textboxes)
  // AND strip standalone active <w:vanish>/<w:webHidden> inside <w:pPr>/<w:rPr>
  if (opts.strip_hidden_layers) {
    tokens = tokenizeXmlLinear(curXml);
    const out2 = [];
    const runStack = []; // each frame: { tokens: [], inRPr: false, rPrDepth: 0, hasVanish: false, nonRPrContent: false }
    const emit = (s) => {
      if (runStack.length > 0) runStack[runStack.length - 1].tokens.push(s);
      else out2.push(s);
    };
    let vanishDropDepth = 0;
    let vanishDropLocal = '';

    for (const tk of tokens) {
      if (vanishDropDepth > 0) {
        if (tk.type === 'open' && tk.localLower === vanishDropLocal) vanishDropDepth += 1;
        else if (tk.type === 'close' && tk.localLower === vanishDropLocal) vanishDropDepth -= 1;
        continue;
      }

      if (tk.type === 'open' && tk.localLower === 'r') {
        runStack.push({ tokens: [tk.raw], inRPr: false, rPrDepth: 0, hasVanish: false });
        continue;
      }

      if (runStack.length > 0) {
        const frame = runStack[runStack.length - 1];
        if (tk.type === 'close' && tk.localLower === 'r') {
          frame.tokens.push(tk.raw);
          runStack.pop();
          if (frame.hasVanish) {
            stats.vanishedRunsStripped += 1;
          } else {
            emit(frame.tokens.join(''));
          }
          continue;
        }
        if (tk.type === 'open' && tk.localLower === 'rpr') {
          frame.inRPr = true;
          frame.rPrDepth += 1;
          frame.tokens.push(tk.raw);
          continue;
        }
        if (tk.type === 'close' && tk.localLower === 'rpr' && frame.rPrDepth > 0) {
          frame.rPrDepth -= 1;
          if (frame.rPrDepth === 0) frame.inRPr = false;
          frame.tokens.push(tk.raw);
          continue;
        }
        if (
          frame.inRPr &&
          (tk.type === 'open' || tk.type === 'self') &&
          (tk.localLower === 'vanish' || tk.localLower === 'webhidden') &&
          isActiveBooleanTag(tk.raw)
        ) {
          frame.hasVanish = true;
          frame.tokens.push(tk.raw);
          continue;
        }
        frame.tokens.push(tk.raw);
        continue;
      }

      // Outside <w:r> (e.g. inside <w:pPr><w:rPr> or style): remove active <w:vanish>/<w:webHidden>
      if (
        (tk.type === 'open' || tk.type === 'self') &&
        (tk.localLower === 'vanish' || tk.localLower === 'webhidden') &&
        isActiveBooleanTag(tk.raw)
      ) {
        stats.vanishedRunsStripped += 1;
        if (tk.type === 'open') {
          vanishDropDepth = 1;
          vanishDropLocal = tk.localLower;
        }
        continue;
      }

      emit(tk.raw);
    }
    while (runStack.length > 0) {
      const f = runStack.pop();
      if (!f.hasVanish) out2.push(f.tokens.join(''));
    }
    curXml = out2.join('');
  }

  // Pass 3: Neutralize dangerous complex fields (<w:fldChar begin> ... <w:instrText> ... <w:fldChar end>)
  if (opts.strip_active_content && /instrText/i.test(curXml)) {
    tokens = tokenizeXmlLinear(curXml);
    const fieldRanges = [];
    const fldCharDrops = [];
    const fieldStack = [];
    let inInstr = false;
    let instrBuf = '';
    let instrOpenIdx = -1;

    const spanOfOpenOrSelf = (startIdx) => {
      if (tokens[startIdx].type === 'self') return [startIdx, startIdx];
      let endIdx = startIdx + 1;
      let d = 1;
      while (endIdx < tokens.length && d > 0) {
        if (tokens[endIdx].type === 'open' && tokens[endIdx].localLower === 'fldchar') d += 1;
        else if (tokens[endIdx].type === 'close' && tokens[endIdx].localLower === 'fldchar') d -= 1;
        if (d === 0) break;
        endIdx += 1;
      }
      return [startIdx, Math.min(endIdx, tokens.length - 1)];
    };

    for (let idx = 0; idx < tokens.length; idx += 1) {
      const tk = tokens[idx];
      if ((tk.type === 'open' || tk.type === 'self') && tk.localLower === 'fldchar') {
        const attrs = parseTagAttrs(tk.raw);
        const kind = String(attrs['w:fldCharType'] || attrs.fldCharType || '').toLowerCase();
        if (kind === 'begin') {
          fieldStack.push({ instrIndices: [], fldCharSpans: [spanOfOpenOrSelf(idx)], text: '', dangerous: false });
        } else if (kind === 'separate' || kind === 'end') {
          if (fieldStack.length > 0) {
            const top = kind === 'end' ? fieldStack.pop() : fieldStack[fieldStack.length - 1];
            top.fldCharSpans.push(spanOfOpenOrSelf(idx));
            if (DANGEROUS_WORD_FIELD_RE.test(top.text)) {
              top.dangerous = true;
              for (const rng of top.instrIndices) fieldRanges.push(rng);
            }
            if (kind === 'separate') {
              top.text = '';
              top.instrIndices = [];
            } else if (top.dangerous) {
              for (const sp of top.fldCharSpans) fldCharDrops.push(sp);
            }
          }
        }
      } else if (tk.type === 'open' && tk.localLower === 'instrtext') {
        inInstr = true;
        instrBuf = '';
        instrOpenIdx = idx;
      } else if (tk.type === 'close' && tk.localLower === 'instrtext' && inInstr) {
        const decoded = decodeXmlEntities(instrBuf);
        if (fieldStack.length > 0) {
          const top = fieldStack[fieldStack.length - 1];
          top.text += decoded;
          top.instrIndices.push([instrOpenIdx, idx]);
        } else if (DANGEROUS_WORD_FIELD_RE.test(decoded)) {
          fieldRanges.push([instrOpenIdx, idx]);
        }
        inInstr = false;
        instrBuf = '';
        instrOpenIdx = -1;
      } else if (inInstr && (tk.type === 'text' || tk.type === 'cdata')) {
        instrBuf += tk.type === 'cdata' ? tk.inner : tk.raw;
      }
    }
    while (fieldStack.length > 0) {
      const top = fieldStack.pop();
      if (DANGEROUS_WORD_FIELD_RE.test(top.text) || top.dangerous) {
        for (const rng of top.instrIndices) fieldRanges.push(rng);
        for (const sp of top.fldCharSpans) fldCharDrops.push(sp);
      }
    }

    if (fieldRanges.length > 0) {
      const dropMask = new Uint8Array(tokens.length);
      for (const [s, e] of fieldRanges) {
        for (let k = s; k <= e; k += 1) dropMask[k] = 1;
      }
      for (const [s, e] of fldCharDrops) {
        for (let k = s; k <= e; k += 1) dropMask[k] = 1;
      }
      stats.dangerousFieldsNeutralized += fieldRanges.length;
      const out3 = [];
      for (let idx = 0; idx < tokens.length; idx += 1) {
        if (!dropMask[idx]) out3.push(tokens[idx].raw);
      }
      curXml = out3.join('');
    }
  }

  // Pass 4: Ensure every WordprocessingML <w:tc> table cell ends with a direct-child <w:p> (ECMA-376 §17.4.66)
  // Excludes DrawingML <a:tc>/<a:p>, expands self-closing <w:tc/>, and handles trailing nested <w:tbl>
  if (/<(?:[A-Za-z0-9_-]+:)?tc\b/i.test(curXml)) {
    tokens = tokenizeXmlLinear(curXml);
    const out4 = [];
    const tcStack = []; // { prefix, depth, hasDirectP, lastDirectLocal }
    const isDrawingMl = (qname) => /^a:/i.test(qname || '');
    for (const tk of tokens) {
      if (tk.localLower === 'tc' && !isDrawingMl(tk.qname)) {
        const prefix = tk.qname.includes(':') ? tk.qname.slice(0, tk.qname.indexOf(':') + 1) : '';
        if (tk.type === 'self') {
          if (tcStack.length > 0 && tcStack[tcStack.length - 1].depth === 0) {
            tcStack[tcStack.length - 1].lastDirectLocal = 'tc';
          }
          const openRaw = tk.raw.replace(/\s*\/>$/, '>');
          out4.push(`${openRaw}<${prefix}p/></${tk.qname}>`);
          continue;
        }
        if (tk.type === 'open') {
          if (tcStack.length > 0) {
            const parent = tcStack[tcStack.length - 1];
            if (parent.depth === 0) parent.lastDirectLocal = 'tc';
            parent.depth += 1;
          }
          tcStack.push({ prefix, depth: 0, hasDirectP: false, lastDirectLocal: '' });
          out4.push(tk.raw);
          continue;
        }
        if (tk.type === 'close' && tcStack.length > 0) {
          const frame = tcStack.pop();
          if (!frame.hasDirectP || (frame.lastDirectLocal !== 'p' && frame.lastDirectLocal !== 'altchunk' && frame.lastDirectLocal !== 'sdt')) {
            out4.push(`<${frame.prefix}p/>`);
          }
          out4.push(tk.raw);
          if (tcStack.length > 0 && tcStack[tcStack.length - 1].depth > 0) {
            tcStack[tcStack.length - 1].depth -= 1;
          }
          continue;
        }
      }

      if (tcStack.length > 0) {
        const top = tcStack[tcStack.length - 1];
        if (tk.type === 'open') {
          if (top.depth === 0 && !isDrawingMl(tk.qname)) {
            if (tk.localLower === 'p') top.hasDirectP = true;
            if (tk.localLower !== 'tcpr') top.lastDirectLocal = tk.localLower;
          }
          top.depth += 1;
        } else if (tk.type === 'self') {
          if (top.depth === 0 && !isDrawingMl(tk.qname)) {
            if (tk.localLower === 'p') top.hasDirectP = true;
            if (tk.localLower !== 'tcpr') top.lastDirectLocal = tk.localLower;
          }
        } else if (tk.type === 'close') {
          if (top.depth > 0) top.depth -= 1;
        }
      }
      out4.push(tk.raw);
    }
    curXml = out4.join('');
  }

  return curXml;
}

function hasDangerousXlsxFormula(xml, stripInvisible = true) {
  if (!xml || !/<(?:[A-Za-z0-9_-]+:)?f(?:\s|>|\/)/i.test(xml)) return false;
  const tokens = tokenizeXmlLinear(xml);
  for (let i = 0; i < tokens.length; i += 1) {
    if (tokens[i].type === 'open' && tokens[i].localLower === 'f') {
      let fb = '';
      let j = i + 1;
      while (j < tokens.length && !(tokens[j].type === 'close' && tokens[j].localLower === 'f')) {
        if (tokens[j].type === 'text') fb += tokens[j].raw;
        else if (tokens[j].type === 'cdata') fb += tokens[j].inner;
        j += 1;
      }
      if (stripInvisible) fb = stripInvisibleStealthFromXmlFragment(fb, null, { decodeEntities: true });
      const dec = decodeXmlEntities(fb).trim();
      if (DANGEROUS_EXCEL_DDE_RE.test(dec) || DANGEROUS_EXCEL_FUNC_RE.test(dec)) return true;
      i = j;
    }
  }
  return false;
}

function sanitizeDrawingMlDanglingRels(xml, removedRelIds) {
  if (!removedRelIds || removedRelIds.size === 0) return xml;
  const dropSet = new Set(['hlinkclick', 'hlinkhover', 'oleobj', 'control']);
  const tokens = tokenizeXmlLinear(xml);
  const out = [];
  let dropDepth = 0;
  let dropLocal = '';
  for (const tk of tokens) {
    if (dropDepth > 0) {
      if (tk.type === 'open' && tk.localLower === dropLocal) dropDepth += 1;
      else if (tk.type === 'close' && tk.localLower === dropLocal) dropDepth -= 1;
      continue;
    }
    if (tk.type === 'open' || tk.type === 'self') {
      if (dropSet.has(tk.localLower)) {
        const attrs = parseTagAttrs(tk.raw);
        const rid = attrs['r:id'] || attrs.id || '';
        if (rid && removedRelIds.has(rid)) {
          if (tk.type === 'open') { dropDepth = 1; dropLocal = tk.localLower; }
          continue;
        }
      } else if (tk.localLower === 'blip') {
        const attrs = parseTagAttrs(tk.raw);
        let rawTag = tk.raw;
        if (attrs['r:link'] && removedRelIds.has(attrs['r:link'])) {
          rawTag = rawTag.replace(/\s+r:link\s*=\s*(?:"[^"]*"|'[^']*')/i, '');
        }
        if (attrs['r:embed'] && removedRelIds.has(attrs['r:embed'])) {
          rawTag = rawTag.replace(/\s+r:embed\s*=\s*(?:"[^"]*"|'[^']*')/i, '');
        }
        if (rawTag !== tk.raw) {
          out.push(rawTag);
          continue;
        }
      }
    }
    out.push(tk.raw);
  }
  return out.join('');
}

function stripNoteShapesFromMixedVml(xml) {
  const tokens = tokenizeXmlLinear(xml);
  const out = [];
  let i = 0;
  while (i < tokens.length) {
    const tk = tokens[i];
    if (tk.type === 'open' && tk.localLower === 'shape') {
      let j = i + 1;
      let d = 1;
      const chunk = [tk.raw];
      while (j < tokens.length && d > 0) {
        chunk.push(tokens[j].raw);
        if (tokens[j].type === 'open' && tokens[j].localLower === 'shape') d += 1;
        else if (tokens[j].type === 'close' && tokens[j].localLower === 'shape') d -= 1;
        j += 1;
      }
      const joined = chunk.join('');
      if (/ObjectType\s*=\s*(?:"Note"|'Note')/i.test(joined)) {
        i = j;
        continue;
      }
      out.push(joined);
      i = j;
      continue;
    }
    out.push(tk.raw);
    i += 1;
  }
  return out.join('');
}

/**
 * Sanitize an Excel worksheet XML: neutralize DDE & WEBSERVICE/FILTERXML/RTD/CALL formulas (clearing cached <v> & t="str"/"e"),
 * remove dangling <legacyDrawing>, <hyperlink>, <oleObject>, <control> references (and empty wrappers),
 * and detect whether any surviving formula cells lack cached <v> values (for Never-Stale fullCalcOnLoad).
 */
function sanitizeXlsxWorksheetXml(xml, opts, stats, removedRelIds) {
  const tokens = tokenizeXmlLinear(xml);
  const out = [];
  let i = 0;
  let hasUncachedFormula = false;
  const neutralizedSharedSi = new Set();

  // First quick scan to detect any dangerous shared-formula master `si` IDs
  if (opts.strip_active_content) {
    for (let t = 0; t < tokens.length; t += 1) {
      if (tokens[t].type === 'open' && tokens[t].localLower === 'f') {
        const fAttrs = parseTagAttrs(tokens[t].raw);
        if (String(fAttrs.t || '').toLowerCase() === 'shared' && fAttrs.si !== undefined) {
          let fb = '';
          let u = t + 1;
          while (u < tokens.length && !(tokens[u].type === 'close' && tokens[u].localLower === 'f')) {
            if (tokens[u].type === 'text') fb += tokens[u].raw;
            else if (tokens[u].type === 'cdata') fb += tokens[u].inner;
            u += 1;
          }
          const dec = decodeXmlEntities(fb).trim();
          if (DANGEROUS_EXCEL_DDE_RE.test(dec) || DANGEROUS_EXCEL_FUNC_RE.test(dec)) {
            neutralizedSharedSi.add(String(fAttrs.si));
          }
        }
      }
    }
  }

  const xlsxDanglingDrop = new Set(['legacydrawing', 'legacydrawinghf', 'oleobject', 'control']);
  const wrapperNames = new Set(['hyperlinks', 'oleobjects', 'controls']);

  while (i < tokens.length) {
    const tk = tokens[i];

    // Drop dangling <legacyDrawing>, <oleObject>, <control> when relationship was pruned
    if (removedRelIds && removedRelIds.size > 0 && (tk.type === 'open' || tk.type === 'self') && xlsxDanglingDrop.has(tk.localLower)) {
      const attrs = parseTagAttrs(tk.raw);
      const rid = attrs['r:id'] || attrs.id || '';
      if (rid && removedRelIds.has(rid)) {
        if (tk.type === 'open') {
          let d = 1;
          i += 1;
          while (i < tokens.length && d > 0) {
            if (tokens[i].type === 'open' && tokens[i].localLower === tk.localLower) d += 1;
            else if (tokens[i].type === 'close' && tokens[i].localLower === tk.localLower) d -= 1;
            i += 1;
          }
          continue;
        }
        i += 1;
        continue;
      }
    }

    // Handle dangling <hyperlink r:id="..."> (strip r:id if internal location exists, else drop)
    if (removedRelIds && removedRelIds.size > 0 && (tk.type === 'open' || tk.type === 'self') && tk.localLower === 'hyperlink') {
      const attrs = parseTagAttrs(tk.raw);
      const rid = attrs['r:id'] || '';
      if (rid && removedRelIds.has(rid)) {
        if (attrs.location) {
          out.push(tk.raw.replace(/\s+r:id\s*=\s*(?:"[^"]*"|'[^']*')/i, ''));
          i += 1;
          continue;
        }
        if (tk.type === 'open') {
          let d = 1;
          i += 1;
          while (i < tokens.length && d > 0) {
            if (tokens[i].type === 'open' && tokens[i].localLower === 'hyperlink') d += 1;
            else if (tokens[i].type === 'close' && tokens[i].localLower === 'hyperlink') d -= 1;
            i += 1;
          }
          continue;
        }
        i += 1;
        continue;
      }
    }

    if (tk.type === 'open' && tk.localLower === 'c') {
      const cellTokens = [tk];
      let j = i + 1;
      let depth = 1;
      while (j < tokens.length && depth > 0) {
        const ct = tokens[j];
        cellTokens.push(ct);
        if (ct.type === 'open' && ct.localLower === 'c') depth += 1;
        else if (ct.type === 'close' && ct.localLower === 'c') depth -= 1;
        j += 1;
      }
      let hasFormula = false;
      let hasValue = false;
      let formulaNeutralized = false;
      const cellParts = [];
      let k = 0;
      while (k < cellTokens.length) {
        const ct = cellTokens[k];
        if ((ct.type === 'open' || ct.type === 'self') && ct.localLower === 'f') {
          const fAttrs = parseTagAttrs(ct.raw);
          const isNeutralizedSlave =
            String(fAttrs.t || '').toLowerCase() === 'shared' &&
            fAttrs.si !== undefined &&
            neutralizedSharedSi.has(String(fAttrs.si));
          if (ct.type === 'self') {
            if (isNeutralizedSlave) {
              stats.dangerousFormulasNeutralized += 1;
              formulaNeutralized = true;
              k += 1;
              continue;
            }
            hasFormula = true;
            cellParts.push({ kind: 'other', raw: ct.raw });
            k += 1;
            continue;
          }
          let fEnd = k + 1;
          let fBody = '';
          while (fEnd < cellTokens.length && !(cellTokens[fEnd].type === 'close' && cellTokens[fEnd].localLower === 'f')) {
            if (cellTokens[fEnd].type === 'text') fBody += cellTokens[fEnd].raw;
            else if (cellTokens[fEnd].type === 'cdata') fBody += cellTokens[fEnd].inner;
            fEnd += 1;
          }
          const decodedF = decodeXmlEntities(fBody).trim();
          if (
            isNeutralizedSlave ||
            (opts.strip_active_content &&
              (DANGEROUS_EXCEL_DDE_RE.test(decodedF) || DANGEROUS_EXCEL_FUNC_RE.test(decodedF)))
          ) {
            stats.dangerousFormulasNeutralized += 1;
            formulaNeutralized = true;
            k = fEnd + 1;
            continue;
          }
          hasFormula = true;
          let fRaw = '';
          for (let m = k; m <= Math.min(fEnd, cellTokens.length - 1); m += 1) fRaw += cellTokens[m].raw;
          cellParts.push({ kind: 'other', raw: fRaw });
          k = fEnd + 1;
          continue;
        }
        if ((ct.type === 'open' || ct.type === 'self') && ct.localLower === 'v') {
          hasValue = true;
          if (ct.type === 'self') {
            cellParts.push({ kind: 'v', raw: ct.raw });
            k += 1;
            continue;
          }
          let vEnd = k + 1;
          while (vEnd < cellTokens.length && !(cellTokens[vEnd].type === 'close' && cellTokens[vEnd].localLower === 'v')) {
            vEnd += 1;
          }
          let vRaw = '';
          for (let m = k; m <= Math.min(vEnd, cellTokens.length - 1); m += 1) vRaw += cellTokens[m].raw;
          cellParts.push({ kind: 'v', raw: vRaw });
          k = vEnd + 1;
          continue;
        }
        cellParts.push({ kind: k === 0 ? 'c_open' : 'other', raw: ct.raw });
        k += 1;
      }
      if (hasFormula && !hasValue) hasUncachedFormula = true;
      if (formulaNeutralized) {
        hasUncachedFormula = true;
        // Strip cached <v> (which may hold #VALUE!/#NAME? or stale string result) and strip any t="..." on <c>
        const cleanedCell = cellParts
          .filter((p) => p.kind !== 'v')
          .map((p) => (p.kind === 'c_open' ? p.raw.replace(/\s+t\s*=\s*(?:"[^"]*"|'[^']*')/i, '') : p.raw))
          .join('');
        out.push(cleanedCell);
      } else {
        out.push(cellParts.map((p) => p.raw).join(''));
      }
      i = j;
      continue;
    }

    out.push(tk.raw);
    i += 1;
  }

  let resultXml = out.join('');

  // Prune empty <hyperlinks/>, <oleObjects/>, <controls/> wrappers that violate OOXML CT_* minOccurs="1"
  if (removedRelIds && removedRelIds.size > 0 && /<(?:[A-Za-z0-9_-]+:)?(?:hyperlinks|oleObjects|controls)\b/i.test(resultXml)) {
    const wTokens = tokenizeXmlLinear(resultXml);
    const wOut = [];
    for (let wi = 0; wi < wTokens.length; wi += 1) {
      const wt = wTokens[wi];
      if (wt.type === 'self' && wrapperNames.has(wt.localLower)) continue;
      if (wt.type === 'open' && wrapperNames.has(wt.localLower)) {
        let wj = wi + 1;
        let hasChild = false;
        let d = 1;
        while (wj < wTokens.length && d > 0) {
          const cur = wTokens[wj];
          if (cur.type === 'open' && cur.localLower === wt.localLower) d += 1;
          else if (cur.type === 'close' && cur.localLower === wt.localLower) d -= 1;
          else if (d === 1 && (cur.type === 'open' || cur.type === 'self')) hasChild = true;
          if (d === 0) break;
          wj += 1;
        }
        if (!hasChild && wj < wTokens.length) {
          wi = wj;
          continue;
        }
      }
      wOut.push(wt.raw);
    }
    resultXml = wOut.join('');
  }

  return { xml: resultXml, hasUncachedFormula };
}

/**
 * Parse relationships (.rels) into structured entries, filter out forbidden/dangling targets,
 * and return both the rebuilt XML and the set of removed relationship IDs.
 */
function sanitizeRelsXml(relsPath, xml, keptPathsLower, opts, stats) {
  const tokens = tokenizeXmlLinear(xml);
  const out = [];
  const removedIds = new Set();
  let dropDepth = 0;

  for (const tk of tokens) {
    if (dropDepth > 0) {
      if (tk.type === 'open' && tk.localLower === 'relationship') dropDepth += 1;
      else if (tk.type === 'close' && tk.localLower === 'relationship') dropDepth -= 1;
      continue;
    }

    if ((tk.type === 'open' || tk.type === 'self') && tk.localLower === 'relationship') {
      const attrs = parseTagAttrs(tk.raw);
      const id = attrs.Id || '';
      const target = String(attrs.Target || '').replace(/^[\x00-\x20]+|[\x00-\x20]+$/g, '').trim();
      const normUriTarget = target.replace(/[\x00-\x1f]/g, '');
      const targetMode = String(attrs.TargetMode || '').trim().toLowerCase();
      const typeFull = attrs.Type || '';
      const typeShort = typeFull.includes('/') ? typeFull.slice(typeFull.lastIndexOf('/') + 1).toLowerCase() : typeFull.toLowerCase();

      const isExternal =
        targetMode === 'external' ||
        /^(?:https?|mailto|tel):/i.test(normUriTarget) ||
        DANGEROUS_URI_SCHEME_RE.test(normUriTarget);

      let shouldDrop = false;
      if (isExternal) {
        const isDangerous = DANGEROUS_URI_SCHEME_RE.test(normUriTarget);
        const isSafeHyperlink = (typeShort === 'hyperlink' || /^(?:mailto|tel):/i.test(normUriTarget)) && !isDangerous;
        if (opts.strip_external_hyperlinks) {
          shouldDrop = true;
          stats.externalBeaconsStripped += 1;
        } else if (opts.strip_active_content && !isSafeHyperlink) {
          shouldDrop = true;
          stats.externalBeaconsStripped += 1;
        }
      } else if (target) {
        const { resolved, escapesRoot } = resolveInternalRelTarget(relsPath, target);
        if (escapesRoot || (resolved && !keptPathsLower.has(resolved.toLowerCase()))) {
          shouldDrop = true;
          stats.orphanedRelsPruned += 1;
        }
      }

      if (shouldDrop) {
        if (id) removedIds.add(id);
        if (tk.type === 'open') dropDepth = 1;
        continue;
      }
    }

    out.push(tk.raw);
  }

  return { xml: out.join(''), removedIds };
}

/**
 * Prune [Content_Types].xml overrides referencing deleted parts and downgrade macro-enabled Content-Types.
 */
function sanitizeContentTypesXml(xml, keptPathsLower, stripMacros, stats) {
  const tokens = tokenizeXmlLinear(xml);
  const out = [];
  let dropDepth = 0;

  for (const tk of tokens) {
    if (dropDepth > 0) {
      if (tk.type === 'open' && tk.localLower === 'override') dropDepth += 1;
      else if (tk.type === 'close' && tk.localLower === 'override') dropDepth -= 1;
      continue;
    }
    if ((tk.type === 'open' || tk.type === 'self') && tk.localLower === 'override') {
      const attrs = parseTagAttrs(tk.raw);
      let partName = String(attrs.PartName || '').replace(/^\/+/, '');
      try {
        partName = decodeURIComponent(partName);
      } catch {
        // Keep literal partName if malformed percent-encoding
      }
      partName = normalizeZipPath(partName);
      if (partName && !keptPathsLower.has(partName.toLowerCase())) {
        stats.contentTypeOverridesPruned += 1;
        if (tk.type === 'open') dropDepth = 1;
        continue;
      }
      if (stripMacros && attrs.ContentType) {
        const ctLow = attrs.ContentType.toLowerCase();
        const downgraded = MACRO_CONTENT_TYPE_DOWNGRADE[ctLow];
        if (downgraded) {
          stats.macroContentTypesDowngraded += 1;
          out.push(
            tk.raw.replace(/ContentType\s*=\s*(?:"[^"]*"|'[^']*')/i, `ContentType="${downgraded}"`)
          );
          continue;
        }
      }
    }
    out.push(tk.raw);
  }
  return out.join('');
}

function parseRelMap(relsPath, xml) {
  const map = new Map();
  const tokens = tokenizeXmlLinear(xml);
  for (const tk of tokens) {
    if ((tk.type === 'open' || tk.type === 'self') && tk.localLower === 'relationship') {
      const attrs = parseTagAttrs(tk.raw);
      if (attrs.Id && attrs.Target) {
        const { resolved } = resolveInternalRelTarget(relsPath, attrs.Target);
        map.set(attrs.Id, {
          target: attrs.Target,
          resolved: resolved ? resolved.toLowerCase() : null,
          type: String(attrs.Type || '').toLowerCase(),
        });
      }
    }
  }
  return map;
}

/**
 * Update xl/workbook.xml: remove hidden/veryHidden <sheet> entries, remap <definedName localSheetId>,
 * clamp <workbookView activeTab>, and enforce <calcPr fullCalcOnLoad="1"/> when needed.
 */
function sanitizeWorkbookXml(xml, removedSheetIndices, needFullCalcOnLoad, stripAllExternalRefs, wbRemovedRels, stats) {
  const tokens = tokenizeXmlLinear(xml);
  const removedSet = new Set(removedSheetIndices);

  // Build old sheet index -> new sheet index mapping
  let totalSheets = 0;
  for (const tk of tokens) {
    if ((tk.type === 'open' || tk.type === 'self') && tk.localLower === 'sheet') totalSheets += 1;
  }
  const oldToNew = new Map();
  let nextIdx = 0;
  for (let idx = 0; idx < totalSheets; idx += 1) {
    if (!removedSet.has(idx)) {
      oldToNew.set(idx, nextIdx);
      nextIdx += 1;
    }
  }
  const remainingCount = nextIdx;

  const out = [];
  let sheetIdx = 0;
  let dropDepth = 0;
  let dropLocal = '';
  let sawCalcPr = false;

  for (const tk of tokens) {
    if (dropDepth > 0) {
      if (tk.type === 'open' && tk.localLower === dropLocal) dropDepth += 1;
      else if (tk.type === 'close' && tk.localLower === dropLocal) dropDepth -= 1;
      continue;
    }

    if ((tk.type === 'open' || tk.type === 'self') && tk.localLower === 'sheet') {
      const curIdx = sheetIdx;
      sheetIdx += 1;
      if (removedSet.has(curIdx)) {
        if (tk.type === 'open') { dropDepth = 1; dropLocal = 'sheet'; }
        continue;
      }
      out.push(tk.raw);
      continue;
    }

    if ((tk.type === 'open' || tk.type === 'self') && tk.localLower === 'definedname' && removedSet.size > 0) {
      const attrs = parseTagAttrs(tk.raw);
      if (attrs.localSheetId !== undefined) {
        const oldId = parseStrictNonNegInt(attrs.localSheetId);
        if (oldId !== null) {
          if (removedSet.has(oldId)) {
            stats.orphanedDefinedNamesPruned += 1;
            if (tk.type === 'open') { dropDepth = 1; dropLocal = 'definedname'; }
            continue;
          }
          const mapped = oldToNew.get(oldId);
          if (mapped !== undefined && mapped !== oldId) {
            out.push(tk.raw.replace(/\blocalSheetId\s*=\s*(?:"[^"]*"|'[^']*')/, `localSheetId="${mapped}"`));
            continue;
          }
        }
      }
      out.push(tk.raw);
      continue;
    }

    if ((tk.type === 'open' || tk.type === 'self') && tk.localLower === 'workbookview' && removedSet.size > 0) {
      const attrs = parseTagAttrs(tk.raw);
      if (attrs.activeTab !== undefined) {
        const oldTab = parseStrictNonNegInt(attrs.activeTab);
        const mapped = oldTab !== null && oldToNew.has(oldTab) ? oldToNew.get(oldTab) : 0;
        const clamped = Math.max(0, Math.min(mapped, Math.max(0, remainingCount - 1)));
        out.push(tk.raw.replace(/\bactiveTab\s*=\s*(?:"[^"]*"|'[^']*')/, `activeTab="${clamped}"`));
        continue;
      }
      out.push(tk.raw);
      continue;
    }

    if (stripAllExternalRefs && (tk.type === 'open' || tk.type === 'self') && tk.localLower === 'externalreferences') {
      if (tk.type === 'open') { dropDepth = 1; dropLocal = 'externalreferences'; }
      continue;
    }
    if (!stripAllExternalRefs && wbRemovedRels && wbRemovedRels.size > 0 && (tk.type === 'open' || tk.type === 'self') && tk.localLower === 'externalreference') {
      const eAttrs = parseTagAttrs(tk.raw);
      const rid = eAttrs['r:id'] || '';
      if (rid && wbRemovedRels.has(rid)) {
        if (tk.type === 'open') { dropDepth = 1; dropLocal = 'externalreference'; }
        continue;
      }
    }

    if ((tk.type === 'open' || tk.type === 'self') && tk.localLower === 'calcpr') {
      sawCalcPr = true;
      if (needFullCalcOnLoad) {
        stats.fullCalcOnLoadApplied = true;
        const cAttrs = parseTagAttrs(tk.raw);
        if (cAttrs.fullCalcOnLoad !== undefined) {
          out.push(tk.raw.replace(/\bfullCalcOnLoad\s*=\s*(?:"[^"]*"|'[^']*')/, 'fullCalcOnLoad="1"'));
        } else {
          out.push(tk.raw.replace(/(\/?>)$/, ' fullCalcOnLoad="1"$1'));
        }
        continue;
      }
      out.push(tk.raw);
      continue;
    }

    if (tk.type === 'close' && tk.localLower === 'workbook' && needFullCalcOnLoad && !sawCalcPr) {
      stats.fullCalcOnLoadApplied = true;
      const prefix = tk.qname.includes(':') ? tk.qname.slice(0, tk.qname.indexOf(':') + 1) : '';
      out.push(`<${prefix}calcPr fullCalcOnLoad="1"/>`);
      out.push(tk.raw);
      continue;
    }

    out.push(tk.raw);
  }
  let resWb = out.join('');
  if (!stripAllExternalRefs && wbRemovedRels && wbRemovedRels.size > 0 && /<(?:[A-Za-z0-9_-]+:)?externalReferences\b/i.test(resWb)) {
    const wtks = tokenizeXmlLinear(resWb);
    const wout = [];
    for (let wi = 0; wi < wtks.length; wi += 1) {
      const wt = wtks[wi];
      if (wt.type === 'self' && wt.localLower === 'externalreferences') continue;
      if (wt.type === 'open' && wt.localLower === 'externalreferences') {
        let wj = wi + 1;
        let hasChild = false;
        let d = 1;
        while (wj < wtks.length && d > 0) {
          const cur = wtks[wj];
          if (cur.type === 'open' && cur.localLower === 'externalreferences') d += 1;
          else if (cur.type === 'close' && cur.localLower === 'externalreferences') d -= 1;
          else if (d === 1 && (cur.type === 'open' || cur.type === 'self')) hasChild = true;
          if (d === 0) break;
          wj += 1;
        }
        if (!hasChild && wj < wtks.length) { wi = wj; continue; }
      }
      wout.push(wt.raw);
    }
    resWb = wout.join('');
  }
  return resWb;
}

function sanitizePptxXml(partLow, xml, removedRelIdsForPart, removedSlideRelIds, removedSlideNumericIds) {
  const isPres = partLow === 'ppt/presentation.xml';
  const hasDanglingRels = Boolean(removedRelIdsForPart && removedRelIdsForPart.size > 0);
  const hasRemovedSlides = Boolean(removedSlideRelIds && removedSlideRelIds.size > 0);
  const hasRemovedNumericIds = Boolean(removedSlideNumericIds && removedSlideNumericIds.size > 0);
  if (!hasDanglingRels && !(isPres && (hasRemovedSlides || hasRemovedNumericIds))) return xml;

  const pptDanglingDrop = new Set([
    'hlinkclick',
    'hlinkhover',
    'oleobj',
    'control',
    'commentrel',
    'authorlstrel',
  ]);
  const tokens = tokenizeXmlLinear(xml);
  const out = [];
  let dropDepth = 0;
  let dropLocal = '';

  for (const tk of tokens) {
    if (dropDepth > 0) {
      if (tk.type === 'open' && tk.localLower === dropLocal) dropDepth += 1;
      else if (tk.type === 'close' && tk.localLower === dropLocal) dropDepth -= 1;
      continue;
    }

    if (tk.type === 'open' || tk.type === 'self') {
      if (isPres && tk.localLower === 'sldid') {
        const attrs = parseTagAttrs(tk.raw);
        const rid = attrs['r:id'] || '';
        const numId = attrs.id || '';
        if (
          (hasRemovedSlides && rid && removedSlideRelIds.has(rid)) ||
          (hasRemovedNumericIds && !rid && numId && removedSlideNumericIds.has(String(numId)))
        ) {
          if (tk.type === 'open') { dropDepth = 1; dropLocal = 'sldid'; }
          continue;
        }
      }
      if (tk.localLower === 'sld') {
        const attrs = parseTagAttrs(tk.raw);
        const rid = attrs['r:id'] || '';
        if (rid && ((isPres && hasRemovedSlides && removedSlideRelIds.has(rid)) || (hasDanglingRels && removedRelIdsForPart.has(rid)))) {
          if (tk.type === 'open') { dropDepth = 1; dropLocal = 'sld'; }
          continue;
        }
      }
      if (hasDanglingRels && pptDanglingDrop.has(tk.localLower)) {
        const attrs = parseTagAttrs(tk.raw);
        const rid = attrs['r:id'] || attrs.id || '';
        if (rid && removedRelIdsForPart.has(rid)) {
          if (tk.type === 'open') { dropDepth = 1; dropLocal = tk.localLower; }
          continue;
        }
      }
      if (hasDanglingRels && tk.localLower === 'blip') {
        const attrs = parseTagAttrs(tk.raw);
        let rawTag = tk.raw;
        if (attrs['r:link'] && removedRelIdsForPart.has(attrs['r:link'])) {
          rawTag = rawTag.replace(/\s+r:link\s*=\s*(?:"[^"]*"|'[^']*')/i, '');
        }
        if (attrs['r:embed'] && removedRelIdsForPart.has(attrs['r:embed'])) {
          rawTag = rawTag.replace(/\s+r:embed\s*=\s*(?:"[^"]*"|'[^']*')/i, '');
        }
        if (rawTag !== tk.raw) {
          out.push(rawTag);
          continue;
        }
      }
    }
    out.push(tk.raw);
  }
  return out.join('');
}

function resolveRelsOwnerLower(relsLow) {
  if (!relsLow.endsWith('.rels') || relsLow === '_rels/.rels') return null;
  const idx = relsLow.lastIndexOf('/_rels/');
  if (idx !== -1) return `${relsLow.slice(0, idx)}/${relsLow.slice(idx + 7, -5)}`;
  if (relsLow.startsWith('_rels/')) return relsLow.slice(6, -5);
  return null;
}

function partRelsPathLower(partLow) {
  const slash = partLow.lastIndexOf('/');
  const dir = slash !== -1 ? partLow.slice(0, slash) : '';
  const base = slash !== -1 ? partLow.slice(slash + 1) : partLow;
  return `${dir ? `${dir}/` : ''}_rels/${base}.rels`;
}

function collectUsedSharedStringIndices(xml, usedSet) {
  if (!xml || !/<(?:[A-Za-z0-9_-]+:)?c\b/i.test(xml)) return;
  const tokens = tokenizeXmlLinear(xml);
  for (let i = 0; i < tokens.length; i += 1) {
    const tk = tokens[i];
    if (tk.type === 'open' && tk.localLower === 'c') {
      const attrs = parseTagAttrs(tk.raw);
      if (String(attrs.t || '') !== 's') continue;
      let j = i + 1;
      let depth = 1;
      while (j < tokens.length && depth > 0) {
        const ct = tokens[j];
        if (ct.type === 'open' && ct.localLower === 'c') depth += 1;
        else if (ct.type === 'close' && ct.localLower === 'c') depth -= 1;
        else if (depth === 1 && ct.type === 'open' && ct.localLower === 'v') {
          let vb = '';
          let k = j + 1;
          while (k < tokens.length && !(tokens[k].type === 'close' && tokens[k].localLower === 'v')) {
            if (tokens[k].type === 'text') vb += tokens[k].raw;
            else if (tokens[k].type === 'cdata') vb += tokens[k].inner;
            k += 1;
          }
          const dec = decodeXmlEntities(vb).trim();
          if (/^[0-9]+$/.test(dec)) {
            const normDec = dec.replace(/^0+/, '') || '0';
            if (normDec.length <= 16) {
              const idxVal = parseInt(normDec, 10);
              if (Number.isSafeInteger(idxVal)) usedSet.add(idxVal);
            }
          }
          j = k;
        }
        j += 1;
      }
      i = j - 1;
    }
  }
}

function remapSharedStringRefsInWorksheet(xml, oldToNew) {
  if (!xml || !/<(?:[A-Za-z0-9_-]+:)?c\b/i.test(xml)) return xml;
  const tokens = tokenizeXmlLinear(xml);
  const out = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const tk = tokens[i];
    if (tk.type === 'open' && tk.localLower === 'c') {
      const attrs = parseTagAttrs(tk.raw);
      if (String(attrs.t || '') === 's') {
        out.push(tk.raw);
        let j = i + 1;
        let depth = 1;
        while (j < tokens.length && depth > 0) {
          const ct = tokens[j];
          if (ct.type === 'open' && ct.localLower === 'c') depth += 1;
          else if (ct.type === 'close' && ct.localLower === 'c') depth -= 1;
          if (depth === 1 && ct.type === 'open' && ct.localLower === 'v') {
            out.push(ct.raw);
            let vb = '';
            let rawInner = '';
            let k = j + 1;
            while (k < tokens.length && !(tokens[k].type === 'close' && tokens[k].localLower === 'v')) {
              rawInner += tokens[k].raw;
              if (tokens[k].type === 'text') vb += tokens[k].raw;
              else if (tokens[k].type === 'cdata') vb += tokens[k].inner;
              k += 1;
            }
            const dec = decodeXmlEntities(vb).trim();
            if (/^[0-9]+$/.test(dec)) {
              const normDec = dec.replace(/^0+/, '') || '0';
              const oldIdx = normDec.length <= 16 ? parseInt(normDec, 10) : NaN;
              out.push(Number.isSafeInteger(oldIdx) && oldToNew.has(oldIdx) ? String(oldToNew.get(oldIdx)) : rawInner);
            } else {
              out.push(rawInner);
            }
            if (k < tokens.length) out.push(tokens[k].raw);
            j = k + 1;
            continue;
          }
          out.push(ct.raw);
          j += 1;
        }
        i = j - 1;
        continue;
      }
    }
    out.push(tk.raw);
  }
  return out.join('');
}

function compactSharedStringsXml(xml, usedSet, stats) {
  const tokens = tokenizeXmlLinear(xml);
  const siBlocks = [];
  let sstOpenIdx = -1;
  let sstCloseIdx = -1;
  const prefixTokens = [];
  const suffixTokens = [];

  let i = 0;
  while (i < tokens.length) {
    const tk = tokens[i];
    if (sstOpenIdx === -1) {
      if (tk.type === 'open' && tk.localLower === 'sst') {
        sstOpenIdx = i;
      } else {
        prefixTokens.push(tk.raw);
      }
      i += 1;
      continue;
    }
    if (sstCloseIdx === -1) {
      if (tk.type === 'close' && tk.localLower === 'sst') {
        sstCloseIdx = i;
        suffixTokens.push(tk.raw);
        i += 1;
        continue;
      }
      if ((tk.type === 'open' || tk.type === 'self') && tk.localLower === 'si') {
        if (tk.type === 'self') {
          siBlocks.push(tk.raw);
          i += 1;
          continue;
        }
        const parts = [tk.raw];
        let j = i + 1;
        let d = 1;
        while (j < tokens.length && d > 0) {
          parts.push(tokens[j].raw);
          if (tokens[j].type === 'open' && tokens[j].localLower === 'si') d += 1;
          else if (tokens[j].type === 'close' && tokens[j].localLower === 'si') d -= 1;
          j += 1;
        }
        siBlocks.push(parts.join(''));
        i = j;
        continue;
      }
      i += 1;
      continue;
    }
    suffixTokens.push(tk.raw);
    i += 1;
  }

  if (sstOpenIdx === -1 || sstCloseIdx === -1 || siBlocks.length === 0) {
    return { xml, oldToNew: null };
  }

  const oldToNew = new Map();
  const keptSi = [];
  for (let idx = 0; idx < siBlocks.length; idx += 1) {
    if (usedSet.has(idx)) {
      oldToNew.set(idx, keptSi.length);
      keptSi.push(siBlocks[idx]);
    }
  }
  const pruned = siBlocks.length - keptSi.length;
  if (pruned <= 0) return { xml, oldToNew: null };

  stats.sharedStringsPruned += pruned;
  let sstTag = tokens[sstOpenIdx].raw;
  const sstAttrs = parseTagAttrs(sstTag);
  if (sstAttrs.count !== undefined) {
    sstTag = sstTag.replace(/\bcount\s*=\s*(?:"[^"]*"|'[^']*')/, `count="${keptSi.length}"`);
  }
  if (sstAttrs.uniqueCount !== undefined) {
    sstTag = sstTag.replace(/\buniqueCount\s*=\s*(?:"[^"]*"|'[^']*')/, `uniqueCount="${keptSi.length}"`);
  }
  return {
    xml: prefixTokens.join('') + sstTag + keptSi.join('') + suffixTokens.join(''),
    oldToNew,
  };
}

function resolveOptions(rawOpts = {}) {
  const presetRaw = rawOpts.preset !== undefined ? String(rawOpts.preset).trim().toLowerCase() : 'external_share';
  if (!VALID_SANITIZE_PRESETS.includes(presetRaw)) {
    return {
      error: `Invalid preset "${String(rawOpts.preset).slice(0, 32)}". Supported presets: ${VALID_SANITIZE_PRESETS.join(', ')}.`,
      error_code: 'INVALID_OPTIONS',
    };
  }
  const redlineRaw = rawOpts.redline_mode !== undefined ? String(rawOpts.redline_mode).trim().toLowerCase() : 'accept_all';
  if (!VALID_REDLINE_MODES.includes(redlineRaw)) {
    return {
      error: `Invalid redline_mode "${String(rawOpts.redline_mode).slice(0, 32)}". Supported modes: ${VALID_REDLINE_MODES.join(', ')}.`,
      error_code: 'INVALID_OPTIONS',
    };
  }
  const boolOr = (val, def) => (val === undefined ? def : Boolean(val));
  const isStrict = presetRaw === 'strict_clean';
  const isRag = presetRaw === 'rag_clean';
  return {
    preset: presetRaw,
    redline_mode: redlineRaw,
    dry_run: Boolean(rawOpts.dry_run),
    verify_after: rawOpts.verify_after !== undefined ? Boolean(rawOpts.verify_after) : true,
    if_match_sha256:
      rawOpts.if_match_sha256 !== undefined && rawOpts.if_match_sha256 !== null && String(rawOpts.if_match_sha256).trim() !== ''
        ? String(rawOpts.if_match_sha256).trim().toLowerCase()
        : null,
    strip_comments: boolOr(rawOpts.strip_comments, true),
    strip_hidden_layers: boolOr(rawOpts.strip_hidden_layers, true),
    strip_speaker_notes: boolOr(rawOpts.strip_speaker_notes, true),
    strip_metadata: boolOr(rawOpts.strip_metadata, true),
    strip_active_content: boolOr(rawOpts.strip_active_content, true),
    strip_embeddings: boolOr(rawOpts.strip_embeddings, !isRag),
    strip_invisible_unicode: boolOr(rawOpts.strip_invisible_unicode, true),
    strip_external_hyperlinks: boolOr(rawOpts.strip_external_hyperlinks, isStrict),
    strip_xml_comments: boolOr(rawOpts.strip_xml_comments, isStrict),
    repair_stale_formula_cache: boolOr(rawOpts.repair_stale_formula_cache, true),
  };
}

function summarizeAuditForDelta(audit) {
  if (!audit) return null;
  const sig = audit.signals || {};
  return {
    risk_level: audit.risk_level || 'unknown',
    findings_count: Array.isArray(audit.findings) ? audit.findings.length : 0,
    high_findings_count: Array.isArray(audit.findings)
      ? audit.findings.filter((f) => /^(?:CRITICAL|HIGH):/i.test(f)).length
      : 0,
    medium_findings_count: Array.isArray(audit.findings)
      ? audit.findings.filter((f) => /^MEDIUM:/i.test(f)).length
      : 0,
    low_findings_count: Array.isArray(audit.findings)
      ? audit.findings.filter((f) => /^LOW:/i.test(f)).length
      : 0,
    tracked_deletions_count: sig.tracked_deletions_count || 0,
    tracked_insertions_count: sig.tracked_insertions_count || 0,
    comments_count: sig.comments_count || 0,
    has_hidden_text: Boolean(sig.has_hidden_text),
    very_hidden_sheets_count: sig.very_hidden_sheets_count || 0,
    hidden_sheets_count: sig.hidden_sheets_count || 0,
    hidden_slides_count: sig.hidden_slides_count || 0,
    speaker_notes_slides_count: sig.speaker_notes_slides_count || 0,
    has_macros: Boolean(sig.has_macros || sig.has_activex || sig.has_xlm_macros),
    has_dde_or_external_fields: Boolean(sig.has_dde_or_external_fields),
    external_beacons_count: Array.isArray(sig.external_beacon_targets) ? sig.external_beacon_targets.length : 0,
    embedded_files_count: Array.isArray(sig.embedded_files) ? sig.embedded_files.length : 0,
    broken_internal_rels_count: Array.isArray(sig.broken_internal_rels) ? sig.broken_internal_rels.length : 0,
    metadata_fields_count: sig.metadata_fields ? Object.keys(sig.metadata_fields).length : 0,
    custom_xml_parts_count: sig.custom_xml_parts_count || 0,
    invisible_unicode_total:
      (sig.invisible_unicode_counts?.zero_width || 0) +
      (sig.invisible_unicode_counts?.bidi_control || 0) +
      (sig.invisible_unicode_counts?.unicode_tag || 0),
  };
}

function buildFailClosedSanitizeResult(format, bytes, beforeSha256, errorMsg, errorCode = 'FAIL_CLOSED') {
  return {
    engine_version: SANITIZE_ENGINE_VERSION,
    ok: false,
    valid_document: false,
    format: format || 'unknown',
    bytes_before: bytes || 0,
    bytes_after: 0,
    before_sha256: beforeSha256 || '',
    after_sha256: null,
    dry_run: false,
    error_code: errorCode,
    error: errorMsg,
    warnings: [],
    parts_removed: [],
    parts_modified: [],
    operations_applied: {},
    before_vs_after: null,
    sanitized_buffer: null,
  };
}

/**
 * Pure deterministic copy-only OOXML sanitizer. Never mutates input buffer or filesystem.
 * @param {Buffer|Uint8Array} inputBuf
 * @param {object} [rawOpts]
 */
export function sanitizeOoxmlBuffer(inputBuf, rawOpts = {}) {
  const buf = Buffer.isBuffer(inputBuf) ? inputBuf : inputBuf instanceof Uint8Array ? Buffer.from(inputBuf) : null;
  if (!buf || buf.length === 0) {
    return buildFailClosedSanitizeResult('unknown', 0, '', 'Empty or invalid input buffer; fail-closed.', 'INVALID_INPUT');
  }
  if (buf.length > MAX_OOXML_BYTES) {
    return buildFailClosedSanitizeResult(
      'unknown',
      buf.length,
      '',
      `Input exceeds ${MAX_OOXML_BYTES} byte OOXML sanitization cap; fail-closed.`,
      'SIZE_LIMIT_EXCEEDED',
    );
  }

  const beforeSha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const opts = resolveOptions(rawOpts);
  if (opts.error) {
    return buildFailClosedSanitizeResult('unknown', buf.length, beforeSha256, opts.error, opts.error_code);
  }

  if (opts.if_match_sha256) {
    if (!/^[0-9a-f]{64}$/.test(opts.if_match_sha256)) {
      return buildFailClosedSanitizeResult(
        'unknown',
        buf.length,
        beforeSha256,
        'Invalid if_match_sha256: expected a 64-character lowercase/uppercase SHA-256 hex digest.',
        'INVALID_OPTIONS',
      );
    }
    if (opts.if_match_sha256 !== beforeSha256) {
      return buildFailClosedSanitizeResult(
        'unknown',
        buf.length,
        beforeSha256,
        `ETag mismatch: expected ${opts.if_match_sha256}, actual input SHA-256 is ${beforeSha256}.`,
        'ETAG_MISMATCH',
      );
    }
  }

  // Step 1: Pre-flight security audit (fail-closed on Zip-Slip, duplicate shadowing, encryption, zip bombs)
  const beforeAudit = auditOoxmlBuffer(buf);
  const format = beforeAudit.format || 'unknown';
  const bSig = beforeAudit.signals || {};
  if (!beforeAudit.valid_ooxml_package || !['docx', 'xlsx', 'pptx'].includes(format)) {
    return buildFailClosedSanitizeResult(
      format,
      buf.length,
      beforeSha256,
      (beforeAudit.findings && beforeAudit.findings[0]) || 'Unsupported or invalid OOXML (.docx/.xlsx/.pptx) package; fail-closed.',
      bSig.is_encrypted || format === 'encrypted_ooxml' ? 'ENCRYPTED_PACKAGE' : 'INVALID_OOXML',
    );
  }
  if (
    bSig.has_zip_slip ||
    (bSig.duplicate_zip_entries_count || 0) > 0 ||
    bSig.zip_bomb_or_cap_exceeded ||
    bSig.is_encrypted ||
    (bSig.uninspected_entries || 0) > 0
  ) {
    return buildFailClosedSanitizeResult(
      format,
      buf.length,
      beforeSha256,
      'Archive rejected (fail-closed): Zip-Slip, duplicate entry shadowing, encryption, or uninspected/capped ZIP entry detected.',
      'UNSAFE_ARCHIVE',
    );
  }

  // Step 2: Strictly extract all entries (XML + lossless binary media/themes/charts)
  const readRes = readAllZipEntriesStrict(buf);
  if (!readRes.ok) {
    return buildFailClosedSanitizeResult(format, buf.length, beforeSha256, readRes.error, 'UNSAFE_ARCHIVE');
  }

  const entries = readRes.entries;
  const getByLower = (lowName) => {
    for (const [k, v] of entries.entries()) {
      if (k.toLowerCase() === lowName) return v;
    }
    return null;
  };

  const partsToDelete = new Set(); // lowercase normalized paths
  const warnings = [];
  const stats = {
    trackedDeletionsResolved: 0,
    trackedInsertionsResolved: 0,
    revisionMetaStripped: 0,
    trackRevisionsDisabled: 0,
    vanishedRunsStripped: 0,
    commentPartsRemoved: 0,
    commentRefsStripped: 0,
    hiddenSheetsRemoved: 0,
    hiddenSlidesRemoved: 0,
    speakerNotesRemoved: 0,
    macrosAndActiveXRemoved: 0,
    macroContentTypesDowngraded: 0,
    dangerousFieldsNeutralized: 0,
    dangerousFormulasNeutralized: 0,
    externalBeaconsStripped: 0,
    attachedTemplatesStripped: 0,
    embeddingsRemoved: 0,
    metadataFieldsScrubbed: 0,
    customPropsAndXmlRemoved: 0,
    dtdStripped: 0,
    xmlCommentsStripped: 0,
    invisibleUnicodeStripped: 0,
    orphanedRelsPruned: 0,
    orphanedDefinedNamesPruned: 0,
    sharedStringsPruned: 0,
    contentTypeOverridesPruned: 0,
    fullCalcOnLoadApplied: false,
  };

  // Step 2b: Pre-sanitize XML/rels common security (DTD, comments, PIs, invisible Unicode in tags/attrs)
  // BEFORE Step 3/4/Orphan-Part GC so stealth entities like state="very&#x200B;Hidden" or show="&#x200B;0"
  // cannot evade structural inspection and later become active. Per-entry stats are accumulated ONLY for surviving parts.
  for (const entry of entries.values()) {
    if (!entry.isText || typeof entry.text !== 'string') continue;
    entry.origText = entry.text;
    const localCommonStats = { dtdStripped: 0, xmlCommentsStripped: 0, invisibleUnicodeStripped: 0 };
    entry.text = sanitizeCommonXmlSecurity(entry.text, opts, localCommonStats);
    entry.localCommonStats = localCommonStats;
  }

  // Step 3: Mark whole-part removals by category
  for (const [partName, entry] of entries.entries()) {
    const low = partName.toLowerCase();

    if (opts.strip_active_content) {
      if (
        /(^|\/)(vbaproject\.bin|vbadata\.xml)$/i.test(low) ||
        /(^|\/)activex\/.+$/i.test(low) ||
        low.startsWith('xl/macrosheets/') ||
        low.startsWith('xl/dialogsheets/') ||
        low.startsWith('xl/externallinks/')
      ) {
        partsToDelete.add(low);
        if (low.startsWith('xl/externallinks/')) stats.externalBeaconsStripped += 1;
        else stats.macrosAndActiveXRemoved += 1;
        continue;
      }
    }

    if (opts.strip_embeddings && /^(word|xl|ppt)\/embeddings\/.+$/i.test(low)) {
      partsToDelete.add(low);
      stats.embeddingsRemoved += 1;
      continue;
    }

    if (opts.strip_metadata) {
      if (low === 'docprops/custom.xml' || low.startsWith('docprops/thumbnail.') || low.startsWith('customxml/')) {
        partsToDelete.add(low);
        stats.customPropsAndXmlRemoved += 1;
        continue;
      }
    }

    if (opts.strip_comments) {
      if (
        /^word\/.*comment.*\.xml$/i.test(low) ||
        low === 'word/people.xml' ||
        /^xl\/.*comment.*\.xml$/i.test(low) ||
        /^xl\/threadedcomments\/.+\.xml$/i.test(low) ||
        /^xl\/persons\/.+\.xml$/i.test(low) ||
        /^xl\/revisions\/.+\.xml$/i.test(low) ||
        /^ppt\/.*comment.*\.xml$/i.test(low) ||
        low === 'ppt/commentauthors.xml' ||
        low === 'ppt/authors.xml'
      ) {
        partsToDelete.add(low);
        stats.commentPartsRemoved += 1;
        continue;
      }
    }

    if (format === 'pptx' && opts.strip_speaker_notes) {
      const isNotesMaster = low.startsWith('ppt/notesmasters/');
      let isNotesPart = false;
      if (!isNotesMaster && /^ppt\/notesslides\/.+\.xml(?:\.rels)?$/i.test(low)) {
        isNotesPart = true;
      } else if (!isNotesMaster && low.startsWith('ppt/') && low.endsWith('.xml') && !low.endsWith('.rels') && entry.isText && entry.text) {
        const rootTk = tokenizeXmlLinear(entry.text).find((t) => t.type === 'open' || t.type === 'self');
        if (rootTk && rootTk.localLower === 'notes') isNotesPart = true;
      }
      if (isNotesPart) {
        partsToDelete.add(low);
        if (!low.endsWith('.rels')) stats.speakerNotesRemoved += 1;
        continue;
      }
    }
  }

  // Step 4: Format-specific structural removals (XLSX hidden/veryHidden + deleted macro/dialog sheets, PPTX hidden slides)
  const removedSheetIndices = [];
  if (format === 'xlsx') {
    const wbEntry = getByLower('xl/workbook.xml');
    const wbRelsEntry = getByLower('xl/_rels/workbook.xml.rels');
    if (wbEntry && wbEntry.text) {
      const wbRelMap = wbRelsEntry && wbRelsEntry.text ? parseRelMap('xl/_rels/workbook.xml.rels', wbRelsEntry.text) : new Map();
      const sheetTokens = tokenizeXmlLinear(wbEntry.text).filter(
        (tk) => (tk.type === 'open' || tk.type === 'self') && tk.localLower === 'sheet',
      );
      const forcedRemoved = []; // sheets whose target part was already marked deleted (e.g. xl/macrosheets/*, xl/dialogsheets/*)
      const hiddenCandidates = [];
      let survivingNonHiddenCount = 0;
      for (let sIdx = 0; sIdx < sheetTokens.length; sIdx += 1) {
        const attrs = parseTagAttrs(sheetTokens[sIdx].raw);
        const st = String(attrs.state || '').trim().toLowerCase();
        const rid = attrs['r:id'] || attrs.id || '';
        const rel = wbRelMap.get(rid);
        const targetLow = rel && rel.resolved ? rel.resolved : null;
        if (targetLow && partsToDelete.has(targetLow)) {
          forcedRemoved.push({ idx: sIdx, rid, resolved: targetLow });
          continue;
        }
        if (opts.strip_hidden_layers && (st === 'veryhidden' || st === 'hidden')) {
          hiddenCandidates.push({ idx: sIdx, rid, resolved: targetLow });
        } else {
          survivingNonHiddenCount += 1;
        }
      }
      if (sheetTokens.length > 0 && forcedRemoved.length === sheetTokens.length) {
        return buildFailClosedSanitizeResult(
          format,
          buf.length,
          beforeSha256,
          'Workbook contains only macro/dialog sheets and zero surviving worksheets after active-content removal; fail-closed.',
          'UNSAFE_ARCHIVE',
        );
      }
      for (const fr of forcedRemoved) {
        removedSheetIndices.push(fr.idx);
        if (fr.resolved) {
          const sheetRelsLow = partRelsPathLower(fr.resolved);
          if (getByLower(sheetRelsLow)) partsToDelete.add(sheetRelsLow);
        }
      }
      if (hiddenCandidates.length > 0 && survivingNonHiddenCount === 0) {
        warnings.push('Skipped removing hidden Excel sheet(s) because at least one visible worksheet is required.');
      } else {
        for (const cand of hiddenCandidates) {
          removedSheetIndices.push(cand.idx);
          stats.hiddenSheetsRemoved += 1;
          if (cand.resolved) {
            partsToDelete.add(cand.resolved);
            const sheetRelsLow = partRelsPathLower(cand.resolved);
            if (getByLower(sheetRelsLow)) partsToDelete.add(sheetRelsLow);
          }
        }
      }
      removedSheetIndices.sort((a, b) => a - b);
    }
  }

  const removedPptxSlideRelIds = new Set();
  const removedPptxSlideNumericIds = new Set();
  if (format === 'pptx' && opts.strip_hidden_layers) {
    const presEntry = getByLower('ppt/presentation.xml');
    const presRelsEntry = getByLower('ppt/_rels/presentation.xml.rels');
    if (presEntry && presEntry.text && presRelsEntry && presRelsEntry.text) {
      const presRelMap = parseRelMap('ppt/_rels/presentation.xml.rels', presRelsEntry.text);
      const sldIdTokens = tokenizeXmlLinear(presEntry.text).filter(
        (tk) => (tk.type === 'open' || tk.type === 'self') && tk.localLower === 'sldid' && /\br:id\s*=/i.test(tk.raw),
      );
      const hiddenSlides = [];
      let visibleSlides = 0;
      for (const tk of sldIdTokens) {
        const attrs = parseTagAttrs(tk.raw);
        const rid = attrs['r:id'] || '';
        const numId = attrs.id ? String(attrs.id) : '';
        const rel = presRelMap.get(rid);
        const slideEntry = rel && rel.resolved ? getByLower(rel.resolved) : null;
        let isHidden = false;
        if (slideEntry && slideEntry.text) {
          const sldOpen = tokenizeXmlLinear(slideEntry.text).find(
            (st) => (st.type === 'open' || st.type === 'self') && st.localLower === 'sld',
          );
          if (sldOpen) {
            const sAttrs = parseTagAttrs(sldOpen.raw);
            const show = String(sAttrs.show ?? '').trim().toLowerCase();
            if (show === '0' || show === 'false') isHidden = true;
          }
        }
        if (isHidden) hiddenSlides.push({ rid, numId, resolved: rel.resolved });
        else visibleSlides += 1;
      }
      if (hiddenSlides.length > 0 && visibleSlides === 0) {
        warnings.push('Skipped removing hidden PowerPoint slide(s) because at least one visible slide is required.');
      } else {
        for (const hs of hiddenSlides) {
          removedPptxSlideRelIds.add(hs.rid);
          if (hs.numId) removedPptxSlideNumericIds.add(hs.numId);
          stats.hiddenSlidesRemoved += 1;
          partsToDelete.add(hs.resolved);
          const slideRelsLow = partRelsPathLower(hs.resolved);
          if (getByLower(slideRelsLow)) partsToDelete.add(slideRelsLow);
        }
      }
    }
  }

  // Handle comment VML drawings (xl/drawings/vmlDrawing*.vml) BEFORE Transitive Orphan-Part GC so exclusive
  // comment media is GCd while preserving Form Control VML shapes (Button, CheckBox, Drop, etc.)
  if (format === 'xlsx' && opts.strip_comments && stats.commentPartsRemoved > 0) {
    for (const [partName, vmlEntry] of entries.entries()) {
      const low = partName.toLowerCase();
      if (!/^xl\/drawings\/vmldrawing\d+\.vml$/i.test(low) || partsToDelete.has(low) || !vmlEntry.text) continue;
      const objMatches = Array.from(vmlEntry.text.matchAll(/ObjectType\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)).map((m) =>
        String(m[1] || m[2] || '').trim().toLowerCase(),
      );
      const hasNote = objMatches.includes('note');
      const hasNonNote = objMatches.some((t) => t && t !== 'note');
      if (hasNote && !hasNonNote) {
        partsToDelete.add(low);
        const vmlRels = partRelsPathLower(low);
        if (getByLower(vmlRels)) partsToDelete.add(vmlRels);
      } else if (hasNote && hasNonNote) {
        const strippedVml = stripNoteShapesFromMixedVml(vmlEntry.text);
        if (strippedVml !== vmlEntry.text) {
          vmlEntry.text = strippedVml;
          vmlEntry.modified = true;
        }
      }
    }
  }

  // Transitive orphan-part GC: remove exclusive child parts (tables, drawings, charts, diagrams, notes, comment media)
  // transitively reachable ONLY from partsToDelete and NOT reachable from _rels/.rels through surviving parts
  if (partsToDelete.size > 0) {
    const relsEdges = new Map(); // ownerLow ('' for root _rels/.rels) -> Set(targetLow)
    for (const [partName, entry] of entries.entries()) {
      const low = partName.toLowerCase();
      if (!low.endsWith('.rels') || !entry.isText || !entry.text) continue;
      const ownerKey = low === '_rels/.rels' ? '' : resolveRelsOwnerLower(low);
      if (ownerKey === null) continue;
      const rm = parseRelMap(partName, entry.text);
      let set = relsEdges.get(ownerKey);
      if (!set) {
        set = new Set();
        relsEdges.set(ownerKey, set);
      }
      for (const r of rm.values()) {
        if (r.resolved && getByLower(r.resolved)) set.add(r.resolved);
      }
    }

    const reachableFromRoot = new Set();
    const rootQueue = [''];
    while (rootQueue.length > 0) {
      const cur = rootQueue.shift();
      const targets = relsEdges.get(cur);
      if (!targets) continue;
      for (const tgt of targets) {
        if (partsToDelete.has(tgt) || reachableFromRoot.has(tgt)) continue;
        reachableFromRoot.add(tgt);
        rootQueue.push(tgt);
      }
    }

    const reachableFromDeleted = new Set();
    const delQueue = Array.from(partsToDelete);
    while (delQueue.length > 0) {
      const cur = delQueue.shift();
      const targets = relsEdges.get(cur);
      if (!targets) continue;
      for (const tgt of targets) {
        if (reachableFromDeleted.has(tgt)) continue;
        reachableFromDeleted.add(tgt);
        delQueue.push(tgt);
      }
    }

    for (const orphanLow of reachableFromDeleted) {
      if (
        !reachableFromRoot.has(orphanLow) &&
        !partsToDelete.has(orphanLow) &&
        orphanLow !== '[content_types].xml' &&
        orphanLow !== '_rels/.rels'
      ) {
        partsToDelete.add(orphanLow);
        const orphanRels = partRelsPathLower(orphanLow);
        if (getByLower(orphanRels)) partsToDelete.add(orphanRels);
      }
    }
  }

  // Drop stale xl/calcChain.xml whenever sheets or dangerous (including stealth/comment-split & entity-encoded) formulas are removed/neutralized
  let xlsxWillNeutralizeFormulas = false;
  if (format === 'xlsx' && opts.strip_active_content) {
    for (const [partName, entry] of entries.entries()) {
      const low = partName.toLowerCase();
      if (partsToDelete.has(low) || !low.startsWith('xl/') || !low.endsWith('.xml') || !entry.text) continue;
      if (hasDangerousXlsxFormula(entry.text, opts.strip_invisible_unicode)) {
        xlsxWillNeutralizeFormulas = true;
        break;
      }
    }
  }
  if (format === 'xlsx' && (removedSheetIndices.length > 0 || xlsxWillNeutralizeFormulas)) {
    if (getByLower('xl/calcchain.xml')) partsToDelete.add('xl/calcchain.xml');
  }

  // Also remove .rels files whose owner part was deleted (supports both nested dir/_rels/x.rels and root _rels/x.rels)
  for (const [partName] of entries.entries()) {
    const low = partName.toLowerCase();
    const ownerLow = resolveRelsOwnerLower(low);
    if (ownerLow && partsToDelete.has(ownerLow)) partsToDelete.add(low);
  }

  // Build kept part set before OPC rels pruning
  const keptPathsLower = new Set();
  for (const [partName] of entries.entries()) {
    const low = partName.toLowerCase();
    if (!partsToDelete.has(low)) keptPathsLower.add(low);
  }

  // Step 5: Sanitize all `.rels` parts FIRST so we know every removed `r:id` for owner XML cleanup
  const removedRelIdsByOwner = new Map();
  for (const [partName, entry] of entries.entries()) {
    const low = partName.toLowerCase();
    if (partsToDelete.has(low) || !low.endsWith('.rels') || !entry.isText) continue;
    const cur = entry.text;
    const relRes = sanitizeRelsXml(partName, cur, keptPathsLower, opts, stats);
    const next = relRes.xml;
    if (relRes.removedIds.size > 0) {
      const ownerLow = resolveRelsOwnerLower(low);
      if (ownerLow) removedRelIdsByOwner.set(ownerLow, relRes.removedIds);
    }
    if (next !== cur) entry.text = next;
  }

  // Step 6: Sanitize remaining XML parts (metadata, Word redlines/vanish/fields, XLSX formulas/workbook, PPTX presentation/slides, Content_Types)
  let xlsxNeedsFullCalcOnLoad = false;

  for (const [partName, entry] of entries.entries()) {
    const low = partName.toLowerCase();
    if (partsToDelete.has(low) || !entry.isText || low.endsWith('.rels')) continue;
    const cur = entry.text;
    let next = cur;

    if (low === '[content_types].xml') {
      next = sanitizeContentTypesXml(next, keptPathsLower, opts.strip_active_content, stats);
    } else if (opts.strip_metadata && low === 'docprops/core.xml') {
      next = sanitizeMetadataXml(next, CORE_META_PII_FIELDS, stats);
    } else if (opts.strip_metadata && low === 'docprops/app.xml') {
      next = sanitizeMetadataXml(next, APP_META_PII_FIELDS, stats);
    } else if (format === 'docx' && low.startsWith('word/') && low.endsWith('.xml')) {
      next = sanitizeWordXml(partName, next, opts, stats, removedRelIdsByOwner.get(low));
    } else if (format === 'xlsx' && low.startsWith('xl/') && low.endsWith('.xml') && low !== 'xl/workbook.xml') {
      if (/<(?:[A-Za-z0-9_-]+:)?(?:worksheet|sheetData|f|legacyDrawing|hyperlinks|oleObjects|controls)\b/i.test(next)) {
        const wsRes = sanitizeXlsxWorksheetXml(next, opts, stats, removedRelIdsByOwner.get(low));
        next = wsRes.xml;
        if (wsRes.hasUncachedFormula) xlsxNeedsFullCalcOnLoad = true;
      }
      if (removedRelIdsByOwner.has(low)) {
        next = sanitizeDrawingMlDanglingRels(next, removedRelIdsByOwner.get(low));
      }
    } else if (format === 'pptx' && low.startsWith('ppt/') && low.endsWith('.xml')) {
      next = sanitizePptxXml(low, next, removedRelIdsByOwner.get(low), removedPptxSlideRelIds, removedPptxSlideNumericIds);
    }

    if (next !== cur) entry.text = next;
  }

  // Step 6b: Apply xl/workbook.xml sheet removals + definedName localSheetId remapping + Never-Stale fullCalcOnLoad
  if (format === 'xlsx') {
    const wbEntry = getByLower('xl/workbook.xml');
    if (wbEntry && wbEntry.isText && !partsToDelete.has('xl/workbook.xml')) {
      const needCalc = Boolean(
        opts.repair_stale_formula_cache &&
          (xlsxNeedsFullCalcOnLoad || removedSheetIndices.length > 0 || stats.dangerousFormulasNeutralized > 0),
      );
      const wbRemovedRels = removedRelIdsByOwner.get('xl/workbook.xml');
      const stripAllExtRefs = Boolean(opts.strip_active_content);
      if (removedSheetIndices.length > 0 || needCalc || stripAllExtRefs || (wbRemovedRels && wbRemovedRels.size > 0)) {
        const origWb = wbEntry.text;
        const nextWb = sanitizeWorkbookXml(origWb, removedSheetIndices, needCalc, stripAllExtRefs, wbRemovedRels, stats);
        if (nextWb !== origWb) {
          wbEntry.text = nextWb;
          wbEntry.modified = true;
        }
      }
    }

    // Step 6c: Compact sharedStrings.xml (resolved via workbook.xml.rels or fallback) & remap <c t="s"><v>N</v></c>
    if (removedSheetIndices.length > 0 || partsToDelete.size > 0) {
      let sstLow = 'xl/sharedstrings.xml';
      const wbRelsEntry = getByLower('xl/_rels/workbook.xml.rels');
      if (wbRelsEntry && wbRelsEntry.text) {
        const wbRm = parseRelMap('xl/_rels/workbook.xml.rels', wbRelsEntry.text);
        for (const r of wbRm.values()) {
          if (r.resolved && r.type.endsWith('/sharedstrings')) {
            sstLow = r.resolved;
            break;
          }
        }
      }
      const sstEntry = getByLower(sstLow);
      if (sstEntry && sstEntry.isText && !partsToDelete.has(sstLow)) {
        const usedSstIndices = new Set();
        for (const [partName, entry] of entries.entries()) {
          const low = partName.toLowerCase();
          if (partsToDelete.has(low) || !entry.isText || !low.startsWith('xl/') || !low.endsWith('.xml') || low === sstLow) {
            continue;
          }
          collectUsedSharedStringIndices(entry.text, usedSstIndices);
        }
        const sstRes = compactSharedStringsXml(sstEntry.text, usedSstIndices, stats);
        if (sstRes.oldToNew) {
          sstEntry.text = sstRes.xml;
          sstEntry.modified = true;
          for (const [partName, entry] of entries.entries()) {
            const low = partName.toLowerCase();
            if (partsToDelete.has(low) || !entry.isText || !low.startsWith('xl/') || !low.endsWith('.xml') || low === sstLow) {
              continue;
            }
            const remapped = remapSharedStringRefsInWorksheet(entry.text, sstRes.oldToNew);
            if (remapped !== entry.text) {
              entry.text = remapped;
              entry.modified = true;
            }
          }
        }
      }
    }
  }

  // Step 7: Final universal "]]>" well-formedness guard, accumulate commonStats for surviving parts, & assemble deterministic ZIP
  const partsRemoved = [];
  const partsModified = [];
  const outputEntries = [];

  for (const [partName, entry] of entries.entries()) {
    const low = partName.toLowerCase();
    if (partsToDelete.has(low)) {
      partsRemoved.push(partName);
      continue;
    }
    if (entry.isText) {
      if (entry.localCommonStats) {
        stats.dtdStripped += entry.localCommonStats.dtdStripped;
        stats.xmlCommentsStripped += entry.localCommonStats.xmlCommentsStripped;
        stats.invisibleUnicodeStripped += entry.localCommonStats.invisibleUnicodeStripped;
      }
      if (entry.text !== entry.origText) {
        if (entry.text.includes(']]>')) {
          entry.text = escapeCoalescedCdataEndInText(entry.text);
        }
        entry.modified = true;
      }
    }
    if (entry.modified) partsModified.push(partName);
    const data = entry.isText ? Buffer.from(entry.text, 'utf8') : entry.rawBytes;
    outputEntries.push({ name: partName, data });
  }
  partsRemoved.sort();
  partsModified.sort();

  const sanitizedBuffer = buildDeterministicZipBuffer(outputEntries);
  if (sanitizedBuffer.length > MAX_OOXML_BYTES) {
    return buildFailClosedSanitizeResult(
      format,
      buf.length,
      beforeSha256,
      `Sanitized OOXML archive (${sanitizedBuffer.length} bytes) exceeds ${MAX_OOXML_BYTES} byte safety ceiling; fail-closed.`,
      'UNSAFE_ARCHIVE'
    );
  }
  const afterSha256 = crypto.createHash('sha256').update(sanitizedBuffer).digest('hex');

  if (
    opts.redline_mode === 'accept_all' &&
    rawOpts.redline_mode === undefined &&
    (stats.trackedDeletionsResolved > 0 || stats.trackedInsertionsResolved > 0)
  ) {
    warnings.push(
      'Tracked revisions were resolved using default redline_mode="accept_all". Review legal/financial changes via dry_run or pass redline_mode="reject_all" or "keep" explicitly before external delivery.'
    );
  }

  // Step 8: Closed-loop verification re-audit on sanitized output
  const afterAudit = opts.verify_after ? auditOoxmlBuffer(sanitizedBuffer) : null;
  const beforeSummary = summarizeAuditForDelta(beforeAudit);
  const afterSummary = summarizeAuditForDelta(afterAudit);

  const operationsApplied = {};
  for (const [k, v] of Object.entries(stats)) {
    if ((typeof v === 'number' && v > 0) || v === true) operationsApplied[k] = v;
  }

  const changed = beforeSha256 !== afterSha256 && (partsRemoved.length > 0 || partsModified.length > 0 || Object.keys(operationsApplied).length > 0);

  return {
    engine_version: SANITIZE_ENGINE_VERSION,
    ok: true,
    valid_document: true,
    format,
    preset: opts.preset,
    redline_mode: opts.redline_mode,
    dry_run: opts.dry_run,
    changed,
    bytes_before: buf.length,
    bytes_after: sanitizedBuffer.length,
    bytes_delta: sanitizedBuffer.length - buf.length,
    before_sha256: beforeSha256,
    after_sha256: afterSha256,
    parts_removed_count: partsRemoved.length,
    parts_modified_count: partsModified.length,
    parts_removed: partsRemoved,
    parts_modified: partsModified,
    operations_applied: operationsApplied,
    warnings,
    before_vs_after: {
      before: beforeSummary,
      after: afterSummary,
      remaining_findings: afterAudit ? afterAudit.findings : null,
      verified_clean: Boolean(afterAudit && afterAudit.valid_ooxml_package && afterAudit.risk_level === 'clean'),
    },
    sanitized_buffer: opts.dry_run ? null : sanitizedBuffer,
  };
}
