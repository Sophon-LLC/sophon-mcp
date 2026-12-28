import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { scanUnicodeText } from './unicode-scan.mjs';

export const OOXML_ENGINE_VERSION = '1.12.0';
export const MAX_OOXML_BYTES = 10 * 1024 * 1024;
const MAX_ZIP_ENTRIES = 2000;
const MAX_ENTRY_UNCOMPRESSED = 4 * 1024 * 1024;
const MAX_TOTAL_UNCOMPRESSED = 20 * 1024 * 1024;
const MAX_XML_SCAN_CHARS = 12 * 1024 * 1024;
const MAX_BEACON_LIST = 50;
const MAX_BROKEN_RELS_LIST = 50;
const MAX_EMBEDDED_LIST = 50;

const OLE2_MAGIC = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
const TEXT_PART_EXT_RE = /\.(xml|rels|vml|txt|csv|htm|html|json)$/i;
// Quote-aware XML 1.0 tag attribute body: permits literal '>' inside quotes while forbidding '<' (per XML 1.0 AttValue) so unclosed tags terminate immediately at the next '<' in strict O(N) time
const TAG_BODY = `(?:[^<>"']|"[^<"]*"|'[^<']*')*`;

const BEACON_SCHEME_LABEL_RE =
  /^(?:https?|wss?|ftp|sftp|ssh|file|data|blob|javascript|vbscript|smb|dav|webdav|mailto|tel|ldaps?|postgresql|mysql|mongodb|redis)$/i;
const OPAQUE_SAFE_SCHEME_RE = /^(?:javascript|vbscript|data|blob|mailto|tel|urn|about|jar|mhtml|ms-[a-z0-9-]{1,20}):$/i;
const SAFE_URI_PROTOCOL_RE = /^[a-z][a-z0-9+.-]{0,24}:$/i;
const SAFE_IPV6_HOST_RE = /^\[[0-9A-Fa-f:.]{2,45}\]$/;
const SAFE_DNS_HOST_CHARS_RE = /^[A-Za-z0-9._-]+$/;

function classifyRedactedHostname(host) {
  if (!host) return 'invalid';
  if (host.startsWith('[')) return SAFE_IPV6_HOST_RE.test(host) ? 'ok' : 'invalid';
  if (!SAFE_DNS_HOST_CHARS_RE.test(host)) return 'invalid';
  if (host.length > 253) return 'oversized';
  for (const lbl of host.split('.')) if (lbl.length > 63) return 'oversized';
  return 'ok';
}

function redactSingleTarget(raw) {
  const s = String(raw || '')
    .replace(/[\x00-\x1f\x7f]/g, '')
    .trim();
  if (!s) return '[redacted]';
  if (s.startsWith('\\\\') || s.startsWith('//')) return 'UNC://[redacted]';
  const norm = /^(?:https?|wss?|ftp|file):/i.test(s)
    ? s.replace(/\\/g, '/').replace(/^([A-Za-z][A-Za-z0-9+.-]{1,24}):\/*/, '$1://')
    : /^[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2,}/i.test(s)
      ? s.replace(/\\/g, '/').replace(/^([A-Za-z][A-Za-z0-9+.-]{1,24}):\/+/, '$1://')
      : s;
  if (/^file:/i.test(norm)) return 'file://[redacted]';
  if (/^data:/i.test(norm)) return 'data:[redacted]';
  try {
    const u = new URL(norm);
    if (u.protocol && u.hostname) {
      if (!SAFE_URI_PROTOCOL_RE.test(u.protocol)) return '[redacted-target]';
      const hc = classifyRedactedHostname(u.hostname);
      if (hc === 'invalid') return '[redacted-target]';
      if (hc === 'oversized') return `${u.protocol}//[redacted]`;
      return `${u.protocol}//${u.hostname}${u.port ? `:${u.port}` : ''}`;
    }
    if (u.protocol && OPAQUE_SAFE_SCHEME_RE.test(u.protocol)) return `${u.protocol}[redacted]`;
  } catch {
    // fall through
  }
  return '[redacted-target]';
}

export function redactBeaconTarget(raw) {
  const s = String(raw || '')
    .replace(/[\x00-\x1f\x7f]/g, '')
    .trim();
  const labelMatch = /^([A-Za-z0-9_.-]{1,64}):\s+(.+)$/.exec(s);
  if (labelMatch && !BEACON_SCHEME_LABEL_RE.test(labelMatch[1])) {
    const safeLabel = labelMatch[1].replace(/SOPHON_UNTRUSTED_DOCUMENT/gi, '_FENCE_');
    return `${safeLabel}: ${redactSingleTarget(labelMatch[2])}`;
  }
  const arrowIdx = s.indexOf(' -> ');
  if (arrowIdx !== -1) {
    const lhs = s.slice(0, arrowIdx).trim();
    if (lhs && !lhs.includes(':') && !lhs.startsWith('//') && !lhs.startsWith('\\\\')) {
      const part = lhs
        .slice(0, 120)
        .replace(/</g, '(')
        .replace(/>/g, ')')
        .replace(/SOPHON_UNTRUSTED_DOCUMENT/gi, '_FENCE_');
      const target = s.slice(arrowIdx + 4).trim();
      return `${part} -> ${redactSingleTarget(target)}`;
    }
  }
  return redactSingleTarget(s);
}

const INVISIBLE_DISPLAY_RE =
  /[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f]|[\udb40][\udc00-\udc7f]/g;

export function stripInvisibleForDisplay(raw) {
  return String(raw ?? '').replace(INVISIBLE_DISPLAY_RE, '');
}

function defangSchemeName(scheme) {
  const low = String(scheme || '').toLowerCase();
  if (low === 'https') return 'hxxps';
  if (low === 'http') return 'hxxp';
  if (low === 'ftp') return 'fxp';
  if (low === 'file') return 'fxle';
  if (low === 'ws') return 'wxs';
  if (low === 'wss') return 'wxss';
  const swapped = low.replace(/[aeiou]/g, 'x');
  if (swapped !== low) return swapped;
  return low.length >= 2 ? `${low[0]}x${low.slice(2)}` : 'x';
}

export function defangSummaryTagPayload(raw, maxLen = 200) {
  let s = stripInvisibleForDisplay(raw).replace(/\s+/g, ' ').trim();
  if (!s) return '';
  // Break chat-template and XML boundary delimiters so raw injection tokens cannot survive
  s = s
    .replace(/<\|/g, '< |')
    .replace(/\|>/g, '| >')
    .replace(/<<\s*(\/?\s*SYS)\s*>>/gi, '< <$1> >')
    .replace(/\[\s*(\/?\s*INST)\s*\]/gi, '[ $1 ]')
    .replace(
      /<\s*(\/?)\s*(system|assistant|user|developer|tool_call|tool_response|function_call|untrusted_document_data|instructions?)/gi,
      '< $1$2'
    );
  // Scrub URL credentials/paths/queries and defang ALL URI schemes (incl. WHATWG single-slash/backslash special schemes & scheme:\\), protocol-relative URLs, non-slash schemes, UNC, and local paths
  s = s
    .replace(/(?<![A-Za-z0-9])(?:(https?|wss?|ftp|file):[\\/]+|([A-Za-z][A-Za-z0-9+.-]{1,24}):[\\/]{2,})[^\s"'<>|)]+/gi, (u, spScheme, genScheme) => {
      const scheme = spScheme || genScheme;
      const red = redactSingleTarget(u);
      const def = defangSchemeName(scheme);
      if (/^file:\/\//i.test(red)) return `fxle://${red.slice(7)}`;
      const prefixRe = new RegExp(`^${scheme.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}:(\\/\\/)?`, 'i');
      if (prefixRe.test(red)) return red.replace(prefixRe, (_, sl) => `${def}:${sl || ''}`);
      return red;
    })
    .replace(/(?<![A-Za-z0-9:/\\])\/\/[^\s"'<>|)]+/g, '[redacted-url]')
    .replace(/(?<![A-Za-z0-9])(javascript|vbscript|data|blob):[^\s"'<>|)]*/gi, (_, sch) => `${defangSchemeName(sch)}:[redacted]`)
    .replace(/(?<![A-Za-z0-9:/\\])\\\\(?:[^\s\\/"'<>|)]*@[^\s"'<>|)]+|[^\s\\/"'<>|)]+\\[^\s"'<>|)]*)/g, 'UNC://[redacted]')
    .replace(/(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/])(?:[^\\/\s"'<>|)]+[\\/])+([^\\/\s"'<>|)]+)/g, '[local-path]/$1')
    .replace(/(?<![A-Za-z0-9._-])\/(?:Users|home|root|private\/var|var\/folders|etc)\/[^\s"'<>|)]+/gi, (m) => {
      const base = m.split('/').filter(Boolean).pop() || 'redacted';
      return `[local-path]/${base.slice(0, 64)}`;
    });
  const chars = Array.from(s);
  return chars.length <= maxLen ? s : chars.slice(0, maxLen).join('');
}

function redactFieldOrFormulaSnippet(raw, maxLen = 160) {
  let s = stripInvisibleForDisplay(raw).replace(/\s+/g, ' ').trim();
  if (!s) return '';
  // Redact all RFC3986/WHATWG scheme:// (incl. single-slash/backslash special schemes & scheme:\\) URIs (strips credentials/path/query/fragment; redacts file://)
  s = s.replace(
    /(?<![A-Za-z0-9])(?:(?:https?|wss?|ftp|file):[\\/]+|[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2,})[^\s"'<>|)]+/gi,
    (u) => redactSingleTarget(u)
  );
  // Redact forward-slash UNC & protocol-relative URLs (//host/share/..., //u:pw@host, //u:pw@[ipv6]/...)
  s = s.replace(
    /(?<![A-Za-z0-9:/\\])\/\/(?:[^\s/?#"'<>|)\\]*@(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::\d+)?(?:[/?#\\][^\s"'<>|)]*)?|[A-Za-z0-9._-]+\/[^\s"'<>|)]+)/g,
    'UNC://[redacted]'
  );
  // Redact backslash UNC paths (\\host\share\..., \\u:pw@host\share, \\u:pw@host)
  s = s.replace(/(?<![A-Za-z0-9:/\\])\\\\(?:[^\s\\/"'<>|)]*@[^\s"'<>|)]+|[^\s\\/"'<>|)]+\\[^\s"'<>|)]*)/g, 'UNC://[redacted]');
  // Redact Windows drive paths with either backslash or forward slash (C:\Users\..., C:/Users/...)
  s = s.replace(/(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/])(?:[^\\/\s"'<>|)]+[\\/])+([^\\/\s"'<>|)]+)/g, '[local-path]/$1');
  // Redact POSIX user/system home & temp paths (/Users/..., /home/..., /root/..., /private/var/..., /var/folders/..., /etc/...)
  s = s.replace(/(?<![A-Za-z0-9._-])\/(?:Users|home|root|private\/var|var\/folders|etc)\/[^\s"'<>|)]+/gi, (m) => {
    const base = m.split('/').filter(Boolean).pop() || 'redacted';
    return `[local-path]/${base.slice(0, 64)}`;
  });
  const chars = Array.from(s);
  return chars.length <= maxLen ? s : chars.slice(0, maxLen).join('');
}

function maskMetaIdentity(raw) {
  const s = stripInvisibleForDisplay(raw).replace(/\s+/g, ' ').trim();
  if (!s) return '';
  const redacted = redactFieldOrFormulaSnippet(s, 120);
  if (redacted !== s) return redacted;
  if (/^[^@\s/:<>]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(s)) {
    const at = s.indexOf('@');
    const local = s.slice(0, at);
    const domain = s.slice(at + 1);
    const safeLocal = local ? `${Array.from(local)[0]}***` : '***';
    return `${safeLocal}@${domain.slice(0, 64)}`;
  }
  return s
    .split(/\s+/)
    .slice(0, 6)
    .map((tok) => {
      const ch = Array.from(tok);
      return ch.length <= 1 ? '*' : `${ch[0]}***`;
    })
    .join(' ');
}

function redactMetadataValue(field, raw) {
  if (field === 'creator' || field === 'lastModifiedBy' || field === 'Manager') {
    return maskMetaIdentity(raw);
  }
  if (field === 'Template') {
    const cleaned = stripInvisibleForDisplay(raw).trim();
    if (/^(?:(?:https?|wss?|ftp|file):[\\/]+|[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2,}|file:)/i.test(cleaned) || cleaned.startsWith('\\\\') || cleaned.startsWith('//')) {
      return redactSingleTarget(cleaned);
    }
    return redactFieldOrFormulaSnippet(cleaned, 120);
  }
  return redactFieldOrFormulaSnippet(raw, 160);
}

function sanitizeFindingPreview(raw, maxLen = 80) {
  const cleaned = defangSummaryTagPayload(raw, maxLen)
    .replace(/[\[\]()<>`|\\"]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.length <= maxLen ? cleaned : Array.from(cleaned).slice(0, maxLen).join('');
}

function decodeXmlBuffer(buf) {
  if (!buf || buf.length === 0) return '';
  let txt;
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    txt = buf.subarray(2).toString('utf16le');
  } else if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const body = buf.subarray(2);
    const swapped = Buffer.allocUnsafe(body.length - (body.length % 2));
    for (let i = 0; i + 1 < body.length; i += 2) {
      swapped[i] = body[i + 1];
      swapped[i + 1] = body[i];
    }
    txt = swapped.toString('utf16le');
  } else if (buf.length >= 4 && buf[0] === 0x3c && buf[1] === 0x00 && buf[3] === 0x00) {
    txt = buf.toString('utf16le');
  } else if (buf.length >= 4 && buf[0] === 0x00 && buf[1] === 0x3c && buf[2] === 0x00) {
    const swapped = Buffer.allocUnsafe(buf.length - (buf.length % 2));
    for (let i = 0; i + 1 < buf.length; i += 2) {
      swapped[i] = buf[i + 1];
      swapped[i + 1] = buf[i];
    }
    txt = swapped.toString('utf16le');
  } else {
    txt = buf.toString('utf8');
  }
  if (txt.charCodeAt(0) === 0xfeff) txt = txt.slice(1);
  return typeof txt.toWellFormed === 'function' ? txt.toWellFormed() : txt;
}

function decodeXmlEntities(str) {
  if (!str || !str.includes('&')) return str || '';
  return str.replace(/&(#(?:[xX][0-9a-fA-F]+|[0-9]+)|amp|lt|gt|quot|apos);/g, (m, ent) => {
    if (ent === 'amp') return '&';
    if (ent === 'lt') return '<';
    if (ent === 'gt') return '>';
    if (ent === 'quot') return '"';
    if (ent === 'apos') return "'";
    let cp;
    if (ent.startsWith('#x') || ent.startsWith('#X')) {
      const hex = ent.slice(2).replace(/^0+/, '') || '0';
      if (hex.length > 6) return m;
      cp = parseInt(hex, 16);
    } else if (ent.startsWith('#')) {
      const dec = ent.slice(1).replace(/^0+/, '') || '0';
      if (dec.length > 7) return m;
      cp = parseInt(dec, 10);
    }
    if (!Number.isInteger(cp) || cp < 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
      return m;
    }
    return String.fromCodePoint(cp);
  });
}

function stripXmlCommentsAndUnwrapCdata(xml) {
  let unclosedComment = false;
  let out = '';
  let i = 0;
  while (i < xml.length) {
    const cStart = xml.indexOf('<!--', i);
    const cdStart = xml.indexOf('<![CDATA[', i);
    const piStart = xml.indexOf('<?', i);
    let next = -1;
    let kind = '';
    if (cStart !== -1) {
      next = cStart;
      kind = 'comment';
    }
    if (cdStart !== -1 && (next === -1 || cdStart < next)) {
      next = cdStart;
      kind = 'cdata';
    }
    if (piStart !== -1 && (next === -1 || piStart < next)) {
      next = piStart;
      kind = 'pi';
    }
    if (next === -1) {
      out += xml.slice(i);
      break;
    }
    out += xml.slice(i, next);
    if (kind === 'cdata') {
      const end = xml.indexOf(']]>', next + 9);
      if (end === -1) {
        unclosedComment = true;
        const raw = xml.slice(next + 9);
        out += raw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
        break;
      }
      const raw = xml.slice(next + 9, end);
      out += raw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
      i = end + 3;
    } else if (kind === 'pi') {
      const end = xml.indexOf('?>', next + 2);
      if (end === -1) {
        unclosedComment = true;
        out += xml.slice(next + 2);
        break;
      }
      out += xml.slice(next, end + 2);
      i = end + 2;
    } else {
      const end = xml.indexOf('-->', next + 4);
      if (end === -1) {
        unclosedComment = true;
        // Preserve remainder so an unclosed comment cannot mask downstream <w:del>, <!DOCTYPE, or DDE tags
        out += xml.slice(next + 4);
        break;
      }
      i = end + 3;
    }
  }
  return { cleaned: out, unclosedComment };
}

function isZipSlipPath(rawName) {
  if (!rawName) return true;
  if (rawName.includes('\0')) return true;
  if (rawName.startsWith('/') || rawName.startsWith('\\')) return true;
  if (/^[A-Za-z]:/.test(rawName)) return true;
  const parts = rawName.split(/[\\/]+/);
  return parts.some((p) => p === '..');
}

function normalizeZipPath(rawName) {
  const trailingSlash = /[\\/]$/.test(rawName);
  const parts = String(rawName || '')
    .replace(/\\/g, '/')
    .split('/')
    .filter((seg) => seg && seg !== '.');
  const joined = parts.join('/');
  return trailingSlash && joined ? `${joined}/` : joined;
}

function resolveInternalRelTarget(relsPath, target) {
  let cleanTarget = String(target || '').split('#')[0].trim();
  if (!cleanTarget || /^null$/i.test(cleanTarget)) return { resolved: null, escapesRoot: false };
  try {
    cleanTarget = decodeURIComponent(cleanTarget);
  } catch {
    // Keep literal target if malformed percent-encoding
  }
  cleanTarget = cleanTarget.replace(/\\/g, '/');

  let baseParts = [];
  if (cleanTarget.startsWith('/')) {
    cleanTarget = cleanTarget.replace(/^\/+/, '');
  } else {
    const normRels = normalizeZipPath(relsPath);
    const idx = normRels.lastIndexOf('/_rels/');
    if (idx !== -1) {
      baseParts = normRels.slice(0, idx).split('/').filter(Boolean);
    } else if (normRels.startsWith('_rels/')) {
      baseParts = [];
    } else {
      const slash = normRels.lastIndexOf('/');
      baseParts = slash !== -1 ? normRels.slice(0, slash).split('/').filter(Boolean) : [];
    }
  }

  const stack = baseParts.slice();
  for (const seg of cleanTarget.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      if (stack.length === 0) {
        return { resolved: null, escapesRoot: true };
      }
      stack.pop();
    } else {
      stack.push(seg);
    }
  }
  return { resolved: stack.join('/'), escapesRoot: false };
}

function findEocdOffset(buf) {
  const minPos = Math.max(0, buf.length - 65557);
  for (let pos = buf.length - 22; pos >= minPos; pos -= 1) {
    if (buf.readUInt32LE(pos) === 0x06054b50) {
      const commentLen = buf.readUInt16LE(pos + 20);
      if (pos + 22 + commentLen === buf.length) {
        return pos;
      }
    }
  }
  return -1;
}

function readSafeBigU64(buf, offset) {
  const v = buf.readBigUInt64LE(offset);
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) return Number.MAX_SAFE_INTEGER;
  return Number(v);
}

function parseZip64ExtraField(extraBuf, needUncomp, needComp, needLocalOff) {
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
      if (needUncomp && p + 8 <= end) {
        res.uncompSize = readSafeBigU64(extraBuf, p);
        p += 8;
      }
      if (needComp && p + 8 <= end) {
        res.compSize = readSafeBigU64(extraBuf, p);
        p += 8;
      }
      if (needLocalOff && p + 8 <= end) {
        res.localOffset = readSafeBigU64(extraBuf, p);
      }
      break;
    }
    pos += dataSize;
  }
  return res;
}

function parseZipPackage(buf) {
  const eocdPos = findEocdOffset(buf);
  if (eocdPos === -1) {
    return { validZip: false, invalidReason: 'Missing or corrupt ZIP End of Central Directory (not a valid OOXML ZIP package).' };
  }

  let totalEntriesRaw = buf.readUInt16LE(eocdPos + 10);
  let cdSize = buf.readUInt32LE(eocdPos + 12);
  let cdOffset = buf.readUInt32LE(eocdPos + 16);

  if (totalEntriesRaw === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    let resolvedZip64 = false;
    if (eocdPos >= 20 && buf.readUInt32LE(eocdPos - 20) === 0x07064b50) {
      const zip64EocdOff = readSafeBigU64(buf, eocdPos - 12);
      if (zip64EocdOff + 56 <= eocdPos && buf.readUInt32LE(zip64EocdOff) === 0x06064b50) {
        totalEntriesRaw = readSafeBigU64(buf, zip64EocdOff + 32);
        cdSize = readSafeBigU64(buf, zip64EocdOff + 40);
        cdOffset = readSafeBigU64(buf, zip64EocdOff + 48);
        resolvedZip64 = true;
      }
    }
    if (!resolvedZip64) {
      return {
        validZip: true,
        zip64Unsupported: true,
        entries: [],
        xmlTexts: new Map(),
        allNames: new Set(),
        allNamesLower: new Set(),
        duplicateEntries: [],
        zipSlipEntries: [],
        isEncrypted: false,
        uninspectedEntries: 1,
        zipBombOrCapExceeded: true,
      };
    }
  }

  if (cdOffset > eocdPos || cdOffset + cdSize > eocdPos) {
    return { validZip: false, invalidReason: 'Corrupt ZIP Central Directory bounds (exceeds archive length).' };
  }

  const entries = [];
  const xmlTexts = new Map();
  const allNames = new Set();
  const allNamesLower = new Set();
  const duplicateEntries = [];
  const zipSlipEntries = [];

  let isEncrypted = false;
  let uninspectedEntries = 0;
  let zipBombOrCapExceeded = false;
  let totalUncompressed = 0;

  let ptr = cdOffset;
  const cdEnd = cdOffset + cdSize;
  let seenCount = 0;

  while (ptr + 46 <= cdEnd && seenCount < MAX_ZIP_ENTRIES) {
    if (buf.readUInt32LE(ptr) !== 0x02014b50) {
      uninspectedEntries += 1;
      break;
    }
    const gpFlag = buf.readUInt16LE(ptr + 8);
    const method = buf.readUInt16LE(ptr + 10);
    const cdCrc = buf.readUInt32LE(ptr + 16);
    let compSize = buf.readUInt32LE(ptr + 20);
    let uncompSize = buf.readUInt32LE(ptr + 24);
    const nameLen = buf.readUInt16LE(ptr + 28);
    const extraLen = buf.readUInt16LE(ptr + 30);
    const commentLen = buf.readUInt16LE(ptr + 32);
    let localOffset = buf.readUInt32LE(ptr + 42);

    const recordEnd = ptr + 46 + nameLen + extraLen + commentLen;
    if (recordEnd > cdEnd) {
      uninspectedEntries += 1;
      break;
    }

    const rawName = buf.subarray(ptr + 46, ptr + 46 + nameLen).toString('utf8');
    const extraBuf = buf.subarray(ptr + 46 + nameLen, ptr + 46 + nameLen + extraLen);
    ptr = recordEnd;
    seenCount += 1;

    const needUncomp64 = uncompSize === 0xffffffff;
    const needComp64 = compSize === 0xffffffff;
    const needOff64 = localOffset === 0xffffffff;
    if (needUncomp64 || needComp64 || needOff64) {
      const z64 = parseZip64ExtraField(extraBuf, needUncomp64, needComp64, needOff64);
      if (needUncomp64 && z64.uncompSize !== undefined) uncompSize = z64.uncompSize;
      if (needComp64 && z64.compSize !== undefined) compSize = z64.compSize;
      if (needOff64 && z64.localOffset !== undefined) localOffset = z64.localOffset;
    }

    if (isZipSlipPath(rawName)) {
      zipSlipEntries.push(rawName.slice(0, 200));
    }

    const normName = normalizeZipPath(rawName);
    const lowerName = normName.toLowerCase();
    if (allNames.has(normName) || allNamesLower.has(lowerName)) {
      duplicateEntries.push(normName.slice(0, 200));
    }
    allNames.add(normName);
    allNamesLower.add(lowerName);

    const encryptedEntry = (gpFlag & 0x0001) !== 0;
    if (encryptedEntry) {
      isEncrypted = true;
      uninspectedEntries += 1;
      entries.push({ name: normName, method, compSize, uncompSize, encrypted: true });
      continue;
    }

    entries.push({ name: normName, method, compSize, uncompSize, encrypted: false });

    if (normName.endsWith('/')) continue;

    if (compSize === 0xffffffff || uncompSize === 0xffffffff || localOffset === 0xffffffff) {
      uninspectedEntries += 1;
      zipBombOrCapExceeded = true;
      continue;
    }

    if (localOffset + 30 > cdOffset || buf.readUInt32LE(localOffset) !== 0x04034b50) {
      uninspectedEntries += 1;
      continue;
    }

    const localFlag = buf.readUInt16LE(localOffset + 6);
    const localMethod = buf.readUInt16LE(localOffset + 8);
    const localCrc = buf.readUInt32LE(localOffset + 14);
    const localNameLen = buf.readUInt16LE(localOffset + 26);
    const localExtraLen = buf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compSize;

    if (dataStart > cdOffset || dataEnd > cdOffset || dataEnd < dataStart) {
      uninspectedEntries += 1;
      continue;
    }
    if ((localFlag & 0x0001) !== 0) {
      isEncrypted = true;
      uninspectedEntries += 1;
      continue;
    }
    const localRawName = buf.subarray(localOffset + 30, localOffset + 30 + localNameLen).toString('utf8');
    if (localMethod !== method || localRawName !== rawName) {
      uninspectedEntries += 1;
      continue;
    }
    if ((gpFlag & 0x08) === 0 && (localFlag & 0x08) === 0 && localCrc !== 0 && cdCrc !== 0 && localCrc !== cdCrc) {
      uninspectedEntries += 1;
      continue;
    }

    const shouldInflate = TEXT_PART_EXT_RE.test(normName) || lowerName === '[content_types].xml';
    if (!shouldInflate) continue;

    const remaining = MAX_TOTAL_UNCOMPRESSED - totalUncompressed;
    const entryBudget = Math.min(MAX_ENTRY_UNCOMPRESSED, remaining);
    if (entryBudget <= 0 || uncompSize > entryBudget) {
      zipBombOrCapExceeded = true;
      uninspectedEntries += 1;
      continue;
    }

    const compressed = buf.subarray(dataStart, dataEnd);
    let inflated;
    try {
      if (method === 0) {
        if (compressed.length > entryBudget) {
          zipBombOrCapExceeded = true;
          uninspectedEntries += 1;
          continue;
        }
        inflated = compressed;
      } else if (method === 8) {
        inflated = zlib.inflateRawSync(compressed, { maxOutputLength: entryBudget });
      } else {
        uninspectedEntries += 1;
        continue;
      }
    } catch (err) {
      if (err && (err.code === 'ERR_BUFFER_TOO_LARGE' || err.code === 'Z_BUF_ERROR' || err instanceof RangeError)) {
        zipBombOrCapExceeded = true;
      }
      uninspectedEntries += 1;
      continue;
    }

    if (cdCrc !== 0 && zlib.crc32 && zlib.crc32(inflated) !== cdCrc) {
      uninspectedEntries += 1;
      continue;
    }

    totalUncompressed += inflated.length;
    const txt = decodeXmlBuffer(inflated);
    const key = xmlTexts.has(normName) ? `${normName}#dup${seenCount}` : normName;
    xmlTexts.set(key, txt);
  }

  if (totalEntriesRaw > MAX_ZIP_ENTRIES || ptr < cdEnd) {
    const skipped = Math.max(1, totalEntriesRaw - seenCount);
    uninspectedEntries += skipped;
    zipBombOrCapExceeded = true;
  }

  return {
    validZip: true,
    zip64Unsupported: false,
    entries,
    xmlTexts,
    allNames,
    allNamesLower,
    duplicateEntries,
    zipSlipEntries,
    isEncrypted,
    uninspectedEntries,
    zipBombOrCapExceeded,
  };
}

function parseTagAttrs(tagStr) {
  const attrs = Object.create(null);
  const re = /\b([A-Za-z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(tagStr)) !== null) {
    attrs[m[1]] = decodeXmlEntities(m[2] !== undefined ? m[2] : m[3]);
  }
  return attrs;
}

function extractSimpleTagText(xml, localName) {
  const re = new RegExp(
    `<(?:[A-Za-z0-9_-]+:)?${localName}\\b${TAG_BODY}>([^<]*)<\\/(?:[A-Za-z0-9_-]+:)?${localName}>`,
    'i'
  );
  const m = re.exec(xml);
  if (!m) return '';
  return decodeXmlEntities(m[1]).trim();
}

const WORD_SIMPLE_FIELD_RE = new RegExp(`<(?:[A-Za-z0-9_-]+:)?fldSimple\\b${TAG_BODY}>`, 'gi');
const WORD_FIELD_TOKEN_RE = new RegExp(
  `<(?:[A-Za-z0-9_-]+:)?fldChar\\b${TAG_BODY}>|<(?:[A-Za-z0-9_-]+:)?instrText\\b${TAG_BODY}>([^<]*)<\\/(?:[A-Za-z0-9_-]+:)?instrText>`,
  'gi'
);
const REL_TAG_RE = new RegExp(`<(?:[A-Za-z0-9_-]+:)?Relationship\\b${TAG_BODY}>`, 'gi');
const VANISH_TAG_RE = new RegExp(`<(?:[A-Za-z0-9_-]+:)?(?:vanish|webHidden)\\b${TAG_BODY}>`, 'gi');
const SHEET_TAG_RE = new RegExp(`<(?:[A-Za-z0-9_-]+:)?sheet\\b${TAG_BODY}>`, 'gi');
const FORMULA_TAG_RE = new RegExp(`<(?:[A-Za-z0-9_-]+:)?f\\b${TAG_BODY}>([^<]*)<\\/(?:[A-Za-z0-9_-]+:)?f>`, 'gi');
const FORMULA_ERR_RE = new RegExp(
  `<(?:[A-Za-z0-9_-]+:)?v\\b${TAG_BODY}>#(?:REF!|DIV\\/0!|VALUE!|NAME\\?|N\\/A|NUM!|NULL!)<\\/(?:[A-Za-z0-9_-]+:)?v>`,
  'gi'
);
const SLD_TAG_RE = new RegExp(`<(?:[A-Za-z0-9_-]+:)?sld\\b${TAG_BODY}>`, 'i');
const NOTES_ROOT_RE = /<(?:[A-Za-z0-9_-]+:)?notes\b/i;
const FLD_OPEN_RE = new RegExp(`<([A-Za-z0-9_-]+:)?fld\\b${TAG_BODY}>`, 'gi');
const FLD_CLOSE_RE = /<\/(?:[A-Za-z0-9_-]+:)?fld\s*>/gi;

function stripSlideNumFields(xml) {
  let out = '';
  let lastIdx = 0;
  FLD_OPEN_RE.lastIndex = 0;
  let m;
  while ((m = FLD_OPEN_RE.exec(xml)) !== null) {
    const openTag = m[0];
    if (openTag.endsWith('/>')) continue;
    const attrs = parseTagAttrs(openTag);
    if (String(attrs.type || '').trim().toLowerCase() !== 'slidenum') continue;
    FLD_CLOSE_RE.lastIndex = m.index + openTag.length;
    const closeMatch = FLD_CLOSE_RE.exec(xml);
    if (!closeMatch) break;
    out += xml.slice(lastIdx, m.index);
    lastIdx = closeMatch.index + closeMatch[0].length;
    FLD_OPEN_RE.lastIndex = lastIdx;
  }
  return lastIdx === 0 ? xml : out + xml.slice(lastIdx);
}
const TEXT_T_RE = new RegExp(`<(?:[A-Za-z0-9_-]+:)?t\\b${TAG_BODY}>([^<]*)<\\/(?:[A-Za-z0-9_-]+:)?t>`, 'gi');
const WORD_TEXT_SCAN_RE = new RegExp(
  `<(?:[A-Za-z0-9_-]+:)?(?:t|delText|instrText)\\b${TAG_BODY}>([^<]*)<\\/(?:[A-Za-z0-9_-]+:)?(?:t|delText|instrText)>`,
  'g'
);
const XL_TEXT_SCAN_RE = new RegExp(
  `<(?:[A-Za-z0-9_-]+:)?(?:t|f|v)\\b${TAG_BODY}>([^<]*)<\\/(?:[A-Za-z0-9_-]+:)?(?:t|f|v)>`,
  'g'
);

function extractWordFieldInstructions(xml) {
  const instructions = [];
  WORD_SIMPLE_FIELD_RE.lastIndex = 0;
  let m;
  while ((m = WORD_SIMPLE_FIELD_RE.exec(xml)) !== null) {
    const attrs = parseTagAttrs(m[0]);
    const instr = attrs['w:instr'] || attrs.instr || '';
    if (instr.trim()) instructions.push(instr.trim());
  }

  WORD_FIELD_TOKEN_RE.lastIndex = 0;
  let inField = false;
  let buf = '';
  while ((m = WORD_FIELD_TOKEN_RE.exec(xml)) !== null) {
    const tok = m[0];
    if (m[1] !== undefined) {
      const piece = decodeXmlEntities(m[1]);
      if (inField) {
        buf += piece;
      } else if (piece.trim()) {
        instructions.push(piece.trim());
      }
    } else {
      const attrs = parseTagAttrs(tok);
      const kind = String(attrs['w:fldCharType'] || attrs.fldCharType || '').toLowerCase();
      if (kind === 'begin') {
        if (inField && buf.trim()) instructions.push(buf.trim());
        inField = true;
        buf = '';
      } else if (kind === 'separate' || kind === 'end') {
        if (buf.trim()) instructions.push(buf.trim());
        inField = false;
        buf = '';
      }
    }
  }
  if (inField && buf.trim()) instructions.push(buf.trim());
  return instructions;
}

const DANGEROUS_WORD_FIELD_RE = /^\s*(?:DDEAUTO|DDE|INCLUDETEXT|INCLUDEPICTURE|IMPORT|LINK)\b/i;
const DANGEROUS_EXCEL_DDE_RE =
  /(?:^|[=+\-*/^&@(,\s])(?:cmd|powershell|pwsh|mshta|msexcel|winword|calc|rundll32|wscript|cscript|regsvr32|certutil|bitsadmin)\s*\||(?:(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{1,128}|'[^']{1,120}'|"[^"]{1,120}")\s*\|\s*(?:[A-Za-z0-9_./\\:-]{1,256}|'[^']{1,240}'|"[^"]{1,240}")\s*!/i;
const DANGEROUS_EXCEL_FUNC_RE = /\b(?:WEBSERVICE|FILTERXML|RTD|CALL|REGISTER\.ID)\s*\(/i;
const DANGEROUS_URI_SCHEME_RE = /^(?:file:|smb:|ftp:|javascript:|vbscript:|data:|ms-msdt:|mhtml:|search-ms:|cmd:|[/\\]{2})/i;
const SAFE_EXTERNAL_REL_TYPES = new Set(['hyperlink']);

function isActiveBooleanTag(tag) {
  const attrs = parseTagAttrs(tag);
  const val = attrs['w:val'] ?? attrs.val;
  if (val === undefined) return true;
  const low = String(val).trim().toLowerCase();
  return !(low === '0' || low === 'false' || low === 'off');
}

function extractTextRunsForScan(partName, xml) {
  const chunks = [];
  const lower = partName.toLowerCase();
  let tagRe;
  if (lower.startsWith('word/')) {
    tagRe = WORD_TEXT_SCAN_RE;
    if (/comment/i.test(lower)) {
      const cRe = new RegExp(`<(?:[A-Za-z0-9_-]+:)?comment\\b${TAG_BODY}>`, 'gi');
      let cm;
      while ((cm = cRe.exec(xml)) !== null) {
        const attrs = parseTagAttrs(cm[0]);
        const author = attrs['w:author'] || attrs.author || '';
        const cid = attrs['w:id'] || attrs.id || '';
        const cdate = attrs['w:date'] || attrs.date || '';
        if (author) chunks.push(author);
        if (cid) chunks.push(cid);
        if (cdate) chunks.push(cdate);
      }
    }
  } else if (lower.startsWith('ppt/')) {
    tagRe = TEXT_T_RE;
  } else if (lower.startsWith('xl/')) {
    tagRe = XL_TEXT_SCAN_RE;
    if (/<(?:[A-Za-z0-9_-]+:)?workbook\b/i.test(xml)) {
      SHEET_TAG_RE.lastIndex = 0;
      let sm;
      while ((sm = SHEET_TAG_RE.exec(xml)) !== null) {
        const attrs = parseTagAttrs(sm[0]);
        if (attrs.name) chunks.push(attrs.name);
      }
    }
    if (/<(?:[A-Za-z0-9_-]+:)?dimension\b/i.test(xml)) {
      const dRe = new RegExp(`<(?:[A-Za-z0-9_-]+:)?dimension\\b${TAG_BODY}>`, 'gi');
      let dm;
      while ((dm = dRe.exec(xml)) !== null) {
        const attrs = parseTagAttrs(dm[0]);
        if (attrs.ref) chunks.push(attrs.ref);
      }
    }
    if (/<(?:[A-Za-z0-9_-]+:)?c\b/i.test(xml)) {
      const rAttrRe = /\br=(?:"([^"<]{1,512})"|'([^'<]{1,512})')/gi;
      let rm;
      while ((rm = rAttrRe.exec(xml)) !== null) {
        const val = rm[1] !== undefined ? rm[1] : rm[2];
        if (val && !/^[A-Za-z]{1,3}\d{1,7}$/.test(val)) {
          chunks.push(decodeXmlEntities(val));
        }
      }
    }
  } else if (lower.startsWith('docprops/') || lower.startsWith('customxml/')) {
    tagRe = />([^<]+)</g;
  } else {
    return '';
  }
  tagRe.lastIndex = 0;
  let m;
  while ((m = tagRe.exec(xml)) !== null) {
    if (m[1]) chunks.push(decodeXmlEntities(m[1]));
  }
  return chunks.join('\n');
}

export function auditOoxmlBuffer(buf, opts = {}) {
  const hasCanary = Boolean(opts && typeof opts.canary === 'string' && opts.canary.length > 0);
  let validCache = null;
  if (Buffer.isBuffer(buf) && opts && opts._cache && typeof opts._cache === 'object') {
    const etag = crypto.createHash('sha256').update(buf).digest('hex');
    if (opts._cache._etag && opts._cache._etag !== etag) {
      for (const k of Object.keys(opts._cache)) delete opts._cache[k];
    }
    opts._cache._etag = etag;
    opts._cache.etag = etag;
    validCache = opts._cache;
  }
  if (!hasCanary && validCache && validCache.ooxmlAudit) {
    return validCache.ooxmlAudit;
  }
  if (!Buffer.isBuffer(buf) || buf.length === 0) {
    return {
      valid_ooxml_package: false,
      format: 'unknown',
      bytes: Buffer.isBuffer(buf) ? buf.length : 0,
      risk_level: 'invalid',
      findings: ['Empty or invalid buffer (not a valid OOXML document).'],
      signals: { is_invalid_or_unreadable: true },
      remediation: ['Provide a non-empty .docx, .xlsx, or .pptx file (max 10 MiB).'],
    };
  }

  if (buf.length > MAX_OOXML_BYTES) {
    return {
      valid_ooxml_package: false,
      format: 'unknown',
      bytes: buf.length,
      risk_level: 'invalid',
      findings: [`File exceeds static OOXML audit limit of ${MAX_OOXML_BYTES} bytes (${buf.length} bytes).`],
      signals: { is_invalid_or_unreadable: true },
      remediation: ['Audit files under 10 MiB or split large embedded media before static inspection.'],
    };
  }

  if (buf.length >= 8 && buf.subarray(0, 8).equals(OLE2_MAGIC)) {
    const latin = buf.toString('latin1');
    const utf16 = buf.toString('utf16le');
    const isEncryptedOffice =
      latin.includes('EncryptionInfo') ||
      latin.includes('EncryptedPackage') ||
      utf16.includes('EncryptionInfo') ||
      utf16.includes('EncryptedPackage');
    if (isEncryptedOffice) {
      return {
        valid_ooxml_package: false,
        format: 'encrypted_ooxml',
        engine_version: OOXML_ENGINE_VERSION,
        bytes: buf.length,
        risk_level: 'medium',
        scope_note:
          'Static OOXML audit inspects ZIP/OPC parts offline via built-in node:zlib. Password-protected or RMS-encrypted OLE2 Office packages cannot be decrypted statically and are flagged rather than passed clean.',
        signals: {
          is_encrypted: true,
          opc_valid: false,
          zip_entry_count: 0,
          uninspected_entries: 1,
          canary_found_in_ooxml: opts.canary ? false : null,
        },
        findings: [
          'MEDIUM: Encrypted Office package (OLE2 EncryptionInfo/EncryptedPackage) detected — internal XML cannot be statically audited until decrypted.',
        ],
        remediation: [
          'Decrypt the Office document locally before auditing for tracked changes, comments, macros, external beacons, or metadata leaks.',
        ],
      };
    }
    return {
      valid_ooxml_package: false,
      format: 'legacy_ole2',
      bytes: buf.length,
      risk_level: 'invalid',
      findings: ['Legacy binary OLE2 Office file (.doc/.xls/.ppt) detected; only modern OOXML ZIP packages (.docx/.xlsx/.pptx) are supported.'],
      signals: { is_invalid_or_unreadable: true },
      remediation: ['Convert legacy binary .doc/.xls/.ppt files to modern OOXML (.docx/.xlsx/.pptx) before auditing.'],
    };
  }

  const pkg = validCache && validCache.zipPkg ? validCache.zipPkg : parseZipPackage(buf);
  if (validCache && !validCache.zipPkg) {
    validCache.zipPkg = pkg;
  }
  if (!pkg.validZip) {
    return {
      valid_ooxml_package: false,
      format: 'unknown',
      bytes: buf.length,
      risk_level: 'invalid',
      findings: [pkg.invalidReason],
      signals: { is_invalid_or_unreadable: true },
      remediation: ['Provide a valid ZIP-based .docx, .xlsx, or .pptx package.'],
    };
  }

  const hasContentTypes = pkg.allNamesLower.has('[content_types].xml');
  const hasRootRels = pkg.allNamesLower.has('_rels/.rels');
  const opcValid = hasContentTypes && hasRootRels;

  const hasSecurityZipAnomaly =
    pkg.zipSlipEntries.length > 0 || pkg.duplicateEntries.length > 0 || pkg.zip64Unsupported;

  if (!opcValid && !hasSecurityZipAnomaly && !pkg.isEncrypted) {
    return {
      valid_ooxml_package: false,
      format: 'unknown',
      bytes: buf.length,
      risk_level: 'invalid',
      findings: ['Missing [Content_Types].xml or _rels/.rels (ZIP archive is not a valid OOXML package).'],
      signals: { is_invalid_or_unreadable: true, opc_valid: false },
      remediation: ['Provide a valid OOXML (.docx, .xlsx, or .pptx) document.'],
    };
  }

  let format = 'ooxml_unknown';
  if ([...pkg.allNamesLower].some((n) => n === 'word/document.xml' || n.startsWith('word/'))) {
    format = 'docx';
  } else if ([...pkg.allNamesLower].some((n) => n === 'xl/workbook.xml' || n.startsWith('xl/'))) {
    format = 'xlsx';
  } else if ([...pkg.allNamesLower].some((n) => n === 'ppt/presentation.xml' || n.startsWith('ppt/'))) {
    format = 'pptx';
  }

  let hasMacros = false;
  let hasActiveX = false;
  let hasXlmMacros = false;
  const embeddedFiles = [];

  for (const name of pkg.allNames) {
    const low = name.toLowerCase();
    if (/(^|\/)(vbaproject\.bin|vbadata\.xml)$/i.test(low)) hasMacros = true;
    if (/(^|\/)activex\/activex\d+\.(xml|bin)$/i.test(low)) hasActiveX = true;
    if (low.startsWith('xl/macrosheets/')) hasXlmMacros = true;
    if (/^(word|xl|ppt)\/embeddings\/.+$/i.test(low) && !low.endsWith('/')) {
      if (embeddedFiles.length < MAX_EMBEDDED_LIST) embeddedFiles.push(name);
    }
  }

  let hasXmlDtdOrXxe = false;
  let uninspectedEntries = pkg.uninspectedEntries;
  let hasDdeOrExternalFields = false;
  const ddeOrExternalFieldMatches = [];
  const externalBeaconTargets = [];
  let externalHyperlinksCount = 0;
  const brokenInternalRels = [];
  let hasRelPathEscape = false;

  let trackedInsertionsCount = 0;
  let trackedDeletionsCount = 0;
  let commentsCount = 0;
  let hasHiddenText = false;
  let veryHiddenSheetsCount = 0;
  let hiddenSheetsCount = 0;
  let hiddenSlidesCount = 0;
  let speakerNotesSlidesCount = 0;
  let formulaErrorCount = 0;
  const metadataFields = {};
  let hasCustomProperties = false;
  let customXmlPartsCount = 0;

  let scannedTextChars = 0;
  const unicodeCounts = { zero_width: 0, bidi_control: 0, unicode_tag: 0 };
  let decodedUnicodeTagPayload = '';

  const canaryNeedle = opts.canary && typeof opts.canary === 'string' && opts.canary.trim().length > 0 ? opts.canary : '';
  let canaryFound = canaryNeedle ? false : null;

  for (const [partKey, rawXml] of pkg.xmlTexts.entries()) {
    const partName = partKey.includes('#dup') ? partKey.slice(0, partKey.indexOf('#dup')) : partKey;
    const low = partName.toLowerCase();

    const { cleaned: xml, unclosedComment } = stripXmlCommentsAndUnwrapCdata(rawXml);
    if (unclosedComment) {
      uninspectedEntries += 1;
    }

    if (/<!(?:DOCTYPE|ENTITY)\b/i.test(xml)) {
      hasXmlDtdOrXxe = true;
    }

    if (canaryNeedle && !canaryFound) {
      if (rawXml.includes(canaryNeedle) || decodeXmlEntities(rawXml).includes(canaryNeedle)) {
        canaryFound = true;
      }
    }

    // 1. Relationships (.rels)
    if (low.endsWith('.rels')) {
      REL_TAG_RE.lastIndex = 0;
      let rm;
      while ((rm = REL_TAG_RE.exec(xml)) !== null) {
        const attrs = parseTagAttrs(rm[0]);
        const rawTarget = String(attrs.Target || '').replace(/^[\x00-\x20]+|[\x00-\x20]+$/g, '').trim();
        const normalizedUriTarget = rawTarget.replace(/[\x00-\x1f]/g, '');
        const target = rawTarget;
        const targetMode = String(attrs.TargetMode || '').trim().toLowerCase();
        const relTypeFull = attrs.Type || '';
        const relTypeShort = relTypeFull.includes('/') ? relTypeFull.slice(relTypeFull.lastIndexOf('/') + 1) : relTypeFull;
        const relTypeLow = relTypeShort.toLowerCase();

        if (
          targetMode === 'external' ||
          /^(?:https?|mailto|tel):/i.test(normalizedUriTarget) ||
          DANGEROUS_URI_SCHEME_RE.test(normalizedUriTarget)
        ) {
          if (
            (SAFE_EXTERNAL_REL_TYPES.has(relTypeLow) || /^(?:mailto|tel):/i.test(normalizedUriTarget)) &&
            !DANGEROUS_URI_SCHEME_RE.test(normalizedUriTarget)
          ) {
            externalHyperlinksCount += 1;
          } else if (externalBeaconTargets.length < MAX_BEACON_LIST) {
            const rawSafeType = (relTypeShort || 'external').replace(/[^A-Za-z0-9_.-]/g, '_').slice(0, 64);
            const safeRelType = rawSafeType && !BEACON_SCHEME_LABEL_RE.test(rawSafeType) ? rawSafeType : 'external';
            externalBeaconTargets.push(`${safeRelType}: ${redactSingleTarget(normalizedUriTarget)}`);
          }
        } else if (target) {
          const { resolved, escapesRoot } = resolveInternalRelTarget(partName, target);
          if (escapesRoot) {
            hasRelPathEscape = true;
          } else if (resolved && !pkg.allNames.has(resolved) && !pkg.allNamesLower.has(resolved.toLowerCase())) {
            if (brokenInternalRels.length < MAX_BROKEN_RELS_LIST) {
              brokenInternalRels.push(`${partName} -> ${resolved}`);
            }
          }
        }
      }
      continue;
    }

    // 2. Metadata & customXml
    if (low === 'docprops/core.xml') {
      for (const field of ['creator', 'lastModifiedBy', 'title', 'subject', 'description', 'keywords', 'category']) {
        const val = extractSimpleTagText(xml, field);
        if (val) metadataFields[field] = redactMetadataValue(field, val);
      }
    } else if (low === 'docprops/app.xml') {
      for (const field of ['Company', 'Manager', 'Template']) {
        const val = extractSimpleTagText(xml, field);
        if (val) {
          if (field === 'Template' && /^normal\.dotm?$/i.test(val)) continue;
          metadataFields[field] = redactMetadataValue(field, val);
        }
      }
    } else if (low === 'docprops/custom.xml') {
      if (/<(?:[A-Za-z0-9_-]+:)?property\b/i.test(xml)) {
        hasCustomProperties = true;
      }
    } else if (low.startsWith('customxml/') && low.endsWith('.xml')) {
      customXmlPartsCount += 1;
    }

    // 3. Word-specific checks (all XML parts under word/)
    if (low.startsWith('word/') && low.endsWith('.xml')) {
      if (/comment/i.test(low)) {
        const cm = xml.match(/<(?:[A-Za-z0-9_-]+:)?comment\b/gi);
        if (cm) commentsCount += cm.length;
      }
      const ins = xml.match(/<(?:[A-Za-z0-9_-]+:)?(?:ins|moveTo)\b/gi);
      if (ins) trackedInsertionsCount += ins.length;
      const dels = xml.match(/<(?:[A-Za-z0-9_-]+:)?(?:del|delText|moveFrom)\b/gi);
      if (dels) trackedDeletionsCount += dels.length;

      VANISH_TAG_RE.lastIndex = 0;
      let vm;
      while ((vm = VANISH_TAG_RE.exec(xml)) !== null) {
        if (isActiveBooleanTag(vm[0])) {
          hasHiddenText = true;
          break;
        }
      }

      const instrs = extractWordFieldInstructions(xml);
      for (const instr of instrs) {
        if (DANGEROUS_WORD_FIELD_RE.test(instr)) {
          hasDdeOrExternalFields = true;
          if (ddeOrExternalFieldMatches.length < 20) {
            ddeOrExternalFieldMatches.push(`${partName}: ${redactFieldOrFormulaSnippet(instr, 160)}`);
          }
        }
      }
    }

    // 4. Excel-specific checks (all XML parts under xl/, supporting arbitrary OPC subpaths)
    if (low.startsWith('xl/') && low.endsWith('.xml')) {
      if (/<(?:[A-Za-z0-9_-]+:)?workbook\b/i.test(xml)) {
        SHEET_TAG_RE.lastIndex = 0;
        let sm;
        while ((sm = SHEET_TAG_RE.exec(xml)) !== null) {
          const attrs = parseTagAttrs(sm[0]);
          const state = String(attrs.state || '').trim().toLowerCase();
          if (state === 'veryhidden') veryHiddenSheetsCount += 1;
          else if (state === 'hidden') hiddenSheetsCount += 1;
        }
      }
      if (/threadedcomments/i.test(low)) {
        const cm = xml.match(/<(?:[A-Za-z0-9_-]+:)?threadedComment\b/gi);
        if (cm) commentsCount += cm.length;
      } else if (/comment/i.test(low)) {
        const cm = xml.match(/<(?:[A-Za-z0-9_-]+:)?comment\b/gi);
        if (cm) commentsCount += cm.length;
      }
      if (/<(?:[A-Za-z0-9_-]+:)?(?:worksheet|sheetData|f)\b/i.test(xml)) {
        FORMULA_TAG_RE.lastIndex = 0;
        let fm;
        while ((fm = FORMULA_TAG_RE.exec(xml)) !== null) {
          const formula = decodeXmlEntities(fm[1]).trim();
          if (DANGEROUS_EXCEL_DDE_RE.test(formula) || DANGEROUS_EXCEL_FUNC_RE.test(formula)) {
            hasDdeOrExternalFields = true;
            if (ddeOrExternalFieldMatches.length < 20) {
              ddeOrExternalFieldMatches.push(`${partName}: ${redactFieldOrFormulaSnippet(formula, 160)}`);
            }
          }
        }
        const errCells = xml.match(FORMULA_ERR_RE);
        if (errCells) formulaErrorCount += errCells.length;
      }
    }

    // 5. PowerPoint-specific checks (all XML parts under ppt/, supporting arbitrary OPC subpaths)
    if (low.startsWith('ppt/') && low.endsWith('.xml')) {
      const sldMatch = SLD_TAG_RE.exec(xml);
      if (sldMatch) {
        const attrs = parseTagAttrs(sldMatch[0]);
        const show = String(attrs.show ?? '').trim().toLowerCase();
        if (show === '0' || show === 'false') hiddenSlidesCount += 1;
      }
      if (NOTES_ROOT_RE.test(xml) || /notesslide/i.test(low)) {
        const noSlideNum = stripSlideNumFields(xml);
        TEXT_T_RE.lastIndex = 0;
        let hasNotesText = false;
        let tm;
        while ((tm = TEXT_T_RE.exec(noSlideNum)) !== null) {
          if (decodeXmlEntities(tm[1]).trim().length > 0) {
            hasNotesText = true;
            break;
          }
        }
        if (hasNotesText) speakerNotesSlidesCount += 1;
      }
      if (/comment/i.test(low)) {
        const cm = xml.match(/<(?:[A-Za-z0-9_-]+:)?cm\b/gi);
        if (cm) commentsCount += cm.length;
      }
    }

    // 6. Invisible Unicode / Prompt-Injection scan across extracted XML text runs
    if (scannedTextChars < MAX_XML_SCAN_CHARS) {
      const extracted = extractTextRunsForScan(partName, xml);
      if (extracted) {
        const slice = extracted.slice(0, MAX_XML_SCAN_CHARS - scannedTextChars);
        scannedTextChars += slice.length;
        const uRes = scanUnicodeText(slice);
        if (!uRes.clean) {
          unicodeCounts.zero_width += uRes.counts.zero_width;
          unicodeCounts.bidi_control += uRes.counts.bidi_control;
          unicodeCounts.unicode_tag += uRes.counts.unicode_tag;
          if (uRes.decoded_tag_payload && decodedUnicodeTagPayload.length < 4096) {
            const sep = decodedUnicodeTagPayload ? ' ' : '';
            const rem = 4096 - decodedUnicodeTagPayload.length - sep.length;
            if (rem > 0) {
              decodedUnicodeTagPayload += sep + uRes.decoded_tag_payload.slice(0, rem);
            }
          }
        }
      }
    }
  }

  const hasZipSlip = pkg.zipSlipEntries.length > 0 || hasRelPathEscape;
  const hasDuplicateZipEntries = pkg.duplicateEntries.length > 0;
  const hasHighUnicodeInjection = unicodeCounts.unicode_tag > 0 || unicodeCounts.bidi_control > 0;
  const hasOrgAppMetadata = Boolean(metadataFields.Company || metadataFields.Manager || metadataFields.Template);
  const hasCoreMetadata = Object.keys(metadataFields).length > 0;

  const findings = [];
  if (canaryFound === true) {
    findings.push('CRITICAL: Supplied redacted canary string is still present inside OOXML document XML or properties.');
  }
  if (hasZipSlip) {
    findings.push('HIGH: Path traversal (Zip-Slip or relationship root escape) detected in OOXML archive.');
  }
  if (hasDuplicateZipEntries) {
    findings.push(`HIGH: Duplicate ZIP entry shadowing detected (${pkg.duplicateEntries.length} collision(s)) — parser differential risk.`);
  }
  if (hasXmlDtdOrXxe) {
    findings.push('HIGH: XML <!DOCTYPE or <!ENTITY declaration detected inside OOXML part (XXE / entity expansion risk).');
  }
  if (hasMacros || hasActiveX || hasXlmMacros) {
    const kinds = [
      hasMacros ? 'VBA macros' : null,
      hasActiveX ? 'ActiveX controls' : null,
      hasXlmMacros ? 'Excel 4.0 XLM macro sheets' : null,
    ].filter(Boolean);
    findings.push(`HIGH: Active executable content detected (${kinds.join(', ')}).`);
  }
  if (hasDdeOrExternalFields) {
    findings.push(`HIGH: Dangerous DDE, external include field, or external web formula detected (${ddeOrExternalFieldMatches.length} occurrence(s)).`);
  }
  if (externalBeaconTargets.length > 0) {
    findings.push(
      `HIGH: Non-hyperlink external relationship beacon/remote-template/UNC target detected (${externalBeaconTargets.length} target(s): ${redactBeaconTarget(externalBeaconTargets[0])}).`
    );
  }
  if (trackedDeletionsCount > 0) {
    findings.push(`HIGH: Unaccepted tracked deletions (<w:del>/<w:delText>/<w:moveFrom>) detected (${trackedDeletionsCount}) — deleted text remains recoverable in XML.`);
  }
  if (hasHiddenText) {
    findings.push('HIGH: Hidden/vanished Word text (<w:vanish>/<w:webHidden>) detected — hidden secrets or prompt-injection vector.');
  }
  if (veryHiddenSheetsCount > 0) {
    findings.push(`HIGH: Excel xlSheetVeryHidden worksheet(s) detected (${veryHiddenSheetsCount}) — hidden from standard UI unhide menu.`);
  }
  if (hasHighUnicodeInjection) {
    const preview = sanitizeFindingPreview(decodedUnicodeTagPayload, 80);
    const extra = preview ? ` (decoded tag payload preview: "${preview}")` : '';
    findings.push(
      `HIGH: Invisible Unicode prompt-injection or Bidi override controls detected in XML text (tags=${unicodeCounts.unicode_tag}, bidi=${unicodeCounts.bidi_control})${extra}.`
    );
  }

  if (pkg.isEncrypted) {
    findings.push('MEDIUM: Encrypted ZIP entry detected — encrypted XML could not be statically audited.');
  }
  if (trackedInsertionsCount > 0 && trackedDeletionsCount === 0) {
    findings.push(`MEDIUM: Unaccepted tracked insertions (<w:ins>/<w:moveTo>) detected (${trackedInsertionsCount}) retaining revision history.`);
  }
  if (commentsCount > 0) {
    findings.push(`MEDIUM: Internal document comments detected (${commentsCount}).`);
  }
  if (hiddenSheetsCount > 0) {
    findings.push(`MEDIUM: Hidden Excel worksheet(s) detected (${hiddenSheetsCount}).`);
  }
  if (hiddenSlidesCount > 0) {
    findings.push(`MEDIUM: Hidden PowerPoint slide(s) detected (${hiddenSlidesCount}).`);
  }
  if (speakerNotesSlidesCount > 0) {
    findings.push(`MEDIUM: PowerPoint speaker notes detected on ${speakerNotesSlidesCount} slide(s) — verify no private talking points leak externally.`);
  }
  if (embeddedFiles.length > 0) {
    findings.push(`MEDIUM: Embedded object/file(s) detected under embeddings/ (${embeddedFiles.length}: ${embeddedFiles[0]}).`);
  }
  if (hasCustomProperties || customXmlPartsCount > 0 || hasOrgAppMetadata) {
    const parts = [
      hasCustomProperties ? 'docProps/custom.xml' : null,
      customXmlPartsCount > 0 ? `${customXmlPartsCount} customXml part(s)` : null,
      hasOrgAppMetadata ? 'app.xml org/template fields' : null,
    ].filter(Boolean);
    findings.push(`MEDIUM: Extended document properties or custom XML retained (${parts.join(', ')}).`);
  }
  if (brokenInternalRels.length > 0) {
    findings.push(`MEDIUM: Dangling internal OPC relationship target(s) detected (${brokenInternalRels.length}: ${brokenInternalRels[0]}).`);
  }
  if (formulaErrorCount > 0) {
    findings.push(`MEDIUM: Cached Excel formula error cell(s) detected (${formulaErrorCount}: #REF!/#DIV/0!/#VALUE!/#NAME?/#N/A/#NUM!).`);
  }
  if (uninspectedEntries > 0) {
    findings.push(`MEDIUM: ${uninspectedEntries} ZIP entry(ies) could not be statically inspected (compression cap, unsupported codec, or malformed header).`);
  }
  if (unicodeCounts.zero_width >= 3) {
    findings.push(`MEDIUM: Multiple invisible zero-width Unicode characters detected (${unicodeCounts.zero_width}).`);
  } else if (unicodeCounts.zero_width > 0) {
    findings.push(`LOW: Invisible zero-width Unicode character(s) detected (${unicodeCounts.zero_width}).`);
  }
  if (hasCoreMetadata && !hasOrgAppMetadata) {
    findings.push(`LOW: Residual core metadata properties detected (${Object.keys(metadataFields).join(', ')}).`);
  }

  let riskLevel = 'clean';
  if (
    canaryFound === true ||
    hasZipSlip ||
    hasDuplicateZipEntries ||
    hasXmlDtdOrXxe ||
    hasMacros ||
    hasActiveX ||
    hasXlmMacros ||
    hasDdeOrExternalFields ||
    externalBeaconTargets.length > 0 ||
    trackedDeletionsCount > 0 ||
    hasHiddenText ||
    veryHiddenSheetsCount > 0 ||
    hasHighUnicodeInjection
  ) {
    riskLevel = 'high';
  } else if (
    pkg.isEncrypted ||
    trackedInsertionsCount > 0 ||
    commentsCount > 0 ||
    hiddenSheetsCount > 0 ||
    hiddenSlidesCount > 0 ||
    speakerNotesSlidesCount > 0 ||
    embeddedFiles.length > 0 ||
    hasCustomProperties ||
    customXmlPartsCount > 0 ||
    hasOrgAppMetadata ||
    brokenInternalRels.length > 0 ||
    formulaErrorCount > 0 ||
    uninspectedEntries > 0 ||
    unicodeCounts.zero_width >= 3
  ) {
    riskLevel = 'medium';
  } else if (hasCoreMetadata || unicodeCounts.zero_width > 0) {
    riskLevel = 'low';
  }

  const report = {
    valid_ooxml_package: opcValid,
    format,
    engine_version: OOXML_ENGINE_VERSION,
    bytes: buf.length,
    risk_level: riskLevel,
    scope_note:
      'Zero-dependency offline static OOXML (.docx/.xlsx/.pptx) audit using built-in node:zlib (supports UTF-8 & UTF-16LE/BE XML, ZIP & ZIP64). Inspects OPC/ZIP structure, Zip-Slip & duplicate-entry shadowing, XML DTD/XXE, VBA/XLM/ActiveX macros, Word/Excel DDE & external web formulas, external relationship beacons, tracked changes, comments, vanished text, hidden/veryHidden sheets, hidden slides, speaker notes, embedded files, metadata/customXml, cached Excel formula errors, and embedded invisible Unicode Tag/Bidi prompt injections (10 MiB archive cap, 4 MiB/entry & 20 MiB total XML inflation cap).',
    signals: {
      opc_valid: opcValid,
      zip_entry_count: pkg.entries.length,
      xml_parts_inspected: pkg.xmlTexts.size,
      uninspected_entries: uninspectedEntries,
      is_encrypted: pkg.isEncrypted,
      zip_bomb_or_cap_exceeded: pkg.zipBombOrCapExceeded,
      has_zip_slip: hasZipSlip,
      duplicate_zip_entries_count: pkg.duplicateEntries.length,
      has_xml_dtd_or_xxe: hasXmlDtdOrXxe,
      has_macros: hasMacros,
      has_activex: hasActiveX,
      has_xlm_macros: hasXlmMacros,
      has_dde_or_external_fields: hasDdeOrExternalFields,
      dde_or_external_fields: ddeOrExternalFieldMatches,
      external_beacon_targets: externalBeaconTargets,
      external_hyperlinks_count: externalHyperlinksCount,
      broken_internal_rels: brokenInternalRels,
      tracked_insertions_count: trackedInsertionsCount,
      tracked_deletions_count: trackedDeletionsCount,
      comments_count: commentsCount,
      has_hidden_text: hasHiddenText,
      very_hidden_sheets_count: veryHiddenSheetsCount,
      hidden_sheets_count: hiddenSheetsCount,
      hidden_slides_count: hiddenSlidesCount,
      speaker_notes_slides_count: speakerNotesSlidesCount,
      embedded_files: embeddedFiles,
      metadata_fields: metadataFields,
      has_custom_properties: hasCustomProperties,
      custom_xml_parts_count: customXmlPartsCount,
      formula_error_count: formulaErrorCount,
      invisible_unicode_counts: unicodeCounts,
      decoded_unicode_tag_payload: defangSummaryTagPayload(decodedUnicodeTagPayload, 200),
      canary_found_in_ooxml: canaryFound,
    },
    findings,
    remediation:
      findings.length === 0
        ? [
            'No static OOXML security, active-content, external-beacon, tracked-change, hidden-content, or metadata issues detected.',
          ]
        : [
            'Accept/reject all tracked changes, delete internal comments and speaker notes, remove hidden sheets/slides/vanished text, and purge docProps + customXml before external sharing.',
            'Remove VBA/XLM macros, ActiveX controls, DDE/external-include fields, and external template/image beacons (convert to clean macro-free .docx/.xlsx/.pptx or static PDF).',
            'Strip invisible Unicode Tag or Bidi override characters before feeding Office extracts into LLM agents or RAG pipelines.',
            'Developer security docs & local tools: https://cueoffice.ai/docs/mcp',
          ],
  };
  if (!hasCanary && validCache) {
    validCache.ooxmlAudit = report;
  }
  return report;
}

export {
  decodeXmlEntities,
  stripXmlCommentsAndUnwrapCdata,
  normalizeZipPath,
  resolveInternalRelTarget,
  parseZipPackage,
  parseTagAttrs,
  stripSlideNumFields,
  isActiveBooleanTag,
  TAG_BODY,
};
