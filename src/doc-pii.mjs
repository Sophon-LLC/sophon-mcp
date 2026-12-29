/**
 * Zero-dependency Layer-Aware OOXML & PDF PII, Secret & Credential Scanner (v1.7.0)
 *
 * Scans visible AND hidden/residual layers of .docx, .xlsx, .pptx, and .pdf files offline
 * with zero external dependencies and guarantees ZERO-ECHO MASKED OUTPUT (never emits raw
 * unmasked PANs, SSNs, IBANs, national IDs, private keys, API tokens, or credentialed URLs).
 *
 * OASIS SARIF 2.1.0 Rules (SOPHON-PII-001..008):
 *   - SOPHON-PII-001 (error/high):   Private keys (PEM/PGP blocks), cloud/AI API tokens & credentialed URIs
 *   - SOPHON-PII-002 (error/high):   Luhn-verified payment card numbers (PAN)
 *   - SOPHON-PII-003 (error/high):   U.S. SSN & GB 11643-1999 Mod 11-2 China Resident IDs
 *   - SOPHON-PII-004 (error/high):   ISO 13616 Mod-97 verified bank IBAN numbers
 *   - SOPHON-PII-005 (warning/med):  JWT / Bearer tokens (validated JSON header, incl. RS256/RS512/OIDC)
 *   - SOPHON-PII-006 (warning/med):  Personal & corporate email addresses
 *   - SOPHON-PII-007 (warning/med):  Formatted international / US / CJK phone numbers
 *   - SOPHON-PII-008 (note/low):     Internal RFC 1918 IPv4 & local user home paths
 *
 * Layer-Aware Attribution catches secrets trapped inside:
 *   - DOCX <w:del>/<w:moveFrom> deleted revisions, <w:vanish>/<w:webHidden> hidden text, nested <w:txbxContent>,
 *     footnotes/endnotes, field instructions, revision authors, comments, customXml, .rels targets, docProps
 *   - XLSX veryHidden/hidden worksheets & tab names, formulas, definedNames, connections.xml, orphaned
 *     sharedStrings.xml, comments/authors/persons, customXml, .rels targets, docProps
 *   - PPTX hidden slides, speaker notes, legacy & modern O365 comments, comment authors, customXml, .rels, docProps
 *   - PDF text spans overlapping dark redaction overlays (stream + annotation rects via O(N) spatial grid),
 *     /Info + multi-packet XMP metadata (elements & attributes), /URI links, unflattened /Annots (/Contents,
 *     /T, /Subj, /RC, /OverlayText), and /AcroForm /V field values
 *
 * MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
 */

import {
  OOXML_ENGINE_VERSION,
  MAX_OOXML_BYTES,
  auditOoxmlBuffer,
  parseZipPackage,
  decodeXmlEntities,
} from './ooxml-audit.mjs';
import {
  UNTRUSTED_NOTICE,
  estimateTokens,
  clampMaxTokens,
  truncateTextByTokens,
  sliceCodepoints,
  scanXmlLinear,
  buildPartMap,
  parseDocx,
  parsePptx,
  buildSecuritySummary,
} from './ooxml-context.mjs';
import {
  parseXlsxForVerify,
  compareCodepoints,
  getCleanXml,
  sanitizeText,
  sha256Hex,
  isAttrTruthy,
} from './ooxml-verify.mjs';
import {
  INFO_KEYS,
  MAX_PDF_BYTES,
  auditPdfBuffer,
  inspectPdfStreams,
  getPdfStreamsAndFonts,
  ensureValidCache,
  extractContentSpansAndDarkRects,
  extractDarkAnnotationRects,
  extractKeyStringValues,
  spanOverlapsRect,
} from './pdf-audit.mjs';
import { isSafeToSkipBinaryStream } from './pdf-cmap.mjs';

export const PII_ENGINE_VERSION = OOXML_ENGINE_VERSION;

export const SARIF_PII_RULES = [
  {
    id: 'SOPHON-PII-001',
    name: 'PrivateKeyOrCloudCredential',
    shortDescription: {
      text: 'Private key block, cloud/AI API token, or credentialed URI detected in document layer',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-PII-002',
    name: 'PaymentCardNumber',
    shortDescription: {
      text: 'Luhn-verified payment card number (PAN) detected in document layer',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-PII-003',
    name: 'GovernmentNationalId',
    shortDescription: {
      text: 'Validated U.S. SSN or GB 11643-1999 China Resident ID detected in document layer',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-PII-004',
    name: 'BankAccountIban',
    shortDescription: {
      text: 'ISO 13616 Mod-97 verified bank IBAN detected in document layer',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-PII-005',
    name: 'JwtBearerToken',
    shortDescription: {
      text: 'Signed JWT / Bearer token detected in document layer',
    },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-PII-006',
    name: 'EmailAddress',
    shortDescription: {
      text: 'Personal or corporate email address detected in document layer',
    },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-PII-007',
    name: 'PhoneNumber',
    shortDescription: {
      text: 'Formatted phone number detected in document layer',
    },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-PII-008',
    name: 'InternalIpOrLocalUserPath',
    shortDescription: {
      text: 'Internal RFC 1918 private IPv4 address or local user filesystem path detected in document layer',
    },
    defaultConfiguration: { level: 'note' },
  },
];

const MAX_SCAN_UNITS = 10000;
const RE_PII_EXTRA_SPLITTERS = /[\u0000-\u0008\u000e-\u001f\u007f-\u009f\u034f\u180e\ufe00-\ufe0f]|[\u{E0100}-\u{E01EF}]/gu;
const MAX_UNIT_CHUNK_CP = 131072; // 128 KiB codepoint chunks, whitespace-aligned
const MAX_CHUNKS_PER_UNIT = 4;
const MAX_RAW_FINDINGS = 500;
const HIDDEN_CONTEXT_REDACTED = '[hidden layer context redacted; pass include_hidden=true to inspect]';
const FATAL_UTF8 = new TextDecoder('utf-8', { fatal: true });

const SEVERITY_PRIORITY = { high: 0, medium: 1, low: 2 };

const IBAN_LENGTHS = Object.freeze({
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BR: 29,
  CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DK: 18, DO: 28, EE: 20, ES: 24, FI: 18,
  FO: 18, FR: 27, GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28, HR: 21, HU: 28,
  IE: 22, IL: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LI: 21, LT: 20,
  LU: 20, LV: 21, MC: 27, MD: 24, ME: 22, MK: 19, MR: 27, MT: 31, MU: 30, NL: 18,
  NO: 15, PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, SA: 24, SE: 24,
  SI: 19, SK: 24, SM: 27, TN: 24, TR: 26, UA: 29, VG: 24, XK: 20,
});

const PLACEHOLDER_PASSWORDS = new Set([
  'password', 'passwd', 'pass', 'secret', 'changeme', 'example', 'your_password',
  'your-password', 'redacted', 'placeholder', 'admin', 'root', 'test', 'demo',
  '1234', '12345', '123456', '12345678', 'xxxx', '****',
]);

const EXAMPLE_EMAIL_DOMAINS = new Set([
  'example.com', 'example.org', 'example.net', 'example.edu', 'localhost',
]);

const NON_EMAIL_TLDS = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'bmp', 'ico', 'xml', 'rels', 'bin',
  'pdf', 'docx', 'xlsx', 'pptx', 'zip', 'json', 'txt', 'csv', 'css', 'js', 'mjs',
]);

const PLACEHOLDER_PATH_USERS = new Set([
  'public', 'default', 'all users', 'user', 'username', 'example', 'alice', 'bob',
  'yourname', 'your-user', 'macuser', 'runner',
]);

const XMP_SKIP_ATTRS = new Set(['xmlns', 'about', 'parsetype', 'xmptk', 'id', 'resource']);

function wellFormed(str) {
  const s = String(str === undefined || str === null ? '' : str);
  return typeof s.toWellFormed === 'function' ? s.toWellFormed() : s;
}

function buildCodepointIndex(str) {
  if (!/[\uD800-\uDFFF]/.test(str)) {
    return null; // Fast path: 1 UTF-16 code unit == 1 Unicode codepoint
  }
  const utf16ToCp = new Int32Array(str.length + 1);
  const cpToUtf16 = [0];
  let cp = 0;
  for (let i = 0; i < str.length; ) {
    const code = str.charCodeAt(i);
    const step =
      code >= 0xd800 && code <= 0xdbff && i + 1 < str.length && str.charCodeAt(i + 1) >= 0xdc00 && str.charCodeAt(i + 1) <= 0xdfff
        ? 2
        : 1;
    utf16ToCp[i] = cp;
    if (step === 2) utf16ToCp[i + 1] = cp;
    i += step;
    cp += 1;
    cpToUtf16.push(i);
  }
  utf16ToCp[str.length] = cp;
  return { utf16ToCp, cpToUtf16, cpLen: cp };
}

function sliceByCodepointIndex(str, idx, cpStart, cpEnd) {
  if (!idx) return str.slice(cpStart, cpEnd);
  const s = Math.max(0, Math.min(idx.cpLen, cpStart));
  const e = Math.max(s, Math.min(idx.cpLen, cpEnd));
  return str.slice(idx.cpToUtf16[s], idx.cpToUtf16[e]);
}

function splitUnitTextIntoChunks(rawText) {
  const text = wellFormed(rawText);
  const idx = buildCodepointIndex(text);
  const totalCp = idx ? idx.cpLen : text.length;
  if (totalCp <= MAX_UNIT_CHUNK_CP) {
    return totalCp > 0 ? [{ text, cpOffset: 0 }] : [];
  }
  const chunks = [];
  let cpStart = 0;
  while (cpStart < totalCp && chunks.length < MAX_CHUNKS_PER_UNIT) {
    let cpEnd = Math.min(totalCp, cpStart + MAX_UNIT_CHUNK_CP);
    if (cpEnd < totalCp) {
      // Align split to whitespace within 512 codepoints before chunk boundary so tokens are never bisected
      const searchStart = Math.max(cpStart + 1, cpEnd - 512);
      const tail = sliceByCodepointIndex(text, idx, searchStart, cpEnd);
      let lastWsCp = -1;
      let curCp = 0;
      for (const ch of tail) {
        if (/\s/.test(ch)) lastWsCp = curCp;
        curCp += 1;
      }
      if (lastWsCp >= 0) {
        cpEnd = searchStart + lastWsCp + 1;
      }
    }
    const piece = sliceByCodepointIndex(text, idx, cpStart, cpEnd);
    if (piece) chunks.push({ text: piece, cpOffset: cpStart });
    if (cpEnd <= cpStart) break;
    cpStart = cpEnd;
  }
  return chunks;
}

export function luhnCheck(digits) {
  if (!/^[0-9]{13,19}$/.test(digits)) return false;
  if (/^([0-9])\1+$/.test(digits)) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function isValidCardBrandAndLength(digits) {
  const len = digits.length;
  if (digits.startsWith('4') && (len === 13 || len === 16 || len === 19)) return 'visa';
  const p2 = Number(digits.slice(0, 2));
  const p3 = Number(digits.slice(0, 3));
  const p4 = Number(digits.slice(0, 4));
  if (((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720)) && len === 16) return 'mastercard';
  if ((p2 === 34 || p2 === 37) && len === 15) return 'amex';
  if (((p3 >= 300 && p3 <= 305) || p2 === 36 || p2 === 38 || p2 === 39) && len === 14) return 'diners';
  if ((p4 === 6011 || p2 === 65 || (p3 >= 644 && p3 <= 649)) && (len === 16 || len === 19)) return 'discover';
  if (p4 >= 3528 && p4 <= 3589 && len === 16) return 'jcb';
  if (p2 === 62 && len >= 16 && len <= 19) return 'unionpay';
  return null;
}

export function verifyIbanMod97(raw) {
  const compact = String(raw || '').replace(/ /g, '').toUpperCase();
  if (!/^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/.test(compact)) return null;
  const cc = compact.slice(0, 2);
  const expectedLen = IBAN_LENGTHS[cc];
  if (!expectedLen || compact.length !== expectedLen) return null;
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let rem = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      rem = (rem * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55;
      rem = (rem * 10 + Math.floor(val / 10)) % 97;
      rem = (rem * 10 + (val % 10)) % 97;
    } else {
      return null;
    }
  }
  return rem === 1 ? compact : null;
}

export function verifyCnResidentId(raw) {
  const id = String(raw || '').toUpperCase();
  if (!/^[1-8][0-9]{5}(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9X]$/.test(id)) {
    return false;
  }
  const year = Number(id.slice(6, 10));
  const month = Number(id.slice(10, 12));
  const day = Number(id.slice(12, 14));
  const isLeap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const daysInMonth = [31, isLeap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (day > daysInMonth[month - 1]) return false;

  const weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
  const checkMap = '10X98765432';
  let sum = 0;
  for (let i = 0; i < 17; i += 1) {
    sum += (id.charCodeAt(i) - 48) * weights[i];
  }
  return checkMap[sum % 11] === id[17];
}

function isValidJwtHeader(b64Part) {
  if (!b64Part || b64Part.length % 4 === 1) return false;
  try {
    let s = b64Part.replace(/-/g, '+').replace(/_/g, '/');
    const pad = (4 - (s.length % 4)) % 4;
    if (pad) s += '='.repeat(pad);
    const bytes = Buffer.from(s, 'base64');
    const jsonStr = FATAL_UTF8.decode(bytes);
    const obj = JSON.parse(jsonStr);
    return Boolean(
      obj &&
        typeof obj === 'object' &&
        !Array.isArray(obj) &&
        (typeof obj.alg === 'string' || typeof obj.typ === 'string')
    );
  } catch {
    return false;
  }
}

function isUsSsnValid(areaStr, groupStr, serialStr) {
  const area = Number(areaStr);
  const group = Number(groupStr);
  const serial = Number(serialStr);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  if (area === 78 && group === 5 && serial === 1120) return false;
  return true;
}

// Strict linear-time (O(N), zero catastrophic backtracking) detector regexes
const RE_PEM_BEGIN = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g;
const RE_PEM_END = /-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/;
const RE_PEM_ARMOR_HDR = /^(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID):[ \t]*[^\r\n]{0,120}/i;
const RE_B64_CHUNK = /^[A-Za-z0-9+/=]{8,}/;

const RE_AWS = /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/g;
const RE_GH = /(?<![A-Za-z0-9_])(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})(?![A-Za-z0-9_])/g;
const RE_ANTHROPIC = /(?<![A-Za-z0-9_])sk-ant-[A-Za-z0-9_-]{20,160}(?![A-Za-z0-9_-])/g;
const RE_OPENAI = /(?<![A-Za-z0-9_])sk-(?:proj|svcacct)-[A-Za-z0-9_-]{24,256}(?![A-Za-z0-9_-])|(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{24,256}(?![A-Za-z0-9_-])/g;
const RE_STRIPE = /(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{16,140}(?![A-Za-z0-9_])/g;
const RE_SLACK = /(?<![A-Za-z0-9_])(?:xox[baprs]-[0-9]{10,13}-[0-9A-Za-z-]{10,64}|xoxe(?:\.xox[bp])?-[0-9]+-[A-Za-z0-9_-]{16,256})(?![A-Za-z0-9_-])/g;
const RE_GOOGLE_KEY = /(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/g;
function hasPiiSchemeBefore2Slash(src, colonIdx) {
  if (colonIdx < 2 || src[colonIdx] !== ':') return false;
  let k = colonIdx - 1;
  let firstLetter = -1;
  while (k >= 0 && /[A-Za-z0-9+.-]/.test(src[k])) {
    const c = src.charCodeAt(k);
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) firstLetter = k;
    k -= 1;
  }
  return firstLetter !== -1 && colonIdx - firstLetter >= 2;
}

const RE_URI_SCHEME =
  /(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):[\\/]{2,}|(?<![A-Za-z])(https?|wss?|ftp|sftp|ssh|mcp|file):[\\/](?![\\/])|(?<![A-Za-z])(https?|wss?|ftp|sftp|ssh|mcp|file|javascript|vbscript|data|blob):(?![\\/])/gi;
const RE_PII_SECRET_SCHEME =
  /(?:^|[+_.-])(?:sk-(?:proj-|ant-|svcacct-|live|test|[a-z0-9]{10,64})|gh[pousr]_[a-z0-9_]{12,64}|github_pat_[a-z0-9_]{12,96}|xox[abceprs]-|glpat-|sq0[a-z]{3}-|aiza[a-z0-9_-]{12,64}|eyj[a-z0-9_-]{8,128}\.eyj)|(?:^|[^a-z0-9])(?:akia[a-z0-9]{16}|asia(?=[a-z0-9]{0,15}[0-9])[a-z0-9]{16})(?![a-z0-9])|(?:akia[a-z0-9]{16}|asia(?=[a-z0-9]{0,15}[0-9])[a-z0-9]{16})(?=https?|wss?|ftp|sftp|ssh|mcp|file|-scheme|$)/i;
function splitPiiSchemePrefix(raw) {
  if (RE_PII_SECRET_SCHEME.test(raw)) return [0, raw, true];
  const uIdx = raw.lastIndexOf('_');
  let k = uIdx >= 0 ? uIdx + 1 : 0;
  while (k < raw.length && /[0-9+.-]/.test(raw[k])) k += 1;
  if (raw.length - k < 2 || !/[A-Za-z]/.test(raw[k])) return null;
  return [k, raw.slice(k), false];
}
function isPiiQuotedStart(src, pos, urlStart, limit = src.length) {
  if (pos >= limit) return -1;
  const openQ = src[pos];
  if (openQ !== "'" && openQ !== '"') return -1;
  let qk = pos;
  while (qk < limit && (src[qk] === "'" || src[qk] === '"')) qk += 1;
  if (qk >= limit || /\s/.test(src[qk])) return -1;
  const c0 = src[qk];
  if (',;)]}!?>'.includes(c0)) return -1;
  if (c0 === '<') {
    if (urlStart > 0 && src[urlStart - 1] === openQ && qk === pos + 1) return -1;
  } else if (c0 === ':' || c0 === '.') {
    if (qk + 1 >= limit || /\s/.test(src[qk + 1]) || '"\'<>.,;)]}!?'.includes(src[qk + 1])) return -1;
  }
  return qk;
}
function isPiiCommentCloseGt(src, gt, floor) {
  let k = gt;
  if (k > floor && src[k - 1] === '!') k -= 1;
  let d = 0;
  while (k > floor && src[k - 1] === '-') { k -= 1; d += 1; }
  return d >= 2;
}
function piiDelimTailEnd(src, pos, limit, failBox) {
  if (pos >= limit) return -1;
  let p = pos;
  if (')]}'.includes(src[p])) {
    if (p < (failBox.clOk || 0)) return failBox.clEnd;
    if (p < (failBox.cl || 0)) return -1;
    while (p < limit && ')]}'.includes(src[p])) p += 1;
    if (p >= limit) {
      if (p > (failBox.cl || 0)) failBox.cl = p;
      return -1;
    }
  }
  const ch = src[p];
  if (ch === '-') {
    if (p < (failBox.cOk || 0)) {
      if (p > pos && p > (failBox.clOk || 0)) { failBox.clOk = p; failBox.clEnd = failBox.cEnd; }
      return failBox.cEnd;
    }
    if (p >= failBox.c) {
      let k = p;
      while (k < limit && src[k] === '-') k += 1;
      const dEnd = k;
      if (dEnd - p >= 2) {
        if (k < limit && src[k] === '!') k += 1;
        if (k < limit && (src[k] === '>' || src[k] === '~')) {
          while (k < limit && (src[k] === '>' || src[k] === '~')) k += 1;
          if (k < limit && !RE_PII_AUTH_WS_OR_QUOTE.test(src[k]) && !RE_PII_AFTER_DELIM_SCHEME.test(src.slice(k, Math.min(limit, k + 13)))) {
            if (dEnd - 1 > (failBox.cOk || 0)) { failBox.cOk = dEnd - 1; failBox.cEnd = k; }
            if (p > pos && p > (failBox.clOk || 0)) { failBox.clOk = p; failBox.clEnd = k; }
            return k;
          }
        }
      }
      if (k > failBox.c) failBox.c = k;
    }
    if (p > pos && p > (failBox.cl || 0)) failBox.cl = p;
    return -1;
  }
  if (ch === '|') {
    if (p < (failBox.pOk || 0)) {
      if (p > pos && p > (failBox.clOk || 0)) { failBox.clOk = p; failBox.clEnd = failBox.pEnd; }
      return failBox.pEnd;
    }
    if (p >= failBox.p) {
      let k = p;
      while (k < limit && src[k] === '|') k += 1;
      const pEnd = k;
      if (k < limit && (src[k] === '>' || src[k] === '~')) {
        while (k < limit && (src[k] === '>' || src[k] === '~')) k += 1;
        if (k < limit && !RE_PII_AUTH_WS_OR_QUOTE.test(src[k]) && !RE_PII_AFTER_DELIM_SCHEME.test(src.slice(k, Math.min(limit, k + 13)))) {
          if (pEnd > (failBox.pOk || 0)) { failBox.pOk = pEnd; failBox.pEnd = k; }
          if (p > pos && p > (failBox.clOk || 0)) { failBox.clOk = p; failBox.clEnd = k; }
          return k;
        }
      }
      if (k > failBox.p) failBox.p = k;
    }
    if (p > pos && p > (failBox.cl || 0)) failBox.cl = p;
    return -1;
  }
  if (p > pos && p > (failBox.cl || 0)) failBox.cl = p;
  return -1;
}
const RE_PROTO_REL_OR_UNC = /(?<![A-Za-z0-9/\\])([\\/]{2,})/g;
const RE_IPV6_HOST_PREFIX = /^(\[[0-9A-Fa-f:.]{2,64}(?:%[A-Za-z0-9._~-]{1,32})?\])/;
const RE_IDN_HOST_CP = /^[A-Za-z0-9_\p{L}\p{M}\p{N}-]$/u;

function isHexCharCode(c) {
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
}

function matchHostAtomLen(s, pos) {
  const n = s.length;
  if (pos >= n) return 0;
  const c0 = s.charCodeAt(pos);
  if (c0 === 37) {
    return pos + 2 < n && isHexCharCode(s.charCodeAt(pos + 1)) && isHexCharCode(s.charCodeAt(pos + 2)) ? 3 : 0;
  }
  if ((c0 >= 48 && c0 <= 57) || (c0 >= 65 && c0 <= 90) || (c0 >= 97 && c0 <= 122) || c0 === 95 || c0 === 45) {
    return 1;
  }
  if (c0 < 128) return 0;
  const step =
    c0 >= 0xd800 && c0 <= 0xdbff && pos + 1 < n && s.charCodeAt(pos + 1) >= 0xdc00 && s.charCodeAt(pos + 1) <= 0xdfff
      ? 2
      : 1;
  return RE_IDN_HOST_CP.test(s.slice(pos, pos + step)) ? step : 0;
}

function matchHostPortPrefix(s) {
  const n = s.length;
  if (n === 0) return null;
  if (s.charCodeAt(0) === 91) {
    const m = RE_IPV6_HOST_PREFIX.exec(s);
    if (!m) return null;
    const hostEnd = m[1].length;
    if (hostEnd < n && matchHostAtomLen(s, hostEnd) > 0) return null;
    if (hostEnd < n && s.charCodeAt(hostEnd) === 58) {
      let d = hostEnd + 1;
      while (d < n && s.charCodeAt(d) >= 48 && s.charCodeAt(d) <= 57 && d - (hostEnd + 1) <= 17) d += 1;
      const dLen = d - (hostEnd + 1);
      if (dLen >= 1 && dLen <= 16 && (d === n || matchHostAtomLen(s, d) === 0)) {
        return [s.slice(0, d), m[1]];
      }
    }
    return [m[1], m[1]];
  }
  let i = 0;
  let totalAtoms = 0;
  while (i < n && totalAtoms < 253) {
    const al = matchHostAtomLen(s, i);
    if (al === 0) break;
    i += al;
    totalAtoms += 1;
  }
  if (totalAtoms === 0) return null;
  let lastGood = i;
  while (i < n && s.charCodeAt(i) === 46 && totalAtoms < 253) {
    let j = i + 1;
    let lblAtoms = 0;
    while (j < n && totalAtoms + 1 + lblAtoms < 253) {
      const al = matchHostAtomLen(s, j);
      if (al === 0) break;
      j += al;
      lblAtoms += 1;
    }
    if (lblAtoms === 0) {
      lastGood = i + 1;
      i = lastGood;
      break;
    }
    totalAtoms += 1 + lblAtoms;
    i = j;
    lastGood = i;
  }
  const hostOnly = s.slice(0, lastGood);
  if (lastGood < n && s.charCodeAt(lastGood) === 58) {
    let d = lastGood + 1;
    while (d < n && s.charCodeAt(d) >= 48 && s.charCodeAt(d) <= 57 && d - (lastGood + 1) <= 17) d += 1;
    const dLen = d - (lastGood + 1);
    if (dLen >= 1 && dLen <= 16 && (d === n || matchHostAtomLen(s, d) === 0)) {
      return [s.slice(0, d), hostOnly];
    }
  }
  return [hostOnly, hostOnly];
}
const RE_PRIVATE_IP_HOST =
  /^(10(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}|172\.(?:1[6-9]|2[0-9]|3[01])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){2}|192\.168(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){2})(:[0-9]{1,16})?$/;

const RE_PAN =
  /(?<![0-9A-Za-z])(?:[0-9]{4}[ -][0-9]{4}[ -][0-9]{4}[ -][0-9]{1,7}|[0-9]{4}[ -][0-9]{6}[ -][0-9]{4,5}|[0-9]{13,19})(?![0-9A-Za-z])/g;

const RE_SSN_DASH = /(?<![0-9A-Za-z-])([0-9]{3})-([0-9]{2})-([0-9]{4})(?![0-9A-Za-z-])/g;
const RE_SSN_SPACE = /(?<![0-9A-Za-z])([0-9]{3}) ([0-9]{2}) ([0-9]{4})(?![0-9A-Za-z])/g;
const RE_SSN_CTX = /(?:ssn|social[ \t]+security|tax[ \t]*id|\btin\b|社会安全号)/i;
const RE_CN_ID =
  /(?<![0-9A-Za-z])([1-8][0-9]{5}(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx])(?![0-9A-Za-z])/g;

const RE_IBAN = /(?<![A-Za-z0-9])([A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?)(?![A-Za-z0-9])/g;
const RE_JWT =
  /(?<![A-Za-z0-9_])(eyJ[A-Za-z0-9_-]{8,512})\.(eyJ[A-Za-z0-9_-]{8,8192})\.([A-Za-z0-9_-]{16,1024})(?![A-Za-z0-9_-])/g;

const RE_EMAIL =
  /(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})@((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,6}[A-Za-z]{2,16})(?![A-Za-z0-9._%+]|-[A-Za-z0-9])/g;
const RE_PII_ORPHAN_CRED_PREFIX =
  /(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):([\\/]{2,})|(?<![A-Za-z])(https?|ftp|sftp|ssh|wss?|mcp|file):([\\/])(?![\\/])|(?<![A-Za-z0-9/\\])([\\/]{2,})|(?<![A-Za-z])(https?|ftp|sftp|ssh|wss?|mcp|file):(?![\\/])/gi;
const RE_PII_ZERO_SLASH_ORPHAN_OK =
  /^(?!(?:javascript|vbscript|data|blob):)(?:[^\s"'/?#:]{0,256}:[^\s"'<>/?#]+(?:[/\\<>]|[?#][^\s"'])|[^\s"'<>/?#:]{1,256}:[/\\][^\s"'<>]+)/i;
function hasPiiZeroSlashOrphanOk(src, afterIdx, zState) {
  if (afterIdx >= zState.wsEnd) {
    RE_PII_WS_ONLY.lastIndex = afterIdx;
    const wm = RE_PII_WS_ONLY.exec(src);
    zState.wsEnd = wm ? wm.index : src.length;
    let lc = -1;
    let lt = -1;
    for (let k = zState.wsEnd - 1; k >= afterIdx; k -= 1) {
      const c = src[k];
      if (lt === -1 && c === '~') lt = k;
      if (lc === -1 && (c === '/' || c === '\\' || c === '<' || c === '>' || ((c === '?' || c === '#') && k + 1 < zState.wsEnd && src[k + 1] !== '"' && src[k + 1] !== "'"))) {
        lc = k;
      }
      if (lc !== -1 && lt !== -1) break;
    }
    zState.lastCue = lc;
    zState.lastTilde = lt;
    zState.nextCol = -2;
    zState.nextStop = -2;
  }
  if (zState.lastCue <= afterIdx && zState.lastTilde <= afterIdx) return false;
  if (zState.nextStop !== -1 && zState.nextStop < afterIdx) {
    let st = zState.wsEnd;
    for (let k = afterIdx; k < zState.wsEnd; k += 1) {
      const c = src[k];
      if (c === '"' || c === "'" || c === '/' || c === '\\' || c === '?' || c === '#') { st = k; break; }
    }
    zState.nextStop = st;
  }
  if (zState.nextCol !== -1 && zState.nextCol < afterIdx) {
    const ci = src.indexOf(':', afterIdx);
    zState.nextCol = ci !== -1 && ci < zState.wsEnd ? ci : -1;
  }
  const k = zState.nextCol;
  if (k === -1 || k >= zState.nextStop) return false;
  if (k > afterIdx && k - afterIdx <= 10 && /^(?:javascript|vbscript|data|blob)$/i.test(src.slice(afterIdx, k))) return false;
  if (k + 1 < zState.wsEnd && (src[k + 1] === '/' || src[k + 1] === '\\')) return true;
  return (
    k + 1 < zState.wsEnd &&
    src[k + 1] !== '"' &&
    src[k + 1] !== "'" &&
    (zState.lastCue > k + 1 || (src[afterIdx] !== '~' && zState.lastTilde > k + 1))
  );
}
const RE_PII_ALREADY_DEF_SCHEME =
  /^(?:hxxps?|fxp|fxle|wxs|wxss|sxtp|sxh|mxp|UNC|redacted-scheme|[a-z][a-z0-9+.-]{0,24}-scheme)$/i;
const RE_PII_SAFE_HTML_TAG = /^(?:<(?:br|hr)\s*\/?>|<\/(?:p|div|span|a|td|th|li|code|pre|h[1-6])>)/i;
function hasPiiSchemeBeforeColon(str, colonIdx) {
  let k = colonIdx - 1;
  let firstAlpha = -1;
  while (k >= 0 && /[A-Za-z0-9+.-]/.test(str[k])) {
    const c = str.charCodeAt(k);
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) firstAlpha = k;
    k -= 1;
  }
  return firstAlpha >= 0 && colonIdx - firstAlpha >= 2;
}
const RE_PII_INNER_ANGLE_URL =
  /^(?:<*(?:(?:!--|--)\|*|\|+))?(?:\/\/|\\\\|(?:https?|wss?|ftp|sftp|ssh|mcp|file):[\\/]|(?:javascript|vbscript|data|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:)|[A-Za-z][A-Za-z0-9+.-]+:[\\/]{2})/i;
function isPiiInnerAngleUrl(s, o, lim) {
  if (RE_PII_INNER_ANGLE_URL.test(s.slice(o, Math.min(lim, o + 70)))) return true;
  if (o + 70 >= lim) return false;
  let p = o;
  while (p < lim && s[p] === '<') p += 1;
  if (p + 2 < lim && s[p] === '!' && s[p + 1] === '-' && s[p + 2] === '-') p += 3;
  else if (p + 1 < lim && s[p] === '-' && s[p + 1] === '-') p += 2;
  while (p < lim && s[p] === '|') p += 1;
  if (p >= lim) return false;
  if (RE_PII_INNER_ANGLE_URL.test(s.slice(p, Math.min(lim, p + 70)))) return true;
  if (!((s[p] >= 'A' && s[p] <= 'Z') || (s[p] >= 'a' && s[p] <= 'z'))) return false;
  let q = p + 1;
  while (q < lim && /[A-Za-z0-9+.-]/.test(s[q])) q += 1;
  return q > p + 1 && q + 2 < lim && s[q] === ':' && (s[q + 1] === '/' || s[q + 1] === '\\') && (s[q + 2] === '/' || s[q + 2] === '\\');
}
const RE_PII_CHAIN_DEFANGED_TOK =
  /^(?:\(\/?_INST_\)|\(\(\/?_SYS_\)\)|\[DEFANGED_DELIMITER\]|\[defanged-uri:[a-z0-9+.-]+\]|[\[(<]\s*(?:\/\s*)?INST\s*[\])>]|<{2,}\s*(?:\/\s*)?SYS\s*>{2,})/i;
const RE_PII_RAW_INST_SYS_AT = /^(?:[\[(<]\s*(?:\/\s*)?INST\s*[\])>]|<{2,}\s*(?:\/\s*)?SYS\s*>{2,})/i;
const RE_PII_DIRECT_ORPHAN_EXEMPT =
  /^(?:\d{1,5}(?:[)\]}|<>]|$)|\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\](?:[)\]}|<>]|$))/i;
const RE_PII_CHAIN_COLON_CONT = /^(\d{1,5}|\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\])(?=[<>])/i;
const RE_PII_INNER_ORPHAN_EXEMPT = /^\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\](?:[)\]}|<>]|$)/i;
const RE_PII_IPV6_LIT_AT = /^\[[0-9A-Fa-f:.]{2,45}(?:[%_][A-Za-z0-9_.-]{1,16})?\]/;
const RE_PII_SKIP_PH_AT = /^\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+|(?:REDACTED|STRIPPED_INJECTION):[^\]\s]{1,64})\]/i;
const RE_PII_PH_AT = /^\[(?:REDACTED|STRIPPED_INJECTION):/i;
function skipPiiCloserChainEnd(s, start, lim, failBox, allowTilde = false, checkWsQuote = false, allowPunc = false) {
  let effLim = lim;
  if (checkWsQuote) {
    if (failBox && failBox.wsBase !== undefined && start >= failBox.wsBase && start <= failBox.wsLim) {
      effLim = Math.min(lim, failBox.wsLim);
    } else {
      RE_PII_WS_ONLY.lastIndex = start;
      const wm = RE_PII_WS_ONLY.exec(s);
      const w = wm ? wm.index : s.length;
      if (failBox) {
        failBox.wsBase = start;
        failBox.wsLim = w;
      }
      effLim = Math.min(lim, w);
    }
  }
  if (failBox) {
    if (failBox.fLim !== effLim || failBox.fPunc !== allowPunc) {
      failBox.f = -1;
      failBox.fLim = effLim;
      failBox.fPunc = allowPunc;
    }
    if (start < failBox.f) return -1;
  }
  let pt = start;
  while (pt < effLim) {
    const prev = pt;
    while (pt < effLim && (')]|}'.includes(s[pt]) || (allowTilde && s[pt] === '~') || (allowPunc && ',;.!'.includes(s[pt])))) {
      if (s[pt] === ']' && pt + 1 < effLim && s[pt + 1] === '(') {
        if (failBox && pt > failBox.f) failBox.f = pt;
        return -1;
      }
      pt += 1;
    }
    if (pt < effLim && s[pt] === '[') {
      if (s.startsWith('[DEFANGED_DELIMITER]', pt)) { pt += 20; continue; }
      if (s.startsWith('[img:DEFANGED_DELIMITER]', pt)) { pt += 24; continue; }
    }
    if (pt < effLim && s[pt] === '>') {
      while (pt < effLim && s[pt] === '>') pt += 1;
      continue;
    }
    if (pt < effLim && s[pt] === '<') {
      let g = pt + 1;
      while (g < effLim && s[g] !== '>' && s[g] !== '<' && s[g] !== '"' && s[g] !== "'" && !'/\\?#'.includes(s[g])) {
        g += 1;
      }
      if (g < effLim && s[g] === '>') {
        pt = g + 1;
        continue;
      }
      if (g < effLim && s[g] === '<') {
        let cm = failBox ? failBox.cm : null;
        if (!failBox || !cm || failBox.cmLim !== effLim || pt < failBox.cmBase) {
          const base = failBox && failBox.base !== undefined && failBox.base <= pt ? failBox.base : pt;
          cm = new Map();
          const stk = [];
          for (let p = base; p < effLim; p += 1) {
            const pc = s[p];
            if (pc === '"' || pc === "'" || '/\\?#'.includes(pc)) {
              stk.length = 0;
            } else if (pc === '<') {
              stk.push(p);
            } else if (pc === '>' && stk.length > 0) {
              cm.set(stk.pop(), p + 1);
            }
          }
          if (failBox) {
            failBox.cm = cm;
            failBox.cmLim = effLim;
            failBox.cmBase = base;
          }
        }
        const closeAfter = cm.get(pt);
        if (closeAfter !== undefined) {
          pt = closeAfter;
          continue;
        }
      }
      if (failBox && pt > failBox.f) failBox.f = pt;
      return -1;
    }
    if (pt === prev) break;
  }
  const ok =
    pt < effLim &&
    ('/\\'.includes(s[pt]) ||
      ('?#'.includes(s[pt]) && pt + 1 < effLim && (!checkWsQuote || !RE_PII_AUTH_WS_OR_QUOTE.test(s[pt + 1]))));
  if (ok) return pt;
  if (failBox && pt > failBox.f) failBox.f = pt;
  return -1;
}
function pipePiiGtPathEndCached(s, pipeIdx, lim, failBox, checkWsQuote = false) {
  let effLim = lim;
  if (checkWsQuote) {
    if (failBox && failBox.wsBase !== undefined && pipeIdx >= failBox.wsBase && pipeIdx <= failBox.wsLim) {
      effLim = Math.min(lim, failBox.wsLim);
    } else {
      RE_PII_WS_ONLY.lastIndex = pipeIdx;
      const wm = RE_PII_WS_ONLY.exec(s);
      const w = wm ? wm.index : s.length;
      if (failBox) {
        failBox.wsBase = pipeIdx;
        failBox.wsLim = w;
      }
      effLim = Math.min(lim, w);
    }
  }
  if (failBox.pfLim !== effLim) {
    failBox.pf = -1;
    failBox.pfLim = effLim;
  }
  if (pipeIdx < failBox.pf) return -1;
  let k = pipeIdx;
  while (k < effLim && s[k] === '|') k += 1;
  if (k >= effLim || s[k] !== '>') {
    if (k > failBox.pf) failBox.pf = k;
    return -1;
  }
  while (k < effLim && s[k] === '>') k += 1;
  const r = skipPiiCloserChainEnd(s, k, effLim, failBox, false, checkWsQuote);
  if (r === -1 && failBox.f > failBox.pf) failBox.pf = failBox.f;
  return r;
}
function hasPiiDirectOrphanCol(s, p, rEnd) {
  return (
    p < rEnd &&
    s[p] === ':' &&
    p + 1 < rEnd &&
    !'/\\?#)]}|'.includes(s[p + 1]) &&
    !RE_PII_DIRECT_ORPHAN_EXEMPT.test(s.slice(p + 1, Math.min(rEnd, p + 48)))
  );
}
function hasPiiAngleChainOrphanCol(s, pIdx, rEnd, memo) {
  if (pIdx >= rEnd) return false;
  if (!'<>([:'.includes(s[pIdx])) return false;
  if (memo.s !== -1 && memo.s <= pIdx && pIdx < memo.e) {
    if (!memo.u || pIdx < memo.us) return memo.h >= pIdx;
    if (memo.ha < pIdx) return false;
    if (memo.h >= pIdx) return true;
  }
  let k = pIdx;
  let hit = -1;
  let hitAll = -1;
  let endedUnclosed = false;
  let unclStart = -1;
  while (k < rEnd) {
    const ch = s[k];
    if (ch === '>') {
      while (k < rEnd && s[k] === '>') k += 1;
      continue;
    }
    if (ch === ':') {
      if (hasPiiDirectOrphanCol(s, k, rEnd)) {
        hit = k;
        if (k > hitAll) hitAll = k;
        break;
      }
      const cm = RE_PII_CHAIN_COLON_CONT.exec(s.slice(k + 1, Math.min(rEnd, k + 48)));
      if (cm) {
        k += 1 + cm[1].length;
        continue;
      }
      break;
    }
    if (ch === '(' || ch === '[' || ch === '<') {
      const dm = RE_PII_CHAIN_DEFANGED_TOK.exec(s.slice(k, Math.min(rEnd, k + 32)));
      if (dm) {
        k += dm[0].length;
        continue;
      }
    }
    if (ch !== '<') break;
    let o = k;
    while (o < rEnd && s[o] === '<') o += 1;
    if (o < rEnd && isPiiInnerAngleUrl(s, o, rEnd)) {
      if (memo.ng === -2 || o < memo.ngF || (memo.ng !== -1 && o > memo.ng)) {
        memo.ngF = o;
        memo.ng = s.indexOf('>', o);
      }
      if (memo.nl === -2 || o < memo.nlF || (memo.nl !== -1 && o > memo.nl)) {
        memo.nlF = o;
        memo.nl = s.indexOf('<', o);
      }
      const gt = memo.ng;
      const lt = memo.nl;
      if (gt !== -1 && gt < rEnd && (lt === -1 || lt >= rEnd || gt < lt)) {
        let ge = gt;
        while (ge < rEnd && s[ge] === '>') ge += 1;
        k = ge;
        continue;
      }
      if (gt === -1 || gt >= rEnd) break;
    }
    let d = 1;
    let m = k + 1;
    let seenDelim = false;
    let sawNestedClose = false;
    let hitBeforeDelim = -1;
    let hitAny = -1;
    while (m < rEnd && d > 0) {
      const mc = s[m];
      if (mc === '<') {
        d += 1;
        m += 1;
        continue;
      }
      if (mc === '>') {
        if (d >= 2) sawNestedClose = true;
        d -= 1;
        m += 1;
        continue;
      }
      if (mc === ':') {
        if (
          m + 1 < rEnd &&
          !'/\\?#)]}|>'.includes(s[m + 1]) &&
          (s[m + 1] === '<' || !RE_PII_INNER_ORPHAN_EXEMPT.test(s.slice(m + 1, Math.min(rEnd, m + 48))))
        ) {
          hitAny = m;
          if (!seenDelim || d >= 2 || sawNestedClose) hitBeforeDelim = m;
        }
      } else if (d === 1 && '/\\?#)]}|'.includes(mc)) {
        seenDelim = true;
      }
      m += 1;
    }
    if (hitAny > hitAll) hitAll = hitAny;
    if (d === 0) {
      if (hitAny > hit) hit = hitAny;
      k = m;
      continue;
    }
    if (hitBeforeDelim > hit) hit = hitBeforeDelim;
    endedUnclosed = true;
    unclStart = k;
    k = m;
    break;
  }
  if (!endedUnclosed && k < rEnd) {
    let tailAuthCol = false;
    if (k > pIdx && !isPiiInnerAngleUrl(s, k, rEnd) && !RE_PII_AFTER_DELIM_SCHEME.test(s.slice(k, Math.min(rEnd, k + 13)))) {
      let t = k;
      let hasC = false;
      while (
        t < rEnd &&
        !'/\\?#)]}|<>@"\''.includes(s[t]) &&
        !(s[t] === '[' && (s.startsWith('[DEFANGED_DELIMITER]', t) || s.startsWith('[img:DEFANGED_DELIMITER]', t)))
      ) {
        if (s[t] === ':') hasC = true;
        t += 1;
      }
      if (hasC && t < rEnd) {
        const pf = memo.pf || (memo.pf = { f: -1 });
        const hasPathTail =
          '/\\'.includes(s[t]) ||
          ('?#'.includes(s[t]) && t + 1 < rEnd) ||
          (s[t] === '|' && pipePiiGtPathEndCached(s, t, rEnd, pf) !== -1) ||
          ((s[t] === '>' || s[t] === '<' || s[t] === '[') && skipPiiCloserChainEnd(s, t, rEnd, pf, true) !== -1);
        if (hasPathTail) {
          let se = t;
          for (let c = t - 1; c >= k; c -= 1) {
            if (s[c] === ':') {
              const sg = s.slice(c + 1, se);
              if (sg && !/^\d{1,5}$/.test(sg) && !RE_PII_INNER_ORPHAN_EXEMPT.test(s.slice(c + 1, Math.min(rEnd, c + 48)))) {
                tailAuthCol = true;
                break;
              }
              se = c;
            }
          }
        }
      }
    }
    if (
      hasPiiDirectOrphanCol(s, k, rEnd) ||
      tailAuthCol ||
      (k > pIdx &&
        (s[k] === '/' ||
          s[k] === '\\' ||
          ((s[k] === '?' || s[k] === '#') && k + 1 < rEnd) ||
          (s[k] === '|' && pipePiiGtPathEndCached(s, k, rEnd, memo.pf || (memo.pf = { f: -1 })) !== -1)))
    ) {
      hit = k;
      if (k > hitAll) hitAll = k;
    }
  }
  if (k > memo.e || memo.s === -1 || (memo.u && (!endedUnclosed || unclStart > memo.us))) {
    memo.s = pIdx;
    memo.e = k;
    memo.h = hit;
    memo.ha = hitAll;
    memo.u = endedUnclosed;
    memo.us = unclStart;
  }
  return hit >= pIdx;
}
function isPiiBenignHtmlBreakAt(src, pos, afterIdx, firstColon, wsEnd, chainMemo, isIpv6Host = false) {
  if (src[pos] === '>') {
    if (firstColon < afterIdx) {
      const hostPart = src.slice(afterIdx, pos);
      if (!(isIpv6Host || hostPart.includes('.') || /^localhost$/i.test(hostPart))) return false;
    } else {
      if (firstColon === pos - 1) return false;
      const hostPart = src.slice(afterIdx, firstColon);
      const portPart = src.slice(firstColon + 1, pos);
      if (!(/^\d{1,5}$/.test(portPart) && (isIpv6Host || hostPart.includes('.') || /^localhost$/i.test(hostPart)))) return false;
    }
    return !hasPiiAngleChainOrphanCol(src, pos, wsEnd, chainMemo);
  }
  if (src[pos] !== '<') return false;
  const tm = RE_PII_SAFE_HTML_TAG.exec(src.slice(pos, pos + 16));
  if (!tm) return false;
  if (firstColon >= afterIdx) {
    if (firstColon === pos - 1) return false;
    const hostPart = src.slice(afterIdx, firstColon);
    const portPart = src.slice(firstColon + 1, pos);
    if (!(/^\d{1,5}$/.test(portPart) && (isIpv6Host || hostPart.includes('.') || /^localhost$/i.test(hostPart)))) return false;
  }
  const afterTag = pos + tm[0].length;
  if (afterTag < wsEnd && (src[afterTag] === '/' || src[afterTag] === '\\' || ((src[afterTag] === '?' || src[afterTag] === '#') && afterTag + 1 < wsEnd))) {
    return false;
  }
  return !hasPiiAngleChainOrphanCol(src, afterTag, wsEnd, chainMemo);
}
const RE_PII_ORPHAN_STOP = /[ \t\n\r\f\v\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"'<>]/g;
const RE_PII_WS_ONLY = /[ \t\n\r\f\v\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]/g;

const RE_PHONE_INTL =
  /(?<![0-9A-Za-z+])\+[1-9][0-9]{0,2}[ .-]\(?[0-9]{2,4}\)?[ .-][0-9]{3,4}[ .-][0-9]{3,4}(?![0-9A-Za-z])/g;
const RE_PHONE_US_PAREN = /(?<![0-9A-Za-z])\([2-9][0-9]{2}\)[ .-]?[2-9][0-9]{2}[ .-][0-9]{4}(?![0-9A-Za-z])/g;
const RE_PHONE_CTX_BARE = /(?<![0-9A-Za-z-])(?:1[3-9][0-9]{9}|[2-9][0-9]{2}-[2-9][0-9]{2}-[0-9]{4})(?![0-9A-Za-z-])/g;
const RE_PHONE_CTX = /(?:tel|phone|mobile|cell|call|fax|contact|电话|手机|联系)/i;

const RE_PRIVATE_IP =
  /(?<![0-9A-Za-z.])(10(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}|172\.(?:1[6-9]|2[0-9]|3[01])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){2}|192\.168(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){2})(?![0-9A-Za-z.])/g;

const RE_LOCAL_PATH =
  /(?<![A-Za-z0-9_:/\\])(?:(\/(?:Users|home)\/)([A-Za-z0-9._-]{1,48})(\/)?|([A-Za-z]:\\Users\\)([A-Za-z0-9._-]{1,48})(\\)?)/g;

function looksLikeBase64KeyChunk(tok) {
  if (tok.length >= 24) return true;
  if (tok.length < 8) return false;
  if (/[0-9+/=]/.test(tok)) return true;
  return /[A-Z]/.test(tok.slice(1)) && /[a-z]/.test(tok);
}

function findPemBlockEnd(src, hdrEnd) {
  const nextBegin = src.indexOf('-----BEGIN ', hdrEnd);
  const limit = Math.min(src.length, hdrEnd + 16384, nextBegin !== -1 ? nextBegin : src.length);
  const tail = src.slice(hdrEnd, limit);
  const endMatch = RE_PEM_END.exec(tail);
  if (endMatch) {
    return hdrEnd + endMatch.index + endMatch[0].length;
  }
  // Unclosed PEM/PGP private key: linearly consume contiguous armor headers & base64 chunks
  let pos = hdrEnd;
  while (pos < limit) {
    let wsEnd = pos;
    while (wsEnd < limit && /\s/.test(src[wsEnd])) wsEnd += 1;
    if (wsEnd === pos && pos !== hdrEnd) break;
    const rem = src.slice(wsEnd, limit);
    const arm = RE_PEM_ARMOR_HDR.exec(rem);
    if (arm) {
      pos = wsEnd + arm[0].length;
      continue;
    }
    const b64 = RE_B64_CHUNK.exec(rem);
    if (b64 && looksLikeBase64KeyChunk(b64[0])) {
      pos = wsEnd + b64[0].length;
      continue;
    }
    if (rem.length >= 5 && rem[0] === '=' && /^[A-Za-z0-9+/]{4}(?![A-Za-z0-9+/=])/.test(rem.slice(1, 6))) {
      pos = wsEnd + 5;
      continue;
    }
    break;
  }
  return pos;
}

function rfindPiiChar(s, code, start, end) {
  for (let k = end - 1; k >= start; k -= 1) {
    if (s.charCodeAt(k) === code) return k;
  }
  return -1;
}

function maskHostPort(hostPort) {
  if (!hostPort || hostPort.startsWith(':')) return `[redacted]${hostPort || ''}`;
  const ipm = RE_PRIVATE_IP_HOST.exec(hostPort);
  if (!ipm) return hostPort;
  const parts = ipm[1].split('.');
  return `${parts[0]}.*.*.${parts[3]}${ipm[2] || ''}`;
}

function collectMatchesInText(src, cpIdx) {
  const spans = [];
  if (!src) return spans;

  const pushMatch = (start, end, ruleId, kind, severity, masked) => {
    spans.push({ start, end, ruleId, kind, severity, masked });
  };

  let m;

  // SOPHON-PII-001: Full PEM/PGP private key blocks & cloud/AI credentials
  RE_PEM_BEGIN.lastIndex = 0;
  while ((m = RE_PEM_BEGIN.exec(src)) !== null) {
    const end = findPemBlockEnd(src, m.index + m[0].length);
    pushMatch(m.index, end, 'SOPHON-PII-001', 'pem_private_key', 'high', '-----BEGIN [REDACTED PRIVATE KEY]-----');
    RE_PEM_BEGIN.lastIndex = end;
  }
  RE_AWS.lastIndex = 0;
  while ((m = RE_AWS.exec(src)) !== null) {
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-001', 'aws_access_key', 'high', `${m[0].slice(0, 4)}************${m[0].slice(-4)}`);
  }
  RE_GH.lastIndex = 0;
  while ((m = RE_GH.exec(src)) !== null) {
    const pref = m[0].startsWith('github_pat_') ? 'github_pat' : m[0].slice(0, 3);
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-001', 'github_token', 'high', `${pref}_****${m[0].slice(-4)}`);
  }
  RE_ANTHROPIC.lastIndex = 0;
  while ((m = RE_ANTHROPIC.exec(src)) !== null) {
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-001', 'anthropic_api_key', 'high', `sk-ant-****${m[0].slice(-4)}`);
  }
  RE_OPENAI.lastIndex = 0;
  while ((m = RE_OPENAI.exec(src)) !== null) {
    if (m[0].startsWith('sk-ant-')) continue;
    const body = m[0].slice(3);
    if (!/[A-Za-z]/.test(body) || !/[0-9]/.test(body)) continue;
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-001', 'openai_api_key', 'high', `sk-****${m[0].slice(-4)}`);
  }
  RE_STRIPE.lastIndex = 0;
  while ((m = RE_STRIPE.exec(src)) !== null) {
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-001', 'stripe_live_key', 'high', `${m[0].slice(0, 7)}_****${m[0].slice(-4)}`);
  }
  RE_SLACK.lastIndex = 0;
  while ((m = RE_SLACK.exec(src)) !== null) {
    const pref = m[0].startsWith('xoxe.') ? m[0].slice(0, 9) : m[0].slice(0, 4);
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-001', 'slack_token', 'high', `${pref}-****${m[0].slice(-4)}`);
  }
  RE_GOOGLE_KEY.lastIndex = 0;
  while ((m = RE_GOOGLE_KEY.exec(src)) !== null) {
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-001', 'google_api_key', 'high', `AIza****${m[0].slice(-4)}`);
  }

  // Generic RFC 3986 / WHATWG credentialed URI parser (handles special single-slash/backslash schemes, sftp/ssh/ldap/smtp/mssql, empty-user redis://:pass@, single-token userinfo, IPv6, email users, '@' & '|' in password, code-point bounds & O(N) watermarks)
  const RE_PII_EXAMPLE_PLACEHOLDER =
    /^(?:(?:my|your|test|dummy|fake|sample)[_.-]?)?example(?:[_.-]?(?:pass(?:word)?|secret|token|key|api[_.-]?key|auth|cred(?:ential)?|user|value|string|1234?5?6?|0+))?$/i;
  const isValidPiiHostLen = (h) => {
    const hCp = cpLenStr(h);
    const maxLen = h.includes('%') ? 759 : 253;
    return hCp >= 1 && hCp <= maxLen;
  };
  const isLikelySingleTokenUserinfo = (u) => {
    const uLen = cpLenStr(u);
    if (uLen >= 2 && uLen <= 128 && (u.endsWith('<') || u.endsWith('>') || u.includes('#'))) return true;
    if (uLen < 8 || uLen > 128) return false;
    const low = u.toLowerCase();
    if (!u.includes('@') && (PLACEHOLDER_PASSWORDS.has(low) || RE_PII_EXAMPLE_PLACEHOLDER.test(low) || /^[*xX]+$/.test(u))) return false;
    return /[0-9]/.test(u) || (/[A-Z]/.test(u) && /[a-z]/.test(u)) || /[_~+=-]/.test(u) || uLen >= 16;
  };
  const scanPiiAuthority = (authStart, scanLimit, hasSlashes = true, scheme = '', urlStart = authStart) => {
    let authEnd = authStart;
    let seenColon = false;
    let inB = 0;
    let inP = 0;
    let inC = 0;
    let stoppedEarly = false;
    let hostStart = authStart;
    let hostDirty = false;
    const credMemo = { start: -1, stop: -1, lastAt: -1, lastColonBeforeAt: -1, hasTail: false, lastNonEmailAt: -1 };
    const isHostDone = (idx) => !hostDirty && idx > hostStart && idx - hostStart <= 260 && RE_PLAIN_PII_HOST.test(src.slice(hostStart, idx));
    const shouldBreakHost = (idx, nextIdx) =>
      isHostDone(idx) && !continuesPiiCredAuthority(src, nextIdx, scanLimit, credMemo);
    const qk0 = isPiiQuotedStart(src, authEnd, urlStart, scanLimit);
    if (qk0 > authEnd) {
      authEnd = qk0;
      hostDirty = true;
    }
    while (authEnd < scanLimit) {
      const ch = src[authEnd];
      if (ch === '#') {
        if (inB > 0 || continuesPiiCredAuthority(src, authEnd + 1, scanLimit, credMemo)) {
          hostDirty = true;
          authEnd += 1;
          continue;
        }
        stoppedEarly = true;
        break;
      }
      if (/\s/.test(ch) || ch === '/' || ch === '?' || ch === '"' || ch === "'" || ch === '\\') {
        stoppedEarly = true;
        break;
      }
      if (ch === '>') {
        if (
          shouldBreakHost(authEnd, authEnd + 1) ||
          RE_PII_AFTER_DELIM_SCHEME.test(src.slice(authEnd + 1, Math.min(scanLimit, authEnd + 13)))
        ) {
          stoppedEarly = true;
          break;
        }
        hostDirty = true;
        authEnd += 1;
        continue;
      }
      if (ch === '@') {
        hostStart = authEnd + 1;
        hostDirty = false;
        authEnd += 1;
        continue;
      }
      if (ch === '<') {
        let k = authEnd + 1;
        while (k < scanLimit && !/\s/.test(src[k]) && src[k] !== '>' && src[k] !== '<' && src[k] !== '@') {
          k += 1;
        }
        if (k < scanLimit && src[k] === '>') {
          let gEnd = k;
          while (gEnd < scanLimit && src[gEnd] === '>') gEnd += 1;
          if (shouldBreakHost(authEnd, gEnd)) {
            stoppedEarly = true;
            break;
          }
          if (gEnd < scanLimit) {
            hostDirty = true;
            authEnd = gEnd;
            continue;
          }
        }
        if (RE_PII_AFTER_DELIM_SCHEME.test(src.slice(authEnd + 1, Math.min(scanLimit, authEnd + 13)))) {
          stoppedEarly = true;
          break;
        }
        hostDirty = true;
        authEnd += 1;
        continue;
      }
      if (ch === '[') {
        inB += 1;
      } else if (ch === ']') {
        if (inB > 0) {
          inB -= 1;
        } else if (
          (authEnd + 1 < scanLimit && src[authEnd + 1] === '(') ||
          shouldBreakHost(authEnd, authEnd + 1) ||
          RE_PII_AFTER_DELIM_SCHEME.test(src.slice(authEnd + 1, Math.min(scanLimit, authEnd + 13)))
        ) {
          stoppedEarly = true;
          break;
        } else {
          hostDirty = true;
        }
      } else if (ch === '(') {
        inP += 1;
      } else if (ch === ')') {
        if (inP > 0) {
          inP -= 1;
        } else if (
          shouldBreakHost(authEnd, authEnd + 1) ||
          RE_PII_AFTER_DELIM_SCHEME.test(src.slice(authEnd + 1, Math.min(scanLimit, authEnd + 13)))
        ) {
          stoppedEarly = true;
          break;
        } else {
          hostDirty = true;
        }
      } else if (ch === '{') {
        inC += 1;
      } else if (ch === '}') {
        if (inC > 0) {
          inC -= 1;
        } else if (
          shouldBreakHost(authEnd, authEnd + 1) ||
          RE_PII_AFTER_DELIM_SCHEME.test(src.slice(authEnd + 1, Math.min(scanLimit, authEnd + 13)))
        ) {
          stoppedEarly = true;
          break;
        } else {
          hostDirty = true;
        }
      } else if (ch === '|') {
        if (
          shouldBreakHost(authEnd, authEnd + 1) ||
          RE_PII_AFTER_DELIM_SCHEME.test(src.slice(authEnd + 1, Math.min(scanLimit, authEnd + 13)))
        ) {
          stoppedEarly = true;
          break;
        }
        hostDirty = true;
      } else if (ch === ';' || ch === ',') {
        if (
          shouldBreakHost(authEnd, authEnd + 1) ||
          RE_PII_AFTER_DELIM_SCHEME.test(src.slice(authEnd + 1, Math.min(scanLimit, authEnd + 13))) ||
          (!seenColon && (!continuesPiiCredAuthority(src, authEnd + 1, scanLimit, credMemo) || (!hasSlashes && scheme === 'file')))
        ) {
          stoppedEarly = true;
          break;
        }
        hostDirty = true;
      }
      if (ch === ':') seenColon = true;
      authEnd += 1;
    }
    return [authEnd, stoppedEarly];
  };
  const cpWindowEnd = (startUtf16, maxCps) => {
    if (!cpIdx) return Math.min(src.length, startUtf16 + maxCps);
    const startCp = cpIdx.utf16ToCp[startUtf16];
    return cpIdx.cpToUtf16[Math.min(cpIdx.cpLen, startCp + maxCps)];
  };
  const cpBackWindowStart = (targetUtf16, maxCps) => {
    if (!cpIdx) return Math.max(0, targetUtf16 - maxCps);
    const targetCp = cpIdx.utf16ToCp[targetUtf16];
    return cpIdx.cpToUtf16[Math.max(0, targetCp - maxCps)];
  };
  const resolvePiiCredCandidate = (authority, authStart, setNoAtStopUntil, hasTailAfterAuth = false) => {
    const origLastAt = authority.lastIndexOf('@');
    if (origLastAt <= 0) {
      if (origLastAt === 0) setNoAtStopUntil(authStart + 1);
      return null;
    }
    let atIdx = origLastAt;
    let sawValidHost = false;
    let lastJumpTarget = -1;
    let validTries = 0;
    while (atIdx > 0 && validTries < 8) {
      const rawAfterAt = authority.slice(atIdx + 1);
      let hm = rawAfterAt ? matchHostPortPrefix(rawAfterAt) : null;
      let hostSpanLen = hm ? hm[0].length : rawAfterAt.length;
      let angleEmptyOk = false;
      if (!hm && rawAfterAt && (rawAfterAt[0] === '<' || rawAfterAt[0] === '>')) {
        const tagLead = /^(?:<[^<>\s@"'/\\?#]*>+|>+)+/.exec(rawAfterAt);
        if (tagLead && tagLead[0].length < rawAfterAt.length) {
          const hm2 = matchHostPortPrefix(rawAfterAt.slice(tagLead[0].length));
          if (hm2) {
            hm = hm2;
            hostSpanLen = tagLead[0].length + hm2[0].length;
            while (hostSpanLen < rawAfterAt.length && rawAfterAt[hostSpanLen] === '>') hostSpanLen += 1;
          }
        }
        if (!hm) {
          let leadLen = 0;
          while (leadLen < rawAfterAt.length && (rawAfterAt[leadLen] === '<' || rawAfterAt[leadLen] === '>')) leadLen += 1;
          if (leadLen < rawAfterAt.length) {
            const hm2 = matchHostPortPrefix(rawAfterAt.slice(leadLen));
            if (hm2) {
              hm = hm2;
              hostSpanLen = leadLen + hm2[0].length;
              while (hostSpanLen < rawAfterAt.length && rawAfterAt[hostSpanLen] === '>') hostSpanLen += 1;
            }
          }
        }
        if (!hm && hasTailAfterAuth && /^(?:<[^<>\s@"'/\\?#]*>|[<>])+(?::\d{1,5})?$/.test(rawAfterAt)) {
          angleEmptyOk = true;
          hostSpanLen = rawAfterAt.length;
        }
      }
      let nextSearchBefore = atIdx - 1;
      const trailingCloserOrEmpty = !hm && (rawAfterAt.length === 0 || ')]}|'.includes(rawAfterAt[0]));
      if (trailingCloserOrEmpty) hostSpanLen = 0;
      const shortOrEmptyHostOk =
        trailingCloserOrEmpty ||
        (hasTailAfterAuth &&
          (rawAfterAt.length === 0 ||
            angleEmptyOk ||
            /^:\d{1,5}$/.test(rawAfterAt) ||
            (hm !== null && cpLenStr(hm[1]) <= 253))) ||
        (hm !== null &&
          cpLenStr(hm[1]) <= 253 &&
          hostSpanLen < rawAfterAt.length &&
          ':<>[](){}|'.includes(rawAfterAt[hostSpanLen]));
      if ((hm && isValidPiiHostLen(hm[1])) || shortOrEmptyHostOk) {
        sawValidHost = true;
        const hostPort = hm ? hm[0] : (angleEmptyOk || trailingCloserOrEmpty ? '' : rawAfterAt);
        const spanEnd = authStart + atIdx + 1 + hostSpanLen;
        const userinfo = authority.slice(0, atIdx);
        const colonIdx = userinfo.indexOf(':');
        if (colonIdx < 0) {
          if (!trailingCloserOrEmpty || hasTailAfterAuth) {
            const uCpLen = cpLenStr(userinfo);
            if (uCpLen > 128) {
              const capIdx = cpWindowEnd(authStart, 128) - authStart;
              if (capIdx < nextSearchBefore) nextSearchBefore = capIdx;
            } else {
              validTries += 1;
              if (isLikelySingleTokenUserinfo(userinfo)) {
                return { spanEnd, hostPort, hasColon: false };
              }
            }
          }
        } else {
          const user = userinfo.slice(0, colonIdx);
          const pass = userinfo.slice(colonIdx + 1);
          const userCpLen = cpLenStr(user);
          const passCpLen = cpLenStr(pass);
          if (userCpLen <= 128 && passCpLen >= 2 && passCpLen <= 128) {
            validTries += 1;
            const lowPass = pass.toLowerCase();
            const isPlaceholder =
              (!pass.includes('@') &&
                (PLACEHOLDER_PASSWORDS.has(lowPass) || RE_PII_EXAMPLE_PLACEHOLDER.test(lowPass) || /^[*xX]+$/.test(pass))) ||
              (trailingCloserOrEmpty && !hasTailAfterAuth && /^\d{1,5}$/.test(pass));
            if (!isPlaceholder) {
              return { spanEnd, hostPort, hasColon: true };
            }
            if (RE_PII_EXAMPLE_PLACEHOLDER.test(lowPass)) {
              const lastEx = userinfo.toLowerCase().lastIndexOf('example');
              if (lastEx >= 0 && authStart + lastEx + 1 > lastJumpTarget) lastJumpTarget = authStart + lastEx + 1;
            }
          } else if (userCpLen > 128 || passCpLen > 128) {
            const absLastAt = authStart + atIdx;
            let jt = cpBackWindowStart(absLastAt, 258);
            if (passCpLen > 128) {
              const minValidColon = cpBackWindowStart(absLastAt, 129);
              if (minValidColon > authStart) {
                const colonBeforeWin = rfindPiiChar(src, 58, authStart, minValidColon);
                if (colonBeforeWin >= authStart) jt = Math.max(jt, colonBeforeWin + 1);
              }
              const maxPassAt = cpWindowEnd(authStart + colonIdx + 1, 128) - authStart;
              if (maxPassAt < nextSearchBefore) nextSearchBefore = maxPassAt;
            } else if (userCpLen > 128) {
              if (colonIdx - 1 < nextSearchBefore) nextSearchBefore = colonIdx - 1;
            }
            if (jt > lastJumpTarget) lastJumpTarget = jt;
          } else {
            validTries += 1;
          }
        }
      }
      atIdx = nextSearchBefore >= 0 ? authority.lastIndexOf('@', nextSearchBefore) : -1;
    }
    if (!sawValidHost && atIdx <= 0) {
      setNoAtStopUntil(authStart + origLastAt + 1);
    } else if (lastJumpTarget > 0 && atIdx <= 0) {
      setNoAtStopUntil(lastJumpTarget);
    }
    return null;
  };
  if (src.includes('@')) {
    let nextAt = src.indexOf('@');
    let noAtStopUntil = -1;
    const bumpNoAt = (val) => {
      if (val > noAtStopUntil) noAtStopUntil = val;
    };
    RE_URI_SCHEME.lastIndex = 0;
    while ((m = RE_URI_SCHEME.exec(src)) !== null) {
      let leadLen = 0;
      let scheme = '';
      if (m[1]) {
        const sp = splitPiiSchemePrefix(m[1]);
        if (!sp) continue;
        leadLen = sp[0];
        scheme = sp[1].toLowerCase();
      } else {
        scheme = (m[2] || m[3]).toLowerCase();
      }
      const spanStart = m.index + leadLen;
      const authStart = m.index + m[0].length;
      if (authStart < noAtStopUntil) {
        if (noAtStopUntil - 72 > RE_URI_SCHEME.lastIndex) RE_URI_SCHEME.lastIndex = noAtStopUntil - 72;
        continue;
      }
      if (nextAt < authStart) {
        nextAt = src.indexOf('@', authStart);
        if (nextAt === -1) break;
      }
      const scanLimit = cpWindowEnd(authStart, 1024);
      if (nextAt >= scanLimit) {
        RE_URI_SCHEME.lastIndex = Math.max(authStart, cpBackWindowStart(nextAt, 1024));
        continue;
      }
      const hasSlashes = Boolean(m[1] || m[2]);
      const [authEnd, stoppedEarly] = scanPiiAuthority(authStart, scanLimit, hasSlashes, scheme, spanStart);
      if (authEnd <= nextAt) {
        if (stoppedEarly && authEnd > noAtStopUntil) noAtStopUntil = authEnd;
        continue;
      }
      if (authEnd <= authStart) continue;
      const hasTailAfterAuth =
        authEnd < src.length &&
        (src[authEnd] === '/' ||
          src[authEnd] === '\\' ||
          ((src[authEnd] === '?' || src[authEnd] === '#') && authEnd + 1 < src.length && !/[\s"'<>]/.test(src[authEnd + 1])));
      const cand = resolvePiiCredCandidate(src.slice(authStart, authEnd), authStart, bumpNoAt, hasTailAfterAuth);
      if (!cand) continue;
      const safeHost = maskHostPort(cand.hostPort);
      const safeScheme = scheme.length > 25 || RE_PII_SECRET_SCHEME.test(scheme) ? 'redacted-scheme' : scheme;
      pushMatch(
        spanStart,
        cand.spanEnd,
        'SOPHON-PII-001',
        'credentialed_uri',
        'high',
        `${safeScheme}://${cand.hasColon ? '***:****@' : '****@'}${safeHost}`,
      );
      RE_URI_SCHEME.lastIndex = cand.spanEnd;
    }

    // Credentialed protocol-relative (//u:pw@host) and UNC (\\u:pw@host\share) authorities
    nextAt = src.indexOf('@');
    noAtStopUntil = -1;
    RE_PROTO_REL_OR_UNC.lastIndex = 0;
    while ((m = RE_PROTO_REL_OR_UNC.exec(src)) !== null) {
      if (m.index > 0 && src[m.index - 1] === ':' && hasPiiSchemeBeforeColon(src, m.index - 1)) continue;
      const prefix = m[1];
      const authStart = m.index + prefix.length;
      if (authStart < noAtStopUntil) {
        if (noAtStopUntil - 4 > RE_PROTO_REL_OR_UNC.lastIndex) RE_PROTO_REL_OR_UNC.lastIndex = noAtStopUntil - 4;
        continue;
      }
      if (nextAt < authStart) {
        nextAt = src.indexOf('@', authStart);
        if (nextAt === -1) break;
      }
      const scanLimit = cpWindowEnd(authStart, 1024);
      if (nextAt >= scanLimit) {
        RE_PROTO_REL_OR_UNC.lastIndex = Math.max(authStart, cpBackWindowStart(nextAt, 1024));
        continue;
      }
      const [authEnd, stoppedEarly] = scanPiiAuthority(authStart, scanLimit, true, '', m.index);
      if (authEnd <= nextAt) {
        if (stoppedEarly && authEnd > noAtStopUntil) noAtStopUntil = authEnd;
        continue;
      }
      if (authEnd <= authStart) continue;
      const hasTailAfterAuth =
        authEnd < src.length &&
        (src[authEnd] === '/' ||
          src[authEnd] === '\\' ||
          ((src[authEnd] === '?' || src[authEnd] === '#') && authEnd + 1 < src.length && !/[\s"'<>]/.test(src[authEnd + 1])));
      const cand = resolvePiiCredCandidate(src.slice(authStart, authEnd), authStart, bumpNoAt, hasTailAfterAuth);
      if (!cand) continue;
      const maskedPrefix = prefix.startsWith('\\\\') ? 'UNC://' : '//';
      const safeHost = maskHostPort(cand.hostPort);
      pushMatch(
        m.index,
        cand.spanEnd,
        'SOPHON-PII-001',
        'credentialed_uri',
        'high',
        `${maskedPrefix}${cand.hasColon ? '***:****@' : '****@'}${safeHost}`,
      );
      RE_PROTO_REL_OR_UNC.lastIndex = cand.spanEnd;
    }
  }

  // SOPHON-PII-001a: Secret-in-scheme URIs even without valid '@' credential (e.g. AKIA...https://u:p@e.co/x, ghp_...://evil.com, AKIA...://)
  if (src.includes('://') || src.includes(':\\\\')) {
    RE_URI_SCHEME.lastIndex = 0;
    while ((m = RE_URI_SCHEME.exec(src)) !== null) {
      if (!m[1]) continue;
      const sp = splitPiiSchemePrefix(m[1]);
      if (!sp || !sp[2]) continue;
      const spanStart = m.index + sp[0];
      const afterSch = m.index + m[0].length;
      let end = extendCredentialedUriEnd(src, spanStart, afterSch);
      if (end === afterSch) {
        let k = afterSch;
        while (k < src.length && !RE_PII_AUTH_WS_OR_QUOTE.test(src[k]) && !'<>)]}|'.includes(src[k])) k += 1;
        end = k;
      }
      pushMatch(spanStart, end, 'SOPHON-PII-001', 'credentialed_uri', 'high', 'redacted-scheme://[redacted]');
      RE_URI_SCHEME.lastIndex = Math.max(afterSch, end);
    }
  }

  // SOPHON-PII-001b: @-less / split-run orphan credentialed URIs (e.g. redis://:pass, //:pass/exfil, /\u:pass, \\u:pass, https://u:<pass>)
  if (
    src.includes(':') &&
    (src.includes('/') || src.includes('\\') || src.includes('?') || src.includes('#') || src.includes('<') || src.includes('>') || src.includes('~'))
  ) {
    let oRunEnd = -1;
    let oWsEnd = -1;
    let oNextGt = -2;
    let oNextLt = -2;
    let oNextCol = -2;
    let oNextAt = -2;
    let noOrphanUntil = -1;
    let noOrphanLtUntil = -1;
    const oZeroState = { wsEnd: -1, lastCue: -1, lastTilde: -1, nextCol: -2, nextStop: -2 };
    const oChainMemo = { s: -1, e: -1, h: -1, ha: -1, u: false, us: -1, ng: -2, nl: -2, ngF: -1, nlF: -1 };
    const oAngle = { toK: -1, builtFrom: -1, closeMap: null, noChildColUntil: -1 };
    const runAuthPipeFail = { f: -1, base: -1 };
    const runSpanPipeFail = { f: -1, base: -1 };
    RE_PII_ORPHAN_CRED_PREFIX.lastIndex = 0;
    while ((m = RE_PII_ORPHAN_CRED_PREFIX.exec(src)) !== null) {
      let lead = '';
      let sch = '';
      if (m[1]) {
        const sp = splitPiiSchemePrefix(m[1]);
        if (!sp) {
          RE_PII_ORPHAN_CRED_PREFIX.lastIndex = m.index + m[1].length + 1;
          continue;
        }
        lead = m[1].slice(0, sp[0]);
        sch = sp[1];
      } else {
        sch = m[3] || m[6] || '';
      }
      const slashes = m[2] || m[4] || m[5] || '';
      const isZeroSlash = Boolean(m[6]);
      const isProtoOrUnc = Boolean(m[5]);
      const isUncOrphan = Boolean(m[5] && m[5].startsWith('\\\\'));
      const urlStart = m.index + lead.length;
      const afterIdx = m.index + m[0].length;
      if (afterIdx >= src.length) break;
      const qkOrph = isPiiQuotedStart(src, afterIdx, urlStart, src.length);
      if (isZeroSlash && qkOrph === -1 && !hasPiiZeroSlashOrphanOk(src, afterIdx, oZeroState)) {
        RE_PII_ORPHAN_CRED_PREFIX.lastIndex = afterIdx;
        continue;
      }
      if (isProtoOrUnc && urlStart > 0 && src[urlStart - 1] === ':' && hasPiiSchemeBeforeColon(src, urlStart - 1)) {
        RE_PII_ORPHAN_CRED_PREFIX.lastIndex = afterIdx;
        continue;
      }
      let hasLeadLt = urlStart > 0 && src[urlStart - 1] === '<';
      if (afterIdx < noOrphanUntil || (hasLeadLt && afterIdx < noOrphanLtUntil)) {
        RE_PII_ORPHAN_CRED_PREFIX.lastIndex = afterIdx;
        continue;
      }
      if (sch && RE_PII_ALREADY_DEF_SCHEME.test(sch) && !RE_PII_SECRET_SCHEME.test(sch) && src.startsWith('[redacted]', afterIdx)) {
        RE_PII_ORPHAN_CRED_PREFIX.lastIndex = afterIdx;
        continue;
      }
      if (/^file$/i.test(sch) && (slashes.length >= 3 || /^[A-Za-z]:[\\/]/.test(src.slice(afterIdx, afterIdx + 3)))) {
        RE_PII_ORPHAN_CRED_PREFIX.lastIndex = afterIdx;
        continue;
      }
      let scanFrom = qkOrph > afterIdx ? qkOrph : afterIdx;
      let isIpv6Host = false;
      if (src[afterIdx] === '[') {
        const im = RE_PII_IPV6_LIT_AT.exec(src.slice(afterIdx, Math.min(src.length, afterIdx + 66)));
        if (im) {
          scanFrom = afterIdx + im[0].length;
          isIpv6Host = true;
        } else {
          const phm = RE_PII_SKIP_PH_AT.exec(src.slice(afterIdx, Math.min(src.length, afterIdx + 80)));
          if (phm) {
            scanFrom = afterIdx + phm[0].length;
          } else if (RE_PII_PH_AT.test(src.slice(afterIdx, Math.min(src.length, afterIdx + 32)))) {
            RE_PII_ORPHAN_CRED_PREFIX.lastIndex = afterIdx;
            continue;
          }
        }
      }
      if (scanFrom >= oRunEnd) {
        RE_PII_ORPHAN_STOP.lastIndex = scanFrom;
        const sm = RE_PII_ORPHAN_STOP.exec(src);
        oRunEnd = sm ? sm.index : src.length;
      }
      let db = 0;
      let dp = 0;
      let dc = 0;
      const openStk = [];
      let malformedB = false;
      let closedInnerCol = -1;
      let firstBracketPos = -1;
      let firstColon = -1;
      let sawAt = false;
      let unwrappedSingleSlash = false;
      let authEnd = oRunEnd;
      let extendedAngle = false;
      let authUnclosedLt = false;
      const resolveUnclosedColon = () => {
        if (firstColon !== -1) return;
        for (let si = 0; si < openStk.length; si += 1) {
          if (openStk[si][1] !== -1) {
            firstColon = openStk[si][1];
            return;
          }
        }
      };
      const markMalformed = () => {
        malformedB = true;
        resolveUnclosedColon();
      };
      let curEnd = oRunEnd;
      let authGtOkEnd = -1;
      const authPipeFail = runAuthPipeFail;
      if (authPipeFail.base < 0 || afterIdx < authPipeFail.base) authPipeFail.base = afterIdx;
      const scanAuth = (fromK, toK) => {
        for (let k = fromK; k < toK; k += 1) {
          const ch = src[k];
          if (ch === '@' && !unwrappedSingleSlash) {
            sawAt = true;
            authEnd = k;
            return;
          }
          if (ch === '"' || ch === "'") {
            authEnd = k;
            return;
          }
          if (ch === '[' || ch === '(' || ch === '<') {
            const rm = RE_PII_RAW_INST_SYS_AT.exec(src.slice(k, Math.min(src.length, k + 24)));
            if (rm) {
              const rmEnd = k + rm[0].length;
              if (rmEnd > toK) {
                RE_PII_ORPHAN_STOP.lastIndex = rmEnd;
                const smx = RE_PII_ORPHAN_STOP.exec(src);
                const nextStop = smx ? smx.index : src.length;
                if (extendedAngle) {
                  RE_PII_WS_ONLY.lastIndex = rmEnd;
                  const wmx = RE_PII_WS_ONLY.exec(src);
                  oWsEnd = wmx ? wmx.index : src.length;
                  toK = curEnd = oWsEnd;
                } else {
                  oRunEnd = nextStop;
                  toK = curEnd = oRunEnd;
                }
              }
              k = rmEnd - 1;
              continue;
            }
          }
          if (ch === '<') {
            if (oNextGt !== -1 && oNextGt <= k) oNextGt = src.indexOf('>', k + 1);
            if (oNextLt !== -1 && oNextLt <= k) oNextLt = src.indexOf('<', k + 1);
            if (oNextGt !== -1 && oNextGt < toK && (oNextLt === -1 || oNextGt < oNextLt)) {
              for (let t = k + 1; t < oNextGt; t += 1) {
                const tc = src[t];
                if (tc === '@' && !unwrappedSingleSlash) {
                  sawAt = true;
                  authEnd = t;
                  return;
                }
                if (tc === ':' && firstColon === -1) firstColon = t;
              }
              k = oNextGt;
              continue;
            }
            let closeIdx = -1;
            if (oNextGt !== -1 && oNextGt < toK) {
              if (oAngle.toK !== toK || oAngle.closeMap === null || k < oAngle.builtFrom) {
                const cm = new Map();
                const stk = [];
                for (let p = k; p < toK; p += 1) {
                  const pc = src.charCodeAt(p);
                  if (pc === 60) stk.push(p);
                  else if (pc === 62 && stk.length > 0) cm.set(stk.pop(), p);
                }
                oAngle.toK = toK;
                oAngle.builtFrom = k;
                oAngle.closeMap = cm;
                oAngle.noChildColUntil = -1;
              }
              if (oAngle.closeMap.has(k)) closeIdx = oAngle.closeMap.get(k);
            }
            if (closeIdx !== -1) {
              for (let t = k + 1; t < closeIdx; t += 1) {
                const tc = src[t];
                if (tc === '@' && !unwrappedSingleSlash) {
                  sawAt = true;
                  authEnd = t;
                  return;
                }
                if (tc === ':' && firstColon === -1) firstColon = t;
              }
              k = closeIdx;
              continue;
            }
            if (oNextAt !== -1 && oNextAt <= k) oNextAt = src.indexOf('@', k + 1);
            if (oNextCol !== -1 && oNextCol <= k) oNextCol = src.indexOf(':', k + 1);
            if (
              firstColon === -1 &&
              (unwrappedSingleSlash || oNextAt === -1 || oNextAt >= toK) &&
              (oNextCol === -1 || oNextCol >= toK)
            ) {
              authEnd = toK;
              return;
            }
            let ad = 1;
            let nestCol = -1;
            let childCol = -1;
            let d1Delim = -1;
            let sawNestedClose = false;
            authUnclosedLt = true;
            for (let t = k + 1; t < toK; t += 1) {
              const tc = src[t];
              if (tc === '@' && !unwrappedSingleSlash) {
                sawAt = true;
                authEnd = t;
                return;
              }
              if (tc === '<') ad += 1;
              else if (tc === '>') {
                if (ad >= 2) sawNestedClose = true;
                if (ad > 1) ad -= 1;
              } else if (tc === ':') {
                if (d1Delim === -1) {
                  if (nestCol === -1) nestCol = t;
                } else if ((ad >= 2 || sawNestedClose) && childCol === -1) {
                  childCol = t;
                }
              } else if ('/\\?#'.includes(tc)) {
                if (d1Delim === -1 && ad === 1) {
                  d1Delim = t;
                  if (nestCol !== -1) {
                    if (firstColon === -1) firstColon = nestCol;
                    authEnd = d1Delim;
                    return;
                  }
                  if (oAngle.toK === toK && k < oAngle.noChildColUntil) {
                    authEnd = d1Delim;
                    return;
                  }
                } else if (childCol !== -1) {
                  if (firstColon === -1) firstColon = childCol;
                  authEnd = t;
                  return;
                }
              }
            }
            if (nestCol !== -1 && d1Delim === -1) {
              if (firstColon === -1) firstColon = nestCol;
              authEnd = toK;
              return;
            }
            if (childCol !== -1) {
              if (firstColon === -1) firstColon = childCol;
              authEnd = toK;
              return;
            }
            if (oAngle.toK !== toK) {
              oAngle.toK = toK;
              oAngle.builtFrom = -1;
              oAngle.closeMap = null;
              oAngle.noChildColUntil = -1;
            }
            if (toK > oAngle.noChildColUntil) oAngle.noChildColUntil = toK;
            authEnd = d1Delim !== -1 ? d1Delim : toK;
            return;
          }
          if (ch === '/' || ch === '\\' || ch === '?' || ch === '#') {
            authEnd = k;
            return;
          }
          if (ch === '[') {
            if (src.startsWith('[REDACTED:', k) || src.startsWith('[STRIPPED_INJECTION:', k)) {
              authEnd = k;
              return;
            }
            if (firstBracketPos === -1) firstBracketPos = k;
            db += 1;
            openStk.push(['[', -1]);
          } else if (ch === ']') {
            if (db > 0) {
              db -= 1;
              if (openStk.length > 0 && openStk[openStk.length - 1][0] === '[') {
                const popItem = openStk.pop();
                if (popItem[1] !== -1 && closedInnerCol === -1) closedInnerCol = popItem[1];
              } else markMalformed();
            } else { authEnd = k; return; }
          } else if (ch === '(') {
            if (firstBracketPos === -1) firstBracketPos = k;
            dp += 1;
            openStk.push(['(', -1]);
          } else if (ch === ')') {
            if (dp > 0) {
              dp -= 1;
              if (openStk.length > 0 && openStk[openStk.length - 1][0] === '(') {
                const popItem = openStk.pop();
                if (popItem[1] !== -1 && closedInnerCol === -1) closedInnerCol = popItem[1];
              } else markMalformed();
            } else { authEnd = k; return; }
          } else if (ch === '{') {
            if (firstBracketPos === -1) firstBracketPos = k;
            dc += 1;
            openStk.push(['{', -1]);
          } else if (ch === '}') {
            if (dc > 0) {
              dc -= 1;
              if (openStk.length > 0 && openStk[openStk.length - 1][0] === '{') {
                const popItem = openStk.pop();
                if (popItem[1] !== -1 && closedInnerCol === -1) closedInnerCol = popItem[1];
              } else markMalformed();
            } else { authEnd = k; return; }
          } else if (ch === '>' && hasLeadLt) {
            if (extendedAngle) {
              let ge = k;
              while (ge < toK && src[ge] === '>') ge += 1;
              if (hasPiiDirectOrphanCol(src, ge, toK)) {
                k = ge - 1;
                continue;
              }
              if (db || dp || dc) {
                if (ge < authGtOkEnd) {
                  k = ge - 1;
                  continue;
                }
                const pt = skipPiiCloserChainEnd(src, ge, toK, authPipeFail, true, true);
                if (pt !== -1) {
                  authGtOkEnd = pt;
                  k = ge - 1;
                  continue;
                }
              }
            }
            authEnd = k;
            return;
          } else if (ch === '|' && !db && !dp && !dc) {
            authEnd = k;
            return;
          } else if (ch === ':') {
            if (openStk.length === 0 || malformedB) {
              if (firstColon === -1) firstColon = k;
            } else if (openStk[openStk.length - 1][1] === -1) {
              openStk[openStk.length - 1][1] = k;
            }
          }
        }
        authEnd = toK;
      };
      while (true) {
        scanAuth(scanFrom, curEnd);
        if (sawAt) break;
        if (
          !extendedAngle &&
          authEnd === oRunEnd &&
          oRunEnd < src.length &&
          (src[oRunEnd] === '<' || (src[oRunEnd] === '>' && (!hasLeadLt || db > 0 || dp > 0 || dc > 0)))
        ) {
          if (oRunEnd >= oWsEnd) {
            RE_PII_WS_ONLY.lastIndex = oRunEnd;
            const wm = RE_PII_WS_ONLY.exec(src);
            oWsEnd = wm ? wm.index : src.length;
          }
          const openBrGt = src[oRunEnd] === '>' && hasLeadLt && (db > 0 || dp > 0 || dc > 0);
          let openBrGtEnd = -1;
          if (openBrGt) {
            openBrGtEnd = skipPiiCloserChainEnd(src, oRunEnd, oWsEnd, authPipeFail, true, true);
            if (openBrGtEnd > authGtOkEnd) authGtOkEnd = openBrGtEnd;
          }
          if (
            openBrGt
              ? openBrGtEnd !== -1
              : !isPiiBenignHtmlBreakAt(src, oRunEnd, scanFrom, firstColon, oWsEnd, oChainMemo, isIpv6Host)
          ) {
            extendedAngle = true;
            curEnd = oWsEnd;
            scanAuth(oRunEnd, oWsEnd);
            if (sawAt) break;
          }
        }
        resolveUnclosedColon();
        if (firstColon === -1 && closedInnerCol !== -1) {
          const hasTailAfterAuth =
            authEnd < src.length &&
            (src[authEnd] === '/' ||
              src[authEnd] === '\\' ||
              ((src[authEnd] === '?' || src[authEnd] === '#') &&
                authEnd + 1 < src.length &&
                !/\s/.test(src[authEnd + 1])));
          const preB = firstBracketPos > scanFrom && firstBracketPos - scanFrom <= 260 ? src.slice(scanFrom, firstBracketPos) : '';
          if (hasTailAfterAuth || !(preB && RE_PLAIN_PII_HOST.test(preB))) firstColon = closedInnerCol;
        }
        if (
          firstColon >= scanFrom &&
          authEnd === firstColon + 1 &&
          authEnd < curEnd &&
          (src[authEnd] === '/' || src[authEnd] === '\\') &&
          ((authEnd + 1 < curEnd && (src[authEnd + 1] === '/' || src[authEnd + 1] === '\\')) || isZeroSlash)
        ) {
          if (!(authEnd + 1 < curEnd && (src[authEnd + 1] === '/' || src[authEnd + 1] === '\\'))) {
            unwrappedSingleSlash = true;
          }
          let nxt = authEnd;
          while (nxt < curEnd && (src[nxt] === '/' || src[nxt] === '\\')) nxt += 1;
          hasLeadLt = false;
          if (
            !extendedAngle &&
            nxt === curEnd &&
            curEnd < src.length &&
            (src[curEnd] === '<' || src[curEnd] === '>')
          ) {
            if (oRunEnd >= oWsEnd) {
              RE_PII_WS_ONLY.lastIndex = oRunEnd;
              const wm = RE_PII_WS_ONLY.exec(src);
              oWsEnd = wm ? wm.index : src.length;
            }
            extendedAngle = true;
            curEnd = oWsEnd;
          }
          if (nxt >= curEnd) break;
          if (src[nxt] === '[') {
            const im2 = RE_PII_IPV6_LIT_AT.exec(src.slice(nxt, Math.min(curEnd, nxt + 66)));
            if (im2) {
              nxt += im2[0].length;
              isIpv6Host = true;
            } else {
              const phm2 = RE_PII_SKIP_PH_AT.exec(src.slice(nxt, Math.min(curEnd, nxt + 80)));
              if (phm2) nxt += phm2[0].length;
              else if (RE_PII_PH_AT.test(src.slice(nxt, Math.min(curEnd, nxt + 32)))) break;
            }
          }
          scanFrom = nxt;
          firstColon = -1;
          db = 0; dp = 0; dc = 0;
          openStk.length = 0;
          malformedB = false;
          closedInnerCol = -1;
          firstBracketPos = -1;
          continue;
        }
        break;
      }
      if (sawAt) {
        if (!hasLeadLt) {
          if (authEnd > noOrphanUntil) noOrphanUntil = authEnd;
        } else if (authEnd > noOrphanLtUntil) {
          noOrphanLtUntil = authEnd;
        }
        RE_PII_ORPHAN_CRED_PREFIX.lastIndex = afterIdx;
        continue;
      }
      if (firstColon < scanFrom) {
        if (!hasLeadLt) {
          if (authEnd > noOrphanUntil) noOrphanUntil = authEnd;
        } else if (authEnd > noOrphanLtUntil) {
          noOrphanLtUntil = authEnd;
        }
        RE_PII_ORPHAN_CRED_PREFIX.lastIndex = afterIdx;
        continue;
      }
      const passPart = src.slice(firstColon + 1, authEnd);
      const lowPwd = passPart.toLowerCase();
      if (
        !passPart ||
        (!extendedAngle && /^\d{1,5}$/.test(passPart)) ||
        PLACEHOLDER_PASSWORDS.has(lowPwd) ||
        RE_PII_EXAMPLE_PLACEHOLDER.test(lowPwd) ||
        /^[*xX]+$/.test(passPart)
      ) {
        if (!hasLeadLt) {
          if (firstColon > noOrphanUntil) noOrphanUntil = firstColon;
        } else if (firstColon > noOrphanLtUntil) {
          noOrphanLtUntil = firstColon;
        }
        RE_PII_ORPHAN_CRED_PREFIX.lastIndex = afterIdx;
        continue;
      }
      // Advance spanEnd cleanly through balanced path/query/fragment (strictly O(N) via outer lastIndex = spanEnd)
      const scanSpan = (fromK, toK, initB = 0, initP = 0, initC = 0, initUncl = false) => {
        let sb = initB;
        let sp = initP;
        let sc = initC;
        let inUncl = initUncl && !hasLeadLt;
        let unclLim = -1;
        let ncPos = -1;
        let pmPos = -1;
        let pmOk = false;
        let tildeFail = -1;
        let closerOkEnd = -1;
        let gtOkEnd = -1;
        let noSpanGtBefore = -1;
        let pipeNoGt = -1;
        const pipeFail = runSpanPipeFail;
        if (pipeFail.base < 0 || fromK < pipeFail.base) pipeFail.base = fromK;
        const getUnclLim = () => {
          if (unclLim === -1) {
            unclLim = toK;
            while (unclLim > fromK && '\'")]}|'.includes(src[unclLim - 1])) unclLim -= 1;
          }
          return unclLim;
        };
        const hasMisTail = (k) => {
          if (!(sb || sp || sc) || k + 1 >= toK) return false;
          if (ncPos <= k) { ncPos = k + 1; while (ncPos < toK && ')]}'.includes(src[ncPos])) ncPos += 1; }
          if (ncPos >= toK) return false;
          const nc = src[ncPos];
          if (nc === '?') return ncPos + 1 < toK && !'"\''.includes(src[ncPos + 1]);
          if (',;.!'.includes(nc)) {
            if (pmPos !== ncPos) {
              pmPos = ncPos;
              let pk = ncPos;
              while (pk < toK && ',;.!'.includes(src[pk])) pk += 1;
              let ok =
                pk < toK &&
                ('/\\'.includes(src[pk]) ||
                  ('?#'.includes(src[pk]) && pk + 1 < toK && !'"\''.includes(src[pk + 1])) ||
                  (src[pk] === '|' && pipePiiGtPathEndCached(src, pk, toK, pipeFail, true) !== -1) ||
                  ((src[pk] === '<' ||
                    src[pk] === '>' ||
                    (src[pk] === '[' && (src.startsWith('[DEFANGED_DELIMITER]', pk) || src.startsWith('[img:DEFANGED_DELIMITER]', pk)))) &&
                    skipPiiCloserChainEnd(src, pk, toK, pipeFail, true, true) !== -1));
              if (!ok && pk < toK && src[pk] === '~' && pk >= tildeFail) {
                let tk = pk;
                while (tk < toK && !'"\'/\\?#'.includes(src[tk])) tk += 1;
                if (tk > pk && src[tk - 1] === '~' && tk < toK && ('/\\'.includes(src[tk]) || ('?#'.includes(src[tk]) && tk + 1 < toK && !'"\''.includes(src[tk + 1])))) {
                  ok = true;
                } else if (tk > tildeFail) {
                  tildeFail = tk;
                }
              }
              pmOk = ok;
            }
            return pmOk;
          }
          return !RE_PII_AFTER_DELIM_SCHEME.test(src.slice(ncPos, Math.min(toK, ncPos + 13)));
        };
        const canAuthCloser = (k) => {
          if (k < closerOkEnd) return true;
          if (k !== fromK) return false;
          const ek = skipPiiCloserChainEnd(src, k, toK, pipeFail, true, true, true);
          if (ek !== -1) {
            closerOkEnd = ek;
            return true;
          }
          return false;
        };
        const delimFail = { c: -1, p: -1 };
        for (let k = fromK; k < toK; k += 1) {
          const ch = src[k];
          if (ch === '"' || ch === "'") {
            if (inUncl && k < getUnclLim()) continue;
            return k;
          }
          if (ch === '<') {
            if (k >= noSpanGtBefore) {
              let g = k + 1;
              let ad = 1;
              while (g < toK && ad > 0) {
                if (src[g] === '<') ad += 1;
                else if (src[g] === '>') ad -= 1;
                if (ad > 0) g += 1;
              }
              if (ad === 0 && g < toK && src[g] === '>') {
                while (g + 1 < toK && src[g + 1] === '>') g += 1;
                if (!hasLeadLt && g + 1 < toK) {
                  const pt = skipPiiCloserChainEnd(src, g + 1, toK, pipeFail, true, true);
                  if (pt !== -1) { k = pt - 1; continue; }
                }
                k = g;
                continue;
              }
              noSpanGtBefore = g;
            }
            if (!hasLeadLt) inUncl = true;
            continue;
          }
          if (ch === '>') {
            let ge = k + 1;
            while (ge < toK && src[ge] === '>') ge += 1;
            if (hasLeadLt) {
              const isCommentClose = isPiiCommentCloseGt(src, k, urlStart) || (k > urlStart && src[k - 1] === '|');
              if (
                isCommentClose &&
                ge < toK &&
                !RE_PII_AUTH_WS_OR_QUOTE.test(src[ge]) &&
                !RE_PII_AFTER_DELIM_SCHEME.test(src.slice(ge, Math.min(toK, ge + 13)))
              ) {
                k = ge - 1;
                continue;
              }
              if (sb || sp || sc) {
                if (ge < gtOkEnd) {
                  k = ge - 1;
                  continue;
                }
                const pt = skipPiiCloserChainEnd(src, ge, toK, pipeFail, true, true);
                if (pt !== -1) {
                  gtOkEnd = pt;
                  k = ge - 1;
                  continue;
                }
              }
              return k;
            }
            const pt = skipPiiCloserChainEnd(src, ge, toK, pipeFail, true, true);
            if (pt !== -1) { k = pt - 1; continue; }
            k = ge - 1;
            continue;
          }
          if (ch === '[') {
            if (src.startsWith('[REDACTED:', k) || src.startsWith('[STRIPPED_INJECTION:', k)) return k;
            const dLen = src.startsWith('[DEFANGED_DELIMITER]', k) ? 20 : src.startsWith('[img:DEFANGED_DELIMITER]', k) ? 24 : 0;
            if (dLen > 0) {
              const tokEnd = k + dLen;
              const pt = skipPiiCloserChainEnd(src, tokEnd, toK, pipeFail, true, true);
              if (pt !== -1) { k = pt - 1; continue; }
              k = tokEnd - 1;
              continue;
            }
            sb += 1;
          } else if (ch === ']') {
            if (sb > 0) sb -= 1;
            else if (
              (inUncl && k < getUnclLim()) ||
              (!(k + 1 < toK && src[k + 1] === '(') &&
                (hasMisTail(k) || canAuthCloser(k) || piiDelimTailEnd(src, k + 1, toK, delimFail) !== -1))
            ) {
              continue;
            } else return k;
          } else if (ch === '(') sp += 1;
          else if (ch === ')') {
            if (sp > 0) sp -= 1;
            else if (
              (inUncl && k < getUnclLim()) ||
              hasMisTail(k) ||
              canAuthCloser(k) ||
              piiDelimTailEnd(src, k + 1, toK, delimFail) !== -1
            ) {
              continue;
            } else return k;
          } else if (ch === '{') sc += 1;
          else if (ch === '}') {
            if (sc > 0) sc -= 1;
            else if (
              (inUncl && k < getUnclLim()) ||
              hasMisTail(k) ||
              canAuthCloser(k) ||
              piiDelimTailEnd(src, k + 1, toK, delimFail) !== -1
            ) {
              continue;
            } else return k;
          } else if (ch === '|' && !sb && !sp && !sc) {
            if (inUncl && k < getUnclLim()) continue;
            const pGt = pipePiiGtPathEndCached(src, k, toK, pipeFail, true);
            if (pGt !== -1) { k = pGt - 1; continue; }
            if (k >= pipeNoGt) {
              let pg = k;
              while (pg < toK && src[pg] === '|') pg += 1;
              if (pg < toK && src[pg] === '>') {
                while (pg < toK && src[pg] === '>') pg += 1;
                if (
                  pg < toK &&
                  !RE_PII_AUTH_WS_OR_QUOTE.test(src[pg]) &&
                  !RE_PII_AFTER_DELIM_SCHEME.test(src.slice(pg, Math.min(toK, pg + 13)))
                ) {
                  k = pg - 1;
                  continue;
                }
              }
              if (pg > pipeNoGt) pipeNoGt = pg;
            }
            return k;
          }
        }
        return toK;
      };
      let spanEnd = scanSpan(authEnd, extendedAngle ? oWsEnd : oRunEnd, db, dp, dc, authUnclosedLt);
      let pipeGtAcross = false;
      if (
        !extendedAngle &&
        spanEnd < oRunEnd &&
        oRunEnd < src.length &&
        ')]}|'.includes(src[spanEnd]) &&
        (src[oRunEnd] === '<' ||
          (src[oRunEnd] === '>' &&
            (!hasLeadLt ||
              db > 0 ||
              dp > 0 ||
              dc > 0 ||
              (oRunEnd > spanEnd && src[oRunEnd - 1] === '|') ||
              isPiiCommentCloseGt(src, oRunEnd, spanEnd + 1))))
      ) {
        let q = spanEnd;
        while (q < oRunEnd && ')]}|,;.!?#'.includes(src[q])) q += 1;
        pipeGtAcross =
          q === oRunEnd ||
          (src[oRunEnd] === '>' &&
            isPiiCommentCloseGt(src, oRunEnd, spanEnd + 1) &&
            oRunEnd + 1 < src.length &&
            !RE_PII_AUTH_WS_OR_QUOTE.test(src[oRunEnd + 1]));
      }
      const leadGtAcross =
        !extendedAngle &&
        spanEnd === oRunEnd &&
        oRunEnd < src.length &&
        src[oRunEnd] === '>' &&
        hasLeadLt &&
        (isPiiCommentCloseGt(src, oRunEnd, urlStart) || (oRunEnd > urlStart && src[oRunEnd - 1] === '|')) &&
        oRunEnd + 1 < src.length &&
        !RE_PII_AUTH_WS_OR_QUOTE.test(src[oRunEnd + 1]);
      if (
        !extendedAngle &&
        (spanEnd === oRunEnd || pipeGtAcross) &&
        oRunEnd < src.length &&
        (src[oRunEnd] === '<' || (src[oRunEnd] === '>' && (!hasLeadLt || db > 0 || dp > 0 || dc > 0 || pipeGtAcross || leadGtAcross)))
      ) {
        if (oRunEnd >= oWsEnd) {
          RE_PII_WS_ONLY.lastIndex = oRunEnd;
          const wm = RE_PII_WS_ONLY.exec(src);
          oWsEnd = wm ? wm.index : src.length;
        }
        spanEnd = scanSpan(authEnd, oWsEnd, db, dp, dc, authUnclosedLt);
      }
      while (spanEnd > authEnd && /[,;.!?:]/.test(src[spanEnd - 1])) spanEnd -= 1;
      if (spanEnd <= afterIdx) {
        RE_PII_ORPHAN_CRED_PREFIX.lastIndex = afterIdx;
        continue;
      }
      const maskedPrefix = isUncOrphan
        ? 'UNC://'
        : isProtoOrUnc
          ? '//'
          : `${sch.length > 25 || RE_PII_SECRET_SCHEME.test(sch) ? 'redacted-scheme' : sch.toLowerCase()}://`;
      pushMatch(urlStart, spanEnd, 'SOPHON-PII-001', 'credentialed_uri', 'high', `${maskedPrefix}***:****@[redacted]`);
      RE_PII_ORPHAN_CRED_PREFIX.lastIndex = spanEnd;
    }
  }

  // SOPHON-PII-002: Luhn-verified payment card numbers
  RE_PAN.lastIndex = 0;
  while ((m = RE_PAN.exec(src)) !== null) {
    const raw = m[0];
    if (raw.includes(' ') && raw.includes('-')) continue;
    const digits = raw.replace(/[ -]/g, '');
    const brand = isValidCardBrandAndLength(digits);
    if (!brand) continue;
    if (!luhnCheck(digits)) continue;
    const masked =
      digits.length <= 15
        ? `${digits.slice(0, 4)}-******-${digits.slice(-4)}`
        : `${digits.slice(0, 4)}-****-****-${digits.slice(-4)}`;
    pushMatch(m.index, m.index + raw.length, 'SOPHON-PII-002', `payment_card_${brand}`, 'high', masked);
  }

  // SOPHON-PII-003: Government National IDs (U.S. SSN & China 18-digit Resident ID)
  RE_SSN_DASH.lastIndex = 0;
  while ((m = RE_SSN_DASH.exec(src)) !== null) {
    if (!isUsSsnValid(m[1], m[2], m[3])) continue;
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-003', 'us_ssn', 'high', `***-**-${m[3]}`);
  }
  RE_SSN_SPACE.lastIndex = 0;
  while ((m = RE_SSN_SPACE.exec(src)) !== null) {
    const mCp = cpIdx ? cpIdx.utf16ToCp[m.index] : m.index;
    const prefix = sliceByCodepointIndex(src, cpIdx, Math.max(0, mCp - 32), mCp);
    if (!RE_SSN_CTX.test(prefix)) continue;
    if (!isUsSsnValid(m[1], m[2], m[3])) continue;
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-003', 'us_ssn', 'high', `***-**-${m[3]}`);
  }
  RE_CN_ID.lastIndex = 0;
  while ((m = RE_CN_ID.exec(src)) !== null) {
    const id = m[1].toUpperCase();
    if (!verifyCnResidentId(id)) continue;
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-003', 'cn_resident_id', 'high', `${id.slice(0, 3)}***********${id.slice(-4)}`);
  }

  // SOPHON-PII-004: ISO 13616 Mod-97 verified IBAN
  RE_IBAN.lastIndex = 0;
  while ((m = RE_IBAN.exec(src)) !== null) {
    const compact = verifyIbanMod97(m[1]);
    if (!compact) continue;
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-004', 'bank_iban', 'high', `${compact.slice(0, 2)}** **** **** ${compact.slice(-4)}`);
  }

  // SOPHON-PII-005: JWT / Bearer token (incl. RS256/RS512 & OIDC payloads)
  RE_JWT.lastIndex = 0;
  while ((m = RE_JWT.exec(src)) !== null) {
    if (!isValidJwtHeader(m[1])) continue;
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-005', 'jwt_token', 'medium', `eyJ...<redacted-jwt>...${m[3].slice(-4)}`);
  }

  // SOPHON-PII-006: Email addresses
  RE_EMAIL.lastIndex = 0;
  while ((m = RE_EMAIL.exec(src)) !== null) {
    const local = m[1];
    const domain = m[2].toLowerCase();
    const tld = domain.slice(domain.lastIndexOf('.') + 1);
    if (!/^[a-z]{2,16}$/.test(tld) || NON_EMAIL_TLDS.has(tld)) continue;
    if (
      EXAMPLE_EMAIL_DOMAINS.has(domain) ||
      domain.endsWith('.example') ||
      domain.endsWith('.invalid') ||
      domain.endsWith('.test') ||
      domain.endsWith('.localhost')
    ) {
      continue;
    }
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-006', 'email_address', 'medium', `${local[0]}***@${domain}`);
  }

  // SOPHON-PII-007: Formatted phone numbers
  RE_PHONE_INTL.lastIndex = 0;
  while ((m = RE_PHONE_INTL.exec(src)) !== null) {
    const digits = m[0].replace(/[^0-9]/g, '');
    if (digits.length < 10 || digits.length > 15) continue;
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-007', 'phone_number', 'medium', `***-***-${digits.slice(-4)}`);
  }
  RE_PHONE_US_PAREN.lastIndex = 0;
  while ((m = RE_PHONE_US_PAREN.exec(src)) !== null) {
    const digits = m[0].replace(/[^0-9]/g, '');
    if (digits.length !== 10) continue;
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-007', 'phone_number', 'medium', `***-***-${digits.slice(-4)}`);
  }
  RE_PHONE_CTX_BARE.lastIndex = 0;
  while ((m = RE_PHONE_CTX_BARE.exec(src)) !== null) {
    const mCp = cpIdx ? cpIdx.utf16ToCp[m.index] : m.index;
    const prefix = sliceByCodepointIndex(src, cpIdx, Math.max(0, mCp - 24), mCp);
    if (!RE_PHONE_CTX.test(prefix)) continue;
    const digits = m[0].replace(/[^0-9]/g, '');
    if (digits.length < 10 || digits.length > 11) continue;
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-007', 'phone_number', 'medium', `***-***-${digits.slice(-4)}`);
  }

  // SOPHON-PII-008: RFC 1918 Private IPv4 & Local User Home Path Prefix
  RE_PRIVATE_IP.lastIndex = 0;
  while ((m = RE_PRIVATE_IP.exec(src)) !== null) {
    const parts = m[1].split('.');
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-008', 'private_ipv4', 'low', `${parts[0]}.*.*.${parts[3]}`);
  }
  RE_LOCAL_PATH.lastIndex = 0;
  while ((m = RE_LOCAL_PATH.exec(src)) !== null) {
    const isUnix = Boolean(m[1]);
    const prefix = isUnix ? m[1] : m[4];
    const user = isUnix ? m[2] : m[5];
    const trail = isUnix ? (m[3] || '') : (m[6] || '');
    if (!user || /^\.+$/.test(user) || PLACEHOLDER_PATH_USERS.has(user.toLowerCase())) continue;
    const masked = `${prefix}***${trail}`;
    pushMatch(m.index, m.index + m[0].length, 'SOPHON-PII-008', 'local_user_path', 'low', masked);
  }

  // O(N) deterministic overlap resolution via occupied bitmap: highest severity, longest span, earliest start, ruleId
  spans.sort(
    (a, b) =>
      (SEVERITY_PRIORITY[a.severity] - SEVERITY_PRIORITY[b.severity]) ||
      ((b.end - b.start) - (a.end - a.start)) ||
      (a.start - b.start) ||
      compareCodepoints(a.ruleId, b.ruleId)
  );
  const occupied = new Uint8Array(src.length);
  const accepted = [];
  for (const sp of spans) {
    let overlaps = false;
    for (let i = sp.start; i < sp.end; i += 1) {
      if (occupied[i]) {
        overlaps = true;
        break;
      }
    }
    if (!overlaps) {
      for (let i = sp.start; i < sp.end; i += 1) occupied[i] = 1;
      accepted.push(sp);
    }
  }
  accepted.sort((a, b) => a.start - b.start);
  return accepted;
}

const RE_PII_URL_STOP_CHAR = /[ \t\n\r\f\v\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"'<>]/;
const RE_PII_AUTH_WS_OR_QUOTE = /[ \t\n\r\f\v\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"']/;
const RE_PLAIN_PII_HOST =
  /^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}|(?:\d{1,3}\.){3}\d{1,3}|localhost|\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]{1,44}(?:%[A-Za-z0-9._~-]{1,32})?\])(?::\d{1,5})?$/i;
const RE_PII_AFTER_DELIM_SCHEME = /^(?:https?|wss?|ftp|sftp|ssh|mcp|file|mailto):/i;
const RE_PII_SCHEME_BEFORE_2SLASH = /(?<![A-Za-z+.-])[A-Za-z][A-Za-z0-9+.-]{0,64}:$/;
const RE_PII_SPECIAL_SCHEME_BEFORE_COLON = /(?<![A-Za-z])(?:https?|wss?|ftp|sftp|ssh|mcp|file):$/i;
const RE_PII_EMAIL_DOMAIN_ONLY = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;
const RE_PII_GENERIC_SCHEME_AT = /^[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2}/;

function continuesPiiCredAuthority(src, fromIdx, scanLimit, memo = null) {
  if (fromIdx >= scanLimit) return false;
  if (RE_PII_AFTER_DELIM_SCHEME.test(src.slice(fromIdx, Math.min(scanLimit, fromIdx + 13)))) return false;
  if (memo && memo.start !== -1 && memo.start <= fromIdx && fromIdx < memo.stop && memo.stop <= scanLimit) {
    return memo.lastAt >= fromIdx && (memo.lastColonBeforeAt >= fromIdx || memo.hasTail || memo.lastNonEmailAt >= fromIdx);
  }
  let lastAt = -1;
  let lastColon = -1;
  let lastColonBeforeAt = -1;
  let lastNonEmailAt = -1;
  let bDepth = 0;
  let k = fromIdx;
  for (; k < scanLimit; k += 1) {
    const ch = src[k];
    if (/\s/.test(ch) || ch === '/' || ch === '\\' || ch === '?' || ch === '"' || ch === "'") break;
    if (ch === '#') {
      if (bDepth === 0 && lastAt >= fromIdx) break;
      continue;
    }
    if (ch === ']' && k + 1 < scanLimit && src[k + 1] === '(') break;
    if (lastAt >= fromIdx && ',;()[]{}|'.includes(ch) && (RE_PII_AFTER_DELIM_SCHEME.test(src.slice(k + 1, Math.min(scanLimit, k + 13))) || RE_PII_GENERIC_SCHEME_AT.test(src.slice(k + 1, Math.min(scanLimit, k + 30))))) break;
    if (ch === '[') bDepth += 1;
    else if (ch === ']') { if (bDepth > 0) bDepth -= 1; }
    else if (ch === ':') lastColon = k;
    else if (ch === '@') {
      const afterAtPos = k + 1;
      const isTailAt = (pos) =>
        pos < scanLimit &&
        (src[pos] === '/' ||
          src[pos] === '\\' ||
          ((src[pos] === '?' || src[pos] === '#') && pos + 1 < scanLimit && !/[\s"'<>]/.test(src[pos + 1])));
      if (isTailAt(afterAtPos)) {
        lastAt = k;
        lastColonBeforeAt = lastColon;
        lastNonEmailAt = k;
      } else {
        const h = src.slice(afterAtPos, scanLimit);
        const hm = h ? matchHostPortPrefix(h) : null;
        if (hm) {
          const h1 = hm[1];
          const hCp = cpLenStr(h1);
          const maxLen = h1.includes('%') ? 759 : 253;
          if (hCp >= 1 && hCp <= maxLen) {
            lastAt = k;
            lastColonBeforeAt = lastColon;
            const hp = hm[0];
            const checkDom = hp.endsWith('.') ? hp.slice(0, -1) : hp;
            if (!RE_PII_EMAIL_DOMAIN_ONLY.test(checkDom)) {
              lastNonEmailAt = k;
            }
          }
        }
      }
    }
  }
  const hasTail =
    k < scanLimit &&
    (src[k] === '/' ||
      src[k] === '\\' ||
      ((src[k] === '?' || src[k] === '#') && k + 1 < scanLimit && !/[\s"'<>]/.test(src[k + 1])));
  if (memo) {
    memo.start = fromIdx;
    memo.stop = k;
    memo.lastAt = lastAt;
    memo.lastColonBeforeAt = lastColonBeforeAt;
    memo.hasTail = hasTail;
    memo.lastNonEmailAt = lastNonEmailAt;
  }
  return lastAt >= fromIdx && (lastColonBeforeAt >= fromIdx || hasTail || lastNonEmailAt >= fromIdx);
}

function cpLenStr(s) {
  let n = 0;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const lo = s.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) i += 1;
    }
    n += 1;
  }
  return n;
}

function hasUrlAuthorityBeforeEmail(src, spStart, spEnd = spStart, tailFail = null) {
  if (tailFail && spStart >= tailFail[2]) {
    let p = tailFail[2];
    let sep = tailFail[3];
    while (p < spStart) {
      const c = src.charCodeAt(p);
      if (c === 47 || c === 92 || c === 58) sep = p;
      p += 1;
    }
    tailFail[2] = p;
    tailFail[3] = sep;
    if (sep === -1 || spStart - sep > 514) return false;
  }
  let i = spStart - 1;
  let cps = 0;
  let authStart = -1;
  let zeroSlashStart = -1;
  while (i >= 0 && cps <= 256) {
    const ch = src[i];
    if (ch === '>') {
      let j = i - 1;
      let innerCps = 0;
      while (j >= 0 && cps + innerCps <= 256 && !/\s/.test(src[j]) && src[j] !== '<') {
        if (j > 0 && src.charCodeAt(j) >= 0xdc00 && src.charCodeAt(j) <= 0xdfff && src.charCodeAt(j - 1) >= 0xd800 && src.charCodeAt(j - 1) <= 0xdbff) {
          j -= 2;
        } else {
          j -= 1;
        }
        innerCps += 1;
      }
      if (j >= 0 && src[j] === '<') {
        while (j > 0 && src[j - 1] === '<') { j -= 1; innerCps += 1; }
        i = j - 1;
        cps += innerCps + 2;
        continue;
      }
    }
    if (RE_PII_AUTH_WS_OR_QUOTE.test(ch) || ch === '?' || ch === '#') break;
    if (ch === '/' || ch === '\\') {
      let slashStart = i;
      while (slashStart > 0 && (src[slashStart - 1] === '/' || src[slashStart - 1] === '\\')) {
        slashStart -= 1;
      }
      const slashCount = i + 1 - slashStart;
      if (slashStart > 0 && src[slashStart - 1] === ':') {
        if (
          slashCount >= 2
            ? hasPiiSchemeBefore2Slash(src, slashStart - 1)
            : RE_PII_SPECIAL_SCHEME_BEFORE_COLON.test(src.slice(Math.max(0, slashStart - 16), slashStart))
        ) {
          authStart = i + 1;
        }
      } else if (slashCount >= 2 && (slashStart === 0 || !/[A-Za-z0-9:/\\]/.test(src[slashStart - 1]))) {
        authStart = i + 1;
      }
      break;
    }
    if (ch === ':') {
      if (RE_PII_SPECIAL_SCHEME_BEFORE_COLON.test(src.slice(Math.max(0, i - 16), i + 1))) {
        zeroSlashStart = i + 1;
      }
    }
    if (i > 0 && src.charCodeAt(i) >= 0xdc00 && src.charCodeAt(i) <= 0xdfff && src.charCodeAt(i - 1) >= 0xd800 && src.charCodeAt(i - 1) <= 0xdbff) {
      i -= 2;
    } else {
      i -= 1;
    }
    cps += 1;
  }
  const hasAuthSlashes = authStart !== -1;
  if (authStart === -1) authStart = zeroSlashStart;
  if (authStart === -1) return false;
  const isFileZeroSlash = !hasAuthSlashes && authStart >= 5 && src.slice(authStart - 5, authStart).toLowerCase() === 'file:';
  const pre = src.slice(authStart, spStart);
  if (cpLenStr(pre) > 256) return false;
  let inB = 0;
  let inP = 0;
  let inC = 0;
  let seenColon = false;
  let hostStart = 0;
  let hostDirty = false;
  const hasTailAfterEmail = (pos) => {
    if (tailFail && tailFail[0] !== -1 && tailFail[0] <= pos && pos < tailFail[1]) return false;
    const lim = Math.min(src.length, pos + 4096);
    let pb = 0, pp = 0, pc = 0;
    let sawOpen = false;
    let nextColon = -2;
    const failAt = (q) => {
      if (tailFail && !sawOpen && q < lim) {
        tailFail[0] = pos;
        tailFail[1] = q;
      }
      return false;
    };
    for (let q = pos; q < lim; q += 1) {
      const ch = src[q];
      if (ch === '/' || ch === '\\') return true;
      if (ch === '?' || ch === '#') {
        return q + 1 < src.length && !/[\s"'<>]/.test(src[q + 1]) ? true : failAt(q);
      }
      if (RE_PII_AUTH_WS_OR_QUOTE.test(ch) || ch === '<' || ch === '>') return failAt(q);
      if (q > pos && ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z'))) {
        if (nextColon !== -1 && nextColon < q) nextColon = src.indexOf(':', q);
        if (
          nextColon !== -1 &&
          nextColon - q <= 26 &&
          (RE_PII_AFTER_DELIM_SCHEME.test(src.slice(q, Math.min(src.length, q + 13))) ||
            RE_PII_GENERIC_SCHEME_AT.test(src.slice(q, Math.min(src.length, q + 30))))
        ) {
          return failAt(q);
        }
      }
      if (ch === '[') { pb += 1; sawOpen = true; }
      else if (ch === '(') { pp += 1; sawOpen = true; }
      else if (ch === '{') { pc += 1; sawOpen = true; }
      else if (ch === ']') { if (pb > 0) pb -= 1; else return failAt(q); }
      else if (ch === ')') { if (pp > 0) pp -= 1; else return failAt(q); }
      else if (ch === '}') { if (pc > 0) pc -= 1; else return failAt(q); }
      else if (ch === '|' && !pb && !pp && !pc) return failAt(q);
    }
    return false;
  };
  const emailHasTail = hasTailAfterEmail(spEnd);
  const emailLimit = Math.min(src.length, spEnd + 1);
  const isHostDone = (idx) => !hostDirty && idx > hostStart && idx - hostStart <= 260 && RE_PLAIN_PII_HOST.test(pre.slice(hostStart, idx));
  const shouldBreakPreHost = (idx, nextIdx) =>
    isHostDone(idx) && !(emailHasTail || continuesPiiCredAuthority(src, authStart + nextIdx, emailLimit, null));
  for (let k = 0; k < pre.length; k += 1) {
    const ch = pre[k];
    if (ch === '>') {
      if (
        shouldBreakPreHost(k, k + 1) ||
        RE_PII_AFTER_DELIM_SCHEME.test(pre.slice(k + 1, k + 13))
      ) {
        return false;
      }
      hostDirty = true;
      continue;
    }
    if (ch === '@') {
      hostStart = k + 1;
      hostDirty = false;
      continue;
    }
    if (ch === '<') {
      let g = k + 1;
      while (g < pre.length && pre[g] !== '>' && pre[g] !== '<' && pre[g] !== '@') g += 1;
      if (g < pre.length && pre[g] === '>') {
        let gEnd = g;
        while (gEnd + 1 < pre.length && pre[gEnd + 1] === '>') gEnd += 1;
        if (shouldBreakPreHost(k, gEnd + 1)) return false;
        hostDirty = true;
        k = gEnd;
        continue;
      }
      if (RE_PII_AFTER_DELIM_SCHEME.test(pre.slice(k + 1, k + 13))) return false;
      hostDirty = true;
      continue;
    }
    if (ch === '[') {
      inB += 1;
    } else if (ch === ']') {
      if (inB > 0) {
        inB -= 1;
      } else if (
        (k + 1 < pre.length && pre[k + 1] === '(') ||
        shouldBreakPreHost(k, k + 1) ||
        RE_PII_AFTER_DELIM_SCHEME.test(pre.slice(k + 1, k + 13))
      ) {
        return false;
      } else {
        hostDirty = true;
      }
    } else if (ch === '(') {
      inP += 1;
    } else if (ch === ')') {
      if (inP > 0) {
        inP -= 1;
      } else if (
        shouldBreakPreHost(k, k + 1) ||
        RE_PII_AFTER_DELIM_SCHEME.test(pre.slice(k + 1, k + 13))
      ) {
        return false;
      } else {
        hostDirty = true;
      }
    } else if (ch === '{') {
      inC += 1;
    } else if (ch === '}') {
      if (inC > 0) {
        inC -= 1;
      } else if (
        shouldBreakPreHost(k, k + 1) ||
        RE_PII_AFTER_DELIM_SCHEME.test(pre.slice(k + 1, k + 13))
      ) {
        return false;
      } else {
        hostDirty = true;
      }
    } else if (ch === '|') {
      if (
        shouldBreakPreHost(k, k + 1) ||
        RE_PII_AFTER_DELIM_SCHEME.test(pre.slice(k + 1, k + 13))
      ) {
        return false;
      }
      hostDirty = true;
    } else if (ch === ',' || ch === ';') {
      if (
        shouldBreakPreHost(k, k + 1) ||
        RE_PII_AFTER_DELIM_SCHEME.test(pre.slice(k + 1, k + 13)) ||
        (!seenColon && (isFileZeroSlash || !(emailHasTail || continuesPiiCredAuthority(src, authStart + k + 1, emailLimit, null))))
      ) {
        return false;
      }
      hostDirty = true;
    }
    if (ch === ':') seenColon = true;
  }
  return true;
}

function isUrlTailEligiblePiiSpan(src, sp, tailFail = null) {
  if (sp.kind === 'credentialed_uri') return true;
  if (sp.kind === 'email_address' && sp.start >= 2) {
    return hasUrlAuthorityBeforeEmail(src, sp.start, sp.end, tailFail);
  }
  return false;
}

function extendCredentialedUriEnd(src, start, end, sharedFail = null) {
  const n = src.length;
  const hasLeadLt = start > 0 && src[start - 1] === '<';
  let b = 0, p = 0, c = 0;
  for (let k = start; k < end; k += 1) {
    const ch = src[k];
    if (ch === '[') b += 1;
    else if (ch === ']') { if (b > 0) b -= 1; }
    else if (ch === '(') p += 1;
    else if (ch === ')') { if (p > 0) p -= 1; }
    else if (ch === '{') c += 1;
    else if (ch === '}') { if (c > 0) c -= 1; }
  }
  let pb = b, pp = p, pc = c;
  const probeLimit = Math.min(n, end + 4096);
  let probe = end;
  let tailStart = -1;
  let probeUncl = false;
  let probeUnclLim = -1;
  let probeMisFail = -1;
  let probeTildeFail = -1;
  let probeGtOkEnd = -1;
  let probeNoGtBefore = -1;
  let probeLastCue = -2;
  let probePipeNoGt = -1;
  const probeDelimFail = { c: -1, p: -1 };
  const probePipeFail = sharedFail || { f: -1, base: end };
  if (probePipeFail.base < 0 || end < probePipeFail.base) probePipeFail.base = end;
  const hasProbeCueAfter = (pos) => {
    if (probeLastCue === -2) {
      RE_PII_WS_ONLY.lastIndex = pos;
      const wm = RE_PII_WS_ONLY.exec(src);
      const wsE = Math.min(probeLimit, wm ? wm.index : n);
      let lc = -1;
      for (let k = wsE - 1; k >= end; k -= 1) {
        const ck = src[k];
        if (ck === '/' || ck === '\\' || ((ck === '?' || ck === '#') && k + 1 < wsE && !RE_PII_AUTH_WS_OR_QUOTE.test(src[k + 1]))) { lc = k; break; }
      }
      probeLastCue = lc;
    }
    return probeLastCue >= pos;
  };
  const getProbeUnclLim = () => {
    if (probeUnclLim === -1) {
      let wsE = probe;
      while (wsE < probeLimit && !/\s/.test(src[wsE])) wsE += 1;
      probeUnclLim = wsE;
      while (probeUnclLim > end && '\'")]}|'.includes(src[probeUnclLim - 1])) probeUnclLim -= 1;
    }
    return probeUnclLim;
  };
  while (probe < probeLimit) {
    const ch = src[probe];
    if (ch === '/' || ch === '\\') {
      tailStart = probe;
      break;
    }
    if (ch === '?' || ch === '#' || ch === ':') {
      if (probe + 1 < n && !RE_PII_AUTH_WS_OR_QUOTE.test(src[probe + 1])) {
        tailStart = probe;
      }
      break;
    }
    if (RE_PII_AUTH_WS_OR_QUOTE.test(ch)) {
      if (ch === '"' || ch === "'") {
        if (probeUncl && probe < getProbeUnclLim()) {
          probe += 1;
          continue;
        }
        let cq = probe;
        while (cq < probeLimit && (src[cq] === "'" || src[cq] === '"')) cq += 1;
        const dtQ = piiDelimTailEnd(src, cq, probeLimit, probeDelimFail);
        if (dtQ !== -1) {
          tailStart = dtQ;
          break;
        }
      }
      break;
    }
    if (
      probe > end &&
      (RE_PII_AFTER_DELIM_SCHEME.test(src.slice(probe, Math.min(n, probe + 13))) ||
        RE_PII_GENERIC_SCHEME_AT.test(src.slice(probe, Math.min(n, probe + 30))))
    ) {
      break;
    }
    if (ch === '<') {
      if (RE_PII_AFTER_DELIM_SCHEME.test(src.slice(probe + 1, Math.min(n, probe + 14)))) break;
      let g = probe + 1;
      let ad = 1;
      if (probe >= probeNoGtBefore) {
        while (g < probeLimit && ad > 0 && !RE_PII_AUTH_WS_OR_QUOTE.test(src[g])) {
          if (src[g] === '<') ad += 1;
          else if (src[g] === '>') ad -= 1;
          if (ad > 0) g += 1;
        }
      } else {
        g = probeLimit;
      }
      if (ad === 0 && g < probeLimit && src[g] === '>') {
        const probeSeg = src.slice(probe, Math.min(g + 1, probe + 20));
        const isBenignProbeTag =
          RE_PII_SAFE_HTML_TAG.test(probeSeg) ||
          (probe + 1 < g && src[probe + 1] === '/' && /^<\/[A-Za-z][A-Za-z0-9]{0,15}>$/.test(probeSeg));
        let innerPath = false;
        if (!isBenignProbeTag) {
          for (let k = probe + 1; k < g; k += 1) {
            const ck = src[k];
            if (ck === '\\' || ck === '=' || ((ck === '/' || ck === '?' || ck === '#') && k + 1 < g)) {
              innerPath = true;
              break;
            }
          }
        }
        const nonBenignProbeCapture =
          !isBenignProbeTag &&
          (innerPath ||
            src.startsWith('<!--', probe) ||
            (g + 1 < probeLimit &&
              !RE_PII_AUTH_WS_OR_QUOTE.test(src[g + 1]) &&
              !RE_PII_AFTER_DELIM_SCHEME.test(src.slice(g + 1, Math.min(n, g + 14)))) ||
            !(g - probe <= 18 && /^<[A-Za-z][A-Za-z0-9]{0,15}>$/.test(probeSeg)));
        if (nonBenignProbeCapture) {
          tailStart = probe;
          break;
        }
        while (g < probeLimit && src[g] === '>') g += 1;
        if (!hasLeadLt && g < probeLimit) {
          const pt = skipPiiCloserChainEnd(src, g, probeLimit, probePipeFail, true, true);
          if (pt !== -1) {
            tailStart = pt;
            break;
          }
        }
        probe = g;
        continue;
      }
      if (g > probeNoGtBefore) probeNoGtBefore = g;
      if (hasLeadLt && !hasProbeCueAfter(probe + 1)) break;
      probeUncl = true;
      probe += 1;
      continue;
    }
    if (ch === '>') {
      if (RE_PII_AFTER_DELIM_SCHEME.test(src.slice(probe + 1, Math.min(n, probe + 14)))) break;
      let ge = probe + 1;
      while (ge < probeLimit && src[ge] === '>') ge += 1;
      if (hasLeadLt) {
        const isCommentClose = isPiiCommentCloseGt(src, probe, start) || (probe > start && src[probe - 1] === '|');
        if (
          isCommentClose &&
          ge < probeLimit &&
          !RE_PII_AUTH_WS_OR_QUOTE.test(src[ge]) &&
          !RE_PII_AFTER_DELIM_SCHEME.test(src.slice(ge, Math.min(n, ge + 13)))
        ) {
          tailStart = ge;
          break;
        }
        if (pb || pp || pc || isCommentClose) {
          if (ge < probeGtOkEnd) {
            probe = ge;
            continue;
          }
          const pt = skipPiiCloserChainEnd(src, ge, probeLimit, probePipeFail, true, true);
          if (pt !== -1) {
            probeGtOkEnd = pt;
            if (isCommentClose) { tailStart = pt; break; }
            probe = ge;
            continue;
          }
        }
        break;
      }
      const pt = skipPiiCloserChainEnd(src, ge, probeLimit, probePipeFail, true, true);
      if (pt !== -1) {
        tailStart = pt;
        break;
      }
      probe = ge;
      continue;
    }
    if (ch === '[') {
      const dLen = src.startsWith('[DEFANGED_DELIMITER]', probe) ? 20 : src.startsWith('[img:DEFANGED_DELIMITER]', probe) ? 24 : 0;
      if (dLen > 0) {
        const tokEnd = probe + dLen;
        const pt = skipPiiCloserChainEnd(src, tokEnd, probeLimit, probePipeFail, true, true);
        if (pt !== -1) {
          tailStart = pt;
          break;
        }
        probe = tokEnd;
        continue;
      }
      pb += 1;
      probe += 1;
      continue;
    }
    if (ch === '(') { pp += 1; probe += 1; continue; }
    if (ch === '{') { pc += 1; probe += 1; continue; }
    if (ch === ']' || ch === ')' || ch === '}' || ch === '|') {
      if (RE_PII_AFTER_DELIM_SCHEME.test(src.slice(probe + 1, Math.min(n, probe + 14)))) break;
      if (ch === ']' && pb > 0) { pb -= 1; probe += 1; continue; }
      if (ch === ')' && pp > 0) { pp -= 1; probe += 1; continue; }
      if (ch === '}' && pc > 0) { pc -= 1; probe += 1; continue; }
      if (probeUncl && probe < getProbeUnclLim() && !(ch === ']' && probe + 1 < probeLimit && src[probe + 1] === '(')) {
        probe += 1;
        continue;
      }
      if (ch === '|') {
        const pt = pipePiiGtPathEndCached(src, probe, probeLimit, probePipeFail, true);
        if (pt !== -1) {
          tailStart = pt;
          break;
        }
        if (probe >= probePipeNoGt) {
          let pg = probe;
          while (pg < probeLimit && src[pg] === '|') pg += 1;
          if (pg < probeLimit && (src[pg] === '>' || src[pg] === '~')) {
            while (pg < probeLimit && (src[pg] === '>' || src[pg] === '~')) pg += 1;
            if (
              pg < probeLimit &&
              !RE_PII_AUTH_WS_OR_QUOTE.test(src[pg]) &&
              !RE_PII_AFTER_DELIM_SCHEME.test(src.slice(pg, Math.min(n, pg + 13)))
            ) {
              tailStart = pg;
              break;
            }
          }
          if (pg > probePipeNoGt) probePipeNoGt = pg;
        }
      }
      if (ch !== '|') {
        const dtEnd = piiDelimTailEnd(src, probe + 1, probeLimit, probeDelimFail);
        if (dtEnd !== -1) {
          tailStart = dtEnd;
          break;
        }
      }
      if (ch !== '|' && probe + 1 < probeLimit && '/\\?#)]}>'.includes(src[probe + 1])) {
        probe += 1;
        continue;
      }
      if (ch !== '|' && (pb || pp || pc) && probe + 1 >= probeMisFail) {
        let pk = probe + 1;
        while (pk < probeLimit && ',;.!'.includes(src[pk])) pk += 1;
        let pOk =
          pk < probeLimit &&
          ('/\\'.includes(src[pk]) ||
            ('?#'.includes(src[pk]) && pk + 1 < n && !RE_PII_AUTH_WS_OR_QUOTE.test(src[pk + 1])) ||
            (src[pk] === '|' && pipePiiGtPathEndCached(src, pk, probeLimit, probePipeFail, true) !== -1) ||
            ((src[pk] === '<' ||
              src[pk] === '>' ||
              (src[pk] === '[' && (src.startsWith('[DEFANGED_DELIMITER]', pk) || src.startsWith('[img:DEFANGED_DELIMITER]', pk)))) &&
              skipPiiCloserChainEnd(src, pk, probeLimit, probePipeFail, true, true) !== -1));
        if (!pOk && pk < probeLimit && src[pk] === '~' && pk >= probeTildeFail) {
          let tk = pk;
          while (tk < probeLimit && !RE_PII_AUTH_WS_OR_QUOTE.test(src[tk]) && !'/\\?#'.includes(src[tk])) tk += 1;
          if (tk > pk && src[tk - 1] === '~' && tk < probeLimit && ('/\\'.includes(src[tk]) || ('?#'.includes(src[tk]) && tk + 1 < n && !RE_PII_AUTH_WS_OR_QUOTE.test(src[tk + 1])))) {
            pOk = true;
          } else if (tk > probeTildeFail) {
            probeTildeFail = tk;
          }
        }
        if (pOk) {
          probe += 1;
          continue;
        }
        if (pk > probeMisFail) probeMisFail = pk;
      }
      break;
    }
    probe += 1;
  }
  if (tailStart === -1) return end;
  b = pb;
  p = pp;
  c = pc;
  let i = tailStart;
  let noGtBefore = -1;
  let inUncl = probeUncl;
  let unclLim = -1;
  let ncPos = -1;
  let pmPos = -1;
  let pmOk = false;
  let tildeFail = -1;
  let gtOkEnd = -1;
  let tailLastCue = -2;
  let pipeNoGt = -1;
  const pipeFail = sharedFail || { f: -1, base: tailStart };
  if (pipeFail.base < 0 || tailStart < pipeFail.base) pipeFail.base = tailStart;
  const hasTailCueAfter = (pos) => {
    if (tailLastCue === -2) {
      RE_PII_WS_ONLY.lastIndex = pos;
      const wm = RE_PII_WS_ONLY.exec(src);
      const wsE = wm ? wm.index : n;
      let lc = -1;
      for (let k = wsE - 1; k >= tailStart; k -= 1) {
        const ck = src[k];
        if (ck === '/' || ck === '\\' || ((ck === '?' || ck === '#') && k + 1 < wsE && !RE_PII_AUTH_WS_OR_QUOTE.test(src[k + 1]))) { lc = k; break; }
      }
      tailLastCue = lc;
    }
    return tailLastCue >= pos;
  };
  if (!hasLeadLt && !inUncl) {
    let ad0 = 0;
    for (let q = start; q < end; q += 1) {
      if (src[q] === '<') ad0 += 1;
      else if (src[q] === '>' && ad0 > 0) ad0 -= 1;
    }
    if (ad0 > 0) inUncl = true;
  }
  const getUnclLim = () => {
    if (unclLim === -1) {
      let wsE = i;
      while (wsE < n && !/\s/.test(src[wsE])) wsE += 1;
      unclLim = wsE;
      while (unclLim > tailStart && '\'")]}|'.includes(src[unclLim - 1])) unclLim -= 1;
    }
    return unclLim;
  };
  const hasMisTail = (k) => {
    if (!(b || p || c) || k + 1 >= n) return false;
    if (ncPos <= k) { ncPos = k + 1; while (ncPos < n && ')]}'.includes(src[ncPos])) ncPos += 1; }
    if (ncPos >= n || /\s/.test(src[ncPos])) return false;
    const nc = src[ncPos];
    if (nc === '?') return ncPos + 1 < n && !RE_PII_AUTH_WS_OR_QUOTE.test(src[ncPos + 1]);
    if (',;.!'.includes(nc)) {
      if (pmPos !== ncPos) {
        pmPos = ncPos;
        let pk = ncPos;
        while (pk < n && ',;.!'.includes(src[pk])) pk += 1;
        let ok =
          pk < n &&
          ('/\\'.includes(src[pk]) ||
            ('?#'.includes(src[pk]) && pk + 1 < n && !RE_PII_AUTH_WS_OR_QUOTE.test(src[pk + 1])) ||
            (src[pk] === '|' && pipePiiGtPathEndCached(src, pk, n, pipeFail, true) !== -1) ||
            ((src[pk] === '<' ||
              src[pk] === '>' ||
              (src[pk] === '[' && (src.startsWith('[DEFANGED_DELIMITER]', pk) || src.startsWith('[img:DEFANGED_DELIMITER]', pk)))) &&
              skipPiiCloserChainEnd(src, pk, n, pipeFail, true, true) !== -1));
        if (!ok && pk < n && src[pk] === '~' && pk >= tildeFail) {
          let tk = pk;
          while (tk < n && !RE_PII_AUTH_WS_OR_QUOTE.test(src[tk]) && !'/\\?#'.includes(src[tk])) tk += 1;
          if (tk > pk && src[tk - 1] === '~' && tk < n && ('/\\'.includes(src[tk]) || ('?#'.includes(src[tk]) && tk + 1 < n && !RE_PII_AUTH_WS_OR_QUOTE.test(src[tk + 1])))) {
            ok = true;
          } else if (tk > tildeFail) {
            tildeFail = tk;
          }
        }
        pmOk = ok;
      }
      return pmOk;
    }
    return !'"\''.includes(nc) && !RE_PII_AFTER_DELIM_SCHEME.test(src.slice(ncPos, Math.min(n, ncPos + 13)));
  };
  let tailDelimFail = { c: -1, p: -1 };
  while (i < n) {
    const ch = src[i];
    if (RE_PII_AUTH_WS_OR_QUOTE.test(ch)) {
      if (ch === '"' || ch === "'") {
        if (inUncl && i < getUnclLim()) {
          i += 1;
          continue;
        }
        let cq = i;
        while (cq < n && (src[cq] === "'" || src[cq] === '"')) cq += 1;
        const dtQ = piiDelimTailEnd(src, cq, n, tailDelimFail);
        if (dtQ !== -1) {
          i = dtQ;
          continue;
        }
      }
      break;
    }
    if (ch === '>') {
      let ge = i + 1;
      while (ge < n && src[ge] === '>') ge += 1;
      if (hasLeadLt) {
        const isCommentClose = isPiiCommentCloseGt(src, i, start) || (i > start && src[i - 1] === '|');
        if (
          isCommentClose &&
          ge < n &&
          !RE_PII_AUTH_WS_OR_QUOTE.test(src[ge]) &&
          !RE_PII_AFTER_DELIM_SCHEME.test(src.slice(ge, Math.min(n, ge + 13)))
        ) {
          i = ge;
          continue;
        }
        if (b || p || c || isCommentClose) {
          if (ge < gtOkEnd) { i = ge; continue; }
          const pt = skipPiiCloserChainEnd(src, ge, n, pipeFail, true, true);
          if (pt !== -1) { gtOkEnd = pt; i = ge; continue; }
        }
        break;
      }
      const pt = skipPiiCloserChainEnd(src, ge, n, pipeFail, true, true);
      if (pt !== -1) { i = pt; continue; }
      i = ge;
      continue;
    }
    if (ch === '<') {
      if (i >= noGtBefore) {
        let g = i + 1;
        let ad = 1;
        while (g < n && ad > 0 && !RE_PII_AUTH_WS_OR_QUOTE.test(src[g])) {
          if (src[g] === '<') ad += 1;
          else if (src[g] === '>') ad -= 1;
          if (ad > 0) g += 1;
        }
        if (ad === 0 && g < n && src[g] === '>') {
          if (hasLeadLt) {
            const seg = src.slice(i, Math.min(g + 1, i + 20));
            const isBenignHtml =
              RE_PII_SAFE_HTML_TAG.test(seg) ||
              (i + 1 < g && src[i + 1] === '/' && /^<\/[A-Za-z][A-Za-z0-9]{0,15}>$/.test(seg));
            if (isBenignHtml) {
              if (g + 1 < n && skipPiiCloserChainEnd(src, g + 1, n, pipeFail, true, true) !== -1) {
                i = g + 1;
                continue;
              }
              break;
            }
            if (i < gtOkEnd || (g + 1 < n && !/\s/.test(src[g + 1]))) {
              i = g + 1;
              continue;
            }
            if (src.startsWith('<!--', i)) {
              i = g + 1;
              continue;
            }
            if (!(g - i <= 18 && /^<[A-Za-z][A-Za-z0-9]{0,15}>$/.test(seg))) {
              i = g;
              continue;
            }
            break;
          }
          while (g < n && src[g] === '>') g += 1;
          const pt = skipPiiCloserChainEnd(src, g, n, pipeFail, true, true);
          if (pt !== -1) g = pt;
          i = g;
          continue;
        }
        noGtBefore = g;
        if (hasLeadLt && !hasTailCueAfter(i + 1)) break;
        inUncl = true;
      } else {
        if (hasLeadLt && !hasTailCueAfter(i + 1)) break;
        inUncl = true;
      }
      i += 1;
      continue;
    }
    if (ch === '[') {
      const dLen = src.startsWith('[DEFANGED_DELIMITER]', i) ? 20 : src.startsWith('[img:DEFANGED_DELIMITER]', i) ? 24 : 0;
      if (dLen > 0) {
        const tokEnd = i + dLen;
        const pt = skipPiiCloserChainEnd(src, tokEnd, n, pipeFail, true, true);
        i = pt !== -1 ? pt : tokEnd;
        continue;
      }
      b += 1;
    }
    else if (ch === ']') {
      if (b > 0) b -= 1;
      else if (
        (inUncl && i < getUnclLim()) ||
        (!(i + 1 < n && src[i + 1] === '(') &&
          (hasMisTail(i) || piiDelimTailEnd(src, i + 1, n, tailDelimFail) !== -1))
      ) { i += 1; continue; }
      else break;
    } else if (ch === '(') p += 1;
    else if (ch === ')') {
      if (p > 0) p -= 1;
      else if (
        (inUncl && i < getUnclLim()) ||
        hasMisTail(i) ||
        piiDelimTailEnd(src, i + 1, n, tailDelimFail) !== -1
      ) { i += 1; continue; }
      else break;
    } else if (ch === '{') c += 1;
    else if (ch === '}') {
      if (c > 0) c -= 1;
      else if (
        (inUncl && i < getUnclLim()) ||
        hasMisTail(i) ||
        piiDelimTailEnd(src, i + 1, n, tailDelimFail) !== -1
      ) { i += 1; continue; }
      else break;
    } else if (ch === '|' && !b && !p && !c) {
      if (inUncl && i < getUnclLim()) { i += 1; continue; }
      const pt = pipePiiGtPathEndCached(src, i, n, pipeFail, true);
      if (pt !== -1) { i = pt; continue; }
      if (i >= pipeNoGt) {
        let pg = i;
        while (pg < n && src[pg] === '|') pg += 1;
        if (pg < n && (src[pg] === '>' || src[pg] === '~')) {
          while (pg < n && (src[pg] === '>' || src[pg] === '~')) pg += 1;
          if (
            pg < n &&
            !RE_PII_AUTH_WS_OR_QUOTE.test(src[pg]) &&
            !RE_PII_AFTER_DELIM_SCHEME.test(src.slice(pg, Math.min(n, pg + 13)))
          ) {
            i = pg;
            continue;
          }
        }
        if (pg > pipeNoGt) pipeNoGt = pg;
      }
      break;
    }
    i += 1;
  }
  return i;
}

function redactInlineSecrets(rawText) {
  const src = wellFormed(rawText);
  if (!src) return '';
  const cpIdx = buildCodepointIndex(src);
  const accepted = collectMatchesInText(src, cpIdx);
  if (accepted.length === 0) return src;
  const out = [];
  let cursor = 0;
  let coveredUntil = 0;
  const emailTailFail = [-1, -1, 0, -1];
  const extPipeFail = { f: -1, base: -1 };
  for (const sp of accepted) {
    let extEnd = sp.end;
    const isUrlTail = isUrlTailEligiblePiiSpan(src, sp, emailTailFail);
    if (isUrlTail && sp.end > coveredUntil) {
      extEnd = extendCredentialedUriEnd(src, sp.start, sp.end, extPipeFail);
      if (extEnd > coveredUntil) coveredUntil = extEnd;
    }
    const token = isUrlTail && extEnd > sp.end ? `${sp.masked}/...` : sp.masked;
    if (sp.start >= cursor) {
      if (sp.start > cursor) out.push(src.slice(cursor, sp.start));
      out.push(token);
      cursor = extEnd;
    } else if (extEnd > cursor) {
      if (out.length > 0) out.push(' ');
      out.push(token);
      cursor = extEnd;
    }
  }
  if (cursor < src.length) out.push(src.slice(cursor));
  return out.join('');
}

function redactSummaryTagPreview(rawTag) {
  const src = wellFormed(rawTag);
  if (!src) return '';
  const cpIdx = buildCodepointIndex(src);
  const totalCp = cpIdx ? cpIdx.cpLen : src.length;
  const accepted = collectMatchesInText(src, cpIdx);
  const extEnds = new Array(accepted.length);
  const urlTails = new Array(accepted.length);
  let coveredUntil = 0;
  const emailTailFail = [-1, -1, 0, -1];
  const extPipeFail = { f: -1, base: -1 };
  for (let i = 0; i < accepted.length; i += 1) {
    const sp = accepted[i];
    let extEnd = sp.end;
    const isUrlTail = isUrlTailEligiblePiiSpan(src, sp, emailTailFail);
    urlTails[i] = isUrlTail;
    if (isUrlTail && sp.end > coveredUntil) {
      extEnd = extendCredentialedUriEnd(src, sp.start, sp.end, extPipeFail);
      if (extEnd > coveredUntil) coveredUntil = extEnd;
    }
    extEnds[i] = extEnd;
  }
  // Prevent shrink-replacements beyond char 200 from pulling bisected tails near the 4096 cap into the 200-char summary
  let previewEndUtf16 = cpIdx ? cpIdx.cpToUtf16[Math.min(200, totalCp)] : Math.min(200, src.length);
  for (let i = 0; i < accepted.length; i += 1) {
    const sp = accepted[i];
    const startCp = cpIdx ? cpIdx.utf16ToCp[sp.start] : sp.start;
    if (startCp < 200 && extEnds[i] > previewEndUtf16) {
      previewEndUtf16 = extEnds[i];
    }
  }
  const bounded = src.slice(0, previewEndUtf16);
  const out = [];
  let cursor = 0;
  for (let i = 0; i < accepted.length; i += 1) {
    const sp = accepted[i];
    const extEnd = extEnds[i];
    if (extEnd > previewEndUtf16) continue;
    const token = urlTails[i] && extEnd > sp.end ? `${sp.masked}/...` : sp.masked;
    if (sp.start >= cursor) {
      if (sp.start > cursor) out.push(bounded.slice(cursor, sp.start));
      out.push(token);
      cursor = extEnd;
    } else if (extEnd > cursor) {
      if (out.length > 0) out.push(' ');
      out.push(token);
      cursor = extEnd;
    }
  }
  if (cursor < bounded.length) out.push(bounded.slice(cursor));
  return out.join('');
}

function buildGloballyRedactedFindings(unit, includeHidden, maxToEmit, stripInvisible = true) {
  const unitText = stripInvisible && unit.text ? String(unit.text).replace(RE_PII_EXTRA_SPLITTERS, '') : unit.text;
  const chunks = splitUnitTextIntoChunks(unitText);
  const out = [];
  for (const chunk of chunks) {
    if (out.length >= maxToEmit) break;
    const src = chunk.text;
    const cpIdx = buildCodepointIndex(src);
    const accepted = collectMatchesInText(src, cpIdx);
    if (accepted.length === 0) continue;

    // Two-pass global redaction: scrub ALL accepted matches (incl. credentialed URI tails) BEFORE slicing ANY context_snippet
    const parts = [];
    const mappedRanges = [];
    let cursor = 0;
    let coveredUntil = 0;
    let redUtf16Len = 0;
    const emailTailFail = [-1, -1, 0, -1];
    const extPipeFail = { f: -1, base: -1 };
    for (const sp of accepted) {
      let extEnd = sp.end;
      const isUrlTail = isUrlTailEligiblePiiSpan(src, sp, emailTailFail);
      if (isUrlTail && sp.end > coveredUntil) {
        extEnd = extendCredentialedUriEnd(src, sp.start, sp.end, extPipeFail);
        if (extEnd > coveredUntil) coveredUntil = extEnd;
      }
      const token = isUrlTail && extEnd > sp.end ? `${sp.masked}/...` : sp.masked;
      if (sp.start > cursor) {
        const seg = src.slice(cursor, sp.start);
        parts.push(seg);
        redUtf16Len += seg.length;
      } else if (sp.start < cursor && parts.length > 0) {
        parts.push(' ');
        redUtf16Len += 1;
      }
      const rStart = redUtf16Len;
      parts.push(token);
      redUtf16Len += token.length;
      mappedRanges.push({ rStart, rEnd: redUtf16Len });
      if (extEnd > cursor) cursor = extEnd;
    }
    if (cursor < src.length) parts.push(src.slice(cursor));
    const redactedText = parts.join('');
    const redCpIdx = buildCodepointIndex(redactedText);
    const redCpLen = redCpIdx ? redCpIdx.cpLen : redactedText.length;

    for (let i = 0; i < accepted.length && out.length < maxToEmit; i += 1) {
      const sp = accepted[i];
      let contextSnippet;
      if (unit.hiddenLayer && !includeHidden) {
        contextSnippet = HIDDEN_CONTEXT_REDACTED;
      } else {
        const { rStart, rEnd } = mappedRanges[i];
        const rCpStart = redCpIdx ? redCpIdx.utf16ToCp[rStart] : rStart;
        const rCpEnd = redCpIdx ? redCpIdx.utf16ToCp[rEnd] : rEnd;
        const wStart = Math.max(0, rCpStart - 36);
        const wEnd = Math.min(redCpLen, rCpEnd + 36);
        const rawWin = sliceByCodepointIndex(redactedText, redCpIdx, wStart, wEnd).replace(/\s+/g, ' ').trim();
        const prefix = wStart > 0 ? '...' : '';
        const suffix = wEnd < redCpLen ? '...' : '';
        contextSnippet = sliceCodepoints(wellFormed(`${prefix}${rawWin}${suffix}`), 140);
      }
      const spanCpStart = chunk.cpOffset + (cpIdx ? cpIdx.utf16ToCp[sp.start] : sp.start);
      out.push({
        rule_id: sp.ruleId,
        kind: sp.kind,
        severity: sp.severity,
        layer: unit.layer,
        hidden_layer: Boolean(unit.hiddenLayer),
        anchor: wellFormed(unit.anchor),
        masked_preview: wellFormed(sp.masked),
        context_snippet: contextSnippet,
        _spanStart: spanCpStart,
      });
    }
  }
  return out;
}

function isIgnoredTagSplitter(cp) {
  return (
    cp === 0x00ad ||
    cp === 0x034f ||
    cp === 0x180e ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x206f) ||
    cp === 0xfeff ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    (cp >= 0xe0100 && cp <= 0xe01ef)
  );
}

const TAG_TOKEN_SEPS = new Set([
  ' ', '\t', '\n', '\r', ',', ';', '|', '"', "'", '<', '>', '(', ')', '[', ']', '{', '}', '?', '!', '&',
]);

function isTagTokenSep(ch) {
  return Boolean(ch) && TAG_TOKEN_SEPS.has(ch);
}

function trimTruncatedTagTail(out) {
  const floor = Math.max(0, out.length - 512);
  for (let i = out.length - 1; i >= floor; i -= 1) {
    if (TAG_TOKEN_SEPS.has(out[i])) {
      if (i > 0) return out.slice(0, i);
      break;
    }
  }
  for (let i = out.length - 1; i >= floor; i -= 1) {
    if (!/[A-Za-z0-9._:@/-]/.test(out[i])) {
      if (i > 0) return out.slice(0, i);
      break;
    }
  }
  return out.slice(0, 4096);
}

function decodeUnicodeTagPayloads(rawText) {
  const s = String(rawText || '');
  if (!s) return '';
  let out = '';
  let inTag = false;
  let hitHardCapMidToken = false;
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0020 && cp <= 0xe007e) {
      const decCh = String.fromCharCode(cp - 0xe0000);
      if (out.length >= 4096) {
        if (isTagTokenSep(decCh) || isTagTokenSep(out[out.length - 1])) break;
        if (out.length >= 4352) {
          hitHardCapMidToken = true;
          break;
        }
      }
      if (!inTag && out.length > 0 && !out.endsWith(' ')) out += ' ';
      out += decCh;
      inTag = true;
    } else if (cp === 0xe0001 || cp === 0xe007f) {
      if (out.length >= 4096) break;
      if (inTag && out.length > 0 && !out.endsWith(' ')) out += ' ';
      inTag = false;
    } else if (isIgnoredTagSplitter(cp)) {
      // Preserve contiguous Unicode Tag tokens across zero-width / Bidi / Variation-Selector splitters
      continue;
    } else {
      if (out.length >= 4096) break;
      inTag = false;
    }
  }
  if (hitHardCapMidToken) {
    out = trimTruncatedTagTail(out);
  }
  return out.trim();
}

const XML_TAG_BLOCK_BREAKS = new Set([
  'p',
  'tr',
  'tc',
  'row',
  'si',
  'property',
  'comment',
  'threadedcomment',
  'slide',
  'txbody',
  'body',
  'worksheet',
  'relationship',
  'definedname',
  'li',
]);

function extractXmlUnicodeTagPayload(rawXml, cleanXml) {
  if (!rawXml && !cleanXml) return '';
  const chunks = [];
  const srcClean = cleanXml || rawXml;
  if (srcClean) {
    scanXmlLinear(srcClean, {
      onOpen(_local, attrs) {
        for (const k of Object.keys(attrs)) {
          const av = attrs[k];
          if (av) {
            chunks.push('\n');
            chunks.push(av);
            chunks.push('\n');
          }
        }
      },
      onText(raw) {
        chunks.push(raw.includes('&') ? decodeXmlEntities(raw) : raw);
      },
      onClose(local) {
        if (XML_TAG_BLOCK_BREAKS.has(local.toLowerCase())) {
          chunks.push('\n');
        }
      },
    });
  }
  if (rawXml && rawXml.includes('<!--')) {
    let idx = 0;
    while (idx < rawXml.length) {
      const start = rawXml.indexOf('<!--', idx);
      if (start === -1) break;
      const end = rawXml.indexOf('-->', start + 4);
      const body = end === -1 ? rawXml.slice(start + 4) : rawXml.slice(start + 4, end);
      chunks.push('\n');
      chunks.push(body.includes('&') ? decodeXmlEntities(body) : body);
      chunks.push('\n');
      if (end === -1) break;
      idx = end + 3;
    }
  }
  return decodeUnicodeTagPayloads(chunks.join(''));
}

function decodePdfUtf8TagBytes(latin1Str) {
  const s = String(latin1Str || '');
  const n = s.length;
  if (n < 4) return '';
  let out = '';
  let inTag = false;
  let hitHardCapMidToken = false;
  let i = 0;
  while (i < n) {
    const b0 = s.charCodeAt(i);
    // 4-byte UTF-8 Unicode Tag: F3 A0 80 80..BF (U+E0000..U+E003F) or F3 A0 81 80..BF (U+E0040..U+E007F)
    if (b0 === 0xf3 && i + 3 < n && s.charCodeAt(i + 1) === 0xa0) {
      const b2 = s.charCodeAt(i + 2);
      const b3 = s.charCodeAt(i + 3);
      if ((b2 === 0x80 || b2 === 0x81) && b3 >= 0x80 && b3 <= 0xbf) {
        const cp = 0xe0000 + ((b2 - 0x80) << 6) + (b3 - 0x80);
        if (cp >= 0xe0020 && cp <= 0xe007e) {
          const decCh = String.fromCharCode(cp - 0xe0000);
          if (out.length >= 4096) {
            if (isTagTokenSep(decCh) || isTagTokenSep(out[out.length - 1])) break;
            if (out.length >= 4352) {
              hitHardCapMidToken = true;
              break;
            }
          }
          if (!inTag && out.length > 0 && !out.endsWith(' ')) out += ' ';
          out += decCh;
          inTag = true;
        } else if (cp === 0xe0001 || cp === 0xe007f) {
          if (out.length >= 4096) break;
          if (inTag && out.length > 0 && !out.endsWith(' ')) out += ' ';
          inTag = false;
        }
        i += 4;
        continue;
      }
      // 4-byte UTF-8 Variation Selectors Supplement U+E0100..U+E01EF (F3 A0 84 80 .. F3 A0 87 AF)
      if (b2 >= 0x84 && b2 <= 0x87 && b3 >= 0x80 && b3 <= 0xbf) {
        i += 4;
        continue;
      }
    }
    // 3-byte UTF-8 stealth splitters: ZWSP/Bidi (E2 80 8B..8F, E2 80 AA..AE, E2 81 A0..AF), BOM (EF BB BF), VS (EF B8 80..8F), MVS (E1 A0 8E)
    if (i + 2 < n) {
      const b1 = s.charCodeAt(i + 1);
      const b2 = s.charCodeAt(i + 2);
      if (
        (b0 === 0xe2 && b1 === 0x80 && ((b2 >= 0x8b && b2 <= 0x8f) || (b2 >= 0xaa && b2 <= 0xae))) ||
        (b0 === 0xe2 && b1 === 0x81 && b2 >= 0xa0 && b2 <= 0xaf) ||
        (b0 === 0xef && b1 === 0xbb && b2 === 0xbf) ||
        (b0 === 0xef && b1 === 0xb8 && b2 >= 0x80 && b2 <= 0x8f) ||
        (b0 === 0xe1 && b1 === 0xa0 && b2 === 0x8e)
      ) {
        i += 3;
        continue;
      }
    }
    // 2-byte UTF-8 stealth splitters: SHY (C2 AD), CGJ (CD 8F)
    if (i + 1 < n) {
      const b1 = s.charCodeAt(i + 1);
      if ((b0 === 0xc2 && b1 === 0xad) || (b0 === 0xcd && b1 === 0x8f)) {
        i += 2;
        continue;
      }
    }
    if (out.length >= 4096) break;
    inTag = false;
    i += 1;
  }
  if (hitHardCapMidToken) {
    out = trimTruncatedTagTail(out);
  }
  return out.trim();
}

function decodePdfHexBytesToTagPayload(bytes) {
  if (!bytes || bytes.length < 4) return '';
  // 1. UTF-16BE / UTF-16LE surrogate pairs (DB40 DC20..DC7E or 40DB 20..7EDC)
  const isLe = bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe;
  const startOff = bytes.length >= 2 && ((bytes[0] === 0xfe && bytes[1] === 0xff) || isLe) ? 2 : 0;
  let u16Out = '';
  let inTag = false;
  let hitHardCapMidToken = false;
  for (let i = startOff; i + 1 < bytes.length; i += 2) {
    const unit = isLe ? bytes[i] | (bytes[i + 1] << 8) : (bytes[i] << 8) | bytes[i + 1];
    if (unit === 0xdb40 && i + 3 < bytes.length) {
      const low = isLe ? bytes[i + 2] | (bytes[i + 3] << 8) : (bytes[i + 2] << 8) | bytes[i + 3];
      if (low >= 0xdc00 && low <= 0xdc7f) {
        const cp = 0xe0000 + (low - 0xdc00);
        if (cp >= 0xe0020 && cp <= 0xe007e) {
          const decCh = String.fromCharCode(cp - 0xe0000);
          if (u16Out.length >= 4096) {
            if (isTagTokenSep(decCh) || isTagTokenSep(u16Out[u16Out.length - 1])) break;
            if (u16Out.length >= 4352) {
              hitHardCapMidToken = true;
              break;
            }
          }
          if (!inTag && u16Out.length > 0 && !u16Out.endsWith(' ')) u16Out += ' ';
          u16Out += decCh;
          inTag = true;
        } else if (cp === 0xe0001 || cp === 0xe007f) {
          if (u16Out.length >= 4096) break;
          if (inTag && u16Out.length > 0 && !u16Out.endsWith(' ')) u16Out += ' ';
          inTag = false;
        }
        i += 2;
        continue;
      }
      if (low >= 0xdd00 && low <= 0xdeef) {
        i += 2;
        continue;
      }
    }
    if (isIgnoredTagSplitter(unit)) {
      continue;
    }
    if (u16Out.length >= 4096) break;
    inTag = false;
  }
  if (hitHardCapMidToken) {
    u16Out = trimTruncatedTagTail(u16Out);
  }
  const trimmedU16 = u16Out.trim();
  if (trimmedU16) return trimmedU16;
  // 2. Fallback: raw UTF-8 Tag bytes encoded as PDF hex
  return decodePdfUtf8TagBytes(bytes.toString('latin1'));
}

function extractPdfHexTagPayloads(latin1Str) {
  const s = String(latin1Str || '');
  const n = s.length;
  const results = [];
  let i = 0;
  while (i < n && results.length < 256) {
    const lt = s.indexOf('<', i);
    if (lt === -1) break;
    if (lt + 1 < n && s[lt + 1] === '<') {
      i = lt + 2;
      continue;
    }
    const gt = s.indexOf('>', lt + 1);
    if (gt === -1) break;
    const spanLen = gt - lt - 1;
    i = gt + 1;
    if (spanLen < 8 || spanLen > 65536) continue;
    let hex = '';
    let validHex = true;
    for (let j = lt + 1; j < gt; j += 1) {
      const c = s.charCodeAt(j);
      if ((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)) {
        hex += s[j];
      } else if (c === 32 || c === 9 || c === 10 || c === 13 || c === 12 || c === 0) {
        continue;
      } else {
        validHex = false;
        break;
      }
    }
    if (!validHex || hex.length < 8) continue;
    if (hex.length % 2 === 1) hex += '0';
    const decoded = decodePdfHexBytesToTagPayload(Buffer.from(hex, 'hex'));
    if (decoded) results.push(decoded);
  }
  return results;
}

function extractCommonOoxmlHiddenUnits(partMap, stripInvisible, includeHidden, units) {
  // 0. Hidden Unicode Tag payloads (U+E0020..U+E007E) decoded across ALL XML parts BEFORE invisible stripping
  const allXmlParts = [...partMap.keys()].sort(compareCodepoints);
  for (const xp of allXmlParts) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const rawXml = partMap.get(xp);
    if (!rawXml) continue;
    const cleanXml = getCleanXml(partMap, xp);
    const tagPayload = extractXmlUnicodeTagPayload(rawXml, cleanXml);
    if (tagPayload && units.length < MAX_SCAN_UNITS) {
      units.push({
        layer: 'unicode_tag_payload',
        hiddenLayer: true,
        anchor: `unicode-tag:${xp}`,
        text: tagPayload,
      });
    }
  }

  // 1. docProps/core.xml, app.xml, custom.xml (per-frame stack prevents child-tag wipeout; scans property/@name)
  const metaParts = ['docProps/core.xml', 'docProps/app.xml', 'docProps/custom.xml'];
  for (const mp of metaParts) {
    const xml = getCleanXml(partMap, mp);
    if (!xml) continue;
    const isCustom = mp === 'docProps/custom.xml';
    const frames = [];
    let curPropName = '';
    let propIdx = 0;
    scanXmlLinear(xml, {
      onOpen(local, attrs, selfClosing) {
        if (isCustom && local === 'property') {
          propIdx += 1;
          curPropName = sanitizeText(attrs.name || '', stripInvisible);
          if (curPropName && units.length < MAX_SCAN_UNITS) {
            const propAnchor = includeHidden
              ? `meta:${mp}#${sliceCodepoints(redactInlineSecrets(curPropName), 40)}`
              : `meta:${mp}#property[${propIdx}]`;
            units.push({
              layer: 'metadata',
              hiddenLayer: true,
              anchor: `${propAnchor}/@name`,
              text: curPropName,
            });
          }
        }
        if (!selfClosing) {
          frames.push({ local, chunks: [] });
        }
      },
      onText(raw) {
        if (frames.length > 0) frames[frames.length - 1].chunks.push(decodeXmlEntities(raw));
      },
      onClose(local) {
        if (frames.length > 0) {
          const frame = frames.pop();
          const parentLocal = frames.length > 0 ? frames[frames.length - 1].local : '';
          if (
            frames.length > 0 &&
            parentLocal !== 'coreProperties' &&
            parentLocal !== 'Properties' &&
            parentLocal !== 'property'
          ) {
            if (frame.chunks.length > 0) {
              frames[frames.length - 1].chunks.push(' ', ...frame.chunks, ' ');
            }
          } else {
            const txt = sanitizeText(frame.chunks.join('').replace(/\s+/g, ' ').trim(), stripInvisible);
            const tag = frame.local || local;
            if (txt && tag !== 'coreProperties' && tag !== 'Properties' && tag !== 'property' && units.length < MAX_SCAN_UNITS) {
              let fieldAnchor;
              if (isCustom) {
                fieldAnchor = includeHidden && curPropName
                  ? sliceCodepoints(redactInlineSecrets(curPropName), 40)
                  : `property[${propIdx}]`;
              } else {
                fieldAnchor = sliceCodepoints(tag, 40);
              }
              units.push({
                layer: 'metadata',
                hiddenLayer: true,
                anchor: `meta:${mp}#${fieldAnchor}`,
                text: txt,
              });
            }
          }
        }
        if (isCustom && local === 'property') curPropName = '';
      },
    });
  }

  // 2. customXml/*.xml payloads (both XML attributes and element text)
  const customXmlParts = [...partMap.keys()]
    .filter((p) => /^customXml\/.*\.xml$/i.test(p))
    .sort(compareCodepoints);
  for (const cp of customXmlParts) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const xml = getCleanXml(partMap, cp);
    if (!xml) continue;
    const texts = [];
    scanXmlLinear(xml, {
      onOpen(_local, attrs) {
        for (const k of Object.keys(attrs)) {
          if (k === 'xmlns' || k.startsWith('xmlns:')) continue;
          const av = sanitizeText(attrs[k].replace(/\s+/g, ' ').trim(), stripInvisible);
          if (av) texts.push(av);
        }
      },
      onText(raw) {
        const t = sanitizeText(decodeXmlEntities(raw).replace(/\s+/g, ' ').trim(), stripInvisible);
        if (t) texts.push(t);
      },
    });
    if (texts.length > 0 && units.length < MAX_SCAN_UNITS) {
      units.push({
        layer: 'custom_xml',
        hiddenLayer: true,
        anchor: `customXml:${cp}`,
        text: texts.join(' '),
      });
    }
  }

  // 3. All *.rels parts: external hyperlink & mailto/credentialed Target attributes
  const relParts = [...partMap.keys()]
    .filter((p) => p.endsWith('.rels'))
    .sort(compareCodepoints);
  for (const rp of relParts) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const xml = getCleanXml(partMap, rp);
    if (!xml) continue;
    let relSeq = 0;
    scanXmlLinear(xml, {
      onOpen(local, attrs) {
        if (local !== 'Relationship') return;
        const target = sanitizeText(attrs.Target || attrs.target || '', stripInvisible).trim();
        if (!target) return;
        const mode = String(attrs.TargetMode || attrs.targetMode || '').toLowerCase();
        if (mode === 'external' || /^(?:mailto:|file:|[A-Za-z][A-Za-z0-9+.-]{1,24}:\/\/)/i.test(target)) {
          relSeq += 1;
          const rid = sanitizeText(attrs.Id || attrs.id || String(relSeq), stripInvisible);
          const safeRid = /^[A-Za-z0-9_-]{1,24}$/.test(rid) ? rid : `#${relSeq}`;
          if (units.length < MAX_SCAN_UNITS) {
            units.push({
              layer: 'external_link',
              hiddenLayer: true,
              anchor: `rels:${rp}#${safeRid}`,
              text: target,
            });
          }
        }
      },
    });
  }
}

function extractDocxUnits(partMap, stripInvisible, includeHidden) {
  const units = [];
  const doc = parseDocx(partMap, { stripInvisible, includeHidden: false });
  for (const p of doc.paragraphs || []) {
    if (units.length >= MAX_SCAN_UNITS) break;
    if (p.text) {
      units.push({ layer: 'visible', hiddenLayer: false, anchor: `para:${p.para_index}`, text: p.text });
    }
  }
  for (const tbl of doc.tables || []) {
    for (let r = 0; r < (tbl.rows || []).length; r += 1) {
      const row = tbl.rows[r] || [];
      for (let c = 0; c < row.length; c += 1) {
        if (units.length >= MAX_SCAN_UNITS) break;
        const cell = String(row[c] || '').trim();
        if (cell) {
          units.push({
            layer: 'visible',
            hiddenLayer: false,
            anchor: `tbl:${tbl.table_index}[r${r + 1}c${c + 1}]`,
            text: cell,
          });
        }
      }
    }
  }

  // Stack-based pass over word/document.xml, headers, footers, footnotes & endnotes
  // Handles nested <w:txbxContent><w:p> without wiping outer <w:p> deleted/vanished/visible runs
  const wordXmlParts = [...partMap.keys()]
    .filter(
      (p) =>
        p === 'word/document.xml' ||
        p === 'word/footnotes.xml' ||
        p === 'word/endnotes.xml' ||
        /^word\/(?:header|footer)[0-9]*\.xml$/.test(p)
    )
    .sort(compareCodepoints);

  const seenRevAuthors = new Set();

  for (const wp of wordXmlParts) {
    const xml = getCleanXml(partMap, wp);
    if (!xml) continue;
    const isMainDoc = wp === 'word/document.xml';
    const baseName = wp.slice('word/'.length);
    let paraIdx = -1;
    const paraStack = [];
    let delDepth = 0;
    const runStack = [];
    let inRPr = false;
    let inT = false;
    let inDelT = false;
    let inInstrT = false;

    const currentRun = () => (runStack.length > 0 ? runStack[runStack.length - 1] : null);
    const currentPara = () => (paraStack.length > 0 ? paraStack[paraStack.length - 1] : null);

    const flushFrame = (frame) => {
      const idx = Math.max(frame.idx, 0);
      const anchorPrefix = isMainDoc
        ? frame.isNested
          ? `para:${idx}#txbx`
          : `para:${idx}`
        : `${baseName}:para:${idx}`;

      if (!isMainDoc) {
        const vTxt = sanitizeText(frame.vis.join('').replace(/\s+/g, ' ').trim(), stripInvisible);
        if (vTxt && units.length < MAX_SCAN_UNITS) {
          units.push({ layer: 'visible', hiddenLayer: false, anchor: anchorPrefix, text: vTxt });
        }
      } else if (frame.hadNested) {
        const preVis = sanitizeText(frame.vis.join('').replace(/\s+/g, ' ').trim(), stripInvisible);
        if (preVis && units.length < MAX_SCAN_UNITS) {
          units.push({ layer: 'visible', hiddenLayer: false, anchor: `${anchorPrefix}#before-txbx`, text: preVis });
        }
        const tailVis = sanitizeText(frame.visAfterNested.join('').replace(/\s+/g, ' ').trim(), stripInvisible);
        if (tailVis && units.length < MAX_SCAN_UNITS) {
          units.push({ layer: 'visible', hiddenLayer: false, anchor: `${anchorPrefix}#after-txbx`, text: tailVis });
        }
      }

      const dTxt = sanitizeText(frame.del.join('').replace(/\s+/g, ' ').trim(), stripInvisible);
      if (dTxt && units.length < MAX_SCAN_UNITS) {
        units.push({
          layer: 'deleted_revision',
          hiddenLayer: true,
          anchor: `${anchorPrefix}#del`,
          text: dTxt,
        });
      }
      const nTxt = sanitizeText(frame.van.join('').replace(/\s+/g, ' ').trim(), stripInvisible);
      if (nTxt && units.length < MAX_SCAN_UNITS) {
        units.push({
          layer: 'vanished_text',
          hiddenLayer: true,
          anchor: `${anchorPrefix}#vanish`,
          text: nTxt,
        });
      }
      const fTxt = sanitizeText(frame.instr.join(' ').replace(/\s+/g, ' ').trim(), stripInvisible);
      if (fTxt && units.length < MAX_SCAN_UNITS) {
        units.push({
          layer: 'field_instruction',
          hiddenLayer: true,
          anchor: `${anchorPrefix}#field`,
          text: fTxt,
        });
      }
    };

    scanXmlLinear(xml, {
      onOpen(local, attrs, selfClosing) {
        if (local === 'p' && !selfClosing) {
          paraIdx += 1;
          const isNested = paraStack.length > 0;
          if (isNested) {
            const parent = paraStack[paraStack.length - 1];
            if (parent.hadNested && parent.visAfterNested.length > 0 && parent.visAfterNested[parent.visAfterNested.length - 1] !== ' ') {
              parent.visAfterNested.push(' ');
            }
            if (parent.van.length > 0 && parent.van[parent.van.length - 1] !== ' ') {
              parent.van.push(' ');
            }
            parent.hadNested = true;
          }
          paraStack.push({ idx: paraIdx, isNested, hadNested: false, vis: [], visAfterNested: [], del: [], van: [], instr: [] });
        } else if (local === 'del' || local === 'moveFrom' || local === 'ins' || local === 'moveTo') {
          const auth = sanitizeText(attrs['w:author'] || attrs.author || '', stripInvisible).trim();
          if (auth && !seenRevAuthors.has(auth) && units.length < MAX_SCAN_UNITS) {
            seenRevAuthors.add(auth);
            units.push({
              layer: 'metadata',
              hiddenLayer: true,
              anchor: `meta:${baseName}#revision_author[${seenRevAuthors.size}]`,
              text: auth,
            });
          }
          if ((local === 'del' || local === 'moveFrom') && !selfClosing) {
            delDepth += 1;
          }
        } else if (local === 'fldSimple') {
          const instr = sanitizeText(attrs['w:instr'] || attrs.instr || '', stripInvisible).trim();
          const p = currentPara();
          if (instr && p) p.instr.push(instr);
        } else if (local === 'r' && !selfClosing) {
          runStack.push({ vanished: false });
        } else if (runStack.length > 0 && local === 'rPr' && !selfClosing) {
          inRPr = true;
        } else if (inRPr && (local === 'vanish' || local === 'webHidden')) {
          const val = attrs['w:val'] !== undefined ? attrs['w:val'] : attrs.val;
          const r = currentRun();
          if (r && isAttrTruthy(val)) r.vanished = true;
        } else if (local === 't' && !selfClosing) {
          inT = true;
        } else if (local === 'delText' && !selfClosing) {
          inDelT = true;
        } else if (local === 'instrText' && !selfClosing) {
          inInstrT = true;
        } else if ((local === 'tab' || local === 'br' || local === 'cr') && runStack.length > 0) {
          const p = currentPara();
          const r = currentRun();
          if (p) {
            if (delDepth > 0) p.del.push(' ');
            else if (r && r.vanished) p.van.push(' ');
            else if (!isMainDoc) p.vis.push(' ');
            else if (p.hadNested) p.visAfterNested.push(' ');
            else p.vis.push(' ');
          }
        }
      },
      onText(raw) {
        if (!inT && !inDelT && !inInstrT) return;
        const p = currentPara();
        if (!p) return;
        const dec = decodeXmlEntities(raw);
        const r = currentRun();
        const isVan = !inInstrT && !inDelT && delDepth === 0 && Boolean(r && r.vanished);
        if (!isVan && p.van.length > 0 && p.van[p.van.length - 1] !== ' ') {
          p.van.push(' ');
        }
        if (inInstrT) p.instr.push(dec);
        else if (inDelT || delDepth > 0) p.del.push(dec);
        else if (isVan) p.van.push(dec);
        else if (!isMainDoc) p.vis.push(dec);
        else if (p.hadNested) p.visAfterNested.push(dec);
        else p.vis.push(dec);
      },
      onClose(local) {
        if (local === 't') inT = false;
        else if (local === 'delText') inDelT = false;
        else if (local === 'instrText') inInstrT = false;
        else if (local === 'rPr') inRPr = false;
        else if (local === 'r' && runStack.length > 0) runStack.pop();
        else if ((local === 'del' || local === 'moveFrom') && delDepth > 0) {
          delDepth -= 1;
          if (delDepth === 0) {
            const p = currentPara();
            if (p && p.del.length > 0 && p.del[p.del.length - 1] !== ' ') {
              p.del.push(' ');
            }
          }
        } else if (local === 'p' && paraStack.length > 0) {
          flushFrame(paraStack.pop());
        }
      },
    });
  }

  // Word comments (author + text + deleted text inside comments; bounded/fenced comment IDs)
  const commentsXml = getCleanXml(partMap, 'word/comments.xml');
  if (commentsXml) {
    let curId = '';
    let curAuthor = '';
    let seq = 0;
    let chunks = [];
    let inTextTag = false;
    scanXmlLinear(commentsXml, {
      onOpen(local, attrs, selfClosing) {
        if (local === 'comment' && !selfClosing) {
          seq += 1;
          curId = sanitizeText(attrs['w:id'] || attrs.id || '', stripInvisible);
          curAuthor = sanitizeText(attrs['w:author'] || attrs.author || '', stripInvisible);
          chunks = [];
        } else if ((local === 't' || local === 'delText') && !selfClosing) {
          inTextTag = true;
        } else if (local === 'tab' || local === 'br' || local === 'cr') {
          chunks.push(' ');
        }
      },
      onText(raw) {
        if (inTextTag) chunks.push(decodeXmlEntities(raw));
      },
      onClose(local) {
        if (local === 't' || local === 'delText') inTextTag = false;
        else if (local === 'p' || local === 'del' || local === 'moveFrom') chunks.push(' ');
        else if (local === 'comment') {
          const body = sanitizeText([curAuthor, chunks.join('')].filter(Boolean).join(' ').replace(/\s+/g, ' ').trim(), stripInvisible);
          if (body && units.length < MAX_SCAN_UNITS) {
            let safeId;
            if (/^[0-9]{1,10}$/.test(curId)) {
              safeId = curId;
            } else if (includeHidden && curId) {
              safeId = sliceCodepoints(redactInlineSecrets(curId), 24);
            } else {
              safeId = `#${seq}`;
            }
            units.push({ layer: 'comments', hiddenLayer: true, anchor: `comment:${safeId}`, text: body });
          }
          chunks = [];
        }
      },
    });
  }

  extractCommonOoxmlHiddenUnits(partMap, stripInvisible, includeHidden, units);
  return units;
}

function extractXlsxUnits(partMap, stripInvisible, includeHidden) {
  const units = [];
  const wb = parseXlsxForVerify(partMap, stripInvisible, true);
  for (let si = 0; si < wb.sheets.length; si += 1) {
    const sheet = wb.sheets[si];
    const layer =
      sheet.state === 'veryHidden'
        ? 'very_hidden_sheet'
        : sheet.state === 'hidden'
          ? 'hidden_sheet'
          : 'visible';
    const hiddenLayer = layer !== 'visible';
    const anchorSheet =
      hiddenLayer && !includeHidden
        ? `[hidden#${si + 1}]`
        : sliceCodepoints(redactInlineSecrets(sheet.name || `Sheet${si + 1}`), 48);

    // Scan sheet tab name itself for leaked PII/secrets
    if (sheet.name && units.length < MAX_SCAN_UNITS) {
      units.push({
        layer,
        hiddenLayer,
        anchor: `sheet:${anchorSheet}#name`,
        text: sheet.name,
      });
    }

    for (const c of sheet.cells) {
      if (units.length >= MAX_SCAN_UNITS) break;
      const parts = [];
      if (c.value) parts.push(c.value);
      if (c.formula) parts.push(c.formula);
      const joined = parts.join(' ').trim();
      if (joined) {
        units.push({
          layer,
          hiddenLayer,
          anchor: `sheet:${anchorSheet}!${c.ref}`,
          text: joined,
        });
      }
    }
  }

  // Workbook <definedName> values & names
  const wbXml = getCleanXml(partMap, 'xl/workbook.xml');
  if (wbXml) {
    let inDn = false;
    let dnIdx = 0;
    let dnName = '';
    let dnChunks = [];
    scanXmlLinear(wbXml, {
      onOpen(local, attrs, selfClosing) {
        if (local === 'definedName' && !selfClosing) {
          inDn = true;
          dnIdx += 1;
          dnName = sanitizeText(attrs.name || '', stripInvisible);
          dnChunks = [];
        }
      },
      onText(raw) {
        if (inDn) dnChunks.push(decodeXmlEntities(raw));
      },
      onClose(local) {
        if (local === 'definedName' && inDn) {
          inDn = false;
          const val = sanitizeText(dnChunks.join('').replace(/\s+/g, ' ').trim(), stripInvisible);
          const combined = [dnName, val].filter(Boolean).join(' ').trim();
          if (combined && units.length < MAX_SCAN_UNITS) {
            const dnLabel =
              includeHidden && dnName
                ? sliceCodepoints(redactInlineSecrets(dnName), 40)
                : `#${dnIdx}`;
            units.push({
              layer: 'defined_name',
              hiddenLayer: true,
              anchor: `definedName:${dnLabel}`,
              text: combined,
            });
          }
          dnChunks = [];
        }
      },
    });
  }

  // External DB / ODC connections (xl/connections.xml)
  const connXml = getCleanXml(partMap, 'xl/connections.xml');
  if (connXml) {
    let connIdx = 0;
    const chunks = [];
    scanXmlLinear(connXml, {
      onOpen(_local, attrs) {
        for (const k of ['connection', 'command', 'sourceFile', 'odcFile', 'name', 'description']) {
          if (attrs[k]) {
            const v = sanitizeText(attrs[k], stripInvisible).trim();
            if (v && units.length < MAX_SCAN_UNITS) {
              connIdx += 1;
              units.push({
                layer: 'external_connection',
                hiddenLayer: true,
                anchor: `conn:xl/connections.xml#${connIdx}`,
                text: v,
              });
            }
          }
        }
      },
      onText(raw) {
        const t = sanitizeText(decodeXmlEntities(raw).replace(/\s+/g, ' ').trim(), stripInvisible);
        if (t) chunks.push(t);
      },
    });
    if (chunks.length > 0 && units.length < MAX_SCAN_UNITS) {
      units.push({
        layer: 'external_connection',
        hiddenLayer: true,
        anchor: 'conn:xl/connections.xml#text',
        text: chunks.join(' '),
      });
    }
  }

  // Orphaned / unreferenced residual strings in xl/sharedStrings.xml
  const sstXml = getCleanXml(partMap, 'xl/sharedStrings.xml');
  if (sstXml) {
    const referencedSst = new Set();
    const wsParts = [...partMap.keys()]
      .filter((p) => /^xl\/worksheets\/[^/]+\.xml$/i.test(p))
      .sort(compareCodepoints);
    for (const wsp of wsParts) {
      const wsXml = getCleanXml(partMap, wsp);
      if (!wsXml) continue;
      let isSharedCell = false;
      let inV = false;
      let vBuf = '';
      scanXmlLinear(wsXml, {
        onOpen(local, attrs, selfClosing) {
          if (local === 'c') {
            isSharedCell = !selfClosing && attrs.t === 's';
          } else if (isSharedCell && local === 'v' && !selfClosing) {
            inV = true;
            vBuf = '';
          }
        },
        onText(raw) {
          if (inV) vBuf += raw;
        },
        onClose(local) {
          if (local === 'v' && inV) {
            inV = false;
            const n = Number(vBuf.trim());
            if (Number.isInteger(n) && n >= 0) referencedSst.add(n);
          } else if (local === 'c') {
            isSharedCell = false;
          }
        },
      });
    }

    let siIdx = -1;
    let inSi = false;
    let inT = false;
    let siChunks = [];
    scanXmlLinear(sstXml, {
      onOpen(local, _attrs, selfClosing) {
        if (local === 'si' && !selfClosing) {
          siIdx += 1;
          inSi = true;
          siChunks = [];
        } else if (inSi && local === 't' && !selfClosing) {
          inT = true;
        }
      },
      onText(raw) {
        if (inT) siChunks.push(decodeXmlEntities(raw));
      },
      onClose(local) {
        if (local === 't') inT = false;
        else if (local === 'si' && inSi) {
          inSi = false;
          if (!referencedSst.has(siIdx) && units.length < MAX_SCAN_UNITS) {
            const txt = sanitizeText(siChunks.join('').replace(/\s+/g, ' ').trim(), stripInvisible);
            if (txt) {
              units.push({
                layer: 'residual_shared_string',
                hiddenLayer: true,
                anchor: `sharedString:${siIdx}`,
                text: txt,
              });
            }
          }
          siChunks = [];
        }
      },
    });
  }

  // Excel legacy comments (<comment> + <author>), threaded comments, and xl/persons/person*.xml
  const commentParts = [...partMap.keys()]
    .filter((p) => /^xl\/comments[0-9]*\.xml$/i.test(p) || /^xl\/threadedcomments\/.*\.xml$/i.test(p))
    .sort(compareCodepoints);
  for (const cp of commentParts) {
    const xml = getCleanXml(partMap, cp);
    if (!xml) continue;
    let idx = 0;
    let authIdx = 0;
    let inT = false;
    let inAuthor = false;
    let chunks = [];
    let authorChunks = [];
    scanXmlLinear(xml, {
      onOpen(local, _attrs, selfClosing) {
        if ((local === 'comment' || local === 'threadedComment') && !selfClosing) {
          chunks = [];
        } else if ((local === 't' || local === 'text') && !selfClosing) {
          inT = true;
        } else if (local === 'author' && !selfClosing) {
          inAuthor = true;
          authorChunks = [];
        }
      },
      onText(raw) {
        if (inT) chunks.push(decodeXmlEntities(raw));
        else if (inAuthor) authorChunks.push(decodeXmlEntities(raw));
      },
      onClose(local) {
        if (local === 't' || local === 'text') inT = false;
        else if (local === 'author' && inAuthor) {
          inAuthor = false;
          const aTxt = sanitizeText(authorChunks.join('').replace(/\s+/g, ' ').trim(), stripInvisible);
          if (aTxt && units.length < MAX_SCAN_UNITS) {
            units.push({ layer: 'comments', hiddenLayer: true, anchor: `comment:${cp}#author${authIdx}`, text: aTxt });
          }
          authIdx += 1;
          authorChunks = [];
        } else if (local === 'comment' || local === 'threadedComment') {
          const txt = sanitizeText(chunks.join(' ').replace(/\s+/g, ' ').trim(), stripInvisible);
          if (txt && units.length < MAX_SCAN_UNITS) {
            units.push({ layer: 'comments', hiddenLayer: true, anchor: `comment:${cp}#${idx}`, text: txt });
          }
          idx += 1;
          chunks = [];
        }
      },
    });
  }

  const personParts = [...partMap.keys()]
    .filter((p) => /^xl\/persons\/.*\.xml$/i.test(p))
    .sort(compareCodepoints);
  for (const pp of personParts) {
    const xml = getCleanXml(partMap, pp);
    if (!xml) continue;
    let idx = 0;
    scanXmlLinear(xml, {
      onOpen(local, attrs) {
        if (local !== 'person') return;
        const vals = [attrs.displayName, attrs.userId]
          .map((v) => sanitizeText(v || '', stripInvisible).trim())
          .filter(Boolean);
        if (vals.length > 0 && units.length < MAX_SCAN_UNITS) {
          units.push({ layer: 'comments', hiddenLayer: true, anchor: `comment:${pp}#person${idx}`, text: vals.join(' ') });
          idx += 1;
        }
      },
    });
  }

  extractCommonOoxmlHiddenUnits(partMap, stripInvisible, includeHidden, units);
  return units;
}

function extractPptxUnits(partMap, stripInvisible, includeHidden) {
  const units = [];
  const deck = parsePptx(partMap, { stripInvisible });
  for (const s of deck.slides || []) {
    const layer = s.hidden ? 'hidden_slide' : 'visible';
    const hiddenLayer = Boolean(s.hidden);
    for (const para of s.paragraphs || []) {
      if (units.length >= MAX_SCAN_UNITS) break;
      if (para) {
        units.push({ layer, hiddenLayer, anchor: s.anchor, text: para });
      }
    }
    for (let ti = 0; ti < (s.tables || []).length; ti += 1) {
      const tbl = s.tables[ti] || [];
      for (let r = 0; r < tbl.length; r += 1) {
        const row = tbl[r] || [];
        for (let c = 0; c < row.length; c += 1) {
          if (units.length >= MAX_SCAN_UNITS) break;
          const cell = String(row[c] || '').trim();
          if (cell) {
            units.push({
              layer,
              hiddenLayer,
              anchor: `${s.anchor}#tbl:${ti}[r${r + 1}c${c + 1}]`,
              text: cell,
            });
          }
        }
      }
    }
    if (s.has_notes && s.notes && units.length < MAX_SCAN_UNITS) {
      units.push({ layer: 'speaker_notes', hiddenLayer: true, anchor: s.notes_anchor, text: s.notes });
    }
  }

  // PPTX legacy & modern Office 365 comments (<p:text> and <a:t>)
  const commentParts = [...partMap.keys()]
    .filter((p) => /^ppt\/comments\/.*\.xml$/i.test(p))
    .sort(compareCodepoints);
  for (const cp of commentParts) {
    const xml = getCleanXml(partMap, cp);
    if (!xml) continue;
    let idx = 0;
    let inText = false;
    let chunks = [];
    scanXmlLinear(xml, {
      onOpen(local, _attrs, selfClosing) {
        if (local === 'cm' && !selfClosing) chunks = [];
        else if ((local === 'text' || local === 't') && !selfClosing) inText = true;
      },
      onText(raw) {
        if (inText) chunks.push(decodeXmlEntities(raw));
      },
      onClose(local) {
        if (local === 'text' || local === 't') inText = false;
        else if (local === 'cm') {
          const txt = sanitizeText(chunks.join(' ').replace(/\s+/g, ' ').trim(), stripInvisible);
          if (txt && units.length < MAX_SCAN_UNITS) {
            units.push({ layer: 'comments', hiddenLayer: true, anchor: `comment:${cp}#${idx}`, text: txt });
          }
          idx += 1;
          chunks = [];
        }
      },
    });
  }

  // PPTX comment authors (ppt/commentAuthors.xml & ppt/authors.xml)
  const authorParts = [...partMap.keys()]
    .filter((p) => p === 'ppt/commentauthors.xml' || p === 'ppt/authors.xml')
    .sort(compareCodepoints);
  for (const ap of authorParts) {
    const xml = getCleanXml(partMap, ap);
    if (!xml) continue;
    let idx = 0;
    scanXmlLinear(xml, {
      onOpen(local, attrs) {
        if (local !== 'cmAuthor' && local !== 'author') return;
        const vals = [attrs.name, attrs.initials, attrs.userId]
          .map((v) => sanitizeText(v || '', stripInvisible).trim())
          .filter(Boolean);
        if (vals.length > 0 && units.length < MAX_SCAN_UNITS) {
          units.push({ layer: 'comments', hiddenLayer: true, anchor: `comment:${ap}#author${idx}`, text: vals.join(' ') });
          idx += 1;
        }
      },
    });
  }

  extractCommonOoxmlHiddenUnits(partMap, stripInvisible, includeHidden, units);
  return units;
}

function buildRectSpatialGrid(rects) {
  const cellSize = 64;
  const grid = new Map();
  for (let ri = 0; ri < rects.length; ri += 1) {
    const r = rects[ri];
    const gx0 = Math.floor((r.x1 - 8) / cellSize);
    const gx1 = Math.floor((r.x2 + 4) / cellSize);
    const gy0 = Math.floor((r.y1 - 8) / cellSize);
    const gy1 = Math.floor((r.y2 + 8) / cellSize);
    if ((gx1 - gx0 + 1) * (gy1 - gy0 + 1) > 400) {
      let bucket = grid.get('BIG');
      if (!bucket) {
        bucket = [];
        grid.set('BIG', bucket);
      }
      bucket.push(r);
      continue;
    }
    for (let gx = gx0; gx <= gx1; gx += 1) {
      for (let gy = gy0; gy <= gy1; gy += 1) {
        const key = `${gx},${gy}`;
        let bucket = grid.get(key);
        if (!bucket) {
          bucket = [];
          grid.set(key, bucket);
        }
        bucket.push(r);
      }
    }
  }
  return grid;
}

function spanOverlapsGrid(sp, grid) {
  if (grid.size === 0) return false;
  const big = grid.get('BIG');
  if (big) {
    for (let i = 0; i < big.length; i += 1) {
      if (spanOverlapsRect(sp, big[i])) return true;
    }
  }
  const cellSize = 64;
  const gx = Math.floor(sp.x / cellSize);
  const gy = Math.floor(sp.y / cellSize);
  const bucket = grid.get(`${gx},${gy}`);
  if (bucket) {
    for (let i = 0; i < bucket.length; i += 1) {
      if (spanOverlapsRect(sp, bucket[i])) return true;
    }
  }
  return false;
}

function extractPdfUnits(buf, stripInvisible, cache = null) {
  const validCache = ensureValidCache(cache, buf);
  const { latin1, streams, fontCtx } = getPdfStreamsAndFonts(buf, validCache);
  const { decodedParts, streamEntries, nonStreamLatin1 } = streams;
  const corpora = [latin1, ...decodedParts];
  const annotCorpora = [nonStreamLatin1, ...decodedParts];
  const scanState = { hitCap: false, totalSpans: 0, totalRects: 0 };

  const perStream = [];
  const allDarkRects = [];
  const allAnnotDarkRects = [];

  for (let ai = 0; ai < annotCorpora.length; ai += 1) {
    const annotRects = extractDarkAnnotationRects(annotCorpora[ai], scanState);
    for (const rc of annotRects) {
      allDarkRects.push(rc);
      allAnnotDarkRects.push(rc);
    }
  }

  let streamOutIdx = 0;
  const scanStreamPii = (content, fontTable) => {
    const { spans, rects } = extractContentSpansAndDarkRects(content, scanState, fontTable);
    for (const rc of rects) allDarkRects.push(rc);
    if (spans.length > 0 || rects.length > 0) {
      perStream.push({ idx: streamOutIdx, spans, streamRects: rects });
      streamOutIdx += 1;
    }
  };

  if (nonStreamLatin1.includes('BT') || nonStreamLatin1.includes('re')) {
    scanStreamPii(nonStreamLatin1, fontCtx.globalFonts);
  }
  for (let ei = 0; ei < streamEntries.length; ei += 1) {
    const entry = streamEntries[ei];
    if (!entry || !entry.content || isSafeToSkipBinaryStream(entry, fontCtx)) continue;
    const ft = (entry.objKey && fontCtx.streamFontsByObjKey.get(entry.objKey)) || fontCtx.globalFonts;
    scanStreamPii(entry.content, ft);
  }

  const allDarkGrid = buildRectSpatialGrid(allDarkRects);

  const units = [];
  const seenPdfTags = new Set();
  const pushPdfTag = (anchor, rawVal, checkLatin1Utf8 = false) => {
    if (!rawVal || units.length >= MAX_SCAN_UNITS) return;
    let payload = decodeUnicodeTagPayloads(rawVal);
    if (!payload && checkLatin1Utf8) {
      payload = decodePdfUtf8TagBytes(rawVal);
    }
    if (payload && !seenPdfTags.has(payload) && units.length < MAX_SCAN_UNITS) {
      seenPdfTags.add(payload);
      units.push({ layer: 'unicode_tag_payload', hiddenLayer: true, anchor, text: payload });
    }
  };

  for (const entry of perStream) {
    const visParts = [];
    const underParts = [];
    const streamRawSpans = [];
    // Always include annotation redaction boxes (from nonStreamLatin1 / ObjStm) alongside stream rects
    const grid =
      entry.streamRects.length > 0
        ? buildRectSpatialGrid([...entry.streamRects, ...allAnnotDarkRects])
        : allDarkGrid;
    for (const sp of entry.spans) {
      if (sp.text && sp.text !== '<hex>') streamRawSpans.push(sp.text);
      const txt = sanitizeText(sp.text, stripInvisible);
      if (!txt || txt === '<hex>') continue;
      if (spanOverlapsGrid(sp, grid)) underParts.push(txt);
      else visParts.push(txt);
    }
    if (streamRawSpans.length > 0) {
      pushPdfTag(`pdf:stream#${entry.idx}#unicode-tag`, streamRawSpans.join(' '), true);
    }
    if (underParts.length > 0 && units.length < MAX_SCAN_UNITS) {
      units.push({
        layer: 'pdf_under_redaction_overlay',
        hiddenLayer: true,
        anchor: `pdf:stream#${entry.idx}#overlay`,
        text: underParts.join(' '),
      });
    }
    if (visParts.length > 0 && units.length < MAX_SCAN_UNITS) {
      units.push({
        layer: 'pdf_visible_text',
        hiddenLayer: false,
        anchor: `pdf:stream#${entry.idx}`,
        text: visParts.join(' '),
      });
    }
  }

  // PDF /Info metadata keys (capture Unicode Tag payloads BEFORE sanitizeText strips them)
  for (const key of INFO_KEYS) {
    const vals = extractKeyStringValues(corpora, key, 2);
    for (let vi = 0; vi < vals.length; vi += 1) {
      pushPdfTag(`pdf:info#${key}#unicode-tag`, vals[vi], true);
      const clean = sanitizeText(vals[vi], stripInvisible);
      if (clean && units.length < MAX_SCAN_UNITS) {
        units.push({ layer: 'pdf_metadata', hiddenLayer: true, anchor: `pdf:info#${key}`, text: clean });
      }
    }
  }

  // PDF XMP XML metadata packets (all incremental packets, both element text and shorthand RDF attributes)
  for (let ci = 0; ci < corpora.length; ci += 1) {
    let cursor = 0;
    let pktIdx = 0;
    while (pktIdx < 16) {
      const xmpStart = corpora[ci].indexOf('<x:xmpmeta', cursor);
      if (xmpStart === -1) break;
      const xmpEnd = corpora[ci].indexOf('</x:xmpmeta>', xmpStart);
      const nextCursor = xmpEnd !== -1 ? xmpEnd + 12 : Math.min(corpora[ci].length, xmpStart + 16384);
      const xmpXml = corpora[ci].slice(xmpStart, nextCursor);
      const xmpUtf8 = Buffer.from(xmpXml, 'latin1').toString('utf8');
      const xmpTag = extractXmlUnicodeTagPayload(xmpUtf8, xmpUtf8);
      const xmpAnchor = pktIdx === 0 ? `pdf:xmp#${ci}` : `pdf:xmp#${ci}#${pktIdx}`;
      if (xmpTag && !seenPdfTags.has(xmpTag) && units.length < MAX_SCAN_UNITS) {
        seenPdfTags.add(xmpTag);
        units.push({ layer: 'unicode_tag_payload', hiddenLayer: true, anchor: `${xmpAnchor}#unicode-tag`, text: xmpTag });
      }
      const xmpTexts = [];
      scanXmlLinear(xmpXml, {
        onOpen(_local, attrs) {
          for (const k of Object.keys(attrs)) {
            if (k === 'xmlns' || k.startsWith('xmlns:')) continue;
            const localAttr = (k.includes(':') ? k.slice(k.indexOf(':') + 1) : k).toLowerCase();
            if (XMP_SKIP_ATTRS.has(localAttr)) continue;
            const av = sanitizeText(attrs[k].replace(/\s+/g, ' ').trim(), stripInvisible);
            if (av) xmpTexts.push(av);
          }
        },
        onText(raw) {
          const t = sanitizeText(decodeXmlEntities(raw).replace(/\s+/g, ' ').trim(), stripInvisible);
          if (t) xmpTexts.push(t);
        },
      });
      if (xmpTexts.length > 0 && units.length < MAX_SCAN_UNITS) {
        units.push({ layer: 'pdf_metadata', hiddenLayer: true, anchor: xmpAnchor, text: xmpTexts.join(' ') });
      }
      pktIdx += 1;
      if (nextCursor <= cursor) break;
      cursor = nextCursor;
    }
  }

  // PDF link /URI targets
  const uriVals = extractKeyStringValues(corpora, 'URI', 200);
  for (let ui = 0; ui < uriVals.length; ui += 1) {
    pushPdfTag(`pdf:uri#${ui}#unicode-tag`, uriVals[ui], true);
    const clean = sanitizeText(uriVals[ui], stripInvisible);
    if (clean && units.length < MAX_SCAN_UNITS) {
      units.push({ layer: 'pdf_link_uri', hiddenLayer: true, anchor: `pdf:uri#${ui}`, text: clean });
    }
  }

  // PDF unflattened annotations (/Contents, /T author, /Subj, /RC, /OverlayText)
  const annotContents = extractKeyStringValues(corpora, 'Contents', 200);
  for (let ai = 0; ai < annotContents.length; ai += 1) {
    pushPdfTag(`pdf:annot#${ai}#unicode-tag`, annotContents[ai], true);
    const clean = sanitizeText(annotContents[ai], stripInvisible);
    if (clean && units.length < MAX_SCAN_UNITS) {
      units.push({ layer: 'pdf_annotation', hiddenLayer: true, anchor: `pdf:annot#${ai}`, text: clean });
    }
  }
  for (const aKey of ['T', 'Subj', 'RC', 'OverlayText']) {
    const vals = extractKeyStringValues(corpora, aKey, 200);
    for (let ai = 0; ai < vals.length; ai += 1) {
      pushPdfTag(`pdf:annot#${aKey}#${ai}#unicode-tag`, vals[ai], true);
      const clean = sanitizeText(vals[ai], stripInvisible);
      if (clean && units.length < MAX_SCAN_UNITS) {
        units.push({ layer: 'pdf_annotation', hiddenLayer: true, anchor: `pdf:annot#${aKey}#${ai}`, text: clean });
      }
    }
  }

  // PDF unflattened AcroForm field values (/V)
  const formVals = extractKeyStringValues(corpora, 'V', 200);
  for (let fi = 0; fi < formVals.length; fi += 1) {
    pushPdfTag(`pdf:form#${fi}#unicode-tag`, formVals[fi], true);
    const clean = sanitizeText(formVals[fi], stripInvisible);
    if (clean && units.length < MAX_SCAN_UNITS) {
      units.push({ layer: 'pdf_form_field', hiddenLayer: true, anchor: `pdf:form#${fi}`, text: clean });
    }
  }

  // PDF hidden Unicode Tag payloads in raw UTF-8 bytes & PDF hex strings (<FEFF DB40 DC..> / <F3A080..>) across corpora
  for (let ci = 0; ci < corpora.length; ci += 1) {
    if (units.length >= MAX_SCAN_UNITS) break;
    const rawUtf8Tags = decodePdfUtf8TagBytes(corpora[ci]);
    if (rawUtf8Tags && !seenPdfTags.has(rawUtf8Tags) && units.length < MAX_SCAN_UNITS) {
      seenPdfTags.add(rawUtf8Tags);
      units.push({
        layer: 'unicode_tag_payload',
        hiddenLayer: true,
        anchor: `pdf:unicode-tag#${ci}`,
        text: rawUtf8Tags,
      });
    }
    const hexTags = extractPdfHexTagPayloads(corpora[ci]);
    for (let hi = 0; hi < hexTags.length; hi += 1) {
      const ht = hexTags[hi];
      if (ht && !seenPdfTags.has(ht) && units.length < MAX_SCAN_UNITS) {
        seenPdfTags.add(ht);
        units.push({
          layer: 'unicode_tag_payload',
          hiddenLayer: true,
          anchor: `pdf:unicode-tag-hex#${ci}#${hi}`,
          text: ht,
        });
      }
    }
  }

  return units;
}

function applyPiiBudget(findings, maxTokens) {
  const out = [];
  let usedTokens = 0;
  let truncated = false;
  for (const f of findings) {
    const tentative = [...out, f];
    const cost = estimateTokens(tentative);
    if (cost > maxTokens && out.length > 0) {
      truncated = true;
      break;
    }
    if (cost > maxTokens) {
      const compact = {
        finding_id: f.finding_id,
        rule_id: f.rule_id,
        severity: f.severity,
        layer: f.layer,
        hidden_layer: f.hidden_layer,
        anchor: truncateTextByTokens(String(f.anchor || ''), 12).text,
        masked_preview: truncateTextByTokens(String(f.masked_preview || ''), 12).text,
      };
      if (estimateTokens([compact]) <= maxTokens) {
        out.push(compact);
        usedTokens = estimateTokens(out);
      }
      truncated = true;
      break;
    }
    out.push(f);
    usedTokens = cost;
  }
  return { findingsOut: out, usedTokens, truncated };
}

export function scanDocumentPiiBuffer(buf, options = {}) {
  const safeOpts = options && typeof options === 'object' ? options : {};
  const maxTokens = clampMaxTokens('L2', safeOpts.max_tokens);
  const stripInvisible = safeOpts.strip_invisible_unicode !== false;
  const includeHidden = Boolean(safeOpts.include_hidden);

  const isBuf = Buffer.isBuffer(buf);
  const cache = isBuf ? ensureValidCache(options && options._cache ? options._cache : null, buf) : null;
  const byteLen = isBuf ? buf.length : 0;
  const etag = isBuf ? ((cache && cache.etag) || sha256Hex(buf)) : '';

  const invalidBase = {
    engine_version: PII_ENGINE_VERSION,
    valid_document: false,
    format: 'unknown',
    bytes: byteLen,
    etag_sha256: etag,
    content_trust: 'untrusted_document_data',
    security_notice: UNTRUSTED_NOTICE,
    zero_echo_masked: true,
    sanitized_invisible_unicode: stripInvisible,
    include_hidden: includeHidden,
    passed: false,
    status: 'invalid',
    risk_level: 'invalid',
    score: 0,
  };

  if (!isBuf || byteLen === 0) {
    return { ...invalidBase, error: 'Empty or invalid input buffer.' };
  }

  const headStr = buf.subarray(0, Math.min(byteLen, 1024)).toString('latin1');
  const isPdf = /%PDF-\d+\.\d+/.test(headStr);

  let format = 'unknown';
  let units = [];
  let docSecuritySummary = null;

  if (isPdf) {
    if (byteLen > MAX_PDF_BYTES) {
      return { ...invalidBase, format: 'pdf', error: `PDF exceeds ${MAX_PDF_BYTES} byte local audit limit.` };
    }
    const pdfAudit = auditPdfBuffer(buf, cache ? { _cache: cache } : {});
    if (!pdfAudit.valid_pdf_header) {
      return {
        ...invalidBase,
        format: 'pdf',
        error: (pdfAudit.findings && pdfAudit.findings[0]) || 'Invalid PDF header.',
      };
    }
    format = 'pdf';
    docSecuritySummary = {
      risk_level: pdfAudit.risk_level,
      is_encrypted: Boolean(pdfAudit.signals && pdfAudit.signals.is_encrypted),
      possible_overlay_redaction_risk: Boolean(pdfAudit.signals && pdfAudit.signals.possible_overlay_redaction_risk),
      uninspected_streams: Number((pdfAudit.signals && pdfAudit.signals.uninspected_streams) || 0),
    };
    units = extractPdfUnits(buf, stripInvisible, cache);
  } else {
    if (byteLen > MAX_OOXML_BYTES) {
      return { ...invalidBase, error: `Document exceeds ${MAX_OOXML_BYTES} byte local audit limit.` };
    }
    const ooxmlAudit = auditOoxmlBuffer(buf, cache ? { _cache: cache } : {});
    if (!ooxmlAudit.valid_ooxml_package || !['docx', 'xlsx', 'pptx'].includes(ooxmlAudit.format)) {
      return {
        ...invalidBase,
        format: ooxmlAudit.format || 'unknown',
        document_security_summary: buildSecuritySummary(ooxmlAudit, { includeHidden: false }),
        error: `Unsupported or invalid document package: ${(ooxmlAudit.findings && ooxmlAudit.findings[0]) || 'not a valid PDF or OOXML (.docx/.xlsx/.pptx) file.'}`,
      };
    }
    if (
      ooxmlAudit.signals &&
      (ooxmlAudit.signals.has_zip_slip || Number(ooxmlAudit.signals.duplicate_zip_entries_count || 0) > 0)
    ) {
      return {
        ...invalidBase,
        format: ooxmlAudit.format,
        document_security_summary: buildSecuritySummary(ooxmlAudit, { includeHidden: false }),
        error: 'Archive rejected (fail-closed): Zip-Slip path traversal or duplicate ZIP entry shadowing detected.',
      };
    }
    format = ooxmlAudit.format;
    const pkg = (cache && cache.zipPkg) || parseZipPackage(buf);
    if (cache && !cache.zipPkg) cache.zipPkg = pkg;
    const partMap = (cache && cache.partMap) || buildPartMap(pkg.xmlTexts);
    if (cache && !cache.partMap) cache.partMap = partMap;
    if (format === 'docx') units = extractDocxUnits(partMap, stripInvisible, includeHidden);
    else if (format === 'xlsx') units = extractXlsxUnits(partMap, stripInvisible, includeHidden);
    else units = extractPptxUnits(partMap, stripInvisible, includeHidden);
    // Run secret masking over the FULL untruncated decoded Unicode Tag text BEFORE defanging/slicing to 200 chars
    const fullTagParts = [];
    let fullTagLen = 0;
    for (const u of units) {
      if (u.layer !== 'unicode_tag_payload' || !u.text) continue;
      const sep = fullTagParts.length > 0 ? ' ' : '';
      const rem = 4096 - fullTagLen - sep.length;
      if (rem <= 0) break;
      const piece = sliceCodepoints(u.text, rem);
      fullTagParts.push(piece);
      fullTagLen += sep.length + Array.from(piece).length;
    }
    const fullTagText = fullTagParts.join(' ');
    docSecuritySummary = buildSecuritySummary(ooxmlAudit, {
      includeHidden,
      rawTagOverride: fullTagText,
      sanitizeTag: (raw) => redactSummaryTagPreview(raw),
    });
  }

  const rawFindings = [];
  for (const unit of units) {
    if (rawFindings.length >= MAX_RAW_FINDINGS) break;
    const remaining = MAX_RAW_FINDINGS - rawFindings.length;
    const found = buildGloballyRedactedFindings(unit, includeHidden, remaining, stripInvisible);
    for (const f of found) {
      rawFindings.push(f);
    }
  }

  rawFindings.sort(
    (a, b) =>
      (SEVERITY_PRIORITY[a.severity] - SEVERITY_PRIORITY[b.severity]) ||
      ((a.hidden_layer ? 0 : 1) - (b.hidden_layer ? 0 : 1)) ||
      compareCodepoints(a.rule_id, b.rule_id) ||
      compareCodepoints(a.anchor, b.anchor) ||
      (a._spanStart - b._spanStart)
  );

  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let hiddenLayerFindings = 0;
  let visibleLayerFindings = 0;
  let underRedactionOverlayFindings = 0;
  const byLayer = {};
  const byRule = {};

  const numbered = rawFindings.map((f, idx) => {
    if (f.severity === 'high') highCount += 1;
    else if (f.severity === 'medium') mediumCount += 1;
    else lowCount += 1;
    if (f.hidden_layer) hiddenLayerFindings += 1;
    else visibleLayerFindings += 1;
    if (f.layer === 'pdf_under_redaction_overlay') underRedactionOverlayFindings += 1;
    byLayer[f.layer] = (byLayer[f.layer] || 0) + 1;
    byRule[f.rule_id] = (byRule[f.rule_id] || 0) + 1;

    const { _spanStart, ...rest } = f;
    return {
      finding_id: `PII-${String(idx + 1).padStart(3, '0')}`,
      ...rest,
    };
  });

  const sortedByLayer = {};
  for (const k of Object.keys(byLayer).sort(compareCodepoints)) sortedByLayer[k] = byLayer[k];
  const sortedByRule = {};
  for (const k of Object.keys(byRule).sort(compareCodepoints)) sortedByRule[k] = byRule[k];

  const { findingsOut, usedTokens, truncated } = applyPiiBudget(numbered, maxTokens);

  let riskLevel = 'clean';
  let status = 'pass';
  if (highCount > 0 || underRedactionOverlayFindings > 0) {
    riskLevel = 'high';
    status = 'fail';
  } else if (mediumCount > 0 || hiddenLayerFindings > 0) {
    riskLevel = 'medium';
    status = 'warning';
  } else if (lowCount > 0) {
    riskLevel = 'low';
    status = 'warning';
  }

  const score = Math.max(0, 100 - highCount * 25 - hiddenLayerFindings * 10 - mediumCount * 10 - lowCount * 3);

  return {
    engine_version: PII_ENGINE_VERSION,
    valid_document: true,
    format,
    bytes: byteLen,
    etag_sha256: etag,
    content_trust: 'untrusted_document_data',
    security_notice: UNTRUSTED_NOTICE,
    zero_echo_masked: true,
    sanitized_invisible_unicode: stripInvisible,
    include_hidden: includeHidden,
    passed: status !== 'fail',
    status,
    risk_level: riskLevel,
    score,
    summary: {
      units_scanned: units.length,
      total_findings: numbered.length,
      high_count: highCount,
      medium_count: mediumCount,
      low_count: lowCount,
      visible_layer_findings: visibleLayerFindings,
      hidden_layer_findings: hiddenLayerFindings,
      under_redaction_overlay_findings: underRedactionOverlayFindings,
      by_layer: sortedByLayer,
      by_rule: sortedByRule,
    },
    budget: {
      max_tokens: maxTokens,
      returned_est_tokens: usedTokens,
      truncated: truncated || rawFindings.length >= MAX_RAW_FINDINGS,
    },
    document_security_summary: docSecuritySummary,
    findings: findingsOut,
  };
}

export function collectPiiSpansForPrepare(rawText) {
  const src = wellFormed(rawText);
  if (!src) return [];
  const cpIdx = buildCodepointIndex(src);
  const accepted = collectMatchesInText(src, cpIdx);
  let coveredUntil = 0;
  const emailTailFail = [-1, -1, 0, -1];
  const extPipeFail = { f: -1, base: -1 };
  return accepted.map((sp) => {
    let extEnd = sp.end;
    if (isUrlTailEligiblePiiSpan(src, sp, emailTailFail) && sp.end > coveredUntil) {
      extEnd = extendCredentialedUriEnd(src, sp.start, sp.end, extPipeFail);
      if (extEnd > coveredUntil) coveredUntil = extEnd;
    }
    return {
      start: sp.start,
      end: extEnd,
      rule_id: sp.ruleId,
      kind: sp.kind,
      severity: sp.severity,
      masked_preview: sp.masked,
    };
  });
}

function applyMaskPassForPrepare(src, accepted, counterState, maskedSpans) {
  const out = [];
  let cursor = 0;
  let coveredUntil = 0;
  const emailTailFail = [-1, -1, 0, -1];
  const extPipeFail = { f: -1, base: -1 };
  for (const sp of accepted) {
    let extEnd = sp.end;
    if (isUrlTailEligiblePiiSpan(src, sp, emailTailFail) && sp.end > coveredUntil) {
      extEnd = extendCredentialedUriEnd(src, sp.start, sp.end, extPipeFail);
      if (extEnd > coveredUntil) coveredUntil = extEnd;
    }
    if (sp.start > cursor) {
      out.push(src.slice(cursor, sp.start));
    } else if (sp.start < cursor && out.length > 0) {
      out.push(' ');
    }
    counterState.count += 1;
    const placeholder = `[REDACTED:${sp.ruleId}#${counterState.count}]`;
    out.push(placeholder);
    maskedSpans.push({
      rule_id: sp.ruleId,
      kind: sp.kind,
      severity: sp.severity,
      placeholder,
      masked_preview: sp.masked,
    });
    if (extEnd > cursor) cursor = extEnd;
  }
  if (cursor < src.length) out.push(src.slice(cursor));
  return out.join('');
}

export function maskVisibleTextPiiForPrepare(rawText, counterState = { count: 0 }) {
  const src = wellFormed(rawText);
  if (!src) return { text: '', maskedSpans: [] };
  const cpIdx = buildCodepointIndex(src);
  const accepted = collectMatchesInText(src, cpIdx);
  if (accepted.length === 0) {
    return { text: src, maskedSpans: [] };
  }
  const maskedSpans = [];
  let result = applyMaskPassForPrepare(src, accepted, counterState, maskedSpans);
  // Mandatory second-pass zero-echo check in case adjacent tokens formed a residual pattern
  const verifyCpIdx = buildCodepointIndex(result);
  const residual = collectMatchesInText(result, verifyCpIdx);
  if (residual.length > 0) {
    result = applyMaskPassForPrepare(result, residual, counterState, maskedSpans);
  }
  return { text: result, maskedSpans };
}

export { MAX_OOXML_BYTES, MAX_PDF_BYTES };
