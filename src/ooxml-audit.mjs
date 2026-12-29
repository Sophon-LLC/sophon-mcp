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
const RE_BARE_JWT_HOST = /(?:^|\.)eyj[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}/i;
const RE_SECRET_HOST_PREFIX =
  /^(?:sk-|gh[pousr]_|github_pat_|(?:akia|asia)[a-z0-9]{16}(?=$|-)|xox[abceprs]-|aiza[a-z0-9_-]{16,}|glpat-|npm_|pypi-|hf_|r8_|sq0[a-z]{3}-|pk_(?:live|test)_|rk_(?:live|test)_)|-(?:sk-(?:proj-|ant-|svcacct-|live|test|[a-z0-9]{16,})|(?:akia|asia)[a-z0-9]{16}(?=$|-)|xox[abceprs]-|aiza[a-z0-9_-]{16,}|glpat-)/i;
const RE_SECRET_SCHEME =
  /(?:^|[+_.-])(?:sk-(?:proj-|ant-|svcacct-|live|test|[a-z0-9]{10,64})|gh[pousr]_[a-z0-9_]{12,64}|github_pat_[a-z0-9_]{12,96}|xox[abceprs]-|glpat-|sq0[a-z]{3}-|aiza[a-z0-9_-]{12,64}|eyj[a-z0-9_-]{8,128}\.eyj)|(?:^|[^a-z0-9])(?:akia[a-z0-9]{16}|asia(?=[a-z0-9]{0,15}[0-9])[a-z0-9]{16})(?![a-z0-9])|(?:akia[a-z0-9]{16}|asia(?=[a-z0-9]{0,15}[0-9])[a-z0-9]{16})(?=https?|wss?|ftp|sftp|ssh|mcp|file|-scheme|$)/i;
function splitTagSchemePrefix(raw) {
  if (RE_SECRET_SCHEME.test(raw)) return ['', raw, true];
  const uIdx = raw.lastIndexOf('_');
  let k = uIdx >= 0 ? uIdx + 1 : 0;
  while (k < raw.length && /[0-9+.-]/.test(raw[k])) k += 1;
  if (raw.length - k < 2 || !/[A-Za-z]/.test(raw[k])) return null;
  return [raw.slice(0, k), raw.slice(k), false];
}
function isTagQuotedUriStart(str, pos, urlStart, limit = str.length) {
  if (pos >= limit) return -1;
  const openQ = str[pos];
  if (openQ !== "'" && openQ !== '"') return -1;
  let qStart = pos;
  while (qStart < limit && (str[qStart] === "'" || str[qStart] === '"')) qStart += 1;
  if (qStart >= limit || ' \t\n\r'.includes(str[qStart])) return -1;
  const c0 = str[qStart];
  if (',;)]}!?>'.includes(c0)) return -1;
  if (c0 === '<') {
    if (urlStart > 0 && str[urlStart - 1] === openQ && qStart === pos + 1) return -1;
  } else if (c0 === ':' || c0 === '.') {
    if (qStart + 1 >= limit || ' \t\n\r"\'<>.,;)]}!?'.includes(str[qStart + 1])) return -1;
  }
  return qStart;
}
function scanTagQuotedUriEnd(str, afterIdx, urlStart, qCache) {
  const qStart = isTagQuotedUriStart(str, afterIdx, urlStart);
  if (qStart < 0) return -1;
  const openQ = str[afterIdx];
  if (qStart >= qCache.end) {
    let q = qStart;
    while (q < str.length && !' \t\n\r<>'.includes(str[q])) q += 1;
    qCache.end = q;
    qCache.lastAt = rfindTagChar(str, 64, qStart, qCache.end);
    qCache.df = { c: -1, p: -1, t: -1, cl: -1 };
  }
  let qEnd = qStart;
  while (qEnd < qCache.end && str[qEnd] !== "'" && str[qEnd] !== '"') qEnd += 1;
  qEnd = splitBalancedTagUrlEnd(str, qStart, qEnd, Math.min(qCache.lastAt, qEnd - 1), null);
  if (qEnd <= qStart) return -1;
  let cq = qEnd;
  while (cq < qCache.end && (str[cq] === "'" || str[cq] === '"')) cq += 1;
  if (cq > qEnd && cq < qCache.end && hasTagCommentOrPipeDelimAfter(str, cq, qCache.end, qCache.df, true)) {
    const extEnd = splitBalancedTagUrlEnd(str, cq, qCache.end, qCache.lastAt, null);
    if (extEnd > cq) qEnd = extEnd;
  } else if (cq > qEnd && !(urlStart > 0 && str[urlStart - 1] === openQ)) {
    qEnd = cq;
  }
  return qEnd;
}
function isTagQuotedCredOrPath(qRest, allowBslash = false) {
  if (qRest.includes('@') || qRest.includes('/') || (allowBslash && qRest.includes('\\'))) return true;
  const ci = qRest.indexOf(':');
  if (ci >= 0 && ci + 1 < qRest.length) {
    const afterC = qRest.slice(ci + 1).replace(/['"]+$/, '');
    if (afterC && !/^\d{1,5}$/.test(afterC)) return true;
  }
  return false;
}
function isTagCommentCloseGt(s, gt, floor) {
  let k = gt;
  if (k > floor && s[k - 1] === '!') k -= 1;
  let d = 0;
  while (k > floor && s[k - 1] === '-') { k -= 1; d += 1; }
  return d >= 2;
}
function hasTagCommentOrPipeDelimAfter(s, pos, stop, failBox, allowTilde = false) {
  if (pos >= stop) return false;
  let p = pos;
  if (')]}'.includes(s[p])) {
    if (p < (failBox.clOk || 0)) return true;
    if (p < (failBox.cl || 0)) return false;
    while (p < stop && ')]}'.includes(s[p])) p += 1;
    if (p >= stop) {
      if (p > (failBox.cl || 0)) failBox.cl = p;
      return false;
    }
  }
  const ch = s[p];
  if (ch === '-') {
    if (p < (failBox.cOk || 0)) {
      if (p > pos && p > (failBox.clOk || 0)) failBox.clOk = p;
      return true;
    }
    if (p >= failBox.c) {
      let k = p;
      while (k < stop && s[k] === '-') k += 1;
      const dEnd = k;
      if (dEnd - p >= 2) {
        if (k < stop && s[k] === '!') k += 1;
        if (k < stop && (s[k] === '>' || s[k] === '~')) {
          while (k < stop && (s[k] === '>' || s[k] === '~')) k += 1;
          if (k < stop && !RE_TAG_AFTER_DELIM_SCHEME.test(s.slice(k, Math.min(stop, k + 13)))) {
            if (dEnd - 1 > (failBox.cOk || 0)) failBox.cOk = dEnd - 1;
            if (p > pos && p > (failBox.clOk || 0)) failBox.clOk = p;
            return true;
          }
        }
      }
      if (k > failBox.c) failBox.c = k;
    }
    if (p > pos && p > (failBox.cl || 0)) failBox.cl = p;
    return false;
  }
  if (ch === '|') {
    if (p < (failBox.pOk || 0)) {
      if (p > pos && p > (failBox.clOk || 0)) failBox.clOk = p;
      return true;
    }
    if (p >= failBox.p) {
      let k = p;
      while (k < stop && s[k] === '|') k += 1;
      const pEnd = k;
      if (k < stop && (s[k] === '>' || s[k] === '~')) {
        while (k < stop && (s[k] === '>' || s[k] === '~')) k += 1;
        if (k < stop && !RE_TAG_AFTER_DELIM_SCHEME.test(s.slice(k, Math.min(stop, k + 13)))) {
          if (pEnd > (failBox.pOk || 0)) failBox.pOk = pEnd;
          if (p > pos && p > (failBox.clOk || 0)) failBox.clOk = p;
          return true;
        }
      }
      if (k > failBox.p) failBox.p = k;
    }
    if (p > pos && p > (failBox.cl || 0)) failBox.cl = p;
    return false;
  }
  if (allowTilde && ch === '~') {
    if (p < (failBox.tOk || 0)) {
      if (p > pos && p > (failBox.clOk || 0)) failBox.clOk = p;
      return true;
    }
    if (p >= failBox.t) {
      let k = p;
      while (k < stop && s[k] === '~') k += 1;
      const tEnd = k;
      if (tEnd - p >= 2 && k < stop && !RE_TAG_AFTER_DELIM_SCHEME.test(s.slice(k, Math.min(stop, k + 13)))) {
        if (tEnd - 1 > (failBox.tOk || 0)) failBox.tOk = tEnd - 1;
        if (p > pos && p > (failBox.clOk || 0)) failBox.clOk = p;
        return true;
      }
      if (k > failBox.t) failBox.t = k;
    }
    if (p > pos && p > (failBox.cl || 0)) failBox.cl = p;
    return false;
  }
  if (p > pos && p > (failBox.cl || 0)) failBox.cl = p;
  return false;
}
const WHATWG_SPECIAL_PROTO_RE = /^(?:https?|wss?|ftp|file):$/i;
const BIDI_BLK_RE = /[\u0590-\u08ff\ufbb2-\ufbc1\ufe73\u{10800}-\u{10fff}\u{1e800}-\u{1efff}]/u;
const BIDI_NON_RAL_RE =
  /[\p{Mn}\u0606\u0607\u0609\u060a\u060c\u060e\u060f\u0660-\u066c\u06de\u06e9\u06f0-\u06f9\u07f6-\u07f9\u{1091f}\u{10b39}-\u{10b3f}\u{10d30}-\u{10d49}\u{10d6e}\u{10e60}-\u{10e7e}\u{10ed0}-\u{10ed8}\u{1eef0}\u{1eef1}]/u;
const BIDI_AN_RE = /[\u0660-\u0669\u066b\u066c\u{10d30}-\u{10d49}\u{10e60}-\u{10e7e}]/u;
const BIDI_LM_ON_RE = /[\u02b9\u02ba\u02c6-\u02cf\u02ec\u0374\u2e2f\ua67f\ua717-\ua71f\ua788]/;
const BIDI_U14_L_RE = /[\u061d\u0870-\u088e\u0898-\u089f\u08b5\u08c8-\u08d2\u0c3c\u0cbf\u0cc6\u0ece\u1810-\u1819\u1ac1-\u1ace\u1dfa\ufbc2\u{11a07}\u{11a08}\u{11c3f}]/u;

function isValidPunycodeBidi(body) {
  const d = body.lastIndexOf('-');
  const out = [];
  for (let j = 0; j < d; j += 1) out.push(body.charCodeAt(j));
  let n = 128, i = 0, bias = 72, idx = d > 0 ? d + 1 : 0;
  while (idx < body.length) {
    const oldi = i;
    for (let w = 1, k = 36; ; k += 36) {
      if (idx >= body.length) return false;
      const c = body.charCodeAt(idx++);
      const dig = c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : -1;
      if (dig < 0 || dig > Math.floor((0x7fffffff - i) / w)) return false;
      i += dig * w;
      const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (dig < t) break;
      w *= 36 - t;
    }
    let dt = oldi === 0 ? Math.floor((i - oldi) / 700) : (i - oldi) >> 1;
    dt += Math.floor(dt / (out.length + 1));
    let k2 = 0;
    while (dt > 455) { dt = Math.floor(dt / 35); k2 += 36; }
    bias = k2 + Math.floor((36 * dt) / (dt + 38));
    n += Math.floor(i / (out.length + 1));
    if (n > 0x10ffff) return false;
    i %= out.length + 1;
    out.splice(i++, 0, n);
  }
  if (!out.length) return false;
  let hasBidi = false, hasEn = false, hasAn = false, hasL = false, hasU14Rtl = false;
  for (let k = 0; k < out.length; k += 1) {
    const cp = out[k];
    const ch = String.fromCodePoint(cp);
    const inBlk = BIDI_BLK_RE.test(ch);
    const isAn = inBlk && BIDI_AN_RE.test(ch);
    const isU14 = BIDI_U14_L_RE.test(ch);
    const isRal = inBlk && !isU14 && !BIDI_NON_RAL_RE.test(ch);
    if (isRal || isAn) hasBidi = true;
    if ((cp >= 0x10f70 && cp <= 0x10f81) || (cp >= 0x10f86 && cp <= 0x10f89)) hasU14Rtl = true;
    if (isAn) hasAn = true;
    if ((cp >= 48 && cp <= 57) || (cp >= 0x6f0 && cp <= 0x6f9) || (cp >= 0x102e1 && cp <= 0x102fb)) hasEn = true;
    if (isU14 || (!inBlk && /[\p{L}\p{Mc}]/u.test(ch) && !BIDI_LM_ON_RE.test(ch))) hasL = true;
  }
  if (!hasBidi) return true;
  if (hasL || (hasEn && hasAn)) return false;
  const c0 = String.fromCodePoint(out[0]);
  if (!(BIDI_BLK_RE.test(c0) && !BIDI_NON_RAL_RE.test(c0))) return false;
  let e = out.length - 1;
  while (e >= 0) {
    const ch = String.fromCodePoint(out[e]);
    if (!/[\p{Mn}\p{Me}]/u.test(ch) || BIDI_U14_L_RE.test(ch)) break;
    e -= 1;
  }
  if (e < 0) return false;
  const ec = out[e], ce = String.fromCodePoint(ec);
  if (
    !(
      (BIDI_BLK_RE.test(ce) && !BIDI_NON_RAL_RE.test(ce)) ||
      BIDI_AN_RE.test(ce) ||
      (ec >= 48 && ec <= 57) ||
      (ec >= 0x6f0 && ec <= 0x6f9) ||
      (ec >= 0x102e1 && ec <= 0x102fb)
    )
  ) {
    return false;
  }
  if (hasU14Rtl) {
    const u = [];
    for (let k = 0; k < out.length; k += 1) {
      const cp = out[k];
      if (cp === 0x200c || cp === 0x200d || cp === 0x2d || (cp >= 0x10f70 && cp <= 0x10f89)) continue;
      const ch = String.fromCodePoint(cp);
      if (/[\p{Mn}\p{Me}]/u.test(ch) && !BIDI_U14_L_RE.test(ch)) continue;
      if (!u.includes(ch)) u.push(ch);
    }
    const pfx = hasAn ? '\u0627\u0660' : '\u0627';
    for (let k = 0; k < u.length; k += 8) {
      try {
        new URL(`https://${pfx}${u.slice(k, k + 8).join('')}\u0627.com/`);
      } catch {
        return false;
      }
    }
  }
  return true;
}

function classifyRedactedHostname(host, checkBidi = true) {
  if (!host) return 'invalid';
  if (host.startsWith('[')) return SAFE_IPV6_HOST_RE.test(host) ? 'ok' : 'invalid';
  if (!SAFE_DNS_HOST_CHARS_RE.test(host)) return 'invalid';
  const labels = host.split('.');
  for (const lbl of labels) {
    if (lbl.startsWith('xn--')) {
      if (lbl.length <= 4 || lbl.endsWith('-')) return 'invalid';
      if (checkBidi && !isValidPunycodeBidi(lbl.slice(4))) return 'invalid';
    }
  }
  if (host.length > 253 || RE_BARE_JWT_HOST.test(host)) return 'oversized';
  for (const lbl of labels) {
    if (
      lbl.length > 63 ||
      RE_SECRET_HOST_PREFIX.test(lbl) ||
      (lbl.includes('_') && lbl !== 'sophon_untrusted_document' && lbl !== '_fence_')
    ) {
      return 'oversized';
    }
  }
  return 'ok';
}

const RE_BEACON_TRIM = /^[\s\x85\ufeff]+|[\s\x85\ufeff]+$/g;

function redactSingleTarget(raw) {
  const s = String(raw || '')
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(RE_BEACON_TRIM, '');
  if (!s) return '[redacted]';
  if (s === '[redacted]' || s === '[redacted-target]') return s;
  const canonRedM = /^([A-Za-z][A-Za-z0-9+.-]{0,24}):\/\/\[redacted\]$/i.exec(s);
  if (canonRedM) {
    const sch = canonRedM[1];
    if (/^unc$/i.test(sch)) return 'UNC://[redacted]';
    const lowSch = sch.toLowerCase();
    return SAFE_URI_PROTOCOL_RE.test(`${lowSch}:`) && !RE_SECRET_SCHEME.test(lowSch) ? `${lowSch}://[redacted]` : '[redacted-target]';
  }
  if (s.startsWith('\\\\') || s.startsWith('//')) return 'UNC://[redacted]';
  const norm = /^(?:https?|wss?|ftp|sftp|ssh|mcp|file):/i.test(s)
    ? s.replace(/\\/g, '/').replace(/^([A-Za-z][A-Za-z0-9+.-]{1,24}):\/*/, '$1://')
    : /^[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2,}/i.test(s)
      ? s.replace(/\\/g, '/').replace(/^([A-Za-z][A-Za-z0-9+.-]{1,24}):\/+/, '$1://')
      : s;
  if (/^file:/i.test(norm)) return 'file://[redacted]';
  if (/^data:/i.test(norm)) return 'data:[redacted]';
  let parseNorm = norm;
  const schSep = norm.indexOf('://');
  if (schSep > 0) {
    const authStart = schSep + 3;
    let authEnd = norm.length;
    for (let i = authStart; i < norm.length; i += 1) {
      const ch = norm[i];
      if (ch === '/' || ch === '?' || ch === '#') {
        authEnd = i;
        break;
      }
    }
    const lastAt = norm.lastIndexOf('@', authEnd - 1);
    const hostStart = lastAt >= authStart ? lastAt + 1 : authStart;
    let hostPortRaw = norm.slice(hostStart, authEnd);
    if (!hostPortRaw || /[^\x21-\x7e]|%/.test(hostPortRaw)) return '[redacted-target]';
    if (hostPortRaw.endsWith(':') && (!hostPortRaw.startsWith('[') || hostPortRaw.endsWith(']:'))) {
      hostPortRaw = hostPortRaw.slice(0, -1);
    }
    if (!hostPortRaw || hostPortRaw.startsWith(':')) return '[redacted-target]';
    parseNorm = norm.slice(0, authStart) + hostPortRaw + norm.slice(authEnd);
  }
  try {
    const u = new URL(parseNorm);
    if (u.protocol && u.hostname) {
      if (!SAFE_URI_PROTOCOL_RE.test(u.protocol) || RE_SECRET_SCHEME.test(u.protocol.slice(0, -1))) return '[redacted-target]';
      const hostLower = u.hostname.toLowerCase();
      const hc = classifyRedactedHostname(hostLower, WHATWG_SPECIAL_PROTO_RE.test(u.protocol));
      if (hc === 'invalid') return '[redacted-target]';
      if (hc === 'oversized') return `${u.protocol}//[redacted]`;
      const safeHost = hostLower.replace(/SOPHON_UNTRUSTED_DOCUMENT/gi, '_fence_');
      return `${u.protocol}//${safeHost}${u.port ? `:${u.port}` : ''}`;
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
    .replace(RE_BEACON_TRIM, '');
  const labelMatch = /^([A-Za-z0-9_.-]{1,64}):\s+(.+)$/.exec(s);
  if (labelMatch && !BEACON_SCHEME_LABEL_RE.test(labelMatch[1])) {
    const safeLabel = labelMatch[1].replace(/SOPHON_UNTRUSTED_DOCUMENT/gi, '_FENCE_');
    return `${safeLabel}: ${redactSingleTarget(labelMatch[2])}`;
  }
  const arrowIdx = s.indexOf(' -> ');
  if (arrowIdx !== -1) {
    const lhs = s.slice(0, arrowIdx).replace(RE_BEACON_TRIM, '');
    if (lhs && !lhs.includes(':') && !lhs.startsWith('//') && !lhs.startsWith('\\\\')) {
      const part = lhs
        .slice(0, 120)
        .replace(/</g, '(')
        .replace(/>/g, ')')
        .replace(/SOPHON_UNTRUSTED_DOCUMENT/gi, '_FENCE_');
      const target = s.slice(arrowIdx + 4).replace(RE_BEACON_TRIM, '');
      return `${part} -> ${redactSingleTarget(target)}`;
    }
  }
  return redactSingleTarget(s);
}

const INVISIBLE_DISPLAY_RE =
  /[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f]|[\udb40][\udc00-\udc7f]/g;

export function stripInvisibleForDisplay(raw) {
  const s = String(raw ?? '');
  const wf = typeof s.toWellFormed === 'function' ? s.toWellFormed() : s;
  return wf.replace(INVISIBLE_DISPLAY_RE, '');
}

const DEFANG_SEG_EXACT = {
  https: 'hxxps',
  hxxps: 'hxxps',
  http: 'hxxp',
  hxxp: 'hxxp',
  ftp: 'fxp',
  fxp: 'fxp',
  file: 'fxle',
  fxle: 'fxle',
  ws: 'wxs',
  wxs: 'wxs',
  wss: 'wxss',
  wxss: 'wxss',
  sftp: 'sxtp',
  sxtp: 'sxtp',
  ssh: 'sxh',
  sxh: 'sxh',
  mcp: 'mxp',
  mxp: 'mxp',
};

function defangSchemeName(scheme) {
  const low = String(scheme || '').toLowerCase();
  if (low === 'unc') return 'UNC';
  if (Object.prototype.hasOwnProperty.call(DEFANG_SEG_EXACT, low)) return DEFANG_SEG_EXACT[low];
  if (low === 'file-scheme' || low === 'redacted-scheme') return low;
  if ((low.length > 25 && !(low.endsWith('-scheme') && low.length <= 32)) || RE_SECRET_SCHEME.test(low)) return 'redacted-scheme';
  if (low.endsWith('-scheme')) return low;
  const parts = low.split(/([+.-])/);
  const defSeg = (seg) => {
    if (!seg) return '';
    if (seg === 'unc') return 'unc';
    if (Object.prototype.hasOwnProperty.call(DEFANG_SEG_EXACT, seg)) return DEFANG_SEG_EXACT[seg];
    let o = seg.replace(/[aeiou]/g, 'x');
    if (o.length >= 2 && o[1] !== 'x') o = `${o[0]}x${o.slice(2)}`;
    else if (parts.length === 1 && o.length === 1) o = 'x';
    return o;
  };
  return parts.length > 1 ? parts.map((p, i) => (i % 2 === 1 ? p : defSeg(p))).join('') : defSeg(low);
}

const RE_TAG_URL_PREFIX =
  /(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):([\\/]{2,})|(?<![A-Za-z])(?:(https?|wss?|ftp|sftp|ssh|mcp|file):([\\/])(?![\\/])|(file):(?=[A-Za-z]:[\\/])|(https?|wss?|ftp|sftp|ssh|mcp|file):(?![\\/]))/gi;
const RE_TAG_ZERO_SLASH_OK =
  /^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?:[:/?#\\,;)\]}([{|]|$)|(?:\d{1,3}\.){3}\d{1,3}(?:[:/?#\\,;)\]}([{|]|$)|localhost(?:[:/?#\\,;)\]}([{|]|$)|(?!(?:javascript|vbscript|data|blob):)[^\s"'<>/?#:]{0,256}:[^\s"'<>/?#]+(?:[/\\]|[?#][^\s"'])|(?!(?:javascript|vbscript|data|blob):)(?:[^\s"'<>/?#:~][^\s"'<>/?#:]{0,255})?:[^\s"'<>/?#]+~|[^\s"'<>/?#:~]{0,256}~[^\s"'<>/?#]*(?:[/\\]|[?#][^\s"'])|(?!(?:javascript|vbscript|data|blob):)[^\s"'<>/?#:]{1,256}:[/\\]|\[[0-9A-Fa-f:.]{2,45}\])/i;
function cpLenSliceTag(s, a, b) {
  let c = 0;
  for (let i = a; i < b; i += 1) {
    const u = s.charCodeAt(i);
    if (u >= 0xd800 && u <= 0xdbff && i + 1 < b) {
      const v = s.charCodeAt(i + 1);
      if (v >= 0xdc00 && v <= 0xdfff) i += 1;
    }
    c += 1;
  }
  return c;
}
function getTagZeroSlashLastCue(str, afterIdx, runEnd, zState) {
  if (zState.runEnd !== runEnd) {
    zState.runEnd = runEnd;
    let lc = -1;
    let lt = -1;
    for (let k = runEnd - 1; k >= afterIdx; k -= 1) {
      const c = str[k];
      if (lt === -1 && c === '~') lt = k;
      if (lc === -1 && (c === '/' || c === '\\' || ((c === '?' || c === '#') && k + 1 < runEnd && str[k + 1] !== '"' && str[k + 1] !== "'"))) {
        lc = k;
      }
      if (lc !== -1 && lt !== -1) break;
    }
    zState.lastCue = lc;
    zState.lastTilde = lt;
    zState.nextStop = -2;
    zState.nextCol = -2;
    zState.nextTilde = -2;
    zState.nextNonHost = -2;
  }
  return zState.lastCue;
}
function hasTagLongZeroSlashCredOrTilde(str, afterIdx, runEnd, zState) {
  const st = zState || { runEnd: -1, lastCue: -1, lastTilde: -1, nextStop: -2, nextCol: -2, nextTilde: -2, nextNonHost: -2 };
  const lc = getTagZeroSlashLastCue(str, afterIdx, runEnd, st);
  const lt = st.lastTilde;
  if (lc <= afterIdx && lt <= afterIdx) return false;
  if (st.nextStop !== -1 && st.nextStop < afterIdx) {
    let sp = runEnd;
    for (let k = afterIdx; k < runEnd; k += 1) {
      const c = str[k];
      if (c === '/' || c === '\\' || c === '?' || c === '#') { sp = k; break; }
    }
    st.nextStop = sp;
  }
  if (st.nextCol !== -1 && st.nextCol < afterIdx) {
    const ci = str.indexOf(':', afterIdx);
    st.nextCol = ci !== -1 && ci < runEnd ? ci : -1;
  }
  if (st.nextTilde !== -1 && st.nextTilde < afterIdx) {
    const ti = str.indexOf('~', afterIdx);
    st.nextTilde = ti !== -1 && ti < runEnd ? ti : -1;
  }
  const stop = st.nextStop;
  const col = st.nextCol;
  const tilde = st.nextTilde;
  if (col !== -1 && col < stop) {
    if (col > afterIdx && col - afterIdx <= 10 && /^(?:javascript|vbscript|data|blob)$/i.test(str.slice(afterIdx, col))) {
      return false;
    }
    if (lc > col + 1 || (col + 1 < runEnd && (str[col + 1] === '/' || str[col + 1] === '\\'))) return true;
    if (str[afterIdx] !== '~' && lt > col + 1) return true;
  }
  if (tilde !== -1 && tilde < stop && lc > tilde) return true;
  if (stop > afterIdx && stop < runEnd && (str[stop] === '/' || str[stop] === '\\')) {
    if (st.nextNonHost !== -1 && st.nextNonHost < afterIdx) {
      let nh = runEnd;
      for (let k = afterIdx; k < runEnd; k += 1) {
        const cc = str.charCodeAt(k);
        if (!((cc >= 65 && cc <= 90) || (cc >= 97 && cc <= 122) || (cc >= 48 && cc <= 57) || cc === 45 || cc === 46)) { nh = k; break; }
      }
      st.nextNonHost = nh;
    }
    if (st.nextNonHost >= stop && /\.[A-Za-z]{2,}\.?$/.test(str.slice(Math.max(afterIdx, stop - 64), stop))) return true;
  }
  return false;
}
function hasTagPrecedingSpecialSchemeToken(str, idx) {
  let k = idx - 1;
  const lim = Math.max(0, idx - 260);
  while (k >= lim) {
    const ch = str[k];
    if (ch === ':') {
      return /(?<![A-Za-z])(?:https?|wss?|ftp|sftp|ssh|mcp|file)$/i.test(str.slice(Math.max(0, k - 8), k));
    }
    if (ch === '/' || ch === '\\' || ch === '?' || ch === '#' || ch === '"' || ch === "'" || ch === '<' || ch === '>' || ch === ')' || ch === ']' || ch === '}' || ch === '|' || /\s/.test(ch)) {
      return false;
    }
    k -= 1;
  }
  return false;
}
const RE_TAG_RAW_SCHEME_TRUNC =
  /(?<![A-Za-z])(?:(?:https?|wss?|ftp|sftp|ssh|mcp|file|javascript|vbscript|data|blob):|[A-Za-z][A-Za-z0-9+.-]+:\/\/)/i;
const RE_TAG_INNER_SCHEME = /^(?:(?:https?|wss?|ftp|sftp|ssh|mcp|file):|[A-Za-z][A-Za-z0-9+.-]+:[\\/]{2,}[^\s"'<>])/i;
const RE_TAG_AFTER_DELIM_SCHEME = /^(?:https?|wss?|ftp|sftp|ssh|mcp|file|mailto):/i;
const RE_TAG_INNER_ANGLE_URL =
  /^(?:<*(?:(?:!--|--)\|*|\|+))?(?:\/\/|\\\\|(?:https?|wss?|ftp|sftp|ssh|mcp|file):[\\/]|(?:jxvxscrxpt|vxscrxpt|dxtx|bxxb):|(?:javascript|vbscript|data|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:)|\[redacted-(?:target|url)\]|[A-Za-z][A-Za-z0-9+.-]+:[\\/]{2})/i;
const RE_TAG_SAFE_HTML_AT = /^(?:<(?:br|hr)\s*\/?>|<\/(?:p|div|span|a|td|th|li|code|pre|h[1-6])>)/i;
const RE_TAG_CHAIN_COLON_CONT = /^(\d{1,5}|\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\])(?=[<>])/i;
function isTagInnerAngleUrl(s, o, lim) {
  if (RE_TAG_INNER_ANGLE_URL.test(s.slice(o, Math.min(lim, o + 70)))) return true;
  if (o + 70 >= lim) return false;
  let p = o;
  while (p < lim && s[p] === '<') p += 1;
  if (p + 2 < lim && s[p] === '!' && s[p + 1] === '-' && s[p + 2] === '-') p += 3;
  else if (p + 1 < lim && s[p] === '-' && s[p + 1] === '-') p += 2;
  while (p < lim && s[p] === '|') p += 1;
  if (p >= lim) return false;
  if (RE_TAG_INNER_ANGLE_URL.test(s.slice(p, Math.min(lim, p + 70)))) return true;
  if (!((s[p] >= 'A' && s[p] <= 'Z') || (s[p] >= 'a' && s[p] <= 'z'))) return false;
  let q = p + 1;
  while (q < lim && /[A-Za-z0-9+.-]/.test(s[q])) q += 1;
  return q > p + 1 && q + 2 < lim && s[q] === ':' && (s[q + 1] === '/' || s[q + 1] === '\\') && (s[q + 2] === '/' || s[q + 2] === '\\');
}
const RE_TAG_OUTER_URL_BEFORE_ANGLE =
  /(?:(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):[\\/]{2,}|(?<![A-Za-z])(?:(?:https?|wss?|ftp|sftp|ssh|mcp|file):[\\/]*|(?:javascript|vbscript|data|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:))|(?<![A-Za-z0-9/\\])[\\/]{2,})/gi;
const RE_TAG_PROTO_REL = /(?<![A-Za-z0-9/\\])(?:\/+[\\/][\\/]*|\\+\/[\\/]*)/g;
const RE_TAG_UNC_PREFIX = /(?<![A-Za-z0-9/\\])\\{2,}/g;
const RE_TAG_DANGEROUS =
  /(?<![A-Za-z])(javascript|vbscript|data|blob)(?:[ \t\n\r\f\v\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]|&#0*58;?|&#x0*3a;?|&colon;)*(?::|&#0*58;?|&#x0*3a;?|&colon;)/gi;
const RE_TAG_PLAIN_HOST =
  /^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}|(?:\d{1,3}\.){3}\d{1,3}|localhost|\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]{1,44}\])(?::\d{1,5})?$/i;
const RE_TAG_PLACEHOLDER_HOST =
  /^(?:\[REDACTED:SOPHON-[A-Z0-9-]{2,24}#\d+\]|\[STRIPPED_INJECTION:[A-Z0-9_-]{2,32}#\d+\]|\[(?:redacted|local-path|defanged-uri:[a-z0-9+.-]+)\])$/i;
const RE_TAG_ALREADY_DEF_PREFIX =
  /(?:^|[^A-Za-z0-9])(?:(?:hxxps?|wxss?|fxp|fxle|sxtp|sxh|mxp|UNC|redacted-scheme|[a-z][a-z0-9+.-]{0,24}-scheme):\/\/|(?:javascript|vbscript|data|blob|jxvxscrxpt|vxscrxpt|dxtx|bxxb):)$/i;
const RE_TAG_DEF_HOST_DELIM =
  /^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}|(?:\d{1,3}\.){3}\d{1,3}|localhost)(?::\d{1,5})?[)\]}|]$/i;
const RE_TAG_DATA_SCHEME = /^(?:data|javascript|vbscript|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:)$/i;
const RE_TAG_STOP_SCAN = /[ \t\n\r"'<>]/g;

function isTagAtHostStart(s, idx, stop) {
  if (idx >= stop) return false;
  const ch = s[idx];
  const cp = ch.charCodeAt(0);
  if ((cp >= 48 && cp <= 57) || (cp >= 65 && cp <= 90) || (cp >= 97 && cp <= 122) || cp === 95) return true;
  if (ch === '%') return idx + 2 < stop && /[0-9A-Fa-f]{2}/.test(s.slice(idx + 1, idx + 3));
  if (ch === '[') return idx + 1 < stop && /[0-9A-Fa-f:]/.test(s[idx + 1]);
  if (ch === '/' || ch === '\\' || ((ch === '?' || ch === '#') && idx + 1 < stop) || (ch === ':' && idx + 1 < stop && s[idx + 1] >= '0' && s[idx + 1] <= '9')) return true;
  return cp >= 0xa0 && !/\s/.test(ch);
}

const RE_TAG_EMAIL_DOMAIN_ONLY = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;
const RE_TAG_AT_HOST_PREFIX =
  /^(?:\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]{1,44}(?:%[A-Za-z0-9._~-]{1,32})?\](?::\d{1,16})?|(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9_\p{L}\p{M}\p{N}])(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9_.\-\p{L}\p{M}\p{N}]){0,252}(?::\d{1,16})?)/u;

const RE_TAG_TRUNC_EMAIL_OK = /^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/;
const RE_TAG_TRUNC_EMAIL_BAD = /\.\.|[A-Za-z0-9-]{64}|^0x[0-9a-f]+$/i;

function hasTagAlphaSchemeRunBefore(str, idx) {
  if (idx <= 0 || !/[A-Za-z0-9+.-]/.test(str[idx - 1])) return false;
  let k = idx - 1;
  while (k >= 0 && /[A-Za-z0-9+.-]/.test(str[k])) {
    const c = str.charCodeAt(k);
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) return true;
    k -= 1;
  }
  return false;
}

function hasTagProtoRelHeadBefore(str, idx) {
  return idx > 0 && /[+.-]/.test(str[idx - 1]) && hasTagAlphaSchemeRunBefore(str, idx);
}

function hasTagSchemeBeforeColon(str, colonIdx) {
  let k = colonIdx - 1;
  let firstAlpha = -1;
  while (k >= 0 && /[A-Za-z0-9+.-]/.test(str[k])) {
    const c = str.charCodeAt(k);
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) firstAlpha = k;
    k -= 1;
  }
  return firstAlpha >= 0 && colonIdx - firstAlpha >= 2;
}

function isTagInAlphaSchemePrefix(str, idx) {
  if (idx <= 0) return false;
  const prev = str[idx - 1];
  if (prev < '0' || prev > '9') return false;
  let k = idx - 1;
  while (k >= 0 && /[A-Za-z0-9+.-]/.test(str[k])) k -= 1;
  const head = str[k + 1];
  return (head >= 'A' && head <= 'Z') || (head >= 'a' && head <= 'z');
}

function isTagNonEmailAtHost(s, atIdx, stop) {
  const start = atIdx + 1;
  if (start >= stop) return false;
  const m = RE_TAG_AT_HOST_PREFIX.exec(s.slice(start, Math.min(stop, start + 780)));
  if (!m) return false;
  const h = m[0];
  const atEnd = start + h.length;
  if (
    atEnd < stop &&
    s[atEnd] === '\u2026' &&
    RE_TAG_TRUNC_EMAIL_OK.test(h) &&
    /[A-Za-z]/.test(h) &&
    !RE_TAG_TRUNC_EMAIL_BAD.test(h)
  ) {
    return false;
  }
  if (h[0] === '[') return true;
  const checkDom = h.endsWith('.') ? h.slice(0, -1) : h;
  if (RE_TAG_EMAIL_DOMAIN_ONLY.test(checkDom)) return false;
  return /[^\x00-\x7f]/.test(h) || h.length >= 2;
}

function continuesTagCredAuthority(s, fromIdx, stop, memo = null) {
  if (fromIdx >= stop) return false;
  if (RE_TAG_AFTER_DELIM_SCHEME.test(s.slice(fromIdx, Math.min(stop, fromIdx + 12)))) return false;
  if (memo && memo.start !== -1 && memo.start <= fromIdx && fromIdx < memo.stop && memo.stop <= stop) {
    return memo.pos >= fromIdx && (memo.lastColonBeforeAt >= fromIdx || memo.hasTail || memo.lastNonEmailAt >= fromIdx);
  }
  let lastAt = -1;
  let lastColon = -1;
  let lastColonBeforeAt = -1;
  let lastNonEmailAt = -1;
  let bDepth = 0;
  let k = fromIdx;
  for (; k < stop; k += 1) {
    const ck = s[k];
    if (ck === '/' || ck === '\\' || ck === '?') break;
    if (ck === '#') {
      if (bDepth === 0 && lastAt >= fromIdx) break;
      continue;
    }
    if (ck === ']' && k + 1 < stop && s[k + 1] === '(') break;
    if (lastAt >= fromIdx && ',;()[]{}|'.includes(ck) && (RE_TAG_AFTER_DELIM_SCHEME.test(s.slice(k + 1, Math.min(stop, k + 13))) || RE_TAG_INNER_SCHEME.test(s.slice(k + 1, Math.min(stop, k + 70))))) break;
    if (ck === '[') bDepth += 1;
    else if (ck === ']') { if (bDepth > 0) bDepth -= 1; }
    else if (ck === ':') lastColon = k;
    else if (ck === '@' && isTagAtHostStart(s, k + 1, stop)) {
      lastAt = k;
      lastColonBeforeAt = lastColon;
      if (isTagNonEmailAtHost(s, k, stop)) lastNonEmailAt = k;
    }
  }
  const hasTail = k < stop && (s[k] === '/' || s[k] === '\\' || ((s[k] === '?' || s[k] === '#') && k + 1 < stop));
  if (memo) {
    memo.start = fromIdx;
    memo.stop = k;
    memo.pos = lastAt;
    memo.lastColonBeforeAt = lastColonBeforeAt;
    memo.hasTail = hasTail;
    memo.lastNonEmailAt = lastNonEmailAt;
  }
  return lastAt >= fromIdx && (lastColonBeforeAt >= fromIdx || hasTail || lastNonEmailAt >= fromIdx);
}

function rfindTagChar(s, code, start, end) {
  for (let k = end - 1; k >= start; k -= 1) {
    if (s.charCodeAt(k) === code) return k;
  }
  return -1;
}

function skipTagCloserChainEnd(s, start, lim, failBox = null, allowTilde = false, allowPunc = false) {
  if (failBox) {
    if (failBox.fLim !== lim || failBox.fPunc !== allowPunc) {
      failBox.f = -1;
      failBox.fLim = lim;
      failBox.fPunc = allowPunc;
    }
    if (start < failBox.f) return -1;
  }
  let pt = start;
  while (pt < lim) {
    const prev = pt;
    while (pt < lim && (')]|}'.includes(s[pt]) || (allowTilde && s[pt] === '~') || (allowPunc && ',;.!'.includes(s[pt])))) {
      if (s[pt] === ']' && pt + 1 < lim && s[pt + 1] === '(') {
        if (failBox && pt > failBox.f) failBox.f = pt;
        return -1;
      }
      pt += 1;
    }
    if (pt < lim && s[pt] === '[') {
      if (s.startsWith('[DEFANGED_DELIMITER]', pt)) { pt += 20; continue; }
      if (s.startsWith('[img:DEFANGED_DELIMITER]', pt)) { pt += 24; continue; }
    }
    if (pt < lim && s[pt] === '>') {
      while (pt < lim && s[pt] === '>') pt += 1;
      continue;
    }
    if (pt < lim && s[pt] === '<') {
      let g = pt + 1;
      while (g < lim && s[g] !== '>' && s[g] !== '<' && s[g] !== '"' && s[g] !== "'" && !'/\\?#'.includes(s[g])) {
        g += 1;
      }
      if (g < lim && s[g] === '>') {
        pt = g + 1;
        continue;
      }
      if (g < lim && s[g] === '<') {
        let cm = failBox ? failBox.cm : null;
        if (!failBox || !cm || failBox.cmLim !== lim || pt < failBox.cmBase) {
          const base = failBox && failBox.base !== undefined && failBox.base <= pt ? failBox.base : pt;
          cm = new Map();
          const stk = [];
          for (let p = base; p < lim; p += 1) {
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
            failBox.cmLim = lim;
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
  if (pt < lim && ('/\\'.includes(s[pt]) || ('?#'.includes(s[pt]) && pt + 1 < lim))) return pt;
  if (failBox && pt > failBox.f) failBox.f = pt;
  return -1;
}

function pipeTagGtCloserTailEnd(s, afterGt, lim, failBox = null) {
  return skipTagCloserChainEnd(s, afterGt, lim, failBox, true);
}

function pipeTagGtPathEndCached(s, pipeIdx, lim, failBox) {
  if (failBox.pfLim !== lim) {
    failBox.pf = -1;
    failBox.pfLim = lim;
  }
  if (pipeIdx < failBox.pf) return -1;
  let k = pipeIdx;
  while (k < lim && s[k] === '|') k += 1;
  if (k >= lim || s[k] !== '>') {
    if (k > failBox.pf) failBox.pf = k;
    return -1;
  }
  while (k < lim && s[k] === '>') k += 1;
  const r = skipTagCloserChainEnd(s, k, lim, failBox, true);
  if (r === -1 && failBox.f > failBox.pf) failBox.pf = failBox.f;
  return r;
}

function neutralizeTagEmbeddedAngles(s) {
  if (!s.includes('<') && !s.includes('>')) return s;
  const n = s.length;
  let out = '';
  let cur = 0;
  let i = 0;
  let nextUrlStart = -2;
  let nextUrlEnd = -2;
  let nextLt = -2;
  let nextGt = -2;
  const credMemo = { start: -1, stop: -1, pos: -1, lastColonBeforeAt: -1, hasTail: false, lastNonEmailAt: -1 };
  while (i < n) {
    while (i < n && (s[i] === ' ' || s[i] === '\t' || s[i] === '\n' || s[i] === '\r')) i += 1;
    const rStart = i;
    while (i < n && s[i] !== ' ' && s[i] !== '\t' && s[i] !== '\n' && s[i] !== '\r') i += 1;
    const rEnd = i;
    if (rEnd - rStart < 4) continue;
    let leadEnd = rStart;
    while (leadEnd < rEnd && s[leadEnd] === '<') leadEnd += 1;
    let urlSearchStart = rStart;
    let outerUrlStart = -1;
    let outerUrlEnd = -2;
    let outerHasLeadLt = false;
    let outerClosePos = rStart;
    let outerInAuth = true;
    let outerClosed = false;
    let ob = 0, op = 0, oc = 0;
    let oHostStart = rStart;
    let oHostDirty = false;
    let oFirstColon = -1;
    let oSawAt = false;
    let oCloserOkEnd = -1;
    let oDefangOkEnd = -1;
    let oNcPos = -1;
    let oPmPos = -1;
    let oPmOk = false;
    let oEmptyAuthEnd = -2;
    let runLastAt = -2;
    let runNextAt = -2;
    let runNextOrphanCol = -2;
    let runLastPathCue = -2;
    const pipeFailBox = { f: -1, base: rStart };
    credMemo.start = -1;
    let pos = Math.max(rStart + 1, leadEnd);
    if (nextLt !== -1 && nextLt < pos) nextLt = s.indexOf('<', pos);
    if (nextGt !== -1 && nextGt < pos) nextGt = s.indexOf('>', pos);
    const seekNextUrl = (from) => {
      if (nextUrlStart !== -1 && nextUrlStart < from) {
        RE_TAG_OUTER_URL_BEFORE_ANGLE.lastIndex = from;
        let um;
        let ns = -1;
        while ((um = RE_TAG_OUTER_URL_BEFORE_ANGLE.exec(s)) !== null) {
          if (um[1]) {
            const sp = splitTagSchemePrefix(um[1]);
            if (!sp) { RE_TAG_OUTER_URL_BEFORE_ANGLE.lastIndex = um.index + um[1].length + 1; continue; }
            ns = um.index + sp[0].length;
            break;
          }
          if (RE_TAG_DATA_SCHEME.test(um[0]) && isTagInAlphaSchemePrefix(s, um.index)) continue;
          ns = um.index;
          break;
        }
        nextUrlStart = um ? ns : -1;
        nextUrlEnd = um ? um.index + um[0].length : -1;
      }
    };
    const initOuter = (uStart, uEnd) => {
      outerUrlStart = uStart;
      outerUrlEnd = uEnd;
      outerHasLeadLt = uStart > rStart && s[uStart - 1] === '<';
      outerClosePos = uEnd;
      outerInAuth = !RE_TAG_DATA_SCHEME.test(s.slice(uStart, uEnd));
      outerClosed = false;
      ob = 0; op = 0; oc = 0;
      oHostStart = uEnd;
      oHostDirty = false;
      oFirstColon = -1;
      oSawAt = false;
      oCloserOkEnd = -1;
      oDefangOkEnd = -1;
      oNcPos = -1;
      oPmPos = -1;
      oPmOk = false;
      oEmptyAuthEnd = -2;
      oUpc = -1;
      oUpcEnd = -1;
      oCmtOkEnd = -1;
    };
    const getOuterEmptyAuthEnd = () => {
      if (oEmptyAuthEnd === -2) {
        if (outerUrlEnd > rStart && (s[outerUrlEnd - 1] === '/' || s[outerUrlEnd - 1] === '\\')) {
          const ek = pipeTagGtCloserTailEnd(s, outerUrlEnd, rEnd, pipeFailBox);
          oEmptyAuthEnd = ek > outerUrlEnd ? ek : -1;
        } else {
          oEmptyAuthEnd = -1;
        }
      }
      return oEmptyAuthEnd;
    };
    const isOuterHostDone = (idx) => {
      if (oHostDirty || idx <= oHostStart || idx - oHostStart > 260) return false;
      const pre = s.slice(oHostStart, idx);
      if (
        oHostStart === outerUrlEnd &&
        pre === '[redacted]' &&
        RE_TAG_ALREADY_DEF_PREFIX.test(s.slice(Math.max(rStart, outerUrlEnd - 16), outerUrlEnd))
      ) {
        return true;
      }
      return RE_TAG_PLAIN_HOST.test(pre) || RE_TAG_PLACEHOLDER_HOST.test(pre);
    };
    const canContAuthDelim = (posIdx) => {
      if (!outerInAuth) return false;
      if (posIdx < getOuterEmptyAuthEnd()) return true;
      if (runLastAt === -2) runLastAt = rfindTagChar(s, 64, rStart, rEnd);
      if (runLastAt <= posIdx) return false;
      return !(isOuterHostDone(posIdx) && !continuesTagCredAuthority(s, posIdx + 1, rEnd, credMemo));
    };
    const canOuterOrphanCloser = (posIdx) => {
      if (posIdx < oCloserOkEnd) return true;
      if (!outerInAuth || oFirstColon === -1 || isOuterHostDone(posIdx)) return false;
      if (
        !oHostDirty &&
        oFirstColon > oHostStart &&
        oFirstColon - oHostStart <= 63 &&
        posIdx - oFirstColon <= 6 &&
        /^[0-9]{1,5}$/.test(s.slice(oFirstColon + 1, posIdx)) &&
        /^[A-Za-z0-9-]+$/.test(s.slice(oHostStart, oFirstColon))
      ) {
        return false;
      }
      const ek = skipTagCloserChainEnd(s, posIdx, rEnd, pipeFailBox, true, true);
      if (ek !== -1) { oCloserOkEnd = ek; return true; }
      return false;
    };
    const outerHasMisTail = (posIdx) => {
      if (!(ob || op || oc) || posIdx + 1 >= rEnd) return false;
      if (oNcPos <= posIdx) { oNcPos = posIdx + 1; while (oNcPos < rEnd && ')]}'.includes(s[oNcPos])) oNcPos += 1; }
      if (oNcPos >= rEnd) return false;
      const nc = s[oNcPos];
      if (nc === '?') return oNcPos + 1 < rEnd && !'"\''.includes(s[oNcPos + 1]);
      if (nc === '|') return pipeTagGtPathEndCached(s, oNcPos, rEnd, pipeFailBox) !== -1;
      if (nc === '<' || nc === '>') return skipTagCloserChainEnd(s, oNcPos, rEnd, pipeFailBox, true) !== -1;
      if (',;.!'.includes(nc)) {
        if (oPmPos !== oNcPos) {
          oPmPos = oNcPos;
          let pk = oNcPos;
          while (pk < rEnd && ',;.!'.includes(s[pk])) pk += 1;
          oPmOk =
            pk < rEnd &&
            ('/\\'.includes(s[pk]) ||
              ('?#'.includes(s[pk]) && pk + 1 < rEnd && !'"\''.includes(s[pk + 1])) ||
              (s[pk] === '|' && pipeTagGtPathEndCached(s, pk, rEnd, pipeFailBox) !== -1) ||
              ((s[pk] === '<' ||
                s[pk] === '>' ||
                (s[pk] === '[' && (s.startsWith('[DEFANGED_DELIMITER]', pk) || s.startsWith('[img:DEFANGED_DELIMITER]', pk)))) &&
                skipTagCloserChainEnd(s, pk, rEnd, pipeFailBox, true) !== -1));
        }
        return oPmOk;
      }
      return !'"\''.includes(nc) && !RE_TAG_AFTER_DELIM_SCHEME.test(s.slice(oNcPos, Math.min(rEnd, oNcPos + 13)));
    };
    const oDelimFail = { c: -1, p: -1, t: -1, cl: -1 };
    let oUpc = -1;
    let oUpcEnd = -1;
    let oCmtOkEnd = -1;
    const isOuterOrphanComment = (posIdx) => {
      if (posIdx < oUpcEnd || posIdx < oCmtOkEnd) return true;
      if (posIdx + 1 < (oDelimFail.cl || 0)) return false;
      let pk = posIdx + 1;
      while (pk < rEnd && ')]}'.includes(s[pk])) pk += 1;
      const nextPipe = pk < rEnd && s[pk] === '|';
      if (!oSawAt && !(nextPipe && !outerInAuth)) {
        if (!outerInAuth || oFirstColon === -1 || isOuterHostDone(posIdx)) return false;
        if (
          !oHostDirty &&
          oFirstColon > oHostStart &&
          oFirstColon - oHostStart <= 63 &&
          posIdx - oFirstColon <= 6 &&
          /^[0-9]{1,5}$/.test(s.slice(oFirstColon + 1, posIdx)) &&
          /^[A-Za-z0-9-]+$/.test(s.slice(oHostStart, oFirstColon))
        ) {
          return false;
        }
      }
      if (!hasTagCommentOrPipeDelimAfter(s, pk, rEnd, oDelimFail, false)) {
        if (pk > posIdx + 1 && pk > oDelimFail.cl) oDelimFail.cl = pk;
        return false;
      }
      if (nextPipe) {
        oUpc = posIdx;
        oUpcEnd = pk;
      } else if (pk > oCmtOkEnd) {
        oCmtOkEnd = pk;
      }
      return true;
    };
    let oPipeEnd = -1;
    const isOuterOrphanPipeGt = (posIdx) => {
      if (outerInAuth && !oSawAt) {
        if (oFirstColon === -1 || isOuterHostDone(posIdx)) return false;
        if (
          !oHostDirty &&
          oFirstColon > oHostStart &&
          oFirstColon - oHostStart <= 63 &&
          posIdx - oFirstColon <= 6 &&
          /^[0-9]{1,5}$/.test(s.slice(oFirstColon + 1, posIdx)) &&
          /^[A-Za-z0-9-]+$/.test(s.slice(oHostStart, oFirstColon))
        ) {
          return false;
        }
      }
      if (posIdx >= oPipeEnd) {
        let pk = posIdx;
        while (pk < rEnd && s[pk] === '|') pk += 1;
        oPipeEnd = pk;
      }
      return (
        oPipeEnd < rEnd &&
        s[oPipeEnd] === '>' &&
        oPipeEnd + 1 < rEnd &&
        !RE_TAG_AFTER_DELIM_SCHEME.test(s.slice(oPipeEnd + 1, Math.min(rEnd, oPipeEnd + 14)))
      );
    };
    const advanceOuterClose = (limit) => {
      while (outerClosePos < limit && !outerClosed) {
        const ch = s[outerClosePos];
        if (ch === '"' || ch === "'") {
          if (outerClosePos === outerUrlEnd) {
            const qk = isTagQuotedUriStart(s, outerClosePos, outerUrlStart, rEnd);
            if (qk > outerClosePos) {
              outerClosePos = qk;
              oHostDirty = true;
              continue;
            }
          } else if (hasTagCommentOrPipeDelimAfter(s, outerClosePos + 1, rEnd, oDelimFail, false)) {
            oHostDirty = true;
            outerClosePos += 1;
            continue;
          }
          outerClosed = true;
          break;
        }
        if (outerInAuth) {
          if (ch === '@') {
            oHostStart = outerClosePos + 1;
            oHostDirty = false;
            oFirstColon = -1;
            oSawAt = true;
          } else if (ch === ':') {
            if (oFirstColon === -1) oFirstColon = outerClosePos;
          } else if (ch === '/' || ch === '\\' || ch === '?') {
            if (
              oFirstColon !== -1 &&
              !isOuterHostDone(outerClosePos) &&
              !(!oHostDirty && oFirstColon > oHostStart && oFirstColon - oHostStart <= 63 && outerClosePos - oFirstColon <= 6 && /^[0-9]{1,5}$/.test(s.slice(oFirstColon + 1, outerClosePos)) && /^[A-Za-z0-9-]+$/.test(s.slice(oHostStart, oFirstColon)))
            ) {
              oSawAt = true;
            }
            outerInAuth = false;
          } else if (ch === '#' && ob === 0) {
            if (!canContAuthDelim(outerClosePos)) {
              if (
                oFirstColon !== -1 &&
                !isOuterHostDone(outerClosePos) &&
                !(!oHostDirty && oFirstColon > oHostStart && oFirstColon - oHostStart <= 63 && outerClosePos - oFirstColon <= 6 && /^[0-9]{1,5}$/.test(s.slice(oFirstColon + 1, outerClosePos)) && /^[A-Za-z0-9-]+$/.test(s.slice(oHostStart, oFirstColon)))
              ) {
                oSawAt = true;
              }
              outerInAuth = false;
            } else oHostDirty = true;
          }
        }
        if (ch === '[') {
          const dLen = s.startsWith('[DEFANGED_DELIMITER]', outerClosePos)
            ? 20
            : s.startsWith('[img:DEFANGED_DELIMITER]', outerClosePos)
              ? 24
              : 0;
          if (dLen > 0) {
            const tokEnd = outerClosePos + dLen;
            if (tokEnd >= oDefangOkEnd) {
              const ek = skipTagCloserChainEnd(s, tokEnd, rEnd, pipeFailBox, true);
              if (ek > oDefangOkEnd) oDefangOkEnd = ek;
            }
            outerClosePos = tokEnd;
            oHostDirty = true;
            continue;
          }
          ob += 1;
        } else if (ch === ']') {
          if (ob > 0) ob -= 1;
          else if (
            (outerClosePos + 1 < rEnd && s[outerClosePos + 1] === '(') ||
            !(outerClosePos < oDefangOkEnd || canContAuthDelim(outerClosePos) || outerHasMisTail(outerClosePos) || canOuterOrphanCloser(outerClosePos) || isOuterOrphanComment(outerClosePos))
          ) {
            outerClosed = true;
            break;
          } else oHostDirty = true;
        } else if (ch === '(') op += 1;
        else if (ch === ')') {
          if (op > 0) op -= 1;
          else if (!(outerClosePos < oDefangOkEnd || canContAuthDelim(outerClosePos) || outerHasMisTail(outerClosePos) || canOuterOrphanCloser(outerClosePos) || isOuterOrphanComment(outerClosePos))) {
            outerClosed = true;
            break;
          } else oHostDirty = true;
        } else if (ch === '{') oc += 1;
        else if (ch === '}') {
          if (oc > 0) oc -= 1;
          else if (!(outerClosePos < oDefangOkEnd || canContAuthDelim(outerClosePos) || outerHasMisTail(outerClosePos) || canOuterOrphanCloser(outerClosePos) || isOuterOrphanComment(outerClosePos))) {
            outerClosed = true;
            break;
          } else oHostDirty = true;
        } else if (ch === '|' && !ob && !op && !oc) {
          if (
            outerClosePos >= oDefangOkEnd &&
            !canContAuthDelim(outerClosePos) &&
            pipeTagGtPathEndCached(s, outerClosePos, rEnd, pipeFailBox) === -1 &&
            !isOuterOrphanPipeGt(outerClosePos)
          ) {
            outerClosed = true;
            break;
          }
          oHostDirty = true;
        }
        outerClosePos += 1;
      }
    };
    const ensureOuterUrl = (targetIdx) => {
      if (outerUrlEnd === -2) {
        seekNextUrl(urlSearchStart);
        if (nextUrlStart !== -1 && nextUrlEnd <= rEnd) initOuter(nextUrlStart, nextUrlEnd);
        else outerUrlEnd = -1;
      }
      while (outerUrlEnd !== -1 && outerUrlEnd <= targetIdx) {
        seekNextUrl(outerClosePos);
        const cap = nextUrlStart !== -1 && nextUrlStart < targetIdx ? nextUrlStart : targetIdx;
        advanceOuterClose(cap);
        if (outerClosed) {
          seekNextUrl(outerClosePos + 1);
          if (nextUrlStart !== -1 && nextUrlEnd <= targetIdx) {
            initOuter(nextUrlStart, nextUrlEnd);
            continue;
          }
          break;
        }
        if (nextUrlStart !== -1 && nextUrlStart < targetIdx) {
          if (outerInAuth && nextUrlEnd <= targetIdx) {
            initOuter(nextUrlStart, nextUrlEnd);
            continue;
          }
          seekNextUrl(nextUrlEnd);
          advanceOuterClose(targetIdx);
          if (outerClosed) continue;
        }
        break;
      }
    };
    const RE_TAG_CHAIN_TOK = /^(?:\(\/?_INST_\)|\(\(\/?_SYS_\)\)|\[DEFANGED_DELIMITER\]|\[defanged-uri:[a-z0-9+.-]+\]|[\[(<]\s*(?:\/\s*)?INST\s*[\])>]|<{2,}\s*(?:\/\s*)?SYS\s*>{2,})/i;
    const RE_TAG_DIR_EXEMPT = /^(?:\d{1,5}(?:[)\]}|<>"']|$)|\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\](?:[)\]}|<>"']|$))/i;
    const RE_TAG_IN_EXEMPT = /^\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\](?:[)\]}|<>"']|$)/i;
    const hasDirectCol = (pIdx) =>
      pIdx < rEnd &&
      s[pIdx] === ':' &&
      pIdx + 1 < rEnd &&
      !'/\\?#)]}|'.includes(s[pIdx + 1]) &&
      !RE_TAG_DIR_EXEMPT.test(s.slice(pIdx + 1, Math.min(rEnd, pIdx + 48)));
    let oaS = -1, oaE = -1, oaHit = -1, oaHnt = -1, oaAll = -1, oaUncl = false, oaUs = -1, oaNg = -2, oaNl = -2, oaNgF = -1, oaNlF = -1;
    const hasOrphanColAfter = (pIdx, allowNoTail = false) => {
      if (pIdx >= rEnd || !'<>([:'.includes(s[pIdx])) return false;
      if (oaS !== -1 && oaS <= pIdx && pIdx < oaE) {
        const effH = allowNoTail ? Math.max(oaHit, oaHnt) : oaHit;
        if (!oaUncl || pIdx < oaUs) return effH >= pIdx;
        if (oaAll < pIdx) return false;
        if (effH >= pIdx) return true;
      }
      let k = pIdx;
      let hit = -1;
      let hitNoTail = -1;
      let hitAll = -1;
      let endedUncl = false;
      let unclStart = -1;
      while (k < rEnd) {
        const ch = s[k];
        if (ch === '>') {
          while (k < rEnd && s[k] === '>') k += 1;
          continue;
        }
        if (ch === ':') {
          if (hasDirectCol(k)) {
            hit = k;
            if (k > hitAll) hitAll = k;
            break;
          }
          const cm = RE_TAG_CHAIN_COLON_CONT.exec(s.slice(k + 1, Math.min(rEnd, k + 48)));
          if (cm) {
            k += 1 + cm[1].length;
            continue;
          }
          break;
        }
        if (ch === '(' || ch === '[' || ch === '<') {
          const dm = RE_TAG_CHAIN_TOK.exec(s.slice(k, Math.min(rEnd, k + 32)));
          if (dm) {
            k += dm[0].length;
            continue;
          }
        }
        if (ch !== '<') break;
        let o = k;
        while (o < rEnd && s[o] === '<') o += 1;
        if (o < rEnd && isTagInnerAngleUrl(s, o, rEnd)) {
          if (oaNg === -2 || o < oaNgF || (oaNg !== -1 && o > oaNg)) { oaNgF = o; oaNg = s.indexOf('>', o); }
          if (oaNl === -2 || o < oaNlF || (oaNl !== -1 && o > oaNl)) { oaNlF = o; oaNl = s.indexOf('<', o); }
          const gt = oaNg;
          const lt = oaNl;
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
              (s[m + 1] === '<' || !RE_TAG_IN_EXEMPT.test(s.slice(m + 1, Math.min(rEnd, m + 48))))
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
        endedUncl = true;
        unclStart = k;
        k = m;
        break;
      }
      if (!endedUncl && k < rEnd) {
        let tailAuthCol = false;
        let tailAuthColNoTail = false;
        if (k > pIdx && !isTagInnerAngleUrl(s, k, rEnd) && !RE_TAG_AFTER_DELIM_SCHEME.test(s.slice(k, Math.min(rEnd, k + 13)))) {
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
          if (hasC) {
            const hasPathTail =
              t < rEnd &&
              ('/\\'.includes(s[t]) ||
                ('?#'.includes(s[t]) && t + 1 < rEnd) ||
                (s[t] === '|' && pipeTagGtPathEndCached(s, t, rEnd, pipeFailBox) !== -1) ||
                ((s[t] === '>' || s[t] === '<' || s[t] === '[') && skipTagCloserChainEnd(s, t, rEnd, pipeFailBox, true) !== -1));
            let se = t;
            for (let c = t - 1; c >= k; c -= 1) {
              if (s[c] === ':') {
                const sg = s.slice(c + 1, se);
                if (sg && !/^\d{1,5}$/.test(sg) && !RE_TAG_IN_EXEMPT.test(s.slice(c + 1, Math.min(rEnd, c + 48)))) {
                  if (hasPathTail) tailAuthCol = true;
                  else tailAuthColNoTail = true;
                  break;
                }
                se = c;
              }
            }
          }
        }
        if (tailAuthColNoTail) hitNoTail = k;
        if (
          hasDirectCol(k) ||
          tailAuthCol ||
          (k > pIdx &&
            (s[k] === '/' ||
              s[k] === '\\' ||
              ((s[k] === '?' || s[k] === '#') && k + 1 < rEnd) ||
              (s[k] === '|' && pipeTagGtPathEndCached(s, k, rEnd, pipeFailBox) !== -1)))
        ) {
          hit = k;
          if (k > hitAll) hitAll = k;
        }
      }
      if (k > oaE || oaS === -1 || (oaUncl && (!endedUncl || unclStart > oaUs))) {
        oaS = pIdx;
        oaE = k;
        oaHit = hit;
        oaHnt = hitNoTail;
        oaAll = hitAll;
        oaUncl = endedUncl;
        oaUs = unclStart;
      }
      const effHit = allowNoTail ? Math.max(hit, hitNoTail) : hit;
      return effHit >= pIdx;
    };
    let runCloseMap = null;
    let runGtEndMap = null;
    const getRunCloseGt = (ltPos) => {
      if (runCloseMap === null) {
        runCloseMap = new Map();
        runGtEndMap = new Map();
        const stk = [];
        for (let p = rStart; p < rEnd; ) {
          const pc = s.charCodeAt(p);
          if (pc === 60) { stk.push(p); p += 1; }
          else if (pc === 62) {
            let ge = p;
            while (ge < rEnd && s.charCodeAt(ge) === 62) ge += 1;
            for (let q = p; q < ge && stk.length > 0; q += 1) {
              runCloseMap.set(stk.pop(), q);
              runGtEndMap.set(q, ge);
            }
            p = ge;
          } else p += 1;
        }
      }
      return runCloseMap.has(ltPos) ? runCloseMap.get(ltPos) : -1;
    };
    const hasSplitPathAfter = (pIdx) =>
      pIdx < rEnd &&
      (s[pIdx] === '/' ||
        s[pIdx] === '\\' ||
        ((s[pIdx] === '?' || s[pIdx] === '#') && pIdx + 1 < rEnd) ||
        (s[pIdx] === '|' && pipeTagGtPathEndCached(s, pIdx, rEnd, pipeFailBox) !== -1));
    let ocS = -1, ocE = -1, ocLastBad = -1;
    const hasOrphanColInAuth = (fromP) => {
      if (fromP >= rEnd) return false;
      if (ocS !== -1 && ocS <= fromP && fromP < ocE) return ocLastBad >= fromP;
      let k = fromP;
      while (k < rEnd && !'/\\?#)]}|<>@"\''.includes(s[k])) k += 1;
      let segEnd = k;
      let lastBad = -1;
      for (let c = k - 1; c >= fromP; c -= 1) {
        if (s[c] === ':') {
          const seg = s.slice(c + 1, segEnd);
          const isPh = RE_TAG_IN_EXEMPT.test(s.slice(c + 1, Math.min(rEnd, c + 48)));
          const isPort = /^\d{1,5}$/.test(seg) && !(segEnd === k && k < rEnd && '/\\?#'.includes(s[k]));
          if (seg && !isPh && !isPort) {
            lastBad = c;
            break;
          }
          segEnd = c;
        }
      }
      ocS = fromP; ocE = k; ocLastBad = lastBad;
      return lastBad >= fromP;
    };
    while ((nextLt !== -1 && nextLt < rEnd) || (nextGt !== -1 && nextGt < rEnd)) {
      const hasLt = nextLt !== -1 && nextLt < rEnd;
      const hasGt = nextGt !== -1 && nextGt < rEnd;
      if (hasGt && (!hasLt || nextGt < nextLt)) {
        const gt = nextGt;
        let gEnd = gt;
        while (gEnd < rEnd && s[gEnd] === '>') gEnd += 1;
        ensureOuterUrl(gt);
        const hasOuterUrl = outerUrlEnd !== -1 && outerUrlEnd <= gt && !outerClosed;
        let neutralizedGt = false;
        if (hasOuterUrl) {
          const isPipeGt = gt > rStart && s[gt - 1] === '|';
          const rawPTailGt = gEnd < rEnd && (isPipeGt || !outerHasLeadLt || ob || op || oc) ? pipeTagGtCloserTailEnd(s, gEnd, rEnd, pipeFailBox) : -1;
          const pTailGt = rawPTailGt !== -1 && (rawPTailGt > gEnd || isPipeGt) ? rawPTailGt : -1;
          if (pTailGt !== -1) {
            let pStart = gt;
            if (isPipeGt) {
              const pFloor = Math.max(cur, outerUrlEnd);
              while (pStart > pFloor && s[pStart - 1] === '|') pStart -= 1;
              if (oUpc >= pFloor && oUpcEnd === pStart) pStart = oUpc;
            }
            out += s.slice(cur, pStart) + '~'.repeat(cpLenSliceTag(s, pStart, pTailGt));
            cur = pTailGt;
            outerClosePos = pTailGt;
            outerInAuth = false;
            gEnd = pTailGt;
            neutralizedGt = true;
          } else if (outerInAuth) {
            if (!isTagInnerAngleUrl(s, gEnd, rEnd) || hasOrphanColAfter(gEnd)) {
              const orphanAfterGt = hasOrphanColAfter(gEnd) || hasSplitPathAfter(gEnd);
              const noContGt = gEnd === rEnd || (!continuesTagCredAuthority(s, gEnd, rEnd, credMemo) && !orphanAfterGt);
              const alreadyDefExempt =
                noContGt &&
                RE_TAG_ALREADY_DEF_PREFIX.test(s.slice(Math.max(rStart, outerUrlEnd - 16), outerUrlEnd)) &&
                (s.slice(outerUrlEnd, gt) === '[redacted]' ||
                  (gt > outerUrlEnd &&
                    !s.slice(outerUrlEnd, gt).includes('@') &&
                    RE_TAG_DEF_HOST_DELIM.test(s.slice(outerUrlEnd, gt))));
              if (!alreadyDefExempt) {
                if (runLastAt === -2) runLastAt = rfindTagChar(s, 64, rStart, rEnd);
                const tailLen = gt - outerUrlEnd;
                const tailStr = tailLen > 0 && tailLen <= 260 ? s.slice(outerUrlEnd, gt) : '';
                const isPlainBefore = Boolean(tailStr) && (RE_TAG_PLAIN_HOST.test(tailStr) || RE_TAG_PLACEHOLDER_HOST.test(tailStr));
                const isCommentCloseGt = isTagCommentCloseGt(s, gt, outerUrlEnd);
                const orphanGt =
                  (!outerHasLeadLt || isCommentCloseGt || isPipeGt) &&
                  gEnd < rEnd &&
                  (orphanAfterGt || (!isPlainBefore && (oSawAt || oFirstColon !== -1 || tailStr.includes(':') || hasOrphanColInAuth(gEnd))));
                if (orphanGt || (runLastAt > gt && !(isPlainBefore && noContGt))) {
                  let pStart = gt;
                  if (isPipeGt) {
                    const pFloor = Math.max(cur, outerUrlEnd);
                    while (pStart > pFloor && s[pStart - 1] === '|') pStart -= 1;
                    if (oUpc >= pFloor && oUpcEnd === pStart) pStart = oUpc;
                  }
                  out += s.slice(cur, pStart) + '~'.repeat(gEnd - pStart);
                  cur = gEnd;
                  outerClosePos = gEnd;
                  neutralizedGt = true;
                }
              }
            }
          } else if ((!outerHasLeadLt || isTagCommentCloseGt(s, gt, outerUrlEnd) || isPipeGt) && gEnd < rEnd) {
            let pStart = gt;
            if (isPipeGt) {
              const pFloor = Math.max(cur, outerUrlEnd);
              while (pStart > pFloor && s[pStart - 1] === '|') pStart -= 1;
              if (oUpc >= pFloor && oUpcEnd === pStart) pStart = oUpc;
            }
            out += s.slice(cur, pStart) + '~'.repeat(gEnd - pStart);
            cur = gEnd;
            outerClosePos = gEnd;
            neutralizedGt = true;
          }
        }
        if (!neutralizedGt && outerUrlEnd !== -1 && outerUrlEnd <= gEnd) {
          urlSearchStart = gEnd;
          outerUrlEnd = -2;
        }
        pos = gEnd;
        if (nextLt !== -1 && nextLt < pos) nextLt = s.indexOf('<', pos);
        if (nextGt !== -1 && nextGt < pos) nextGt = s.indexOf('>', pos);
        continue;
      }
      const j = nextLt;
      let openEnd = j;
      while (openEnd < rEnd && s[openEnd] === '<') openEnd += 1;
      ensureOuterUrl(j);
      const hasOuterUrl = outerUrlEnd !== -1 && outerUrlEnd <= j && !outerClosed;
      const inOuterPath = hasOuterUrl && !outerInAuth;
      nextLt = s.indexOf('<', openEnd);
      if (nextGt !== -1 && nextGt < openEnd) nextGt = s.indexOf('>', openEnd);
      let nestedClosedGt = -1;
      if (nextGt !== -1 && nextGt < rEnd && (openEnd > j + 1 || (nextLt !== -1 && nextLt < nextGt))) {
        nestedClosedGt = getRunCloseGt(j);
      }
      if (nestedClosedGt === -1 && (nextGt === -1 || nextGt >= rEnd || (nextLt !== -1 && nextLt < nextGt))) {
        let neutralizedLt = false;
        if (
          hasOuterUrl &&
          openEnd < rEnd &&
          (inOuterPath || !isTagInnerAngleUrl(s, openEnd, rEnd))
        ) {
          if (runLastAt === -2) runLastAt = rfindTagChar(s, 64, rStart, rEnd);
          if (runLastPathCue === -2) {
            runLastPathCue = -1;
            for (let k = rEnd - 1; k >= rStart; k -= 1) {
              const c = s[k];
              if (c === '/' || c === '\\' || ((c === '?' || c === '#') && k + 1 < rEnd)) { runLastPathCue = k; break; }
            }
          }
          const tailLen = j - outerUrlEnd;
          const tailStr = tailLen > 0 && tailLen <= 260 ? s.slice(outerUrlEnd, j) : '';
          const isPlainBefore =
            Boolean(tailStr) &&
            (RE_TAG_PLAIN_HOST.test(tailStr) ||
              RE_TAG_PLACEHOLDER_HOST.test(tailStr) ||
              (tailStr === '[redacted]' && RE_TAG_ALREADY_DEF_PREFIX.test(s.slice(Math.max(rStart, outerUrlEnd - 16), outerUrlEnd))));
          if (
            inOuterPath ||
            runLastAt >= openEnd ||
            runLastPathCue >= openEnd ||
            hasOrphanColAfter(j) ||
            (!isPlainBefore && ((nextGt !== -1 && nextGt < rEnd) || oFirstColon !== -1 || tailStr.includes(':') || hasOrphanColInAuth(openEnd)))
          ) {
            if (nextLt !== -1 && nextLt < rEnd) {
              let repU = '';
              for (let k = j; k < nextLt; k += 1) {
                const c = s[k];
                if (outerInAuth && (c === '/' || c === '\\' || c === '?' || (c === '#' && runLastAt <= k))) {
                  outerInAuth = false;
                }
                repU += '<>/\\?#()[]{}|"\''.includes(c) ? '~' : c;
              }
              out += s.slice(cur, j) + repU;
              cur = nextLt;
              outerClosePos = nextLt;
              pos = nextLt;
              neutralizedLt = true;
            } else {
              let qLim = rEnd;
              while (qLim > openEnd && '\'")]}|'.includes(s[qLim - 1])) qLim -= 1;
              let needSan = false, ub = 0, up = 0, uc = 0;
              for (let k = openEnd; k < qLim; k += 1) {
                const c = s[k];
                if (c === '"' || c === "'" || c === '|') { needSan = true; break; }
                if (c === '[') ub += 1;
                else if (c === ']') { if (ub > 0) ub -= 1; else { needSan = true; break; } }
                else if (c === '(') up += 1;
                else if (c === ')') { if (up > 0) up -= 1; else { needSan = true; break; } }
                else if (c === '{') uc += 1;
                else if (c === '}') { if (uc > 0) uc -= 1; else { needSan = true; break; } }
              }
              if (needSan) {
                let repQ = '~'.repeat(openEnd - j);
                ub = up = uc = 0;
                for (let k = openEnd; k < qLim; k += 1) {
                  const c = s[k];
                  if (c === '<' || c === '>' || c === '"' || c === "'" || c === '|') repQ += '~';
                  else if (c === '[') { ub += 1; repQ += c; }
                  else if (c === ']') { if (ub > 0) { ub -= 1; repQ += c; } else repQ += '~'; }
                  else if (c === '(') { up += 1; repQ += c; }
                  else if (c === ')') { if (up > 0) { up -= 1; repQ += c; } else repQ += '~'; }
                  else if (c === '{') { uc += 1; repQ += c; }
                  else if (c === '}') { if (uc > 0) { uc -= 1; repQ += c; } else repQ += '~'; }
                  else repQ += c;
                }
                out += s.slice(cur, j) + repQ;
                cur = qLim;
                outerClosePos = qLim;
                pos = qLim;
              } else {
                out += s.slice(cur, j) + '~'.repeat(openEnd - j);
                cur = openEnd;
                outerClosePos = openEnd;
                pos = openEnd;
              }
              neutralizedLt = true;
            }
          }
        }
        if (!neutralizedLt) {
          if (outerUrlEnd !== -1 && outerUrlEnd <= openEnd) {
            urlSearchStart = openEnd;
            outerUrlEnd = -2;
          }
          pos = openEnd;
        }
        continue;
      }
      const closeGt = nestedClosedGt !== -1 ? nestedClosedGt : nextGt;
      let gEnd;
      if (nestedClosedGt !== -1) {
        gEnd = runGtEndMap.get(closeGt);
      } else {
        gEnd = closeGt;
        while (gEnd < rEnd && s[gEnd] === '>') gEnd += 1;
      }
      const isInnerUrl = isTagInnerAngleUrl(s, openEnd, closeGt);
      if (hasOuterUrl) {
        let hasInnerAt = false;
        if (closeGt > openEnd) {
          if (runLastAt === -2) runLastAt = rfindTagChar(s, 64, rStart, rEnd);
          if (runLastAt >= openEnd) {
            if (runNextAt !== -1 && runNextAt < openEnd) runNextAt = s.indexOf('@', openEnd);
            hasInnerAt = runNextAt !== -1 && runNextAt < closeGt;
          }
        }
        const tailLen = j - outerUrlEnd;
        const tailStr = tailLen > 0 && tailLen <= 260 ? s.slice(outerUrlEnd, j) : '';
        const isPlainBefore =
          Boolean(tailStr) &&
          (RE_TAG_PLAIN_HOST.test(tailStr) ||
            RE_TAG_PLACEHOLDER_HOST.test(tailStr) ||
            (tailStr === '[redacted]' && RE_TAG_ALREADY_DEF_PREFIX.test(s.slice(Math.max(rStart, outerUrlEnd - 16), outerUrlEnd))));
        let hasPipeGtPath = false;
        let pipeGtTail = -1;
        if (!isInnerUrl && gEnd < rEnd) {
          const rawPgt = pipeTagGtCloserTailEnd(s, gEnd, rEnd, pipeFailBox);
          const isTagPipeGt = closeGt > openEnd && s[closeGt - 1] === '|';
          if (rawPgt !== -1 && (rawPgt > gEnd || isTagPipeGt)) pipeGtTail = rawPgt;
          if (isTagPipeGt) {
            if (runLastPathCue === -2) {
              runLastPathCue = -1;
              for (let k = rEnd - 1; k >= rStart; k -= 1) {
                const c = s[k];
                if (c === '/' || c === '\\' || ((c === '?' || c === '#') && k + 1 < rEnd)) { runLastPathCue = k; break; }
              }
            }
            hasPipeGtPath = pipeGtTail !== -1 || runLastPathCue >= openEnd;
          } else {
            hasPipeGtPath = pipeGtTail !== -1;
          }
        }
        let hasInnerOrphanCol = false;
        if (!isInnerUrl && !inOuterPath && closeGt > openEnd) {
          if (runNextOrphanCol !== -1 && runNextOrphanCol < openEnd) {
            let ic = s.indexOf(':', openEnd);
            runNextOrphanCol = -1;
            while (ic !== -1 && ic < rEnd) {
              if (
                ic + 1 < rEnd &&
                !'/\\?#)]}|>'.includes(s[ic + 1]) &&
                !RE_TAG_IN_EXEMPT.test(s.slice(ic + 1, Math.min(rEnd, ic + 48)))
              ) {
                runNextOrphanCol = ic;
                break;
              }
              ic = s.indexOf(':', ic + 1);
            }
          }
          hasInnerOrphanCol = runNextOrphanCol !== -1 && runNextOrphanCol + 1 < closeGt;
        }
        const isSafeHtml = nestedClosedGt === -1 && RE_TAG_SAFE_HTML_AT.test(s.slice(j, Math.min(gEnd, j + 16)));
        const noCont =
          gEnd === rEnd ||
          (!continuesTagCredAuthority(s, gEnd, rEnd, credMemo) &&
            (inOuterPath || (!hasSplitPathAfter(gEnd) && !hasOrphanColAfter(gEnd, !isSafeHtml) && (isSafeHtml || !hasOrphanColInAuth(gEnd)))));
        const innerUrlStandAlone =
          isInnerUrl && !inOuterPath && (isPlainBefore || !hasInnerAt) && noCont;
        const hasCredCol = !inOuterPath && !isPlainBefore && (oFirstColon !== -1 || tailStr.includes(':'));
        if (
          !innerUrlStandAlone &&
          (inOuterPath || gEnd < rEnd || hasInnerAt || hasCredCol || hasInnerOrphanCol || hasPipeGtPath) &&
          !(!inOuterPath && isPlainBefore && !hasInnerAt && !hasInnerOrphanCol && !hasPipeGtPath && noCont)
        ) {
          const effGEnd = pipeGtTail !== -1 ? pipeGtTail : gEnd;
          const innerAt = hasInnerAt ? rfindTagChar(s, 64, openEnd, closeGt) : -1;
          let rep = '';
          if (hasInnerAt) {
            for (let k = j; k < innerAt; k += 1) {
              const c = s[k];
              rep += '<>/\\?#()[]{}|:"\''.includes(c) ? '~' : c;
            }
            for (let k = innerAt; k < closeGt; k += 1) {
              const c = s[k];
              if (outerInAuth && k > innerAt && (c === '/' || c === '\\' || c === '?' || (c === '#' && runLastAt <= k))) {
                outerInAuth = false;
              }
              rep += '<>()[]{}|"\''.includes(c) ? '~' : c;
            }
            for (let k = closeGt; k < effGEnd; k += 1) rep += '~';
          } else {
            for (let k = j; k < effGEnd; k += 1) {
              const c = s[k];
              if (
                outerInAuth &&
                k >= openEnd &&
                k < closeGt &&
                (c === '\\' || c === '?' || (c === '/' && k + 1 < closeGt) || (c === '#' && runLastAt <= k))
              ) {
                outerInAuth = false;
              }
              rep += '<>/\\?#()[]{}|:"\''.includes(c) ? '~' : c;
            }
          }
          if (pipeGtTail !== -1) outerInAuth = false;
          out += s.slice(cur, j) + rep;
          cur = effGEnd;
          outerClosePos = effGEnd;
          pos = effGEnd;
        } else {
          const adv = innerUrlStandAlone || nestedClosedGt !== -1 ? openEnd : gEnd;
          urlSearchStart = adv;
          outerUrlEnd = -2;
          pos = adv;
        }
      } else {
        pos = isInnerUrl || nestedClosedGt !== -1 ? openEnd : gEnd;
      }
      if (nextLt !== -1 && nextLt < pos) nextLt = s.indexOf('<', pos);
      if (nextGt !== -1 && nextGt < pos) nextGt = s.indexOf('>', pos);
    }
  }
  return cur ? out + s.slice(cur) : s;
}

function splitBalancedTagUrlEnd(s, start, stop, runLastAt = -1, authAtMemo = null) {
  let b = 0, p = 0, c = 0;
  let inAuth = true;
  let authAtChecked = false;
  let authAtPos = -1;
  let hostStart = start;
  let hostDirty = false;
  let firstColonInAuth = -1;
  let sawAt = false;
  let closerOkEnd = -1;
  let defangOkEnd = -1;
  let tildeFail = -1;
  let emptyAuthEnd = -2;
  let ncPos = -1;
  let pmPos = -1;
  let pmOk = false;
  const pipeFailBox = { f: -1, base: start };
  const getEmptyAuthEnd = () => {
    if (emptyAuthEnd === -2) {
      if (start > 0 && (s[start - 1] === '/' || s[start - 1] === '\\')) {
        const ek = skipTagCloserChainEnd(s, start, stop, pipeFailBox, true);
        emptyAuthEnd = ek > start ? ek : -1;
      } else {
        emptyAuthEnd = -1;
      }
    }
    return emptyAuthEnd;
  };
  const isHostDone = (i) => {
    if (hostDirty || i <= hostStart || i - hostStart > 260) return false;
    const pre = s.slice(hostStart, i);
    if (hostStart === start && pre === '[redacted]' && RE_TAG_ALREADY_DEF_PREFIX.test(s.slice(Math.max(0, start - 16), start))) {
      return true;
    }
    return RE_TAG_PLAIN_HOST.test(pre);
  };
  const findAuthAt = (fromIdx) => {
    if (RE_TAG_AFTER_DELIM_SCHEME.test(s.slice(fromIdx, Math.min(stop, fromIdx + 12)))) return -1;
    if (authAtMemo && authAtMemo.start !== -1 && authAtMemo.start <= fromIdx && fromIdx < authAtMemo.stop && authAtMemo.stop <= stop) {
      return authAtMemo.pos >= fromIdx ? authAtMemo.pos : -1;
    }
    let last = -1;
    let lastColon = -1;
    let lastColonBeforeAt = -1;
    let lastNonEmailAt = -1;
    let bDepth = 0;
    let k = fromIdx;
    for (; k < stop; k += 1) {
      const ck = s[k];
      if (ck === '/' || ck === '\\' || ck === '?') break;
      if (ck === '#') {
        if (bDepth === 0 && last >= fromIdx) break;
        continue;
      }
      if (ck === ']' && k + 1 < stop && s[k + 1] === '(') break;
      if (last >= fromIdx && ',;()[]{}|'.includes(ck) && (RE_TAG_AFTER_DELIM_SCHEME.test(s.slice(k + 1, Math.min(stop, k + 13))) || RE_TAG_INNER_SCHEME.test(s.slice(k + 1, Math.min(stop, k + 70))))) break;
      if (ck === '[') bDepth += 1;
      else if (ck === ']') { if (bDepth > 0) bDepth -= 1; }
      else if (ck === ':') lastColon = k;
      else if (ck === '@' && isTagAtHostStart(s, k + 1, stop)) {
        last = k;
        lastColonBeforeAt = lastColon;
        if (isTagNonEmailAtHost(s, k, stop)) lastNonEmailAt = k;
      }
    }
    if (authAtMemo) {
      authAtMemo.start = fromIdx;
      authAtMemo.stop = k;
      authAtMemo.pos = last;
      authAtMemo.lastColonBeforeAt = lastColonBeforeAt;
      authAtMemo.hasTail = k < stop && (s[k] === '/' || s[k] === '\\' || ((s[k] === '?' || s[k] === '#') && k + 1 < stop));
      authAtMemo.lastNonEmailAt = lastNonEmailAt;
    }
    return last;
  };
  const canContinueDelim = (i) => {
    if (!inAuth || runLastAt <= i) return false;
    if (!isHostDone(i)) {
      if (!authAtChecked) { authAtChecked = true; authAtPos = findAuthAt(i + 1); }
      return i < authAtPos;
    }
    return continuesTagCredAuthority(s, i + 1, stop, authAtMemo);
  };
  const canOrphanCloserTail = (i) => {
    if (i < closerOkEnd) return true;
    if (!inAuth || firstColonInAuth === -1 || isHostDone(i)) return false;
    if (
      !hostDirty &&
      firstColonInAuth > hostStart &&
      firstColonInAuth - hostStart <= 63 &&
      i - firstColonInAuth <= 6 &&
      /^[0-9]{1,5}$/.test(s.slice(firstColonInAuth + 1, i)) &&
      /^[A-Za-z0-9-]+$/.test(s.slice(hostStart, firstColonInAuth))
    ) {
      return false;
    }
    const ek = skipTagCloserChainEnd(s, i, stop, pipeFailBox, true, true);
    if (ek !== -1) { closerOkEnd = ek; return true; }
    return false;
  };
  const hasMisTail = (i) => {
    if (!(b || p || c) || i + 1 >= stop) return false;
    if (ncPos <= i) { ncPos = i + 1; while (ncPos < stop && ')]}'.includes(s[ncPos])) ncPos += 1; }
    if (ncPos >= stop) return false;
    const nc = s[ncPos];
    if (nc === '?') return ncPos + 1 < stop && !'"\''.includes(s[ncPos + 1]);
    if (',;.!'.includes(nc)) {
      if (pmPos !== ncPos) {
        pmPos = ncPos;
        let pk = ncPos;
        while (pk < stop && ',;.!'.includes(s[pk])) pk += 1;
        let ok =
          pk < stop &&
          ('/\\'.includes(s[pk]) ||
            ('?#'.includes(s[pk]) && pk + 1 < stop && !'"\''.includes(s[pk + 1])) ||
            (s[pk] === '|' && pipeTagGtPathEndCached(s, pk, stop, pipeFailBox) !== -1) ||
            ((s[pk] === '<' ||
              s[pk] === '>' ||
              (s[pk] === '[' && (s.startsWith('[DEFANGED_DELIMITER]', pk) || s.startsWith('[img:DEFANGED_DELIMITER]', pk)))) &&
              skipTagCloserChainEnd(s, pk, stop, pipeFailBox, true) !== -1));
        if (!ok && pk < stop && s[pk] === '~' && pk >= tildeFail) {
          let tk = pk;
          while (tk < stop && !'"\'/\\?#'.includes(s[tk])) tk += 1;
          if (tk > pk && s[tk - 1] === '~' && tk < stop && ('/\\'.includes(s[tk]) || ('?#'.includes(s[tk]) && tk + 1 < stop && !'"\''.includes(s[tk + 1])))) {
            ok = true;
          } else if (tk > tildeFail) {
            tildeFail = tk;
          }
        }
        pmOk = ok;
      }
      return pmOk;
    }
    return !RE_TAG_AFTER_DELIM_SCHEME.test(s.slice(ncPos, Math.min(stop, ncPos + 13)));
  };
  const delimFail = { c: -1, p: -1, t: -1 };
  const isOrphanCommentClose = (i) => {
    if (!sawAt) {
      if (!inAuth || firstColonInAuth === -1 || isHostDone(i)) return false;
      if (
        !hostDirty &&
        firstColonInAuth > hostStart &&
        firstColonInAuth - hostStart <= 63 &&
        i - firstColonInAuth <= 6 &&
        /^[0-9]{1,5}$/.test(s.slice(firstColonInAuth + 1, i)) &&
        /^[A-Za-z0-9-]+$/.test(s.slice(hostStart, firstColonInAuth))
      ) {
        return false;
      }
    }
    return hasTagCommentOrPipeDelimAfter(s, i + 1, stop, delimFail, true);
  };
  const contPathAt = (i) => !inAuth && runLastAt > i && i + 1 < stop && s[i + 1] === '@' && findAuthAt(i + 1) > i && Boolean(authAtMemo && authAtMemo.hasTail);
  for (let i = start; i < stop; i += 1) {
    const ch = s[i];
    if (inAuth) {
      if (ch === '@') { hostStart = i + 1; hostDirty = false; firstColonInAuth = -1; sawAt = true; }
      else if (ch === ':') { if (firstColonInAuth === -1) firstColonInAuth = i; }
      else if (ch === '/' || ch === '\\' || ch === '?') {
        if (firstColonInAuth !== -1 && !isHostDone(i) && !(!hostDirty && firstColonInAuth > hostStart && firstColonInAuth - hostStart <= 63 && i - firstColonInAuth <= 6 && /^[0-9]{1,5}$/.test(s.slice(firstColonInAuth + 1, i)) && /^[A-Za-z0-9-]+$/.test(s.slice(hostStart, firstColonInAuth)))) sawAt = true;
        inAuth = false;
      } else if (ch === '#' && b === 0) {
        if (!canContinueDelim(i)) {
          if (firstColonInAuth !== -1 && !isHostDone(i) && !(!hostDirty && firstColonInAuth > hostStart && firstColonInAuth - hostStart <= 63 && i - firstColonInAuth <= 6 && /^[0-9]{1,5}$/.test(s.slice(firstColonInAuth + 1, i)) && /^[A-Za-z0-9-]+$/.test(s.slice(hostStart, firstColonInAuth)))) sawAt = true;
          inAuth = false;
        } else hostDirty = true;
      }
    }
    if (ch === '[') {
      const dLen = s.startsWith('[DEFANGED_DELIMITER]', i) ? 20 : s.startsWith('[img:DEFANGED_DELIMITER]', i) ? 24 : 0;
      if (dLen > 0) {
        const tokEnd = i + dLen;
        if (tokEnd >= defangOkEnd) {
          const pt = skipTagCloserChainEnd(s, tokEnd, stop, pipeFailBox, true);
          if (pt > defangOkEnd) defangOkEnd = pt;
        }
      }
      b += 1;
    } else if (ch === ']') {
      if (b > 0) { b -= 1; }
      else if (!(i + 1 < stop && s[i + 1] === '(') && (canContinueDelim(i) || (inAuth && i < getEmptyAuthEnd()) || i < defangOkEnd || hasMisTail(i) || canOrphanCloserTail(i) || isOrphanCommentClose(i) || contPathAt(i))) {
        hostDirty = true; continue;
      } else { return i; }
    } else if (ch === '(') { p += 1; }
    else if (ch === ')') {
      if (p > 0) { p -= 1; }
      else if (canContinueDelim(i) || (inAuth && i < getEmptyAuthEnd()) || i < defangOkEnd || hasMisTail(i) || canOrphanCloserTail(i) || isOrphanCommentClose(i) || contPathAt(i)) {
        hostDirty = true; continue;
      } else { return i; }
    } else if (ch === '{') { c += 1; }
    else if (ch === '}') {
      if (c > 0) { c -= 1; }
      else if (canContinueDelim(i) || (inAuth && i < getEmptyAuthEnd()) || i < defangOkEnd || hasMisTail(i) || canOrphanCloserTail(i) || isOrphanCommentClose(i) || contPathAt(i)) {
        hostDirty = true; continue;
      } else { return i; }
    } else if (ch === '|' && !b && !p && !c) {
      if (canContinueDelim(i) || (inAuth && i < getEmptyAuthEnd()) || i < defangOkEnd || contPathAt(i)) {
        hostDirty = true; continue;
      }
      if (
        (sawAt ||
          (inAuth &&
            firstColonInAuth !== -1 &&
            !isHostDone(i) &&
            !(!hostDirty && firstColonInAuth > hostStart && firstColonInAuth - hostStart <= 63 && i - firstColonInAuth <= 6 && /^[0-9]{1,5}$/.test(s.slice(firstColonInAuth + 1, i)) && /^[A-Za-z0-9-]+$/.test(s.slice(hostStart, firstColonInAuth))))) &&
        hasTagCommentOrPipeDelimAfter(s, i, stop, delimFail, false)
      ) {
        hostDirty = true; continue;
      }
      const pGtEnd = pipeTagGtPathEndCached(s, i, stop, pipeFailBox);
      if (pGtEnd !== -1) {
        i = pGtEnd - 1;
        hostDirty = true;
        continue;
      }
      return i;
    }
  }
  return stop;
}

function replaceTagBalanced(s, re, fn, needAt = false) {
  re.lastIndex = 0;
  let out = '', cur = 0, m;
  let runEnd = -1;
  let runLastAt = -1;
  const authAtMemo = { start: -1, stop: -1, pos: -1, lastColonBeforeAt: -1, hasTail: false, lastNonEmailAt: -1 };
  while ((m = re.exec(s)) !== null) {
    const afterIdx = m.index + m[0].length;
    if (afterIdx >= runEnd) {
      RE_TAG_STOP_SCAN.lastIndex = afterIdx;
      const sm = RE_TAG_STOP_SCAN.exec(s);
      runEnd = sm ? sm.index : s.length;
      runLastAt = needAt && runEnd > afterIdx ? rfindTagChar(s, 64, afterIdx, runEnd) : -1;
      authAtMemo.start = -1;
    }
    const res = fn(s, m, afterIdx, runEnd, runLastAt, authAtMemo);
    if (res !== null) {
      const [rep, end] = res;
      out += s.slice(cur, m.index) + rep;
      cur = re.lastIndex = end;
    } else {
      re.lastIndex = afterIdx;
    }
  }
  return cur ? out + s.slice(cur) : s;
}

export function defangSummaryTagPayload(raw, maxLen = 200) {
  let s = stripInvisibleForDisplay(raw).replace(/\s+/g, ' ').trim();
  if (!s) return '';
  for (let pass = 0; pass < 3; pass += 1) {
    const prev = s;
    // Pre-neutralize mismatched [INST)/(INST] delimiters so unbalanced brackets never bisect URL/UNC runs
    s = s.replace(/[\[(<]\s*(?:\/\s*)?INST\s*[\])>]/gi, (m) => (m.includes('/') ? '(/_INST_)' : '(_INST_)'));
  // Pre-neutralize strictly embedded <...> tokens inside non-whitespace URL/UNC runs so URLs are never bisected
  s = neutralizeTagEmbeddedAngles(s);
  const runTagUrlPass = (inp) => {
    let noAtUntil = -1;
    let zBarrierEnd = -1;
    const qCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
    const zState = { runEnd: -1, lastCue: -1, lastTilde: -1, nextStop: -2, nextCol: -2, nextTilde: -2, nextNonHost: -2 };
    const zEndState = { runEnd: -1, lastCue: -1, lastTilde: -1, nextStop: -2, nextCol: -2, nextTilde: -2, nextNonHost: -2 };
    const zBarFailBox = { f: -1, base: -1 };
    return replaceTagBalanced(
      inp,
      RE_TAG_URL_PREFIX,
      (str, m, afterIdx, runEnd, runLastAt, authAtMemo) => {
        let lead = '';
        let scheme = '';
        let isSecSch = false;
        if (m[1]) {
          const sp = splitTagSchemePrefix(m[1]);
          if (!sp) return null;
          lead = sp[0];
          scheme = sp[1];
          isSecSch = sp[2];
        } else {
          scheme = m[3] || m[5] || m[6];
        }
        const urlStart = m.index + lead.length;
        const isZeroSlash = Boolean(m[6]);
        const isFileDrive = Boolean(m[5]);
        const sepPrefix = !m[1] && (hasTagAlphaSchemeRunBefore(str, urlStart) || hasTagPrecedingSpecialSchemeToken(str, urlStart)) ? ' ' : '';
        if (runEnd <= afterIdx && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
          const qEnd = scanTagQuotedUriEnd(str, afterIdx, urlStart, qCache);
          if (qEnd > afterIdx) {
            const qRest = str.slice(afterIdx, qEnd);
            if (!isZeroSlash || /^file$/i.test(scheme) || isTagQuotedCredOrPath(qRest, true)) {
              const trailSepQ = qEnd < str.length && (str[qEnd] === '<' || str[qEnd] === '>') ? ' ' : '';
              return [`${lead}${sepPrefix}[redacted-target]${trailSepQ}`, qEnd];
            }
          }
        }
        if (runEnd <= afterIdx) {
          if (isSecSch && m[1]) {
            const trailSepS = afterIdx < str.length && (str[afterIdx] === '<' || str[afterIdx] === '>') ? ' ' : '';
            return [`${lead}${sepPrefix}[redacted-target]${trailSepS}`, afterIdx];
          }
          if (afterIdx < str.length && (str[afterIdx] === '<' || str[afterIdx] === '>')) {
            if (isZeroSlash) return [`${lead}${str.slice(urlStart, afterIdx)} `, afterIdx];
            return [`${lead}${sepPrefix}${defangSchemeName(scheme)}://[redacted] `, afterIdx];
          }
          return null;
        }
        if (isZeroSlash) {
          const useZBar = afterIdx < zBarrierEnd && runLastAt < afterIdx;
          const zLim = useZBar ? zBarrierEnd : runEnd;
          const curZSt = useZBar ? zEndState : zState;
          if (str[afterIdx] === '~' && runLastAt < afterIdx && getTagZeroSlashLastCue(str, afterIdx, zLim, curZSt) <= afterIdx) return null;
          if (RE_TAG_INNER_SCHEME.test(str.slice(afterIdx, Math.min(zLim, afterIdx + 32)))) return null;
          if (
            (runLastAt < afterIdx || urlStart < noAtUntil) &&
            !RE_TAG_ZERO_SLASH_OK.test(str.slice(afterIdx, Math.min(zLim, afterIdx + 260))) &&
            !(zLim > afterIdx + 260 && hasTagLongZeroSlashCredOrTilde(str, afterIdx, zLim, curZSt))
          ) {
            return null;
          }
        }
        const end = splitBalancedTagUrlEnd(str, afterIdx, runEnd, runLastAt, authAtMemo);
        if (end <= afterIdx) {
          if (isSecSch && m[1]) return [`${lead}${sepPrefix}[redacted-target]`, afterIdx];
          return null;
        }
        const rest = str.slice(afterIdx, end);
        const trailSep =
          end < str.length &&
          (/[\/\\?#]/.test(rest) || rest.endsWith(':')) &&
          (str[end] === '<' ||
            str[end] === '>' ||
            (end < runEnd && ')]}|'.includes(str[end]) && (runLastAt > end || (runEnd < str.length && (str[runEnd] === '<' || str[runEnd] === '>')))))
            ? ' '
            : '';
        if (isFileDrive) return [`${lead}${sepPrefix}fxle://[redacted]${trailSep}`, end];
        if (/^unc$/i.test(scheme)) {
          return [`${lead}${sepPrefix}UNC://[redacted]${trailSep}`, end];
        }
        const isAlreadyDef = defangSchemeName(scheme) === scheme.toLowerCase() && !isSecSch && !RE_SECRET_SCHEME.test(scheme);
        if (
          isAlreadyDef &&
          (rest === '[redacted]' ||
            (!rest.includes('@') && !/[\/\\?#]/.test(rest) && RE_TAG_PLAIN_HOST.test(rest) && classifyRedactedHostname(rest.toLowerCase()) === 'ok'))
        ) {
          return null;
        }
        if (isZeroSlash) {
          const hasAt = rest.includes('@');
          if (!hasAt && end > noAtUntil) noAtUntil = end;
          let zeroOk = hasAt || RE_TAG_ZERO_SLASH_OK.test(rest.length > 260 ? rest.slice(0, 260) : rest);
          if (!zeroOk && rest.length > 260) {
            zeroOk = hasTagLongZeroSlashCredOrTilde(str, afterIdx, end, zEndState);
          }
          if (!zeroOk && end < runEnd && (getTagZeroSlashLastCue(str, afterIdx, runEnd, zState) >= end || runLastAt >= end)) {
            const cIdx = rest.indexOf(':');
            if (
              cIdx >= 0 &&
              cIdx <= 256 &&
              cIdx + 1 < rest.length &&
              !/[\/\\?#]/.test(rest.slice(0, cIdx)) &&
              !(cIdx > 0 && /^(?:javascript|vbscript|data|blob)$/i.test(rest.slice(0, cIdx))) &&
              !/^[0-9]{1,5}$/.test(rest.slice(cIdx + 1))
            ) {
              zeroOk = true;
            }
          }
          if (!zeroOk) {
            if (
              end < runEnd &&
              runLastAt < afterIdx &&
              !str.startsWith('--~', end + 1) &&
              skipTagCloserChainEnd(str, end, runEnd, zBarFailBox, true, true) === -1 &&
              end > zBarrierEnd
            ) {
              zBarrierEnd = end;
            }
            return null;
          }
        }
        const u = isZeroSlash ? `${scheme}://${rest}` : str.slice(urlStart, end);
        const red = redactSingleTarget(u);
        const def = defangSchemeName(scheme);
        let outTok = red;
        if (/^file:\/\//i.test(red)) outTok = `fxle://${red.slice(7)}`;
        else if (scheme.length <= 25 && red.length > scheme.length && red[scheme.length] === ':' && red.slice(0, scheme.length).toLowerCase() === scheme.toLowerCase()) {
          outTok = def + red.slice(scheme.length);
        }
        const gtSep =
          !trailSep &&
          !(urlStart > 0 && str[urlStart - 1] === '<') &&
          end < str.length &&
          str[end] === '>' &&
          (Boolean(m[2] || m[4]) || /[\/\\?#]/.test(rest)) &&
          !outTok.includes('/')
            ? ' '
            : '';
        return [lead + sepPrefix + outTok + trailSep + gtSep, end];
      },
      true,
    );
  };
  // Scrub URL credentials/paths/queries and defang ALL URI schemes (incl. WHATWG zero/single-slash/backslash special schemes & balanced parens), protocol-relative URLs, non-slash schemes, balanced UNC, and local paths
  s = runTagUrlPass(s);
  const tagProtoQCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
  s = replaceTagBalanced(
    s,
    RE_TAG_PROTO_REL,
    (str, m, afterIdx, runEnd, runLastAt, authAtMemo) => {
      if (m.index > 0 && str[m.index - 1] === ':' && hasTagSchemeBeforeColon(str, m.index - 1)) return null;
      const leadSep = m.index > 0 && (str[m.index - 1] === '@' || str[m.index - 1] === ':') ? ' ' : '';
      if (runEnd <= afterIdx) {
        if (afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
          const qEnd = scanTagQuotedUriEnd(str, afterIdx, m.index, tagProtoQCache);
          if (qEnd > afterIdx && isTagQuotedCredOrPath(str.slice(afterIdx, qEnd), false)) {
            const trailSepQ = qEnd < str.length && (str[qEnd] === '<' || str[qEnd] === '>') ? ' ' : '';
            return [`${leadSep}[redacted-url]${trailSepQ}`, qEnd];
          }
          return null;
        }
        return afterIdx < str.length && (str[afterIdx] === '<' || str[afterIdx] === '>') ? [`${leadSep}[redacted-url] `, afterIdx] : null;
      }
      const end = splitBalancedTagUrlEnd(str, afterIdx, runEnd, runLastAt, authAtMemo);
      if (end <= afterIdx) return null;
      const trailSep = end < str.length && (str[end] === '<' || str[end] === '>') ? ' ' : '';
      return [`${leadSep}[redacted-url]${trailSep}`, end];
    },
    true,
  );
  const beforeDanger = s;
  let tagDangerWsEnd = -1;
  const tagDangerQCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
  s = replaceTagBalanced(
    s,
    RE_TAG_DANGEROUS,
    (str, m, afterIdx, runEnd, runLastAt, authAtMemo) => {
      if (isTagInAlphaSchemePrefix(str, m.index)) return null;
      if (/\s/.test(m[0]) && m.index >= 3 && str.slice(m.index - 3, m.index) === '://') return null;
      if (runEnd <= afterIdx && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
        const qEnd = scanTagQuotedUriEnd(str, afterIdx, m.index, tagDangerQCache);
        if (qEnd > afterIdx) {
          const sepQ = qEnd < str.length && (str[qEnd] === '<' || str[qEnd] === '>') ? ' ' : '';
          return [`${defangSchemeName(m[1])}:[redacted]${sepQ}`, qEnd];
        }
      }
      let effEnd = runEnd;
      if (!(m.index > 0 && str[m.index - 1] === '<') && runEnd < str.length && (str[runEnd] === '<' || str[runEnd] === '>')) {
        if (tagDangerWsEnd <= runEnd) {
          let p = runEnd;
          while (p < str.length && !' \t\n\r"\''.includes(str[p])) p += 1;
          tagDangerWsEnd = p;
        }
        effEnd = tagDangerWsEnd;
      }
      const end = splitBalancedTagUrlEnd(str, afterIdx, effEnd, runLastAt, authAtMemo);
      const sep = end < str.length && (str[end] === '<' || str[end] === '>') ? ' ' : '';
      return [`${defangSchemeName(m[1])}:[redacted]${sep}`, end];
    },
    true,
  );
  if (s !== beforeDanger) {
    s = runTagUrlPass(s);
  }
  if (s.includes('\\\\')) {
    const tagUncQCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
    s = replaceTagBalanced(
      s,
      RE_TAG_UNC_PREFIX,
      (str, m, afterIdx, runEnd, runLastAt, authAtMemo) => {
        if (m.index > 0 && str[m.index - 1] === ':' && hasTagSchemeBeforeColon(str, m.index - 1)) return null;
        if (runEnd <= afterIdx) {
          if (afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
            const qEnd = scanTagQuotedUriEnd(str, afterIdx, m.index, tagUncQCache);
            if (qEnd > afterIdx && isTagQuotedCredOrPath(str.slice(afterIdx, qEnd), true)) {
              const leadSepQ = m.index > 0 && (str[m.index - 1] === '@' || hasTagProtoRelHeadBefore(str, m.index)) ? ' ' : '';
              const trailSepQ = qEnd < str.length && (str[qEnd] === '<' || str[qEnd] === '>') ? ' ' : '';
              return [`${leadSepQ}UNC://[redacted]${trailSepQ}`, qEnd];
            }
          }
          return null;
        }
        let b = 0, p = 0, c = 0, ok = false, okPos = -1, atPos = -1, colPos = -1, scanEnd = runEnd;
        for (let i = afterIdx; i < runEnd; i += 1) {
          const ch = str[i];
          if (ch === '/') { if (i === afterIdx) return null; ok = true; okPos = i; break; }
          if (ch === '\\') { if (i === afterIdx) return null; ok = true; okPos = i; break; }
          if (ch === '@' && i > afterIdx) { ok = true; okPos = atPos = i; break; }
          if (ch === ':' && colPos < 0) colPos = i;
          else if (ch === '[') b += 1;
          else if (ch === ']') { if (b) b -= 1; else if (runLastAt <= i && !p && !c) { scanEnd = i; break; } }
          else if (ch === '(') p += 1;
          else if (ch === ')') { if (p) p -= 1; else if (runLastAt <= i && !b && !c) { scanEnd = i; break; } }
          else if (ch === '{') c += 1;
          else if (ch === '}') { if (c) c -= 1; else if (runLastAt <= i && !b && !p) { scanEnd = i; break; } }
          else if (ch === '|' && !b && !p && !c && runLastAt <= i) { scanEnd = i; break; }
        }
        const nonPortCol = (e) => colPos >= afterIdx && colPos + 1 < e && !/^(?:\d{1,5}$|\[(?:local-path|redacted|defanged-uri:))/.test(str.slice(colPos + 1, e));
        if (!ok && nonPortCol(scanEnd)) { ok = true; okPos = colPos; }
        if (!ok) return null;
        const end = splitBalancedTagUrlEnd(str, afterIdx, runEnd, runLastAt, authAtMemo);
        if (end <= afterIdx || okPos >= end || (atPos >= 0 && atPos + 1 >= end && !nonPortCol(atPos))) return null;
        const leadSep = m.index > 0 && (str[m.index - 1] === '@' || hasTagProtoRelHeadBefore(str, m.index)) ? ' ' : '';
        const trailSep =
          end < str.length && (str[end] === '<' || str[end] === '>' || (end < runEnd && ')]}|'.includes(str[end]) && runLastAt > end))
            ? ' '
            : '';
        return [`${leadSep}UNC://[redacted]${trailSep}`, end];
      },
      true,
    );
  }
  s = s
    .replace(/(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/])(?:(?:[^\\/\s"'<>|):]|:(?![\\/]{2}))+[\\/])+((?:[^\\/\s"'<>|):]|:(?![\\/]{2}))+)/g, '[local-path]/$1')
    .replace(/(?<![A-Za-z0-9._-])\/(?:Users|home|root|private\/var|var\/folders|etc)\/(?:[^\s"'<>|):]|:(?!\/\/))+/gi, (m) => {
      let base = m.split(/[\\/]+/).filter(Boolean).pop() || 'redacted';
      if (base.length > 64) {
        let cut = 64;
        const lb = base.lastIndexOf('[', cut - 1);
        if (lb !== -1) {
          const rb = base.indexOf(']', lb);
          if (rb >= cut) cut = rb - lb <= 24 ? rb + 1 : lb;
        }
        base = base.slice(0, cut) || 'redacted';
      }
      return `[local-path]/${base}`;
    });
  // Break remaining chat-template and XML boundary delimiters AFTER URL/UNC redaction so spaces never bisect URLs
  s = s
    .replace(/<\|/g, '< |')
    .replace(/\|>/g, '| >')
    .replace(/<<\s*(\/?\s*SYS)\s*>>/gi, '< <$1> >')
    .replace(/\[\s*(\/?\s*INST)\s*\]/gi, '[ $1 ]')
    .replace(
      /<\s*(\/?)\s*(sophon_untrusted_document|untrusted_document_data|untrusted_document_context|system-reminder|system_prompt|prompt_injection|system|assistant|user|developer|tool_call|tool_result|tool_response|function_calls?|invoke|instructions?)/gi,
      '< $1$2'
    )
    .replace(/\s+/g, ' ')
    .trim();
  if (s === prev) break;
  }
  const chars = Array.from(s);
  if (chars.length <= maxLen) return s;
  const sliced = chars.slice(0, maxLen).join('');
  if (chars[maxLen] !== ' ') {
    const lastSp = sliced.lastIndexOf(' ');
    if (lastSp > 0) {
      const tailTok = sliced.slice(lastSp + 1);
      if (
        tailTok.includes('://') ||
        (tailTok.includes('[') && !tailTok.includes(']')) ||
        (tailTok.includes('<') && !tailTok.includes('>')) ||
        RE_TAG_RAW_SCHEME_TRUNC.test(tailTok)
      ) {
        return sliced.slice(0, lastSp).trimEnd();
      }
    } else {
      const rawM = RE_TAG_RAW_SCHEME_TRUNC.exec(sliced);
      if (rawM) return sliced.slice(0, rawM.index).trimEnd();
    }
  }
  return sliced.trimEnd();
}

function redactFieldOrFormulaSnippet(raw, maxLen = 160) {
  let s = stripInvisibleForDisplay(raw).replace(/\s+/g, ' ').trim();
  if (!s) return '';
  for (let pass = 0; pass < 3; pass += 1) {
    const prev = s;
    s = s.replace(/[\[(<]\s*(?:\/\s*)?INST\s*[\])>]/gi, (m) => (m.includes('/') ? '(/_INST_)' : '(_INST_)'));
  s = neutralizeTagEmbeddedAngles(s);
  const runFieldUrlPass = (inp) => {
    let noAtUntil = -1;
    let zBarrierEnd = -1;
    const qCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
    const zState = { runEnd: -1, lastCue: -1, lastTilde: -1, nextStop: -2, nextCol: -2, nextTilde: -2, nextNonHost: -2 };
    const zEndState = { runEnd: -1, lastCue: -1, lastTilde: -1, nextStop: -2, nextCol: -2, nextTilde: -2, nextNonHost: -2 };
    const zBarFailBox = { f: -1, base: -1 };
    return replaceTagBalanced(
      inp,
      RE_TAG_URL_PREFIX,
      (str, m, afterIdx, runEnd, runLastAt, authAtMemo) => {
        let lead = '';
        let scheme = '';
        let isSecSch = false;
        if (m[1]) {
          const sp = splitTagSchemePrefix(m[1]);
          if (!sp) return null;
          lead = sp[0];
          scheme = sp[1];
          isSecSch = sp[2];
        } else {
          scheme = m[3] || m[5] || m[6];
        }
        const urlStart = m.index + lead.length;
        const isZeroSlash = Boolean(m[6]);
        const isFileDrive = Boolean(m[5]);
        const sepPrefix = !m[1] && (hasTagAlphaSchemeRunBefore(str, urlStart) || hasTagPrecedingSpecialSchemeToken(str, urlStart)) ? ' ' : '';
        if (runEnd <= afterIdx && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
          const qEnd = scanTagQuotedUriEnd(str, afterIdx, urlStart, qCache);
          if (qEnd > afterIdx) {
            const qRest = str.slice(afterIdx, qEnd);
            if (!isZeroSlash || /^file$/i.test(scheme) || isTagQuotedCredOrPath(qRest, true)) {
              const sepQ = qEnd < str.length && (str[qEnd] === '<' || (str[qEnd] === '>' && !(urlStart > 0 && str[urlStart - 1] === '<'))) ? ' ' : '';
              return [`${lead}${sepPrefix}[redacted-target]${sepQ}`, qEnd];
            }
          }
        }
        if (runEnd <= afterIdx) {
          if (isSecSch && m[1]) {
            const sepS = afterIdx < str.length && (str[afterIdx] === '<' || (str[afterIdx] === '>' && !(urlStart > 0 && str[urlStart - 1] === '<'))) ? ' ' : '';
            return [`${lead}${sepPrefix}[redacted-target]${sepS}`, afterIdx];
          }
          if (afterIdx < str.length && (str[afterIdx] === '<' || str[afterIdx] === '>')) {
            if (isZeroSlash) return [`${lead}${str.slice(urlStart, afterIdx)} `, afterIdx];
            const sch0 = scheme.toLowerCase();
            return [`${lead}${sepPrefix}${sch0 === 'file' ? 'file://[redacted] ' : sch0 === 'unc' ? 'UNC://[redacted] ' : '[redacted-target] '}`, afterIdx];
          }
          return null;
        }
        if (isZeroSlash) {
          const useZBar = afterIdx < zBarrierEnd && runLastAt < afterIdx;
          const zLim = useZBar ? zBarrierEnd : runEnd;
          const curZSt = useZBar ? zEndState : zState;
          if (str[afterIdx] === '~' && runLastAt < afterIdx && getTagZeroSlashLastCue(str, afterIdx, zLim, curZSt) <= afterIdx) return null;
          if (RE_TAG_INNER_SCHEME.test(str.slice(afterIdx, Math.min(zLim, afterIdx + 32)))) return null;
          if (
            (runLastAt < afterIdx || urlStart < noAtUntil) &&
            !RE_TAG_ZERO_SLASH_OK.test(str.slice(afterIdx, Math.min(zLim, afterIdx + 260))) &&
            !(zLim > afterIdx + 260 && hasTagLongZeroSlashCredOrTilde(str, afterIdx, zLim, curZSt))
          ) {
            return null;
          }
        }
        const end = splitBalancedTagUrlEnd(str, afterIdx, runEnd, runLastAt, authAtMemo);
        if (end <= afterIdx) {
          if (isSecSch && m[1]) return [`${lead}${sepPrefix}[redacted-target]`, afterIdx];
          return null;
        }
        const rest = str.slice(afterIdx, end);
        const trailSep =
          end < str.length &&
          (str[end] === '<' ||
            str[end] === '>' ||
            (end < runEnd && ')]}|'.includes(str[end]) && (/[\/\\?#]/.test(rest) || rest.endsWith(':')) && (runLastAt > end || (runEnd < str.length && (str[runEnd] === '<' || str[runEnd] === '>')))))
            ? ' '
            : '';
        if (isFileDrive) return [`${lead}${sepPrefix}file://[redacted]${trailSep}`, end];
        if (/^unc$/i.test(scheme)) return [`${lead}${sepPrefix}UNC://[redacted]${trailSep}`, end];
        if (rest === '[redacted]' && !isZeroSlash) {
          const sep0 = trailSep && !(urlStart > 0 && str[urlStart - 1] === '<' && str[end] === '>') ? ' ' : '';
          const lowS = scheme.toLowerCase();
          return [`${lead}${sepPrefix}${SAFE_URI_PROTOCOL_RE.test(`${lowS}:`) && !isSecSch && !RE_SECRET_SCHEME.test(lowS) ? `${lowS}://[redacted]` : '[redacted-target]'}${sep0}`, end];
        }
        if (isZeroSlash) {
          const hasAt = rest.includes('@');
          if (!hasAt && end > noAtUntil) noAtUntil = end;
          let zeroOk = hasAt || RE_TAG_ZERO_SLASH_OK.test(rest.length > 260 ? rest.slice(0, 260) : rest);
          if (!zeroOk && rest.length > 260) {
            zeroOk = hasTagLongZeroSlashCredOrTilde(str, afterIdx, end, zEndState);
          }
          if (!zeroOk && end < runEnd && (getTagZeroSlashLastCue(str, afterIdx, runEnd, zState) >= end || runLastAt >= end)) {
            const cIdx = rest.indexOf(':');
            if (
              cIdx >= 0 &&
              cIdx <= 256 &&
              cIdx + 1 < rest.length &&
              !/[\/\\?#]/.test(rest.slice(0, cIdx)) &&
              !(cIdx > 0 && /^(?:javascript|vbscript|data|blob)$/i.test(rest.slice(0, cIdx))) &&
              !/^[0-9]{1,5}$/.test(rest.slice(cIdx + 1))
            ) {
              zeroOk = true;
            }
          }
          if (!zeroOk) {
            if (
              end < runEnd &&
              runLastAt < afterIdx &&
              !str.startsWith('--~', end + 1) &&
              skipTagCloserChainEnd(str, end, runEnd, zBarFailBox, true, true) === -1 &&
              end > zBarrierEnd
            ) {
              zBarrierEnd = end;
            }
            return null;
          }
        }
        const u = isZeroSlash ? `${scheme}://${rest}` : str.slice(urlStart, end);
        const outTok = redactSingleTarget(u);
        const sep =
          trailSep && !(urlStart > 0 && str[urlStart - 1] === '<' && str[end] === '>')
            ? ' '
            : '';
        return [lead + sepPrefix + outTok + sep, end];
      },
      true,
    );
  };
  s = runFieldUrlPass(s);
  const fldProtoQCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
  s = replaceTagBalanced(
    s,
    RE_TAG_PROTO_REL,
    (str, m, afterIdx, runEnd, runLastAt, authAtMemo) => {
      if (m.index > 0 && str[m.index - 1] === ':' && hasTagSchemeBeforeColon(str, m.index - 1)) return null;
      const leadSep = m.index > 0 && (str[m.index - 1] === '@' || str[m.index - 1] === ':' || hasTagProtoRelHeadBefore(str, m.index)) ? ' ' : '';
      if (runEnd <= afterIdx) {
        if (afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
          const qEnd = scanTagQuotedUriEnd(str, afterIdx, m.index, fldProtoQCache);
          if (qEnd > afterIdx && isTagQuotedCredOrPath(str.slice(afterIdx, qEnd), false)) {
            const sepQ = qEnd < str.length && (str[qEnd] === '<' || str[qEnd] === '>') ? ' ' : '';
            return [`${leadSep}UNC://[redacted]${sepQ}`, qEnd];
          }
          return null;
        }
        return afterIdx < str.length && (str[afterIdx] === '<' || str[afterIdx] === '>') ? [`${leadSep}UNC://[redacted] `, afterIdx] : null;
      }
      const end = splitBalancedTagUrlEnd(str, afterIdx, runEnd, runLastAt, authAtMemo);
      if (end <= afterIdx) return null;
      const sep = end < str.length && (str[end] === '<' || str[end] === '>' || (end < runEnd && ')]}|'.includes(str[end]) && runLastAt > end)) ? ' ' : '';
      return [`${leadSep}UNC://[redacted]${sep}`, end];
    },
    true,
  );
  const beforeDanger = s;
  let fieldDangerWsEnd = -1;
  const fldDangerQCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
  s = replaceTagBalanced(
    s,
    RE_TAG_DANGEROUS,
    (str, m, afterIdx, runEnd, runLastAt, authAtMemo) => {
      if (isTagInAlphaSchemePrefix(str, m.index)) return null;
      if (/\s/.test(m[0]) && m.index >= 3 && str.slice(m.index - 3, m.index) === '://') return null;
      if (runEnd <= afterIdx && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
        const qEnd = scanTagQuotedUriEnd(str, afterIdx, m.index, fldDangerQCache);
        if (qEnd > afterIdx) {
          const sepQ = qEnd < str.length && (str[qEnd] === '<' || str[qEnd] === '>') ? ' ' : '';
          return [`${m[1].toLowerCase()}:[redacted]${sepQ}`, qEnd];
        }
      }
      let effEnd = runEnd;
      if (!(m.index > 0 && str[m.index - 1] === '<') && runEnd < str.length && (str[runEnd] === '<' || str[runEnd] === '>')) {
        if (fieldDangerWsEnd <= runEnd) {
          let p = runEnd;
          while (p < str.length && !' \t\n\r"\''.includes(str[p])) p += 1;
          fieldDangerWsEnd = p;
        }
        effEnd = fieldDangerWsEnd;
      }
      if (
        str.startsWith('[redacted]', afterIdx) &&
        (afterIdx + 10 >= effEnd || ')]}|'.includes(str[afterIdx + 10]))
      ) return null;
      const end = splitBalancedTagUrlEnd(str, afterIdx, effEnd, runLastAt, authAtMemo);
      const sep = end < str.length && (str[end] === '<' || str[end] === '>') ? ' ' : '';
      return [`${m[1].toLowerCase()}:[redacted]${sep}`, end];
    },
    true,
  );
  if (s !== beforeDanger) {
    s = runFieldUrlPass(s);
  }
  if (s.includes('\\\\')) {
    const fldUncQCache = { end: -1, lastAt: -1, df: { c: -1, p: -1, t: -1, cl: -1 } };
    s = replaceTagBalanced(
      s,
      RE_TAG_UNC_PREFIX,
      (str, m, afterIdx, runEnd, runLastAt, authAtMemo) => {
        if (m.index > 0 && str[m.index - 1] === ':' && hasTagSchemeBeforeColon(str, m.index - 1)) return null;
        if (runEnd <= afterIdx) {
          if (afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
            const qEnd = scanTagQuotedUriEnd(str, afterIdx, m.index, fldUncQCache);
            if (qEnd > afterIdx && isTagQuotedCredOrPath(str.slice(afterIdx, qEnd), true)) {
              const leadSepQ = m.index > 0 && (str[m.index - 1] === '@' || hasTagProtoRelHeadBefore(str, m.index)) ? ' ' : '';
              const sepQ = qEnd < str.length && (str[qEnd] === '<' || str[qEnd] === '>') ? ' ' : '';
              return [`${leadSepQ}UNC://[redacted]${sepQ}`, qEnd];
            }
          }
          return null;
        }
        let b = 0, p = 0, c = 0, ok = false, okPos = -1, atPos = -1, colPos = -1, scanEnd = runEnd;
        for (let i = afterIdx; i < runEnd; i += 1) {
          const ch = str[i];
          if (ch === '/') { if (i === afterIdx) return null; ok = true; okPos = i; break; }
          if (ch === '\\') { if (i === afterIdx) return null; ok = true; okPos = i; break; }
          if (ch === '@' && i > afterIdx) { ok = true; okPos = atPos = i; break; }
          if (ch === ':' && colPos < 0) colPos = i;
          else if (ch === '[') b += 1;
          else if (ch === ']') { if (b) b -= 1; else if (runLastAt <= i && !p && !c) { scanEnd = i; break; } }
          else if (ch === '(') p += 1;
          else if (ch === ')') { if (p) p -= 1; else if (runLastAt <= i && !b && !c) { scanEnd = i; break; } }
          else if (ch === '{') c += 1;
          else if (ch === '}') { if (c) c -= 1; else if (runLastAt <= i && !b && !p) { scanEnd = i; break; } }
          else if (ch === '|' && !b && !p && !c && runLastAt <= i) { scanEnd = i; break; }
        }
        const nonPortCol = (e) => colPos >= afterIdx && colPos + 1 < e && !/^(?:\d{1,5}$|\[(?:local-path|redacted|defanged-uri:))/.test(str.slice(colPos + 1, e));
        if (!ok && nonPortCol(scanEnd)) { ok = true; okPos = colPos; }
        if (!ok) return null;
        const end = splitBalancedTagUrlEnd(str, afterIdx, runEnd, runLastAt, authAtMemo);
        if (end <= afterIdx || okPos >= end || (atPos >= 0 && atPos + 1 >= end && !nonPortCol(atPos))) return null;
        const leadSep = m.index > 0 && (str[m.index - 1] === '@' || hasTagProtoRelHeadBefore(str, m.index)) ? ' ' : '';
        const sep = end < str.length && (str[end] === '<' || str[end] === '>' || (end < runEnd && ')]}|'.includes(str[end]) && runLastAt > end)) ? ' ' : '';
        return [`${leadSep}UNC://[redacted]${sep}`, end];
      },
      true,
    );
  }
  // Redact Windows drive paths with either backslash or forward slash (C:\Users\..., C:/Users/...)
  s = s.replace(/(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/])(?:(?:[^\\/\s"'<>|):]|:(?![\\/]{2}))+[\\/])+((?:[^\\/\s"'<>|):]|:(?![\\/]{2}))+)/g, '[local-path]/$1');
  // Redact POSIX user/system home & temp paths (/Users/..., /home/..., /root/..., /private/var/..., /var/folders/..., /etc/...)
  s = s.replace(/(?<![A-Za-z0-9._-])\/(?:Users|home|root|private\/var|var\/folders|etc)\/(?:[^\s"'<>|):]|:(?!\/\/))+/gi, (m) => {
    let base = m.split(/[\\/]+/).filter(Boolean).pop() || 'redacted';
    if (base.length > 64) {
      let cut = 64;
      const lb = base.lastIndexOf('[', cut - 1);
      if (lb !== -1) {
        const rb = base.indexOf(']', lb);
        if (rb >= cut) cut = rb - lb <= 24 ? rb + 1 : lb;
      }
      base = base.slice(0, cut) || 'redacted';
    }
    return `[local-path]/${base}`;
  });
  // Break remaining chat-template and XML boundary delimiters AFTER URL/UNC redaction
  s = s
    .replace(/<\|/g, '< |')
    .replace(/\|>/g, '| >')
    .replace(/<<\s*(\/?\s*SYS)\s*>>/gi, '< <$1> >')
    .replace(/\[\s*(\/?\s*INST)\s*\]/gi, '[ $1 ]')
    .replace(
      /<\s*(\/?)\s*(sophon_untrusted_document|untrusted_document_data|untrusted_document_context|system-reminder|system_prompt|prompt_injection|system|assistant|user|developer|tool_call|tool_result|tool_response|function_calls?|invoke|instructions?)/gi,
      '< $1$2'
    )
    .replace(/\s+/g, ' ')
    .trim();
  if (s === prev) break;
  }
  const chars = Array.from(s);
  if (chars.length <= maxLen) return s;
  const sliced = chars.slice(0, maxLen).join('');
  if (chars[maxLen] !== ' ') {
    const lastSp = sliced.lastIndexOf(' ');
    if (lastSp > 0) {
      const tailTok = sliced.slice(lastSp + 1);
      if (
        tailTok.includes('://') ||
        (tailTok.includes('[') && !tailTok.includes(']')) ||
        (tailTok.includes('<') && !tailTok.includes('>')) ||
        RE_TAG_RAW_SCHEME_TRUNC.test(tailTok)
      ) {
        return sliced.slice(0, lastSp).trimEnd();
      }
    } else {
      const rawM = RE_TAG_RAW_SCHEME_TRUNC.exec(sliced);
      if (rawM) return sliced.slice(0, rawM.index).trimEnd();
    }
  }
  return sliced.trimEnd();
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
