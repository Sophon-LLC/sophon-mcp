/**
 * Zero-dependency Deterministic Document Redline, Track-Changes & Review-Comment Audit Engine (v1.10.0)
 *
 * Audits unaccepted tracked changes (<w:ins>, <w:del>, <w:moveFrom>, <w:moveTo>, field instructions,
 * table cell revisions, whitespace edits, structural/formatting changes, Excel revision logs with
 * sharedStrings & formula/value separation), threaded review comments (DOCX comments + commentsExtended
 * multi-hop resolution + anchored quote ranges, XLSX legacy & M365 threaded comments, PPTX legacy &
 * modern nested-reply comments, PDF review /Annots + %%EOF markers), material commercial value/duration
 * redline shifts, and EN/ZH legal obligation polarity flips — applying deterministic Zero-Echo PII
 * masking and Zero-Reinjection neutralization on supported document layers.
 *
 * Strictly read-only (zero filesystem mutation, zero network egress, zero persistence).
 * MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
 */

import crypto from 'node:crypto';
import zlib from 'node:zlib';
import {
  OOXML_ENGINE_VERSION,
  MAX_OOXML_BYTES,
  decodeXmlEntities,
  stripXmlCommentsAndUnwrapCdata,
  normalizeZipPath,
  resolveInternalRelTarget,
  parseZipPackage,
} from './ooxml-audit.mjs';
import {
  MAX_PDF_BYTES,
  inspectPdfStreams,
  normalizePdfDictNames,
  skipHexStringIfValid,
} from './pdf-audit.mjs';
import {
  UNTRUSTED_NOTICE,
  estimateTokens,
  sliceCodepoints,
  scanXmlLinear,
} from './ooxml-context.mjs';
import { compareCodepoints } from './ooxml-verify.mjs';
import { scanUnicodeText } from './unicode-scan.mjs';
import {
  collectPiiSpansForPrepare,
  maskVisibleTextPiiForPrepare,
} from './doc-pii.mjs';
import {
  normalizeVisibleTextForPrepare,
  collectInjectionSpansForPrepare,
  collectOrphanCredSpansForPrepare,
  defangResidualFenceAndUrlsForPrepare,
} from './doc-injection.mjs';

export const REDLINE_ENGINE_VERSION = OOXML_ENGINE_VERSION;
export const VALID_REDLINE_POLICIES = ['review_audit', 'signoff_gate'];
export const REDLINE_DISCLAIMER =
  'Static technical revision and review-comment hygiene audit on supported document layers only; does not verify substantive legal terms or constitute legal sign-off advice.';

export const SARIF_REDLINE_RULES = [
  {
    id: 'SOPHON-REDLINE-001',
    name: 'UnacceptedTrackedChanges',
    shortDescription: {
      text: 'Unaccepted tracked insertions, deletions, moves, formatting changes, or workbook revision logs remain in the document',
    },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-REDLINE-002',
    name: 'UnresolvedReviewComments',
    shortDescription: {
      text: 'Unresolved review comments, threaded discussions, or unflattened PDF review annotations remain open',
    },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-REDLINE-003',
    name: 'MaterialCommercialValueRedlineShift',
    shortDescription: {
      text: 'Tracked redline modifies a monetary amount, percentage, basis-point figure, or contractual duration/term',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-REDLINE-004',
    name: 'LegalObligationPolarityFlip',
    shortDescription: {
      text: 'Tracked redline reverses or weakens a legal/commercial obligation polarity (e.g., shall <-> shall not, exclusive <-> non-exclusive)',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-REDLINE-005',
    name: 'SignoffHygieneAndAttributionTrail',
    shortDescription: {
      text: 'Residual multi-author redline/comment trail, anonymous revision attribution, uninspected PDF streams, or multi-revision PDF incremental saves detected',
    },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-REDLINE-006',
    name: 'SensitiveDataOrInjectionInRedlineOrComment',
    shortDescription: {
      text: 'PII, secret credential, prompt-injection directive, or invisible Unicode stealth payload detected inside tracked changes or comments (Zero-Echo & Zero-Reinjection applied)',
    },
    defaultConfiguration: { level: 'error' },
  },
];

const DEFAULT_MAX_PREVIEW_TOKENS = 1200;
const MIN_PREVIEW_TOKENS = 128;
const MAX_PREVIEW_TOKENS = 8000;
const MAX_REDLINE_EVENTS = 500;
const MAX_RAW_REDLINE_EVENTS = 4000;
const MAX_COMMENTS = 500;
const MAX_FINDINGS = 200;
const MAX_PREVIEW_PARAS = 80;
const MAX_ANCHOR_QUOTE_CP = 260;
const MAX_FIELD_CP = 360;
const MAX_CONTEXT_CP = 120;
const MAX_XML_SCAN_BYTES = 4_000_000;
const MAX_PDF_DICT_SCAN = 32768;
const MAX_PDF_ANNOTS = 500;
const MAX_PDF_DICT_DEPTH = 64;

const PDF_REVIEW_SUBTYPES = new Set([
  'Text',
  'FreeText',
  'Highlight',
  'Underline',
  'Squiggly',
  'StrikeOut',
  'Caret',
  'Redact',
  'Stamp',
  'Ink',
]);

const PDF_RESOLVED_STATES = new Set(['accepted', 'completed', 'cancelled', 'canceled', 'rejected']);

const FORMATTING_CHANGE_TAGS = new Set([
  'rprchange',
  'pprchange',
  'tblprchange',
  'sectprchange',
  'tblgridchange',
  'trprchange',
  'tcprchange',
  'tblprexchange',
  'numberingchange',
]);

const NON_TEXT_CHILD_TAGS = new Set(['drawing', 'pict', 'object', 'tbl', 'oleobject']);

const RE_COMPLETE_SOPHON_TOKEN =
  /[A-Za-z][A-Za-z0-9+.-]{0,31}:\/\/\[redacted\](?:\/\.\.\.)?|\[(?:REDACTED:[^\]]+|STRIPPED_INJECTION:[^\]]+|HTML_COMMENT_OPEN|HTML_COMMENT_CLOSE|HTML_TAG_DEFANGED|SOPHON_FENCE_TOKEN|DEFANGED_DELIMITER|defanged-uri:[^\]]+|heading|html-img|redacted)\]|\[img:/g;

function asciiCiRegex(pattern, extraFlags = 'gu') {
  let out = '';
  let inClass = false;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === '\\' && i + 1 < pattern.length) {
      out += ch + pattern[i + 1];
      i += 1;
      continue;
    }
    if (ch === '[' && !inClass) {
      inClass = true;
      out += ch;
      continue;
    }
    if (ch === ']' && inClass) {
      inClass = false;
      out += ch;
      continue;
    }
    if (!inClass && ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z'))) {
      out += `[${ch.toUpperCase()}${ch.toLowerCase()}]`;
    } else if (inClass && ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z'))) {
      if (i + 2 < pattern.length && pattern[i + 1] === '-') {
        const endCh = pattern[i + 2];
        if ((endCh >= 'A' && endCh <= 'Z') || (endCh >= 'a' && endCh <= 'z')) {
          out += `${ch.toUpperCase()}-${endCh.toUpperCase()}${ch.toLowerCase()}-${endCh.toLowerCase()}`;
          i += 2;
          continue;
        }
      }
      out += `${ch.toUpperCase()}${ch.toLowerCase()}`;
    } else {
      out += ch;
    }
  }
  return new RegExp(out, extraFlags);
}

const RE_REDLINE_FENCE = asciiCiRegex('(?:BEGIN|END)_SOPHON_REDLINE_REPORT');
const RE_HTML_EXFIL_TAG = asciiCiRegex(
  '<(?:\\/)?(?:iframe|svg|image|embed|object|video|audio|source|link|script|style|form|meta|base)\\b[^>]{0,2048}>?'
);

// Commercial numeric / currency / percentage / duration extractors (strictly linear O(N), bounded)
const RE_CURRENCY_PREFIX = asciiCiRegex(
  '(USD|EUR|GBP|CNY|RMB|JPY|CHF|CAD|AUD|HKD|SGD|人民币|美元|欧元|英镑|港币|日元|\\$|€|£|¥)\\s{0,3}(\\d{1,3}(?:,\\d{3}){0,6}|\\d{1,15})(?:\\.(\\d{1,6}))?\\s{0,2}(thousand|million|billion|trillion|k|m|b|bn|mm|mn|万|亿)?(?:元)?(?![A-Za-z0-9_])'
);
const RE_CURRENCY_SUFFIX = asciiCiRegex(
  '(?<![A-Za-z0-9_.])(\\d{1,3}(?:,\\d{3}){0,6}|\\d{1,15})(?:\\.(\\d{1,6}))?\\s{0,2}(thousand|million|billion|trillion|k|m|b|bn|mm|mn|万|亿)?\\s{0,3}(USD|EUR|GBP|CNY|RMB|JPY|CHF|CAD|AUD|HKD|SGD|dollars|euros|pounds|元|美元|欧元|人民币)(?![A-Za-z0-9_])'
);
const RE_PERCENT_OR_BPS = asciiCiRegex(
  '(?<![A-Za-z0-9_.])(\\d{1,6}(?:\\.\\d{1,6})?)\\s{0,2}(%|percent|pct|bps|basis\\s{1,2}points?)(?![A-Za-z0-9_])'
);
const RE_DURATION_EN = asciiCiRegex(
  '(?<![A-Za-z0-9_.])(?:(net)\\s{1,3}(\\d{1,4})|(\\d{1,4}(?:\\.\\d{1,2})?)\\s{0,2}(business\\s{1,2}days?|calendar\\s{1,2}days?|days?|weeks?|months?|years?|quarters?|hours?))(?![A-Za-z0-9_])'
);
const RE_DURATION_ZH = /([0-9]{1,4}(?:\.[0-9]{1,2})?)\s{0,2}(个?工作日|个?自然日|天|日|周|个?月|年|个?季度|小时)/gu;

// Mask capitalized calendar month "May" before running modal obligation rules (zero calendar false positives)
const RE_CALENDAR_MAY_FOLLOW = /\bMay(?=\s{1,2}(?:[1-3]?\d(?:st|nd|rd|th)?(?:\b|,)|\d{4}\b))/gu;
const RE_CALENDAR_MAY_PREP = /(\b(?:in|of|on|by|from|through|thru|before|after|until|during|dated|month)\s{1,2})May\b/gu;

const OBLIGATION_RULES = [
  {
    id: 'shall_negation',
    label: 'shall <-> shall not',
    pos: asciiCiRegex('(?<![A-Za-z0-9_])shall(?!\\s{1,3}(?:not|never)\\b)(?![A-Za-z0-9_])'),
    neg: asciiCiRegex('(?<![A-Za-z0-9_])shall\\s{1,3}(?:not|never)(?![A-Za-z0-9_])'),
  },
  {
    id: 'must_negation',
    label: 'must <-> must not',
    pos: asciiCiRegex('(?<![A-Za-z0-9_])must(?!\\s{1,3}(?:not|never)\\b)(?![A-Za-z0-9_])'),
    neg: asciiCiRegex('(?<![A-Za-z0-9_])must\\s{1,3}(?:not|never)(?![A-Za-z0-9_])'),
  },
  {
    id: 'will_negation',
    label: 'will <-> will not',
    pos: asciiCiRegex('(?<![A-Za-z0-9_])will(?!\\s{1,3}(?:not|never)\\b)(?![A-Za-z0-9_])'),
    neg: asciiCiRegex('(?<![A-Za-z0-9_])(?:will\\s{1,3}(?:not|never)|won\'t)(?![A-Za-z0-9_])'),
  },
  {
    id: 'may_negation',
    label: 'may <-> may not',
    pos: asciiCiRegex('(?<![A-Za-z0-9_])may(?!\\s{1,3}(?:not|never)\\b)(?![A-Za-z0-9_])'),
    neg: asciiCiRegex('(?<![A-Za-z0-9_])may\\s{1,3}(?:not|never)(?![A-Za-z0-9_])'),
  },
  {
    id: 'mandatory_vs_discretionary',
    label: 'mandatory (shall/must) <-> discretionary (may)',
    pos: asciiCiRegex('(?<![A-Za-z0-9_])(?:shall|must)(?!\\s{1,3}(?:not|never)\\b)(?![A-Za-z0-9_])'),
    neg: asciiCiRegex('(?<![A-Za-z0-9_])may(?!\\s{1,3}(?:not|never)\\b)(?![A-Za-z0-9_])'),
  },
  {
    id: 'prohibition_vs_permission',
    label: 'prohibition (shall/must not) <-> permission (may)',
    pos: asciiCiRegex('(?<![A-Za-z0-9_])may(?!\\s{1,3}(?:not|never)\\b)(?![A-Za-z0-9_])'),
    neg: asciiCiRegex('(?<![A-Za-z0-9_])(?:shall|must)\\s{1,3}(?:not|never)(?![A-Za-z0-9_])'),
  },
  {
    id: 'exclusivity_flip',
    label: 'exclusive <-> non-exclusive',
    pos: asciiCiRegex('(?<![A-Za-z0-9_-])exclusive(?![A-Za-z0-9_])'),
    neg: asciiCiRegex('(?<![A-Za-z0-9_])non-?\\s{0,2}exclusive(?![A-Za-z0-9_])'),
  },
  {
    id: 'revocability_flip',
    label: 'irrevocable <-> revocable',
    pos: asciiCiRegex('(?<![A-Za-z0-9_])irrevocable(?![A-Za-z0-9_])'),
    neg: asciiCiRegex('(?<![A-Za-z0-9_])revocable(?![A-Za-z0-9_])'),
  },
  {
    id: 'liability_cap_flip',
    label: 'unlimited <-> limited/capped',
    pos: asciiCiRegex('(?<![A-Za-z0-9_])(?:unlimited|uncapped)(?![A-Za-z0-9_])'),
    neg: asciiCiRegex('(?<![A-Za-z0-9_])(?:limited|capped)(?![A-Za-z0-9_])'),
  },
  {
    id: 'inclusion_flip',
    label: 'including <-> excluding',
    pos: asciiCiRegex('(?<![A-Za-z0-9_])(?:including|includes)(?![A-Za-z0-9_])'),
    neg: asciiCiRegex('(?<![A-Za-z0-9_])(?:excluding|excludes)(?![A-Za-z0-9_])'),
  },
  {
    id: 'cause_flip',
    label: 'with cause <-> without cause',
    pos: asciiCiRegex('(?<![A-Za-z0-9_])(?:with|for)\\s{1,3}cause(?![A-Za-z0-9_])'),
    neg: asciiCiRegex('(?<![A-Za-z0-9_])without\\s{1,3}cause(?![A-Za-z0-9_])'),
  },
  {
    id: 'perpetuity_flip',
    label: 'perpetual <-> terminable',
    pos: asciiCiRegex('(?<![A-Za-z0-9_])perpetual(?![A-Za-z0-9_])'),
    neg: asciiCiRegex('(?<![A-Za-z0-9_])terminable(?![A-Za-z0-9_])'),
  },
  {
    id: 'sole_vs_joint',
    label: 'sole <-> joint',
    pos: asciiCiRegex('(?<![A-Za-z0-9_])sole(?![A-Za-z0-9_])'),
    neg: asciiCiRegex('(?<![A-Za-z0-9_])joint(?![A-Za-z0-9_])'),
  },
  {
    id: 'zh_mandatory_flip',
    label: '应当/必须 <-> 不得/不应/无需',
    pos: /(?<![不无免非])(?:应当|必须|须)/gu,
    neg: /(?:不得|不应|不应当|无需|免除|不承担)/gu,
  },
  {
    id: 'zh_prohibition_vs_permission',
    label: '允许/承担 (可以/有权/承担) <-> 禁止/免除 (不得/禁止/不承担)',
    pos: /(?:可以|有权|(?<![不无免非])承担|(?<![不无免非获取])得(?![不到]))/gu,
    neg: /(?:不得|禁止|严禁|无权|不承担|免除)/gu,
  },
  {
    id: 'zh_exclusivity_flip',
    label: '排他/独家 <-> 非排他/非独家',
    pos: /(?<!非)(?:排他|独家)/gu,
    neg: /(?:非排他|非独家)/gu,
  },
  {
    id: 'zh_revocability_flip',
    label: '不可撤销 <-> 可撤销',
    pos: /不可撤销/gu,
    neg: /(?<!不)可撤销/gu,
  },
  {
    id: 'zh_cap_flip',
    label: '无上限/不设上限 <-> 上限/不超过',
    pos: /(?:无上限|不设上限)/gu,
    neg: /(?<![无不设])(?:上限|不超过)/gu,
  },
  {
    id: 'zh_inclusion_flip',
    label: '包含/包括 <-> 不包含/不包括/除外',
    pos: /(?<!不)(?:包含|包括)/gu,
    neg: /(?:不包含|不包括|除外)/gu,
  },
];

const RE_HIGH_STAKES_LEGAL_TERM = asciiCiRegex(
  '(?<![A-Za-z0-9_])(?:indemnif(?:y|ies|ication|ied)|liabilit(?:y|ies)|liable|warrant(?:y|ies)|auto-?renew(?:al|s)?|automatic\\s{1,3}renewal|liquidated\\s{1,3}damages|arbitration|governing\\s{1,3}law|termination|assign(?:ment|able)?|confidential(?:ity)?|intellectual\\s{1,3}property|subcontract(?:ing|s|ed)?)(?![A-Za-z0-9_])'
);
const RE_NEGATION_WORD_EN = asciiCiRegex(
  '(?<![A-Za-z0-9_])(?:not|no|never|without|waive[sd]?|disclaim(?:s|ed|ing)?|exempt(?:s|ed)?|none)(?![A-Za-z0-9_])'
);
const RE_HIGH_STAKES_LEGAL_TERM_ZH = /(?:赔偿|责任|担保|违约|转让|转包|保密|知识产权|解除|终止|上限)/gu;
const RE_NEGATION_WORD_ZH = /(?:不得|禁止|严禁|免除|不承担|无需|不|无)/gu;

function normalizeRedlinePolicy(raw) {
  if (typeof raw === 'string' && VALID_REDLINE_POLICIES.includes(raw)) return raw;
  return 'review_audit';
}

function clampPreviewTokens(raw) {
  if (raw === undefined || raw === null || raw === '') return DEFAULT_MAX_PREVIEW_TOKENS;
  const f = Number(raw);
  if (!Number.isFinite(f)) return DEFAULT_MAX_PREVIEW_TOKENS;
  const n = Math.floor(f);
  if (n <= 0) return DEFAULT_MAX_PREVIEW_TOKENS;
  if (n < MIN_PREVIEW_TOKENS) return MIN_PREVIEW_TOKENS;
  if (n > MAX_PREVIEW_TOKENS) return MAX_PREVIEW_TOKENS;
  return n;
}

function round1HalfAway(val) {
  if (!Number.isFinite(val)) return 0;
  return val >= 0 ? Math.floor(val * 10 + 0.5) / 10 : -Math.floor(-val * 10 + 0.5) / 10;
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function cpLength(str) {
  if (!str) return 0;
  return Array.from(str).length;
}

function utf8ByteLength(str) {
  return Buffer.byteLength(str || '', 'utf8');
}

/**
 * Full Zero-Echo + Zero-Reinjection anchor sanitizer: runs full Unicode stealth, PII, prompt-injection,
 * fence, and HTML exfil tag neutralization BEFORE 160-cp token-safe truncation so long hostile sheet names
 * or comment IDs can never leak partial secrets or unstripped injections.
 */
function defangRedlineAnchor(raw, fctx = null) {
  const s = String(raw === undefined || raw === null ? '' : raw);
  if (!s) return 'document';
  const ctx = fctx || { injCounter: { count: 0 }, piiCounter: { count: 0 }, recordSecurityFinding: null };
  let a = sanitizeRedlineField(s, ctx, 160).text;
  const cleaned = a.replace(/[`|]/g, '_').replace(/[\r\n]+/g, ' ').replace(/ {2,}/g, ' ').trim();
  if (cleaned !== a) {
    a = sanitizeRedlineField(cleaned, ctx, 160).text.replace(/[`|]/g, '_').replace(/[\r\n]+/g, ' ').replace(/ {2,}/g, ' ').trim();
  } else {
    a = cleaned;
  }
  return a || 'document';
}

function getAttr(attrs, ...names) {
  if (!attrs) return '';
  for (const name of names) {
    if (attrs[name] !== undefined) return String(attrs[name]);
  }
  const want = new Set(names.map((n) => n.toLowerCase()));
  for (const [k, v] of Object.entries(attrs)) {
    const low = k.toLowerCase();
    const idx = low.indexOf(':');
    const local = idx === -1 ? low : low.slice(idx + 1);
    if (want.has(low) || want.has(local)) return String(v);
  }
  return '';
}

function safeTruncatePreserveTokens(text, maxCp) {
  if (!text) return '';
  const cps = Array.from(text);
  if (cps.length <= maxCp) return text;
  let cut = Math.max(1, maxCp - 1);
  if (text.includes('[') || text.includes('UNC://')) {
    const utf16ToCp = new Int32Array(text.length + 1);
    let cpPos = 0;
    for (let u = 0; u < text.length; ) {
      utf16ToCp[u] = cpPos;
      const code = text.charCodeAt(u);
      if (code >= 0xd800 && code <= 0xdbff && u + 1 < text.length) {
        const loCode = text.charCodeAt(u + 1);
        if (loCode >= 0xdc00 && loCode <= 0xdfff) {
          utf16ToCp[u + 1] = cpPos;
          u += 2;
          cpPos += 1;
          continue;
        }
      }
      u += 1;
      cpPos += 1;
    }
    utf16ToCp[text.length] = cpPos;
    RE_COMPLETE_SOPHON_TOKEN.lastIndex = 0;
    let m;
    while ((m = RE_COMPLETE_SOPHON_TOKEN.exec(text)) !== null) {
      const sCp = utf16ToCp[m.index];
      const eCp = utf16ToCp[m.index + m[0].length];
      if (sCp < cut && cut < eCp) {
        cut = sCp;
        break;
      }
      if (sCp >= cut) break;
    }
  }
  const prefix = cps.slice(0, cut).join('').trimEnd();
  return prefix ? `${prefix}…` : '…';
}

function safeTailPreserveTokens(text, maxCp) {
  if (!text) return '';
  const cps = Array.from(text);
  if (cps.length <= maxCp) return text;
  let start = cps.length - maxCp;
  if (text.includes('[')) {
    const utf16ToCp = new Int32Array(text.length + 1);
    let cpPos = 0;
    for (let u = 0; u < text.length; ) {
      utf16ToCp[u] = cpPos;
      const code = text.charCodeAt(u);
      if (code >= 0xd800 && code <= 0xdbff && u + 1 < text.length) {
        const lo = text.charCodeAt(u + 1);
        if (lo >= 0xdc00 && lo <= 0xdfff) {
          utf16ToCp[u + 1] = cpPos;
          u += 2;
          cpPos += 1;
          continue;
        }
      }
      u += 1;
      cpPos += 1;
    }
    utf16ToCp[text.length] = cpPos;
    RE_COMPLETE_SOPHON_TOKEN.lastIndex = 0;
    let m;
    while ((m = RE_COMPLETE_SOPHON_TOKEN.exec(text)) !== null) {
      const sCp = utf16ToCp[m.index];
      const eCp = utf16ToCp[m.index + m[0].length];
      if (sCp < start && start < eCp) {
        start = eCp;
        break;
      }
      if (sCp >= start) break;
    }
  }
  return cps.slice(start).join('').trimStart();
}

function truncateByTokenBudget(text, maxTokens) {
  if (!text) return '';
  if (estimateTokens(text) <= maxTokens) return text;
  const suffix = '… [truncated]';
  const avail = Math.max(8, maxTokens - estimateTokens(suffix));
  const cps = Array.from(text);
  let lo = 1;
  let hi = cps.length;
  let best = 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (estimateTokens(cps.slice(0, mid).join('')) <= avail) {
      best = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  const safePrefix = safeTruncatePreserveTokens(text, best + 1);
  return `${safePrefix.replace(/…$/, '').trimEnd()}${suffix}`;
}

/**
 * Zero-Echo + Zero-Reinjection sanitizer for EVERY untrusted redline/comment/metadata field.
 * Simultaneously merges overlapping PII & prompt-injection spans, strips invisible Unicode stealth
 * payloads, neutralizes residual fences (including SOPHON_REDLINE_REPORT), HTML exfil tags & URLs,
 * and collapses newlines so Markdown digest forgery is impossible.
 */
function sanitizeRedlineField(rawText, ctx, maxCp = MAX_FIELD_CP, fromTail = false) {
  const raw = String(rawText === undefined || rawText === null ? '' : rawText);
  if (!raw) return { text: '', hadSecurityHit: false, securityKinds: [] };

  const securityKinds = [];
  let maxSev = null;
  const bumpSev = (sev) => {
    const rank = { low: 1, medium: 2, high: 3, critical: 4 };
    if (!maxSev || (rank[sev] || 0) > (rank[maxSev] || 0)) maxSev = sev;
  };

  // 1. Check Unicode stealth payloads before normalization strips them
  const uni = scanUnicodeText(raw);
  if (uni && (uni.total_hidden || 0) > 0) {
    if ((uni.counts?.unicode_tag || 0) > 0 || (uni.counts?.bidi_control || 0) > 0) {
      securityKinds.push('invisible_unicode_stealth');
      bumpSev('critical');
    } else if ((uni.counts?.zero_width || 0) >= 3) {
      securityKinds.push('invisible_zero_width_cluster');
      bumpSev('high');
    }
  }

  // 2. Normalize visible text (strips stealth/control chars) and collapse newlines BEFORE
  // PII/injection/defang convergence so newline-split PII (PAN/IBAN) & directives never bypass detection
  const norm = normalizeVisibleTextForPrepare(raw);
  const normSingleLine = norm.text ? norm.text.replace(/[\r\n]+/g, ' ').replace(/ {2,}/g, ' ').trim() : '';
  let text = normSingleLine;

  // 3. Simultaneous PII + Prompt-Injection span collection and union-interval merge
  if (text) {
    const injSpans = collectInjectionSpansForPrepare(text);
    const piiSpans = collectPiiSpansForPrepare(text);

    if (injSpans.length > 0 || piiSpans.length > 0) {
      const combined = [];
      for (const sp of injSpans) combined.push({ type: 'inj', ...sp });
      for (const sp of piiSpans) combined.push({ type: 'pii', ...sp });
      combined.sort(
        (a, b) =>
          a.start - b.start ||
          (b.end - b.start) - (a.end - a.start) ||
          (a.type === 'pii' ? 0 : 1) - (b.type === 'pii' ? 0 : 1) ||
          compareCodepoints(a.rule_id, b.rule_id)
      );

      const clusters = [];
      for (const sp of combined) {
        const last = clusters.length > 0 ? clusters[clusters.length - 1] : null;
        if (last && sp.start < last.end) {
          if (sp.end > last.end) last.end = sp.end;
          last.items.push(sp);
        } else {
          clusters.push({ start: sp.start, end: sp.end, items: [sp] });
        }
      }

      const out = [];
      let cursor = 0;
      for (const cl of clusters) {
        if (cl.start > cursor) out.push(text.slice(cursor, cl.start));
        const clInj = cl.items.filter((x) => x.type === 'inj');
        const clPii = cl.items.filter((x) => x.type === 'pii');
        const tokens = [];

        if (clInj.length > 0) {
          const primary = clInj[0];
          ctx.injCounter.count += 1;
          tokens.push(`[STRIPPED_INJECTION:${primary.rule_id}#${ctx.injCounter.count}]`);
          securityKinds.push(`injection:${primary.rule_id}`);
          bumpSev('critical');
        }
        for (const p of clPii) {
          ctx.piiCounter.count += 1;
          tokens.push(`[REDACTED:${p.rule_id}#${ctx.piiCounter.count}]`);
          securityKinds.push(`pii:${p.rule_id}`);
          bumpSev(p.severity === 'high' ? 'critical' : 'high');
        }
        out.push(tokens.join(' '));
        cursor = cl.end;
      }
      if (cursor < text.length) out.push(text.slice(cursor));
      text = out.join('');
    }
  }

  // 4. Mandatory second-pass Zero-Echo PII check
  if (text) {
    const residual = maskVisibleTextPiiForPrepare(text, ctx.piiCounter);
    if (residual.maskedSpans.length > 0) {
      text = residual.text;
      for (const p of residual.maskedSpans) {
        securityKinds.push(`pii:${p.rule_id}`);
        bumpSev(p.severity === 'high' ? 'critical' : 'high');
      }
    }
  }

  // 5. Joint fixpoint convergence over {fence/URL/HTML defang, multi-pass injection stripping, zero-echo PII masking}
  if (text) {
    const applyRedlineDefang = (inp) => {
      let d = inp;
      RE_REDLINE_FENCE.lastIndex = 0;
      d = d.replace(RE_REDLINE_FENCE, '[SOPHON_FENCE_TOKEN]');
      d = defangResidualFenceAndUrlsForPrepare(d);
      RE_HTML_EXFIL_TAG.lastIndex = 0;
      d = d.replace(RE_HTML_EXFIL_TAG, '[HTML_TAG_DEFANGED]');
      return d.replace(/[\r\n]+/g, ' ').replace(/ {2,}/g, ' ').trim();
    };
    const convergeRedlineInj = () => {
      if (!text) return false;
      let changed = false;
      for (let pass = 0; pass < 32; pass += 1) {
        const postInj = collectInjectionSpansForPrepare(text);
        if (postInj.length === 0) break;
        postInj.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start) || compareCodepoints(a.rule_id, b.rule_id));
        const merged = [];
        for (const sp of postInj) {
          const last = merged.length > 0 ? merged[merged.length - 1] : null;
          if (last && sp.start < last.end) {
            if (sp.end > last.end) last.end = sp.end;
          } else {
            merged.push({ start: sp.start, end: sp.end, rule_id: sp.rule_id });
          }
        }
        const out2 = [];
        let cur2 = 0;
        for (const sp of merged) {
          if (sp.start > cur2) out2.push(text.slice(cur2, sp.start));
          ctx.injCounter.count += 1;
          out2.push(`[STRIPPED_INJECTION:${sp.rule_id}#${ctx.injCounter.count}]`);
          securityKinds.push(`injection:${sp.rule_id}`);
          bumpSev('critical');
          cur2 = sp.end;
        }
        if (cur2 < text.length) out2.push(text.slice(cur2));
        const nextText = out2.join('');
        if (nextText === text) break;
        text = nextText;
        changed = true;
      }
      const remInj = collectInjectionSpansForPrepare(text);
      if (remInj.length > 0) {
        remInj.sort((a, b) => (a.severity === 'high' ? 0 : 1) - (b.severity === 'high' ? 0 : 1) || a.start - b.start || compareCodepoints(a.rule_id, b.rule_id));
        ctx.injCounter.count += 1;
        text = `[STRIPPED_INJECTION:${remInj[0].rule_id}#${ctx.injCounter.count}]`;
        securityKinds.push(`injection:${remInj[0].rule_id}`);
        bumpSev('critical');
        changed = true;
      }
      return changed;
    };
    const applyRedlinePii = () => {
      if (!text) return false;
      const postPii = maskVisibleTextPiiForPrepare(text, ctx.piiCounter);
      if (postPii.maskedSpans.length === 0) return false;
      text = postPii.text;
      for (const p of postPii.maskedSpans) {
        securityKinds.push(`pii:${p.rule_id}`);
        bumpSev(p.severity === 'high' ? 'critical' : 'high');
      }
      return true;
    };
    let injDirty = text !== normSingleLine;
    let piiDirty = false;
    for (let jPass = 0; jPass < 16; jPass += 1) {
      let jChanged = false;
      const defanged = applyRedlineDefang(text);
      if (defanged !== text) {
        text = defanged;
        if (!securityKinds.some((k) => k.startsWith('injection:'))) {
          securityKinds.push('defanged_fence_or_uri');
          bumpSev('high');
        }
        piiDirty = true;
        injDirty = true;
        jChanged = true;
      }
      if (piiDirty) {
        piiDirty = false;
        if (applyRedlinePii()) {
          injDirty = true;
          jChanged = true;
        }
      }
      if (injDirty) {
        injDirty = false;
        if (convergeRedlineInj()) {
          piiDirty = true;
          jChanged = true;
        }
      }
      if (!jChanged && !injDirty && !piiDirty) break;
    }
    if (text && (injDirty || piiDirty)) {
      if (applyRedlinePii()) text = applyRedlineDefang(text);
      if (convergeRedlineInj()) text = applyRedlineDefang(text);
      const remPii = collectPiiSpansForPrepare(text);
      if (remPii.length > 0) {
        ctx.piiCounter.count += 1;
        text = `[REDACTED:${remPii[0].rule_id}#${ctx.piiCounter.count}]`;
        securityKinds.push(`pii:${remPii[0].rule_id}`);
        bumpSev(remPii[0].severity === 'high' ? 'critical' : 'high');
      }
      const remInj = collectInjectionSpansForPrepare(text);
      if (remInj.length > 0) {
        ctx.injCounter.count += 1;
        text = `[STRIPPED_INJECTION:${remInj[0].rule_id}#${ctx.injCounter.count}]`;
        securityKinds.push(`injection:${remInj[0].rule_id}`);
        bumpSev('critical');
      }
    }
  }

  // 6. Collapse embedded newlines to single spaces so markdown_digest cannot be forged across lines
  if (text) {
    text = text.replace(/[\r\n]+/g, ' ').replace(/ {2,}/g, ' ').trim();
  }

  // 7. Bound length without splitting replacement tokens or surrogate pairs
  if (maxCp > 0) {
    text = fromTail ? safeTailPreserveTokens(text, maxCp) : safeTruncatePreserveTokens(text, maxCp);
  }

  const dedupKinds = Array.from(new Set(securityKinds)).sort(compareCodepoints);
  if (dedupKinds.length > 0 && ctx.recordSecurityFinding) {
    ctx.recordSecurityFinding(maxSev || 'high', dedupKinds);
  }

  return { text, hadSecurityHit: dedupKinds.length > 0, securityKinds: dedupKinds };
}

function normalizeSanitizedDate(rawDate, fctx) {
  if (!rawDate) return '';
  const s = String(rawDate).trim();
  if (!s) return '';
  // Strict PDF date D:YYYY[MM[DD[HH[mm[SS]]]]] with optional timezone suffix (no trailing injection payload)
  const pdfM = /^D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?(?:[Zz]|[+-]\d{2}'?\d{2}'?)?$/.exec(s);
  if (pdfM) {
    const yr = pdfM[1];
    const mo = pdfM[2] || '01';
    const da = pdfM[3] || '01';
    const hh = pdfM[4] || '00';
    const mi = pdfM[5] || '00';
    const ss = pdfM[6] || '00';
    return `${yr}-${mo}-${da}T${hh}:${mi}:${ss}Z`;
  }
  // Strict ISO-8601 date/timestamp fast path (zero untrusted prose)
  if (/^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/.test(s)) {
    return sliceCodepoints(s, 40);
  }
  // Non-standard date attribute: ALWAYS run full Zero-Echo + Zero-Reinjection sanitization
  return sanitizeRedlineField(s, fctx, 40).text;
}

function scaleMultiplier(unit) {
  if (!unit) return 1;
  const u = unit.toLowerCase();
  if (u === 'k' || u === 'thousand') return 1e3;
  if (u === 'm' || u === 'mm' || u === 'mn' || u === 'million') return 1e6;
  if (u === 'b' || u === 'bn' || u === 'billion') return 1e9;
  if (u === 'trillion') return 1e12;
  if (u === '万') return 1e4;
  if (u === '亿') return 1e8;
  return 1;
}

function normalizeUnicodeDigits(text) {
  if (!text) return '';
  let out = '';
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 0xff10 && code <= 0xff19) {
      out += String.fromCharCode(code - 0xff10 + 0x30);
    } else if (code >= 0x0660 && code <= 0x0669) {
      out += String.fromCharCode(code - 0x0660 + 0x30);
    } else if (code >= 0x06f0 && code <= 0x06f9) {
      out += String.fromCharCode(code - 0x06f0 + 0x30);
    } else {
      out += text[i];
    }
  }
  return out;
}

function normalizeCurrencyCode(sym) {
  const s = String(sym || '').trim().toLowerCase();
  if (s === '$' || s === 'usd' || s === 'dollars' || s === '美元') return 'USD';
  if (s === '€' || s === 'eur' || s === 'euros' || s === '欧元') return 'EUR';
  if (s === '£' || s === 'gbp' || s === 'pounds' || s === '英镑') return 'GBP';
  if (s === '¥' || s === 'cny' || s === 'rmb' || s === '人民币' || s === '元') return 'CNY';
  if (s === 'jpy' || s === '日元') return 'JPY';
  if (s === 'hkd' || s === '港币') return 'HKD';
  if (s === 'chf' || s === 'cad' || s === 'aud' || s === 'sgd') return s.toUpperCase();
  return s ? s.toUpperCase() : 'UNKNOWN';
}

function durationUnitBasis(unit) {
  const u = unit.toLowerCase().replace(/\s+/g, ' ').trim();
  if (u.includes('business') || u.includes('工作日')) return 'business_days';
  if (u.includes('calendar') || u.includes('自然日')) return 'calendar_days';
  if (u === 'net') return 'net_days';
  if (u.includes('hour') || u === '小时') return 'hours';
  if (u.includes('day') || u === '天' || u === '日') return 'days';
  if (u.includes('week') || u === '周') return 'weeks';
  if (u.includes('month') || u.includes('月')) return 'months';
  if (u.includes('quarter') || u.includes('季度')) return 'quarters';
  if (u.includes('year') || u === '年') return 'years';
  return 'days';
}

function durationUnitDays(unit) {
  const u = unit.toLowerCase().replace(/\s+/g, ' ').trim();
  if (u.includes('hour') || u === '小时') return 1 / 24;
  if (u.includes('day') || u === '天' || u === '日' || u.includes('工作日') || u.includes('自然日') || u === 'net') return 1;
  if (u.includes('week') || u === '周') return 7;
  if (u.includes('month') || u.includes('月')) return 30;
  if (u.includes('quarter') || u.includes('季度')) return 90;
  if (u.includes('year') || u === '年') return 365;
  return 1;
}

function extractCommercialValues(rawText) {
  if (!rawText) return [];
  const text = normalizeUnicodeDigits(rawText);
  const found = [];
  const seenSpan = [];
  const overlaps = (s, e) => seenSpan.some(([a, b]) => s < b && e > a);

  const scan = (re, builder) => {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      const s = m.index;
      const e = s + m[0].length;
      if (overlaps(s, e)) continue;
      const item = builder(m);
      if (item) {
        seenSpan.push([s, e]);
        found.push(item);
      }
      if (found.length >= 20) break;
    }
  };

  scan(RE_CURRENCY_PREFIX, (m) => {
    const rawNum = Number(m[2].replace(/,/g, '') + (m[3] ? `.${m[3]}` : ''));
    if (!Number.isFinite(rawNum)) return null;
    const val = rawNum * scaleMultiplier(m[4]);
    return { category: 'currency', raw: m[0].trim(), value: val, currency_code: normalizeCurrencyCode(m[1]) };
  });

  scan(RE_CURRENCY_SUFFIX, (m) => {
    const rawNum = Number(m[1].replace(/,/g, '') + (m[2] ? `.${m[2]}` : ''));
    if (!Number.isFinite(rawNum)) return null;
    const val = rawNum * scaleMultiplier(m[3]);
    return { category: 'currency', raw: m[0].trim(), value: val, currency_code: normalizeCurrencyCode(m[4]) };
  });

  scan(RE_PERCENT_OR_BPS, (m) => {
    const rawNum = Number(m[1]);
    if (!Number.isFinite(rawNum)) return null;
    const unit = m[2].toLowerCase();
    const isBps = unit.startsWith('bps') || unit.startsWith('basis');
    return { category: isBps ? 'bps' : 'percentage', raw: m[0].trim(), value: rawNum };
  });

  scan(RE_DURATION_EN, (m) => {
    const isNet = Boolean(m[1]);
    const numStr = isNet ? m[2] : m[3];
    const unitStr = isNet ? 'net' : m[4];
    const rawNum = Number(numStr);
    if (!Number.isFinite(rawNum)) return null;
    return {
      category: 'duration',
      raw: m[0].trim(),
      value: rawNum * durationUnitDays(unitStr),
      duration_basis: durationUnitBasis(unitStr),
    };
  });

  scan(RE_DURATION_ZH, (m) => {
    const rawNum = Number(m[1]);
    if (!Number.isFinite(rawNum)) return null;
    return {
      category: 'duration',
      raw: m[0].trim(),
      value: rawNum * durationUnitDays(m[2]),
      duration_basis: durationUnitBasis(m[2]),
    };
  });

  return found;
}

function compareCommercialValueLists(bVals, aVals, kind) {
  if (bVals.length === 0 && aVals.length === 0) return null;

  // Cancel identical (category, unit/currency, value, raw) tokens between before & after so multi-number clauses catch changed numbers
  const remA = aVals.map((x) => ({ ...x, used: false }));
  const diffB = [];
  for (const b of bVals) {
    const match = remA.find(
      (a) =>
        !a.used &&
        a.category === b.category &&
        (a.currency_code || '') === (b.currency_code || '') &&
        (a.duration_basis || '') === (b.duration_basis || '') &&
        Math.abs(a.value - b.value) < 1e-9 &&
        a.raw.toLowerCase() === b.raw.toLowerCase()
    );
    if (match) match.used = true;
    else diffB.push(b);
  }
  const diffA = remA.filter((a) => !a.used);

  if (diffB.length === 0 && diffA.length === 0) return null;

  if (diffB.length > 0 && diffA.length > 0) {
    const b = diffB[0];
    const a = diffA.find((x) => x.category === b.category) || diffA[0];
    let deltaNote = `${b.raw} -> ${a.raw}`;
    let comparisonStatus = 'NOT_COMPARABLE';

    if (b.category === a.category) {
      if (b.category === 'currency' && b.currency_code && a.currency_code && b.currency_code !== a.currency_code) {
        comparisonStatus = 'CURRENCY_CHANGED';
        deltaNote = `${b.raw} -> ${a.raw} (currency changed: ${b.currency_code} -> ${a.currency_code})`;
      } else if (
        b.category === 'duration' &&
        b.duration_basis &&
        a.duration_basis &&
        b.duration_basis !== a.duration_basis &&
        (b.duration_basis === 'business_days' ||
          a.duration_basis === 'business_days' ||
          b.duration_basis === 'calendar_days' ||
          a.duration_basis === 'calendar_days' ||
          b.duration_basis === 'net_days' ||
          a.duration_basis === 'net_days' ||
          Math.abs(a.value - b.value) < 1e-9)
      ) {
        const isDayBasis =
          (b.duration_basis === 'business_days' || b.duration_basis === 'calendar_days' || b.duration_basis === 'days' || b.duration_basis === 'net_days') &&
          (a.duration_basis === 'business_days' || a.duration_basis === 'calendar_days' || a.duration_basis === 'days' || a.duration_basis === 'net_days');
        comparisonStatus = isDayBasis ? 'DAY_BASIS_CHANGED' : 'DURATION_BASIS_CHANGED';
        deltaNote = `${b.raw} -> ${a.raw} (${isDayBasis ? 'day basis' : 'duration basis'} changed: ${b.duration_basis} -> ${a.duration_basis})`;
      } else if (b.value !== 0) {
        comparisonStatus = 'COMPARABLE';
        const pct = round1HalfAway(((a.value - b.value) / Math.abs(b.value)) * 100);
        const sign = pct >= 0 ? '+' : '';
        deltaNote = `${b.raw} -> ${a.raw} (${sign}${pct.toFixed(1)}%)`;
      }
    }
    return {
      category: b.category,
      comparison_status: comparisonStatus,
      before_tokens: diffB.slice(0, 4).map((x) => x.raw),
      after_tokens: diffA.slice(0, 4).map((x) => x.raw),
      magnitude_note: deltaNote,
    };
  }

  const items = diffB.length > 0 ? diffB : diffA;
  const direction = diffB.length > 0 ? 'removed' : 'added';
  return {
    category: items[0].category,
    comparison_status: direction === 'added' ? 'ADDED' : 'REMOVED',
    before_tokens: diffB.slice(0, 4).map((x) => x.raw),
    after_tokens: diffA.slice(0, 4).map((x) => x.raw),
    magnitude_note: `${direction} ${items[0].category} (${items[0].raw}) [${kind}]`,
  };
}

function tailCodepoints(str, maxCp) {
  if (!str) return '';
  const cps = Array.from(str);
  return cps.length <= maxCp ? str : cps.slice(cps.length - maxCp).join('');
}

function detectCommercialValueShift(beforeText, afterText, kind, isWorkbookCell = false, localBefore = '', localAfter = '') {
  const direct = compareCommercialValueLists(
    extractCommercialValues(beforeText),
    extractCommercialValues(afterText),
    kind
  );
  if (direct) return direct;

  // Token-level number-only Word diff fallback (e.g., $<del>5M</del><ins>500K</ins>, Net <del>30</del><ins>90</ins>, <del>5</del><ins>15</ins>%)
  const normB = normalizeUnicodeDigits(beforeText);
  const normA = normalizeUnicodeDigits(afterText);
  if ((localBefore || localAfter) && (/[0-9]/.test(normB) || /[0-9]/.test(normA))) {
    const contextual = compareCommercialValueLists(
      extractCommercialValues(localBefore),
      extractCommercialValues(localAfter),
      kind
    );
    if (contextual) return contextual;
  }

  if (
    isWorkbookCell &&
    /^-?\d{1,15}(?:\.\d{1,6})?$/.test(beforeText.trim()) &&
    /^-?\d{1,15}(?:\.\d{1,6})?$/.test(afterText.trim())
  ) {
    const bv = Number(beforeText.trim());
    const av = Number(afterText.trim());
    if (Number.isFinite(bv) && Number.isFinite(av) && Math.abs(av - bv) > 1e-9) {
      const signFlipped = (bv > 0 && av < 0) || (bv < 0 && av > 0);
      const relDiff = bv !== 0 ? Math.abs((av - bv) / Math.abs(bv)) : 1;
      if (signFlipped || relDiff >= 0.1) {
        let note = `${beforeText.trim()} -> ${afterText.trim()}`;
        if (bv !== 0) {
          const pct = round1HalfAway(((av - bv) / Math.abs(bv)) * 100);
          note = `${beforeText.trim()} -> ${afterText.trim()} (${pct >= 0 ? '+' : ''}${pct.toFixed(1)}%)`;
        }
        return {
          category: 'workbook_numeric',
          comparison_status: bv !== 0 ? 'COMPARABLE' : 'NOT_COMPARABLE',
          before_tokens: [beforeText.trim()],
          after_tokens: [afterText.trim()],
          magnitude_note: note,
        };
      }
    }
  }
  return null;
}

function maskCalendarMay(text) {
  if (!text || !text.includes('May')) return text;
  RE_CALENDAR_MAY_FOLLOW.lastIndex = 0;
  let out = text.replace(RE_CALENDAR_MAY_FOLLOW, '[MONTH]');
  RE_CALENDAR_MAY_PREP.lastIndex = 0;
  out = out.replace(RE_CALENDAR_MAY_PREP, '$1[MONTH]');
  return out;
}

function countMatches(re, text) {
  if (!text) return 0;
  re.lastIndex = 0;
  const m = text.match(re);
  return m ? m.length : 0;
}

function detectObligationPolarityFlip(beforeText, afterText, beforeClause, afterClause) {
  const bClause = maskCalendarMay(beforeClause || beforeText || '');
  const aClause = maskCalendarMay(afterClause || afterText || '');
  if (!bClause && !aClause) return null;

  for (const rule of OBLIGATION_RULES) {
    const bPos = countMatches(rule.pos, bClause);
    const bNeg = countMatches(rule.neg, bClause);
    const aPos = countMatches(rule.pos, aClause);
    const aNeg = countMatches(rule.neg, aClause);

    if (aNeg > bNeg && aPos < bPos) {
      return { flip_id: rule.id, flip_label: rule.label, direction: 'positive_to_negative' };
    }
    if (aPos > bPos && aNeg < bNeg) {
      return { flip_id: rule.id, flip_label: rule.label, direction: 'negative_to_positive' };
    }
  }

  // High-stakes legal term paired with negation insertion/deletion
  const deltaText = `${beforeText || ''} ${afterText || ''}`;
  if (countMatches(RE_NEGATION_WORD_EN, deltaText) > 0) {
    RE_HIGH_STAKES_LEGAL_TERM.lastIndex = 0;
    const clauseMatch = RE_HIGH_STAKES_LEGAL_TERM.exec(`${bClause} ${aClause}`);
    if (clauseMatch) {
      const bNegCount = countMatches(RE_NEGATION_WORD_EN, bClause);
      const aNegCount = countMatches(RE_NEGATION_WORD_EN, aClause);
      if (bNegCount !== aNegCount) {
        return {
          flip_id: 'high_stakes_clause_negation',
          flip_label: `negation toggled on '${clauseMatch[0].toLowerCase()}' clause`,
          direction: aNegCount > bNegCount ? 'positive_to_negative' : 'negative_to_positive',
        };
      }
    }
  }

  // Chinese high-stakes legal term paired with negation insertion/deletion
  if (countMatches(RE_NEGATION_WORD_ZH, deltaText) > 0) {
    RE_HIGH_STAKES_LEGAL_TERM_ZH.lastIndex = 0;
    const zhMatch = RE_HIGH_STAKES_LEGAL_TERM_ZH.exec(`${bClause} ${aClause}`);
    if (zhMatch) {
      const bNegZh = countMatches(RE_NEGATION_WORD_ZH, bClause);
      const aNegZh = countMatches(RE_NEGATION_WORD_ZH, aClause);
      if (bNegZh !== aNegZh) {
        return {
          flip_id: 'zh_high_stakes_clause_negation',
          flip_label: `negation toggled on '${zhMatch[0]}' clause`,
          direction: aNegZh > bNegZh ? 'positive_to_negative' : 'negative_to_positive',
        };
      }
    }
  }

  return null;
}

let CRC32_TABLE = null;
function crc32Buf(buf) {
  if (!CRC32_TABLE) {
    CRC32_TABLE = new Uint32Array(256);
    for (let n = 0; n < 256; n += 1) {
      let c = n;
      for (let k = 0; k < 8; k += 1) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      CRC32_TABLE[n] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

const RE_ZIP_TEXT_PART = /\.(?:xml|rels|vml|txt|csv|htm|html|json)$/i;
const MAX_ZIP_ENTRIES_PARITY = 2000;
const MAX_ZIP_ENTRY_UNCOMPRESSED_PARITY = 4 * 1024 * 1024;
const MAX_ZIP_TOTAL_UNCOMPRESSED_PARITY = 20 * 1024 * 1024;

function readSafeU64LE(buf, offset) {
  if (offset < 0 || offset + 8 > buf.length) return -1;
  const lo = buf.readUInt32LE(offset);
  const hi = buf.readUInt32LE(offset + 4);
  if (hi > 0x1fffff) return -1; // exceeds Number.MAX_SAFE_INTEGER
  return hi * 0x100000000 + lo;
}

function parseZip64Extra(extraBuf, needUncomp, needComp, needOff) {
  let p = 0;
  while (p + 4 <= extraBuf.length) {
    const hid = extraBuf.readUInt16LE(p);
    const sz = extraBuf.readUInt16LE(p + 2);
    if (p + 4 + sz > extraBuf.length) return null;
    if (hid === 0x0001) {
      let cur = p + 4;
      const end = cur + sz;
      const out = {};
      if (needUncomp) {
        if (cur + 8 > end) return null;
        const v = readSafeU64LE(extraBuf, cur);
        if (v < 0) return null;
        out.uncompSize = v;
        cur += 8;
      }
      if (needComp) {
        if (cur + 8 > end) return null;
        const v = readSafeU64LE(extraBuf, cur);
        if (v < 0) return null;
        out.compSize = v;
        cur += 8;
      }
      if (needOff) {
        if (cur + 8 > end) return null;
        const v = readSafeU64LE(extraBuf, cur);
        if (v < 0) return null;
        out.localOffset = v;
        cur += 8;
      }
      return out;
    }
    p += 4 + sz;
  }
  return null;
}

/**
 * Verify every ZIP Central Directory entry (including ZIP64 EOCD + ZIP64 extra fields) matches its
 * Local File Header filename, flags (unencrypted), and compression method on ALL entries (including
 * directories & binary entries), enforce EOCD exact trailing comment length & reject smuggled EOCD
 * signatures in archive comments, enforce archive caps (2000 entries, 4 MiB/entry, 20 MiB total),
 * and verify CRC-32 for XML/text parts (1:1 parity with Python).
 */
function verifyZipLfhConsistency(buf) {
  let eocdOffset = -1;
  const minPos = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minPos; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      const commentLen = buf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === buf.length) {
        eocdOffset = i;
        break;
      }
    }
  }
  if (eocdOffset === -1) return false;
  // Fail closed on fake/smuggled EOCD signatures embedded inside ZIP trailing comment (ZIP parser differential / polyglot defense)
  if (buf.indexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]), eocdOffset + 22) !== -1) return false;
  let totalEntries = buf.readUInt16LE(eocdOffset + 10);
  let cdSize = buf.readUInt32LE(eocdOffset + 12);
  let cdOffset = buf.readUInt32LE(eocdOffset + 16);
  if (cdOffset === 0xffffffff || cdSize === 0xffffffff || totalEntries === 0xffff) {
    if (eocdOffset < 20 || buf.readUInt32LE(eocdOffset - 20) !== 0x07064b50) return false;
    const zip64EocdOff = readSafeU64LE(buf, eocdOffset - 12);
    if (zip64EocdOff < 0 || zip64EocdOff + 56 > eocdOffset) return false;
    if (buf.readUInt32LE(zip64EocdOff) !== 0x06064b50) return false;
    const z64Entries = readSafeU64LE(buf, zip64EocdOff + 32);
    const z64CdSize = readSafeU64LE(buf, zip64EocdOff + 40);
    const z64CdOffset = readSafeU64LE(buf, zip64EocdOff + 48);
    if (z64Entries < 0 || z64CdSize < 0 || z64CdOffset < 0) return false;
    totalEntries = z64Entries;
    cdSize = z64CdSize;
    cdOffset = z64CdOffset;
  }
  if (totalEntries > MAX_ZIP_ENTRIES_PARITY) return false;
  if (cdOffset > eocdOffset || cdOffset + cdSize > eocdOffset) return false;
  let ptr = cdOffset;
  const cdEnd = cdOffset + cdSize;
  let totalCheckedBytes = 0;
  let seenEntries = 0;
  while (seenEntries < totalEntries && ptr + 46 <= cdEnd) {
    if (buf.readUInt32LE(ptr) !== 0x02014b50) return false;
    const flags = buf.readUInt16LE(ptr + 8);
    if ((flags & 0x1) !== 0) return false;
    const method = buf.readUInt16LE(ptr + 10);
    if (method !== 0 && method !== 8) return false;
    const expectedCrc = buf.readUInt32LE(ptr + 16);
    let compSize = buf.readUInt32LE(ptr + 20);
    let uncompSize = buf.readUInt32LE(ptr + 24);
    const nameLen = buf.readUInt16LE(ptr + 28);
    const extraLen = buf.readUInt16LE(ptr + 30);
    const commentLen = buf.readUInt16LE(ptr + 32);
    let localOffset = buf.readUInt32LE(ptr + 42);
    const recEnd = ptr + 46 + nameLen + extraLen + commentLen;
    if (recEnd > cdEnd) return false;
    const cdName = buf.subarray(ptr + 46, ptr + 46 + nameLen);
    const extraBuf = buf.subarray(ptr + 46 + nameLen, ptr + 46 + nameLen + extraLen);

    const needUncomp = uncompSize === 0xffffffff;
    const needComp = compSize === 0xffffffff;
    const needOff = localOffset === 0xffffffff;
    if (needUncomp || needComp || needOff) {
      const z64 = parseZip64Extra(extraBuf, needUncomp, needComp, needOff);
      if (!z64) return false;
      if (needUncomp) uncompSize = z64.uncompSize;
      if (needComp) compSize = z64.compSize;
      if (needOff) localOffset = z64.localOffset;
    }

    if (localOffset + 30 > cdOffset || buf.readUInt32LE(localOffset) !== 0x04034b50) return false;
    const lfhFlags = buf.readUInt16LE(localOffset + 6);
    const lfhMethod = buf.readUInt16LE(localOffset + 8);
    if ((lfhFlags & 0x1) !== 0 || lfhMethod !== method) return false;
    const lfhNameLen = buf.readUInt16LE(localOffset + 26);
    const lfhExtraLen = buf.readUInt16LE(localOffset + 28);
    if (lfhNameLen !== nameLen || localOffset + 30 + lfhNameLen + lfhExtraLen > cdOffset) return false;
    const lfhName = buf.subarray(localOffset + 30, localOffset + 30 + lfhNameLen);
    if (!cdName.equals(lfhName)) return false;

    const nameStr = cdName.toString('utf8');
    const low = nameStr.toLowerCase();
    if (!nameStr.endsWith('/') && (RE_ZIP_TEXT_PART.test(nameStr) || low === '[content_types].xml')) {
      const remaining = MAX_ZIP_TOTAL_UNCOMPRESSED_PARITY - totalCheckedBytes;
      const budget = Math.min(MAX_ZIP_ENTRY_UNCOMPRESSED_PARITY, remaining);
      if (budget <= 0 || uncompSize > budget) return false;
      const dataStart = localOffset + 30 + lfhNameLen + lfhExtraLen;
      const dataEnd = dataStart + compSize;
      if (dataEnd > cdOffset) return false;
      const compSlice = buf.subarray(dataStart, dataEnd);
      let rawBytes;
      try {
        rawBytes = method === 0 ? compSlice : zlib.inflateRawSync(compSlice, { maxOutputLength: budget });
      } catch {
        return false;
      }
      if (rawBytes.length > budget) return false;
      totalCheckedBytes += rawBytes.length;
      if (totalCheckedBytes > MAX_ZIP_TOTAL_UNCOMPRESSED_PARITY) return false;
      if (crc32Buf(rawBytes) !== expectedCrc) return false;
    }
    ptr = recEnd;
    seenEntries += 1;
  }
  return seenEntries === totalEntries;
}

function detectOoxmlFormat(xmlTexts, entries) {
  const lowerNames = new Set(entries.map((e) => e.name.toLowerCase()));
  if (lowerNames.has('word/document.xml')) return 'docx';
  if (lowerNames.has('xl/workbook.xml')) return 'xlsx';
  if (lowerNames.has('ppt/presentation.xml')) return 'pptx';

  let ctXml = '';
  for (const [k, v] of xmlTexts.entries()) {
    if (k.toLowerCase() === '[content_types].xml') {
      ctXml = v;
      break;
    }
  }
  if (ctXml) {
    const low = ctXml.toLowerCase();
    if (low.includes('wordprocessingml.document')) return 'docx';
    if (low.includes('spreadsheetml.sheet')) return 'xlsx';
    if (low.includes('presentationml.presentation')) return 'pptx';
  }
  for (const n of lowerNames) {
    if (n.startsWith('word/')) return 'docx';
    if (n.startsWith('xl/')) return 'xlsx';
    if (n.startsWith('ppt/')) return 'pptx';
  }
  return 'unknown';
}

function getXmlPartCI(xmlTexts, targetPath) {
  const want = normalizeZipPath(targetPath).toLowerCase();
  for (const [k, v] of xmlTexts.entries()) {
    if (k.toLowerCase() === want) return v;
  }
  return null;
}

function listXmlPartsMatching(xmlTexts, predicate) {
  const matches = [];
  for (const [k, v] of xmlTexts.entries()) {
    if (k.includes('#dup')) continue;
    if (predicate(k.toLowerCase())) matches.push([k, v]);
  }
  matches.sort((a, b) => compareCodepoints(a[0], b[0]));
  return matches;
}

function resolveInternalPath(basePart, target) {
  const res = resolveInternalRelTarget(basePart, target);
  return res && !res.escapesRoot && res.resolved ? res.resolved : null;
}

function joinClause(rawLeft, sLeft, rawMid, sMid, rawRight, sRight) {
  let out = sLeft;
  if (sMid) {
    const needLeftSpace = Boolean(out && (/\s$/.test(rawLeft) || /^\s/.test(rawMid)));
    out = out ? (needLeftSpace ? `${out} ${sMid}` : `${out}${sMid}`) : sMid;
  }
  if (sRight) {
    const needRightSpace = Boolean(
      out &&
        (sMid
          ? /\s$/.test(rawMid) || /^\s/.test(rawRight)
          : /\s$/.test(rawLeft) || /^\s/.test(rawRight))
    );
    out = out ? (needRightSpace ? `${out} ${sRight}` : `${out}${sRight}`) : sRight;
  }
  return out;
}

function checkXmlBudget(xml, state) {
  if (!xml) return true;
  if (utf8ByteLength(xml) > MAX_XML_SCAN_BYTES) {
    state.xmlCapExceeded = true;
    return false;
  }
  return true;
}

function parseRelsMap(relsXml, state) {
  const map = new Map();
  if (!relsXml) return map;
  if (state && !checkXmlBudget(relsXml, state)) return map;
  const clean = stripXmlCommentsAndUnwrapCdata(relsXml).cleaned;
  scanXmlLinear(clean, {
    onOpen(local, attrs) {
      if (local.toLowerCase() === 'relationship') {
        const id = getAttr(attrs, 'Id', 'id');
        const target = getAttr(attrs, 'Target', 'target');
        const type = getAttr(attrs, 'Type', 'type');
        const mode = getAttr(attrs, 'TargetMode', 'targetMode');
        if (id && target && mode.toLowerCase() !== 'external') {
          map.set(id, { target, type });
        }
      }
    },
  });
  return map;
}

const REDLINE_ZERO_WIDTH_ALL = new Set([
  0x00ad, 0x034f, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff,
]);
const REDLINE_BIDI_CONTROLS = new Set([
  0x061c, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069,
]);

function isRedlineStealthCp(cp) {
  return (
    (cp >= 0xe0000 && cp <= 0xe007f) ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    (cp >= 0xe0100 && cp <= 0xe01ef) ||
    REDLINE_ZERO_WIDTH_ALL.has(cp) ||
    REDLINE_BIDI_CONTROLS.has(cp) ||
    (cp >= 0x80 && cp <= 0x9f) ||
    (cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) ||
    cp === 0x7f
  );
}

function isRedlineWsCp(cp) {
  return (
    cp === 0x09 ||
    cp === 0x0a ||
    cp === 0x0b ||
    cp === 0x0c ||
    cp === 0x0d ||
    cp === 0x20 ||
    cp === 0x00a0 ||
    cp === 0x1680 ||
    (cp >= 0x2000 && cp <= 0x200a) ||
    cp === 0x2028 ||
    cp === 0x2029 ||
    cp === 0x202f ||
    cp === 0x205f ||
    cp === 0x3000
  );
}

function stripStealthWithOffsets(raw) {
  let clean = '';
  const mapStart = [];
  const mapEnd = [];
  for (let u = 0; u < raw.length; ) {
    const cp = raw.codePointAt(u);
    const step = cp > 0xffff ? 2 : 1;
    if (!isRedlineStealthCp(cp)) {
      clean += raw.slice(u, u + step);
      mapStart.push(u);
      mapEnd.push(u + step);
      if (step === 2) {
        mapStart.push(u);
        mapEnd.push(u + step);
      }
    }
    u += step;
  }
  return { clean, mapStart, mapEnd };
}

function maskCrossSegmentSecrets(normSegs, anchorBase, state) {
  if (normSegs.length < 2) return;
  const stripped = normSegs.map((s) => (s.nonText || !s.text ? null : stripStealthWithOffsets(s.text)));
  const views = [];
  const seenSig = new Set();
  const addView = (indices) => {
    if (indices.length < 2) return;
    const sig = indices.join(',');
    if (seenSig.has(sig)) return;
    seenSig.add(sig);
    views.push(indices);
  };
  addView(
    normSegs
      .map((s, idx) =>
        !s.nonText &&
        stripped[idx] &&
        stripped[idx].clean &&
        (s.inAccept !== undefined ? s.inAccept : s.type === 'plain' || (!s.nested && (s.type === 'ins' || s.type === 'moveTo')))
          ? idx
          : -1,
      )
      .filter((i) => i >= 0),
  );
  addView(
    normSegs
      .map((s, idx) =>
        !s.nonText &&
        stripped[idx] &&
        stripped[idx].clean &&
        (s.inReject !== undefined ? s.inReject : s.type === 'plain' || (!s.nested && (s.type === 'del' || s.type === 'moveFrom')))
          ? idx
          : -1,
      )
      .filter((i) => i >= 0),
  );
  addView(normSegs.map((s, idx) => (!s.nonText && stripped[idx] && stripped[idx].clean && s.type === 'plain' ? idx : -1)).filter((i) => i >= 0));
  addView(normSegs.map((s, idx) => (!s.nonText && stripped[idx] && stripped[idx].clean ? idx : -1)).filter((i) => i >= 0));

  const segMasks = new Map();
  const hitKinds = new Set();
  let maxSev = null;
  const sevRank = { low: 1, medium: 2, high: 3, critical: 4 };
  const bumpSev = (sev) => {
    if (!maxSev || (sevRank[sev] || 0) > (sevRank[maxSev] || 0)) maxSev = sev;
  };

  for (const idxs of views) {
    const pieces = [];
    const bounds = [];
    let off = 0;
    for (const segIdx of idxs) {
      const c = stripped[segIdx].clean;
      pieces.push(c);
      bounds.push({ segIdx, start: off, end: off + c.length });
      off += c.length;
    }
    const viewText = pieces.join('');
    if (!viewText) continue;
    const piiSpans = collectPiiSpansForPrepare(viewText);
    const orphanSpans = collectOrphanCredSpansForPrepare(viewText);
    const injSpans = collectInjectionSpansForPrepare(viewText);
    if (piiSpans.length === 0 && orphanSpans.length === 0 && injSpans.length === 0) continue;
    const allSpans = [
      ...piiSpans.map((sp) => ({ ...sp, _kind: `pii:${sp.rule_id}`, _sev: sp.severity === 'high' ? 'critical' : 'high' })),
      ...orphanSpans.map((sp) => ({ ...sp, _kind: `pii:${sp.rule_id}`, _sev: 'critical' })),
      ...injSpans.map((sp) => ({ ...sp, _kind: `injection:${sp.rule_id}`, _sev: 'critical' })),
    ];
    for (const sp of allSpans) {
      let lo = 0;
      let hi = bounds.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (bounds[mid].end <= sp.start) lo = mid + 1;
        else hi = mid;
      }
      const touched = [];
      for (let bi = lo; bi < bounds.length; bi += 1) {
        const b = bounds[bi];
        if (b.start >= sp.end) break;
        touched.push(b);
      }
      if (touched.length < 2) continue;
      hitKinds.add(sp._kind);
      bumpSev(sp._sev);
      for (const b of touched) {
        const ls = Math.max(sp.start, b.start) - b.start;
        const le = Math.min(sp.end, b.end) - b.start;
        if (le <= ls) continue;
        const st = stripped[b.segIdx];
        const rs = st.mapStart[ls];
        const re = st.mapEnd[le - 1];
        if (!segMasks.has(b.segIdx)) segMasks.set(b.segIdx, []);
        segMasks.get(b.segIdx).push([rs, re]);
      }
    }
  }

  if (segMasks.size === 0) return false;
  for (const [segIdx, rawRanges] of segMasks.entries()) {
    rawRanges.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    const merged = [];
    for (const [a, b] of rawRanges) {
      if (merged.length > 0 && a <= merged[merged.length - 1][1]) {
        if (b > merged[merged.length - 1][1]) merged[merged.length - 1][1] = b;
      } else {
        merged.push([a, b]);
      }
    }
    const raw = normSegs[segIdx].text;
    let out = '';
    let cur = 0;
    for (const [a, b] of merged) {
      const slice = raw.slice(a, b);
      const uni = scanUnicodeText(slice);
      if (uni && (uni.total_hidden || 0) > 0) {
        if ((uni.counts?.unicode_tag || 0) > 0 || (uni.counts?.bidi_control || 0) > 0) {
          hitKinds.add('invisible_unicode_stealth');
          bumpSev('critical');
        } else if ((uni.counts?.zero_width || 0) >= 3) {
          hitKinds.add('invisible_zero_width_cluster');
          bumpSev('high');
        }
      }
      if (a > cur) out += raw.slice(cur, a);
      state.seamMaskSeq += 1;
      out += `[REDACTED:SOPHON-REDLINE-006#${state.seamMaskSeq}]`;
      cur = b;
    }
    if (cur < raw.length) out += raw.slice(cur);
    normSegs[segIdx].text = out;
  }
  state.seamSecurityHits.push({
    anchor: anchorBase,
    severity: maxSev || 'critical',
    kinds: Array.from(hitKinds).sort(compareCodepoints),
  });
  return true;
}

function finalizeCommentQuotes(state) {
  const out = new Map();
  for (const [cid, st] of state.commentQuoteState.entries()) {
    let q = st.parts.join('');
    if (st.hitCap && q && !q.endsWith(' ')) {
      const lastSp = q.lastIndexOf(' ');
      const trimmed = lastSp >= 0 ? q.slice(0, lastSp) : '';
      q = trimmed || st.invPrefix;
    }
    out.set(cid, q);
  }
  return out;
}

function collapseWsPreserveEnds(raw) {
  if (!raw) return '';
  return raw.replace(/[ \t\r\n]+/g, ' ');
}

const MAX_RAW_COMMENT_QUOTE_CP = 4096;
const MAX_STORED_COMMENT_INV_CP = 16;

function parseDocxPart(partPath, rawXml, state) {
  if (!checkXmlBudget(rawXml, state)) return;
  const clean = stripXmlCommentsAndUnwrapCdata(rawXml).cleaned;

  const paraStack = [];
  const changeStack = []; // { kind, id, author, date, textParts: [], nested: bool, hasNonTextChild: bool }
  const activeCommentSet = new Set();
  let activeCommentSnap = null;
  let commentSnapVer = 0;
  let totalSegmentCommentRefs = 0;
  const getActiveCommentSnap = () => {
    if (activeCommentSet.size === 0) return null;
    if (!activeCommentSnap) {
      commentSnapVer += 1;
      activeCommentSnap = { ids: Array.from(activeCommentSet), key: String(commentSnapVer) };
    }
    return activeCommentSnap;
  };
  let inText = false;
  let inDelText = false;
  let inDelInstrText = false;
  let inInstrText = false;
  let pCounter = 0;

  const appendCommentQuote = (chunk, cids = null) => {
    const ids = cids === null ? (getActiveCommentSnap()?.ids || null) : cids;
    if (!chunk || !ids || ids.length === 0) return;
    for (const cid of ids) {
      let st = state.commentQuoteState.get(cid);
      if (!st) {
        st = { parts: [], visibleCps: 0, invCps: 0, invPrefix: '', lastWasWs: true, hitCap: false };
        state.commentQuoteState.set(cid, st);
      }
      if (st.hitCap) continue;
      for (const ch of chunk) {
        const cp = ch.codePointAt(0);
        if (isRedlineStealthCp(cp)) {
          if (st.invCps < MAX_STORED_COMMENT_INV_CP) {
            st.parts.push(ch);
            st.invPrefix += ch;
            st.invCps += 1;
          }
          continue;
        }
        if (isRedlineWsCp(cp)) {
          if (!st.lastWasWs && st.visibleCps > 0) {
            if (st.visibleCps >= MAX_RAW_COMMENT_QUOTE_CP) {
              st.hitCap = true;
              break;
            }
            st.parts.push(' ');
            st.visibleCps += 1;
            st.lastWasWs = true;
          }
          continue;
        }
        if (st.visibleCps >= MAX_RAW_COMMENT_QUOTE_CP) {
          st.hitCap = true;
          break;
        }
        st.parts.push(ch);
        st.visibleCps += 1;
        st.lastWasWs = false;
      }
    }
  };

  const hasAncestorKind = (kinds) => changeStack.some((c) => kinds.includes(c.kind));

  const emitChangeTextToPara = (chg, chunkText, snap = undefined) => {
    if (!chunkText || state.eventCapExceeded) return;
    const cSnap = snap === undefined ? getActiveCommentSnap() : snap;
    if (paraStack.length > 0) {
      const p = paraStack[paraStack.length - 1];
      const prev = p.segments.length > 0 ? p.segments[p.segments.length - 1] : null;
      if (!prev || prev.type !== chg.kind) {
        p.nonCoalescedChanges += 1;
        if (state.rawRedlines.length + Math.floor(p.nonCoalescedChanges / 2) > MAX_RAW_REDLINE_EVENTS) {
          state.eventCapExceeded = true;
          return;
        }
      }
      if (cSnap) {
        totalSegmentCommentRefs += cSnap.ids.length;
        if (totalSegmentCommentRefs > 200000) {
          state.eventCapExceeded = true;
          return;
        }
      }
      p.segments.push({
        type: chg.kind,
        id: chg.id,
        author: chg.author,
        date: chg.date,
        text: chunkText,
        nested: chg.nested,
        inAccept: chg.inAccept,
        inReject: chg.inReject,
        commentIds: cSnap ? cSnap.ids : null,
        commentKey: cSnap ? cSnap.key : '',
      });
    }
  };

  const appendText = (chunk, isDelTag) => {
    if (!chunk || state.eventCapExceeded) return;
    if (paraStack.length === 0) {
      appendCommentQuote(chunk, null);
    }
    if (changeStack.length > 0) {
      const top = changeStack[changeStack.length - 1];
      top.textParts.push(chunk);
      if (paraStack.length > 0) {
        const p = paraStack[paraStack.length - 1];
        if (!hasAncestorKind(['del', 'moveFrom'])) p.acceptParts.push(chunk);
        if (!hasAncestorKind(['ins', 'moveTo'])) p.rejectParts.push(chunk);
      }
      return;
    }
    if (isDelTag) return;
    if (paraStack.length > 0) {
      const p = paraStack[paraStack.length - 1];
      const cSnap = getActiveCommentSnap();
      if (cSnap) {
        totalSegmentCommentRefs += cSnap.ids.length;
        if (totalSegmentCommentRefs > 200000) {
          state.eventCapExceeded = true;
          return;
        }
      }
      p.segments.push({
        type: 'plain',
        text: chunk,
        inAccept: true,
        inReject: true,
        commentIds: cSnap ? cSnap.ids : null,
        commentKey: cSnap ? cSnap.key : '',
      });
      p.acceptParts.push(chunk);
      p.rejectParts.push(chunk);
    }
  };

  const finalizeParagraph = (p) => {
    if (state.eventCapExceeded) return null;
    if (p.leadingCommentIds && p.leadingCommentIds.length > 0) {
      appendCommentQuote(' ', p.leadingCommentIds);
    }
    const segs = p.segments;
    const hasChanges = segs.some((s) => s.type !== 'plain');
    const anchorBase = `${partPath}#para:${p.index}`;

    // Merge adjacent plain segments AND coalesce adjacent same-type (ins/del/moveFrom/moveTo) segments
    // when comment membership matches so split secrets/words are united without smearing comment boundaries.
    const normSegs = [];
    for (const s of segs) {
      const prev = normSegs.length > 0 ? normSegs[normSegs.length - 1] : null;
      const sameComment = prev && (prev.commentKey || '') === (s.commentKey || '');
      if (s.type === 'plain' && prev && prev.type === 'plain' && sameComment) {
        prev.text += s.text;
      } else if (
        (s.type === 'ins' || s.type === 'del' || s.type === 'moveTo' || s.type === 'moveFrom') &&
        prev &&
        prev.type === s.type &&
        sameComment &&
        Boolean(prev.nested) === Boolean(s.nested) &&
        Boolean(prev.inAccept) === Boolean(s.inAccept) &&
        Boolean(prev.inReject) === Boolean(s.inReject) &&
        !s.nonText &&
        !prev.nonText
      ) {
        prev.text += s.text;
        if (!prev.secondary_author && s.author && prev.author && s.author !== prev.author) {
          prev.secondary_author = s.author;
        } else if (!prev.author && s.author) {
          prev.author = s.author;
        }
      } else {
        normSegs.push({ ...s });
      }
    }

    if (hasChanges) {
      let estEvents = 0;
      let ei = 0;
      while (ei < normSegs.length) {
        const ec = normSegs[ei];
        if (ec.type === 'plain') { ei += 1; continue; }
        let eni = ei + 1;
        while (eni < normSegs.length && normSegs[eni].type === 'plain' && /^\s*$/.test(normSegs[eni].text)) eni += 1;
        const en = eni < normSegs.length ? normSegs[eni] : null;
        if (en && !ec.nested && !en.nested && !ec.nonText && !en.nonText && ((ec.type === 'del' && en.type === 'ins') || (ec.type === 'ins' && en.type === 'del'))) {
          if ((ec.text || '').trim() || (en.text || '').trim()) estEvents += 1;
          ei = eni + 1;
        } else {
          if ((ec.text || '').length > 0 || ec.nonText) estEvents += 1;
          ei += 1;
        }
        if (state.rawRedlines.length + estEvents > MAX_RAW_REDLINE_EVENTS) {
          state.eventCapExceeded = true;
          return null;
        }
      }
    }

    const hasCommentSplit = normSegs.length >= 2 && normSegs.some((s) => s.commentIds && s.commentIds.length > 0);
    // Mask cross-segment secrets/injections across accept/reject/plain/linear views BEFORE context & comment-quote extraction
    // so sibling redlines, nested del/ins, paragraph previews, and comment ranges can never bisect a split secret into clear text.
    const hadCrossMask = (hasChanges || hasCommentSplit) ? maskCrossSegmentSecrets(normSegs, anchorBase, state) : false;

    for (const seg of normSegs) {
      if (seg.commentIds && seg.commentIds.length > 0 && seg.text) {
        appendCommentQuote(seg.text, seg.commentIds);
      }
    }
    if (!hasChanges) return null;

    // Context helper: O(L) precomputed codepoint/whitespace index per paragraph (O(1) per redline)
    // expanding to whole non-whitespace token boundaries (up to 2048 cp) BEFORE sanitization
    // so credentialed URLs/tokens straddling the 120-cp boundary are never bisected before Zero-Echo masking.
    const MAX_RAW_CONTEXT_CP = 2048;
    const buildCtxIndex = (includeIns) => {
      const cps = [];
      const segStart = new Int32Array(normSegs.length + 1);
      let prevIncluded = false;
      for (let k = 0; k < normSegs.length; k += 1) {
        segStart[k] = cps.length;
        const s = normSegs[k];
        if ((s.type === 'plain' || (includeIns && s.type === 'ins' && !s.nested)) && s.text) {
          let t = collapseWsPreserveEnds(s.text);
          if (t) {
            if (prevIncluded && cps.length > 0 && cps[cps.length - 1] === ' ' && t[0] === ' ') t = t.slice(1);
            for (const ch of t) cps.push(ch);
            prevIncluded = true;
          }
        } else {
          prevIncluded = false;
        }
      }
      segStart[normSegs.length] = cps.length;
      const n = cps.length;
      const isWs = new Uint8Array(n);
      const prevWs = new Int32Array(n + 1);
      const nextWs = new Int32Array(n + 1);
      let lastW = -1;
      for (let k = 0; k < n; k += 1) {
        prevWs[k] = lastW;
        if (/\s/.test(cps[k])) {
          isWs[k] = 1;
          lastW = k;
        }
      }
      prevWs[n] = lastW;
      let nxtW = -1;
      nextWs[n] = -1;
      for (let k = n - 1; k >= 0; k -= 1) {
        if (isWs[k]) nxtW = k;
        nextWs[k] = nxtW;
      }
      return { cps, segStart, isWs, prevWs, nextWs };
    };
    const plainCtxIdx = buildCtxIndex(false);
    let nestedCtxIdx = null;
    const getCtxIdx = (forNested) => {
      if (!forNested) return plainCtxIdx;
      if (!nestedCtxIdx) nestedCtxIdx = buildCtxIndex(true);
      return nestedCtxIdx;
    };

    const prefixAt = (idx, forNested) => {
      const ci = getCtxIdx(forNested);
      const hi = ci.segStart[idx];
      if (hi <= 0) return '';
      const lo = Math.max(0, hi - MAX_RAW_CONTEXT_CP);
      const hitCap = lo > 0;
      if (hi - lo <= MAX_CONTEXT_CP) return ci.cps.slice(lo, hi).join('');
      const target = hi - MAX_CONTEXT_CP;
      const ws = ci.prevWs[target];
      if (ws >= lo) return ci.cps.slice(ws + 1, hi).join('');
      if (!hitCap) return ci.cps.slice(0, hi).join('');
      const w1 = ci.nextWs[lo];
      if (w1 === -1 || w1 >= hi) return '';
      let drop = w1;
      while (drop < hi && ci.isWs[drop]) drop += 1;
      return ci.cps.slice(drop, hi).join('');
    };

    const suffixAt = (idx, forNested) => {
      const ci = getCtxIdx(forNested);
      const lo = ci.segStart[idx + 1];
      const n = ci.cps.length;
      if (lo >= n) return '';
      const hi = Math.min(n, lo + MAX_RAW_CONTEXT_CP);
      const hitCap = hi < n;
      if (hi - lo <= MAX_CONTEXT_CP) return ci.cps.slice(lo, hi).join('');
      const target = lo + MAX_CONTEXT_CP;
      const ws = ci.nextWs[target];
      if (ws !== -1 && ws < hi) return ci.cps.slice(lo, ws).join('');
      if (!hitCap) return ci.cps.slice(lo, hi).join('');
      const wLast = ci.prevWs[hi];
      if (wLast < lo) return '';
      return ci.cps.slice(lo, wLast + 1).join('');
    };

    let idx = 0;
    while (idx < normSegs.length) {
      if (state.rawRedlines.length > MAX_RAW_REDLINE_EVENTS) {
        state.eventCapExceeded = true;
        break;
      }
      const cur = normSegs[idx];
      if (cur.type === 'plain') {
        idx += 1;
        continue;
      }

      // Pair adjacent non-nested del + [ws?] + ins (or ins + [ws?] + del) into a unified substitution
      let nextIdx = idx + 1;
      while (nextIdx < normSegs.length && normSegs[nextIdx].type === 'plain' && /^\s*$/.test(normSegs[nextIdx].text)) {
        nextIdx += 1;
      }
      const next = nextIdx < normSegs.length ? normSegs[nextIdx] : null;
      const canPair =
        next &&
        !cur.nested &&
        !next.nested &&
        !cur.nonText &&
        !next.nonText &&
        ((cur.type === 'del' && next.type === 'ins') || (cur.type === 'ins' && next.type === 'del'));

      if (canPair) {
        const delSeg = cur.type === 'del' ? cur : next;
        const insSeg = cur.type === 'ins' ? cur : next;
        const ctxBefore = prefixAt(idx, false);
        const ctxAfter = suffixAt(nextIdx, false);
        const beforeText = delSeg.text || '';
        const afterText = insSeg.text || '';
        if (beforeText.trim() || afterText.trim()) {
          const secAuthor =
            delSeg.author && insSeg.author && delSeg.author !== insSeg.author
              ? delSeg.author
              : delSeg.secondary_author || insSeg.secondary_author || '';
          state.rawRedlines.push({
            kind: 'substitution',
            anchor: anchorBase,
            part: partPath,
            change_id: delSeg.id || insSeg.id || '',
            author: insSeg.author || delSeg.author || '',
            secondary_author: secAuthor,
            date: insSeg.date || delSeg.date || '',
            before_text: beforeText,
            after_text: afterText,
            context_before: ctxBefore,
            context_after: ctxAfter,
            nested: false,
          });
        }
        idx = nextIdx + 1;
        continue;
      }

      // Standalone ins / del / moveFrom / moveTo / non-text / whitespace element
      const isNested = Boolean(cur.nested);
      const ctxBefore = prefixAt(idx, isNested);
      const ctxAfter = suffixAt(idx, isNested);
      const textVal = cur.text || '';
      if (textVal.length > 0 || cur.nonText) {
        const isDel = cur.type === 'del' || cur.type === 'moveFrom';
        const displayVal = textVal.trim() ? textVal : cur.nonText ? '[non-text element]' : '[whitespace]';
        state.rawRedlines.push({
          kind: cur.nonText
            ? isDel
              ? 'non_text_deletion'
              : 'non_text_insertion'
            : cur.type === 'ins'
              ? 'insertion'
              : cur.type === 'del'
                ? 'deletion'
                : cur.type === 'moveFrom'
                  ? 'move_from'
                  : 'move_to',
          anchor: anchorBase,
          part: partPath,
          change_id: cur.id || '',
          author: cur.author || '',
          secondary_author: cur.secondary_author || '',
          date: cur.date || '',
          before_text: isDel ? displayVal : '',
          after_text: isDel ? '' : displayVal,
          context_before: ctxBefore,
          context_after: ctxAfter,
          nested: isNested,
        });
      }
      idx += 1;
    }

    let accText = p.acceptParts.join('').trim();
    let rejText = p.rejectParts.join('').trim();
    if (hadCrossMask) {
      const maskedAcc = normSegs
        .filter((s) => !s.nonText && s.text && (s.inAccept !== undefined ? s.inAccept : s.type === 'plain' || (!s.nested && (s.type === 'ins' || s.type === 'moveTo'))))
        .map((s) => s.text)
        .join('');
      const maskedRej = normSegs
        .filter((s) => !s.nonText && s.text && (s.inReject !== undefined ? s.inReject : s.type === 'plain' || (!s.nested && (s.type === 'del' || s.type === 'moveFrom'))))
        .map((s) => s.text)
        .join('');
      const extraAcc = p.textboxAcceptParts && p.textboxAcceptParts.length ? ` ${p.textboxAcceptParts.join(' ')}` : '';
      const extraRej = p.textboxRejectParts && p.textboxRejectParts.length ? ` ${p.textboxRejectParts.join(' ')}` : '';
      accText = (maskedAcc + extraAcc).trim();
      rejText = (maskedRej + extraRej).trim();
    }
    if ((accText || rejText) && accText !== rejText && state.rawPreviews.length < MAX_PREVIEW_PARAS) {
      state.rawPreviews.push({
        anchor: anchorBase,
        accept_all: accText,
        reject_all: rejText,
      });
    }
    return { acc: accText, rej: rejText };
  };

  scanXmlLinear(clean, {
    onOpen(local, attrs, selfClosing) {
      if (state.eventCapExceeded) return;
      const tag = local.toLowerCase();
      if (tag === 'p') {
        paraStack.push({
          index: pCounter,
          segments: [],
          nonCoalescedChanges: 0,
          acceptParts: [],
          rejectParts: [],
          textboxAcceptParts: [],
          textboxRejectParts: [],
          leadingCommentIds: getActiveCommentSnap()?.ids || [],
        });
        pCounter += 1;
        return;
      }
      if (tag === 'commentrangestart') {
        if (changeStack.length > 0) {
          const parent = changeStack[changeStack.length - 1];
          const flushed = parent.textParts.join('');
          parent.textParts = [];
          if (flushed) emitChangeTextToPara(parent, flushed, getActiveCommentSnap());
        }
        const cid = getAttr(attrs, 'w:id', 'id');
        if (cid && !activeCommentSet.has(cid)) {
          activeCommentSet.add(cid);
          activeCommentSnap = null;
          if (activeCommentSet.size > 64) {
            state.eventCapExceeded = true;
            return;
          }
        }
        return;
      }
      if (tag === 'commentrangeend') {
        if (changeStack.length > 0) {
          const parent = changeStack[changeStack.length - 1];
          const flushed = parent.textParts.join('');
          parent.textParts = [];
          if (flushed) emitChangeTextToPara(parent, flushed, getActiveCommentSnap());
        }
        const cid = getAttr(attrs, 'w:id', 'id');
        if (cid && activeCommentSet.delete(cid)) {
          activeCommentSnap = null;
        }
        return;
      }
      if (tag === 'ins' || tag === 'del' || tag === 'movefrom' || tag === 'moveto') {
        const normKind = tag === 'movefrom' ? 'moveFrom' : tag === 'moveto' ? 'moveTo' : tag;
        if (selfClosing) {
          // Structural paragraph-mark or table-row tracked change (<w:pPr><w:rPr><w:del .../></w:rPr></w:pPr>, <w:trPr><w:del .../></w:trPr>)
          const pIdx = paraStack.length > 0 ? paraStack[paraStack.length - 1].index : pCounter;
          const isDel = normKind === 'del' || normKind === 'moveFrom';
          state.rawRedlines.push({
            kind: isDel ? 'structural_deletion' : 'structural_insertion',
            anchor: `${partPath}#para:${pIdx}`,
            part: partPath,
            change_id: getAttr(attrs, 'w:id', 'id'),
            author: getAttr(attrs, 'w:author', 'author'),
            secondary_author: '',
            date: getAttr(attrs, 'w:date', 'date'),
            before_text: isDel ? '[structural break/row deleted]' : '',
            after_text: isDel ? '' : '[structural break/row inserted]',
            context_before: '',
            context_after: '',
            nested: changeStack.length > 0,
          });
          if (state.rawRedlines.length > MAX_RAW_REDLINE_EVENTS) state.eventCapExceeded = true;
          return;
        }
        // Flush parent change's text accumulated BEFORE this nested change so document order is preserved!
        if (changeStack.length > 0) {
          const parent = changeStack[changeStack.length - 1];
          const flushed = parent.textParts.join('');
          parent.textParts = [];
          if (flushed) emitChangeTextToPara(parent, flushed);
        }
        const nextInAccept = !hasAncestorKind(['del', 'moveFrom']) && normKind !== 'del' && normKind !== 'moveFrom';
        const nextInReject = !hasAncestorKind(['ins', 'moveTo']) && normKind !== 'ins' && normKind !== 'moveTo';
        changeStack.push({
          kind: normKind,
          id: getAttr(attrs, 'w:id', 'id'),
          author: getAttr(attrs, 'w:author', 'author'),
          date: getAttr(attrs, 'w:date', 'date'),
          textParts: [],
          nested: changeStack.length > 0,
          inAccept: nextInAccept,
          inReject: nextInReject,
          hasNonTextChild: false,
          emittedAny: false,
        });
        return;
      }
      if (tag === 'cellins' || tag === 'celldel' || tag === 'cellmerge') {
        const pIdx = paraStack.length > 0 ? paraStack[paraStack.length - 1].index : pCounter;
        const isDel = tag === 'celldel';
        const kind = tag === 'cellins' ? 'table_cell_insertion' : tag === 'celldel' ? 'table_cell_deletion' : 'table_cell_merge';
        state.rawRedlines.push({
          kind,
          anchor: `${partPath}#para:${pIdx}`,
          part: partPath,
          change_id: getAttr(attrs, 'w:id', 'id'),
          author: getAttr(attrs, 'w:author', 'author'),
          secondary_author: '',
          date: getAttr(attrs, 'w:date', 'date'),
          before_text: isDel ? '[table cell deleted]' : '',
          after_text: isDel ? '' : tag === 'cellmerge' ? '[table cells merged]' : '[table cell inserted]',
          context_before: '',
          context_after: '',
          nested: changeStack.length > 0,
        });
        if (state.rawRedlines.length > MAX_RAW_REDLINE_EVENTS) state.eventCapExceeded = true;
        return;
      }
      if (tag === 'fldsimple' && changeStack.length > 0) {
        const instr = getAttr(attrs, 'w:instr', 'instr');
        if (instr) appendText(decodeXmlEntities(instr), false);
        return;
      }
      if (FORMATTING_CHANGE_TAGS.has(tag)) {
        const pIdx = paraStack.length > 0 ? paraStack[paraStack.length - 1].index : pCounter;
        state.rawFormattingChanges.push({
          kind: 'formatting_change',
          change_element: local,
          anchor: `${partPath}#para:${pIdx}`,
          part: partPath,
          change_id: getAttr(attrs, 'w:id', 'id'),
          author: getAttr(attrs, 'w:author', 'author'),
          date: getAttr(attrs, 'w:date', 'date'),
        });
        if (state.rawFormattingChanges.length > MAX_RAW_REDLINE_EVENTS) state.eventCapExceeded = true;
        return;
      }
      if (changeStack.length > 0 && NON_TEXT_CHILD_TAGS.has(tag)) {
        changeStack[changeStack.length - 1].hasNonTextChild = true;
      }
      if (tag === 't' && !selfClosing) {
        inText = true;
      } else if (tag === 'deltext' && !selfClosing) {
        inDelText = true;
      } else if (tag === 'delinstrtext' && !selfClosing) {
        inDelInstrText = true;
      } else if (tag === 'instrtext' && !selfClosing) {
        inInstrText = true;
      } else if (tag === 'nobreakhyphen') {
        appendText('-', false);
      } else if (tag === 'tab' || tag === 'br' || tag === 'cr') {
        appendText(' ', false);
      }
    },
    onClose(local) {
      if (state.eventCapExceeded) return;
      const tag = local.toLowerCase();
      if (tag === 't') {
        inText = false;
      } else if (tag === 'deltext') {
        inDelText = false;
      } else if (tag === 'delinstrtext') {
        inDelInstrText = false;
      } else if (tag === 'instrtext') {
        inInstrText = false;
      } else if (tag === 'ins' || tag === 'del' || tag === 'movefrom' || tag === 'moveto') {
        if (changeStack.length > 0) {
          const popped = changeStack.pop();
          const joined = popped.textParts.join('');
          if (paraStack.length > 0) {
            if (joined) {
              emitChangeTextToPara(popped, joined);
            } else if (popped.hasNonTextChild) {
              const curP = paraStack[paraStack.length - 1];
              curP.nonCoalescedChanges += 1;
              if (state.rawRedlines.length + Math.floor(curP.nonCoalescedChanges / 2) > MAX_RAW_REDLINE_EVENTS) {
                state.eventCapExceeded = true;
                return;
              }
              curP.segments.push({
                type: popped.kind,
                id: popped.id,
                author: popped.author,
                date: popped.date,
                text: '',
                nested: popped.nested,
                nonText: true,
              });
            }
          } else if (joined.length > 0 || popped.hasNonTextChild) {
            const isDel = popped.kind === 'del' || popped.kind === 'moveFrom';
            const displayVal = joined.trim() ? joined : popped.hasNonTextChild ? '[non-text element]' : '[whitespace]';
            state.rawRedlines.push({
              kind: popped.hasNonTextChild && !joined.trim()
                ? isDel
                  ? 'non_text_deletion'
                  : 'non_text_insertion'
                : popped.kind === 'ins'
                  ? 'insertion'
                  : popped.kind === 'del'
                    ? 'deletion'
                    : popped.kind === 'moveFrom'
                      ? 'move_from'
                      : 'move_to',
              anchor: `${partPath}#change:${popped.id || state.rawRedlines.length}`,
              part: partPath,
              change_id: popped.id || '',
              author: popped.author || '',
              secondary_author: '',
              date: popped.date || '',
              before_text: isDel ? displayVal : '',
              after_text: isDel ? '' : displayVal,
              context_before: '',
              context_after: '',
              nested: Boolean(popped.nested),
            });
            if (state.rawRedlines.length > MAX_RAW_REDLINE_EVENTS) state.eventCapExceeded = true;
          }
        }
      } else if (tag === 'p') {
        if (paraStack.length > 0) {
          const poppedPara = paraStack.pop();
          const maskedPreview = finalizeParagraph(poppedPara);
          // Preserve nested textbox (<w:txbxContent><w:p>) accept/reject text into outer enclosing paragraph
          if (paraStack.length > 0) {
            const parentPara = paraStack[paraStack.length - 1];
            const innerAcc = (maskedPreview ? maskedPreview.acc : poppedPara.acceptParts.join('')).trim();
            const innerRej = (maskedPreview ? maskedPreview.rej : poppedPara.rejectParts.join('')).trim();
            if (innerAcc) {
              parentPara.acceptParts.push(parentPara.acceptParts.length ? ` ${innerAcc}` : innerAcc);
              parentPara.textboxAcceptParts.push(innerAcc);
            }
            if (innerRej) {
              parentPara.rejectParts.push(parentPara.rejectParts.length ? ` ${innerRej}` : innerRej);
              parentPara.textboxRejectParts.push(innerRej);
            }
          }
        }
      }
    },
    onText(chunk) {
      if (state.eventCapExceeded) return;
      if (inDelInstrText) {
        appendText(decodeXmlEntities(chunk), true);
        return;
      }
      if (inInstrText) {
        if (changeStack.length > 0) {
          appendText(decodeXmlEntities(chunk), false);
        }
        return;
      }
      if (inText || inDelText) {
        appendText(decodeXmlEntities(chunk), inDelText);
      }
    },
  });

  while (paraStack.length > 0 && !state.eventCapExceeded) {
    finalizeParagraph(paraStack.pop());
  }
}

function parseDocxComments(xmlTexts, commentQuotes, state) {
  const commentsXml = getXmlPartCI(xmlTexts, 'word/comments.xml');
  if (!commentsXml) return [];
  if (!checkXmlBudget(commentsXml, state)) return [];

  const extByParaId = new Map();
  const extXml = getXmlPartCI(xmlTexts, 'word/commentsExtended.xml');
  if (extXml) {
    if (!checkXmlBudget(extXml, state)) return [];
    const cleanExt = stripXmlCommentsAndUnwrapCdata(extXml).cleaned;
    scanXmlLinear(cleanExt, {
      onOpen(local, attrs) {
        if (local.toLowerCase() === 'commentex') {
          const paraId = getAttr(attrs, 'w15:paraId', 'paraId').toUpperCase();
          const parentParaId = getAttr(attrs, 'w15:paraIdParent', 'paraIdParent').toUpperCase();
          const doneRaw = getAttr(attrs, 'w15:done', 'done').toLowerCase();
          const done = doneRaw === '1' || doneRaw === 'true';
          if (paraId) extByParaId.set(paraId, { parentParaId, done });
        }
      },
    });
  }

  const clean = stripXmlCommentsAndUnwrapCdata(commentsXml).cleaned;
  const rawComments = [];
  let cur = null;
  let inText = false;

  scanXmlLinear(clean, {
    onOpen(local, attrs, selfClosing) {
      if (state.eventCapExceeded) return;
      const tag = local.toLowerCase();
      if (tag === 'comment' && !selfClosing) {
        cur = {
          id: getAttr(attrs, 'w:id', 'id'),
          author: getAttr(attrs, 'w:author', 'author'),
          initials: getAttr(attrs, 'w:initials', 'initials'),
          date: getAttr(attrs, 'w:date', 'date'),
          paraIds: [],
          textParts: [],
        };
        return;
      }
      if (!cur) return;
      if (tag === 'p') {
        const pid = getAttr(attrs, 'w14:paraId', 'w15:paraId', 'paraId').toUpperCase();
        if (pid) cur.paraIds.push(pid);
        if (cur.textParts.length > 0) cur.textParts.push(' ');
      } else if ((tag === 't' || tag === 'deltext') && !selfClosing) {
        inText = true;
      } else if (tag === 'br' || tag === 'cr' || tag === 'tab') {
        cur.textParts.push(' ');
      }
    },
    onClose(local) {
      if (state.eventCapExceeded) return;
      const tag = local.toLowerCase();
      if (tag === 't' || tag === 'deltext') inText = false;
      else if (tag === 'comment' && cur) {
        rawComments.push(cur);
        cur = null;
        if (rawComments.length > MAX_RAW_REDLINE_EVENTS) state.eventCapExceeded = true;
      }
    },
    onText(chunk) {
      if (state.eventCapExceeded) return;
      if (cur && inText) cur.textParts.push(decodeXmlEntities(chunk));
    },
  });
  if (state.eventCapExceeded) return [];

  // Index by array position (NOT by w:id!) so duplicate w:id elements cannot overwrite resolution state
  const paraIdToIndex = new Map();
  for (let idx = 0; idx < rawComments.length; idx += 1) {
    for (const pid of rawComments[idx].paraIds) {
      if (!paraIdToIndex.has(pid)) paraIdToIndex.set(pid, idx);
    }
  }

  const directResolved = new Array(rawComments.length).fill(false);
  const parentIndex = new Array(rawComments.length).fill(-1);
  for (let idx = 0; idx < rawComments.length; idx += 1) {
    const c = rawComments[idx];
    let ext = null;
    for (let j = c.paraIds.length - 1; j >= 0; j -= 1) {
      if (extByParaId.has(c.paraIds[j])) {
        ext = extByParaId.get(c.paraIds[j]);
        break;
      }
    }
    if (ext) {
      directResolved[idx] = Boolean(ext.done);
      if (ext.parentParaId && paraIdToIndex.has(ext.parentParaId)) {
        const pIdx = paraIdToIndex.get(ext.parentParaId);
        if (pIdx !== idx) parentIndex[idx] = pIdx;
      }
    }
  }

  // Multi-hop ancestor resolution & quote inheritance (handles arbitrary reply depths safely)
  const results = [];
  for (let idx = 0; idx < rawComments.length; idx += 1) {
    const c = rawComments[idx];
    let resolved = directResolved[idx];
    let quote = commentQuotes.get(c.id) || '';
    const pIdxDirect = parentIndex[idx];
    const parentId = pIdxDirect >= 0 ? rawComments[pIdxDirect].id : '';

    const visited = new Set([idx]);
    let walk = pIdxDirect;
    let hops = 0;
    while (walk >= 0 && !visited.has(walk) && hops < 32) {
      visited.add(walk);
      if (directResolved[walk]) resolved = true;
      if (!quote && commentQuotes.get(rawComments[walk].id)) {
        quote = commentQuotes.get(rawComments[walk].id);
      }
      walk = parentIndex[walk];
      hops += 1;
    }

    const cid = c.id || String(idx);
    results.push({
      id: cid,
      parent_id: parentId,
      anchor: `word/comments.xml#comment:${cid}`,
      author: c.author || '',
      date: c.date || '',
      resolved,
      kind: parentId ? 'reply_comment' : 'comment',
      anchored_quote: quote,
      text: c.textParts.join('').trim(),
    });
  }
  return results;
}

function parseXlsxSharedStrings(xmlTexts, state) {
  const ssXml = getXmlPartCI(xmlTexts, 'xl/sharedStrings.xml');
  if (!ssXml) return [];
  if (!checkXmlBudget(ssXml, state)) return [];
  const clean = stripXmlCommentsAndUnwrapCdata(ssXml).cleaned;
  const strings = [];
  let inSi = false;
  let inT = false;
  let inRph = 0;
  let parts = [];
  scanXmlLinear(clean, {
    onOpen(local, _attrs, selfClosing) {
      const tag = local.toLowerCase();
      if (tag === 'si' && !selfClosing) {
        inSi = true;
        parts = [];
      } else if (inSi && tag === 'rph' && !selfClosing) {
        inRph += 1;
      } else if (inSi && inRph === 0 && tag === 't' && !selfClosing) {
        inT = true;
      }
    },
    onClose(local) {
      const tag = local.toLowerCase();
      if (tag === 't') inT = false;
      else if (tag === 'rph' && inRph > 0) inRph -= 1;
      else if (tag === 'si' && inSi) {
        inSi = false;
        inRph = 0;
        strings.push(parts.join(''));
      }
    },
    onText(chunk) {
      if (inSi && inRph === 0 && inT) parts.push(decodeXmlEntities(chunk));
    },
  });
  return strings;
}

function parseXlsxRedlinesAndComments(xmlTexts, state) {
  const sharedStrings = parseXlsxSharedStrings(xmlTexts, state);
  if (state.xmlCapExceeded) return;

  const sheetPathToName = new Map();
  const sheetIdToName = new Map();
  const wbXml = getXmlPartCI(xmlTexts, 'xl/workbook.xml');
  const wbRels = parseRelsMap(getXmlPartCI(xmlTexts, 'xl/_rels/workbook.xml.rels'), state);
  if (state.xmlCapExceeded) return;

  if (wbXml) {
    if (!checkXmlBudget(wbXml, state)) return;
    const cleanWb = stripXmlCommentsAndUnwrapCdata(wbXml).cleaned;
    scanXmlLinear(cleanWb, {
      onOpen(local, attrs) {
        if (local.toLowerCase() === 'sheet') {
          const name = getAttr(attrs, 'name');
          const sheetId = getAttr(attrs, 'sheetId');
          const rid = getAttr(attrs, 'r:id', 'id');
          if (sheetId && name) sheetIdToName.set(sheetId, name);
          const rel = wbRels.get(rid);
          if (rel && rel.target) {
            const resolved = resolveInternalPath('xl/workbook.xml', rel.target);
            if (resolved) sheetPathToName.set(resolved.toLowerCase(), name || resolved);
          }
        }
      },
    });
  }

  const commentPartToSheet = new Map();
  const wsRels = listXmlPartsMatching(xmlTexts, (p) => /^xl\/worksheets\/_rels\/[^/]+\.rels$/.test(p));
  for (const [relsPath, relsXml] of wsRels) {
    const baseName = relsPath.split('/').pop().replace(/\.rels$/i, '');
    const sheetPart = `xl/worksheets/${baseName}`;
    const sheetName = sheetPathToName.get(sheetPart.toLowerCase()) || baseName.replace(/\.xml$/i, '');
    const rmap = parseRelsMap(relsXml, state);
    if (state.xmlCapExceeded) return;
    for (const { target } of rmap.values()) {
      const resolved = resolveInternalPath(sheetPart, target);
      if (resolved) commentPartToSheet.set(resolved.toLowerCase(), sheetName);
    }
  }

  const personById = new Map();
  const personsXml = getXmlPartCI(xmlTexts, 'xl/persons/person.xml');
  if (personsXml) {
    if (!checkXmlBudget(personsXml, state)) return;
    const cleanP = stripXmlCommentsAndUnwrapCdata(personsXml).cleaned;
    scanXmlLinear(cleanP, {
      onOpen(local, attrs) {
        if (local.toLowerCase() === 'person') {
          const id = getAttr(attrs, 'id');
          const displayName = getAttr(attrs, 'displayName', 'userId');
          if (id) personById.set(id, displayName || '');
        }
      },
    });
  }

  const threadedParts = listXmlPartsMatching(xmlTexts, (p) => /^xl\/threadedcomments\/[^/]+\.xml$/.test(p));
  const rawThreaded = [];
  for (const [partPath, xml] of threadedParts) {
    if (!checkXmlBudget(xml, state)) return;
    const sheetName = commentPartToSheet.get(partPath.toLowerCase()) || 'Workbook';
    const clean = stripXmlCommentsAndUnwrapCdata(xml).cleaned;
    let cur = null;
    let inText = false;
    scanXmlLinear(clean, {
      onOpen(local, attrs, selfClosing) {
        const tag = local.toLowerCase();
        if (tag === 'threadedcomment' && !selfClosing) {
          const doneAttr = getAttr(attrs, 'done').toLowerCase();
          const statusAttr = getAttr(attrs, 'status').toLowerCase();
          cur = {
            id: getAttr(attrs, 'id'),
            parent_id: getAttr(attrs, 'parentId'),
            ref: getAttr(attrs, 'ref'),
            sheetName,
            partPath,
            author: personById.get(getAttr(attrs, 'personId')) || getAttr(attrs, 'personId'),
            date: getAttr(attrs, 'dT'),
            resolved: doneAttr === '1' || doneAttr === 'true' || statusAttr === 'resolved',
            textParts: [],
          };
        } else if (cur && tag === 'text' && !selfClosing) {
          inText = true;
        }
      },
      onClose(local) {
        const tag = local.toLowerCase();
        if (tag === 'text') inText = false;
        else if (tag === 'threadedcomment' && cur) {
          rawThreaded.push(cur);
          cur = null;
        }
      },
      onText(chunk) {
        if (cur && inText) cur.textParts.push(decodeXmlEntities(chunk));
      },
    });
  }

  // Multi-hop ancestor resolution for XLSX threaded comments
  const threadedById = new Map();
  for (const c of rawThreaded) {
    if (c.id && !threadedById.has(c.id)) threadedById.set(c.id, c);
  }
  for (const c of rawThreaded) {
    let resolved = c.resolved;
    const visited = new Set([c.id]);
    let pid = c.parent_id;
    let hops = 0;
    while (pid && !visited.has(pid) && hops < 32) {
      visited.add(pid);
      const pNode = threadedById.get(pid);
      if (!pNode) break;
      if (pNode.resolved) {
        resolved = true;
        break;
      }
      pid = pNode.parent_id;
      hops += 1;
    }
    state.rawComments.push({
      id: c.id || String(state.rawComments.length),
      parent_id: c.parent_id || '',
      anchor: c.ref ? `${c.sheetName}!${c.ref}` : c.partPath,
      author: c.author || '',
      date: c.date || '',
      resolved,
      kind: c.parent_id ? 'reply_comment' : 'threaded_comment',
      anchored_quote: c.ref ? `Cell ${c.sheetName}!${c.ref}` : '',
      text: c.textParts.join('').trim(),
    });
  }

  const threadedAnchors = new Set(rawThreaded.map((c) => `${c.sheetName}!${c.ref}`.toLowerCase()));
  const legacyParts = listXmlPartsMatching(xmlTexts, (p) => /^xl\/comments\d*\.xml$/.test(p));
  for (const [partPath, xml] of legacyParts) {
    if (!checkXmlBudget(xml, state)) return;
    const sheetName = commentPartToSheet.get(partPath.toLowerCase()) || 'Workbook';
    const clean = stripXmlCommentsAndUnwrapCdata(xml).cleaned;
    const authors = [];
    let inAuthor = false;
    let curAuthorParts = [];
    let curComment = null;
    let inT = false;
    scanXmlLinear(clean, {
      onOpen(local, attrs, selfClosing) {
        const tag = local.toLowerCase();
        if (tag === 'author' && !selfClosing) {
          inAuthor = true;
          curAuthorParts = [];
        } else if (tag === 'comment' && !selfClosing) {
          const ref = getAttr(attrs, 'ref');
          const aidRaw = getAttr(attrs, 'authorId').trim();
          const aid = /^\d+$/.test(aidRaw) ? Number(aidRaw) : -1;
          curComment = {
            ref,
            author: aid >= 0 && aid < authors.length ? authors[aid] : '',
            textParts: [],
          };
        } else if (curComment && tag === 't' && !selfClosing) {
          inT = true;
        }
      },
      onClose(local) {
        const tag = local.toLowerCase();
        if (tag === 'author') {
          inAuthor = false;
          authors.push(curAuthorParts.join('').trim());
        } else if (tag === 't') {
          inT = false;
        } else if (tag === 'comment' && curComment) {
          const anchor = curComment.ref ? `${sheetName}!${curComment.ref}` : partPath;
          const body = curComment.textParts.join('').trim();
          if (!(threadedAnchors.has(anchor.toLowerCase()) && body.includes('[Threaded comment]'))) {
            state.rawComments.push({
              id: `${partPath}:${curComment.ref || state.rawComments.length}`,
              parent_id: '',
              anchor,
              author: curComment.author || '',
              date: '',
              resolved: false,
              kind: 'cell_note',
              anchored_quote: curComment.ref ? `Cell ${anchor}` : '',
              text: body,
            });
          }
          curComment = null;
        }
      },
      onText(chunk) {
        if (inAuthor) curAuthorParts.push(decodeXmlEntities(chunk));
        else if (curComment && inT) curComment.textParts.push(decodeXmlEntities(chunk));
      },
    });
  }

  const revHeaderByLog = new Map();
  const revHeadersXml = getXmlPartCI(xmlTexts, 'xl/revisions/revisionHeaders.xml');
  const revHeadersRels = parseRelsMap(getXmlPartCI(xmlTexts, 'xl/revisions/_rels/revisionHeaders.xml.rels'), state);
  if (state.xmlCapExceeded) return;
  if (revHeadersXml) {
    if (!checkXmlBudget(revHeadersXml, state)) return;
    const cleanRh = stripXmlCommentsAndUnwrapCdata(revHeadersXml).cleaned;
    scanXmlLinear(cleanRh, {
      onOpen(local, attrs) {
        if (local.toLowerCase() === 'header') {
          const rid = getAttr(attrs, 'r:id', 'id');
          const author = getAttr(attrs, 'userName');
          const date = getAttr(attrs, 'dateTime');
          const rel = revHeadersRels.get(rid);
          if (rel && rel.target) {
            const resolved = resolveInternalPath('xl/revisions/revisionHeaders.xml', rel.target);
            if (resolved) revHeaderByLog.set(resolved.toLowerCase(), { author, date });
          }
        }
      },
    });
  }

  const resolveCellText = (cellType, valParts, formulaParts) => {
    const valRaw = valParts.join('').trim();
    const formulaRaw = formulaParts.join('').trim();
    if (cellType === 's' && /^\d+$/.test(valRaw)) {
      const idx = Number(valRaw);
      if (idx >= 0 && idx < sharedStrings.length) return sharedStrings[idx];
    }
    if (valRaw) return valRaw;
    if (formulaRaw) return `=${formulaRaw}`;
    return '';
  };

  const revLogParts = listXmlPartsMatching(xmlTexts, (p) => /^xl\/revisions\/revisionlog[^/]*\.xml$/.test(p));
  for (const [partPath, xml] of revLogParts) {
    if (!checkXmlBudget(xml, state)) return;
    const hdr = revHeaderByLog.get(partPath.toLowerCase()) || { author: '', date: '' };
    const clean = stripXmlCommentsAndUnwrapCdata(xml).cleaned;
    let curRcc = null;
    let side = '';
    let valTag = ''; // 'v' | 't' | 'f'
    scanXmlLinear(clean, {
      onOpen(local, attrs, selfClosing) {
        const tag = local.toLowerCase();
        if (tag === 'rcc' && !selfClosing) {
          const sid = getAttr(attrs, 'sId');
          curRcc = {
            rId: getAttr(attrs, 'rId'),
            sheetName: sheetIdToName.get(sid) || (sid ? `Sheet${sid}` : 'Sheet'),
            ref: '',
            ocType: '',
            ncType: '',
            ocValParts: [],
            ocFormulaParts: [],
            ncValParts: [],
            ncFormulaParts: [],
          };
        } else if (curRcc && (tag === 'oc' || tag === 'nc')) {
          side = tag;
          const r = getAttr(attrs, 'r');
          if (r) curRcc.ref = r;
          const tAttr = getAttr(attrs, 't').toLowerCase();
          if (side === 'oc') curRcc.ocType = tAttr;
          else curRcc.ncType = tAttr;
        } else if (curRcc && side && (tag === 'v' || tag === 't' || tag === 'f') && !selfClosing) {
          valTag = tag;
        } else if (tag === 'rrc' || tag === 'rsnm' || tag === 'rm' || tag === 'rdn' || tag === 'rfmt' || tag === 'rcmt' || tag === 'rcft') {
          const sid = getAttr(attrs, 'sId') || getAttr(attrs, 'sheetId');
          const sName = sheetIdToName.get(sid) || (sid ? `Sheet${sid}` : 'Sheet');
          const action = getAttr(attrs, 'action') || local;
          const ref = getAttr(attrs, 'ref') || getAttr(attrs, 'source') || getAttr(attrs, 'oldName') || getAttr(attrs, 'name') || getAttr(attrs, 'cell') || '';
          const newName = getAttr(attrs, 'destination') || getAttr(attrs, 'newName') || getAttr(attrs, 'formula') || '';
          if (tag === 'rfmt') {
            state.rawFormattingChanges.push({
              kind: 'formatting_change',
              change_element: local,
              anchor: ref ? `${sName}!${ref}` : `${partPath}#rev:${getAttr(attrs, 'rId') || state.rawFormattingChanges.length}`,
              part: partPath,
              change_id: getAttr(attrs, 'rId'),
              author: hdr.author,
              date: hdr.date,
            });
          } else {
            state.rawRedlines.push({
              kind: tag === 'rsnm' ? 'substitution' : tag === 'rm' ? 'move_to' : 'workbook_revision',
              anchor: ref ? `${sName}!${ref}` : `${partPath}#rev:${getAttr(attrs, 'rId') || state.rawRedlines.length}`,
              part: partPath,
              change_id: getAttr(attrs, 'rId'),
              author: hdr.author,
              secondary_author: '',
              date: hdr.date,
              before_text: tag === 'rsnm' ? ref : `${action} ${ref}`.trim(),
              after_text: newName,
              context_before: '',
              context_after: '',
              nested: false,
            });
          }
        }
      },
      onClose(local) {
        const tag = local.toLowerCase();
        if (tag === 'v' || tag === 't' || tag === 'f') valTag = '';
        else if (tag === 'oc' || tag === 'nc') side = '';
        else if (tag === 'rcc' && curRcc) {
          const oldVal = resolveCellText(curRcc.ocType, curRcc.ocValParts, curRcc.ocFormulaParts);
          const newVal = resolveCellText(curRcc.ncType, curRcc.ncValParts, curRcc.ncFormulaParts);
          if (oldVal || newVal) {
            state.rawRedlines.push({
              kind: oldVal && newVal ? 'substitution' : newVal ? 'insertion' : 'deletion',
              anchor: curRcc.ref ? `${curRcc.sheetName}!${curRcc.ref}` : `${partPath}#rev:${curRcc.rId}`,
              part: partPath,
              change_id: curRcc.rId || '',
              author: hdr.author,
              secondary_author: '',
              date: hdr.date,
              before_text: oldVal,
              after_text: newVal,
              context_before: '',
              context_after: '',
              nested: false,
            });
          }
          curRcc = null;
        }
      },
      onText(chunk) {
        if (curRcc && side && valTag) {
          const dec = decodeXmlEntities(chunk);
          if (side === 'oc') {
            if (valTag === 'f') curRcc.ocFormulaParts.push(dec);
            else curRcc.ocValParts.push(dec);
          } else if (side === 'nc') {
            if (valTag === 'f') curRcc.ncFormulaParts.push(dec);
            else curRcc.ncValParts.push(dec);
          }
        }
      },
    });
  }
}

function parsePptxComments(xmlTexts, state) {
  const slidePathToNum = new Map();
  const presXml = getXmlPartCI(xmlTexts, 'ppt/presentation.xml');
  const presRels = parseRelsMap(getXmlPartCI(xmlTexts, 'ppt/_rels/presentation.xml.rels'), state);
  if (state.xmlCapExceeded) return;
  let slideIdx = 0;
  if (presXml) {
    if (!checkXmlBudget(presXml, state)) return;
    const cleanPres = stripXmlCommentsAndUnwrapCdata(presXml).cleaned;
    scanXmlLinear(cleanPres, {
      onOpen(local, attrs) {
        if (local.toLowerCase() === 'sldid') {
          slideIdx += 1;
          const rid = getAttr(attrs, 'r:id', 'id');
          const rel = presRels.get(rid);
          if (rel && rel.target) {
            const resolved = resolveInternalPath('ppt/presentation.xml', rel.target);
            if (resolved) slidePathToNum.set(resolved.toLowerCase(), slideIdx);
          }
        }
      },
    });
  }

  const commentPartToSlide = new Map();
  const slideRels = listXmlPartsMatching(xmlTexts, (p) => /^ppt\/slides\/_rels\/slide\d+\.xml\.rels$/.test(p));
  for (const [relsPath, relsXml] of slideRels) {
    const baseName = relsPath.split('/').pop().replace(/\.rels$/i, '');
    const slidePart = `ppt/slides/${baseName}`;
    const num = slidePathToNum.get(slidePart.toLowerCase());
    const label = num ? `slide:${num}` : baseName.replace(/\.xml$/i, '');
    const rmap = parseRelsMap(relsXml, state);
    if (state.xmlCapExceeded) return;
    for (const { target } of rmap.values()) {
      const resolved = resolveInternalPath(slidePart, target);
      if (resolved) commentPartToSlide.set(resolved.toLowerCase(), label);
    }
  }

  const authorById = new Map();
  for (const authorPart of ['ppt/commentAuthors.xml', 'ppt/authors.xml']) {
    const axml = getXmlPartCI(xmlTexts, authorPart);
    if (!axml) continue;
    if (!checkXmlBudget(axml, state)) return;
    const cleanA = stripXmlCommentsAndUnwrapCdata(axml).cleaned;
    scanXmlLinear(cleanA, {
      onOpen(local, attrs) {
        const tag = local.toLowerCase();
        if (tag === 'cmauthor' || tag === 'author') {
          const id = getAttr(attrs, 'id');
          const name = getAttr(attrs, 'name', 'userId');
          if (id) authorById.set(id, name || '');
        }
      },
    });
  }

  const commentParts = listXmlPartsMatching(xmlTexts, (p) => /^ppt\/comments\/[^/]+\.xml$/.test(p));
  for (const [partPath, xml] of commentParts) {
    if (!checkXmlBudget(xml, state)) return;
    const slideLabel = commentPartToSlide.get(partPath.toLowerCase()) || partPath;
    const clean = stripXmlCommentsAndUnwrapCdata(xml).cleaned;
    // Stack-based parser preserves root <p188:cm> AND nested <p188:replyLst><p188:reply> children!
    const commentStack = [];
    let inText = false;
    scanXmlLinear(clean, {
      onOpen(local, attrs, selfClosing) {
        const tag = local.toLowerCase();
        if ((tag === 'cm' || tag === 'reply') && !selfClosing) {
          const aid = getAttr(attrs, 'authorId');
          const status = getAttr(attrs, 'status').toLowerCase();
          const parent = commentStack.length > 0 ? commentStack[commentStack.length - 1] : null;
          const ownResolved = status === 'resolved' || status === 'closed';
          const node = {
            id: getAttr(attrs, 'id', 'idx') || String(state.rawComments.length + commentStack.length),
            parent_id: getAttr(attrs, 'parentCmId') || (parent ? parent.id : tag === 'reply' ? 'thread' : ''),
            author: authorById.get(aid) || aid,
            date: getAttr(attrs, 'dt', 'created'),
            resolved: ownResolved || Boolean(parent && parent.resolved),
            kind: tag === 'reply' ? 'reply_comment' : 'slide_comment',
            textParts: [],
            children: [],
          };
          commentStack.push(node);
        } else if (commentStack.length > 0 && (tag === 'text' || tag === 't') && !selfClosing) {
          inText = true;
        }
      },
      onClose(local) {
        const tag = local.toLowerCase();
        if (tag === 'text' || tag === 't') {
          inText = false;
        } else if ((tag === 'cm' || tag === 'reply') && commentStack.length > 0) {
          const finished = commentStack.pop();
          const record = {
            id: finished.id,
            parent_id: finished.parent_id,
            anchor: `${slideLabel}#comment:${finished.id}`,
            author: finished.author,
            date: finished.date,
            resolved: finished.resolved,
            kind: finished.kind,
            anchored_quote: slideLabel,
            text: finished.textParts.join('').trim(),
          };
          if (commentStack.length > 0) {
            commentStack[commentStack.length - 1].children.push(record, ...finished.children);
          } else {
            state.rawComments.push(record, ...finished.children);
          }
        }
      },
      onText(chunk) {
        if (commentStack.length > 0 && inText) {
          commentStack[commentStack.length - 1].textParts.push(decodeXmlEntities(chunk));
        }
      },
    });
  }
}

function isPdfWsChar(ch) {
  return ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f' || ch === '\0';
}

function isPdfDelimChar(ch) {
  return (
    isPdfWsChar(ch) ||
    ch === '(' || ch === ')' || ch === '<' || ch === '>' ||
    ch === '[' || ch === ']' || ch === '{' || ch === '}' ||
    ch === '/' || ch === '%'
  );
}

function decodePdfLiteralBody(raw) {
  const bytes = [];
  let i = 0;
  while (i < raw.length) {
    const ch = raw[i];
    if (ch === '\\' && i + 1 < raw.length) {
      const nxt = raw[i + 1];
      if (nxt === 'n') { bytes.push(0x0a); i += 2; continue; }
      if (nxt === 'r') { bytes.push(0x0d); i += 2; continue; }
      if (nxt === 't') { bytes.push(0x09); i += 2; continue; }
      if (nxt === 'b') { bytes.push(0x08); i += 2; continue; }
      if (nxt === 'f') { bytes.push(0x0c); i += 2; continue; }
      if (nxt === '\r') { i += raw[i + 2] === '\n' ? 3 : 2; continue; }
      if (nxt === '\n') { i += 2; continue; }
      if (nxt >= '0' && nxt <= '7') {
        let oct = nxt;
        let k = i + 2;
        while (k < raw.length && oct.length < 3 && raw[k] >= '0' && raw[k] <= '7') {
          oct += raw[k];
          k += 1;
        }
        bytes.push(parseInt(oct, 8) & 0xff);
        i = k;
        continue;
      }
      bytes.push(raw.charCodeAt(i + 1) & 0xff);
      i += 2;
      continue;
    }
    bytes.push(raw.charCodeAt(i) & 0xff);
    i += 1;
  }
  return decodePdfStringBytes(Buffer.from(bytes));
}

function decodePdfHexBody(hexRaw) {
  let clean = '';
  for (let i = 0; i < hexRaw.length; i += 1) {
    const c = hexRaw[i];
    if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) clean += c;
  }
  if (!clean) return '';
  if (clean.length % 2 === 1) clean += '0';
  return decodePdfStringBytes(Buffer.from(clean, 'hex'));
}

function decodePdfStringBytes(buf) {
  if (!buf || buf.length === 0) return '';
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const units = [];
    for (let i = 2; i + 1 < buf.length; i += 2) {
      units.push((buf[i] << 8) | buf[i + 1]);
    }
    return String.fromCharCode(...units);
  }
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    const units = [];
    for (let i = 2; i + 1 < buf.length; i += 2) {
      units.push(buf[i] | (buf[i + 1] << 8));
    }
    return String.fromCharCode(...units);
  }
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    return buf.subarray(3).toString('utf8');
  }
  return buf.toString('latin1');
}

/**
 * Strip nested << ... >> dictionaries and %...(\r|\n) comments from a PDF dictionary body
 * while preserving top-level literal (...) and valid hex <...> string tokens cleanly.
 */
function stripPdfNestedDicts(dictBody) {
  const out = [];
  const n = dictBody.length;
  let i = 0;
  let depth = 0;
  while (i < n) {
    const ch = dictBody[i];
    if (ch === '%') {
      i += 1;
      while (i < n && dictBody[i] !== '\n' && dictBody[i] !== '\r') i += 1;
      if (depth === 0) out.push('\n');
      continue;
    }
    if (ch === '(') {
      let pDepth = 1;
      const start = i;
      i += 1;
      while (i < n && pDepth > 0) {
        if (dictBody[i] === '\\' && i + 1 < n) {
          i += 2;
          continue;
        }
        if (dictBody[i] === '(') pDepth += 1;
        else if (dictBody[i] === ')') pDepth -= 1;
        i += 1;
      }
      if (depth === 0) out.push(dictBody.slice(start, i));
      continue;
    }
    if (ch === '<' && i + 1 < n && dictBody[i + 1] === '<') {
      depth += 1;
      out.push(' ');
      i += 2;
      continue;
    }
    if (ch === '>' && i + 1 < n && dictBody[i + 1] === '>') {
      if (depth > 0) depth -= 1;
      out.push(' ');
      i += 2;
      continue;
    }
    if (ch === '<') {
      const start = i;
      const next = skipHexStringIfValid(dictBody, i, n);
      if (depth === 0) out.push(dictBody.slice(start, next));
      i = next;
      continue;
    }
    if (depth === 0) out.push(ch);
    i += 1;
  }
  return out.join('');
}

/**
 * Strip literal (...) strings, valid hex <...> strings, and %...(\r|\n) comments so
 * key/name checks (/Encrypt, etc.) never match spoofed keys inside strings and lone `<`
 * never swallows downstream dictionaries.
 */
function stripPdfStringsAndComments(text) {
  const out = [];
  const n = text.length;
  let i = 0;
  while (i < n) {
    const ch = text[i];
    if (ch === '%') {
      i += 1;
      while (i < n && text[i] !== '\n' && text[i] !== '\r') i += 1;
      out.push('\n');
      continue;
    }
    if (ch === '(') {
      let pDepth = 1;
      i += 1;
      while (i < n && pDepth > 0) {
        if (text[i] === '\\' && i + 1 < n) {
          i += 2;
          continue;
        }
        if (text[i] === '(') pDepth += 1;
        else if (text[i] === ')') pDepth -= 1;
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

/**
 * Linear O(N) top-level PDF dictionary key->value parser.
 * Binds each top-level `/Key` exclusively to its immediate value token (never matching spoofed
 * `/State` or `/Contents` inside another key's literal string such as `/Subj`).
 */
function extractTopLevelPdfDictFields(topBody) {
  const fields = new Map();
  const n = topBody.length;
  let i = 0;
  let arrDepth = 0;

  const skipWsAndComments = () => {
    while (i < n) {
      const c = topBody[i];
      if (isPdfWsChar(c)) {
        i += 1;
        continue;
      }
      if (c === '%') {
        i += 1;
        while (i < n && topBody[i] !== '\n' && topBody[i] !== '\r') i += 1;
        continue;
      }
      break;
    }
  };

  const readStringOrNameOrRef = () => {
    skipWsAndComments();
    if (i >= n) return null;
    const ch = topBody[i];
    if (ch === '(') {
      let pDepth = 1;
      const start = i + 1;
      i += 1;
      while (i < n && pDepth > 0) {
        if (topBody[i] === '\\' && i + 1 < n) {
          i += 2;
          continue;
        }
        if (topBody[i] === '(') pDepth += 1;
        else if (topBody[i] === ')') pDepth -= 1;
        i += 1;
      }
      const end = pDepth === 0 ? i - 1 : i;
      return { kind: 'string', value: decodePdfLiteralBody(topBody.slice(start, end)) };
    }
    if (ch === '<' && !(i + 1 < n && topBody[i + 1] === '<')) {
      const next = skipHexStringIfValid(topBody, i, n);
      if (next > i + 1) {
        const val = decodePdfHexBody(topBody.slice(i + 1, next - 1));
        i = next;
        return { kind: 'string', value: val };
      }
      i += 1;
      return null;
    }
    if (ch === '/') {
      const start = i + 1;
      i += 1;
      while (i < n && !isPdfDelimChar(topBody[i])) i += 1;
      return { kind: 'name', value: topBody.slice(start, i) };
    }
    if (ch === '[') {
      let d = 1;
      i += 1;
      while (i < n && d > 0) {
        if (topBody[i] === '(') {
          let pd = 1;
          i += 1;
          while (i < n && pd > 0) {
            if (topBody[i] === '\\' && i + 1 < n) { i += 2; continue; }
            if (topBody[i] === '(') pd += 1;
            else if (topBody[i] === ')') pd -= 1;
            i += 1;
          }
          continue;
        }
        if (topBody[i] === '[') d += 1;
        else if (topBody[i] === ']') d -= 1;
        i += 1;
      }
      return { kind: 'array', value: '' };
    }
    // Check indirect ref `N G R` or primitive token
    const rem = topBody.slice(i, Math.min(n, i + 40));
    const refM = /^(\d{1,10})[ \t\r\n]{1,8}(\d{1,6})[ \t\r\n]{1,8}R(?=[ \t\r\n\f\0()<>[\]{}/%]|$)/.exec(rem);
    if (refM) {
      i += refM[0].length;
      return { kind: 'ref', value: `${refM[1]} ${refM[2]} R` };
    }
    const start = i;
    while (i < n && !isPdfDelimChar(topBody[i])) i += 1;
    return { kind: 'atom', value: topBody.slice(start, i) };
  };

  while (i < n) {
    skipWsAndComments();
    if (i >= n) break;
    const ch = topBody[i];
    if (ch === '[') { arrDepth += 1; i += 1; continue; }
    if (ch === ']') { if (arrDepth > 0) arrDepth -= 1; i += 1; continue; }
    if (arrDepth === 0 && ch === '/') {
      const start = i + 1;
      i += 1;
      while (i < n && !isPdfDelimChar(topBody[i])) i += 1;
      const keyName = topBody.slice(start, i);
      const val = readStringOrNameOrRef();
      if (keyName && val && !fields.has(keyName)) {
        fields.set(keyName, val);
      }
      continue;
    }
    if (ch === '(') {
      let pDepth = 1;
      i += 1;
      while (i < n && pDepth > 0) {
        if (topBody[i] === '\\' && i + 1 < n) { i += 2; continue; }
        if (topBody[i] === '(') pDepth += 1;
        else if (topBody[i] === ')') pDepth -= 1;
        i += 1;
      }
      continue;
    }
    if (ch === '<' && !(i + 1 < n && topBody[i + 1] === '<')) {
      i = skipHexStringIfValid(topBody, i, n);
      continue;
    }
    i += 1;
  }
  return fields;
}

function buildPdfIndirectStringMap(nonStreamLatin1) {
  const map = new Map();
  if (!nonStreamLatin1) return map;
  const re = /(?:^|[\r\n \t])(\d{1,10})[ \t]+(\d{1,6})[ \t]+obj\b/g;
  let m;
  let count = 0;
  while ((m = re.exec(nonStreamLatin1)) !== null && count < 2000) {
    count += 1;
    let p = m.index + m[0].length;
    const n = nonStreamLatin1.length;
    while (p < n && isPdfWsChar(nonStreamLatin1[p])) p += 1;
    if (p >= n) break;
    const key = `${m[1]} ${m[2]} R`;
    if (nonStreamLatin1[p] === '(') {
      let pd = 1;
      const start = p + 1;
      p += 1;
      const cap = Math.min(n, p + 16384);
      while (p < cap && pd > 0) {
        if (nonStreamLatin1[p] === '\\' && p + 1 < cap) { p += 2; continue; }
        if (nonStreamLatin1[p] === '(') pd += 1;
        else if (nonStreamLatin1[p] === ')') pd -= 1;
        p += 1;
      }
      if (pd === 0) map.set(key, decodePdfLiteralBody(nonStreamLatin1.slice(start, p - 1)));
    } else if (nonStreamLatin1[p] === '<' && !(p + 1 < n && nonStreamLatin1[p + 1] === '<')) {
      const next = skipHexStringIfValid(nonStreamLatin1, p, n);
      if (next > p + 1 && next - p <= 16384) {
        map.set(key, decodePdfHexBody(nonStreamLatin1.slice(p + 1, next - 1)));
      }
    }
  }
  return map;
}

function hasPdfEncryptKey(nonStreamLatin1) {
  const norm = normalizePdfDictNames(nonStreamLatin1);
  const stripped = stripPdfStringsAndComments(norm);
  return /\/Encrypt(?=[ \t\r\n\f\0<(/\[])/.test(stripped);
}

/**
 * Strict single-pass O(N) stack-based PDF dictionary scanner.
 * Handles ISO 32000-1 \r/\n comments, #XX PDF Name hex escapes, lone `<` tokens,
 * nested unclosed '<<' DoS, '<FEFF...>>>' hex strings, cross-key literal spoofing,
 * and indirect `/Contents N G R` object resolution.
 */
function parsePdfReviewAnnotations(latin1, streamInfo, state) {
  const eofMatches = latin1.match(/%%EOF\b/g);
  const eofCount = eofMatches ? eofMatches.length : 0;
  state.pdfEofMarkerCount = eofCount;
  state.pdfIncrementalRevisions = Math.max(0, eofCount - 1);
  state.pdfUninspectedStreams = streamInfo.uninspectedStreams || 0;

  const indirectStrings = buildPdfIndirectStringMap(streamInfo.nonStreamLatin1);
  const corpora = [streamInfo.strippedLatin1, ...streamInfo.decodedParts];

  const resolveFieldText = (entry) => {
    if (!entry) return '';
    if (entry.kind === 'string') return entry.value;
    if (entry.kind === 'ref' && indirectStrings.has(entry.value)) return indirectStrings.get(entry.value);
    return '';
  };

  let annotIdx = 0;
  for (const corpus of corpora) {
    if (!corpus) continue;
    const n = corpus.length;
    const dictStarts = [];
    let overflowDepth = 0;
    let i = 0;
    while (i < n && annotIdx < MAX_PDF_ANNOTS) {
      const ch = corpus[i];
      if (ch === '%') {
        i += 1;
        while (i < n && corpus[i] !== '\n' && corpus[i] !== '\r') i += 1;
        continue;
      }
      if (ch === '(') {
        let pDepth = 1;
        i += 1;
        while (i < n && pDepth > 0) {
          if (corpus[i] === '\\' && i + 1 < n) {
            i += 2;
            continue;
          }
          if (corpus[i] === '(') pDepth += 1;
          else if (corpus[i] === ')') pDepth -= 1;
          i += 1;
        }
        continue;
      }
      if (ch === '<') {
        if (i + 1 < n && corpus[i + 1] === '<') {
          if (dictStarts.length < MAX_PDF_DICT_DEPTH) dictStarts.push(i + 2);
          else overflowDepth += 1;
          i += 2;
          continue;
        }
        // Only skip valid hex strings <0-9a-fA-F ws>; lone `<` advances 1 byte so downstream `<<` is never swallowed
        i = skipHexStringIfValid(corpus, i, n);
        continue;
      }
      if (ch === '>' && i + 1 < n && corpus[i + 1] === '>') {
        if (overflowDepth > 0) {
          overflowDepth -= 1;
        } else if (dictStarts.length > 0) {
          const start = dictStarts.pop();
          if (i - start <= MAX_PDF_DICT_SCAN) {
            const rawBody = corpus.slice(start, i);
            const normBody = normalizePdfDictNames(rawBody);
            if (normBody.includes('/Subtype')) {
              const top = stripPdfNestedDicts(normBody);
              const fields = extractTopLevelPdfDictFields(top);
              const subtypeEntry = fields.get('Subtype');
              const subtype = subtypeEntry && subtypeEntry.kind === 'name' ? subtypeEntry.value : '';
              if (PDF_REVIEW_SUBTYPES.has(subtype)) {
                annotIdx += 1;
                const author = resolveFieldText(fields.get('T'));
                const contents = resolveFieldText(fields.get('Contents'));
                const subj = resolveFieldText(fields.get('Subj'));
                const dateVal = resolveFieldText(fields.get('M')) || resolveFieldText(fields.get('CreationDate'));
                const nmVal = resolveFieldText(fields.get('NM'));
                const stateEntry = fields.get('State');
                const stateVal = stateEntry && (stateEntry.kind === 'string' || stateEntry.kind === 'name') ? stateEntry.value : '';
                const irtEntry = fields.get('IRT');
                const hasIrt = Boolean(irtEntry && irtEntry.kind === 'ref');
                const resolved = PDF_RESOLVED_STATES.has(String(stateVal || '').trim().toLowerCase());

                state.rawComments.push({
                  id: nmVal || `annot-${annotIdx}`,
                  parent_id: hasIrt ? 'pdf-irt' : '',
                  anchor: `pdf:annot:${annotIdx} (${subtype})`,
                  author,
                  date: dateVal,
                  resolved,
                  kind: hasIrt ? 'pdf_reply_annotation' : `pdf_${subtype.toLowerCase()}_annotation`,
                  anchored_quote: subj || subtype,
                  text: contents || `[${subtype} annotation without text]`,
                });
              }
            }
          }
        }
        i += 2;
        continue;
      }
      i += 1;
    }
  }
}

export function buildFailClosedRedlineResult({ format, bytes, etag, policy, reason }) {
  const finding = {
    id: 'RF-001',
    rule_id: 'SOPHON-REDLINE-006',
    severity: 'critical',
    anchor: 'document:archive',
    message: reason,
  };
  return {
    engine_version: REDLINE_ENGINE_VERSION,
    valid_document: false,
    format,
    bytes,
    etag_sha256: etag,
    policy,
    verdict: 'REVIEW_BLOCKERS_DETECTED',
    status: 'blockers_detected',
    manual_review_required: true,
    review_hygiene_score: 0,
    zero_echo_masked: true,
    zero_reinjection_neutralized: true,
    untrusted_data_notice: UNTRUSTED_NOTICE,
    disclaimer: REDLINE_DISCLAIMER,
    inspection_coverage: {
      supported_format: format === 'docx' || format === 'xlsx' || format === 'pptx' || format === 'pdf',
      processing_complete: false,
      uninspected_streams: 0,
      truncated: false,
    },
    preview_budget: {
      requested_tokens: DEFAULT_MAX_PREVIEW_TOKENS,
      estimated_tokens: 0,
      truncated: false,
    },
    summary: {
      tracked_changes_count: 0,
      content_redlines_count: 0,
      formatting_changes_count: 0,
      comments_total: 0,
      unresolved_comments_count: 0,
      resolved_comments_count: 0,
      material_numeric_shifts_count: 0,
      obligation_polarity_flips_count: 0,
      sensitive_or_injection_hits_count: 1,
      authors_count: 0,
      anonymous_events_count: 0,
      eof_marker_count: 0,
      pdf_incremental_revisions: 0,
      incremental_update_suspected: false,
      findings_by_rule: { 'SOPHON-REDLINE-006': 1 },
    },
    authors: [],
    findings: [finding],
    redlines: [],
    formatting_changes: [],
    comments: [],
    changed_paragraph_previews: [],
    markdown_digest: '',
  };
}

export function auditDocumentRevisionsBuffer(buf, options = {}) {
  const buffer = Buffer.isBuffer(buf) ? buf : Buffer.from(buf || []);
  const policy = normalizeRedlinePolicy(options.policy);
  const includePreviews = options.include_previews !== false;
  const maxPreviewTokens = clampPreviewTokens(options.max_preview_tokens);
  const includeMarkdownDigest = options.include_markdown_digest !== false;
  const includeResolvedComments = options.include_resolved_comments !== false;
  const etag = sha256Hex(buffer);

  if (buffer.length === 0) {
    return buildFailClosedRedlineResult({
      format: 'unknown',
      bytes: 0,
      etag,
      policy,
      reason: 'Empty document buffer; fail-closed.',
    });
  }

  const head1k = buffer.subarray(0, Math.min(buffer.length, 1024)).toString('latin1');
  const isPdf = head1k.includes('%PDF-');
  const isOle2 =
    buffer.length >= 8 &&
    buffer[0] === 0xd0 &&
    buffer[1] === 0xcf &&
    buffer[2] === 0x11 &&
    buffer[3] === 0xe0 &&
    buffer[4] === 0xa1 &&
    buffer[5] === 0xb1 &&
    buffer[6] === 0x1a &&
    buffer[7] === 0xe1;
  const isZip =
    buffer.length >= 4 &&
    buffer[0] === 0x50 &&
    buffer[1] === 0x4b &&
    (buffer[2] === 0x03 || buffer[2] === 0x05 || buffer[2] === 0x07);

  if (isOle2) {
    return buildFailClosedRedlineResult({
      format: 'ole2_encrypted',
      bytes: buffer.length,
      etag,
      policy,
      reason: 'Encrypted or legacy OLE2 compound Office file cannot be verified statically; fail-closed.',
    });
  }
  if (isPdf && buffer.length > MAX_PDF_BYTES) {
    return buildFailClosedRedlineResult({
      format: 'pdf',
      bytes: buffer.length,
      etag,
      policy,
      reason: `PDF exceeds ${MAX_PDF_BYTES}-byte offline audit cap; fail-closed.`,
    });
  }
  if (!isPdf && isZip && buffer.length > MAX_OOXML_BYTES) {
    return buildFailClosedRedlineResult({
      format: 'ooxml',
      bytes: buffer.length,
      etag,
      policy,
      reason: `OOXML document exceeds ${MAX_OOXML_BYTES}-byte offline audit cap; fail-closed.`,
    });
  }
  if (!isPdf && !isZip) {
    return buildFailClosedRedlineResult({
      format: 'unknown',
      bytes: buffer.length,
      etag,
      policy,
      reason: 'Unsupported file format (expected .docx, .xlsx, .pptx, or .pdf); fail-closed.',
    });
  }

  const state = {
    rawRedlines: [],
    rawFormattingChanges: [],
    rawComments: [],
    rawPreviews: [],
    commentQuoteState: new Map(),
    seamSecurityHits: [],
    seamMaskSeq: 0,
    pdfEofMarkerCount: 0,
    pdfIncrementalRevisions: 0,
    pdfUninspectedStreams: 0,
    xmlCapExceeded: false,
  };

  let format = isPdf ? 'pdf' : 'unknown';

  if (isPdf) {
    const latin1 = buffer.toString('latin1');
    const streamCheck = inspectPdfStreams(buffer, latin1);
    if (hasPdfEncryptKey(streamCheck.nonStreamLatin1)) {
      return buildFailClosedRedlineResult({
        format: 'pdf',
        bytes: buffer.length,
        etag,
        policy,
        reason: 'Encrypted PDF (/Encrypt dictionary) cannot be verified statically; fail-closed.',
      });
    }
    parsePdfReviewAnnotations(latin1, streamCheck, state);
  } else {
    const pkg = parseZipPackage(buffer);
    const lfhOk = pkg.validZip ? verifyZipLfhConsistency(buffer) : false;
    if (
      !pkg.validZip ||
      !lfhOk ||
      pkg.zip64Unsupported ||
      pkg.zipSlipEntries.length > 0 ||
      pkg.duplicateEntries.length > 0 ||
      pkg.zipBombOrCapExceeded ||
      pkg.isEncrypted ||
      pkg.uninspectedEntries > 0
    ) {
      return buildFailClosedRedlineResult({
        format: 'ooxml',
        bytes: buffer.length,
        etag,
        policy,
        reason: 'Unsafe, unsupported-compression, or malformed OOXML archive (Zip-Slip, duplicate entry shadowing, LFH mismatch, uninspected/encrypted entry, or ZIP cap exceeded); fail-closed.',
      });
    }
    format = detectOoxmlFormat(pkg.xmlTexts, pkg.entries);
    if (format === 'unknown') {
      return buildFailClosedRedlineResult({
        format: 'unknown',
        bytes: buffer.length,
        etag,
        policy,
        reason: 'ZIP archive is not a recognized Word, Excel, or PowerPoint OOXML package; fail-closed.',
      });
    }

    if (format === 'docx') {
      const docxParts = listXmlPartsMatching(
        pkg.xmlTexts,
        (p) =>
          p === 'word/document.xml' ||
          /^word\/header\d*\.xml$/.test(p) ||
          /^word\/footer\d*\.xml$/.test(p) ||
          p === 'word/footnotes.xml' ||
          p === 'word/endnotes.xml'
      );
      for (const [partPath, xml] of docxParts) {
        parseDocxPart(partPath, xml, state);
        if (state.xmlCapExceeded || state.eventCapExceeded) break;
      }
      if (!state.xmlCapExceeded && !state.eventCapExceeded) {
        const finalizedQuotes = finalizeCommentQuotes(state);
        state.rawComments.push(...parseDocxComments(pkg.xmlTexts, finalizedQuotes, state));
      }
    } else if (format === 'xlsx') {
      parseXlsxRedlinesAndComments(pkg.xmlTexts, state);
    } else if (format === 'pptx') {
      parsePptxComments(pkg.xmlTexts, state);
    }

    if (state.xmlCapExceeded) {
      return buildFailClosedRedlineResult({
        format,
        bytes: buffer.length,
        etag,
        policy,
        reason: `OOXML XML part exceeds ${MAX_XML_SCAN_BYTES}-byte offline scan cap; fail-closed.`,
      });
    }
    if (
      state.eventCapExceeded ||
      state.rawRedlines.length > MAX_RAW_REDLINE_EVENTS ||
      state.rawFormattingChanges.length > MAX_RAW_REDLINE_EVENTS ||
      state.rawComments.length > MAX_RAW_REDLINE_EVENTS
    ) {
      return buildFailClosedRedlineResult({
        format,
        bytes: buffer.length,
        etag,
        policy,
        reason: `Document exceeds ${MAX_RAW_REDLINE_EVENTS}-event offline redline/comment scan cap; fail-closed.`,
      });
    }
  }

  // Post-process with mandatory Zero-Echo + Zero-Reinjection sanitization & rule evaluation
  const injCounter = { count: 0 };
  const piiCounter = { count: 0 };
  const findings = [];
  const findingsByRule = {};
  const authorStats = new Map();
  let anonymousEventsCount = 0;
  let sensitiveOrInjectionHits = 0;

  const pushFinding = (ruleId, severity, anchor, message, extra = {}) => {
    findingsByRule[ruleId] = (findingsByRule[ruleId] || 0) + 1;
    if (findings.length < MAX_FINDINGS) {
      findings.push({
        id: `RF-${String(findings.length + 1).padStart(3, '0')}`,
        rule_id: ruleId,
        severity,
        anchor: defangRedlineAnchor(anchor),
        message,
        ...extra,
      });
    }
  };

  const trackAuthor = (sanitizedAuthor, bucket) => {
    const key = sanitizedAuthor || '(anonymous)';
    if (!sanitizedAuthor) anonymousEventsCount += 1;
    if (!authorStats.has(key)) {
      authorStats.set(key, {
        author: key,
        redlines: 0,
        formatting_changes: 0,
        open_comments: 0,
        resolved_comments: 0,
      });
    }
    authorStats.get(key)[bucket] += 1;
  };

  const anchorsWithSecurityHit = new Set();

  const makeFieldCtx = (anchor, sourceLabel) => ({
    injCounter,
    piiCounter,
    recordSecurityFinding(sev, kinds) {
      sensitiveOrInjectionHits += 1;
      if (anchor) anchorsWithSecurityHit.add(anchor);
      pushFinding(
        'SOPHON-REDLINE-006',
        sev,
        anchor,
        `Sensitive PII/secret or prompt-injection payload detected in ${sourceLabel} (${kinds.join(', ')}); masked/neutralized (Zero-Echo + Zero-Reinjection).`,
        { security_kinds: kinds }
      );
    },
  });

  const cleanFieldCache = new Map();
  const cleanClauseCache = new Set();
  const cleanAnchorCache = new Map();

  const sanitizeFieldCached = (rawVal, fctx, maxCp, keepTail = false) => {
    if (!rawVal) return '';
    const key = `${maxCp}|${keepTail ? 1 : 0}|${rawVal}`;
    if (cleanFieldCache.has(key)) return cleanFieldCache.get(key);
    const pB = piiCounter.count;
    const iB = injCounter.count;
    const sB = sensitiveOrInjectionHits;
    const res = sanitizeRedlineField(rawVal, fctx, maxCp, keepTail).text;
    if (piiCounter.count === pB && injCounter.count === iB && sensitiveOrInjectionHits === sB && cleanFieldCache.size < 1024) {
      cleanFieldCache.set(key, res);
    }
    return res;
  };

  const sanitizeAnchorTracked = (rawAnchor, sourceLabel) => {
    if (cleanAnchorCache.has(rawAnchor)) return cleanAnchorCache.get(rawAnchor);
    const pB = piiCounter.count;
    const iB = injCounter.count;
    const sB = sensitiveOrInjectionHits;
    const anchorCtx = makeFieldCtx('document:anchor', `${sourceLabel} anchor`);
    const res = defangRedlineAnchor(rawAnchor, anchorCtx);
    if (piiCounter.count === pB && injCounter.count === iB && sensitiveOrInjectionHits === sB && cleanAnchorCache.size < 1024) {
      cleanAnchorCache.set(rawAnchor, res);
    }
    return res;
  };

  // 0. Record any cross-segment split-run security findings masked during paragraph extraction
  for (const hit of state.seamSecurityHits) {
    const hAnchor = sanitizeAnchorTracked(hit.anchor, 'split-run redline');
    makeFieldCtx(hAnchor, 'split-run redline').recordSecurityFinding(hit.severity, hit.kinds);
  }

  // 1. Process content redlines
  const redlines = [];
  let materialNumericShiftsCount = 0;
  let obligationPolarityFlipsCount = 0;

  for (let i = 0; i < state.rawRedlines.length; i += 1) {
    const raw = state.rawRedlines[i];
    const anchor = sanitizeAnchorTracked(raw.anchor, `tracked ${raw.kind}`);
    const fctx = makeFieldCtx(anchor, `tracked ${raw.kind}`);

    const sAuthor = sanitizeFieldCached(raw.author, fctx, 80);
    const sSecAuthor = raw.secondary_author ? sanitizeFieldCached(raw.secondary_author, fctx, 80) : '';
    const sDate = raw.date ? normalizeSanitizedDate(raw.date, fctx) : '';
    let sBefore = sanitizeFieldCached(raw.before_text, fctx, MAX_FIELD_CP);
    let sAfter = sanitizeFieldCached(raw.after_text, fctx, MAX_FIELD_CP);
    let sCtxBefore = sanitizeFieldCached(raw.context_before, fctx, MAX_CONTEXT_CP, true);
    let sCtxAfter = sanitizeFieldCached(raw.context_after, fctx, MAX_CONTEXT_CP, false);

    let safeBeforeClause = joinClause(raw.context_before, sCtxBefore, raw.before_text, sBefore, raw.context_after, sCtxAfter);
    let safeAfterClause = joinClause(raw.context_before, sCtxBefore, raw.after_text, sAfter, raw.context_after, sCtxAfter);

    // Cross-boundary split-secret / split-injection check across plain <-> tracked-change seams
    let boundarySanitized = false;
    for (const [clauseStr, side] of [
      [safeBeforeClause, 'before'],
      [safeAfterClause, 'after'],
    ]) {
      if (!clauseStr || cleanClauseCache.has(clauseStr)) continue;
      const crossPii = collectPiiSpansForPrepare(clauseStr);
      const crossInj = collectInjectionSpansForPrepare(clauseStr);
      if (crossPii.length > 0 || crossInj.length > 0) {
        const kinds = [];
        let sev = 'high';
        for (const sp of crossInj) {
          kinds.push(`injection:${sp.rule_id}`);
          sev = 'critical';
        }
        for (const sp of crossPii) {
          kinds.push(`pii:${sp.rule_id}`);
          if (sp.severity === 'high') sev = 'critical';
        }
        fctx.recordSecurityFinding(sev, Array.from(new Set(kinds)).sort(compareCodepoints));
        const quietCtx = { injCounter, piiCounter, recordSecurityFinding: null };
        const maskedClause = sanitizeRedlineField(clauseStr, quietCtx, MAX_FIELD_CP).text;
        if (side === 'before') {
          safeBeforeClause = maskedClause;
          if (sBefore) {
            piiCounter.count += 1;
            sBefore = `[REDACTED:SOPHON-REDLINE-006#${piiCounter.count}]`;
          }
        } else {
          safeAfterClause = maskedClause;
          if (sAfter) {
            piiCounter.count += 1;
            sAfter = `[REDACTED:SOPHON-REDLINE-006#${piiCounter.count}]`;
          }
        }
        boundarySanitized = true;
      } else if (cleanClauseCache.size < 1024) {
        cleanClauseCache.add(clauseStr);
      }
    }
    if (boundarySanitized) {
      sCtxBefore = '';
      sCtxAfter = '';
    }

    const localBefore = joinClause(
      tailCodepoints(raw.context_before, 24),
      tailCodepoints(sCtxBefore, 24),
      raw.before_text,
      sBefore,
      sliceCodepoints(raw.context_after, 24),
      sliceCodepoints(sCtxAfter, 24)
    );
    const localAfter = joinClause(
      tailCodepoints(raw.context_before, 24),
      tailCodepoints(sCtxBefore, 24),
      raw.after_text,
      sAfter,
      sliceCodepoints(raw.context_after, 24),
      sliceCodepoints(sCtxAfter, 24)
    );

    const isWorkbookCell = format === 'xlsx' && raw.part && raw.part.toLowerCase().startsWith('xl/revisions/');
    const numericShift = detectCommercialValueShift(sBefore, sAfter, raw.kind, isWorkbookCell, localBefore, localAfter);
    const polarityFlip = detectObligationPolarityFlip(sBefore, sAfter, safeBeforeClause, safeAfterClause);

    const riskFlags = [];
    if (numericShift) {
      materialNumericShiftsCount += 1;
      riskFlags.push('SOPHON-REDLINE-003');
      pushFinding(
        'SOPHON-REDLINE-003',
        'high',
        anchor,
        `Material ${numericShift.category} redline change by ${sAuthor || '(anonymous)'}: ${numericShift.magnitude_note}`,
        {
          change_kind: raw.kind,
          author: sAuthor || '(anonymous)',
          magnitude_note: numericShift.magnitude_note,
        }
      );
    }
    if (polarityFlip) {
      obligationPolarityFlipsCount += 1;
      riskFlags.push('SOPHON-REDLINE-004');
      pushFinding(
        'SOPHON-REDLINE-004',
        'critical',
        anchor,
        `Obligation polarity flip (${polarityFlip.flip_label}, ${polarityFlip.direction}) by ${sAuthor || '(anonymous)'}`,
        {
          change_kind: raw.kind,
          author: sAuthor || '(anonymous)',
          flip_id: polarityFlip.flip_id,
          direction: polarityFlip.direction,
        }
      );
    }

    trackAuthor(sAuthor, 'redlines');
    if (sSecAuthor) trackAuthor(sSecAuthor, 'redlines');

    if (redlines.length < MAX_REDLINE_EVENTS) {
      redlines.push({
        id: `RL-${String(redlines.length + 1).padStart(3, '0')}`,
        kind: raw.kind,
        anchor,
        author: sAuthor || '(anonymous)',
        ...(sSecAuthor ? { secondary_author: sSecAuthor } : {}),
        date: sDate,
        before_text: sBefore,
        after_text: sAfter,
        context_before: sCtxBefore,
        context_after: sCtxAfter,
        nested: Boolean(raw.nested),
        risk_flags: riskFlags,
        ...(numericShift ? { numeric_shift: numericShift } : {}),
        ...(polarityFlip ? { polarity_flip: polarityFlip } : {}),
      });
    }
  }

  // 2. Process formatting changes
  const formattingChanges = [];
  for (let i = 0; i < state.rawFormattingChanges.length; i += 1) {
    const raw = state.rawFormattingChanges[i];
    const anchor = sanitizeAnchorTracked(raw.anchor, `formatting change (${raw.change_element})`);
    const fctx = makeFieldCtx(anchor, `formatting change (${raw.change_element})`);
    const sAuthor = sanitizeFieldCached(raw.author, fctx, 80);
    const sDate = raw.date ? normalizeSanitizedDate(raw.date, fctx) : '';
    trackAuthor(sAuthor, 'formatting_changes');
    if (formattingChanges.length < MAX_REDLINE_EVENTS) {
      formattingChanges.push({
        id: `FC-${String(formattingChanges.length + 1).padStart(3, '0')}`,
        element: raw.change_element,
        anchor,
        author: sAuthor || '(anonymous)',
        date: sDate,
      });
    }
  }

  const totalContentRedlines = state.rawRedlines.length;
  const totalFormattingChanges = state.rawFormattingChanges.length;
  const totalTrackedChanges = totalContentRedlines + totalFormattingChanges;

  if (totalTrackedChanges > 0) {
    pushFinding(
      'SOPHON-REDLINE-001',
      totalContentRedlines > 0 ? 'high' : policy === 'signoff_gate' ? 'high' : 'medium',
      redlines[0]?.anchor || formattingChanges[0]?.anchor || 'document:revisions',
      `${totalTrackedChanges} unaccepted tracked change(s) remain (${totalContentRedlines} content edit(s), ${totalFormattingChanges} formatting edit(s)).`
    );
  }

  // 3. Process review comments & annotations
  const comments = [];
  let unresolvedCommentsCount = 0;
  let resolvedCommentsCount = 0;

  for (let i = 0; i < state.rawComments.length; i += 1) {
    const raw = state.rawComments[i];
    const anchor = sanitizeAnchorTracked(raw.anchor, `review ${raw.kind}`);
    const fctx = makeFieldCtx(anchor, `review ${raw.kind}`);
    const sSourceId = sanitizeRedlineField(raw.id, fctx, 64).text;
    const sParentId = sanitizeRedlineField(raw.parent_id, fctx, 64).text;
    const sAuthor = sanitizeRedlineField(raw.author, fctx, 80).text;
    const sDate = normalizeSanitizedDate(raw.date, fctx);
    const sQuote = sanitizeRedlineField(raw.anchored_quote, fctx, MAX_ANCHOR_QUOTE_CP).text;
    const sText = sanitizeRedlineField(raw.text, fctx, MAX_FIELD_CP).text;

    if (raw.resolved) {
      resolvedCommentsCount += 1;
      trackAuthor(sAuthor, 'resolved_comments');
    } else {
      unresolvedCommentsCount += 1;
      trackAuthor(sAuthor, 'open_comments');
    }

    if ((includeResolvedComments || !raw.resolved) && comments.length < MAX_COMMENTS) {
      comments.push({
        id: `CM-${String(comments.length + 1).padStart(3, '0')}`,
        source_id: sSourceId,
        parent_id: sParentId,
        kind: raw.kind,
        anchor,
        author: sAuthor || '(anonymous)',
        date: sDate,
        resolved: Boolean(raw.resolved),
        anchored_quote: sQuote,
        text: sText,
      });
    }
  }

  if (unresolvedCommentsCount > 0) {
    const firstOpen = comments.find((c) => !c.resolved);
    pushFinding(
      'SOPHON-REDLINE-002',
      policy === 'signoff_gate' ? 'high' : 'medium',
      firstOpen?.anchor || 'document:comments',
      `${unresolvedCommentsCount} unresolved review comment(s) / annotation(s) remain open (${resolvedCommentsCount} resolved).`
    );
  }

  // 4. Revision hygiene & author attribution checks (SOPHON-REDLINE-005)
  const authorsList = Array.from(authorStats.values()).sort((a, b) => compareCodepoints(a.author, b.author));
  const namedAuthors = authorsList.filter((a) => a.author !== '(anonymous)');
  if (namedAuthors.length >= 2 && (totalTrackedChanges > 0 || unresolvedCommentsCount > 0)) {
    pushFinding(
      'SOPHON-REDLINE-005',
      'medium',
      'document:authors',
      `${namedAuthors.length} distinct reviewers left residual redlines or open comments (${namedAuthors.slice(0, 6).map((a) => a.author).join(', ')}).`
    );
  }
  if (anonymousEventsCount > 0 && (totalTrackedChanges > 0 || unresolvedCommentsCount > 0)) {
    pushFinding(
      'SOPHON-REDLINE-005',
      'medium',
      'document:authors',
      `${anonymousEventsCount} tracked change(s) or comment(s) lack author attribution metadata.`
    );
  }
  if (format === 'pdf' && state.pdfIncrementalRevisions >= 1 && state.rawComments.length > 0) {
    pushFinding(
      'SOPHON-REDLINE-005',
      'medium',
      'pdf:revisions',
      `PDF contains ${state.pdfEofMarkerCount} %%EOF markers (${state.pdfIncrementalRevisions} incremental revision update(s) suspected) alongside ${state.rawComments.length} review annotation(s).`
    );
  }
  if (format === 'pdf' && state.pdfUninspectedStreams > 0) {
    pushFinding(
      'SOPHON-REDLINE-005',
      policy === 'signoff_gate' ? 'high' : 'medium',
      'pdf:streams',
      `${state.pdfUninspectedStreams} PDF stream(s) used unsupported/multi-stage filters or exceeded stream inflation limits; verify annotations manually.`
    );
  }

  // 5. Deterministic security pass over changed paragraphs (runs unconditionally so include_previews=false preserves score/findings invariance!)
  const sanitizedPreviewsAll = [];
  for (const p of state.rawPreviews) {
    const pAnchor = defangRedlineAnchor(p.anchor);
    const shouldRecord = !anchorsWithSecurityHit.has(pAnchor);
    const pCtx = shouldRecord
      ? makeFieldCtx(pAnchor, 'changed paragraph context')
      : { injCounter, piiCounter, recordSecurityFinding: null };
    const sAcc = sanitizeRedlineField(p.accept_all, pCtx, MAX_FIELD_CP * 2).text;
    const sRej = sanitizeRedlineField(p.reject_all, pCtx, MAX_FIELD_CP * 2).text;
    sanitizedPreviewsAll.push({ anchor: pAnchor, accept_all: sAcc, reject_all: sRej });
  }

  // Strictly enforce max_preview_tokens including per-entry structural overhead (12 tokens)
  const changedParagraphPreviews = [];
  let previewTokensUsed = 0;
  let previewsTruncated = false;
  if (includePreviews && sanitizedPreviewsAll.length > 0) {
    const ENTRY_OVERHEAD = 12;
    for (const p of sanitizedPreviewsAll) {
      const availForContent = maxPreviewTokens - previewTokensUsed - ENTRY_OVERHEAD;
      if (availForContent < 16) {
        previewsTruncated = true;
        break;
      }
      const half = Math.max(8, Math.floor(availForContent / 2));
      let accOut = truncateByTokenBudget(p.accept_all, half);
      const remForRej = Math.max(8, availForContent - estimateTokens(accOut));
      let rejOut = truncateByTokenBudget(p.reject_all, remForRej);
      if (accOut !== p.accept_all || rejOut !== p.reject_all) previewsTruncated = true;
      let entryTokens = estimateTokens(accOut) + estimateTokens(rejOut) + ENTRY_OVERHEAD;
      if (previewTokensUsed + entryTokens > maxPreviewTokens) {
        const tight = Math.max(4, Math.floor((maxPreviewTokens - previewTokensUsed - ENTRY_OVERHEAD) / 2));
        if (tight < 6) {
          previewsTruncated = true;
          break;
        }
        accOut = truncateByTokenBudget(p.accept_all, tight);
        rejOut = truncateByTokenBudget(p.reject_all, tight);
        entryTokens = estimateTokens(accOut) + estimateTokens(rejOut) + ENTRY_OVERHEAD;
        if (previewTokensUsed + entryTokens > maxPreviewTokens) {
          previewsTruncated = true;
          break;
        }
        previewsTruncated = true;
      }
      previewTokensUsed += entryTokens;
      changedParagraphPreviews.push({
        anchor: p.anchor,
        accept_all: accOut,
        reject_all: rejOut,
      });
    }
  }

  // 6. Compute deterministic Review Hygiene Score (0..100) & Technical Verdict
  let penalty = 0;
  penalty += Math.min(50, obligationPolarityFlipsCount * 25);
  penalty += Math.min(50, sensitiveOrInjectionHits * 25);
  penalty += Math.min(36, materialNumericShiftsCount * 18);
  if (totalContentRedlines > 0) {
    penalty += Math.min(25, 10 + Math.max(0, totalContentRedlines - 1) * 2);
  } else if (totalFormattingChanges > 0) {
    penalty += 5;
  }
  if (unresolvedCommentsCount > 0) {
    penalty += Math.min(20, 8 + Math.max(0, unresolvedCommentsCount - 1) * 2);
  }
  const hygieneCount = findingsByRule['SOPHON-REDLINE-005'] || 0;
  if (hygieneCount > 0) {
    penalty += Math.min(10, hygieneCount * 5);
  }
  const score = Math.max(0, 100 - penalty);

  const hasCritical = findings.some((f) => f.severity === 'critical');
  const hasHigh = findings.some((f) => f.severity === 'high');
  let verdict = 'NO_REVIEW_ARTIFACTS_DETECTED';
  if (hasCritical || hasHigh) {
    verdict = 'REVIEW_BLOCKERS_DETECTED';
  } else if (policy === 'signoff_gate' && (totalTrackedChanges > 0 || unresolvedCommentsCount > 0)) {
    verdict = 'REVIEW_BLOCKERS_DETECTED';
  } else if (totalTrackedChanges > 0 || unresolvedCommentsCount > 0 || hygieneCount > 0) {
    verdict = 'REVIEW_REQUIRED';
  }

  const status =
    verdict === 'NO_REVIEW_ARTIFACTS_DETECTED'
      ? 'clean'
      : verdict === 'REVIEW_REQUIRED'
        ? 'review_required'
        : 'blockers_detected';

  // 7. Build fenced Markdown Redline Digest (Zero-Echo + Zero-Reinjection safe)
  let markdownDigest = '';
  if (includeMarkdownDigest) {
    const lines = [
      `<!-- BEGIN_SOPHON_REDLINE_REPORT sha256="${etag.slice(0, 16)}" format="${format}" policy="${policy}" verdict="${verdict}" score="${score}" -->`,
      `# Document Redline & Review-Comment Audit (${verdict} · ${score}/100)`,
      `- **Format**: \`${format}\` · **Tracked Changes**: ${totalTrackedChanges} (${totalContentRedlines} content, ${totalFormattingChanges} formatting) · **Open Comments**: ${unresolvedCommentsCount} (${resolvedCommentsCount} resolved)`,
      `- **Material Commercial Shifts**: ${materialNumericShiftsCount} · **Obligation Polarity Flips**: ${obligationPolarityFlipsCount} · **PII/Injection Neutralized**: ${sensitiveOrInjectionHits}`,
      `- **Notice**: ${REDLINE_DISCLAIMER}`,
    ];
    if (findings.length > 0) {
      lines.push('', '## Findings');
      for (const f of findings.slice(0, 25)) {
        lines.push(`- [${f.severity.toUpperCase()}] \`${f.rule_id}\` (\`${f.anchor}\`): ${f.message}`);
      }
    }
    if (redlines.length > 0) {
      lines.push('', '## Tracked Redlines');
      for (const rl of redlines.slice(0, 30)) {
        const flags = rl.risk_flags.length ? ` [${rl.risk_flags.join(', ')}]` : '';
        lines.push(
          `- **${rl.id}** (\`${rl.kind}\` · \`${rl.anchor}\` · ${rl.author}${rl.date ? ` · ${rl.date}` : ''})${flags}: ~~${rl.before_text || '(none)'}~~ -> **${rl.after_text || '(deleted)'}**`
        );
      }
    }
    if (comments.length > 0) {
      lines.push('', '## Review Comments & Annotations');
      for (const c of comments.slice(0, 30)) {
        const st = c.resolved ? 'RESOLVED' : 'OPEN';
        const q = c.anchored_quote ? ` on "${c.anchored_quote}"` : '';
        lines.push(`- **${c.id}** [${st}] (\`${c.anchor}\` · ${c.author}${c.date ? ` · ${c.date}` : ''})${q}: ${c.text}`);
      }
    }
    lines.push('<!-- END_SOPHON_REDLINE_REPORT -->');
    markdownDigest = lines.join('\n');
  }

  return {
    engine_version: REDLINE_ENGINE_VERSION,
    valid_document: true,
    format,
    bytes: buffer.length,
    etag_sha256: etag,
    policy,
    verdict,
    status,
    manual_review_required: true,
    review_hygiene_score: score,
    zero_echo_masked: true,
    zero_reinjection_neutralized: true,
    untrusted_data_notice: UNTRUSTED_NOTICE,
    disclaimer: REDLINE_DISCLAIMER,
    inspection_coverage: {
      supported_format: true,
      processing_complete: state.pdfUninspectedStreams === 0 && !state.xmlCapExceeded,
      uninspected_streams: state.pdfUninspectedStreams,
      truncated:
        previewsTruncated ||
        state.rawRedlines.length > MAX_REDLINE_EVENTS ||
        state.rawComments.length > MAX_COMMENTS ||
        findings.length >= MAX_FINDINGS,
    },
    preview_budget: {
      requested_tokens: maxPreviewTokens,
      estimated_tokens: previewTokensUsed,
      truncated: previewsTruncated,
    },
    summary: {
      tracked_changes_count: totalTrackedChanges,
      content_redlines_count: totalContentRedlines,
      formatting_changes_count: totalFormattingChanges,
      comments_total: state.rawComments.length,
      unresolved_comments_count: unresolvedCommentsCount,
      resolved_comments_count: resolvedCommentsCount,
      material_numeric_shifts_count: materialNumericShiftsCount,
      obligation_polarity_flips_count: obligationPolarityFlipsCount,
      sensitive_or_injection_hits_count: sensitiveOrInjectionHits,
      authors_count: authorsList.length,
      anonymous_events_count: anonymousEventsCount,
      eof_marker_count: state.pdfEofMarkerCount,
      pdf_incremental_revisions: state.pdfIncrementalRevisions,
      incremental_update_suspected: state.pdfEofMarkerCount > 1,
      findings_by_rule: findingsByRule,
    },
    authors: authorsList,
    findings,
    redlines,
    formatting_changes: formattingChanges,
    comments,
    changed_paragraph_previews: changedParagraphPreviews,
    markdown_digest: markdownDigest,
  };
}

export { MAX_OOXML_BYTES, MAX_PDF_BYTES, defangRedlineAnchor };
