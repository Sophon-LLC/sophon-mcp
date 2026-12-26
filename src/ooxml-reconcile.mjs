/**
 * Zero-dependency Deterministic Cross-Document OOXML Numeric, Chart & KPI Reconciler (v1.6.0)
 *
 * Reconciles numeric KPIs, currency figures, percentages, basis points, tables, and embedded
 * OOXML charts (<c:chart>) between a source-of-truth document (.xlsx / .docx / .pptx) and a
 * target deliverable (.pptx / .docx / .xlsx) offline with zero external dependencies.
 *
 * Catches:
 *   - SOPHON-RECONCILE-001: Cross-document numeric KPI mismatches beyond tolerance
 *     (e.g. Excel Q4 Revenue = $12.4M vs PowerPoint Board Deck = $12.8M, delta +3.23%)
 *   - SOPHON-RECONCILE-002: Material ungrounded numeric claims in target deliverable
 *     with no matching source-of-truth value
 *   - SOPHON-RECONCILE-003: Target claims mapped to source Excel cells with cached
 *     formula errors (#REF!/#DIV/0!) or missing cached <v> values
 *
 * Enforces fail-closed Zip-Slip / duplicate ZIP rejection on both documents, strict
 * include_hidden=false fencing (hidden/veryHidden sheets, hidden slides, speaker notes,
 * deleted/vanished Word runs, hidden-owner charts), untrusted_document_data isolation,
 * invisible-Unicode sanitization, and strict Unicode-codepoint max_tokens budgeting.
 *
 * MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
 */

import {
  OOXML_ENGINE_VERSION,
  MAX_OOXML_BYTES,
  auditOoxmlBuffer,
  parseZipPackage,
  decodeXmlEntities,
  normalizeZipPath,
} from './ooxml-audit.mjs';
import {
  UNTRUSTED_NOTICE,
  estimateTokens,
  clampMaxTokens,
  truncateTextByTokens,
  sliceCodepoints,
  scanXmlLinear,
  buildPartMap,
  parseRelsMap,
  parseDocx,
  parsePptx,
  buildSecuritySummary,
} from './ooxml-context.mjs';
import {
  parseXlsxForVerify,
  parseWorkbookDefinedNames,
  compareCodepoints,
  getCleanXml,
  sanitizeText,
  sha256Hex,
  isAttrTruthy,
  FORMULA_ERR_RE,
} from './ooxml-verify.mjs';

export const RECONCILE_ENGINE_VERSION = OOXML_ENGINE_VERSION;

export const SARIF_RECONCILE_RULES = [
  {
    id: 'SOPHON-RECONCILE-001',
    name: 'CrossDocumentNumericMismatch',
    shortDescription: {
      text: 'Numeric KPI or metric in target deliverable contradicts source-of-truth document beyond tolerance',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-RECONCILE-002',
    name: 'UngroundedNumericClaim',
    shortDescription: {
      text: 'Material numeric KPI claim in target deliverable has no matching value in source-of-truth document',
    },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-RECONCILE-003',
    name: 'SourceFormulaErrorOrMissingCache',
    shortDescription: {
      text: 'Target numeric claim maps to a source-of-truth Excel cell with a cached error (#REF!/#DIV/0!) or missing cached <v>',
    },
    defaultConfiguration: { level: 'error' },
  },
];

const MAX_SOURCE_FACTS = 2000;
const MAX_TARGET_CLAIMS = 500;
const MAX_CHARTS = 30;
const MAX_CHART_POINTS = 200;
const MAX_TEXT_SCAN_CHARS = 16000;
const DEFAULT_TOLERANCE_PCT = 0.5;

const BUILTIN_PERCENT_IDS = new Set([9, 10]);
const BUILTIN_CURRENCY_IDS = new Set([5, 6, 7, 8, 42, 44]);

const STOPWORDS = new Set([
  'the', 'a', 'an', 'of', 'in', 'on', 'at', 'to', 'for', 'by', 'with', 'and', 'or',
  'is', 'are', 'was', 'were', 'be', 'been', 'being', 'as', 'from', 'that', 'this',
  'these', 'those', 'under', 'per', 'will', 'shall', 'should', 'can', 'may', 'has',
  'have', 'had', 'its', 'our', 'we', 'their', 'they', 'it', 'approximately', 'approx',
  'about', 'roughly', 'nearly', 'over', 'around', 'reached', 'grew', 'held', 'rose',
  'fell', 'increased', 'decreased', 'remained', 'stands', 'stood', 'reported', 'projected',
  'estimated', 'actual', 'vs', 'versus', 'than', 'up', 'down', 'into', 'out', 'all',
  'figures', 'usd', 'eur', 'gbp', 'cny', 'rmb', 'jpy', 'millions', 'million', 'billions',
  'billion', 'thousands', 'thousand', 'percent', 'pct', 'bps', 'mm', 'mn', 'bn', 'k', 'm', 'b',
  '万元', '亿元', '达到', '实现', '约为', '共计',
]);

const KPI_CONTEXT_WORDS = new Set([
  'revenue', 'revenues', 'sales', 'arr', 'mrr', 'margin', 'margins', 'gross', 'net',
  'ebitda', 'ebit', 'profit', 'profits', 'loss', 'income', 'earnings', 'cost', 'costs',
  'cogs', 'opex', 'capex', 'headcount', 'employees', 'staff', 'fte', 'customers',
  'clients', 'users', 'seats', 'accounts', 'subscribers', 'growth', 'cagr', 'churn',
  'retention', 'nrr', 'grr', 'ltv', 'cac', 'payback', 'burn', 'runway', 'cash', 'debt',
  'equity', 'assets', 'liabilities', 'liability', 'cap', 'fee', 'fees', 'price', 'pricing',
  'budget', 'forecast', 'target', 'valuation', 'bookings', 'pipeline', 'backlog', 'arpu',
  'acv', 'tcv', 'aov', 'gmv', 'volume', 'units', 'orders', 'shipments', 'inventory',
  'sla', 'uptime', 'latency', 'throughput', 'score', 'rate', 'rates', 'ratio', 'multiple',
  'yield', 'tax', 'discount', 'commission', 'bonus', 'salary', 'compensation', 'spend',
  'savings', 'roi', 'irr', 'npv', 'wacc', 'eps', 'tam', 'sam', 'som', 'share', 'market',
  'total', 'subtotal', 'balance', 'principal', 'interest', 'dividend', 'fcf', 'operating',
  '营收', '收入', '利润', '毛利', '毛利率', '净利', '净利润', '成本', '费用', '人数', '员工', '客户', '用户', '现金', '负债', '预算', '估值', '增长',
]);

const CJK_KPI_MULTI = ['毛利率', '净利润'];
const PERIOD_TOKEN_RE = /^(?:q[1-4]|h[1-2]|fy(?:20\d{2}|\d{2})|20\d{2}|19\d{2}|cy\d{2,4})$/i;
const NUMERIC_LITERAL_RE = /^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$/;
const MAX_RECONCILE_MAGNITUDE = 4500000000000000;

const SKIP_PREFIX_WORD_RE =
  /(?:^|[\s([{"'])(?:section|sec\.?|slide|table|tbl\.?|figure|fig\.?|page|pg\.?|row|col\.?|column|iso|rfc|part|chapter|article|art\.?|clause|appendix|exhibit|schedule|step|phase|wave|tier|level|version|ver\.?|no\.?|#)\s*$/i;

const CURRENCY_PREFIX_RE = /^(US\$|USD|EUR|GBP|CNY|RMB|JPY|CHF|CAD|AUD|\$|€|£|¥)/i;

function isNumericLiteral(raw) {
  return typeof raw === 'string' && raw.length > 0 && raw.length <= 64 && NUMERIC_LITERAL_RE.test(raw);
}

function isSafeReconcileNumber(n) {
  return typeof n === 'number' && Number.isFinite(n) && Math.abs(n) <= MAX_RECONCILE_MAGNITUDE;
}

function wellFormed(str) {
  const s = String(str === undefined || str === null ? '' : str);
  return typeof s.toWellFormed === 'function' ? s.toWellFormed() : s;
}

function round4(n) {
  if (!Number.isFinite(n)) return 0;
  let r;
  if (Math.abs(n) >= 1e12) {
    r = Math.floor(n + 0.5);
  } else {
    r = Math.floor(n * 10000 + 0.5) / 10000;
  }
  return Object.is(r, -0) ? 0 : r;
}

function clampTolerance(raw) {
  if (raw === undefined || raw === null || raw === '') return DEFAULT_TOLERANCE_PCT;
  if (typeof raw !== 'number' && typeof raw !== 'string') return DEFAULT_TOLERANCE_PCT;
  const n = Number(raw);
  if (!Number.isFinite(n)) return DEFAULT_TOLERANCE_PCT;
  return Math.min(Math.max(n, 0), 25);
}

function normalizeCurrencyCode(sym) {
  const s = String(sym || '').trim().toUpperCase();
  if (!s) return null;
  if (s === '$' || s === 'US$' || s === 'USD') return 'USD';
  if (s === '€' || s === 'EUR') return 'EUR';
  if (s === '£' || s === 'GBP') return 'GBP';
  if (s === '¥' || s === 'CNY' || s === 'RMB' || s === 'JPY') return 'JPY_CNY';
  if (s === 'CHF' || s === 'CAD' || s === 'AUD') return s;
  return s;
}

function normalizePeriodToken(tok) {
  const m4 = /^(?:fy|cy)((?:19|20)[0-9]{2})$/.exec(tok);
  if (m4) return m4[1];
  const m2 = /^(?:fy|cy)([0-9]{2})$/.exec(tok);
  if (m2) return `20${m2[1]}`;
  return tok;
}

function periodBucket(tok) {
  if (/^q[1-4]$/.test(tok)) return 'Q';
  if (/^h[1-2]$/.test(tok)) return 'H';
  if (/^(?:19|20)[0-9]{2}$/.test(tok)) return 'Y';
  return null;
}

function splitCamelAndWords(text) {
  return String(text || '')
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/([A-Za-z0-9])([\u4e00-\u9fff])/g, '$1 $2')
    .replace(/([\u4e00-\u9fff])([A-Za-z0-9])/g, '$1 $2')
    .replace(/[_\-/]+/g, ' ');
}

function tokenizeLabel(text) {
  const clean = splitCamelAndWords(String(text || '')).toLowerCase();
  const out = [];
  const seen = new Set();
  const addTok = (tok) => {
    if (!tok || out.length >= 24) return;
    if (STOPWORDS.has(tok)) return;
    if (!seen.has(tok)) {
      seen.add(tok);
      out.push(tok);
    }
  };
  const re = /[\u4e00-\u9fff]+|(?:(?![\u4e00-\u9fff])[\p{L}\p{N}])+/gu;
  let m;
  while ((m = re.exec(clean)) !== null) {
    if (out.length >= 24) break;
    const rawTok = m[0];
    if (/^[\u4e00-\u9fff]+$/.test(rawTok)) {
      if (rawTok.length === 1) {
        addTok(rawTok);
      } else {
        for (const kw of CJK_KPI_MULTI) {
          if (rawTok.includes(kw)) addTok(kw);
        }
        for (let i = 0; i <= rawTok.length - 2 && out.length < 24; i += 1) {
          addTok(rawTok.slice(i, i + 2));
        }
      }
      continue;
    }
    const tok = normalizePeriodToken(rawTok);
    if (tok.length < 2) continue;
    if (/^[0-9]+(?:k|m|mm|mn|b|bn|t|x|bps|pp)?$/.test(tok) && !PERIOD_TOKEN_RE.test(tok)) continue;
    addTok(tok);
  }
  return out;
}

function combineLabelTokens(primaryText, ambientText, periodsOnlyAmbient = false) {
  const primary = tokenizeLabel(primaryText);
  if (!ambientText) return primary;
  const ambient = tokenizeLabel(ambientText);
  const primaryBuckets = new Set();
  for (const t of primary) {
    const b = periodBucket(t);
    if (b) primaryBuckets.add(b);
  }
  const out = [...primary];
  const seen = new Set(primary);
  for (const tok of ambient) {
    if (out.length >= 24) break;
    const b = periodBucket(tok);
    if (periodsOnlyAmbient && !b) continue;
    if (b && primaryBuckets.has(b)) continue;
    if (!seen.has(tok)) {
      seen.add(tok);
      out.push(tok);
    }
  }
  return out;
}

function detectHeaderScale(text) {
  const s = String(text || '');
  let scale = 1;
  let unitHint = null;
  let currencyHint = null;

  if (/\$|US\$|\bUSD\b/i.test(s)) currencyHint = 'USD';
  else if (/€|\bEUR\b/i.test(s)) currencyHint = 'EUR';
  else if (/£|\bGBP\b/i.test(s)) currencyHint = 'GBP';
  else if (/¥|\bCNY\b|\bRMB\b|\bJPY\b|元/i.test(s)) currencyHint = 'JPY_CNY';

  if (/(?:\(\s*[^()]{0,20}\b(?:billions?|bn)\b|\(\s*(?:\$|USD|EUR|GBP|US\$)\s*B\s*\)|\(亿元\))/i.test(s)) {
    scale = 1e9;
  } else if (/(?:\(\s*[^()]{0,20}\b(?:millions?|mm|mn)\b|\(\s*(?:\$|USD|EUR|GBP|US\$)\s*M{1,2}\s*\)|in\s+\$?\s*millions?\b)/i.test(s)) {
    scale = 1e6;
  } else if (/(?:\(\s*[^()]{0,20}\b(?:thousands?|000s?)\b|\(\s*(?:\$|USD|EUR|GBP|US\$)\s*K\s*\)|in\s+\$?\s*(?:thousands?|000s?)\b)/i.test(s)) {
    scale = 1e3;
  } else if (/\(万元\)|\(万\)/.test(s)) {
    scale = 1e4;
  }

  if (/(?:\(\s*%\s*\)|\(\s*percent\s*\)|%\s*of\b|\bmargin\s*\(\s*%\s*\)|\bgrowth\s*\(\s*%\s*\))/i.test(s)) {
    unitHint = 'percent';
  } else if (/\(\s*bps\s*\)/i.test(s)) {
    unitHint = 'bps';
  } else if (currencyHint) {
    unitHint = 'currency';
  }

  return { scale, unitHint, currencyHint };
}

function classifyFormatCode(codeRaw) {
  const code = String(codeRaw || '');
  let isPercent = false;
  let currency = null;
  // Check bracket currency tags like [$€-407] or [$$-409]
  const brRe = /\[\$([^\]-]{1,4})/g;
  let bm;
  while ((bm = brRe.exec(code)) !== null) {
    const c = normalizeCurrencyCode(bm[1]);
    if (c) {
      currency = c;
      break;
    }
  }
  // Extract first (positive) format section while keeping quoted/escaped literals for currency detection,
  // and simultaneously strip quotes/escapes/brackets for scaling % detection.
  let stripped = '';
  let literalPos = '';
  let inQ = false;
  let inBr = false;
  for (let i = 0; i < code.length; i += 1) {
    const ch = code[i];
    if (ch === ';' && !inQ && !inBr) break;
    if (ch === '\\' && !inQ && !inBr) {
      if (i + 1 < code.length) literalPos += code[i + 1];
      i += 1;
      continue;
    }
    if (ch === '"' && !inBr) {
      inQ = !inQ;
      continue;
    }
    if (inQ) {
      literalPos += ch;
      continue;
    }
    if (ch === '[') {
      inBr = true;
      continue;
    }
    if (ch === ']') {
      inBr = false;
      continue;
    }
    if (!inBr) {
      stripped += ch;
      literalPos += ch;
    }
  }
  if (stripped.includes('%')) isPercent = true;
  if (!currency) {
    if (literalPos.includes('$') || /\bUSD\b/i.test(literalPos)) currency = 'USD';
    else if (literalPos.includes('€') || /\bEUR\b/i.test(literalPos)) currency = 'EUR';
    else if (literalPos.includes('£') || /\bGBP\b/i.test(literalPos)) currency = 'GBP';
    else if (literalPos.includes('¥') || /\b(?:CNY|RMB|JPY)\b/i.test(literalPos)) currency = 'JPY_CNY';
  }
  return { isPercent, isCurrency: Boolean(currency), currency };
}

export function parseXlsxStyleHints(partMap) {
  const stylesXml = getCleanXml(partMap, 'xl/styles.xml');
  const hints = [];
  if (!stylesXml) return hints;

  const customFmts = new Map();
  let inCellXfs = false;

  scanXmlLinear(stylesXml, {
    onOpen(local, attrs, selfClosing) {
      if (local === 'numFmt') {
        const idRaw = String(attrs.numFmtId || '').trim();
        const code = String(attrs.formatCode || '');
        if (/^[0-9]+$/.test(idRaw)) {
          customFmts.set(Number(idRaw), code);
        }
      } else if (local === 'cellXfs' && !selfClosing) {
        inCellXfs = true;
      } else if (inCellXfs && local === 'xf') {
        const idRaw = String(attrs.numFmtId || '0').trim();
        const fmtId = /^[0-9]+$/.test(idRaw) ? Number(idRaw) : 0;
        let info = { isPercent: false, isCurrency: false, currency: null };
        if (BUILTIN_PERCENT_IDS.has(fmtId)) {
          info = { isPercent: true, isCurrency: false, currency: null };
        } else if (BUILTIN_CURRENCY_IDS.has(fmtId)) {
          info = { isPercent: false, isCurrency: true, currency: null };
        } else if (customFmts.has(fmtId)) {
          info = classifyFormatCode(customFmts.get(fmtId));
        }
        hints.push(info);
      }
    },
    onClose(local) {
      if (local === 'cellXfs') inCellXfs = false;
    },
  });
  return hints;
}

function resolveSuffixScale(rawSuffix, hasCurrency) {
  if (!rawSuffix) return { scale: 1, unitOverride: null, consumed: false };
  const exact = rawSuffix;
  const low = exact.toLowerCase();
  if (exact === '%') return { scale: 1, unitOverride: 'percent', consumed: true };
  if (low === 'bps') return { scale: 0.01, unitOverride: 'percent', consumed: true };
  if (low === 'pp') return { scale: 1, unitOverride: 'percent', consumed: true };
  if (exact === '万') return { scale: 1e4, unitOverride: null, consumed: true };
  if (exact === '亿') return { scale: 1e8, unitOverride: null, consumed: true };
  if (low === 'thousand') return { scale: 1e3, unitOverride: null, consumed: true };
  if (low === 'million' || low === 'mn' || exact === 'MM' || exact === 'M') {
    return { scale: 1e6, unitOverride: null, consumed: true };
  }
  if (low === 'billion' || low === 'bn' || exact === 'B') {
    return { scale: 1e9, unitOverride: null, consumed: true };
  }
  if (low === 'trillion' || exact === 'T') {
    return { scale: 1e12, unitOverride: null, consumed: true };
  }
  if (exact === 'K') return { scale: 1e3, unitOverride: null, consumed: true };
  // Lowercase single-letter k/m/b/t only accepted as financial scale when preceded by explicit currency
  if (hasCurrency) {
    if (exact === 'k') return { scale: 1e3, unitOverride: null, consumed: true };
    if (exact === 'm') return { scale: 1e6, unitOverride: null, consumed: true };
    if (exact === 'b') return { scale: 1e9, unitOverride: null, consumed: true };
    if (exact === 't') return { scale: 1e12, unitOverride: null, consumed: true };
  }
  return { scale: 1, unitOverride: null, consumed: false };
}

function extractClauseContext(text, startIdx, endIdx) {
  let left = Math.max(0, startIdx - 96);
  const leftSlice = text.slice(left, startIdx);
  const sepLeft = Math.max(
    leftSlice.lastIndexOf(';'),
    leftSlice.lastIndexOf('\n'),
    leftSlice.lastIndexOf('. '),
    leftSlice.lastIndexOf('! '),
    leftSlice.lastIndexOf('? '),
    leftSlice.lastIndexOf(' | '),
    leftSlice.lastIndexOf('。'),
    leftSlice.lastIndexOf('；'),
    leftSlice.lastIndexOf('！'),
    leftSlice.lastIndexOf('？')
  );
  if (sepLeft !== -1) left = left + sepLeft + 1;
  // Also split on contrasting conjunctions ("while ", "whereas ", "and ") if far before match
  const beforeStr = text.slice(left, startIdx);
  const conjRe = /,\s+(?:while|whereas|and|but)\s+/gi;
  let cm;
  let lastConjEnd = -1;
  while ((cm = conjRe.exec(beforeStr)) !== null) {
    lastConjEnd = cm.index + cm[0].length;
  }
  if (lastConjEnd !== -1) left += lastConjEnd;

  let right = Math.min(text.length, endIdx + 48);
  const rightSlice = text.slice(endIdx, right);
  const sepRightCandidates = [
    rightSlice.indexOf(';'),
    rightSlice.indexOf('\n'),
    rightSlice.indexOf('. '),
    rightSlice.indexOf(','),
    rightSlice.indexOf(' | '),
    rightSlice.indexOf('。'),
    rightSlice.indexOf('；'),
    rightSlice.indexOf('！'),
    rightSlice.indexOf('？'),
    rightSlice.indexOf('，'),
  ].filter((x) => x !== -1);
  if (sepRightCandidates.length > 0) {
    right = endIdx + Math.min(...sepRightCandidates);
  }
  return text.slice(left, right).replace(/\s+/g, ' ').trim();
}

const NUM_SCAN_RE =
  /([+-])?(?:(US\$|USD|EUR|GBP|CNY|RMB|JPY|CHF|CAD|AUD|\$|€|£|¥)\s*([+-])?)?([0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)(?:\.([0-9]+))?(?:\s*(%|万|亿|(?:bps|pp|thousand|million|billion|trillion|MM|bn|mn|K|k|M|m|B|b|T|t)(?![A-Za-z0-9_])))?/g;

export function extractNumericClaimsFromText(text, options = {}) {
  const { inTable = false, headerScale = 1, headerUnit = null, headerCurrency = null } = options;
  const src = String(text || '').slice(0, MAX_TEXT_SCAN_CHARS);
  if (!src.trim()) return [];

  // Detect standalone accounting negative cell: "(1,250)" or "($12.4M)" with no surrounding prose
  const trimmedAll = src.trim();
  const hasOuterParens =
    inTable &&
    trimmedAll.startsWith('(') &&
    trimmedAll.endsWith(')') &&
    trimmedAll.indexOf('(', 1) === -1 &&
    trimmedAll.indexOf(')') === trimmedAll.length - 1;

  const scanStr = hasOuterParens ? trimmedAll.slice(1, -1).trim() : src;
  const claims = [];
  NUM_SCAN_RE.lastIndex = 0;
  let m;

  while ((m = NUM_SCAN_RE.exec(scanStr)) !== null) {
    const matchStart = m.index;
    const signBefore = m[1] || '';
    const currSym = m[2] || '';
    const signAfter = m[3] || '';
    if (signBefore && signAfter) continue; // reject double sign like +$-4
    const signStr = signBefore || signAfter;
    const intPart = m[4] || '';
    const fracPart = m[5] || '';
    const rawSuffix = m[6] || '';

    // Check optional trailing currency code ("12.4M USD" or "12.4m USD") before resolving lowercase scale suffix
    const fullMatchEnd = matchStart + m[0].length;
    let trailingCurrSym = '';
    if (!currSym) {
      const trailMatch = /^\s+(USD|EUR|GBP|CNY|RMB|JPY|CHF|CAD|AUD)(?![A-Za-z0-9_])/i.exec(
        scanStr.slice(fullMatchEnd, fullMatchEnd + 8)
      );
      if (trailMatch) {
        trailingCurrSym = trailMatch[1];
      }
    }
    const effectiveCurrSym = currSym || trailingCurrSym;
    const hasCurrency = Boolean(effectiveCurrSym);
    const sufInfo = resolveSuffixScale(rawSuffix, hasCurrency);
    let matchEnd = fullMatchEnd;
    if (trailingCurrSym) {
      const trailMatch = /^\s+(USD|EUR|GBP|CNY|RMB|JPY|CHF|CAD|AUD)(?![A-Za-z0-9_])/i.exec(
        scanStr.slice(fullMatchEnd, fullMatchEnd + 8)
      );
      if (trailMatch) matchEnd = fullMatchEnd + trailMatch[0].length;
    } else if (rawSuffix && !sufInfo.consumed) {
      const sufIdx = m[0].lastIndexOf(rawSuffix);
      matchEnd = matchStart + sufIdx;
      while (matchEnd > matchStart && /\s/.test(scanStr[matchEnd - 1])) matchEnd -= 1;
    }

    // Check left boundary: do not match digits embedded inside alphanumeric identifiers (Q4, FY2026, B2, v1.8)
    const leftCh = matchStart > 0 ? scanStr[matchStart - 1] : '';
    if (leftCh && /[A-Za-z0-9_]/.test(leftCh)) continue;
    if (leftCh === '.' && matchStart >= 2 && /[0-9]/.test(scanStr[matchStart - 2])) continue;
    if (signStr && leftCh === '-' && !hasCurrency) continue;

    // Check right boundary
    const rightCh = matchEnd < scanStr.length ? scanStr[matchEnd] : '';
    if (rightCh && /[A-Za-z0-9_]/.test(rightCh) && !sufInfo.consumed && !trailingCurrSym) {
      if (!hasCurrency) continue;
    }
    if (rightCh === '.' && matchEnd + 1 < scanStr.length && /[0-9]/.test(scanStr[matchEnd + 1])) {
      continue;
    }
    if ((rightCh === '-' || rightCh === '/') && matchEnd + 1 < scanStr.length && /[0-9]/.test(scanStr[matchEnd + 1])) {
      if (!hasCurrency && !sufInfo.consumed) continue;
    }
    if ((leftCh === '-' || leftCh === '/') && matchStart >= 2 && /[0-9]/.test(scanStr[matchStart - 2])) {
      if (!hasCurrency && !sufInfo.consumed) continue;
    }

    const rawNumStr = intPart.replace(/,/g, '') + (fracPart ? `.${fracPart}` : '');
    let numVal = Number(rawNumStr);
    if (!isSafeReconcileNumber(numVal)) continue;
    const isAccountingNeg = hasOuterParens && matchStart === 0 && matchEnd === scanStr.length && signStr !== '+';
    if (signStr === '-' || isAccountingNeg) numVal = -numVal;

    // Determine unit, currency, and normalized value
    let unit = 'number';
    let currency = normalizeCurrencyCode(effectiveCurrSym);
    let scale = sufInfo.scale;

    if (sufInfo.unitOverride === 'percent') {
      unit = 'percent';
    } else if (hasCurrency) {
      unit = 'currency';
    } else if (inTable && headerUnit === 'percent') {
      unit = 'percent';
    } else if (inTable && headerUnit === 'bps') {
      unit = 'percent';
      scale = 0.01;
    } else if (inTable && headerUnit === 'currency') {
      unit = 'currency';
      currency = headerCurrency;
    }

    const hasComma = intPart.includes(',');
    const hasDecimal = Boolean(fracPart);
    const hasScaleSuffix = sufInfo.consumed && sufInfo.unitOverride !== 'percent';
    const isStandaloneYear =
      unit === 'number' && !hasComma && !hasDecimal && !hasScaleSuffix && numVal >= 1900 && numVal <= 2100;

    if (isStandaloneYear) continue;

    // Skip section / slide / ISO / clause / version references in prose
    const beforeSlice = scanStr.slice(Math.max(0, matchStart - 32), matchStart);
    if (!inTable && !hasCurrency && sufInfo.unitOverride !== 'percent' && SKIP_PREFIX_WORD_RE.test(beforeSlice)) {
      continue;
    }

    const clauseCtx = inTable ? trimmedAll : extractClauseContext(scanStr, matchStart, matchEnd);
    const clauseTokens = tokenizeLabel(clauseCtx);

    if (!inTable) {
      // Prose noise filter: keep explicit currency/percent/scale/comma/decimal OR bare integer >= 10 with KPI word
      const hasExplicitForm = hasCurrency || unit === 'percent' || hasScaleSuffix || hasComma || hasDecimal;
      if (!hasExplicitForm) {
        if (Math.abs(numVal) < 10) continue;
        const hasKpiWord = clauseTokens.some((t) => KPI_CONTEXT_WORDS.has(t));
        if (!hasKpiWord) continue;
      }
      // Reject bare decimals without currency/percent/scale when preceded by "v" or inside no-KPI boilerplate
      if (!hasCurrency && unit === 'number' && !hasScaleSuffix && !hasComma && hasDecimal) {
        if (Math.abs(numVal) < 1 && clauseTokens.length === 0) continue;
      }
    }

    let normalizedValue = numVal * scale;
    if (!isSafeReconcileNumber(normalizedValue)) continue;
    const altValues = [];
    if (inTable && !hasScaleSuffix && unit !== 'percent' && headerScale > 1) {
      const scaledHeader = numVal * headerScale;
      if (isSafeReconcileNumber(scaledHeader)) {
        altValues.push(round4(normalizedValue));
        normalizedValue = scaledHeader;
      }
    }

    const rawToken = (isAccountingNeg ? `(${scanStr.slice(matchStart, matchEnd)})` : scanStr.slice(matchStart, matchEnd)).trim();
    claims.push({
      raw: sliceCodepoints(rawToken, 48),
      value: round4(normalizedValue),
      altValues,
      unit,
      currency,
      clauseContext: sliceCodepoints(clauseCtx, 140),
      clauseTokens,
    });

    if (claims.length >= 40) break;
  }

  return claims;
}

function parseChartXml(chartXml, stripInvisible) {
  if (!chartXml) return { title: '', series: [] };
  let titleChunks = [];
  let inTitle = false;
  let inTitleT = false;

  const seriesList = [];
  let curSer = null;
  let section = ''; // 'tx' | 'cat' | 'val'
  let inPt = false;
  let ptIdx = 0;
  let inV = false;
  let vChunks = [];
  let inF = false;
  let fChunks = [];
  let inFormatCode = false;
  let fmtChunks = [];

  scanXmlLinear(chartXml, {
    onOpen(local, attrs, selfClosing) {
      if (local === 'title' && !curSer && !selfClosing) {
        inTitle = true;
      } else if (inTitle && local === 't' && !selfClosing) {
        inTitleT = true;
      } else if (local === 'ser' && !selfClosing) {
        curSer = {
          name: '',
          categories: new Map(),
          values: [],
          formatCode: '',
          formula: '',
        };
      } else if (curSer) {
        if (local === 'tx' && !selfClosing) section = 'tx';
        else if ((local === 'cat' || local === 'xVal') && !selfClosing) section = 'cat';
        else if ((local === 'val' || local === 'yVal') && !selfClosing) section = 'val';
        else if (local === 'pt' && (section === 'cat' || section === 'val') && !selfClosing) {
          inPt = true;
          const idxRaw = String(attrs.idx || '').trim();
          ptIdx = /^[0-9]+$/.test(idxRaw) ? Number(idxRaw) : curSer.values.length;
        } else if (local === 'v' && !selfClosing) {
          inV = true;
          vChunks = [];
        } else if (local === 'f' && section === 'val' && !selfClosing) {
          inF = true;
          fChunks = [];
        } else if (local === 'formatCode' && section === 'val' && !selfClosing) {
          inFormatCode = true;
          fmtChunks = [];
        }
      }
    },
    onText(raw) {
      if (inTitle && inTitleT) {
        titleChunks.push(decodeXmlEntities(raw));
      } else if (curSer) {
        if (inV) vChunks.push(decodeXmlEntities(raw));
        else if (inF) fChunks.push(decodeXmlEntities(raw));
        else if (inFormatCode) fmtChunks.push(decodeXmlEntities(raw));
      }
    },
    onClose(local) {
      if (local === 't' && inTitle) inTitleT = false;
      else if (local === 'title' && inTitle) inTitle = false;
      else if (local === 'v' && inV) {
        inV = false;
        const valStr = sanitizeText(vChunks.join('').trim(), stripInvisible);
        if (curSer) {
          if (section === 'tx' && valStr && !curSer.name) {
            curSer.name = sliceCodepoints(valStr, 80);
          } else if (section === 'cat' && inPt && valStr) {
            curSer.categories.set(ptIdx, sliceCodepoints(valStr, 80));
          } else if (section === 'val' && inPt && curSer.values.length < MAX_CHART_POINTS) {
            curSer.values.push({ idx: ptIdx, raw: valStr });
          }
        }
      } else if (local === 'f' && inF) {
        inF = false;
        if (curSer && !curSer.formula) {
          curSer.formula = sanitizeText(fChunks.join('').trim(), stripInvisible);
        }
      } else if (local === 'formatCode' && inFormatCode) {
        inFormatCode = false;
        if (curSer && !curSer.formatCode) {
          curSer.formatCode = sanitizeText(fmtChunks.join('').trim(), stripInvisible);
        }
      } else if (local === 'pt') {
        inPt = false;
      } else if (local === 'tx' || local === 'cat' || local === 'xVal' || local === 'val' || local === 'yVal') {
        section = '';
      } else if (local === 'ser' && curSer) {
        seriesList.push(curSer);
        curSer = null;
        section = '';
      }
    },
  });

  const title = sliceCodepoints(
    sanitizeText(titleChunks.join(' ').replace(/\s+/g, ' ').trim(), stripInvisible),
    120
  );
  return { title, series: seriesList };
}

function relsPathForPart(partPath) {
  const norm = normalizeZipPath(partPath);
  const slash = norm.lastIndexOf('/');
  if (slash === -1) return `_rels/${norm}.rels`;
  return `${norm.slice(0, slash)}/_rels/${norm.slice(slash + 1)}.rels`;
}

export function extractVisibleCharts(partMap, format, owners, { stripInvisible, includeHidden }) {
  const chartTargets = [];
  const seenChartPaths = new Set();

  if (format === 'pptx') {
    for (const slide of owners) {
      if (!includeHidden && slide.hidden) continue;
      const rels = parseRelsMap(partMap, relsPathForPart(slide.part_path || ''));
      for (const [, rel] of rels.entries()) {
        if (!/\/chart$/i.test(rel.type || '')) continue;
        const cPath = normalizeZipPath(rel.target || '').toLowerCase();
        if (!cPath || seenChartPaths.has(cPath)) continue;
        seenChartPaths.add(cPath);
        chartTargets.push({ ownerAnchor: slide.anchor, ownerTitle: slide.title || '', chartPath: cPath });
        if (chartTargets.length >= MAX_CHARTS) break;
      }
      if (chartTargets.length >= MAX_CHARTS) break;
    }
  } else if (format === 'xlsx') {
    for (const sheet of owners) {
      if (!includeHidden && sheet.state !== 'visible') continue;
      const wsRels = parseRelsMap(partMap, relsPathForPart(sheet.partPath || ''));
      for (const [, rel] of wsRels.entries()) {
        if (!/\/drawing$/i.test(rel.type || '')) continue;
        const drawRels = parseRelsMap(partMap, relsPathForPart(rel.target || ''));
        for (const [, drel] of drawRels.entries()) {
          if (!/\/chart$/i.test(drel.type || '')) continue;
          const cPath = normalizeZipPath(drel.target || '').toLowerCase();
          if (!cPath || seenChartPaths.has(cPath)) continue;
          seenChartPaths.add(cPath);
          chartTargets.push({ ownerAnchor: `sheet:${sheet.name}`, ownerTitle: sheet.name, chartPath: cPath });
          if (chartTargets.length >= MAX_CHARTS) break;
        }
        if (chartTargets.length >= MAX_CHARTS) break;
      }
      if (chartTargets.length >= MAX_CHARTS) break;
    }
  } else if (format === 'docx') {
    const docXml = getCleanXml(partMap, 'word/document.xml');
    const docRels = parseRelsMap(partMap, 'word/_rels/document.xml.rels');
    const visibleChartRids = [];
    if (docXml) {
      let delDepth = 0;
      let inRun = false;
      let inRPr = false;
      let runHidden = false;
      scanXmlLinear(docXml, {
        onOpen(local, attrs, selfClosing) {
          if ((local === 'del' || local === 'moveFrom') && !selfClosing) delDepth += 1;
          else if (local === 'r') {
            inRun = !selfClosing;
            runHidden = false;
          } else if (inRun && local === 'rPr' && !selfClosing) inRPr = true;
          else if (inRPr && (local === 'vanish' || local === 'webHidden')) {
            const val = attrs['w:val'] !== undefined ? attrs['w:val'] : attrs.val;
            if (isAttrTruthy(val)) runHidden = true;
          } else if (local === 'chart') {
            if (includeHidden || (delDepth === 0 && !runHidden)) {
              const rid = attrs['r:id'] || attrs.id || '';
              if (rid) visibleChartRids.push(rid);
            }
          }
        },
        onClose(local) {
          if (local === 'rPr') inRPr = false;
          else if (local === 'r') {
            inRun = false;
            runHidden = false;
          } else if ((local === 'del' || local === 'moveFrom') && delDepth > 0) delDepth -= 1;
        },
      });
    }
    let idx = 0;
    for (const rid of visibleChartRids) {
      const rel = docRels.get(rid);
      if (!rel || !/\/chart$/i.test(rel.type || '')) continue;
      const cPath = normalizeZipPath(rel.target || '').toLowerCase();
      if (!cPath || seenChartPaths.has(cPath)) continue;
      seenChartPaths.add(cPath);
      chartTargets.push({ ownerAnchor: `chart:${idx}`, ownerTitle: '', chartPath: cPath });
      idx += 1;
      if (chartTargets.length >= MAX_CHARTS) break;
    }
  }

  const parsedCharts = [];
  for (let ci = 0; ci < chartTargets.length; ci += 1) {
    const ct = chartTargets[ci];
    const xml = getCleanXml(partMap, ct.chartPath);
    if (!xml) continue;
    const parsed = parseChartXml(xml, stripInvisible);
    parsedCharts.push({
      chartIndex: ci,
      ownerAnchor: ct.ownerAnchor,
      ownerTitle: ct.ownerTitle,
      partPath: ct.chartPath,
      title: parsed.title,
      series: parsed.series,
    });
  }
  return parsedCharts;
}

function chartPointsToFacts(charts, maxItems) {
  const items = [];
  for (const ch of charts) {
    const chartHeaderScale = detectHeaderScale(`${ch.title} ${ch.ownerTitle}`);
    for (let si = 0; si < ch.series.length; si += 1) {
      const ser = ch.series[si];
      const fmtInfo = ser.formatCode ? classifyFormatCode(ser.formatCode) : { isPercent: false, isCurrency: false, currency: null };
      const serScale = detectHeaderScale(ser.name || '');
      const scale = serScale.scale > 1 ? serScale.scale : chartHeaderScale.scale;
      const isPercent = fmtInfo.isPercent || serScale.unitHint === 'percent' || chartHeaderScale.unitHint === 'percent';
      const currency = fmtInfo.currency || serScale.currencyHint || chartHeaderScale.currencyHint || null;

      for (const pt of ser.values) {
        if (items.length >= maxItems) return items;
        if (!isNumericLiteral(pt.raw)) continue;
        const rawNum = Number(pt.raw);
        if (!isSafeReconcileNumber(rawNum)) continue;
        const catLabel = ser.categories.get(pt.idx) || `#${pt.idx + 1}`;
        const labelParts = [ch.title, ser.name, catLabel, ch.ownerTitle].filter(Boolean);
        const label = sliceCodepoints(labelParts.join(' · '), 140);
        const tokens = combineLabelTokens([ser.name, catLabel, ch.title].filter(Boolean).join(' '), ch.ownerTitle);

        let unit = 'number';
        let value = rawNum;
        const altValues = [];
        if (isPercent) {
          unit = 'percent';
          if (fmtInfo.isPercent) {
            value = rawNum * 100;
          } else {
            value = Math.abs(rawNum) <= 1 && rawNum !== 0 ? rawNum * 100 : rawNum;
            if (Math.abs(rawNum) <= 1 && rawNum !== 0) altValues.push(round4(rawNum));
          }
        } else if (fmtInfo.isCurrency || currency) {
          unit = 'currency';
          if (scale > 1) {
            altValues.push(round4(rawNum));
            value = rawNum * scale;
          }
        } else if (scale > 1) {
          altValues.push(round4(rawNum));
          value = rawNum * scale;
        }

        if (!isSafeReconcileNumber(value)) continue;
        const anchor = `${ch.ownerAnchor}#chart:${ch.chartIndex}[${sliceCodepoints(ser.name || `ser${si + 1}`, 32)}/${sliceCodepoints(catLabel, 32)}]`;
        items.push({
          anchor,
          kind: 'chart_point',
          raw: pt.raw,
          value: round4(value),
          altValues,
          unit,
          currency,
          formula: ser.formula || null,
          sourceStatus: 'ok',
          label,
          tokens,
        });
      }
    }
  }
  return items;
}

function extractXlsxFacts(partMap, { stripInvisible, includeHidden }, maxItems) {
  const wb = parseXlsxForVerify(partMap, stripInvisible, includeHidden);
  const styleHints = parseXlsxStyleHints(partMap);
  const { definedNames } = parseWorkbookDefinedNames(partMap, wb.sheets, stripInvisible, includeHidden);

  // Map canonical cell "Sheet!A1" -> list of defined name labels
  const cellDefinedNames = new Map();
  for (const dn of definedNames) {
    if (dn.hidden_fenced || dn.is_builtin) continue;
    for (const r of dn.resolved_refs || []) {
      if (r.r1 === r.r2 && r.c1 === r.c2) {
        const key = r.label.toLowerCase();
        if (!cellDefinedNames.has(key)) cellDefinedNames.set(key, []);
        cellDefinedNames.get(key).push(dn.name);
      }
    }
  }

  const eligibleSheets = wb.sheets.filter((s) => includeHidden || s.state === 'visible');
  const hiddenSkipped = wb.sheets.length - eligibleSheets.length;
  const facts = [];

  for (const sheet of eligibleSheets) {
    // Index text cells by (row, col) for header & row-label resolution
    const textByRowCol = new Map();
    const bannerTexts = [sheet.name];
    for (const c of sheet.cells) {
      const isTextCell = !c.hasF && !c.isNumeric && c.value && !FORMULA_ERR_RE.test(c.value);
      if (isTextCell) {
        textByRowCol.set(`${c.row},${c.col}`, c.value);
        if (c.row <= 2 && bannerTexts.length < 12) bannerTexts.push(c.value);
      }
    }
    const sheetScale = detectHeaderScale(bannerTexts.join(' '));

    for (const c of sheet.cells) {
      if (facts.length >= maxItems) break;
      const isErr = c.type === 'e' || FORMULA_ERR_RE.test(c.value);
      const isMissingCache = c.hasF && !c.hasCachedValue;
      const isFormulaNumeric = c.hasF && c.hasCachedValue && isNumericLiteral(String(c.value || '').trim());
      if (!c.isNumeric && !isFormulaNumeric && !isErr && !isMissingCache) continue;

      // Gather column headers (rows 1..min(row-1, 3)) and row labels (cols 1..min(col-1, 2))
      const colHeaders = [];
      for (let rr = 1; rr <= Math.min(c.row - 1, 3); rr += 1) {
        const t = textByRowCol.get(`${rr},${c.col}`);
        if (t) colHeaders.push(t);
      }
      const rowLabels = [];
      for (let cc = 1; cc <= Math.min(c.col - 1, 2); cc += 1) {
        const t = textByRowCol.get(`${c.row},${cc}`);
        if (t) rowLabels.push(t);
      }
      const nodeId = `${sheet.name}!${c.ref}`;
      const dnNames = cellDefinedNames.get(nodeId.toLowerCase()) || [];
      const labelParts = [...rowLabels, ...colHeaders, ...dnNames];
      const hasExplicitLabels = labelParts.length > 0;
      if (!hasExplicitLabels) labelParts.push(sheet.name);
      const label = sliceCodepoints(labelParts.join(' · '), 140);
      const tokens = hasExplicitLabels
        ? combineLabelTokens(labelParts.join(' '), sheet.name, true)
        : tokenizeLabel(sheet.name);

      const style = c.styleIdx >= 0 && c.styleIdx < styleHints.length
        ? styleHints[c.styleIdx]
        : { isPercent: false, isCurrency: false, currency: null };
      const localScale = detectHeaderScale(`${rowLabels.join(' ')} ${colHeaders.join(' ')}`);
      const scale = localScale.scale > 1 ? localScale.scale : sheetScale.scale;
      const currency = style.currency || localScale.currencyHint || sheetScale.currencyHint || null;
      const isPercent = style.isPercent || localScale.unitHint === 'percent' || sheetScale.unitHint === 'percent';
      const isBps = !isPercent && (localScale.unitHint === 'bps' || sheetScale.unitHint === 'bps');

      if (isErr || isMissingCache) {
        facts.push({
          anchor: `sheet:${nodeId}`,
          kind: 'xlsx_cell',
          raw: isErr ? sliceCodepoints(c.value, 24) : '[missing <v>]',
          value: null,
          altValues: [],
          unit: isPercent ? 'percent' : style.isCurrency || currency ? 'currency' : 'number',
          currency,
          formula: c.formula ? truncateTextByTokens(c.formula, 40).text : null,
          sourceStatus: isErr ? 'formula_error' : 'missing_cache',
          label,
          tokens,
        });
        continue;
      }

      const valTrim = String(c.value || '').trim();
      if (!isNumericLiteral(valTrim)) continue;
      const rawNum = Number(valTrim);
      if (!isSafeReconcileNumber(rawNum)) continue;

      let unit = 'number';
      let value = rawNum;
      const altValues = [];

      if (isPercent) {
        unit = 'percent';
        if (style.isPercent) {
          value = rawNum * 100;
        } else {
          value = Math.abs(rawNum) <= 1 && rawNum !== 0 ? rawNum * 100 : rawNum;
          if (Math.abs(rawNum) <= 1 && rawNum !== 0) altValues.push(round4(rawNum));
        }
      } else if (isBps) {
        unit = 'percent';
        value = rawNum / 100;
        altValues.push(round4(rawNum));
      } else if (style.isCurrency || localScale.unitHint === 'currency' || sheetScale.unitHint === 'currency') {
        unit = 'currency';
        if (scale > 1) {
          altValues.push(round4(rawNum));
          value = rawNum * scale;
        }
      } else if (scale > 1) {
        altValues.push(round4(rawNum));
        value = rawNum * scale;
      }

      if (!isSafeReconcileNumber(value)) continue;
      // Skip standalone header years in row 1
      if (c.row === 1 && unit === 'number' && scale === 1 && rawNum >= 1900 && rawNum <= 2100) continue;

      facts.push({
        anchor: `sheet:${nodeId}`,
        kind: 'xlsx_cell',
        raw: sliceCodepoints(String(c.value).trim(), 32),
        value: round4(value),
        altValues,
        unit,
        currency,
        formula: c.formula ? truncateTextByTokens(c.formula, 40).text : null,
        sourceStatus: 'ok',
        label,
        tokens,
      });
    }
  }

  const charts = extractVisibleCharts(partMap, 'xlsx', eligibleSheets, { stripInvisible, includeHidden });
  const chartFacts = chartPointsToFacts(charts, Math.max(0, maxItems - facts.length));
  facts.push(...chartFacts);

  return { facts, hiddenSkipped, chartsInspected: charts.length };
}

function extractTableFacts(rows, anchorPrefix, extraContext, maxItems) {
  const out = [];
  if (!Array.isArray(rows) || rows.length === 0) return out;
  const headerRow = rows[0] || [];
  const tableBannerScale = detectHeaderScale(`${extraContext} ${headerRow.join(' ')}`);

  for (let r = 0; r < rows.length; r += 1) {
    const row = rows[r] || [];
    const rowLabel = String(row[0] || '').trim();
    for (let c = 0; c < row.length; c += 1) {
      if (out.length >= maxItems) return out;
      const cellText = String(row[c] || '').trim();
      if (!cellText) continue;
      // Skip pure header row/column labels unless the cell itself holds a currency/%/scale KPI
      const colLabel = r > 0 ? String(headerRow[c] || '').trim() : '';
      const localScale = detectHeaderScale(`${rowLabel} ${colLabel}`);
      const scale = localScale.scale > 1 ? localScale.scale : tableBannerScale.scale;
      const unitHint = localScale.unitHint || tableBannerScale.unitHint;
      const currencyHint = localScale.currencyHint || tableBannerScale.currencyHint;

      const claims = extractNumericClaimsFromText(cellText, {
        inTable: true,
        headerScale: scale,
        headerUnit: unitHint,
        headerCurrency: currencyHint,
      });
      if (claims.length === 0) continue;
      const labelParts = [r > 0 && c > 0 ? rowLabel : '', colLabel, extraContext].filter(Boolean);
      const label = sliceCodepoints(labelParts.join(' · ') || cellText, 140);
      const primaryParts = [r > 0 && c > 0 ? rowLabel : '', colLabel, cellText].filter(Boolean);
      const tokens = combineLabelTokens(primaryParts.join(' '), extraContext);
      for (const cl of claims) {
        if (out.length >= maxItems) return out;
        out.push({
          anchor: `${anchorPrefix}[r${r + 1}c${c + 1}]`,
          kind: 'table_cell',
          raw: cl.raw,
          value: cl.value,
          altValues: cl.altValues,
          unit: cl.unit,
          currency: cl.currency,
          formula: null,
          sourceStatus: 'ok',
          label,
          tokens,
        });
      }
    }
  }
  return out;
}

function extractDocxFacts(partMap, { stripInvisible, includeHidden }, maxItems) {
  const doc = parseDocx(partMap, { stripInvisible, includeHidden });
  const facts = [];
  let curHeading = '';

  for (const p of doc.paragraphs || []) {
    if (p.heading_level > 0) curHeading = p.text;
    if (facts.length >= maxItems) break;
    const claims = extractNumericClaimsFromText(p.text, { inTable: false });
    for (const cl of claims) {
      if (facts.length >= maxItems) break;
      const label = sliceCodepoints(
        [curHeading, cl.clauseContext].filter(Boolean).join(' · '),
        140
      );
      const tokens = combineLabelTokens(cl.clauseContext, curHeading);
      facts.push({
        anchor: `para:${p.para_index}`,
        kind: 'docx_paragraph',
        raw: cl.raw,
        value: cl.value,
        altValues: cl.altValues,
        unit: cl.unit,
        currency: cl.currency,
        formula: null,
        sourceStatus: 'ok',
        label,
        tokens,
      });
    }
  }

  for (const tbl of doc.tables || []) {
    if (facts.length >= maxItems) break;
    const tblFacts = extractTableFacts(tbl.rows, `tbl:${tbl.table_index}`, '', maxItems - facts.length);
    facts.push(...tblFacts);
  }

  const charts = extractVisibleCharts(partMap, 'docx', [], { stripInvisible, includeHidden });
  const chartFacts = chartPointsToFacts(charts, Math.max(0, maxItems - facts.length));
  facts.push(...chartFacts);

  return { facts, hiddenSkipped: 0, chartsInspected: charts.length };
}

function extractPptxFacts(partMap, { stripInvisible, includeHidden }, maxItems) {
  const deck = parsePptx(partMap, { stripInvisible });
  const eligibleSlides = (deck.slides || []).filter((s) => includeHidden || !s.hidden);
  let hiddenSkipped = (deck.slides || []).length - eligibleSlides.length;
  const facts = [];

  for (const s of eligibleSlides) {
    if (!includeHidden && s.has_notes && s.notes) hiddenSkipped += 1;
    if (facts.length >= maxItems) break;
    for (const para of s.paragraphs || []) {
      if (facts.length >= maxItems) break;
      const claims = extractNumericClaimsFromText(para, { inTable: false });
      for (const cl of claims) {
        if (facts.length >= maxItems) break;
        const label = sliceCodepoints(
          [s.title, cl.clauseContext].filter(Boolean).join(' · '),
          140
        );
        const tokens = combineLabelTokens(cl.clauseContext, s.title || '');
        facts.push({
          anchor: s.anchor,
          kind: 'pptx_text',
          raw: cl.raw,
          value: cl.value,
          altValues: cl.altValues,
          unit: cl.unit,
          currency: cl.currency,
          formula: null,
          sourceStatus: 'ok',
          label,
          tokens,
        });
      }
    }

    for (let ti = 0; ti < (s.tables || []).length; ti += 1) {
      if (facts.length >= maxItems) break;
      const tblFacts = extractTableFacts(
        s.tables[ti],
        `${s.anchor}#tbl:${ti}`,
        s.title || '',
        maxItems - facts.length
      );
      facts.push(...tblFacts);
    }

    if (includeHidden && s.has_notes && s.notes && facts.length < maxItems) {
      const nClaims = extractNumericClaimsFromText(s.notes, { inTable: false });
      for (const cl of nClaims) {
        if (facts.length >= maxItems) break;
        facts.push({
          anchor: s.notes_anchor,
          kind: 'pptx_notes',
          raw: cl.raw,
          value: cl.value,
          altValues: cl.altValues,
          unit: cl.unit,
          currency: cl.currency,
          formula: null,
          sourceStatus: 'ok',
          label: sliceCodepoints([s.title, cl.clauseContext].filter(Boolean).join(' · '), 140),
          tokens: combineLabelTokens(cl.clauseContext, s.title || ''),
        });
      }
    }
  }

  const charts = extractVisibleCharts(partMap, 'pptx', eligibleSlides, { stripInvisible, includeHidden });
  const chartFacts = chartPointsToFacts(charts, Math.max(0, maxItems - facts.length));
  facts.push(...chartFacts);

  return { facts, hiddenSkipped, chartsInspected: charts.length };
}

function extractDocumentFacts(partMap, format, opts, maxItems) {
  if (format === 'xlsx') return extractXlsxFacts(partMap, opts, maxItems);
  if (format === 'docx') return extractDocxFacts(partMap, opts, maxItems);
  return extractPptxFacts(partMap, opts, maxItems);
}

function unitsCompatible(src, tgt) {
  if (tgt.unit === 'percent') {
    if (src.unit === 'currency') return false;
    return src.unit === 'percent' || src.unit === 'number';
  }
  if (tgt.unit === 'currency') {
    if (src.unit === 'percent') return false;
    if (src.currency && tgt.currency && src.currency !== tgt.currency) return false;
    return true;
  }
  // tgt.unit === 'number'
  if (src.unit === 'percent') return false;
  return true;
}

function scoreLabelSimilarity(srcTokens, tgtTokens) {
  if (!srcTokens.length || !tgtTokens.length) return { score: 0, substantiveShared: 0, periodConflict: false };
  const srcSet = new Set(srcTokens);
  const tgtSet = new Set(tgtTokens);

  const srcByBucket = { Q: [], H: [], Y: [] };
  const tgtByBucket = { Q: [], H: [], Y: [] };
  for (const t of srcSet) {
    const b = periodBucket(t);
    if (b) srcByBucket[b].push(t);
  }
  for (const t of tgtSet) {
    const b = periodBucket(t);
    if (b) tgtByBucket[b].push(t);
  }
  let periodConflict = false;
  for (const b of ['Q', 'H', 'Y']) {
    if (srcByBucket[b].length > 0 && tgtByBucket[b].length > 0) {
      if (!srcByBucket[b].some((p) => tgtSet.has(p))) {
        periodConflict = true;
        break;
      }
    }
  }

  let sharedW = 0;
  let substantiveShared = 0;
  for (const t of tgtSet) {
    if (srcSet.has(t)) {
      const isPeriod = Boolean(periodBucket(t));
      sharedW += isPeriod ? 1.0 : 2.0;
      if (!isPeriod) substantiveShared += 1;
    }
  }
  if (substantiveShared === 0) return { score: 0, substantiveShared: 0, periodConflict };

  let srcW = 0;
  for (const t of srcSet) srcW += periodBucket(t) ? 1.0 : 2.0;
  let tgtW = 0;
  for (const t of tgtSet) tgtW += periodBucket(t) ? 1.0 : 2.0;

  const dice = (2 * sharedW) / (srcW + tgtW);
  const containment = sharedW / Math.min(srcW, tgtW);
  let score = Math.max(dice, 0.65 * containment + 0.35 * dice);
  if (periodConflict) score *= 0.25;
  return { score: round4(score), substantiveShared, periodConflict };
}

function compareCandidateValues(src, tgt, tolerancePct) {
  if (src.value === null || tgt.value === null) return null;
  const srcVals = [src.value, ...(src.altValues || [])];
  // If src is unformatted number (e.g. 0.685) and tgt is percent (68.5%), also allow ratio*100 comparison
  if (tgt.unit === 'percent' && src.unit === 'number' && Math.abs(src.value) <= 1 && src.value !== 0) {
    srcVals.push(round4(src.value * 100));
  }
  const tgtVals = [tgt.value, ...(tgt.altValues || [])];

  let best = null;
  for (const sv of srcVals) {
    if (!isSafeReconcileNumber(sv)) continue;
    for (const tv of tgtVals) {
      if (!isSafeReconcileNumber(tv)) continue;
      const deltaAbs = tv - sv;
      if (!Number.isFinite(deltaAbs)) continue;
      let deltaPct;
      let within;
      if (Math.abs(sv) < 1e-12) {
        deltaPct = Math.abs(tv) < 1e-12 ? 0 : 100;
        within = Math.abs(tv) < 1e-12;
      } else {
        deltaPct = (Math.abs(deltaAbs) / Math.abs(sv)) * 100;
        within = deltaPct <= tolerancePct + 1e-9;
      }
      if (!Number.isFinite(deltaPct)) continue;
      if (!best || deltaPct + 1e-9 < best._rawPct) {
        best = {
          _rawPct: deltaPct,
          srcVal: round4(sv),
          tgtVal: round4(tv),
          deltaAbs: round4(deltaAbs),
          deltaPct: round4(deltaPct),
          within,
        };
      }
    }
  }
  return best;
}

function applyReconcileBudget(items, maxTokens) {
  const out = [];
  let usedTokens = 0;
  let truncated = false;

  for (const item of items) {
    const tentative = [...out, item];
    const cost = estimateTokens(tentative);
    if (cost > maxTokens && out.length > 0) {
      truncated = true;
      break;
    }
    if (cost > maxTokens) {
      const compact = {
        status: item.status,
        rule_id: item.rule_id,
        target_anchor: truncateTextByTokens(String(item.target_anchor || ''), 16).text,
        target_raw: truncateTextByTokens(String(item.target_raw || ''), 12).text,
        source_anchor: item.source_anchor ? truncateTextByTokens(String(item.source_anchor), 16).text : null,
      };
      if (estimateTokens([compact]) <= maxTokens) {
        out.push(compact);
        usedTokens = estimateTokens(out);
      }
      truncated = true;
      break;
    }
    out.push(item);
    usedTokens = cost;
  }
  return { itemsOut: out, usedTokens, truncated };
}

export function reconcileOoxmlBuffers(sourceBuf, targetBuf, options = {}) {
  const safeOpts = options && typeof options === 'object' ? options : {};
  const maxTokens = clampMaxTokens('L2', safeOpts.max_tokens);
  const tolerancePct = clampTolerance(safeOpts.tolerance_pct);
  const stripInvisible = safeOpts.strip_invisible_unicode !== false;
  const includeHidden = Boolean(safeOpts.include_hidden);

  const sourceEtag = sha256Hex(sourceBuf);
  const targetEtag = sha256Hex(targetBuf);
  const sourceAudit = auditOoxmlBuffer(sourceBuf, {});
  const targetAudit = auditOoxmlBuffer(targetBuf, {});

  const invalidBase = {
    engine_version: RECONCILE_ENGINE_VERSION,
    valid_ooxml_pair: false,
    source_format: sourceAudit.format || 'unknown',
    target_format: targetAudit.format || 'unknown',
    source_bytes: Buffer.isBuffer(sourceBuf) ? sourceBuf.length : 0,
    target_bytes: Buffer.isBuffer(targetBuf) ? targetBuf.length : 0,
    source_etag_sha256: sourceEtag,
    target_etag_sha256: targetEtag,
    content_trust: 'untrusted_document_data',
    security_notice: UNTRUSTED_NOTICE,
    sanitized_invisible_unicode: stripInvisible,
    include_hidden: includeHidden,
    tolerance_pct: tolerancePct,
    passed: false,
    status: 'invalid',
    score: 0,
    source_security_summary: buildSecuritySummary(sourceAudit, { includeHidden }),
    target_security_summary: buildSecuritySummary(targetAudit, { includeHidden }),
  };

  if (!sourceAudit.valid_ooxml_package || !['docx', 'xlsx', 'pptx'].includes(sourceAudit.format)) {
    return {
      ...invalidBase,
      error: `Invalid source OOXML package: ${(sourceAudit.findings && sourceAudit.findings[0]) || 'unsupported format.'}`,
    };
  }
  if (!targetAudit.valid_ooxml_package || !['docx', 'xlsx', 'pptx'].includes(targetAudit.format)) {
    return {
      ...invalidBase,
      error: `Invalid target OOXML package: ${(targetAudit.findings && targetAudit.findings[0]) || 'unsupported format.'}`,
    };
  }
  if (
    (sourceAudit.signals && (sourceAudit.signals.has_zip_slip || Number(sourceAudit.signals.duplicate_zip_entries_count || 0) > 0)) ||
    (targetAudit.signals && (targetAudit.signals.has_zip_slip || Number(targetAudit.signals.duplicate_zip_entries_count || 0) > 0))
  ) {
    return {
      ...invalidBase,
      error: 'Archive rejected (fail-closed): Zip-Slip path traversal or duplicate ZIP entry shadowing detected in source or target.',
    };
  }

  const srcPkg = parseZipPackage(sourceBuf);
  const tgtPkg = parseZipPackage(targetBuf);
  const srcParts = buildPartMap(srcPkg.xmlTexts);
  const tgtParts = buildPartMap(tgtPkg.xmlTexts);

  const srcExtracted = extractDocumentFacts(srcParts, sourceAudit.format, { stripInvisible, includeHidden }, MAX_SOURCE_FACTS);
  const tgtExtracted = extractDocumentFacts(tgtParts, targetAudit.format, { stripInvisible, includeHidden }, MAX_TARGET_CLAIMS);

  const sourceFacts = srcExtracted.facts;
  const targetClaims = tgtExtracted.facts.filter((c) => c.sourceStatus === 'ok' && c.value !== null);

  const reconciliations = [];
  let matchedCount = 0;
  let matchedByValueCount = 0;
  let mismatchCount = 0;
  let ungroundedCount = 0;
  let staleSourceErrorCount = 0;

  for (const claim of targetClaims) {
    // 1. Score all unit-compatible source facts by label similarity
    let bestExactLabelMatch = null;
    let bestLabelCandidate = null;
    let bestValueOnlyMatch = null;

    for (const src of sourceFacts) {
      if (!unitsCompatible(src, claim)) continue;
      const sim = scoreLabelSimilarity(src.tokens, claim.tokens);

      if (src.sourceStatus !== 'ok') {
        if (sim.substantiveShared >= 1 && !sim.periodConflict && sim.score >= 0.3) {
          if (!bestLabelCandidate || sim.score > bestLabelCandidate.sim.score) {
            bestLabelCandidate = { src, sim, cmp: null };
          }
        }
        continue;
      }

      const cmp = compareCandidateValues(src, claim, tolerancePct);
      if (!cmp) continue;

      if (sim.substantiveShared >= 1 && !sim.periodConflict && sim.score >= 0.25) {
        if (cmp.within) {
          if (
            !bestExactLabelMatch ||
            sim.score > bestExactLabelMatch.sim.score ||
            (sim.score === bestExactLabelMatch.sim.score && cmp.deltaPct < bestExactLabelMatch.cmp.deltaPct)
          ) {
            bestExactLabelMatch = { src, sim, cmp };
          }
        }
        if (
          !bestLabelCandidate ||
          sim.score > bestLabelCandidate.sim.score ||
          (sim.score === bestLabelCandidate.sim.score &&
            bestLabelCandidate.cmp &&
            cmp.deltaPct < bestLabelCandidate.cmp.deltaPct)
        ) {
          bestLabelCandidate = { src, sim, cmp };
        }
      } else if (cmp.within && !sim.periodConflict) {
        // Value-only fallback: require meaningful magnitude/precision or explicit currency/percent
        const meaningful =
          claim.unit === 'currency' ||
          claim.unit === 'percent' ||
          Math.abs(claim.value) >= 100 ||
          Math.abs(claim.value % 1) > 1e-6;
        if (meaningful) {
          if (
            !bestValueOnlyMatch ||
            cmp.deltaPct < bestValueOnlyMatch.cmp.deltaPct ||
            (cmp.deltaPct === bestValueOnlyMatch.cmp.deltaPct &&
              compareCodepoints(src.anchor, bestValueOnlyMatch.src.anchor) < 0)
          ) {
            bestValueOnlyMatch = { src, sim, cmp };
          }
        }
      }
    }

    const candThresh = bestLabelCandidate && bestLabelCandidate.src.sourceStatus !== 'ok' ? 0.3 : 0.35;
    const exactBeatsBestLabel = Boolean(
      bestExactLabelMatch &&
        (!bestLabelCandidate ||
          bestLabelCandidate.sim.score < candThresh ||
          bestExactLabelMatch.sim.score >= bestLabelCandidate.sim.score - 0.1)
    );

    if (exactBeatsBestLabel) {
      matchedCount += 1;
      reconciliations.push({
        status: 'matched',
        rule_id: null,
        target_anchor: wellFormed(claim.anchor),
        target_kind: claim.kind,
        target_raw: wellFormed(claim.raw),
        target_value: bestExactLabelMatch.cmp.tgtVal,
        target_unit: claim.unit,
        target_label: wellFormed(claim.label),
        source_anchor: wellFormed(bestExactLabelMatch.src.anchor),
        source_value: bestExactLabelMatch.cmp.srcVal,
        source_formula: bestExactLabelMatch.src.formula,
        source_label: wellFormed(bestExactLabelMatch.src.label),
        delta_abs: bestExactLabelMatch.cmp.deltaAbs,
        delta_pct: bestExactLabelMatch.cmp.deltaPct,
        label_score: bestExactLabelMatch.sim.score,
      });
    } else if (bestLabelCandidate && bestLabelCandidate.src.sourceStatus !== 'ok') {
      staleSourceErrorCount += 1;
      reconciliations.push({
        status: 'stale_source_error',
        rule_id: 'SOPHON-RECONCILE-003',
        target_anchor: wellFormed(claim.anchor),
        target_kind: claim.kind,
        target_raw: wellFormed(claim.raw),
        target_value: claim.value,
        target_unit: claim.unit,
        target_label: wellFormed(claim.label),
        source_anchor: wellFormed(bestLabelCandidate.src.anchor),
        source_status: bestLabelCandidate.src.sourceStatus,
        source_raw: wellFormed(bestLabelCandidate.src.raw),
        source_formula: bestLabelCandidate.src.formula,
        source_label: wellFormed(bestLabelCandidate.src.label),
        label_score: bestLabelCandidate.sim.score,
      });
    } else if (bestLabelCandidate && bestLabelCandidate.sim.score >= 0.35 && bestLabelCandidate.cmp) {
      mismatchCount += 1;
      reconciliations.push({
        status: 'mismatch',
        rule_id: 'SOPHON-RECONCILE-001',
        target_anchor: wellFormed(claim.anchor),
        target_kind: claim.kind,
        target_raw: wellFormed(claim.raw),
        target_value: bestLabelCandidate.cmp.tgtVal,
        target_unit: claim.unit,
        target_label: wellFormed(claim.label),
        source_anchor: wellFormed(bestLabelCandidate.src.anchor),
        source_value: bestLabelCandidate.cmp.srcVal,
        source_formula: bestLabelCandidate.src.formula,
        source_label: wellFormed(bestLabelCandidate.src.label),
        delta_abs: bestLabelCandidate.cmp.deltaAbs,
        delta_pct: bestLabelCandidate.cmp.deltaPct,
        label_score: bestLabelCandidate.sim.score,
      });
    } else if (bestValueOnlyMatch) {
      matchedByValueCount += 1;
      reconciliations.push({
        status: 'matched_by_value',
        rule_id: null,
        label_unverified: true,
        target_anchor: wellFormed(claim.anchor),
        target_kind: claim.kind,
        target_raw: wellFormed(claim.raw),
        target_value: bestValueOnlyMatch.cmp.tgtVal,
        target_unit: claim.unit,
        target_label: wellFormed(claim.label),
        source_anchor: wellFormed(bestValueOnlyMatch.src.anchor),
        source_value: bestValueOnlyMatch.cmp.srcVal,
        source_formula: bestValueOnlyMatch.src.formula,
        source_label: wellFormed(bestValueOnlyMatch.src.label),
        delta_abs: bestValueOnlyMatch.cmp.deltaAbs,
        delta_pct: bestValueOnlyMatch.cmp.deltaPct,
        label_score: bestValueOnlyMatch.sim.score,
      });
    } else {
      ungroundedCount += 1;
      reconciliations.push({
        status: 'ungrounded',
        rule_id: 'SOPHON-RECONCILE-002',
        target_anchor: wellFormed(claim.anchor),
        target_kind: claim.kind,
        target_raw: wellFormed(claim.raw),
        target_value: claim.value,
        target_unit: claim.unit,
        target_label: wellFormed(claim.label),
        source_anchor: null,
        source_value: null,
      });
    }
  }

  const statusRank = {
    mismatch: 0,
    stale_source_error: 1,
    ungrounded: 2,
    matched: 3,
    matched_by_value: 4,
  };
  const ordered = reconciliations
    .map((item, idx) => ({ item, idx }))
    .sort((a, b) => (statusRank[a.item.status] - statusRank[b.item.status]) || a.idx - b.idx)
    .map((x) => x.item);

  const { itemsOut, usedTokens, truncated } = applyReconcileBudget(ordered, maxTokens);
  const status =
    mismatchCount > 0 || staleSourceErrorCount > 0
      ? 'fail'
      : ungroundedCount > 0
        ? 'warning'
        : 'pass';
  const score = Math.max(0, 100 - mismatchCount * 20 - staleSourceErrorCount * 20 - ungroundedCount * 5);

  return {
    engine_version: RECONCILE_ENGINE_VERSION,
    valid_ooxml_pair: true,
    source_format: sourceAudit.format,
    target_format: targetAudit.format,
    source_bytes: sourceBuf.length,
    target_bytes: targetBuf.length,
    source_etag_sha256: sourceEtag,
    target_etag_sha256: targetEtag,
    content_trust: 'untrusted_document_data',
    security_notice: UNTRUSTED_NOTICE,
    sanitized_invisible_unicode: stripInvisible,
    include_hidden: includeHidden,
    tolerance_pct: tolerancePct,
    passed: mismatchCount === 0 && staleSourceErrorCount === 0,
    status,
    score,
    summary: {
      source_facts_extracted: sourceFacts.length,
      target_claims_extracted: targetClaims.length,
      source_charts_inspected: srcExtracted.chartsInspected,
      target_charts_inspected: tgtExtracted.chartsInspected,
      source_hidden_skipped: srcExtracted.hiddenSkipped,
      target_hidden_skipped: tgtExtracted.hiddenSkipped,
      matched_count: matchedCount,
      matched_by_value_count: matchedByValueCount,
      mismatch_count: mismatchCount,
      stale_source_error_count: staleSourceErrorCount,
      ungrounded_count: ungroundedCount,
      total_reconciliations: ordered.length,
    },
    budget: {
      max_tokens: maxTokens,
      returned_est_tokens: usedTokens,
      truncated: truncated || targetClaims.length >= MAX_TARGET_CLAIMS,
    },
    source_security_summary: buildSecuritySummary(sourceAudit, { includeHidden }),
    target_security_summary: buildSecuritySummary(targetAudit, { includeHidden }),
    reconciliations: itemsOut,
  };
}

export { MAX_OOXML_BYTES };
