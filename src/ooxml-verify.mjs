/**
 * Zero-dependency Deterministic OOXML Quality & Financial-Model Formula-Graph Verifier (v1.5.0)
 *
 * Offline post-validator for AI coding/office agents & CI pipelines across .xlsx, .docx, and .pptx:
 *   - XLSX Financial-Model & Formula-Graph Invariants:
 *       * Shared-formula expansion (<f t="shared" si="k">) with relative/$ absolute A1 shifting
 *       * Directed precedent graph + iterative 3-color DFS circular reference cycle detection
 *       * Missing/empty cached formula values (<f> without <v>) & <calcPr fullCalcOnLoad> check
 *       * Cross-sheet dangling worksheet reference detection
 *       * Vertical & horizontal R1C1-normalized formula consistency checks (hardcoded plug overrides
 *         and interior formula pattern breaks)
 *       * Cached Excel formula errors (#REF!, #DIV/0!, #VALUE!, #NAME?, #N/A, #NUM!, #NULL!) with precedents
 *       * Volatile function inventory (INDIRECT, OFFSET, NOW, TODAY, RAND, RANDBETWEEN, INFO, CELL)
 *   - DOCX Deliverable & Legal-Redline Invariants:
 *       * Unresolved template placeholders ({{...}}, [TBD], [TODO], [INSERT ...], <<...>>, Lorem ipsum)
 *       * Broken internal bookmark hyperlinks (<w:hyperlink w:anchor> vs <w:bookmarkStart>)
 *       * Heading outline skips (e.g. H1 -> H3), ragged/empty tables, unaccepted revisions/comments
 *   - PPTX Executive-Deck Invariants:
 *       * Unresolved slide placeholders (incl. "Click to add title/subtitle/text")
 *       * Missing slide titles, empty/stub slides, wall-of-text word/bullet density overflow
 *       * Hidden slides & speaker-notes readiness check
 *
 * Enforces fail-closed Zip-Slip / duplicate ZIP rejection, strict include_hidden=false fencing,
 * untrusted_document_data isolation, invisible-Unicode sanitization, and strict Unicode-codepoint
 * max_tokens budgeting.
 *
 * MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
 */

import crypto from 'node:crypto';
import {
  OOXML_ENGINE_VERSION,
  MAX_OOXML_BYTES,
  auditOoxmlBuffer,
  parseZipPackage,
  decodeXmlEntities,
  stripXmlCommentsAndUnwrapCdata,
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
import { scanUnicodeText } from './unicode-scan.mjs';

export const VERIFY_ENGINE_VERSION = OOXML_ENGINE_VERSION;

export const SARIF_VERIFY_RULES = [
  {
    id: 'SOPHON-VERIFY-001',
    name: 'CachedExcelFormulaError',
    shortDescription: { text: 'Cached Excel formula error (#REF!, #DIV/0!, #VALUE!, #NAME?, #N/A, #NUM!, #NULL!)' },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-VERIFY-002',
    name: 'ExcelCircularReference',
    shortDescription: { text: 'Circular formula reference cycle detected in spreadsheet dependency graph' },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-VERIFY-003',
    name: 'MissingFormulaCachedValue',
    shortDescription: { text: 'Formula cell missing cached <v> value (stale-cache / zero-display risk)' },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-VERIFY-004',
    name: 'DanglingWorksheetReference',
    shortDescription: { text: 'Formula references a worksheet name that does not exist in workbook.xml' },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-VERIFY-005',
    name: 'FormulaPatternBreakOrHardcodedOverride',
    shortDescription: { text: 'Numeric hardcoded plug or divergent formula inside a consistent R1C1 formula column/row' },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-VERIFY-006',
    name: 'VolatileExcelFunction',
    shortDescription: { text: 'Formula uses a volatile Excel function (INDIRECT, OFFSET, NOW, TODAY, RAND, RANDBETWEEN, INFO, CELL)' },
    defaultConfiguration: { level: 'note' },
  },
  {
    id: 'SOPHON-VERIFY-007',
    name: 'UnresolvedTemplatePlaceholder',
    shortDescription: { text: 'Unresolved template placeholder ({{...}}, [TBD], [TODO], [INSERT ...], Lorem ipsum) found in document' },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-VERIFY-008',
    name: 'BrokenInternalBookmarkLink',
    shortDescription: { text: 'DOCX internal hyperlink anchor references a missing bookmark' },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-VERIFY-009',
    name: 'DocumentStructureOrSlideDensityIssue',
    shortDescription: { text: 'Heading hierarchy skip, ragged/empty table, missing slide title, empty slide, or slide density overflow' },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-VERIFY-010',
    name: 'OutboundDeliveryReadinessReview',
    shortDescription: { text: 'Unaccepted tracked changes, comments, hidden slides, or speaker notes present before delivery' },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-VERIFY-011',
    name: 'BrokenDefinedNameOrExternalWorkbookLink',
    shortDescription: { text: 'Excel <definedName> contains #REF!/dangling worksheet target, or workbook links to external workbooks' },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-VERIFY-012',
    name: 'BrokenFieldCrossReferenceOrDuplicateDefinedTerm',
    shortDescription: { text: 'DOCX REF/PAGEREF field targets a missing bookmark or defines the same quoted term multiple times' },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-VERIFY-013',
    name: 'PresentationAccessibilityOrMicroTextIssue',
    shortDescription: { text: 'PPTX image missing WCAG alt-text (descr) or slide contains unreadable micro-text (<10pt)' },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-VERIFY-014',
    name: 'PresentationBrandFontDriftOrBrokenSlideLink',
    shortDescription: { text: 'PPTX exceeds 3 explicit font families or contains a broken internal slide-jump hyperlink' },
    defaultConfiguration: { level: 'warning' },
  },
];

const FORMULA_ERR_RE = /^#(?:REF!|DIV\/0!|VALUE!|NAME\?|N\/A|NUM!|NULL!)$/;
const VOLATILE_FUNC_RE = /(INDIRECT|OFFSET|NOW|TODAY|RAND|RANDBETWEEN|INFO|CELL)\s*\(/gi;
const PLACEHOLDER_RE =
  /(\{\{[^{}\r\n]{1,80}\}\}|\[\s*(?:TBD|TODO|FIXME|INSERT(?:\s+[^\s\]\r\n](?:[^\]\r\n]{0,58}[^\s\]\r\n])?)?|PLACEHOLDER(?:\s*[:\-](?:\s*[^\s\]\r\n](?:[^\]\r\n]{0,38}[^\s\]\r\n])?)?|\s+[^\s:\-\]\r\n](?:[^\]\r\n]{0,38}[^\s\]\r\n])?)?)\s*\]|<<[^<>\r\n]{1,60}>>|(?<![A-Za-z0-9_])Lorem\s+ipsum(?![A-Za-z0-9_]))/gi;
const PPTX_DEFAULT_PLACEHOLDER_RE = /(?<![A-Za-z0-9_])Click\s+to\s+add\s+(?:title|subtitle|text)(?![A-Za-z0-9_])/gi;
const NUMERIC_LITERAL_RE = /^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$/;

const MAX_XLSX_CELLS_VERIFY = 60000;
const MAX_RANGE_EXPANSION = 512;
const MAX_GRAPH_NODES = 10000;
const MAX_CYCLES = 20;
const MAX_RAW_CHECKS = 500;
const DEFAULT_MAX_WORDS_PER_SLIDE = 120;
const DEFAULT_MAX_BULLETS_PER_SLIDE = 8;

function sha256Hex(buf) {
  return Buffer.isBuffer(buf) && buf.length > 0 ? crypto.createHash('sha256').update(buf).digest('hex') : '';
}

function sanitizeText(str, stripInvisible) {
  if (!str) return '';
  if (!stripInvisible) return str;
  return scanUnicodeText(str, { include_cleaned: true }).cleaned_text;
}

function getCleanXml(partMap, partPath) {
  const raw = partMap.get(normalizeZipPath(partPath).toLowerCase());
  if (!raw) return '';
  return stripXmlCommentsAndUnwrapCdata(raw).cleaned;
}

function colLettersToNum(letters) {
  let n = 0;
  for (let i = 0; i < letters.length; i += 1) {
    n = n * 26 + (letters.charCodeAt(i) - 64);
  }
  return n;
}

function colNumToLetters(num) {
  let n = num;
  if (!Number.isInteger(n) || n < 1 || n > 16384) return '';
  let out = '';
  while (n > 0) {
    const rem = (n - 1) % 26;
    out = String.fromCharCode(65 + rem) + out;
    n = Math.floor((n - 1) / 26);
  }
  return out;
}

function parseCellRef(ref) {
  const m = /^([A-Za-z]{1,3})(\d{1,7})$/.exec(String(ref || '').trim());
  if (!m) return null;
  const colLetters = m[1].toUpperCase();
  const rowNum = Number(m[2]);
  if (rowNum <= 0 || rowNum > 1048576) return null;
  const colNum = colLettersToNum(colLetters);
  if (colNum <= 0 || colNum > 16384) return null;
  return { col: colNum, row: rowNum, canonical: `${colLetters}${rowNum}` };
}

function stripFormulaStringLiterals(formula) {
  let out = '';
  let inQuote = false;
  for (let i = 0; i < formula.length; i += 1) {
    const ch = formula[i];
    if (ch === '"') {
      if (inQuote && formula[i + 1] === '"') {
        i += 1;
      } else {
        inQuote = !inQuote;
      }
      out += ' ';
    } else {
      out += inQuote ? ' ' : ch;
    }
  }
  return out;
}

const FORMULA_IDENT_CHAR_RE = /^[\p{L}\p{N}_.]$/u;

function charBefore(str, idx) {
  if (idx <= 0) return '';
  const code = str.charCodeAt(idx - 1);
  if (code >= 0xdc00 && code <= 0xdfff && idx >= 2) {
    const hi = str.charCodeAt(idx - 2);
    if (hi >= 0xd800 && hi <= 0xdbff) return str.slice(idx - 2, idx);
  }
  return str[idx - 1];
}

function charAtCp(str, idx) {
  if (idx < 0 || idx >= str.length) return '';
  const cp = str.codePointAt(idx);
  return cp === undefined ? '' : String.fromCodePoint(cp);
}

function isFormulaIdentChar(ch) {
  return Boolean(ch) && FORMULA_IDENT_CHAR_RE.test(ch);
}

function parseA1At(str, pos) {
  const m = /^(\$?)([A-Za-z]{1,3})(\$?)([0-9]{1,7})/.exec(str.slice(pos, pos + 16));
  if (!m) return null;
  const endPos = pos + m[0].length;
  const nextCh = charAtCp(str, endPos);
  if (nextCh === '(' || nextCh === '!' || isFormulaIdentChar(nextCh)) return null;
  const colNum = colLettersToNum(m[2].toUpperCase());
  const rowNum = Number(m[4]);
  if (colNum < 1 || colNum > 16384 || rowNum < 1 || rowNum > 1048576) return null;
  return {
    colAbs: m[1] === '$',
    colNum,
    rowAbs: m[3] === '$',
    rowNum,
    length: m[0].length,
    endPos,
  };
}

function scanUnquotedSheetPrefixEnd(str, startIdx) {
  // Matches unquoted Sheet! or Sheet1:Sheet3! prefix (stopping after '!') so A1-shaped tab names like Q1! or S1:S3! are preserved verbatim
  const u1 = parseUnquotedSheetSpanAt(str, startIdx);
  if (!u1) return -1;
  let j = u1.endPos;
  if (j < str.length && str[j] === '!') return j + 1;
  if (j < str.length && str[j] === ':') {
    const u2 = parseUnquotedSheetSpanAt(str, j + 1);
    if (u2 && u2.endPos < str.length && str[u2.endPos] === '!') return u2.endPos + 1;
  }
  return -1;
}

function shiftSharedFormula(masterFormula, dRow, dCol) {
  if (!masterFormula || (dRow === 0 && dCol === 0)) return masterFormula;
  let out = '';
  let i = 0;
  let inQuote = false;
  const len = masterFormula.length;
  while (i < len) {
    const ch = masterFormula[i];
    if (ch === '"') {
      out += ch;
      if (inQuote && masterFormula[i + 1] === '"') {
        out += '"';
        i += 2;
        continue;
      }
      inQuote = !inQuote;
      i += 1;
      continue;
    }
    if (inQuote) {
      out += ch;
      i += 1;
      continue;
    }
    // Preserve quoted sheet prefixes verbatim ('My Sheet'!)
    if (ch === "'") {
      let j = i + 1;
      while (j < len) {
        if (masterFormula[j] === "'" && masterFormula[j + 1] === "'") j += 2;
        else if (masterFormula[j] === "'") {
          j += 1;
          break;
        } else j += 1;
      }
      out += masterFormula.slice(i, j);
      i = j;
      continue;
    }
    const prev = charBefore(masterFormula, i);
    if (!isFormulaIdentChar(prev)) {
      const sheetPrefixEnd = scanUnquotedSheetPrefixEnd(masterFormula, i);
      if (sheetPrefixEnd !== -1) {
        out += masterFormula.slice(i, sheetPrefixEnd);
        i = sheetPrefixEnd;
        continue;
      }
      const a1 = parseA1At(masterFormula, i);
      if (a1) {
        const newCol = a1.colAbs ? a1.colNum : a1.colNum + dCol;
        const newRow = a1.rowAbs ? a1.rowNum : a1.rowNum + dRow;
        if (newCol >= 1 && newCol <= 16384 && newRow >= 1 && newRow <= 1048576) {
          out += `${a1.colAbs ? '$' : ''}${colNumToLetters(newCol)}${a1.rowAbs ? '$' : ''}${newRow}`;
        } else {
          out += '#REF!';
        }
        i = a1.endPos;
        continue;
      }
    }
    const step = masterFormula.codePointAt(i) > 0xffff ? 2 : 1;
    out += masterFormula.slice(i, i + step);
    i += step;
  }
  return out;
}

function normalizeFormulaToR1C1(formula, baseRow, baseCol) {
  let out = '';
  let i = 0;
  let inQuote = false;
  const src = String(formula || '').replace(/^=+/, '').trim();
  const len = src.length;
  while (i < len) {
    const ch = src[i];
    if (ch === '"') {
      out += ch;
      if (inQuote && src[i + 1] === '"') {
        out += '"';
        i += 2;
        continue;
      }
      inQuote = !inQuote;
      i += 1;
      continue;
    }
    if (inQuote) {
      out += ch;
      i += 1;
      continue;
    }
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === "'") {
      let j = i + 1;
      while (j < len) {
        if (src[j] === "'" && src[j + 1] === "'") j += 2;
        else if (src[j] === "'") {
          j += 1;
          break;
        } else j += 1;
      }
      out += src.slice(i, j).toUpperCase();
      i = j;
      continue;
    }
    const prev = charBefore(src, i);
    if (!isFormulaIdentChar(prev)) {
      const sheetPrefixEnd = scanUnquotedSheetPrefixEnd(src, i);
      if (sheetPrefixEnd !== -1) {
        out += src.slice(i, sheetPrefixEnd).toUpperCase();
        i = sheetPrefixEnd;
        continue;
      }
      const a1 = parseA1At(src, i);
      if (a1) {
        const rTok = a1.rowAbs ? `R${a1.rowNum}` : `R[${a1.rowNum - baseRow}]`;
        const cTok = a1.colAbs ? `C${a1.colNum}` : `C[${a1.colNum - baseCol}]`;
        out += `${rTok}${cTok}`;
        i = a1.endPos;
        continue;
      }
    }
    const step = src.codePointAt(i) > 0xffff ? 2 : 1;
    out += src.slice(i, i + step).toUpperCase();
    i += step;
  }
  return out;
}

function compareCodepoints(a, b) {
  if (a === b) return 0;
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const ca = a.codePointAt(i);
    const cb = b.codePointAt(j);
    if (ca !== cb) return ca < cb ? -1 : 1;
    i += ca > 0xffff ? 2 : 1;
    j += cb > 0xffff ? 2 : 1;
  }
  return i < a.length ? 1 : -1;
}

function isAttrTruthy(val) {
  if (val === undefined) return true;
  const low = String(val).trim().toLowerCase();
  return !(low === '0' || low === 'false' || low === 'off');
}

function parseCellRangeBox(refStr) {
  const parts = String(refStr || '').trim().split(':');
  const p1 = parseCellRef(parts[0]);
  if (!p1) return null;
  const p2 = parts.length > 1 ? parseCellRef(parts[1]) : p1;
  if (!p2) return null;
  return {
    r1: Math.min(p1.row, p2.row),
    r2: Math.max(p1.row, p2.row),
    c1: Math.min(p1.col, p2.col),
    c2: Math.max(p1.col, p2.col),
    masterRow: p1.row,
    masterCol: p1.col,
  };
}

function parseQuotedSheetAt(str, startIdx) {
  // Single-pass forward parse of '...' with '' escape; returns { closed, text, endPos }
  const len = str.length;
  let j = startIdx + 1;
  let raw = '';
  while (j < len) {
    if (str[j] === "'") {
      if (j + 1 < len && str[j + 1] === "'") {
        raw += "'";
        j += 2;
        continue;
      }
      return { closed: true, text: raw, endPos: j + 1 };
    }
    raw += str[j];
    j += 1;
  }
  return { closed: false, text: raw, endPos: len };
}

function parseUnquotedSheetSpanAt(str, startIdx) {
  // Scan up to 64 codepoints of Unicode ident chars [L, N, _, .]
  const len = str.length;
  let j = startIdx;
  let cpCount = 0;
  while (j < len && cpCount < 64) {
    const ch = charAtCp(str, j);
    if (!isFormulaIdentChar(ch)) break;
    j += ch.length;
    cpCount += 1;
  }
  return cpCount > 0 ? { text: str.slice(startIdx, j), endPos: j } : null;
}

function parseA1RangeAt(str, pos) {
  const p1 = parseA1At(str, pos);
  if (!p1) return null;
  let c2 = p1.colNum;
  let r2 = p1.rowNum;
  let endPos = p1.endPos;
  if (str[endPos] === ':') {
    const p2 = parseA1At(str, endPos + 1);
    if (p2) {
      c2 = p2.colNum;
      r2 = p2.rowNum;
      endPos = p2.endPos;
    }
  }
  return {
    r1: Math.min(p1.rowNum, r2),
    r2: Math.max(p1.rowNum, r2),
    c1: Math.min(p1.colNum, c2),
    c2: Math.max(p1.colNum, c2),
    endPos,
  };
}

function extractFormulaRefs(formula, currentSheetName) {
  // Strictly monotonic O(N) single-pass Unicode lexer (zero ReDoS backtracking)
  const s = stripFormulaStringLiterals(String(formula || ''));
  const len = s.length;
  const refs = [];
  const lastCloseBracket = s.lastIndexOf(']');
  let i = 0;

  while (i < len) {
    const ch = s[i];

    // 1. Unquoted external workbook reference: [1]Sheet!A1 or [1]财务!A1 or [1]S1:S3!A1 or [1]'Q1 '!A1
    if (ch === '[') {
      if (i >= lastCloseBracket) {
        i += 1;
        continue;
      }
      const closeIdx = s.indexOf(']', i + 1);
      if (closeIdx === -1) {
        i += 1;
        continue;
      }
      let j = closeIdx + 1;
      if (j < len && s[j] === "'") {
        const q1 = parseQuotedSheetAt(s, j);
        j = q1.endPos;
        if (q1.closed && j < len && s[j] === ':' && j + 1 < len && s[j + 1] === "'") {
          j = parseQuotedSheetAt(s, j + 1).endPos;
        }
      } else {
        const u1 = parseUnquotedSheetSpanAt(s, j);
        if (u1) {
          j = u1.endPos;
          if (j < len && s[j] === ':') {
            const u2 = parseUnquotedSheetSpanAt(s, j + 1);
            if (u2) j = u2.endPos;
          }
        }
      }
      if (j < len && s[j] === '!') {
        j += 1;
        const rng = parseA1RangeAt(s, j);
        if (rng) j = rng.endPos;
      }
      i = j;
      continue;
    }

    // 2. Quoted worksheet reference: 'Sheet 1'!A1, 'Q1 '!A1, 'Sheet 1:Sheet 3'!A1, 'Sheet 1':'Sheet 3'!A1
    if (ch === "'") {
      const q1 = parseQuotedSheetAt(s, i);
      if (!q1.closed) {
        i = q1.endPos;
        continue;
      }
      let j = q1.endPos;
      let q2Text = null;
      if (j < len && s[j] === ':' && j + 1 < len && s[j + 1] === "'") {
        const q2 = parseQuotedSheetAt(s, j + 1);
        if (!q2.closed) {
          i = q2.endPos;
          continue;
        }
        q2Text = q2.text;
        j = q2.endPos;
      }
      if (j < len && s[j] === '!') {
        j += 1;
        const rng = parseA1RangeAt(s, j);
        if (rng) {
          const isExternal = q1.text.includes('[') || (q2Text !== null && q2Text.includes('['));
          if (!isExternal && q1.text.length > 0) {
            let sheetName = q1.text;
            let endSheetName = q2Text;
            if (endSheetName === null && sheetName.includes(':')) {
              const cIdx = sheetName.indexOf(':');
              endSheetName = sheetName.slice(cIdx + 1);
              sheetName = sheetName.slice(0, cIdx);
            }
            const refObj = {
              sheet: sheetName,
              explicitSheet: true,
              r1: rng.r1,
              r2: rng.r2,
              c1: rng.c1,
              c2: rng.c2,
            };
            if (endSheetName !== null) refObj.endSheet = endSheetName;
            refs.push(refObj);
          }
          i = rng.endPos;
          continue;
        }
        i = j;
        continue;
      }
      i = j;
      continue;
    }

    // 3. Unquoted worksheet reference (ASCII or Unicode, e.g. 财务!A1, Sheet1:Sheet3!A1) or bare A1 ref
    const prev = charBefore(s, i);
    if (!isFormulaIdentChar(prev) && prev !== ']' && prev !== '!') {
      const u1 = parseUnquotedSheetSpanAt(s, i);
      if (u1) {
        let j = u1.endPos;
        let u2Text = null;
        if (j < len && s[j] === ':') {
          const u2 = parseUnquotedSheetSpanAt(s, j + 1);
          if (u2 && u2.endPos < len && s[u2.endPos] === '!') {
            u2Text = u2.text;
            j = u2.endPos;
          }
        }
        if (j < len && s[j] === '!') {
          j += 1;
          const rng = parseA1RangeAt(s, j);
          if (rng) {
            const refObj = {
              sheet: u1.text,
              explicitSheet: true,
              r1: rng.r1,
              r2: rng.r2,
              c1: rng.c1,
              c2: rng.c2,
            };
            if (u2Text !== null) refObj.endSheet = u2Text;
            refs.push(refObj);
            i = rng.endPos;
            continue;
          }
          i = j;
          continue;
        }
      }

      const rng = parseA1RangeAt(s, i);
      if (rng) {
        refs.push({
          sheet: currentSheetName,
          explicitSheet: false,
          r1: rng.r1,
          r2: rng.r2,
          c1: rng.c1,
          c2: rng.c2,
        });
        i = rng.endPos;
        continue;
      }

      // Skip remaining identifier characters in one monotonic jump so embedded A1 (e.g. 财务A1) is never matched
      if (u1) {
        i = u1.endPos;
        continue;
      }
    }

    i += s.codePointAt(i) > 0xffff ? 2 : 1;
  }
  return refs;
}

function parseSharedStringsLocal(partMap, stripInvisible) {
  const xml = getCleanXml(partMap, 'xl/sharedStrings.xml');
  const strings = [];
  if (!xml) return strings;
  let inSi = false;
  let inT = false;
  let chunks = [];
  scanXmlLinear(xml, {
    onOpen(local, _attrs, selfClosing) {
      if (local === 'si') {
        inSi = true;
        chunks = [];
      } else if (inSi && local === 't' && !selfClosing) {
        inT = true;
      }
    },
    onText(raw) {
      if (inSi && inT) chunks.push(decodeXmlEntities(raw));
    },
    onClose(local) {
      if (local === 't') inT = false;
      else if (local === 'si' && inSi) {
        strings.push(sanitizeText(chunks.join(''), stripInvisible));
        inSi = false;
        chunks = [];
      }
    },
  });
  return strings;
}

function parseXlsxForVerify(partMap, stripInvisible, includeHidden = false) {
  const sharedStrings = parseSharedStringsLocal(partMap, stripInvisible);
  const wbXml = getCleanXml(partMap, 'xl/workbook.xml');
  const wbRels = parseRelsMap(partMap, 'xl/_rels/workbook.xml.rels');
  const sheetDefs = [];
  let fullCalcOnLoad = false;

  scanXmlLinear(wbXml, {
    onOpen(local, attrs) {
      if (local === 'sheet') {
        const name = sliceCodepoints(sanitizeText(attrs.name || `Sheet${sheetDefs.length + 1}`, stripInvisible), 120);
        const stateRaw = String(attrs.state || 'visible').trim().toLowerCase();
        const state = stateRaw === 'veryhidden' ? 'veryHidden' : stateRaw === 'hidden' ? 'hidden' : 'visible';
        const rid = attrs['r:id'] || attrs.id || '';
        const rel = wbRels.get(rid);
        const target = rel ? rel.target : `xl/worksheets/sheet${sheetDefs.length + 1}.xml`;
        sheetDefs.push({ index: sheetDefs.length, name, state, partPath: target });
      } else if (local === 'calcPr') {
        const fcol = String(attrs.fullCalcOnLoad || '').trim().toLowerCase();
        if (fcol === '1' || fcol === 'true') fullCalcOnLoad = true;
      }
    },
  });

  if (sheetDefs.length === 0) {
    const wsNames = [...partMap.keys()].filter((p) => p.startsWith('xl/worksheets/') && p.endsWith('.xml')).sort(compareCodepoints);
    wsNames.forEach((p, idx) => sheetDefs.push({ index: idx, name: `Sheet${idx + 1}`, state: 'visible', partPath: p }));
  }

  let parsedCellTotal = 0;
  const sheets = [];
  for (const def of sheetDefs) {
    // P0-2: Do not parse hidden/veryHidden sheets when includeHidden=false so they cannot exhaust MAX_XLSX_CELLS_VERIFY
    if (!includeHidden && def.state !== 'visible') {
      sheets.push({ ...def, cells: [] });
      continue;
    }
    const wsXml = getCleanXml(partMap, def.partPath);
    const rawCells = [];
    const sharedMasters = new Map();
    const specialBoxes = [];
    let curRowNum = 0;
    let curRowCellIdx = 0;
    let curCell = null;
    let inV = false;
    let inF = false;
    let inIs = false;
    let inIsT = false;

    if (wsXml) {
      scanXmlLinear(wsXml, {
        onOpen(local, attrs, selfClosing) {
          if (local === 'row') {
            const rRaw = String(attrs.r || '').trim();
            const rNum = /^[0-9]+$/.test(rRaw) ? Number(rRaw) : 0;
            curRowNum = rNum > 0 ? rNum : curRowNum + 1;
            curRowCellIdx = 0;
          } else if (local === 'c' && parsedCellTotal < MAX_XLSX_CELLS_VERIFY) {
            curRowCellIdx += 1;
            const parsed = parseCellRef(sanitizeText(attrs.r || '', stripInvisible));
            const row = parsed ? parsed.row : Math.max(curRowNum, 1);
            const col = parsed ? parsed.col : curRowCellIdx;
            const ref = parsed ? parsed.canonical : `${colNumToLetters(col) || 'A'}${row}`;
            const sRaw = String(attrs.s !== undefined ? attrs.s : '').trim();
            const styleIdx = /^[0-9]+$/.test(sRaw) ? Number(sRaw) : -1;
            curCell = {
              ref,
              row,
              col,
              type: String(attrs.t || ''),
              styleIdx,
              hasF: false,
              fType: '',
              fSi: '',
              fRef: '',
              fChunks: [],
              hasVTag: false,
              vChunks: [],
              isChunks: [],
            };
            parsedCellTotal += 1;
          } else if (curCell) {
            if (local === 'f') {
              curCell.hasF = true;
              curCell.fType = String(attrs.t || '').trim().toLowerCase();
              curCell.fSi = attrs.si !== undefined ? String(attrs.si) : '';
              curCell.fRef = String(attrs.ref || '').trim();
              if (!selfClosing) inF = true;
            } else if (local === 'v') {
              curCell.hasVTag = true;
              if (!selfClosing) inV = true;
            } else if (local === 'is' && !selfClosing) {
              inIs = true;
            } else if (inIs && local === 't' && !selfClosing) {
              inIsT = true;
            }
          }
        },
        onText(raw) {
          if (!curCell) return;
          if (inV) curCell.vChunks.push(decodeXmlEntities(raw));
          else if (inF) curCell.fChunks.push(decodeXmlEntities(raw));
          else if (inIs && inIsT) curCell.isChunks.push(decodeXmlEntities(raw));
        },
        onClose(local) {
          if (local === 'v') inV = false;
          else if (local === 'f') inF = false;
          else if (local === 't' && inIs) inIsT = false;
          else if (local === 'is') inIs = false;
          else if (local === 'c' && curCell) {
            const rawV = curCell.vChunks.join('');
            const rawF = sanitizeText(curCell.fChunks.join('').trim(), stripInvisible).replace(/^=+/, '').trim();
            if (curCell.hasF && curCell.fType === 'shared' && curCell.fSi !== '' && rawF) {
              sharedMasters.set(curCell.fSi, { row: curCell.row, col: curCell.col, formula: rawF });
            }
            if (curCell.hasF && (curCell.fType === 'array' || curCell.fType === 'datatable') && curCell.fRef && specialBoxes.length < 2000) {
              const box = parseCellRangeBox(curCell.fRef);
              if (box) specialBoxes.push({ ...box, kind: curCell.fType });
            }
            let value = '';
            if (curCell.type === 's') {
              const idxStr = rawV.trim();
              const idx = /^[0-9]+$/.test(idxStr) ? Number(idxStr) : -1;
              value =
                idx >= 0 && idx < sharedStrings.length
                  ? sharedStrings[idx]
                  : sanitizeText(rawV, stripInvisible);
            } else if (curCell.type === 'inlineStr') {
              value = sanitizeText(curCell.isChunks.join(''), stripInvisible);
            } else if (curCell.type === 'b') {
              value = rawV === '1' ? 'TRUE' : 'FALSE';
            } else {
              value = sanitizeText(rawV, stripInvisible);
            }
            const hasCachedValue =
              curCell.type === 'inlineStr'
                ? value !== ''
                : curCell.hasVTag && rawV.trim() !== '';
            const valTrim = value.trim();
            const isNumeric =
              !curCell.hasF &&
              (curCell.type === '' || curCell.type === 'n') &&
              valTrim.length > 0 &&
              valTrim.length <= 64 &&
              NUMERIC_LITERAL_RE.test(valTrim);

            if (curCell.hasF || value !== '') {
              rawCells.push({
                ref: curCell.ref,
                row: curCell.row,
                col: curCell.col,
                type: curCell.type,
                styleIdx: curCell.styleIdx,
                hasF: curCell.hasF,
                fType: curCell.fType,
                fSi: curCell.fSi,
                rawF,
                hasCachedValue,
                value,
                isNumeric,
              });
            }
            curCell = null;
          }
        },
      });
    }

    const cells = rawCells.map((c) => {
      let resolvedF = c.rawF;
      if (c.hasF && c.fType === 'shared' && !resolvedF && c.fSi !== '' && sharedMasters.has(c.fSi)) {
        const master = sharedMasters.get(c.fSi);
        resolvedF = shiftSharedFormula(master.formula, c.row - master.row, c.col - master.col);
      }
      const isDataTable = c.hasF && c.fType === 'datatable';
      let isArrayOrTableChild = false;
      for (let bIdx = 0; bIdx < specialBoxes.length; bIdx += 1) {
        const b = specialBoxes[bIdx];
        if (c.row >= b.r1 && c.row <= b.r2 && c.col >= b.c1 && c.col <= b.c2) {
          if (b.kind === 'datatable' || !(c.row === b.masterRow && c.col === b.masterCol && c.hasF)) {
            isArrayOrTableChild = true;
            break;
          }
        }
      }
      return {
        ref: c.ref,
        row: c.row,
        col: c.col,
        type: c.type,
        styleIdx: c.styleIdx,
        hasF: c.hasF,
        isDataTable,
        isArrayOrTableChild,
        formula: resolvedF ? `=${resolvedF}` : null,
        hasCachedValue: c.hasCachedValue,
        value: c.value,
        isNumeric: c.isNumeric,
      };
    });
    sheets.push({ ...def, cells });
  }
  return { sheets, fullCalcOnLoad };
}

function safePercentDecode(str) {
  try {
    return decodeURIComponent(str);
  } catch {
    return String(str).replace(/%([0-9a-fA-F]{2})/g, (m, hex) => {
      const code = parseInt(hex, 16);
      return code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : m;
    });
  }
}

function redactExternalWorkbookHint(rawTarget) {
  let s = String(rawTarget || '').replace(/[\x00-\x1f\x7f]/g, '').trim();
  if (!s) return '[external-workbook]';
  s = s.split(/[?#]/, 1)[0].trim();
  if (!s) return '[external-workbook]';

  if (/^(?:\\\\|\/\/)/.test(s)) {
    const normUnc = safePercentDecode(s.replace(/\\/g, '/')).replace(/\\/g, '/');
    const parts = normUnc.split('/').filter(Boolean);
    if (parts.length >= 3) {
      return `UNC://.../${sliceCodepoints(parts[parts.length - 1], 48)}`;
    }
    return 'UNC://[redacted]';
  }

  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$/.exec(s);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    const restRaw = schemeMatch[2].replace(/\\/g, '/');
    if (scheme === 'http' || scheme === 'https') {
      if (!restRaw.startsWith('//')) return `${scheme}://[redacted]`;
      const afterSlashes = restRaw.slice(2);
      const slashIdx = afterSlashes.indexOf('/');
      const rawAuth = slashIdx === -1 ? afterSlashes : afterSlashes.slice(0, slashIdx);
      const rawPath = slashIdx === -1 ? '' : afterSlashes.slice(slashIdx + 1);
      const atIdx = rawAuth.lastIndexOf('@');
      const hostPort = atIdx === -1 ? rawAuth : rawAuth.slice(atIdx + 1);
      let host = hostPort;
      if (hostPort.startsWith('[')) {
        const closeB = hostPort.indexOf(']');
        host = closeB === -1 ? '' : hostPort.slice(0, closeB + 1).toLowerCase();
      } else {
        const colonIdx = hostPort.indexOf(':');
        host = (colonIdx === -1 ? hostPort : hostPort.slice(0, colonIdx)).toLowerCase();
      }
      if (!host) return `${scheme}://[redacted]`;
      const segs = safePercentDecode(rawPath).replace(/\\/g, '/').split('/').filter(Boolean);
      const base = segs.length > 0 ? segs[segs.length - 1] : '';
      return `${scheme}://${sliceCodepoints(host, 64)}${base ? `/.../${sliceCodepoints(base, 48)}` : ''}`;
    }
    if (scheme === 'file') {
      const decodedRest = safePercentDecode(restRaw).replace(/\\/g, '/');
      const leadSlashes = (/^\/+/.exec(decodedRest) || [''])[0].length;
      let segs = decodedRest.split('/').filter(Boolean);
      if (leadSlashes === 2 || leadSlashes >= 4) {
        if (segs.length === 0) return 'UNC://[redacted]';
        if (segs[0].toLowerCase() === 'localhost') {
          segs = segs.slice(1);
        } else {
          const tail = segs.length >= 3 ? segs[segs.length - 1] : '';
          if (tail && !tail.includes('@')) {
            return `UNC://.../${sliceCodepoints(tail, 48)}`;
          }
          return 'UNC://[redacted]';
        }
      }
      const base = segs.length > 0 ? segs[segs.length - 1] : '';
      if (!base || /^[A-Za-z]:$/.test(base) || base.includes('@')) return '[external-workbook]';
      return sliceCodepoints(base, 64);
    }
    if (scheme.length === 1) {
      const segs = safePercentDecode(s.replace(/\\/g, '/')).replace(/\\/g, '/').split('/').filter(Boolean);
      const base = segs.length > 0 ? segs[segs.length - 1] : '';
      if (!base || /^[A-Za-z]:$/.test(base) || base.includes('@')) return '[external-workbook]';
      return sliceCodepoints(base, 64);
    }
    if (restRaw.startsWith('//')) {
      const afterSlashes = restRaw.slice(2);
      const slashIdx = afterSlashes.indexOf('/');
      if (slashIdx === -1) return `${scheme}://[redacted]`;
      const segs = safePercentDecode(afterSlashes.slice(slashIdx + 1)).replace(/\\/g, '/').split('/').filter(Boolean);
      const base = segs.length > 0 ? segs[segs.length - 1] : '';
      return base && !base.includes('@') ? `${scheme}://.../${sliceCodepoints(base, 48)}` : `${scheme}://[redacted]`;
    }
    return `${scheme}://[redacted]`;
  }

  const segs = safePercentDecode(s.replace(/\\/g, '/')).replace(/\\/g, '/').split('/').filter(Boolean);
  const base = segs.length > 0 ? segs[segs.length - 1] : '';
  return base ? sliceCodepoints(base, 64) : '[external-workbook]';
}

export function collectExternalWorkbookLinks(partMap, stripInvisible = true) {
  const linkParts = [...partMap.keys()]
    .filter((p) => /^xl\/externallinks\/externallink\d+\.xml$/i.test(p))
    .sort(compareCodepoints);
  const links = [];
  for (const part of linkParts.slice(0, 50)) {
    const slash = part.lastIndexOf('/');
    const relsPath = `${part.slice(0, slash)}/_rels/${part.slice(slash + 1)}.rels`;
    const relsXml = getCleanXml(partMap, relsPath);
    let preferredTarget = '';
    let fallbackTarget = '';
    if (relsXml) {
      scanXmlLinear(relsXml, {
        onOpen(local, attrs) {
          if (local.toLowerCase() === 'relationship') {
            const rawTarget = String(attrs.Target || attrs.target || '').trim();
            if (!rawTarget) return;
            const rtype = String(attrs.Type || attrs.type || '').toLowerCase();
            if (!preferredTarget && rtype.includes('externallinkpath')) {
              preferredTarget = rawTarget;
            } else if (!fallbackTarget) {
              fallbackTarget = rawTarget;
            }
          }
        },
      });
    }
    const chosen = preferredTarget || fallbackTarget;
    const hint = chosen
      ? sanitizeText(redactExternalWorkbookHint(chosen), stripInvisible)
      : '[external-workbook]';
    links.push({ part, target_hint: hint });
  }
  return links;
}

export function parseWorkbookDefinedNames(partMap, sheets, stripInvisible, includeHidden = false) {
  const wbXml = getCleanXml(partMap, 'xl/workbook.xml');
  if (!wbXml) return { definedNames: [], hiddenSkipped: 0 };

  const allSheetNamesLower = new Map(sheets.map((s) => [s.name.toLowerCase(), s]));
  const rawNames = [];
  let cur = null;

  scanXmlLinear(wbXml, {
    onOpen(local, attrs, selfClosing) {
      if (local === 'definedName') {
        const name = sliceCodepoints(sanitizeText(attrs.name || '', stripInvisible).trim(), 120);
        const hidden = attrs.hidden !== undefined && isAttrTruthy(attrs.hidden);
        const localSheetId =
          attrs.localSheetId !== undefined && /^\d+$/.test(String(attrs.localSheetId).trim())
            ? Number(attrs.localSheetId)
            : null;
        if (name) {
          cur = { name, hidden, localSheetId, chunks: [] };
          if (selfClosing) {
            rawNames.push(cur);
            cur = null;
          }
        }
      }
    },
    onText(raw) {
      if (cur) cur.chunks.push(decodeXmlEntities(raw));
    },
    onClose(local) {
      if (local === 'definedName' && cur) {
        rawNames.push(cur);
        cur = null;
      }
    },
  });

  const definedNames = [];
  let hiddenSkipped = 0;

  for (const dn of rawNames.slice(0, 500)) {
    const formula = sanitizeText(dn.chunks.join('').trim(), stripInvisible).replace(/^=+/, '').trim();
    const scopeSheet =
      dn.localSheetId !== null && dn.localSheetId >= 0 && dn.localSheetId < sheets.length
        ? sheets[dn.localSheetId]
        : null;
    const scope = scopeSheet ? scopeSheet.name : 'workbook';
    const scrubbed = stripFormulaStringLiterals(formula);
    const hasRefErr = /#REF!/i.test(scrubbed);
    const isExternal = /\[[^\]]+\]/.test(scrubbed);
    const refs = extractFormulaRefs(formula, scopeSheet ? scopeSheet.name : (sheets[0] ? sheets[0].name : 'Sheet1'));

    let referencesHiddenSheet = false;
    const missingSheets = [];
    const resolvedRefs = [];

    for (const r of refs) {
      const targetSheets = [];
      if (r.endSheet !== undefined && r.endSheet !== null) {
        const s1 = allSheetNamesLower.get(r.sheet.toLowerCase());
        const s2 = allSheetNamesLower.get(r.endSheet.toLowerCase());
        if (!s1) missingSheets.push(r.sheet);
        if (!s2) missingSheets.push(r.endSheet);
        if (s1 && s2) {
          const lo = Math.min(s1.index, s2.index);
          const hi = Math.max(s1.index, s2.index);
          for (let si = lo; si <= hi; si += 1) {
            const tab = sheets[si];
            if (tab.state !== 'visible') referencesHiddenSheet = true;
            if (includeHidden || tab.state === 'visible') targetSheets.push(tab.name);
          }
        }
      } else if (r.explicitSheet) {
        const tab = allSheetNamesLower.get(r.sheet.toLowerCase());
        if (!tab) {
          missingSheets.push(r.sheet);
        } else {
          if (tab.state !== 'visible') referencesHiddenSheet = true;
          if (includeHidden || tab.state === 'visible') targetSheets.push(tab.name);
        }
      } else if (scopeSheet) {
        if (scopeSheet.state !== 'visible') referencesHiddenSheet = true;
        if (includeHidden || scopeSheet.state === 'visible') targetSheets.push(scopeSheet.name);
      }

      for (const sh of targetSheets) {
        const c1 = colNumToLetters(r.c1);
        const c2 = colNumToLetters(r.c2);
        if (!c1 || !c2) continue;
        const rangeStr = r.r1 === r.r2 && r.c1 === r.c2 ? `${sh}!${c1}${r.r1}` : `${sh}!${c1}${r.r1}:${c2}${r.r2}`;
        resolvedRefs.push({ sheet: sh, r1: r.r1, r2: r.r2, c1: r.c1, c2: r.c2, label: rangeStr });
      }
    }

    const fenced = dn.hidden || Boolean(scopeSheet && scopeSheet.state !== 'visible') || referencesHiddenSheet;
    if (!includeHidden && fenced) {
      hiddenSkipped += 1;
      definedNames.push({
        name: dn.name,
        scope,
        hidden_fenced: true,
        is_builtin: dn.name.startsWith('_xlnm.'),
      });
      continue;
    }

    let status = 'ok';
    if (hasRefErr) status = 'broken_ref';
    else if (missingSheets.length > 0) status = 'dangling_sheet';
    else if (isExternal) status = 'external';

    definedNames.push({
      name: dn.name,
      scope,
      hidden_fenced: false,
      is_builtin: dn.name.startsWith('_xlnm.'),
      formula: formula ? `=${formula}` : '',
      status,
      missing_sheets: [...new Set(missingSheets)],
      resolved_refs: resolvedRefs.slice(0, 20),
    });
  }

  return { definedNames, hiddenSkipped };
}

export function extractFormulaIdentifierTokens(formula) {
  const s = stripFormulaStringLiterals(String(formula || ''));
  const len = s.length;
  const tokens = [];
  const seen = new Set();
  const lastCloseBracket = s.lastIndexOf(']');
  let i = 0;

  while (i < len) {
    const ch = s[i];
    if (ch === '[') {
      if (i < lastCloseBracket) {
        const closeIdx = s.indexOf(']', i + 1);
        if (closeIdx !== -1) {
          i = closeIdx + 1;
          continue;
        }
      }
      i += 1;
      continue;
    }
    if (ch === "'") {
      const q = parseQuotedSheetAt(s, i);
      i = q.endPos;
      continue;
    }
    const prev = charBefore(s, i);
    if (!isFormulaIdentChar(prev) && prev !== '!' && prev !== '.') {
      const firstCh = charAtCp(s, i);
      if (firstCh && /^[\p{L}_]$/u.test(firstCh)) {
        const span = parseUnquotedSheetSpanAt(s, i);
        if (span) {
          const nxt = charAtCp(s, span.endPos);
          if (nxt !== '(' && nxt !== '!' && nxt !== ':') {
            const rawTok = span.text;
            const upper = rawTok.toUpperCase();
            if (upper !== 'TRUE' && upper !== 'FALSE' && !parseA1At(rawTok, 0)) {
              const key = rawTok.toLowerCase();
              if (!seen.has(key)) {
                seen.add(key);
                tokens.push(rawTok);
              }
            }
          }
          i = span.endPos;
          continue;
        }
      }
    }
    i += s.codePointAt(i) > 0xffff ? 2 : 1;
  }
  return tokens;
}

const DOCX_PAREN_DEF_RE =
  /\((?:(?:the|a|an|each,?\s+(?:a|an)|collectively,?(?:\s+the)?)\s+)?(?:"|\u201c)([A-Z][A-Za-z0-9 -]{1,48})(?:"|\u201d)\)/g;
const DOCX_INLINE_DEF_RE =
  /(?:"|\u201c)([A-Z][A-Za-z0-9 -]{1,48})(?:"|\u201d)\s+(?:shall\s+mean|means|is\s+defined\s+as|refers\s+to)\b/g;

function normalizeDefinedTermCandidate(raw) {
  const t = String(raw || '').trim();
  if (t.length < 2 || t.length > 48) return '';
  if (t.includes('  ')) return '';
  if (/^[0-9\s-]+$/.test(t)) return '';
  const words = t.split(/\s+/);
  if (words.length > 6) return '';
  return t;
}

function tokenizeFieldInstr(instr) {
  const s = String(instr || '').trim();
  const toks = [];
  let i = 0;
  const len = s.length;
  while (i < len && toks.length < 12) {
    while (i < len && /\s/.test(s[i])) i += 1;
    if (i >= len) break;
    if (s[i] === '"') {
      let j = i + 1;
      while (j < len && s[j] !== '"') j += 1;
      toks.push(s.slice(i + 1, j));
      i = j < len ? j + 1 : len;
    } else {
      let j = i;
      while (j < len && !/\s/.test(s[j])) j += 1;
      toks.push(s.slice(i, j));
      i = j;
    }
  }
  return toks;
}

function parseRefFieldInstr(instr) {
  const toks = tokenizeFieldInstr(instr);
  if (toks.length < 2) return null;
  const kind = toks[0].toUpperCase();
  if (kind !== 'REF' && kind !== 'PAGEREF') return null;
  for (let i = 1; i < toks.length; i += 1) {
    const tk = toks[i].trim();
    if (!tk || tk.startsWith('\\')) continue;
    return { kind, target: tk };
  }
  return null;
}

export function extractDocxRefsAndTerms(partMap, doc, { stripInvisible, includeHidden }) {
  const bookmarks = new Set();
  const hyperlinkAnchors = [];
  const fieldRefs = [];

  const docXml = getCleanXml(partMap, 'word/document.xml');
  if (docXml) {
    let delDepth = 0;
    let inRun = false;
    let inRPr = false;
    let runHidden = false;
    let inInstrText = false;
    const hlStack = [];
    const simpleFldStack = [];
    const fldStack = [];

    scanXmlLinear(docXml, {
      onOpen(local, attrs, selfClosing) {
        if ((local === 'del' || local === 'moveFrom') && !selfClosing) {
          delDepth += 1;
          if (hlStack.length > 0) hlStack[hlStack.length - 1].hadAnyRunOrDel = true;
          if (simpleFldStack.length > 0) simpleFldStack[simpleFldStack.length - 1].hadAnyRunOrDel = true;
        } else if (local === 'bookmarkStart') {
          if (includeHidden || delDepth === 0) {
            const nm = sanitizeText(String(attrs['w:name'] || attrs.name || ''), stripInvisible).trim();
            if (nm) bookmarks.add(nm);
          }
        } else if (local === 'hyperlink') {
          const anc = sanitizeText(String(attrs['w:anchor'] || attrs.anchor || ''), stripInvisible).trim();
          const entry = {
            anchor: anc,
            inDeleted: delDepth > 0,
            hadAnyRunOrDel: false,
            visibleRunCount: 0,
          };
          if (selfClosing) {
            if (anc && anc.toLowerCase() !== '_top' && (includeHidden || !entry.inDeleted)) {
              hyperlinkAnchors.push(anc);
            }
          } else {
            hlStack.push(entry);
          }
        } else if (local === 'fldSimple') {
          const instr = String(attrs['w:instr'] || attrs.instr || '');
          const parsedRaw = parseRefFieldInstr(instr);
          const cleanTarget = parsedRaw ? sanitizeText(parsedRaw.target, stripInvisible).trim() : '';
          const parsed = parsedRaw && cleanTarget && cleanTarget.toLowerCase() !== '_top'
            ? { kind: parsedRaw.kind, target: cleanTarget }
            : null;
          const entry = {
            parsed,
            inDeleted: delDepth > 0,
            hadAnyRunOrDel: false,
            visibleRunCount: 0,
          };
          if (selfClosing) {
            if (parsed && (includeHidden || !entry.inDeleted)) {
              fieldRefs.push(parsed);
            }
          } else {
            simpleFldStack.push(entry);
          }
        } else if (local === 'r') {
          inRun = !selfClosing;
          runHidden = false;
          if (hlStack.length > 0) {
            const cur = hlStack[hlStack.length - 1];
            cur.hadAnyRunOrDel = true;
            if (selfClosing && delDepth === 0) cur.visibleRunCount += 1;
          }
          if (simpleFldStack.length > 0) {
            const cur = simpleFldStack[simpleFldStack.length - 1];
            cur.hadAnyRunOrDel = true;
            if (selfClosing && delDepth === 0) cur.visibleRunCount += 1;
          }
        } else if (inRun && local === 'rPr' && !selfClosing) {
          inRPr = true;
        } else if (inRPr && (local === 'vanish' || local === 'webHidden')) {
          const val = attrs['w:val'] !== undefined ? attrs['w:val'] : attrs.val;
          if (isAttrTruthy(val)) runHidden = true;
        } else if (local === 'fldChar') {
          const ftype = String(attrs['w:fldCharType'] || attrs.fldCharType || '').trim().toLowerCase();
          if (ftype === 'begin' && fldStack.length < 16) {
            fldStack.push({
              instrChunks: [],
              inResult: false,
              inDeleted: delDepth > 0,
              hadInstrRun: false,
              visibleInstrRun: false,
            });
          } else if (ftype === 'separate' && fldStack.length > 0) {
            fldStack[fldStack.length - 1].inResult = true;
          } else if (ftype === 'end' && fldStack.length > 0) {
            const top = fldStack.pop();
            if (includeHidden || (!top.inDeleted && (!top.hadInstrRun || top.visibleInstrRun))) {
              const parsed = parseRefFieldInstr(top.instrChunks.join(''));
              if (parsed) {
                const cleanTarget = sanitizeText(parsed.target, stripInvisible).trim();
                if (cleanTarget && cleanTarget.toLowerCase() !== '_top') {
                  fieldRefs.push({ kind: parsed.kind, target: cleanTarget });
                }
              }
            }
          }
        } else if (local === 'instrText' && !selfClosing && fldStack.length > 0) {
          const top = fldStack[fldStack.length - 1];
          if (!top.inResult) {
            inInstrText = true;
            top.hadInstrRun = true;
            if (delDepth === 0 && !runHidden) top.visibleInstrRun = true;
          }
        }
      },
      onText(raw) {
        if (inInstrText && fldStack.length > 0) {
          fldStack[fldStack.length - 1].instrChunks.push(decodeXmlEntities(raw));
        }
      },
      onClose(local) {
        if (local === 'instrText') {
          inInstrText = false;
        } else if (local === 'rPr') {
          inRPr = false;
        } else if (local === 'r') {
          if (inRun && delDepth === 0 && !runHidden) {
            if (hlStack.length > 0) hlStack[hlStack.length - 1].visibleRunCount += 1;
            if (simpleFldStack.length > 0) simpleFldStack[simpleFldStack.length - 1].visibleRunCount += 1;
          }
          inRun = false;
          runHidden = false;
        } else if (local === 'del' || local === 'moveFrom') {
          if (delDepth > 0) delDepth -= 1;
        } else if (local === 'hyperlink' && hlStack.length > 0) {
          const entry = hlStack.pop();
          if (entry.anchor && entry.anchor.toLowerCase() !== '_top') {
            if (includeHidden || (!entry.inDeleted && (!entry.hadAnyRunOrDel || entry.visibleRunCount > 0))) {
              hyperlinkAnchors.push(entry.anchor);
            }
          }
        } else if (local === 'fldSimple' && simpleFldStack.length > 0) {
          const entry = simpleFldStack.pop();
          if (entry.parsed) {
            if (includeHidden || (!entry.inDeleted && (!entry.hadAnyRunOrDel || entry.visibleRunCount > 0))) {
              fieldRefs.push(entry.parsed);
            }
          }
        }
      },
    });
  }

  // Extract quoted defined terms from visible paragraphs (strictly O(N), zero nested quantifiers)
  const termMap = new Map();
  for (const p of doc.paragraphs || []) {
    const txt = String(p.text || '');
    if (!txt) continue;
    const seenInPara = new Set();
    const scanRe = (re) => {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(txt)) !== null) {
        const term = normalizeDefinedTermCandidate(m[1]);
        if (!term) continue;
        const key = term.toLowerCase();
        if (seenInPara.has(key)) continue;
        seenInPara.add(key);
        if (!termMap.has(key) && termMap.size < 200) {
          termMap.set(key, {
            term: sliceCodepoints(sanitizeText(term, stripInvisible), 60),
            definitions: [],
            usages: [],
            usage_count: 0,
            duplicate_definition: false,
          });
        }
        const rec = termMap.get(key);
        if (rec && rec.definitions.length < 20) {
          rec.definitions.push(`para:${p.para_index}`);
        }
      }
    };
    scanRe(DOCX_PAREN_DEF_RE);
    scanRe(DOCX_INLINE_DEF_RE);
  }

  // Single-pass combined regex scan across paragraphs & tables (O(N), accurate usage_count)
  const definedTerms = [...termMap.values()].sort((a, b) => compareCodepoints(a.term, b.term));
  if (definedTerms.length > 0) {
    const byExactTerm = new Map();
    const defSets = new Map();
    for (const rec of definedTerms) {
      byExactTerm.set(rec.term, rec);
      defSets.set(rec.term, new Set(rec.definitions));
      rec.duplicate_definition = rec.definitions.length > 1;
    }
    const orderedTerms = definedTerms
      .map((r) => r.term)
      .filter(Boolean)
      .sort((a, b) => b.length - a.length || compareCodepoints(a, b));
    if (orderedTerms.length > 0) {
      const combined = orderedTerms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
      const allTermsRe = new RegExp(`(?<![A-Za-z0-9_])(?:${combined})(?![A-Za-z0-9_])`, 'g');

      for (const p of doc.paragraphs || []) {
        const txt = String(p.text || '');
        if (!txt) continue;
        const anchor = `para:${p.para_index}`;
        const hitTerms = new Set();
        allTermsRe.lastIndex = 0;
        let m;
        while ((m = allTermsRe.exec(txt)) !== null) {
          hitTerms.add(m[0]);
        }
        for (const t of hitTerms) {
          const rec = byExactTerm.get(t);
          if (!rec || defSets.get(t).has(anchor)) continue;
          rec.usage_count += 1;
          if (rec.usages.length < 50) rec.usages.push(anchor);
        }
      }

      for (const tbl of doc.tables || []) {
        const anchor = `tbl:${tbl.table_index}`;
        const hitTerms = new Set();
        for (const row of tbl.rows || []) {
          for (const cell of row) {
            const cTxt = String(cell || '');
            if (!cTxt) continue;
            allTermsRe.lastIndex = 0;
            let m;
            while ((m = allTermsRe.exec(cTxt)) !== null) {
              hitTerms.add(m[0]);
            }
          }
        }
        for (const t of hitTerms) {
          const rec = byExactTerm.get(t);
          if (!rec) continue;
          rec.usage_count += 1;
          if (rec.usages.length < 50) rec.usages.push(anchor);
        }
      }
    }
  }

  // Footnotes / endnotes counts
  const countNoteItems = (partPath, tagName) => {
    const xml = getCleanXml(partMap, partPath);
    if (!xml) return 0;
    let cnt = 0;
    scanXmlLinear(xml, {
      onOpen(local, attrs) {
        if (local === tagName) {
          const tp = String(attrs['w:type'] || attrs.type || '').toLowerCase();
          if (tp !== 'separator' && tp !== 'continuationseparator') cnt += 1;
        }
      },
    });
    return cnt;
  };

  return {
    bookmarks,
    hyperlinkAnchors,
    fieldRefs,
    definedTerms,
    footnotesCount: countNoteItems('word/footnotes.xml', 'footnote'),
    endnotesCount: countNoteItems('word/endnotes.xml', 'endnote'),
  };
}

export function extractPptxSlideDiagnostics(partMap, deck, { stripInvisible, includeHidden }) {
  const slideByPathLower = new Map();
  for (const s of deck.slides || []) {
    if (s.part_path) slideByPathLower.set(normalizeZipPath(s.part_path).toLowerCase(), s);
  }
  const eligibleSlides = (deck.slides || []).filter((s) => includeHidden || !s.hidden);
  const allFontFamilies = new Set();
  const slideGraph = [];
  const slideDiagnostics = [];

  for (const s of eligibleSlides) {
    const slidePath = s.part_path || '';
    const slideXml = getCleanXml(partMap, slidePath);
    const slash = slidePath.lastIndexOf('/');
    const relsPath =
      slash === -1
        ? `_rels/${slidePath}.rels`
        : `${slidePath.slice(0, slash)}/_rels/${slidePath.slice(slash + 1)}.rels`;
    const slideRels = parseRelsMap(partMap, relsPath);

    let imageCount = 0;
    let missingAltText = 0;
    let microTextRuns = 0;
    let minFontPt = null;
    const slideFonts = new Set();

    let inPic = false;
    let picHasAlt = false;
    let picDecorative = false;
    let inRun = false;
    let inRPr = false;
    let runSz = null;
    let runFont = '';
    let runTextChunks = [];
    let inT = false;

    if (slideXml) {
      scanXmlLinear(slideXml, {
        onOpen(local, attrs, selfClosing) {
          if (local === 'pic' && !selfClosing) {
            inPic = true;
            picHasAlt = false;
            picDecorative = false;
            imageCount += 1;
          } else if (inPic && local === 'cNvPr') {
            const descr = sanitizeText(String(attrs.descr || ''), stripInvisible).trim();
            const title = sanitizeText(String(attrs.title || ''), stripInvisible).trim();
            if (descr || title) picHasAlt = true;
          } else if (inPic && local === 'decorative') {
            const val = attrs.val;
            if (val !== undefined && isAttrTruthy(val)) picDecorative = true;
          } else if (local === 'r' && !selfClosing) {
            inRun = true;
            inRPr = false;
            runSz = null;
            runFont = '';
            runTextChunks = [];
          } else if (inRun && local === 'rPr') {
            const szRaw = String(attrs.sz || '').trim();
            if (/^\d+$/.test(szRaw)) {
              const szVal = Number(szRaw);
              if (szVal > 0 && szVal <= 400000) runSz = szVal;
            }
            if (!selfClosing) inRPr = true;
          } else if (inRPr && local === 'latin') {
            const tf = sanitizeText(String(attrs.typeface || ''), stripInvisible).trim();
            if (tf && !tf.startsWith('+')) runFont = sliceCodepoints(tf, 64);
          } else if (inRun && local === 't' && !selfClosing) {
            inT = true;
          }
        },
        onText(raw) {
          if (inRun && inT) runTextChunks.push(decodeXmlEntities(raw));
        },
        onClose(local) {
          if (local === 't') inT = false;
          else if (local === 'rPr') inRPr = false;
          else if (local === 'r' && inRun) {
            const txt = runTextChunks.join('').trim();
            if (txt.length > 0) {
              if (runSz !== null) {
                const pt = Math.round((runSz / 100) * 10) / 10;
                if (minFontPt === null || pt < minFontPt) minFontPt = pt;
                if (runSz < 1000) microTextRuns += 1;
              }
              if (runFont) {
                slideFonts.add(runFont);
                allFontFamilies.add(runFont);
              }
            }
            inRun = false;
            inRPr = false;
          } else if (local === 'pic' && inPic) {
            if (!picHasAlt && !picDecorative) missingAltText += 1;
            inPic = false;
          }
        },
      });
    }

    const outgoingLinks = [];
    const seenSlideTargets = new Set();
    for (const [, rel] of slideRels.entries()) {
      const isSlideRel = /\/slide$/i.test(rel.type || '');
      if (!isSlideRel) continue;
      if (String(rel.targetMode || '').toLowerCase() === 'external') continue;
      const targetNorm = normalizeZipPath(rel.target || '').toLowerCase();
      if (!targetNorm || seenSlideTargets.has(targetNorm)) continue;
      seenSlideTargets.add(targetNorm);
      const targetSlide = slideByPathLower.get(targetNorm);
      const resolved = Boolean(targetSlide) && partMap.has(targetNorm);
      const cleanFallback = sliceCodepoints(sanitizeText(String(rel.rawTarget || rel.target || ''), stripInvisible), 64);
      const edge = {
        from_slide: s.slide_number,
        from_anchor: s.anchor,
        to_slide: targetSlide ? targetSlide.slide_number : null,
        to_anchor: targetSlide ? targetSlide.anchor : cleanFallback,
        resolved,
      };
      outgoingLinks.push(edge);
      slideGraph.push(edge);
    }

    slideDiagnostics.push({
      slide_number: s.slide_number,
      anchor: s.anchor,
      title: s.title,
      image_count: imageCount,
      missing_alt_text_images: missingAltText,
      min_font_pt: minFontPt,
      micro_text_runs: microTextRuns,
      font_families: [...slideFonts].sort(compareCodepoints),
      outgoing_links: outgoingLinks,
    });
  }

  return {
    eligibleSlides,
    hiddenSlidesSkipped: (deck.slides || []).length - eligibleSlides.length,
    fontFamilies: [...allFontFamilies].sort(compareCodepoints),
    slideGraph,
    slideDiagnostics,
  };
}

function findCircularCycles(adj) {
  // Iterative 3-color DFS (0=unvisited, 1=in-stack, 2=done)
  const color = new Map();
  const cycles = [];
  const seenKeys = new Set();

  const nodes = [...adj.keys()].sort(compareCodepoints);
  for (const start of nodes) {
    if (cycles.length >= MAX_CYCLES) break;
    if ((color.get(start) || 0) !== 0) continue;

    const stack = [{ node: start, idx: 0 }];
    const pathNodes = [start];
    const pathPos = new Map([[start, 0]]);
    color.set(start, 1);

    while (stack.length > 0 && cycles.length < MAX_CYCLES) {
      const top = stack[stack.length - 1];
      const neighbors = adj.get(top.node) || [];
      if (top.idx < neighbors.length) {
        const nxt = neighbors[top.idx];
        top.idx += 1;
        const c = color.get(nxt) || 0;
        if (c === 0) {
          color.set(nxt, 1);
          pathPos.set(nxt, pathNodes.length);
          pathNodes.push(nxt);
          stack.push({ node: nxt, idx: 0 });
        } else if (c === 1 && pathPos.has(nxt)) {
          const cyc = pathNodes.slice(pathPos.get(nxt));
          // Canonicalize cycle rotation by code-point smallest node (matches Python str ordering)
          let minIdx = 0;
          for (let k = 1; k < cyc.length; k += 1) {
            if (compareCodepoints(cyc[k], cyc[minIdx]) < 0) minIdx = k;
          }
          const canon = [...cyc.slice(minIdx), ...cyc.slice(0, minIdx)];
          const key = canon.join('->');
          if (!seenKeys.has(key)) {
            seenKeys.add(key);
            cycles.push([...canon, canon[0]]);
          }
        }
      } else {
        stack.pop();
        pathNodes.pop();
        pathPos.delete(top.node);
        color.set(top.node, 2);
      }
    }
  }
  return cycles;
}

function verifyXlsx(partMap, { stripInvisible, includeHidden }) {
  const wb = parseXlsxForVerify(partMap, stripInvisible, includeHidden);
  const checks = [];
  const allSheetNamesLower = new Map(wb.sheets.map((s) => [s.name.toLowerCase(), s.name]));
  const sheetIndexLower = new Map(wb.sheets.map((s, idx) => [s.name.toLowerCase(), idx]));
  const eligibleSheets = wb.sheets.filter((s) => includeHidden || s.state === 'visible');
  const hiddenSheetsSkipped = wb.sheets.length - eligibleSheets.length;

  let formulaCellsCount = 0;
  let formulaErrorsCount = 0;
  let missingCacheCount = 0;
  let danglingSheetRefsCount = 0;
  let hardcodedOverridesCount = 0;
  let patternBreaksCount = 0;
  let volatileFormulasCount = 0;

  const adj = new Map();
  let graphNodesCount = 0;
  const pushCheck = (entry) => {
    if (checks.length < MAX_RAW_CHECKS) checks.push(entry);
  };

  for (const sheet of eligibleSheets) {
    const cellByKey = new Map();
    const byCol = new Map();
    const byRow = new Map();

    for (const cell of sheet.cells) {
      cellByKey.set(cell.ref, cell);
      if (!byCol.has(cell.col)) byCol.set(cell.col, []);
      byCol.get(cell.col).push(cell);
      if (!byRow.has(cell.row)) byRow.set(cell.row, []);
      byRow.get(cell.row).push(cell);
    }

    for (const cell of sheet.cells) {
      const nodeId = `${sheet.name}!${cell.ref}`;
      const isErr = cell.type === 'e' || FORMULA_ERR_RE.test(cell.value);
      const scrubbedFormula = cell.hasF && cell.formula ? stripFormulaStringLiterals(cell.formula) : '';
      const hasFormulaRefError = Boolean(scrubbedFormula && /#REF!/i.test(scrubbedFormula));

      let precedents = [];
      if (cell.hasF && cell.formula) {
        formulaCellsCount += 1;
        const refs = extractFormulaRefs(cell.formula, sheet.name);
        const edgeSet = new Set();
        const danglingSeen = new Set();

        for (const r of refs) {
          const targetSheets = [];
          if (r.endSheet !== undefined && r.endSheet !== null) {
            const startLow = r.sheet.toLowerCase();
            const endLow = r.endSheet.toLowerCase();
            const missingEndpoints = [];
            if (!allSheetNamesLower.has(startLow)) missingEndpoints.push(r.sheet);
            if (!allSheetNamesLower.has(endLow)) missingEndpoints.push(r.endSheet);
            for (const miss of missingEndpoints) {
              const ml = miss.toLowerCase();
              if (!danglingSeen.has(ml)) {
                danglingSeen.add(ml);
                danglingSheetRefsCount += 1;
                pushCheck({
                  rule_id: 'SOPHON-VERIFY-004',
                  severity: 'error',
                  category: 'formula_graph',
                  anchor: `sheet:${sheet.name}!${cell.ref}`,
                  message: `Formula references non-existent worksheet "${sliceCodepoints(miss, 80)}".`,
                  evidence: {
                    formula: truncateTextByTokens(cell.formula, 40).text,
                    missing_sheet: sliceCodepoints(miss, 80),
                  },
                });
              }
            }
            if (missingEndpoints.length > 0) continue;
            const i1 = sheetIndexLower.get(startLow);
            const i2 = sheetIndexLower.get(endLow);
            const lo = Math.min(i1, i2);
            const hi = Math.max(i1, i2);
            for (let si = lo; si <= hi; si += 1) {
              const tab = wb.sheets[si];
              if (includeHidden || tab.state === 'visible') targetSheets.push(tab.name);
            }
          } else {
            const targetLower = r.sheet.toLowerCase();
            if (r.explicitSheet && !allSheetNamesLower.has(targetLower)) {
              if (!danglingSeen.has(targetLower)) {
                danglingSeen.add(targetLower);
                danglingSheetRefsCount += 1;
                pushCheck({
                  rule_id: 'SOPHON-VERIFY-004',
                  severity: 'error',
                  category: 'formula_graph',
                  anchor: `sheet:${sheet.name}!${cell.ref}`,
                  message: `Formula references non-existent worksheet "${sliceCodepoints(r.sheet, 80)}".`,
                  evidence: {
                    formula: truncateTextByTokens(cell.formula, 40).text,
                    missing_sheet: sliceCodepoints(r.sheet, 80),
                  },
                });
              }
              continue;
            }
            const targetIdx = sheetIndexLower.get(targetLower);
            const targetTab = targetIdx !== undefined ? wb.sheets[targetIdx] : null;
            if (r.explicitSheet && targetTab && !includeHidden && targetTab.state !== 'visible') {
              continue;
            }
            targetSheets.push(allSheetNamesLower.get(targetLower) || r.sheet);
          }

          const area = (r.r2 - r.r1 + 1) * (r.c2 - r.c1 + 1) * Math.max(1, targetSheets.length);
          for (const canonicalSheet of targetSheets) {
            if (area <= MAX_RANGE_EXPANSION) {
              for (let rr = r.r1; rr <= r.r2; rr += 1) {
                for (let cc = r.c1; cc <= r.c2; cc += 1) {
                  const colL = colNumToLetters(cc);
                  if (colL) edgeSet.add(`${canonicalSheet}!${colL}${rr}`);
                }
              }
            } else {
              const c1L = colNumToLetters(r.c1);
              const c2L = colNumToLetters(r.c2);
              if (c1L) edgeSet.add(`${canonicalSheet}!${c1L}${r.r1}`);
              if (c2L) edgeSet.add(`${canonicalSheet}!${c2L}${r.r2}`);
            }
          }
        }
        precedents = [...edgeSet].sort(compareCodepoints);
        if (graphNodesCount < MAX_GRAPH_NODES) {
          adj.set(nodeId, precedents);
          graphNodesCount += 1;
        }

        if (!cell.hasCachedValue) {
          missingCacheCount += 1;
          pushCheck({
            rule_id: 'SOPHON-VERIFY-003',
            severity: wb.fullCalcOnLoad ? 'warning' : 'error',
            category: 'formula_integrity',
            anchor: `sheet:${sheet.name}!${cell.ref}`,
            message: wb.fullCalcOnLoad
              ? 'Formula cell has no cached <v> value (fullCalcOnLoad=1 is set, but static viewers see blank/0).'
              : 'Formula cell has no cached <v> value and workbook lacks fullCalcOnLoad="1" (stale-cache / zero-display risk).',
            evidence: {
              formula: truncateTextByTokens(cell.formula, 40).text,
              full_calc_on_load: wb.fullCalcOnLoad,
            },
          });
        }

        VOLATILE_FUNC_RE.lastIndex = 0;
        const volHits = new Set();
        let vm;
        while ((vm = VOLATILE_FUNC_RE.exec(scrubbedFormula)) !== null) {
          if (vm.index > 0 && isFormulaIdentChar(charBefore(scrubbedFormula, vm.index))) continue;
          volHits.add(vm[1].toUpperCase());
        }
        if (volHits.size > 0) {
          volatileFormulasCount += 1;
          const volSorted = [...volHits].sort(compareCodepoints);
          pushCheck({
            rule_id: 'SOPHON-VERIFY-006',
            severity: 'info',
            category: 'formula_graph',
            anchor: `sheet:${sheet.name}!${cell.ref}`,
            message: `Formula uses volatile function(s): ${volSorted.join(', ')}.`,
            evidence: {
              functions: volSorted,
              formula: truncateTextByTokens(cell.formula, 40).text,
            },
          });
        }
      }

      if (isErr || hasFormulaRefError) {
        formulaErrorsCount += 1;
        const errVal = isErr ? sliceCodepoints(cell.value, 24) : '#REF!';
        pushCheck({
          rule_id: 'SOPHON-VERIFY-001',
          severity: 'error',
          category: 'formula_integrity',
          anchor: `sheet:${sheet.name}!${cell.ref}`,
          message: isErr
            ? `Cached Excel formula error ${errVal} detected.`
            : 'Formula contains out-of-bounds or invalid #REF! error token.',
          evidence: {
            value: errVal,
            ...(cell.formula ? { formula: truncateTextByTokens(cell.formula, 40).text } : {}),
            ...(precedents.length > 0 ? { precedents: precedents.slice(0, 6) } : {}),
          },
        });
      }
    }

    // R1C1 Consistency Analysis (vertical columns + horizontal rows)
    const flaggedConsistency = new Set();
    const checkSeries = (groups, axis) => {
      for (const [, group] of [...groups.entries()].sort((a, b) => a[0] - b[0])) {
        const sorted = group.slice().sort((a, b) => (axis === 'column' ? a.row - b.row : a.col - b.col));
        // Filter to numeric or formula cells (exclude text headers, dataTable cells, and CSE array child spill cells)
        const dataCells = sorted.filter((c) => !c.isDataTable && !c.isArrayOrTableChild && (c.hasF || c.isNumeric));
        if (dataCells.length < 4) continue;

        const r1c1Counts = new Map();
        const r1c1ByRef = new Map();
        for (const c of dataCells) {
          if (c.hasF && c.formula) {
            const sig = normalizeFormulaToR1C1(c.formula, c.row, c.col);
            r1c1ByRef.set(c.ref, sig);
            r1c1Counts.set(sig, (r1c1Counts.get(sig) || 0) + 1);
          }
        }
        if (r1c1Counts.size === 0) continue;

        let domSig = '';
        let domCount = 0;
        for (const [sig, cnt] of r1c1Counts.entries()) {
          if (cnt > domCount || (cnt === domCount && compareCodepoints(sig, domSig) < 0)) {
            domSig = sig;
            domCount = cnt;
          }
        }
        const lastCell = dataCells[dataCells.length - 1];
        const hasDistinctEdgeSummary =
          Boolean(lastCell && lastCell.hasF) &&
          r1c1ByRef.get(lastCell.ref) !== domSig &&
          /^=?\s*(?:SUM|AVERAGE|SUBTOTAL|AGGREGATE)\s*\(/i.test(lastCell.formula || '');
        const effectiveSeriesLen = hasDistinctEdgeSummary ? dataCells.length - 1 : dataCells.length;
        if (domCount < 3 || effectiveSeriesLen < 4 || domCount / effectiveSeriesLen < 0.75) continue;

        for (let idx = 0; idx < dataCells.length; idx += 1) {
          const c = dataCells[idx];
          if (flaggedConsistency.has(c.ref)) continue;
          if (!c.hasF && c.isNumeric) {
            flaggedConsistency.add(c.ref);
            hardcodedOverridesCount += 1;
            pushCheck({
              rule_id: 'SOPHON-VERIFY-005',
              severity: 'warning',
              category: 'formula_integrity',
              anchor: `sheet:${sheet.name}!${c.ref}`,
              message: `Hardcoded numeric plug (${sliceCodepoints(c.value, 32)}) breaks consistent ${axis} formula pattern (${domCount}/${effectiveSeriesLen} cells match).`,
              evidence: {
                kind: 'hardcoded_plug_override',
                axis,
                value: sliceCodepoints(c.value, 32),
                dominant_r1c1: truncateTextByTokens(domSig, 32).text,
                matching_cells: domCount,
                series_cells: effectiveSeriesLen,
              },
            });
          } else if (c.hasF && r1c1ByRef.get(c.ref) !== domSig) {
            // Allow summary total row/col at the very end (e.g. SUM at bottom/right) without false positive
            const isEdgeSummary = idx === dataCells.length - 1 && hasDistinctEdgeSummary;
            if (!isEdgeSummary) {
              flaggedConsistency.add(c.ref);
              patternBreaksCount += 1;
              pushCheck({
                rule_id: 'SOPHON-VERIFY-005',
                severity: 'warning',
                category: 'formula_integrity',
                anchor: `sheet:${sheet.name}!${c.ref}`,
                message: `Formula deviates from dominant ${axis} R1C1 pattern (${domCount}/${effectiveSeriesLen} cells match).`,
                evidence: {
                  kind: 'formula_pattern_break',
                  axis,
                  formula: truncateTextByTokens(c.formula || '', 40).text,
                  cell_r1c1: truncateTextByTokens(r1c1ByRef.get(c.ref) || '', 32).text,
                  dominant_r1c1: truncateTextByTokens(domSig, 32).text,
                },
              });
            }
          }
        }
      }
    };
    checkSeries(byCol, 'column');
    checkSeries(byRow, 'row');
  }

  // Circular reference cycle detection across eligible graph
  const cycles = findCircularCycles(adj);
  for (const cyc of cycles) {
    pushCheck({
      rule_id: 'SOPHON-VERIFY-002',
      severity: 'error',
      category: 'formula_graph',
      anchor: `sheet:${cyc[0]}`,
      message: `Circular formula reference cycle detected: ${cyc.slice(0, 8).join(' -> ')}${cyc.length > 8 ? ' -> ...' : ''}.`,
      evidence: {
        cycle: cyc.slice(0, 12),
        cycle_length: cyc.length - 1,
      },
    });
  }

  // SOPHON-VERIFY-011: Broken <definedNames> & External Workbook Links
  const { definedNames } = parseWorkbookDefinedNames(partMap, wb.sheets, stripInvisible, includeHidden);
  const externalWorkbooks = collectExternalWorkbookLinks(partMap, stripInvisible);
  let brokenDefinedNamesCount = 0;

  for (const dn of definedNames) {
    if (dn.hidden_fenced) continue;
    if (dn.status === 'broken_ref' || dn.status === 'dangling_sheet') {
      brokenDefinedNamesCount += 1;
      pushCheck({
        rule_id: 'SOPHON-VERIFY-011',
        severity: 'error',
        category: 'formula_graph',
        anchor: `name:${dn.name}`,
        message:
          dn.status === 'broken_ref'
            ? `Defined name "${dn.name}" (${dn.scope}) contains a broken #REF! reference.`
            : `Defined name "${dn.name}" (${dn.scope}) references non-existent worksheet(s): ${(dn.missing_sheets || []).join(', ')}.`,
        evidence: {
          defined_name: dn.name,
          scope: dn.scope,
          status: dn.status,
          formula: truncateTextByTokens(dn.formula || '', 40).text,
        },
      });
    }
  }
  if (externalWorkbooks.length > 0) {
    pushCheck({
      rule_id: 'SOPHON-VERIFY-011',
      severity: 'warning',
      category: 'formula_integrity',
      anchor: 'all',
      message: `Workbook links to ${externalWorkbooks.length} external workbook(s) (fragile offline / broken-link risk).`,
      evidence: {
        external_workbooks_count: externalWorkbooks.length,
        targets: externalWorkbooks.slice(0, 8).map((x) => x.target_hint),
      },
    });
  }

  return {
    summary: {
      sheets_inspected: eligibleSheets.length,
      hidden_sheets_skipped: hiddenSheetsSkipped,
      full_calc_on_load: wb.fullCalcOnLoad,
      formula_cells: formulaCellsCount,
      formula_graph_nodes: adj.size,
      formula_errors: formulaErrorsCount,
      circular_cycles: cycles.length,
      missing_formula_caches: missingCacheCount,
      dangling_sheet_refs: danglingSheetRefsCount,
      hardcoded_plug_overrides: hardcodedOverridesCount,
      formula_pattern_breaks: patternBreaksCount,
      volatile_formulas: volatileFormulasCount,
      broken_defined_names: brokenDefinedNamesCount,
      external_workbooks: externalWorkbooks.length,
    },
    checks,
  };
}

function findPlaceholdersInText(text, includePptxDefaults = false) {
  const hits = [];
  PLACEHOLDER_RE.lastIndex = 0;
  let m;
  while ((m = PLACEHOLDER_RE.exec(text)) !== null) {
    hits.push(m[1]);
    if (hits.length >= 10) break;
  }
  if (includePptxDefaults && hits.length < 10) {
    PPTX_DEFAULT_PLACEHOLDER_RE.lastIndex = 0;
    while ((m = PPTX_DEFAULT_PLACEHOLDER_RE.exec(text)) !== null) {
      hits.push(m[0]);
      if (hits.length >= 10) break;
    }
  }
  return hits;
}

function verifyDocx(partMap, audit, { stripInvisible, includeHidden }) {
  const doc = parseDocx(partMap, { stripInvisible, includeHidden });
  const checks = [];
  const pushCheck = (entry) => {
    if (checks.length < MAX_RAW_CHECKS) checks.push(entry);
  };

  let placeholderCount = 0;
  let headingSkipsCount = 0;
  let brokenBookmarksCount = 0;
  let raggedTablesCount = 0;

  let prevHeading = 0;
  for (const p of doc.paragraphs) {
    if (p.heading_level > 0) {
      if (prevHeading > 0 && p.heading_level > prevHeading + 1) {
        headingSkipsCount += 1;
        pushCheck({
          rule_id: 'SOPHON-VERIFY-009',
          severity: 'warning',
          category: 'structure',
          anchor: `para:${p.para_index}`,
          message: `Heading hierarchy skip from H${prevHeading} to H${p.heading_level}.`,
          evidence: {
            from_level: prevHeading,
            to_level: p.heading_level,
            heading_preview: truncateTextByTokens(p.text, 24).text,
          },
        });
      }
      prevHeading = p.heading_level;
    }

    const ph = findPlaceholdersInText(p.text, false);
    for (const token of ph) {
      placeholderCount += 1;
      pushCheck({
        rule_id: 'SOPHON-VERIFY-007',
        severity: 'error',
        category: 'placeholders',
        anchor: `para:${p.para_index}`,
        message: `Unresolved template placeholder "${sliceCodepoints(token, 60)}" found in paragraph.`,
        evidence: {
          placeholder: sliceCodepoints(token, 60),
          excerpt: truncateTextByTokens(p.text, 28).text,
        },
      });
    }
  }

  for (const tbl of doc.tables) {
    const expectedCols = tbl.rows[0] ? tbl.rows[0].length : 0;
    let raggedRow = -1;
    let nonEmptyCells = 0;
    for (let r = 0; r < tbl.rows.length; r += 1) {
      if (tbl.rows[r].length !== expectedCols && raggedRow === -1) raggedRow = r;
      for (let c = 0; c < tbl.rows[r].length; c += 1) {
        const cellText = String(tbl.rows[r][c] || '');
        if (cellText.trim()) nonEmptyCells += 1;
        const ph = findPlaceholdersInText(cellText, false);
        for (const token of ph) {
          placeholderCount += 1;
          pushCheck({
            rule_id: 'SOPHON-VERIFY-007',
            severity: 'error',
            category: 'placeholders',
            anchor: `tbl:${tbl.table_index}`,
            message: `Unresolved template placeholder "${sliceCodepoints(token, 60)}" found in table row ${r + 1}, col ${c + 1}.`,
            evidence: {
              row: r,
              col: c,
              placeholder: sliceCodepoints(token, 60),
            },
          });
        }
      }
    }
    if (nonEmptyCells === 0) {
      raggedTablesCount += 1;
      pushCheck({
        rule_id: 'SOPHON-VERIFY-009',
        severity: 'warning',
        category: 'structure',
        anchor: `tbl:${tbl.table_index}`,
        message: `Table tbl:${tbl.table_index} contains zero non-empty cells.`,
        evidence: { rows: tbl.rows.length, cols: expectedCols },
      });
    } else if (raggedRow !== -1) {
      raggedTablesCount += 1;
      pushCheck({
        rule_id: 'SOPHON-VERIFY-009',
        severity: 'warning',
        category: 'structure',
        anchor: `tbl:${tbl.table_index}`,
        message: `Ragged table column count at row ${raggedRow + 1} (expected ${expectedCols} columns, found ${tbl.rows[raggedRow].length}).`,
        evidence: { row: raggedRow, expected_cols: expectedCols, actual_cols: tbl.rows[raggedRow].length },
      });
    }
  }

  // Internal bookmark hyperlink, REF/PAGEREF field & quoted defined-term consistency checks (SOPHON-VERIFY-008 & 012)
  const docRefs = extractDocxRefsAndTerms(partMap, doc, { stripInvisible, includeHidden });
  const bookmarksLower = new Set([...docRefs.bookmarks].map((b) => b.toLowerCase()));
  const reportedBroken = new Set();
  for (const anc of docRefs.hyperlinkAnchors) {
    const ancLow = anc.toLowerCase();
    if (!bookmarksLower.has(ancLow) && !reportedBroken.has(ancLow)) {
      reportedBroken.add(ancLow);
      brokenBookmarksCount += 1;
      pushCheck({
        rule_id: 'SOPHON-VERIFY-008',
        severity: 'error',
        category: 'structure',
        anchor: 'all',
        message: `Internal hyperlink references missing bookmark "${sliceCodepoints(sanitizeText(anc, stripInvisible), 64)}".`,
        evidence: { missing_bookmark: sliceCodepoints(sanitizeText(anc, stripInvisible), 64) },
      });
    }
  }

  let brokenFieldRefsCount = 0;
  const reportedBrokenFields = new Set();
  for (const fr of docRefs.fieldRefs) {
    const targetLow = fr.target.toLowerCase();
    if (!bookmarksLower.has(targetLow)) {
      const fKey = `${fr.kind}:${targetLow}`;
      if (!reportedBrokenFields.has(fKey)) {
        reportedBrokenFields.add(fKey);
        brokenFieldRefsCount += 1;
        const cleanTarget = sliceCodepoints(sanitizeText(fr.target, stripInvisible), 64);
        pushCheck({
          rule_id: 'SOPHON-VERIFY-012',
          severity: 'error',
          category: 'structure',
          anchor: 'all',
          message: `Word ${fr.kind} cross-reference field targets missing bookmark "${cleanTarget}".`,
          evidence: { field_type: fr.kind, missing_bookmark: cleanTarget },
        });
      }
    }
  }

  let duplicateDefinedTermsCount = 0;
  for (const rec of docRefs.definedTerms) {
    if (rec.duplicate_definition) {
      duplicateDefinedTermsCount += 1;
      pushCheck({
        rule_id: 'SOPHON-VERIFY-012',
        severity: 'warning',
        category: 'consistency',
        anchor: rec.definitions[1] || 'all',
        message: `Duplicate definition for quoted term "${rec.term}" (defined at ${rec.definitions.slice(0, 4).join(', ')}).`,
        evidence: { term: rec.term, definitions: rec.definitions.slice(0, 6) },
      });
    }
  }

  const sig = audit.signals || {};
  const delCnt = Number(sig.tracked_deletions_count || 0);
  const insCnt = Number(sig.tracked_insertions_count || 0);
  const comCnt = Number(sig.comments_count || 0);
  if (delCnt > 0 || insCnt > 0) {
    pushCheck({
      rule_id: 'SOPHON-VERIFY-010',
      severity: 'warning',
      category: 'readiness',
      anchor: 'all',
      message: `Document retains unaccepted tracked changes (deletions=${delCnt}, insertions=${insCnt}).`,
      evidence: { tracked_deletions_count: delCnt, tracked_insertions_count: insCnt },
    });
  }
  if (comCnt > 0) {
    pushCheck({
      rule_id: 'SOPHON-VERIFY-010',
      severity: 'warning',
      category: 'readiness',
      anchor: 'comments',
      message: `Document retains ${comCnt} internal comment(s) prior to delivery.`,
      evidence: { comments_count: comCnt },
    });
  }

  return {
    summary: {
      paragraphs: doc.paragraphs.length,
      sections: doc.sections.length,
      tables: doc.tables.length,
      word_count: doc.wordCount,
      unresolved_placeholders: placeholderCount,
      heading_skips: headingSkipsCount,
      broken_bookmarks: brokenBookmarksCount,
      broken_field_refs: brokenFieldRefsCount,
      duplicate_defined_terms: duplicateDefinedTermsCount,
      ragged_or_empty_tables: raggedTablesCount,
      tracked_deletions: delCnt,
      tracked_insertions: insCnt,
      comments: comCnt,
    },
    checks,
  };
}

function verifyPptx(partMap, audit, { stripInvisible, includeHidden, maxWordsPerSlide, maxBulletsPerSlide }) {
  const deck = parsePptx(partMap, { stripInvisible });
  const checks = [];
  const pushCheck = (entry) => {
    if (checks.length < MAX_RAW_CHECKS) checks.push(entry);
  };

  const eligibleSlides = deck.slides.filter((s) => includeHidden || !s.hidden);
  const hiddenSlidesSkipped = deck.slides.length - eligibleSlides.length;

  let placeholderCount = 0;
  let missingTitleCount = 0;
  let emptySlidesCount = 0;
  let denseSlidesCount = 0;

  for (const s of eligibleSlides) {
    const combinedText = (s.paragraphs || []).join('\n');
    const words = combinedText ? combinedText.split(/\s+/).filter(Boolean).length : 0;
    const bulletCount = (s.paragraphs || []).length;

    if (words === 0 && s.table_count === 0) {
      emptySlidesCount += 1;
      pushCheck({
        rule_id: 'SOPHON-VERIFY-009',
        severity: 'warning',
        category: 'structure',
        anchor: s.anchor,
        message: `Slide ${s.slide_number} is empty (0 body words and 0 tables).`,
        evidence: { slide_number: s.slide_number },
      });
    } else {
      if (!s.title || s.title === `(Slide ${s.slide_number})`) {
        missingTitleCount += 1;
        pushCheck({
          rule_id: 'SOPHON-VERIFY-009',
          severity: 'warning',
          category: 'structure',
          anchor: s.anchor,
          message: `Slide ${s.slide_number} is missing a slide title.`,
          evidence: { slide_number: s.slide_number },
        });
      }
      if (words > maxWordsPerSlide || bulletCount > maxBulletsPerSlide) {
        denseSlidesCount += 1;
        pushCheck({
          rule_id: 'SOPHON-VERIFY-009',
          severity: 'warning',
          category: 'density',
          anchor: s.anchor,
          message: `Slide ${s.slide_number} exceeds executive density budget (words=${words}/${maxWordsPerSlide}, blocks=${bulletCount}/${maxBulletsPerSlide}).`,
          evidence: {
            slide_number: s.slide_number,
            word_count: words,
            max_words_per_slide: maxWordsPerSlide,
            block_count: bulletCount,
            max_bullets_per_slide: maxBulletsPerSlide,
          },
        });
      }
    }

    const ph = findPlaceholdersInText(combinedText, true);
    for (const token of ph) {
      placeholderCount += 1;
      pushCheck({
        rule_id: 'SOPHON-VERIFY-007',
        severity: 'error',
        category: 'placeholders',
        anchor: s.anchor,
        message: `Unresolved template placeholder "${sliceCodepoints(token, 60)}" on slide ${s.slide_number}.`,
        evidence: { slide_number: s.slide_number, placeholder: sliceCodepoints(token, 60) },
      });
    }
    for (let t = 0; t < (s.tables || []).length; t += 1) {
      const tbl = s.tables[t];
      for (let r = 0; r < tbl.length; r += 1) {
        for (let c = 0; c < tbl[r].length; c += 1) {
          const tph = findPlaceholdersInText(String(tbl[r][c] || ''), true);
          for (const token of tph) {
            placeholderCount += 1;
            pushCheck({
              rule_id: 'SOPHON-VERIFY-007',
              severity: 'error',
              category: 'placeholders',
              anchor: s.anchor,
              message: `Unresolved placeholder "${sliceCodepoints(token, 60)}" in slide ${s.slide_number} table.`,
              evidence: { slide_number: s.slide_number, table_index: t, row: r, col: c, placeholder: sliceCodepoints(token, 60) },
            });
          }
        }
      }
    }
  }

  // SOPHON-VERIFY-013 & 014: Accessibility (WCAG alt-text, <10pt micro-text), brand font sprawl & broken slide-jump links
  const pptxDiag = extractPptxSlideDiagnostics(partMap, deck, { stripInvisible, includeHidden });
  let missingAltTextTotal = 0;
  let microTextSlidesCount = 0;
  let brokenSlideLinksCount = 0;

  for (const sd of pptxDiag.slideDiagnostics) {
    if (sd.missing_alt_text_images > 0) {
      missingAltTextTotal += sd.missing_alt_text_images;
      pushCheck({
        rule_id: 'SOPHON-VERIFY-013',
        severity: 'warning',
        category: 'accessibility',
        anchor: sd.anchor,
        message: `Slide ${sd.slide_number} has ${sd.missing_alt_text_images} image(s) missing WCAG alt-text (descr/title).`,
        evidence: { slide_number: sd.slide_number, missing_alt_text_images: sd.missing_alt_text_images, image_count: sd.image_count },
      });
    }
    if (sd.micro_text_runs > 0) {
      microTextSlidesCount += 1;
      pushCheck({
        rule_id: 'SOPHON-VERIFY-013',
        severity: 'warning',
        category: 'accessibility',
        anchor: sd.anchor,
        message: `Slide ${sd.slide_number} contains ${sd.micro_text_runs} unreadable micro-text run(s) below 10pt (min=${sd.min_font_pt}pt).`,
        evidence: { slide_number: sd.slide_number, micro_text_runs: sd.micro_text_runs, min_font_pt: sd.min_font_pt },
      });
    }
    for (const edge of sd.outgoing_links) {
      if (!edge.resolved) {
        brokenSlideLinksCount += 1;
        pushCheck({
          rule_id: 'SOPHON-VERIFY-014',
          severity: 'error',
          category: 'structure',
          anchor: sd.anchor,
          message: `Slide ${sd.slide_number} has a broken internal slide-jump hyperlink to "${edge.to_anchor}".`,
          evidence: { slide_number: sd.slide_number, broken_target: edge.to_anchor },
        });
      }
    }
  }
  if (pptxDiag.fontFamilies.length > 3) {
    pushCheck({
      rule_id: 'SOPHON-VERIFY-014',
      severity: 'warning',
      category: 'brand',
      anchor: 'all',
      message: `Excessive font proliferation: ${pptxDiag.fontFamilies.length} distinct explicit font families across visible slides (recommended <= 3).`,
      evidence: { distinct_font_families: pptxDiag.fontFamilies.length, font_families: pptxDiag.fontFamilies.slice(0, 10) },
    });
  }

  const sig = audit.signals || {};
  const hiddenCnt = Number(sig.hidden_slides_count || 0);
  const notesCnt = Number(sig.speaker_notes_slides_count || 0);
  if (hiddenCnt > 0 || notesCnt > 0) {
    pushCheck({
      rule_id: 'SOPHON-VERIFY-010',
      severity: 'warning',
      category: 'readiness',
      anchor: 'all',
      message: `Deck retains hidden slides (${hiddenCnt}) or speaker notes (${notesCnt} slide(s)) — confirm before external sharing.`,
      evidence: { hidden_slides_count: hiddenCnt, speaker_notes_slides_count: notesCnt },
    });
  }

  return {
    summary: {
      slides_inspected: eligibleSlides.length,
      hidden_slides_skipped: hiddenSlidesSkipped,
      unresolved_placeholders: placeholderCount,
      missing_titles: missingTitleCount,
      empty_slides: emptySlidesCount,
      dense_slides: denseSlidesCount,
      missing_alt_text_images: missingAltTextTotal,
      micro_text_slides: microTextSlidesCount,
      distinct_font_families: pptxDiag.fontFamilies.length,
      broken_slide_links: brokenSlideLinksCount,
      speaker_notes_slides: notesCnt,
    },
    checks,
  };
}

function applyChecksTokenBudget(rawChecks, maxTokens) {
  const out = [];
  let usedTokens = 0;
  let truncated = false;

  for (const item of rawChecks) {
    const tentative = [...out, item];
    const cost = estimateTokens(tentative);
    if (cost > maxTokens && out.length > 0) {
      truncated = true;
      break;
    }
    if (cost > maxTokens) {
      const compact = {
        rule_id: item.rule_id,
        severity: item.severity,
        category: item.category,
        anchor: truncateTextByTokens(String(item.anchor || ''), Math.min(16, Math.max(4, Math.floor(maxTokens / 6)))).text,
        message: truncateTextByTokens(String(item.message || ''), Math.max(8, maxTokens - 36)).text,
      };
      let guard = 0;
      while (estimateTokens([compact]) > maxTokens && guard < 32) {
        guard += 1;
        if (compact.message.length > 0) {
          const cps = [...compact.message];
          compact.message = cps.length <= 1 ? '' : cps.slice(0, Math.floor(cps.length / 2)).join('');
        } else if (compact.anchor.length > 0) {
          const cps = [...compact.anchor];
          compact.anchor = cps.length <= 1 ? '' : cps.slice(0, Math.floor(cps.length / 2)).join('');
        } else {
          break;
        }
      }
      if (estimateTokens([compact]) <= maxTokens) {
        out.push(compact);
        usedTokens = estimateTokens(out);
      } else {
        usedTokens = estimateTokens(out);
      }
      truncated = true;
      break;
    }
    out.push(item);
    usedTokens = cost;
  }
  return { checksOut: out, usedTokens, truncated };
}

function clampIntOption(raw, fallback, minVal, maxVal) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  if (typeof raw !== 'number' && typeof raw !== 'string') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(Math.max(Math.floor(n), minVal), maxVal);
}

export function verifyOoxmlBuffer(buf, options = {}) {
  const safeOpts = options && typeof options === 'object' ? options : {};
  const maxTokens = clampMaxTokens('L2', safeOpts.max_tokens);
  const stripInvisible = safeOpts.strip_invisible_unicode !== false;
  const includeHidden = Boolean(safeOpts.include_hidden);
  const maxWordsPerSlide = clampIntOption(safeOpts.max_words_per_slide, DEFAULT_MAX_WORDS_PER_SLIDE, 30, 1000);
  const maxBulletsPerSlide = clampIntOption(safeOpts.max_bullets_per_slide, DEFAULT_MAX_BULLETS_PER_SLIDE, 3, 50);

  const etag = sha256Hex(buf);
  const audit = auditOoxmlBuffer(buf, {});
  const securitySummary = buildSecuritySummary(audit, { includeHidden });

  const invalidBase = {
    engine_version: VERIFY_ENGINE_VERSION,
    valid_ooxml_package: false,
    format: audit.format || 'unknown',
    bytes: Buffer.isBuffer(buf) ? buf.length : 0,
    etag_sha256: etag,
    content_trust: 'untrusted_document_data',
    security_notice: UNTRUSTED_NOTICE,
    sanitized_invisible_unicode: stripInvisible,
    include_hidden: includeHidden,
    passed: false,
    status: 'invalid',
    score: 0,
    security_summary: securitySummary,
  };

  if (!audit.valid_ooxml_package || !['docx', 'xlsx', 'pptx'].includes(audit.format)) {
    return {
      ...invalidBase,
      error: (audit.findings && audit.findings[0]) || 'Unsupported or invalid OOXML package.',
    };
  }
  if (audit.signals && (audit.signals.has_zip_slip || Number(audit.signals.duplicate_zip_entries_count || 0) > 0)) {
    return {
      ...invalidBase,
      format: audit.format,
      error: 'Archive rejected (fail-closed): Zip-Slip path traversal or duplicate ZIP entry shadowing detected.',
    };
  }

  const pkg = parseZipPackage(buf);
  const partMap = buildPartMap(pkg.xmlTexts);

  let result;
  if (audit.format === 'xlsx') {
    result = verifyXlsx(partMap, { stripInvisible, includeHidden });
  } else if (audit.format === 'docx') {
    result = verifyDocx(partMap, audit, { stripInvisible, includeHidden });
  } else {
    result = verifyPptx(partMap, audit, { stripInvisible, includeHidden, maxWordsPerSlide, maxBulletsPerSlide });
  }

  let errorCount = 0;
  let warningCount = 0;
  let infoCount = 0;
  for (const c of result.checks) {
    if (c.severity === 'error') errorCount += 1;
    else if (c.severity === 'warning') warningCount += 1;
    else infoCount += 1;
  }

  // Sort checks by severity (error -> warning -> info) preserving stable discovery order within tier
  const sevRank = { error: 0, warning: 1, info: 2 };
  const orderedChecks = result.checks
    .map((c, idx) => ({ c, idx }))
    .sort((a, b) => (sevRank[a.c.severity] ?? 3) - (sevRank[b.c.severity] ?? 3) || a.idx - b.idx)
    .map((x) => x.c);

  const { checksOut, usedTokens, truncated } = applyChecksTokenBudget(orderedChecks, maxTokens);
  const status = errorCount > 0 ? 'fail' : warningCount > 0 ? 'warning' : 'pass';
  const score = Math.max(0, 100 - errorCount * 15 - warningCount * 5);

  return {
    engine_version: VERIFY_ENGINE_VERSION,
    valid_ooxml_package: true,
    format: audit.format,
    bytes: buf.length,
    etag_sha256: etag,
    content_trust: 'untrusted_document_data',
    security_notice: UNTRUSTED_NOTICE,
    sanitized_invisible_unicode: stripInvisible,
    include_hidden: includeHidden,
    passed: errorCount === 0,
    status,
    score,
    summary: {
      ...result.summary,
      total_checks: orderedChecks.length,
      error_count: errorCount,
      warning_count: warningCount,
      info_count: infoCount,
    },
    budget: {
      max_tokens: maxTokens,
      returned_est_tokens: usedTokens,
      truncated: truncated || result.checks.length >= MAX_RAW_CHECKS,
    },
    security_summary: securitySummary,
    checks: checksOut,
  };
}

export {
  MAX_OOXML_BYTES,
  normalizeFormulaToR1C1,
  shiftSharedFormula,
  extractFormulaRefs,
  parseXlsxForVerify,
  compareCodepoints,
  colNumToLetters,
  parseCellRef,
  stripFormulaStringLiterals,
  getCleanXml,
  sanitizeText,
  sha256Hex,
  isAttrTruthy,
  FORMULA_ERR_RE,
};
