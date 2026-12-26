/**
 * Zero-dependency L3 Structural & Semantic OOXML (.docx / .xlsx / .pptx) Diff Engine (v1.4.0)
 *
 * Compares two versions of an Office document offline (before vs after) with:
 *   - DOCX: RSID/XML-noise-free paragraph LCS diff (added/removed/modified), table cell diffs,
 *     and comment diffs (isolating <w:del> & <w:vanish> by default unless include_hidden=true).
 *   - XLSX: Sheet add/remove/state-change diffs, cell value & formula diffs, explicit
 *     formula_hardcoded_override detection (formula overwritten by static literal), formula error
 *     regressions, and hidden/veryHidden sheet value redaction when include_hidden=false.
 *   - PPTX: Slide add/remove/visibility/title/body/table diffs and speaker-notes fencing.
 *   - Security Delta: compares security_summary before vs after and enumerates new_risks & risk_escalated.
 *   - Untrusted-data envelope, automatic invisible-Unicode sanitization, and strict max_tokens capping.
 *
 * MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
 */

import crypto from 'node:crypto';
import { OOXML_ENGINE_VERSION, MAX_OOXML_BYTES, auditOoxmlBuffer, parseZipPackage } from './ooxml-audit.mjs';
import {
  UNTRUSTED_NOTICE,
  estimateTokens,
  clampMaxTokens,
  truncateTextByTokens,
  buildPartMap,
  parseDocx,
  parseXlsx,
  parsePptx,
  buildSecuritySummary,
} from './ooxml-context.mjs';

export const DIFF_ENGINE_VERSION = OOXML_ENGINE_VERSION;

const RISK_RANK = { clean: 0, low: 1, medium: 2, high: 3, invalid: 4 };
const FORMULA_ERR_RE = /^#(?:REF!|DIV\/0!|VALUE!|NAME\?|N\/A|NUM!|NULL!)$/;
const MAX_LCS_ITEMS = 600;
const MAX_TABLE_CELL_DIFFS = 300;
const MAX_RAW_CHANGES = 1000;
const TRUNCATABLE_FIELDS = [
  'before',
  'after',
  'value_before',
  'value_after',
  'formula_before',
  'formula_after',
  'title',
  'author',
  'sheet_name',
  'anchor',
  'ref',
  'comment_id',
];

function sha256Hex(buf) {
  return Buffer.isBuffer(buf) && buf.length > 0 ? crypto.createHash('sha256').update(buf).digest('hex') : '';
}

function computeSecurityDelta(beforeAudit, afterAudit, includeHidden = false) {
  const b = buildSecuritySummary(beforeAudit, { includeHidden });
  const a = buildSecuritySummary(afterAudit, { includeHidden });
  const newRisks = [];

  if (!b.has_macros && a.has_macros) newRisks.push('macros_added');
  if (!b.has_dde_or_external_fields && a.has_dde_or_external_fields) newRisks.push('dde_or_external_fields_added');
  if (a.external_beacons_count > b.external_beacons_count) {
    newRisks.push(`external_beacons_increased (+${a.external_beacons_count - b.external_beacons_count})`);
  }
  if (!b.has_xml_dtd_or_xxe && a.has_xml_dtd_or_xxe) newRisks.push('xml_dtd_or_xxe_added');
  if (!b.has_zip_slip && a.has_zip_slip) newRisks.push('zip_slip_added');
  if (a.duplicate_zip_entries_count > b.duplicate_zip_entries_count) {
    newRisks.push(`duplicate_zip_entries_increased (+${a.duplicate_zip_entries_count - b.duplicate_zip_entries_count})`);
  }
  if (a.tracked_deletions_count > b.tracked_deletions_count) {
    newRisks.push(`tracked_deletions_increased (+${a.tracked_deletions_count - b.tracked_deletions_count})`);
  }
  if (!b.has_hidden_text && a.has_hidden_text) newRisks.push('hidden_text_added');
  if (a.very_hidden_sheets_count > b.very_hidden_sheets_count) {
    newRisks.push(`very_hidden_sheets_increased (+${a.very_hidden_sheets_count - b.very_hidden_sheets_count})`);
  }
  if (a.hidden_sheets_count > b.hidden_sheets_count) {
    newRisks.push(`hidden_sheets_increased (+${a.hidden_sheets_count - b.hidden_sheets_count})`);
  }
  if (a.hidden_slides_count > b.hidden_slides_count) {
    newRisks.push(`hidden_slides_increased (+${a.hidden_slides_count - b.hidden_slides_count})`);
  }
  if (a.speaker_notes_slides_count > b.speaker_notes_slides_count) {
    newRisks.push(`speaker_notes_increased (+${a.speaker_notes_slides_count - b.speaker_notes_slides_count})`);
  }
  if (a.comments_count > b.comments_count) {
    newRisks.push(`comments_increased (+${a.comments_count - b.comments_count})`);
  }
  if (a.formula_error_count > b.formula_error_count) {
    newRisks.push(`formula_errors_increased (+${a.formula_error_count - b.formula_error_count})`);
  }
  const bTags = (b.invisible_unicode_counts && b.invisible_unicode_counts.unicode_tag) || 0;
  const aTags = (a.invisible_unicode_counts && a.invisible_unicode_counts.unicode_tag) || 0;
  if (aTags > bTags) newRisks.push(`invisible_unicode_tags_increased (+${aTags - bTags})`);
  const bBidi = (b.invisible_unicode_counts && b.invisible_unicode_counts.bidi_control) || 0;
  const aBidi = (a.invisible_unicode_counts && a.invisible_unicode_counts.bidi_control) || 0;
  if (aBidi > bBidi) newRisks.push(`invisible_bidi_controls_increased (+${aBidi - bBidi})`);

  const riskBefore = b.risk_level || 'unknown';
  const riskAfter = a.risk_level || 'unknown';
  const riskEscalated = (RISK_RANK[riskAfter] ?? 0) > (RISK_RANK[riskBefore] ?? 0);

  return {
    risk_before: riskBefore,
    risk_after: riskAfter,
    risk_escalated: riskEscalated,
    new_risks: newRisks,
    before: b,
    after: a,
  };
}

function lcsDiffOps(aKeys, bKeys) {
  const m = aKeys.length;
  const n = bKeys.length;
  if (m > MAX_LCS_ITEMS || n > MAX_LCS_ITEMS) {
    const ops = [];
    const maxLen = Math.max(m, n);
    for (let i = 0; i < maxLen; i += 1) {
      if (i < m && i < n) {
        if (aKeys[i] === bKeys[i]) ops.push({ op: 'equal', i, j: i });
        else {
          ops.push({ op: 'remove', i });
          ops.push({ op: 'add', j: i });
        }
      } else if (i < m) {
        ops.push({ op: 'remove', i });
      } else {
        ops.push({ op: 'add', j: i });
      }
    }
    return ops;
  }

  const dp = Array.from({ length: m + 1 }, () => new Int32Array(n + 1));
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (aKeys[i] === bKeys[j]) dp[i][j] = dp[i + 1][j + 1] + 1;
      else dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
    }
  }

  const ops = [];
  let i = 0;
  let j = 0;
  while (i < m || j < n) {
    if (i < m && j < n && aKeys[i] === bKeys[j]) {
      ops.push({ op: 'equal', i, j });
      i += 1;
      j += 1;
    } else if (i < m && (j === n || dp[i + 1][j] >= dp[i][j + 1])) {
      ops.push({ op: 'remove', i });
      i += 1;
    } else {
      ops.push({ op: 'add', j });
      j += 1;
    }
  }
  return ops;
}

function diffDocx(beforeDoc, afterDoc, includeHidden) {
  const rawChanges = [];
  let paragraphsAdded = 0;
  let paragraphsRemoved = 0;
  let paragraphsModified = 0;
  let tableChanges = 0;
  let commentChanges = 0;

  const bParas = beforeDoc.paragraphs || [];
  const aParas = afterDoc.paragraphs || [];
  const ops = lcsDiffOps(
    bParas.map((p) => `${p.heading_level}|${p.text}`),
    aParas.map((p) => `${p.heading_level}|${p.text}`)
  );

  let idx = 0;
  while (idx < ops.length) {
    if (ops[idx].op === 'equal') {
      idx += 1;
      continue;
    }
    const removed = [];
    const added = [];
    while (idx < ops.length && ops[idx].op !== 'equal') {
      if (ops[idx].op === 'remove') removed.push(bParas[ops[idx].i]);
      else added.push(aParas[ops[idx].j]);
      idx += 1;
    }
    const paired = Math.min(removed.length, added.length);
    for (let k = 0; k < paired; k += 1) {
      paragraphsModified += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        rawChanges.push({
          kind: 'paragraph_modified',
          anchor: `para:${added[k].para_index}`,
          before_para_index: removed[k].para_index,
          after_para_index: added[k].para_index,
          heading_level_before: removed[k].heading_level,
          heading_level_after: added[k].heading_level,
          before: removed[k].text,
          after: added[k].text,
        });
      }
    }
    for (let k = paired; k < removed.length; k += 1) {
      paragraphsRemoved += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        rawChanges.push({
          kind: 'paragraph_removed',
          anchor: `para:${removed[k].para_index}`,
          before_para_index: removed[k].para_index,
          heading_level: removed[k].heading_level,
          before: removed[k].text,
        });
      }
    }
    for (let k = paired; k < added.length; k += 1) {
      paragraphsAdded += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        rawChanges.push({
          kind: 'paragraph_added',
          anchor: `para:${added[k].para_index}`,
          after_para_index: added[k].para_index,
          heading_level: added[k].heading_level,
          after: added[k].text,
        });
      }
    }
  }

  // Table diffs
  const bTables = beforeDoc.tables || [];
  const aTables = afterDoc.tables || [];
  const maxTables = Math.max(bTables.length, aTables.length);
  for (let t = 0; t < maxTables; t += 1) {
    const bt = bTables[t];
    const at = aTables[t];
    if (!bt && at) {
      tableChanges += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        rawChanges.push({
          kind: 'table_added',
          anchor: `tbl:${t}`,
          rows: at.rows.length,
          cols: at.rows[0] ? at.rows[0].length : 0,
        });
      }
      continue;
    }
    if (bt && !at) {
      tableChanges += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        rawChanges.push({
          kind: 'table_removed',
          anchor: `tbl:${t}`,
          rows: bt.rows.length,
          cols: bt.rows[0] ? bt.rows[0].length : 0,
        });
      }
      continue;
    }
    const maxRows = Math.max(bt.rows.length, at.rows.length);
    let perTableCount = 0;
    for (let r = 0; r < maxRows && perTableCount < MAX_TABLE_CELL_DIFFS; r += 1) {
      const br = bt.rows[r] || [];
      const ar = at.rows[r] || [];
      const maxCols = Math.max(br.length, ar.length);
      for (let c = 0; c < maxCols && perTableCount < MAX_TABLE_CELL_DIFFS; c += 1) {
        const bv = br[c] !== undefined ? String(br[c]) : '';
        const av = ar[c] !== undefined ? String(ar[c]) : '';
        if (bv !== av) {
          tableChanges += 1;
          perTableCount += 1;
          if (rawChanges.length < MAX_RAW_CHANGES) {
            rawChanges.push({
              kind: 'table_cell_changed',
              anchor: `tbl:${t}`,
              row: r,
              col: c,
              before: bv,
              after: av,
            });
          }
        }
      }
    }
  }

  // Comments diff (by id; body & author fenced by default unless includeHidden=true)
  const aMap = new Map((afterDoc.comments || []).map((c) => [String(c.id), c]));
  const seenIds = new Set();
  for (const c of beforeDoc.comments || []) {
    const id = String(c.id);
    seenIds.add(id);
    const ac = aMap.get(id);
    if (!ac) {
      commentChanges += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        rawChanges.push(
          includeHidden
            ? { kind: 'comment_removed', anchor: 'comments', comment_id: id, author: c.author, before: c.text }
            : { kind: 'comment_removed', anchor: 'comments', comment_id: id, hidden_data_omitted: true }
        );
      }
    } else if (c.text !== ac.text || c.author !== ac.author) {
      commentChanges += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        rawChanges.push(
          includeHidden
            ? {
                kind: 'comment_modified',
                anchor: 'comments',
                comment_id: id,
                author: ac.author,
                before: c.text,
                after: ac.text,
              }
            : { kind: 'comment_modified', anchor: 'comments', comment_id: id, hidden_data_omitted: true }
        );
      }
    }
  }
  for (const c of afterDoc.comments || []) {
    const id = String(c.id);
    if (!seenIds.has(id)) {
      commentChanges += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        rawChanges.push(
          includeHidden
            ? { kind: 'comment_added', anchor: 'comments', comment_id: id, author: c.author, after: c.text }
            : { kind: 'comment_added', anchor: 'comments', comment_id: id, hidden_data_omitted: true }
        );
      }
    }
  }

  return {
    summary: {
      total_changes: paragraphsAdded + paragraphsRemoved + paragraphsModified + tableChanges + commentChanges,
      paragraphs_added: paragraphsAdded,
      paragraphs_removed: paragraphsRemoved,
      paragraphs_modified: paragraphsModified,
      table_changes: tableChanges,
      comment_changes: commentChanges,
    },
    rawChanges,
  };
}

function buildSheetCellMap(sheet) {
  const map = new Map();
  for (const r of sheet.rows || []) {
    for (const c of r.cells || []) {
      const key = c.ref || `R${r.row}C${c.col}`;
      map.set(key, {
        ref: key,
        row: r.row,
        col: c.col,
        value: String(c.value ?? ''),
        formula: c.formula ? String(c.formula) : null,
      });
    }
  }
  return map;
}

function diffXlsx(beforeWb, afterWb, includeHidden) {
  const rawChanges = [];
  let sheetsAdded = 0;
  let sheetsRemoved = 0;
  let sheetStateChanges = 0;
  let cellValueChanges = 0;
  let formulaChanges = 0;
  let formulaHardcodedOverrides = 0;
  let formulaErrorsIntroduced = 0;
  let hiddenSheetsModifiedRedacted = 0;

  const bByKey = new Map();
  for (const s of beforeWb.sheets || []) bByKey.set(s.name.toLowerCase(), s);
  const aByKey = new Map();
  for (const s of afterWb.sheets || []) aByKey.set(s.name.toLowerCase(), s);

  const visited = new Set();

  const displaySheetMeta = (sheet) => {
    const redact = sheet.state !== 'visible' && !includeHidden;
    return {
      anchor: redact ? `sheet:${sheet.index}` : sheet.anchor,
      name: redact ? `[hidden#${sheet.index + 1}]` : sheet.name,
    };
  };

  for (const bSheet of beforeWb.sheets || []) {
    const key = bSheet.name.toLowerCase();
    visited.add(key);
    const aSheet = aByKey.get(key);
    if (!aSheet) {
      sheetsRemoved += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        const disp = displaySheetMeta(bSheet);
        rawChanges.push({
          kind: 'sheet_removed',
          anchor: disp.anchor,
          sheet_name: disp.name,
          state: bSheet.state,
          row_count: bSheet.state !== 'visible' && !includeHidden ? 0 : bSheet.row_count,
        });
      }
      continue;
    }

    const isHiddenFenced = (bSheet.state !== 'visible' || aSheet.state !== 'visible') && !includeHidden;
    const dispA = isHiddenFenced
      ? { anchor: `sheet:${aSheet.index}`, name: `[hidden#${aSheet.index + 1}]` }
      : displaySheetMeta(aSheet);

    if (bSheet.state !== aSheet.state) {
      sheetStateChanges += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        rawChanges.push({
          kind: 'sheet_state_changed',
          anchor: dispA.anchor,
          sheet_name: dispA.name,
          state_before: bSheet.state,
          state_after: aSheet.state,
        });
      }
    }

    if (isHiddenFenced) {
      const xmlChanged = (bSheet.raw_xml_sha256 || '') !== (aSheet.raw_xml_sha256 || '');
      if (xmlChanged) {
        hiddenSheetsModifiedRedacted += 1;
        if (rawChanges.length < MAX_RAW_CHANGES) {
          rawChanges.push({
            kind: 'hidden_sheet_modified',
            anchor: dispA.anchor,
            sheet_name: dispA.name,
            state_before: bSheet.state,
            state_after: aSheet.state,
            hidden_data_omitted: true,
          });
        }
      }
      continue;
    }

    const bCells = buildSheetCellMap(bSheet);
    const aCells = buildSheetCellMap(aSheet);
    const allKeys = new Set([...bCells.keys(), ...aCells.keys()]);
    const orderedKeys = [...allKeys].sort((k1, k2) => {
      const c1 = aCells.get(k1) || bCells.get(k1);
      const c2 = aCells.get(k2) || bCells.get(k2);
      if (c1.row !== c2.row) return c1.row - c2.row;
      if (c1.col !== c2.col) return c1.col - c2.col;
      return k1 < k2 ? -1 : k1 > k2 ? 1 : 0;
    });

    for (const ref of orderedKeys) {
      const bc = bCells.get(ref);
      const ac = aCells.get(ref);
      const bv = bc ? bc.value : '';
      const av = ac ? ac.value : '';
      const bf = bc ? bc.formula : null;
      const af = ac ? ac.formula : null;
      if (bv === av && bf === af) continue;

      const introducedError = FORMULA_ERR_RE.test(av) && !FORMULA_ERR_RE.test(bv);
      if (introducedError) formulaErrorsIntroduced += 1;

      if (bf && !af && av !== '') {
        formulaHardcodedOverrides += 1;
        if (rawChanges.length < MAX_RAW_CHANGES) {
          const entry = {
            kind: 'formula_hardcoded_override',
            anchor: `${aSheet.anchor}!${ref}`,
            sheet_name: aSheet.name,
            ref,
            formula_before: bf,
            value_before: bv,
            value_after: av,
          };
          if (introducedError) entry.introduced_error = true;
          rawChanges.push(entry);
        }
      } else if (bf !== af) {
        formulaChanges += 1;
        if (rawChanges.length < MAX_RAW_CHANGES) {
          const entry = {
            kind: 'cell_formula_changed',
            anchor: `${aSheet.anchor}!${ref}`,
            sheet_name: aSheet.name,
            ref,
            formula_before: bf,
            formula_after: af,
            value_before: bv,
            value_after: av,
          };
          if (introducedError) entry.introduced_error = true;
          rawChanges.push(entry);
        }
      } else {
        cellValueChanges += 1;
        if (rawChanges.length < MAX_RAW_CHANGES) {
          const entry = {
            kind: 'cell_value_changed',
            anchor: `${aSheet.anchor}!${ref}`,
            sheet_name: aSheet.name,
            ref,
            value_before: bv,
            value_after: av,
          };
          if (introducedError) entry.introduced_error = true;
          rawChanges.push(entry);
        }
      }
    }
  }

  for (const aSheet of afterWb.sheets || []) {
    const key = aSheet.name.toLowerCase();
    if (!visited.has(key)) {
      sheetsAdded += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        const disp = displaySheetMeta(aSheet);
        const redact = aSheet.state !== 'visible' && !includeHidden;
        rawChanges.push({
          kind: 'sheet_added',
          anchor: disp.anchor,
          sheet_name: disp.name,
          state: aSheet.state,
          row_count: redact ? 0 : aSheet.row_count,
          formula_count: redact ? 0 : aSheet.formula_count,
        });
      }
    }
  }

  const totalChanges =
    sheetsAdded +
    sheetsRemoved +
    sheetStateChanges +
    cellValueChanges +
    formulaChanges +
    formulaHardcodedOverrides +
    hiddenSheetsModifiedRedacted;

  return {
    summary: {
      total_changes: totalChanges,
      sheets_added: sheetsAdded,
      sheets_removed: sheetsRemoved,
      sheet_state_changes: sheetStateChanges,
      cell_value_changes: cellValueChanges,
      formula_changes: formulaChanges,
      formula_hardcoded_overrides: formulaHardcodedOverrides,
      formula_errors_introduced: formulaErrorsIntroduced,
      hidden_sheets_modified_redacted: hiddenSheetsModifiedRedacted,
    },
    rawChanges,
  };
}

function diffPptx(beforeDeck, afterDeck, includeHidden) {
  const rawChanges = [];
  let slidesAdded = 0;
  let slidesRemoved = 0;
  let slidesModified = 0;
  let visibilityChanges = 0;
  let speakerNotesChanges = 0;

  const bSlides = beforeDeck.slides || [];
  const aSlides = afterDeck.slides || [];
  const maxSlides = Math.max(bSlides.length, aSlides.length);

  for (let i = 0; i < maxSlides; i += 1) {
    const num = i + 1;
    const bs = bSlides[i];
    const as = aSlides[i];

    if (!bs && as) {
      slidesAdded += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        if (as.hidden && !includeHidden) {
          rawChanges.push({ kind: 'hidden_slide_added', anchor: as.anchor, slide_number: num, hidden_data_omitted: true });
        } else {
          rawChanges.push({
            kind: 'slide_added',
            anchor: as.anchor,
            slide_number: num,
            title: as.title,
            paragraphs_count: as.paragraphs.length,
            table_count: as.table_count,
          });
        }
      }
      continue;
    }
    if (bs && !as) {
      slidesRemoved += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        if (bs.hidden && !includeHidden) {
          rawChanges.push({ kind: 'hidden_slide_removed', anchor: bs.anchor, slide_number: num, hidden_data_omitted: true });
        } else {
          rawChanges.push({ kind: 'slide_removed', anchor: bs.anchor, slide_number: num, title: bs.title });
        }
      }
      continue;
    }

    if (bs.hidden !== as.hidden) {
      visibilityChanges += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        rawChanges.push({
          kind: 'slide_visibility_changed',
          anchor: as.anchor,
          slide_number: num,
          hidden_before: bs.hidden,
          hidden_after: as.hidden,
        });
      }
    }

    const bBody = (bs.paragraphs || []).join('\n');
    const aBody = (as.paragraphs || []).join('\n');
    const bTablesJson = JSON.stringify(bs.tables || []);
    const aTablesJson = JSON.stringify(as.tables || []);
    const bodyDiffers = bs.title !== as.title || bBody !== aBody || bTablesJson !== aTablesJson;

    if (bodyDiffers) {
      slidesModified += 1;
      if ((bs.hidden || as.hidden) && !includeHidden) {
        if (rawChanges.length < MAX_RAW_CHANGES) {
          rawChanges.push({ kind: 'hidden_slide_modified', anchor: as.anchor, slide_number: num, hidden_data_omitted: true });
        }
      } else {
        if (bs.title !== as.title && rawChanges.length < MAX_RAW_CHANGES) {
          rawChanges.push({ kind: 'slide_title_changed', anchor: as.anchor, slide_number: num, before: bs.title, after: as.title });
        }
        if (bBody !== aBody && rawChanges.length < MAX_RAW_CHANGES) {
          rawChanges.push({ kind: 'slide_body_changed', anchor: as.anchor, slide_number: num, before: bBody, after: aBody });
        }
        if (bTablesJson !== aTablesJson && rawChanges.length < MAX_RAW_CHANGES) {
          rawChanges.push({
            kind: 'slide_tables_changed',
            anchor: as.anchor,
            slide_number: num,
            before_table_count: bs.table_count,
            after_table_count: as.table_count,
          });
        }
      }
    }

    if ((bs.notes || '') !== (as.notes || '')) {
      speakerNotesChanges += 1;
      if (rawChanges.length < MAX_RAW_CHANGES) {
        if (!includeHidden) {
          rawChanges.push({ kind: 'speaker_notes_modified', anchor: as.notes_anchor, slide_number: num, hidden_data_omitted: true });
        } else {
          rawChanges.push({
            kind: 'speaker_notes_modified',
            anchor: as.notes_anchor,
            slide_number: num,
            before: bs.notes || '',
            after: as.notes || '',
          });
        }
      }
    }
  }

  return {
    summary: {
      total_changes: slidesAdded + slidesRemoved + slidesModified + visibilityChanges + speakerNotesChanges,
      slides_added: slidesAdded,
      slides_removed: slidesRemoved,
      slides_modified: slidesModified,
      visibility_changes: visibilityChanges,
      speaker_notes_changes: speakerNotesChanges,
    },
    rawChanges,
  };
}

function trimSingleChangeToBudget(entry, maxTokens) {
  const known = TRUNCATABLE_FIELDS.filter((k) => typeof entry[k] === 'string' && entry[k].length > 0);
  const dynamic = Object.keys(entry).filter(
    (k) => k !== 'kind' && !known.includes(k) && typeof entry[k] === 'string' && entry[k].length > 0
  );
  const active = [...known, ...dynamic];
  if (active.length === 0) return entry;

  const skeleton = { ...entry };
  for (const k of active) skeleton[k] = '';
  const overhead = estimateTokens(skeleton);
  let fieldCap = Math.max(4, Math.floor(Math.max(8, maxTokens - overhead) / active.length) - 2);

  let candidate = { ...entry };
  for (let pass = 0; pass < 10; pass += 1) {
    candidate = { ...entry };
    for (const k of active) {
      candidate[k] = fieldCap > 0 ? truncateTextByTokens(entry[k], fieldCap).text : '';
    }
    if (estimateTokens(candidate) <= maxTokens || fieldCap === 0) break;
    fieldCap = fieldCap <= 2 ? 0 : Math.max(1, Math.floor(fieldCap * 0.6));
  }
  return candidate;
}

function applyTokenBudget(rawChanges, maxTokens) {
  const changesOut = [];
  let usedTokens = 0;
  let truncated = false;

  for (const item of rawChanges) {
    let entry = item;
    const tentative = [...changesOut, entry];
    let totalCost = estimateTokens(tentative);
    if (totalCost > maxTokens && changesOut.length > 0) {
      truncated = true;
      break;
    }
    if (totalCost > maxTokens) {
      entry = trimSingleChangeToBudget(entry, Math.max(16, maxTokens - 2));
      totalCost = estimateTokens([entry]);
      truncated = true;
    }
    changesOut.push(entry);
    usedTokens = totalCost;
    if (truncated) break;
  }

  return { changesOut, usedTokens, truncated };
}

export function diffOoxmlBuffers(beforeBuf, afterBuf, options = {}) {
  const maxTokens = clampMaxTokens('L2', options.max_tokens);
  const stripInvisible = options.strip_invisible_unicode !== false;
  const includeHidden = Boolean(options.include_hidden);

  const beforeEtag = sha256Hex(beforeBuf);
  const afterEtag = sha256Hex(afterBuf);
  const beforeAudit = auditOoxmlBuffer(beforeBuf, {});
  const afterAudit = auditOoxmlBuffer(afterBuf, {});
  const securityDelta = computeSecurityDelta(beforeAudit, afterAudit, includeHidden);

  const invalidBase = {
    engine_version: DIFF_ENGINE_VERSION,
    level: 'L3',
    valid_ooxml_pair: false,
    before_etag_sha256: beforeEtag,
    after_etag_sha256: afterEtag,
    content_trust: 'untrusted_document_data',
    security_notice: UNTRUSTED_NOTICE,
    sanitized_invisible_unicode: stripInvisible,
    include_hidden: includeHidden,
    security_delta: securityDelta,
  };

  if (!beforeAudit.valid_ooxml_package || !['docx', 'xlsx', 'pptx'].includes(beforeAudit.format)) {
    return {
      ...invalidBase,
      format: beforeAudit.format || 'unknown',
      error: `Invalid or unsupported before OOXML package: ${(beforeAudit.findings && beforeAudit.findings[0]) || 'unsupported format'}`,
    };
  }
  if (!afterAudit.valid_ooxml_package || !['docx', 'xlsx', 'pptx'].includes(afterAudit.format)) {
    return {
      ...invalidBase,
      format: afterAudit.format || 'unknown',
      error: `Invalid or unsupported after OOXML package: ${(afterAudit.findings && afterAudit.findings[0]) || 'unsupported format'}`,
    };
  }
  if (beforeAudit.format !== afterAudit.format) {
    return {
      ...invalidBase,
      format: `${beforeAudit.format}_vs_${afterAudit.format}`,
      error: `Format mismatch: cannot diff before (${beforeAudit.format}) against after (${afterAudit.format}).`,
    };
  }
  if (
    (beforeAudit.signals && (beforeAudit.signals.has_zip_slip || Number(beforeAudit.signals.duplicate_zip_entries_count || 0) > 0)) ||
    (afterAudit.signals && (afterAudit.signals.has_zip_slip || Number(afterAudit.signals.duplicate_zip_entries_count || 0) > 0))
  ) {
    return {
      ...invalidBase,
      format: beforeAudit.format,
      error: 'Archive pair rejected (fail-closed): Zip-Slip path traversal or duplicate ZIP entry shadowing detected.',
    };
  }

  const format = beforeAudit.format;
  const base = {
    engine_version: DIFF_ENGINE_VERSION,
    level: 'L3',
    valid_ooxml_pair: true,
    format,
    identical_bytes: beforeEtag === afterEtag,
    before_etag_sha256: beforeEtag,
    after_etag_sha256: afterEtag,
    content_trust: 'untrusted_document_data',
    security_notice: UNTRUSTED_NOTICE,
    sanitized_invisible_unicode: stripInvisible,
    include_hidden: includeHidden,
    security_delta: securityDelta,
  };

  if (beforeEtag === afterEtag) {
    return {
      ...base,
      has_changes: false,
      budget: { max_tokens: maxTokens, returned_est_tokens: 0, truncated: false },
      summary: { total_changes: 0 },
      changes: [],
    };
  }

  const beforePartMap = buildPartMap(parseZipPackage(beforeBuf).xmlTexts);
  const afterPartMap = buildPartMap(parseZipPackage(afterBuf).xmlTexts);

  let diffResult;
  if (format === 'docx') {
    const bDoc = parseDocx(beforePartMap, { stripInvisible, includeHidden });
    const aDoc = parseDocx(afterPartMap, { stripInvisible, includeHidden });
    diffResult = diffDocx(bDoc, aDoc, includeHidden);
  } else if (format === 'xlsx') {
    const bWb = parseXlsx(beforePartMap, { stripInvisible, includeHidden });
    const aWb = parseXlsx(afterPartMap, { stripInvisible, includeHidden });
    diffResult = diffXlsx(bWb, aWb, includeHidden);
  } else {
    const bDeck = parsePptx(beforePartMap, { stripInvisible });
    const aDeck = parsePptx(afterPartMap, { stripInvisible });
    diffResult = diffPptx(bDeck, aDeck, includeHidden);
  }

  const { changesOut, usedTokens, truncated } = applyTokenBudget(diffResult.rawChanges, maxTokens);
  const hasChanges =
    diffResult.summary.total_changes > 0 ||
    securityDelta.new_risks.length > 0 ||
    securityDelta.risk_before !== securityDelta.risk_after;

  return {
    ...base,
    has_changes: hasChanges,
    budget: {
      max_tokens: maxTokens,
      returned_est_tokens: usedTokens,
      truncated: truncated || diffResult.rawChanges.length >= MAX_RAW_CHANGES,
    },
    summary: diffResult.summary,
    changes: changesOut,
  };
}

export { MAX_OOXML_BYTES };
