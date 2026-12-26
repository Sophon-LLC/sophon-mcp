/**
 * Zero-dependency Deterministic OOXML Lineage & Impact Tracer (v1.5.0)
 *
 * Traces intra-document provenance, formula precedents/dependents, named ranges, legal defined-term
 * consistency, cross-references, and presentation slide-link / brand / WCAG accessibility hygiene
 * across .xlsx, .docx, and .pptx offline with zero external dependencies.
 *
 * Enforces fail-closed Zip-Slip / duplicate ZIP rejection, strict include_hidden=false fencing,
 * untrusted_document_data isolation, invisible-Unicode sanitization, and strict Unicode-codepoint
 * max_tokens budgeting.
 *
 * MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
 */

import {
  OOXML_ENGINE_VERSION,
  MAX_OOXML_BYTES,
  auditOoxmlBuffer,
  parseZipPackage,
} from './ooxml-audit.mjs';
import {
  UNTRUSTED_NOTICE,
  estimateTokens,
  clampMaxTokens,
  truncateTextByTokens,
  sliceCodepoints,
  buildPartMap,
  parseDocx,
  parsePptx,
  buildSecuritySummary,
} from './ooxml-context.mjs';
import {
  parseXlsxForVerify,
  parseWorkbookDefinedNames,
  collectExternalWorkbookLinks,
  extractFormulaRefs,
  extractFormulaIdentifierTokens,
  extractDocxRefsAndTerms,
  extractPptxSlideDiagnostics,
  compareCodepoints,
  colNumToLetters,
  parseCellRef,
  sha256Hex,
  sanitizeText,
  FORMULA_ERR_RE,
} from './ooxml-verify.mjs';

export const TRACE_ENGINE_VERSION = OOXML_ENGINE_VERSION;

const MAX_RANGE_EXPANSION = 512;
const MAX_GRAPH_NODES = 10000;
const MAX_BFS_RESULTS = 200;
const DEFAULT_MAX_DEPTH = 3;

function clampInt(raw, fallback, minVal, maxVal) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  if (typeof raw !== 'number' && typeof raw !== 'string') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(Math.max(Math.floor(n), minVal), maxVal);
}

function parseXlsxTargetSpec(rawTarget, defaultSheetName) {
  let s = String(rawTarget || '').trim();
  if (!s) return null;
  if (/^sheet:/i.test(s)) s = s.slice(6).trim();
  if (/^name:/i.test(s)) {
    const nm = s.slice(5).trim();
    return nm ? { kind: 'defined_name', name: nm } : null;
  }
  const bangIdx = s.lastIndexOf('!');
  if (bangIdx > 0) {
    let sheetPart = s.slice(0, bangIdx).trim();
    if (sheetPart.startsWith("'") && sheetPart.endsWith("'") && sheetPart.length >= 2) {
      sheetPart = sheetPart.slice(1, -1).replace(/''/g, "'");
    }
    const refPart = s.slice(bangIdx + 1).trim().replace(/\$/g, '');
    const parsedCell = parseCellRef(refPart);
    if (sheetPart && parsedCell) {
      return { kind: 'cell', sheet: sheetPart, ref: parsedCell.canonical };
    }
    return { kind: 'invalid', raw: s };
  }
  const cleanBare = s.replace(/\$/g, '');
  const bareCell = parseCellRef(cleanBare);
  if (bareCell && defaultSheetName) {
    return { kind: 'cell', sheet: defaultSheetName, ref: bareCell.canonical };
  }
  return { kind: 'defined_name_or_unknown', name: s };
}

function subgraphHasCycle(adjMap, subNodes) {
  const color = new Map();
  const ordered = [...subNodes].sort(compareCodepoints);
  for (const start of ordered) {
    if ((color.get(start) || 0) !== 0) continue;
    const stack = [{ node: start, idx: 0 }];
    color.set(start, 1);
    while (stack.length > 0) {
      const top = stack[stack.length - 1];
      const nbs = adjMap.get(top.node) || [];
      if (top.idx < nbs.length) {
        const nb = nbs[top.idx];
        top.idx += 1;
        if (!subNodes.has(nb)) continue;
        const c = color.get(nb) || 0;
        if (c === 1) return true;
        if (c === 0) {
          color.set(nb, 1);
          stack.push({ node: nb, idx: 0 });
        }
      } else {
        color.set(top.node, 2);
        stack.pop();
      }
    }
  }
  return false;
}

function bfsGraph(adjMap, startNodes, maxDepth, limit, extraDepth1Nodes = []) {
  const visited = new Set(startNodes);
  const queue = [];
  for (const sn of startNodes) {
    const neighbors = adjMap.get(sn) || [];
    for (const nb of neighbors) {
      if (!visited.has(nb)) {
        visited.add(nb);
        queue.push({ node: nb, depth: 1 });
      }
    }
  }
  for (const ex of extraDepth1Nodes) {
    if (!visited.has(ex)) {
      visited.add(ex);
      queue.push({ node: ex, depth: 1 });
    }
  }
  const out = [];
  let head = 0;

  while (head < queue.length && out.length < limit) {
    const cur = queue[head];
    head += 1;
    out.push(cur);
    if (cur.depth >= maxDepth) continue;
    const neighbors = adjMap.get(cur.node) || [];
    for (const nb of neighbors) {
      if (!visited.has(nb)) {
        visited.add(nb);
        queue.push({ node: nb, depth: cur.depth + 1 });
      }
    }
  }
  const subNodes = new Set(startNodes);
  for (const item of out) subNodes.add(item.node);
  const cycleInvolved = subgraphHasCycle(adjMap, subNodes);
  out.sort((a, b) => a.depth - b.depth || compareCodepoints(a.node, b.node));
  return { items: out, cycleInvolved, truncated: head < queue.length };
}

function countReachable(adjMap, startNode, maxDepth, cap = 250, maxEdgeSteps = 2500) {
  const visited = new Set([startNode]);
  const queue = [{ node: startNode, depth: 0 }];
  let head = 0;
  let edgeSteps = 0;
  while (head < queue.length && visited.size <= cap && edgeSteps < maxEdgeSteps) {
    const cur = queue[head];
    head += 1;
    if (cur.depth >= maxDepth) continue;
    for (const nb of adjMap.get(cur.node) || []) {
      edgeSteps += 1;
      if (!visited.has(nb)) {
        visited.add(nb);
        queue.push({ node: nb, depth: cur.depth + 1 });
        if (visited.size > cap) break;
      }
      if (edgeSteps >= maxEdgeSteps) break;
    }
  }
  return visited.size - 1;
}

function traceXlsx(partMap, { target, direction, maxDepth, stripInvisible, includeHidden }) {
  const wb = parseXlsxForVerify(partMap, stripInvisible, includeHidden);
  const allSheetsLower = new Map(wb.sheets.map((s) => [s.name.toLowerCase(), s]));
  const eligibleSheets = wb.sheets.filter((s) => includeHidden || s.state === 'visible');
  const hiddenSheetsSkipped = wb.sheets.length - eligibleSheets.length;

  const { definedNames, hiddenSkipped: hiddenDefinedNamesSkipped } = parseWorkbookDefinedNames(
    partMap,
    wb.sheets,
    stripInvisible,
    includeHidden
  );
  const externalWorkbooks = collectExternalWorkbookLinks(partMap, stripInvisible);

  // Build defined name lookup (local-sheet scoped first, then workbook scoped)
  const dnLocalLookup = new Map();
  const dnGlobalLookup = new Map();
  const dnAllByName = new Map();
  for (const dn of definedNames) {
    const key = dn.name.toLowerCase();
    if (!dnAllByName.has(key)) dnAllByName.set(key, []);
    dnAllByName.get(key).push(dn);
    if (dn.hidden_fenced) continue;
    if (dn.scope === 'workbook') {
      if (!dnGlobalLookup.has(key)) dnGlobalLookup.set(key, dn);
    } else {
      dnLocalLookup.set(`${dn.scope.toLowerCase()}\0${key}`, dn);
    }
  }

  const expandDefinedNameCells = (dn) => {
    const out = [];
    if (!dn || dn.hidden_fenced || !Array.isArray(dn.resolved_refs)) return out;
    for (const r of dn.resolved_refs) {
      const area = (r.r2 - r.r1 + 1) * (r.c2 - r.c1 + 1);
      if (area <= MAX_RANGE_EXPANSION) {
        for (let rr = r.r1; rr <= r.r2; rr += 1) {
          for (let cc = r.c1; cc <= r.c2; cc += 1) {
            const colL = colNumToLetters(cc);
            if (colL) out.push(`${r.sheet}!${colL}${rr}`);
          }
        }
      } else {
        const c1L = colNumToLetters(r.c1);
        const c2L = colNumToLetters(r.c2);
        if (c1L) out.push(`${r.sheet}!${c1L}${r.r1}`);
        if (c2L) out.push(`${r.sheet}!${c2L}${r.r2}`);
      }
    }
    return [...new Set(out)].sort(compareCodepoints);
  };

  // Build cell metadata index, precedent graph (adj), reverse dependent graph (revAdj), and cross-sheet edges
  const cellMeta = new Map();
  const adj = new Map();
  const revAdj = new Map();
  const nodeDefinedNames = new Map();
  const crossSheetEdges = new Map();
  let formulaCellsCount = 0;
  let graphNodesCount = 0;

  for (const sheet of eligibleSheets) {
    for (const cell of sheet.cells) {
      const nodeId = `${sheet.name}!${cell.ref}`;
      const isErr = cell.type === 'e' || FORMULA_ERR_RE.test(cell.value);
      cellMeta.set(nodeId, {
        node: nodeId,
        sheet: sheet.name,
        ref: cell.ref,
        formula: cell.formula ? truncateTextByTokens(cell.formula, 40).text : null,
        value: cell.value !== '' ? sliceCodepoints(cell.value, 64) : null,
        is_error: isErr,
        has_formula: cell.hasF,
      });

      if (!cell.hasF || !cell.formula) continue;
      formulaCellsCount += 1;

      const edgeSet = new Set();
      const usedDnNames = [];

      // 1. Direct cell / range / 3D sheet refs
      const refs = extractFormulaRefs(cell.formula, sheet.name);
      for (const r of refs) {
        const targetSheets = [];
        if (r.endSheet !== undefined && r.endSheet !== null) {
          const s1 = allSheetsLower.get(r.sheet.toLowerCase());
          const s2 = allSheetsLower.get(r.endSheet.toLowerCase());
          if (!s1 || !s2) continue;
          const lo = Math.min(s1.index, s2.index);
          const hi = Math.max(s1.index, s2.index);
          for (let si = lo; si <= hi; si += 1) {
            const tab = wb.sheets[si];
            if (includeHidden || tab.state === 'visible') targetSheets.push(tab.name);
          }
        } else {
          const tab = allSheetsLower.get(r.sheet.toLowerCase());
          if (r.explicitSheet) {
            if (!tab) continue;
            if (!includeHidden && tab.state !== 'visible') continue;
            targetSheets.push(tab.name);
          } else {
            targetSheets.push(tab ? tab.name : sheet.name);
          }
        }
        const area = (r.r2 - r.r1 + 1) * (r.c2 - r.c1 + 1) * Math.max(1, targetSheets.length);
        for (const sh of targetSheets) {
          if (sh !== sheet.name) {
            const ck = `${sheet.name}\0${sh}`;
            crossSheetEdges.set(ck, (crossSheetEdges.get(ck) || 0) + 1);
          }
          if (area <= MAX_RANGE_EXPANSION) {
            for (let rr = r.r1; rr <= r.r2; rr += 1) {
              for (let cc = r.c1; cc <= r.c2; cc += 1) {
                const colL = colNumToLetters(cc);
                if (colL) edgeSet.add(`${sh}!${colL}${rr}`);
              }
            }
          } else {
            const c1L = colNumToLetters(r.c1);
            const c2L = colNumToLetters(r.c2);
            if (c1L) edgeSet.add(`${sh}!${c1L}${r.r1}`);
            if (c2L) edgeSet.add(`${sh}!${c2L}${r.r2}`);
          }
        }
      }

      // 2. Defined-name identifier resolution inside formula
      const idToks = extractFormulaIdentifierTokens(cell.formula);
      for (const tk of idToks) {
        const low = tk.toLowerCase();
        const dn = dnLocalLookup.get(`${sheet.name.toLowerCase()}\0${low}`) || dnGlobalLookup.get(low);
        if (!dn || dn.hidden_fenced) continue;
        usedDnNames.push(dn.name);
        const dnCells = expandDefinedNameCells(dn);
        for (const cNode of dnCells) {
          edgeSet.add(cNode);
          const targetSh = cNode.slice(0, cNode.lastIndexOf('!'));
          if (targetSh && targetSh !== sheet.name) {
            const ck = `${sheet.name}\0${targetSh}`;
            crossSheetEdges.set(ck, (crossSheetEdges.get(ck) || 0) + 1);
          }
        }
      }

      if (usedDnNames.length > 0) {
        nodeDefinedNames.set(nodeId, [...new Set(usedDnNames)].sort(compareCodepoints));
      }

      const precedents = [...edgeSet].sort(compareCodepoints);
      if (graphNodesCount < MAX_GRAPH_NODES) {
        adj.set(nodeId, precedents);
        graphNodesCount += 1;
        for (const pNode of precedents) {
          if (!revAdj.has(pNode)) revAdj.set(pNode, []);
          revAdj.get(pNode).push(nodeId);
        }
      }
    }
  }
  for (const [, list] of revAdj.entries()) {
    list.sort(compareCodepoints);
  }

  const formatNodeItem = (nodeId, depth) => {
    const meta = cellMeta.get(nodeId);
    const dnRefs = nodeDefinedNames.get(nodeId);
    return {
      ...(depth !== undefined ? { depth } : {}),
      node: nodeId,
      formula: meta ? meta.formula : null,
      value: meta ? meta.value : null,
      is_error: meta ? meta.is_error : false,
      ...(dnRefs && dnRefs.length > 0 ? { defined_name_refs: dnRefs } : {}),
    };
  };

  // Target Mode
  if (target) {
    const defaultSheet = eligibleSheets[0] ? eligibleSheets[0].name : null;
    const spec = parseXlsxTargetSpec(target, defaultSheet);
    if (!spec || spec.kind === 'invalid') {
      return { error: `Invalid XLSX trace target "${sliceCodepoints(target, 80)}". Use "Sheet!A1" or a defined name.` };
    }

    if (spec.kind === 'cell') {
      const sheetObj = allSheetsLower.get(spec.sheet.toLowerCase());
      if (!sheetObj) {
        return { error: `Worksheet "${sliceCodepoints(spec.sheet, 80)}" not found in workbook.` };
      }
      if (!includeHidden && sheetObj.state !== 'visible') {
        return { error: `Worksheet "${sheetObj.name}" is ${sheetObj.state}; pass include_hidden=true to trace hidden worksheets.` };
      }
      const canonicalNode = `${sheetObj.name}!${spec.ref}`;
      const up =
        direction === 'dependents'
          ? { items: [], cycleInvolved: false, truncated: false }
          : bfsGraph(adj, [canonicalNode], maxDepth, MAX_BFS_RESULTS);
      const down =
        direction === 'precedents'
          ? { items: [], cycleInvolved: false, truncated: false }
          : bfsGraph(revAdj, [canonicalNode], maxDepth, MAX_BFS_RESULTS);

      const meta = cellMeta.get(canonicalNode) || {
        node: canonicalNode,
        sheet: sheetObj.name,
        ref: spec.ref,
        formula: null,
        value: null,
        is_error: false,
        has_formula: false,
      };
      const dnRefs = nodeDefinedNames.get(canonicalNode) || [];
      return {
        mode: 'target',
        normalizedTarget: canonicalNode,
        summary: {
          target_kind: 'cell',
          max_depth: maxDepth,
          direction,
          upstream_count: up.items.length,
          downstream_count: down.items.length,
          cycle_involved: Boolean(up.cycleInvolved || down.cycleInvolved),
        },
        lineage: {
          target_node: {
            node: canonicalNode,
            sheet: meta.sheet,
            ref: meta.ref,
            formula: meta.formula,
            value: meta.value,
            is_error: meta.is_error,
            ...(dnRefs.length > 0 ? { defined_name_refs: dnRefs } : {}),
          },
          upstream_precedents: up.items.map((x) => formatNodeItem(x.node, x.depth)),
          downstream_dependents: down.items.map((x) => formatNodeItem(x.node, x.depth)),
        },
      };
    }

    // Defined name lookup
    const dnCandidates = dnAllByName.get(spec.name.toLowerCase()) || [];
    if (dnCandidates.length === 0) {
      return { error: `Target "${sliceCodepoints(target, 80)}" not found as a cell reference or defined name.` };
    }
    const visibleDn = dnCandidates.find((d) => !d.hidden_fenced);
    if (!visibleDn) {
      return { error: `Defined name "${sliceCodepoints(spec.name, 80)}" is hidden or references a hidden worksheet; pass include_hidden=true to inspect.` };
    }
    const dnCells = expandDefinedNameCells(visibleDn);
    // Also find any formula cell referencing this defined name directly
    const directUsers = [];
    for (const [nId, dnList] of nodeDefinedNames.entries()) {
      if (dnList.some((n) => n.toLowerCase() === visibleDn.name.toLowerCase())) {
        directUsers.push(nId);
      }
    }
    directUsers.sort(compareCodepoints);
    const up =
      direction === 'dependents' || dnCells.length === 0
        ? { items: [], cycleInvolved: false, truncated: false }
        : bfsGraph(adj, dnCells, maxDepth, MAX_BFS_RESULTS);
    const down =
      direction === 'precedents' || (dnCells.length === 0 && directUsers.length === 0)
        ? { items: [], cycleInvolved: false, truncated: false }
        : bfsGraph(revAdj, dnCells, maxDepth, MAX_BFS_RESULTS, directUsers);

    const downMerged = down.items
      .map((item) => formatNodeItem(item.node, item.depth))
      .slice(0, MAX_BFS_RESULTS);

    return {
      mode: 'target',
      normalizedTarget: `name:${visibleDn.name}`,
      summary: {
        target_kind: 'defined_name',
        max_depth: maxDepth,
        direction,
        resolved_cells_count: dnCells.length,
        upstream_count: up.items.length,
        downstream_count: downMerged.length,
        cycle_involved: Boolean(up.cycleInvolved || down.cycleInvolved),
      },
      lineage: {
        target_node: {
          name: visibleDn.name,
          scope: visibleDn.scope,
          formula: visibleDn.formula,
          status: visibleDn.status,
          resolved_cells: dnCells.slice(0, 32),
        },
        upstream_precedents: up.items.map((x) => formatNodeItem(x.node, x.depth)),
        downstream_dependents: downMerged,
      },
    };
  }

  // Summary Mode
  const visibleDefinedNames = definedNames.filter((d) => !d.hidden_fenced);
  const brokenDefinedNames = visibleDefinedNames.filter(
    (d) => d.status === 'broken_ref' || d.status === 'dangling_sheet'
  ).length;

  const sheetGraph = [...crossSheetEdges.entries()]
    .map(([k, cnt]) => {
      const sep = k.indexOf('\0');
      return { from_sheet: k.slice(0, sep), to_sheet: k.slice(sep + 1), edge_count: cnt };
    })
    .sort((a, b) => b.edge_count - a.edge_count || compareCodepoints(a.from_sheet, b.from_sheet) || compareCodepoints(a.to_sheet, b.to_sheet))
    .slice(0, 40);

  // Top drivers: cells with highest downstream fan-out (prioritizing pure input cells, then high-impact intermediates)
  const driverCandidates = [];
  for (const [nodeId, deps] of revAdj.entries()) {
    const meta = cellMeta.get(nodeId);
    const isInput = !meta || !meta.has_formula;
    const totalImpact = countReachable(revAdj, nodeId, Math.min(maxDepth, 4), 200);
    driverCandidates.push({
      node: nodeId,
      is_input: isInput,
      value: meta ? meta.value : null,
      formula: meta ? meta.formula : null,
      direct_dependents: deps.length,
      total_impact_cells: totalImpact,
    });
  }
  driverCandidates.sort(
    (a, b) =>
      Number(b.is_input) - Number(a.is_input) ||
      b.total_impact_cells - a.total_impact_cells ||
      b.direct_dependents - a.direct_dependents ||
      compareCodepoints(a.node, b.node)
  );

  // Top outputs: formula leaf cells (0 dependents) or highest upstream depth/count
  const outputCandidates = [];
  for (const [nodeId, precs] of adj.entries()) {
    if (precs.length === 0) continue;
    const meta = cellMeta.get(nodeId);
    const isLeaf = !revAdj.has(nodeId) || revAdj.get(nodeId).length === 0;
    const totalUp = countReachable(adj, nodeId, Math.min(maxDepth, 4), 200);
    outputCandidates.push({
      node: nodeId,
      is_leaf_output: isLeaf,
      formula: meta ? meta.formula : null,
      value: meta ? meta.value : null,
      is_error: meta ? meta.is_error : false,
      direct_precedents: precs.length,
      total_upstream_cells: totalUp,
    });
  }
  outputCandidates.sort(
    (a, b) =>
      Number(b.is_leaf_output) - Number(a.is_leaf_output) ||
      b.total_upstream_cells - a.total_upstream_cells ||
      b.direct_precedents - a.direct_precedents ||
      compareCodepoints(a.node, b.node)
  );

  return {
    mode: 'summary',
    normalizedTarget: null,
    summary: {
      sheets_inspected: eligibleSheets.length,
      hidden_sheets_skipped: hiddenSheetsSkipped,
      formula_cells: formulaCellsCount,
      total_graph_nodes: adj.size,
      defined_names_count: visibleDefinedNames.length,
      hidden_defined_names_skipped: hiddenDefinedNamesSkipped,
      broken_defined_names: brokenDefinedNames,
      external_workbooks: externalWorkbooks.length,
      cross_sheet_edges: sheetGraph.length,
    },
    lineage: {
      sheet_dependency_graph: sheetGraph,
      defined_names: visibleDefinedNames.slice(0, 40).map((d) => ({
        name: d.name,
        scope: d.scope,
        formula: truncateTextByTokens(d.formula || '', 32).text,
        status: d.status,
        resolved_refs: (d.resolved_refs || []).slice(0, 8).map((r) => r.label),
      })),
      external_workbooks: externalWorkbooks.slice(0, 16),
      top_drivers: driverCandidates.slice(0, 12),
      top_outputs: outputCandidates.slice(0, 12),
    },
  };
}

function traceDocx(partMap, { target, stripInvisible, includeHidden }) {
  const doc = parseDocx(partMap, { stripInvisible, includeHidden });
  const refs = extractDocxRefsAndTerms(partMap, doc, { stripInvisible, includeHidden });

  const bookmarksLower = new Set([...refs.bookmarks].map((b) => b.toLowerCase()));
  const rawCrossRefs = [];
  const seenCross = new Set();
  for (const anc of refs.hyperlinkAnchors) {
    const key = `hyperlink:${anc.toLowerCase()}`;
    if (seenCross.has(key)) continue;
    seenCross.add(key);
    rawCrossRefs.push({
      rawTarget: anc,
      entry: {
        kind: 'hyperlink',
        target_bookmark: sliceCodepoints(anc, 64),
        resolved: bookmarksLower.has(anc.toLowerCase()),
      },
    });
  }
  for (const fr of refs.fieldRefs) {
    const key = `${fr.kind}:${fr.target.toLowerCase()}`;
    if (seenCross.has(key)) continue;
    seenCross.add(key);
    rawCrossRefs.push({
      rawTarget: fr.target,
      entry: {
        kind: fr.kind,
        target_bookmark: sliceCodepoints(fr.target, 64),
        resolved: bookmarksLower.has(fr.target.toLowerCase()),
      },
    });
  }
  const crossReferences = rawCrossRefs.map((x) => x.entry);

  const brokenCount = crossReferences.filter((c) => !c.resolved).length;
  const dupTermsCount = refs.definedTerms.filter((t) => t.duplicate_definition).length;
  const sortedBookmarks = [...refs.bookmarks].sort(compareCodepoints);

  if (target) {
    let raw = String(target).trim();
    const forceBookmark = /^bookmark:/i.test(raw);
    const forceTerm = /^term:/i.test(raw);
    if (forceBookmark) raw = raw.slice(9).trim();
    else if (forceTerm) raw = raw.slice(5).trim();
    const cleanRaw = sanitizeText(raw, stripInvisible).trim();

    if (!forceBookmark) {
      const termHit = refs.definedTerms.find((t) => t.term.toLowerCase() === cleanRaw.toLowerCase());
      if (termHit) {
        return {
          mode: 'target',
          normalizedTarget: `term:${termHit.term}`,
          summary: {
            target_kind: 'defined_term',
            definitions_count: termHit.definitions.length,
            usage_count: termHit.usage_count,
            duplicate_definition: termHit.duplicate_definition,
          },
          lineage: {
            defined_term: termHit,
          },
        };
      }
    }
    if (!forceTerm) {
      const bmMatch = sortedBookmarks.find((b) => b.toLowerCase() === cleanRaw.toLowerCase());
      const matchingRefs = rawCrossRefs
        .filter((x) => x.rawTarget.toLowerCase() === cleanRaw.toLowerCase())
        .map((x) => x.entry);
      if (bmMatch || matchingRefs.length > 0) {
        const cleanBm = bmMatch || sliceCodepoints(cleanRaw, 64);
        return {
          mode: 'target',
          normalizedTarget: `bookmark:${bmMatch || cleanRaw}`,
          summary: {
            target_kind: 'bookmark',
            bookmark_exists: Boolean(bmMatch),
            incoming_refs_count: matchingRefs.length,
          },
          lineage: {
            bookmark: cleanBm,
            exists: Boolean(bmMatch),
            incoming_references: matchingRefs,
          },
        };
      }
    }
    return { error: `DOCX trace target "${sliceCodepoints(sanitizeText(target, stripInvisible), 80)}" not found among visible defined terms or bookmarks.` };
  }

  return {
    mode: 'summary',
    normalizedTarget: null,
    summary: {
      paragraphs: doc.paragraphs.length,
      tables: doc.tables.length,
      defined_terms_count: refs.definedTerms.length,
      duplicate_definitions_count: dupTermsCount,
      bookmarks_count: sortedBookmarks.length,
      internal_links_count: crossReferences.length,
      broken_refs_count: brokenCount,
      footnotes_count: refs.footnotesCount,
      endnotes_count: refs.endnotesCount,
    },
    lineage: {
      defined_terms: refs.definedTerms.slice(0, 40),
      cross_references: crossReferences.slice(0, 60),
      bookmarks: sortedBookmarks.slice(0, 60),
    },
  };
}

function tracePptx(partMap, { target, stripInvisible, includeHidden }) {
  const deck = parsePptx(partMap, { stripInvisible });
  const diag = extractPptxSlideDiagnostics(partMap, deck, { stripInvisible, includeHidden });

  const totalImages = diag.slideDiagnostics.reduce((acc, s) => acc + s.image_count, 0);
  const missingAlt = diag.slideDiagnostics.reduce((acc, s) => acc + s.missing_alt_text_images, 0);
  const microSlides = diag.slideDiagnostics.filter((s) => s.micro_text_runs > 0).length;
  const brokenLinks = diag.slideGraph.filter((e) => !e.resolved).length;

  if (target) {
    const m = /^(?:slide:)?(\d+)$/i.exec(String(target).trim());
    if (!m) {
      return { error: `Invalid PPTX trace target "${sliceCodepoints(target, 80)}". Use "slide:<N>" (e.g. "slide:2").` };
    }
    const num = Number(m[1]);
    const rawSlide = (deck.slides || []).find((s) => s.slide_number === num);
    if (!rawSlide) {
      return { error: `Slide ${num} does not exist (deck has ${(deck.slides || []).length} slide(s)).` };
    }
    if (!includeHidden && rawSlide.hidden) {
      return { error: `Slide ${num} is hidden; pass include_hidden=true to trace hidden slides.` };
    }
    const sd = diag.slideDiagnostics.find((s) => s.slide_number === num);
    const incoming = diag.slideGraph.filter((e) => e.to_slide === num);
    return {
      mode: 'target',
      normalizedTarget: `slide:${num}`,
      summary: {
        target_kind: 'slide',
        slide_number: num,
        outgoing_links_count: sd ? sd.outgoing_links.length : 0,
        incoming_links_count: incoming.length,
        missing_alt_text_images: sd ? sd.missing_alt_text_images : 0,
        micro_text_runs: sd ? sd.micro_text_runs : 0,
      },
      lineage: {
        slide: sd,
        incoming_links: incoming,
      },
    };
  }

  return {
    mode: 'summary',
    normalizedTarget: null,
    summary: {
      slides_inspected: diag.eligibleSlides.length,
      hidden_slides_skipped: diag.hiddenSlidesSkipped,
      internal_slide_links: diag.slideGraph.length,
      broken_slide_links: brokenLinks,
      total_images: totalImages,
      missing_alt_text_images: missingAlt,
      micro_text_slides: microSlides,
      distinct_font_families: diag.fontFamilies.length,
    },
    lineage: {
      slide_graph: diag.slideGraph.slice(0, 60),
      font_families: diag.fontFamilies.slice(0, 30),
      slides: diag.slideDiagnostics.slice(0, 40),
    },
  };
}

function applyLineageBudget(lineage, maxTokens) {
  let current = JSON.parse(JSON.stringify(lineage));
  let cost = estimateTokens(current);
  let truncated = false;
  if (cost <= maxTokens) {
    return { lineageOut: current, usedTokens: cost, truncated: false };
  }
  truncated = true;
  // Iteratively trim largest array field across top-level and nested object containers
  for (let guard = 0; guard < 64 && cost > maxTokens; guard += 1) {
    let bestOwner = null;
    let bestKey = null;
    let bestLen = 0;
    for (const [k, v] of Object.entries(current)) {
      if (Array.isArray(v) && v.length > bestLen) {
        bestLen = v.length;
        bestOwner = current;
        bestKey = k;
      } else if (v && typeof v === 'object' && !Array.isArray(v)) {
        for (const [subK, subV] of Object.entries(v)) {
          if (Array.isArray(subV) && subV.length > bestLen) {
            bestLen = subV.length;
            bestOwner = v;
            bestKey = subK;
          }
        }
      }
    }
    if (!bestOwner || !bestKey || bestLen === 0) break;
    const nextLen = bestLen <= 1 ? 0 : Math.floor(bestLen / 2);
    bestOwner[bestKey] = bestOwner[bestKey].slice(0, nextLen);
    cost = estimateTokens(current);
  }
  if (cost > maxTokens) {
    const compact = { truncated_notice: `Lineage payload trimmed to fit max_tokens=${maxTokens}.` };
    return { lineageOut: compact, usedTokens: estimateTokens(compact), truncated: true };
  }
  return { lineageOut: current, usedTokens: cost, truncated };
}

export function traceOoxmlBuffer(buf, options = {}) {
  const safeOpts = options && typeof options === 'object' ? options : {};
  const maxTokens = clampMaxTokens('L2', safeOpts.max_tokens);
  const maxDepth = clampInt(safeOpts.max_depth, DEFAULT_MAX_DEPTH, 1, 6);
  const rawDir = typeof safeOpts.direction === 'string' ? safeOpts.direction.trim().toLowerCase() : 'both';
  const direction = ['both', 'precedents', 'dependents'].includes(rawDir) ? rawDir : 'both';
  const rawTarget = typeof safeOpts.target === 'string' ? safeOpts.target.trim() : '';
  const target = typeof rawTarget.toWellFormed === 'function' ? rawTarget.toWellFormed() : rawTarget;
  const stripInvisible = safeOpts.strip_invisible_unicode !== false;
  const includeHidden = Boolean(safeOpts.include_hidden);

  const etag = sha256Hex(buf);
  const audit = auditOoxmlBuffer(buf, {});
  const securitySummary = buildSecuritySummary(audit, { includeHidden });

  const invalidBase = {
    engine_version: TRACE_ENGINE_VERSION,
    valid_ooxml_package: false,
    format: audit.format || 'unknown',
    bytes: Buffer.isBuffer(buf) ? buf.length : 0,
    etag_sha256: etag,
    content_trust: 'untrusted_document_data',
    security_notice: UNTRUSTED_NOTICE,
    sanitized_invisible_unicode: stripInvisible,
    include_hidden: includeHidden,
    mode: target ? 'target' : 'summary',
    target: target || null,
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
    result = traceXlsx(partMap, { target, direction, maxDepth, stripInvisible, includeHidden });
  } else if (audit.format === 'docx') {
    result = traceDocx(partMap, { target, stripInvisible, includeHidden });
  } else {
    result = tracePptx(partMap, { target, stripInvisible, includeHidden });
  }

  if (result.error) {
    return {
      ...invalidBase,
      valid_ooxml_package: true,
      format: audit.format,
      error: result.error,
    };
  }

  const { lineageOut, usedTokens, truncated } = applyLineageBudget(result.lineage, maxTokens);

  return {
    engine_version: TRACE_ENGINE_VERSION,
    valid_ooxml_package: true,
    format: audit.format,
    bytes: buf.length,
    etag_sha256: etag,
    content_trust: 'untrusted_document_data',
    security_notice: UNTRUSTED_NOTICE,
    sanitized_invisible_unicode: stripInvisible,
    include_hidden: includeHidden,
    mode: result.mode,
    target: result.normalizedTarget,
    summary: result.summary,
    budget: {
      max_tokens: maxTokens,
      returned_est_tokens: usedTokens,
      truncated,
    },
    security_summary: securitySummary,
    lineage: lineageOut,
  };
}

export { MAX_OOXML_BYTES };
