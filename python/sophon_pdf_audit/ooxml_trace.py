"""Zero-dependency Python stdlib Deterministic OOXML Lineage & Impact Tracer (v1.5.0).

Exact 1:1 mirror of src/ooxml-trace.mjs & bin/ooxml-trace.mjs.
MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
"""

from __future__ import annotations

import copy
import json
import os
import pathlib
import re
import stat
import sys
from typing import Any

from .ooxml import MAX_OOXML_BYTES, OOXML_ENGINE_VERSION, audit_ooxml_bytes
from .ooxml_context import (
    UNTRUSTED_NOTICE,
    _build_security_summary,
    _clamp_max_tokens,
    _parse_docx,
    _parse_pptx,
    _read_bounded_xml_parts,
    _sanitize_text,
    _truncate_by_tokens,
    estimate_tokens,
)
from .ooxml_verify import (
    _FORMULA_ERR_RE,
    _clamp_int,
    _col_num_to_letters,
    _collect_external_workbook_links,
    _extract_docx_refs_and_terms,
    _extract_formula_identifier_tokens,
    _extract_pptx_slide_diagnostics,
    _parse_cell_ref_strict,
    _parse_workbook_defined_names,
    _parse_xlsx_for_verify,
    _sha256_hex,
    _slice_cp,
    extract_formula_refs,
)

TRACE_ENGINE_VERSION = OOXML_ENGINE_VERSION

_MAX_RANGE_EXPANSION = 512
_MAX_GRAPH_NODES = 10000
_MAX_BFS_RESULTS = 200
_DEFAULT_MAX_DEPTH = 3


def _parse_xlsx_target(raw_target: str, default_sheet: str | None) -> dict[str, Any] | None:
    s = str(raw_target or "").strip()
    if not s:
        return None
    if re.match(r"^sheet:", s, re.IGNORECASE):
        s = s[6:].strip()
    if re.match(r"^name:", s, re.IGNORECASE):
        nm = s[5:].strip()
        return {"kind": "defined_name", "name": nm} if nm else None
    bang = s.rfind("!")
    if bang > 0:
        sh = s[:bang].strip()
        if sh.startswith("'") and sh.endswith("'") and len(sh) >= 2:
            sh = sh[1:-1].replace("''", "'")
        ref_part = s[bang + 1 :].strip().replace("$", "")
        parsed = _parse_cell_ref_strict(ref_part)
        if sh and parsed is not None:
            return {"kind": "cell", "sheet": sh, "ref": parsed[2]}
        return {"kind": "invalid", "raw": s}
    clean_bare = s.replace("$", "")
    bare = _parse_cell_ref_strict(clean_bare)
    if bare is not None and default_sheet:
        return {"kind": "cell", "sheet": default_sheet, "ref": bare[2]}
    return {"kind": "defined_name_or_unknown", "name": s}


def _subgraph_has_cycle(adj: dict[str, list[str]], sub_nodes: set[str]) -> bool:
    color: dict[str, int] = {}
    for start in sorted(sub_nodes):
        if color.get(start, 0) != 0:
            continue
        stack: list[list[Any]] = [[start, 0]]
        color[start] = 1
        while stack:
            top = stack[-1]
            node = top[0]
            nbs = adj.get(node, [])
            if top[1] < len(nbs):
                nb = nbs[top[1]]
                top[1] += 1
                if nb not in sub_nodes:
                    continue
                c = color.get(nb, 0)
                if c == 1:
                    return True
                if c == 0:
                    color[nb] = 1
                    stack.append([nb, 0])
            else:
                color[node] = 2
                stack.pop()
    return False


def _bfs_graph(
    adj: dict[str, list[str]],
    start_nodes: list[str],
    max_depth: int,
    limit: int,
    extra_depth1_nodes: list[str] | None = None,
) -> dict[str, Any]:
    visited = set(start_nodes)
    queue: list[dict[str, Any]] = []
    for sn in start_nodes:
        for nb in adj.get(sn, []):
            if nb not in visited:
                visited.add(nb)
                queue.append({"node": nb, "depth": 1})
    for ex in extra_depth1_nodes or []:
        if ex not in visited:
            visited.add(ex)
            queue.append({"node": ex, "depth": 1})
    out: list[dict[str, Any]] = []
    head = 0

    while head < len(queue) and len(out) < limit:
        cur = queue[head]
        head += 1
        out.append(cur)
        if cur["depth"] >= max_depth:
            continue
        for nb in adj.get(cur["node"], []):
            if nb not in visited:
                visited.add(nb)
                queue.append({"node": nb, "depth": cur["depth"] + 1})

    sub_nodes = set(start_nodes)
    for item in out:
        sub_nodes.add(item["node"])
    cycle_involved = _subgraph_has_cycle(adj, sub_nodes)

    out.sort(key=lambda x: (x["depth"], x["node"]))
    return {"items": out, "cycle_involved": cycle_involved, "truncated": head < len(queue)}


def _count_reachable(adj: dict[str, list[str]], start_node: str, max_depth: int, cap: int = 250, max_edge_steps: int = 2500) -> int:
    visited = {start_node}
    queue = [{"node": start_node, "depth": 0}]
    head = 0
    edge_steps = 0
    while head < len(queue) and len(visited) <= cap and edge_steps < max_edge_steps:
        cur = queue[head]
        head += 1
        if cur["depth"] >= max_depth:
            continue
        for nb in adj.get(cur["node"], []):
            edge_steps += 1
            if nb not in visited:
                visited.add(nb)
                queue.append({"node": nb, "depth": cur["depth"] + 1})
                if len(visited) > cap:
                    break
            if edge_steps >= max_edge_steps:
                break
    return len(visited) - 1


def _trace_xlsx(
    part_map: dict[str, str],
    target: str,
    direction: str,
    max_depth: int,
    strip_invisible: bool,
    include_hidden: bool,
) -> dict[str, Any]:
    wb = _parse_xlsx_for_verify(part_map, strip_invisible, include_hidden)
    all_sheets_lower = {s["name"].lower(): s for s in wb["sheets"]}
    eligible_sheets = [s for s in wb["sheets"] if include_hidden or s["state"] == "visible"]
    hidden_sheets_skipped = len(wb["sheets"]) - len(eligible_sheets)

    defined_names, hidden_dn_skipped = _parse_workbook_defined_names(part_map, wb["sheets"], strip_invisible, include_hidden)
    external_workbooks = _collect_external_workbook_links(part_map, strip_invisible)

    dn_local: dict[str, dict[str, Any]] = {}
    dn_global: dict[str, dict[str, Any]] = {}
    dn_all_by_name: dict[str, list[dict[str, Any]]] = {}
    for dn in defined_names:
        key = dn["name"].lower()
        dn_all_by_name.setdefault(key, []).append(dn)
        if dn.get("hidden_fenced"):
            continue
        if dn["scope"] == "workbook":
            dn_global.setdefault(key, dn)
        else:
            dn_local[f"{dn['scope'].lower()}\x00{key}"] = dn

    def expand_dn_cells(dn: dict[str, Any]) -> list[str]:
        out: set[str] = set()
        if not dn or dn.get("hidden_fenced"):
            return []
        for r in dn.get("resolved_refs") or []:
            area = (r["r2"] - r["r1"] + 1) * (r["c2"] - r["c1"] + 1)
            if area <= _MAX_RANGE_EXPANSION:
                for rr in range(r["r1"], r["r2"] + 1):
                    for cc in range(r["c1"], r["c2"] + 1):
                        col_l = _col_num_to_letters(cc)
                        if col_l:
                            out.add(f"{r['sheet']}!{col_l}{rr}")
            else:
                c1_l = _col_num_to_letters(r["c1"])
                c2_l = _col_num_to_letters(r["c2"])
                if c1_l:
                    out.add(f"{r['sheet']}!{c1_l}{r['r1']}")
                if c2_l:
                    out.add(f"{r['sheet']}!{c2_l}{r['r2']}")
        return sorted(out)

    cell_meta: dict[str, dict[str, Any]] = {}
    adj: dict[str, list[str]] = {}
    rev_adj: dict[str, list[str]] = {}
    node_dns: dict[str, list[str]] = {}
    cross_sheet_edges: dict[str, int] = {}
    formula_cells_count = 0
    graph_nodes_count = 0

    for sheet in eligible_sheets:
        for cell in sheet["cells"]:
            node_id = f"{sheet['name']}!{cell['ref']}"
            is_err = cell["type"] == "e" or bool(_FORMULA_ERR_RE.match(cell["value"]))
            cell_meta[node_id] = {
                "node": node_id,
                "sheet": sheet["name"],
                "ref": cell["ref"],
                "formula": _truncate_by_tokens(cell["formula"], 40)[0] if cell["formula"] else None,
                "value": _slice_cp(cell["value"], 64) if cell["value"] != "" else None,
                "is_error": is_err,
                "has_formula": cell["hasF"],
            }
            if not cell["hasF"] or not cell["formula"]:
                continue
            formula_cells_count += 1
            edge_set: set[str] = set()
            used_dns: list[str] = []

            for r in extract_formula_refs(cell["formula"], sheet["name"]):
                target_sheets: list[str] = []
                if "endSheet" in r and r["endSheet"] is not None:
                    s1 = all_sheets_lower.get(r["sheet"].lower())
                    s2 = all_sheets_lower.get(r["endSheet"].lower())
                    if not s1 or not s2:
                        continue
                    for si in range(min(s1["index"], s2["index"]), max(s1["index"], s2["index"]) + 1):
                        tab = wb["sheets"][si]
                        if include_hidden or tab["state"] == "visible":
                            target_sheets.append(tab["name"])
                else:
                    tab = all_sheets_lower.get(r["sheet"].lower())
                    if r["explicitSheet"]:
                        if not tab or (not include_hidden and tab["state"] != "visible"):
                            continue
                        target_sheets.append(tab["name"])
                    else:
                        target_sheets.append(tab["name"] if tab else sheet["name"])

                area = (r["r2"] - r["r1"] + 1) * (r["c2"] - r["c1"] + 1) * max(1, len(target_sheets))
                for sh in target_sheets:
                    if sh != sheet["name"]:
                        ck = f"{sheet['name']}\x00{sh}"
                        cross_sheet_edges[ck] = cross_sheet_edges.get(ck, 0) + 1
                    if area <= _MAX_RANGE_EXPANSION:
                        for rr in range(r["r1"], r["r2"] + 1):
                            for cc in range(r["c1"], r["c2"] + 1):
                                col_l = _col_num_to_letters(cc)
                                if col_l:
                                    edge_set.add(f"{sh}!{col_l}{rr}")
                    else:
                        c1_l = _col_num_to_letters(r["c1"])
                        c2_l = _col_num_to_letters(r["c2"])
                        if c1_l:
                            edge_set.add(f"{sh}!{c1_l}{r['r1']}")
                        if c2_l:
                            edge_set.add(f"{sh}!{c2_l}{r['r2']}")

            for tk in _extract_formula_identifier_tokens(cell["formula"]):
                low = tk.lower()
                dn = dn_local.get(f"{sheet['name'].lower()}\x00{low}") or dn_global.get(low)
                if not dn or dn.get("hidden_fenced"):
                    continue
                used_dns.append(dn["name"])
                for c_node in expand_dn_cells(dn):
                    edge_set.add(c_node)
                    t_sh = c_node[: c_node.rfind("!")]
                    if t_sh and t_sh != sheet["name"]:
                        ck = f"{sheet['name']}\x00{t_sh}"
                        cross_sheet_edges[ck] = cross_sheet_edges.get(ck, 0) + 1

            if used_dns:
                node_dns[node_id] = sorted(set(used_dns))

            precedents = sorted(edge_set)
            if graph_nodes_count < _MAX_GRAPH_NODES:
                adj[node_id] = precedents
                graph_nodes_count += 1
                for p_node in precedents:
                    rev_adj.setdefault(p_node, []).append(node_id)

    for lst in rev_adj.values():
        lst.sort()

    def fmt_node(node_id: str, depth: int | None = None) -> dict[str, Any]:
        meta = cell_meta.get(node_id)
        item: dict[str, Any] = {}
        if depth is not None:
            item["depth"] = depth
        item["node"] = node_id
        item["formula"] = meta["formula"] if meta else None
        item["value"] = meta["value"] if meta else None
        item["is_error"] = meta["is_error"] if meta else False
        if node_dns.get(node_id):
            item["defined_name_refs"] = node_dns[node_id]
        return item

    if target:
        default_sh = eligible_sheets[0]["name"] if eligible_sheets else None
        spec = _parse_xlsx_target(target, default_sh)
        if not spec or spec["kind"] == "invalid":
            return {"error": f'Invalid XLSX trace target "{_slice_cp(target, 80)}". Use "Sheet!A1" or a defined name.'}

        if spec["kind"] == "cell":
            sheet_obj = all_sheets_lower.get(spec["sheet"].lower())
            if not sheet_obj:
                return {"error": f'Worksheet "{_slice_cp(spec["sheet"], 80)}" not found in workbook.'}
            if not include_hidden and sheet_obj["state"] != "visible":
                return {"error": f'Worksheet "{sheet_obj["name"]}" is {sheet_obj["state"]}; pass include_hidden=true to trace hidden worksheets.'}
            canon_node = f"{sheet_obj['name']}!{spec['ref']}"
            up = {"items": [], "cycle_involved": False} if direction == "dependents" else _bfs_graph(adj, [canon_node], max_depth, _MAX_BFS_RESULTS)
            down = {"items": [], "cycle_involved": False} if direction == "precedents" else _bfs_graph(rev_adj, [canon_node], max_depth, _MAX_BFS_RESULTS)
            meta = cell_meta.get(canon_node) or {
                "node": canon_node,
                "sheet": sheet_obj["name"],
                "ref": spec["ref"],
                "formula": None,
                "value": None,
                "is_error": False,
            }
            tnode: dict[str, Any] = {
                "node": canon_node,
                "sheet": meta["sheet"],
                "ref": meta["ref"],
                "formula": meta["formula"],
                "value": meta["value"],
                "is_error": meta["is_error"],
            }
            if node_dns.get(canon_node):
                tnode["defined_name_refs"] = node_dns[canon_node]
            return {
                "mode": "target",
                "normalized_target": canon_node,
                "summary": {
                    "target_kind": "cell",
                    "max_depth": max_depth,
                    "direction": direction,
                    "upstream_count": len(up["items"]),
                    "downstream_count": len(down["items"]),
                    "cycle_involved": bool(up["cycle_involved"] or down["cycle_involved"]),
                },
                "lineage": {
                    "target_node": tnode,
                    "upstream_precedents": [fmt_node(x["node"], x["depth"]) for x in up["items"]],
                    "downstream_dependents": [fmt_node(x["node"], x["depth"]) for x in down["items"]],
                },
            }

        dn_cands = dn_all_by_name.get(spec["name"].lower()) or []
        if not dn_cands:
            return {"error": f'Target "{_slice_cp(target, 80)}" not found as a cell reference or defined name.'}
        vis_dn = next((d for d in dn_cands if not d.get("hidden_fenced")), None)
        if not vis_dn:
            return {"error": f'Defined name "{_slice_cp(spec["name"], 80)}" is hidden or references a hidden worksheet; pass include_hidden=true to inspect.'}
        dn_cells = expand_dn_cells(vis_dn)
        direct_users = sorted(n_id for n_id, dns in node_dns.items() if any(n.lower() == vis_dn["name"].lower() for n in dns))
        up = {"items": [], "cycle_involved": False} if (direction == "dependents" or not dn_cells) else _bfs_graph(adj, dn_cells, max_depth, _MAX_BFS_RESULTS)
        down = (
            {"items": [], "cycle_involved": False}
            if (direction == "precedents" or (not dn_cells and not direct_users))
            else _bfs_graph(rev_adj, dn_cells, max_depth, _MAX_BFS_RESULTS, direct_users)
        )
        down_merged = [fmt_node(item["node"], item["depth"]) for item in down["items"][:_MAX_BFS_RESULTS]]
        return {
            "mode": "target",
            "normalized_target": f"name:{vis_dn['name']}",
            "summary": {
                "target_kind": "defined_name",
                "max_depth": max_depth,
                "direction": direction,
                "resolved_cells_count": len(dn_cells),
                "upstream_count": len(up["items"]),
                "downstream_count": len(down_merged),
                "cycle_involved": bool(up["cycle_involved"] or down["cycle_involved"]),
            },
            "lineage": {
                "target_node": {
                    "name": vis_dn["name"],
                    "scope": vis_dn["scope"],
                    "formula": vis_dn["formula"],
                    "status": vis_dn["status"],
                    "resolved_cells": dn_cells[:32],
                },
                "upstream_precedents": [fmt_node(x["node"], x["depth"]) for x in up["items"]],
                "downstream_dependents": down_merged,
            },
        }

    vis_dns = [d for d in defined_names if not d.get("hidden_fenced")]
    broken_dns = sum(1 for d in vis_dns if d.get("status") in ("broken_ref", "dangling_sheet"))
    sheet_graph = [
        {"from_sheet": k.split("\x00")[0], "to_sheet": k.split("\x00")[1], "edge_count": cnt}
        for k, cnt in cross_sheet_edges.items()
    ]
    sheet_graph.sort(key=lambda x: (-x["edge_count"], x["from_sheet"], x["to_sheet"]))
    sheet_graph = sheet_graph[:40]

    drivers: list[dict[str, Any]] = []
    for nid, deps in rev_adj.items():
        meta = cell_meta.get(nid)
        is_input = (meta is None) or (not meta["has_formula"])
        drivers.append({
            "node": nid,
            "is_input": is_input,
            "value": meta["value"] if meta else None,
            "formula": meta["formula"] if meta else None,
            "direct_dependents": len(deps),
            "total_impact_cells": _count_reachable(rev_adj, nid, min(max_depth, 4), 200),
        })
    drivers.sort(key=lambda x: (0 if x["is_input"] else 1, -x["total_impact_cells"], -x["direct_dependents"], x["node"]))

    outputs: list[dict[str, Any]] = []
    for nid, precs in adj.items():
        if not precs:
            continue
        meta = cell_meta.get(nid)
        is_leaf = len(rev_adj.get(nid, [])) == 0
        outputs.append({
            "node": nid,
            "is_leaf_output": is_leaf,
            "formula": meta["formula"] if meta else None,
            "value": meta["value"] if meta else None,
            "is_error": meta["is_error"] if meta else False,
            "direct_precedents": len(precs),
            "total_upstream_cells": _count_reachable(adj, nid, min(max_depth, 4), 200),
        })
    outputs.sort(key=lambda x: (0 if x["is_leaf_output"] else 1, -x["total_upstream_cells"], -x["direct_precedents"], x["node"]))

    return {
        "mode": "summary",
        "normalized_target": None,
        "summary": {
            "sheets_inspected": len(eligible_sheets),
            "hidden_sheets_skipped": hidden_sheets_skipped,
            "formula_cells": formula_cells_count,
            "total_graph_nodes": len(adj),
            "defined_names_count": len(vis_dns),
            "hidden_defined_names_skipped": hidden_dn_skipped,
            "broken_defined_names": broken_dns,
            "external_workbooks": len(external_workbooks),
            "cross_sheet_edges": len(sheet_graph),
        },
        "lineage": {
            "sheet_dependency_graph": sheet_graph,
            "defined_names": [
                {
                    "name": d["name"],
                    "scope": d["scope"],
                    "formula": _truncate_by_tokens(d.get("formula") or "", 32)[0],
                    "status": d["status"],
                    "resolved_refs": [r["label"] for r in (d.get("resolved_refs") or [])[:8]],
                }
                for d in vis_dns[:40]
            ],
            "external_workbooks": external_workbooks[:16],
            "top_drivers": drivers[:12],
            "top_outputs": outputs[:12],
        },
    }


def _trace_docx(part_map: dict[str, str], target: str, strip_invisible: bool, include_hidden: bool) -> dict[str, Any]:
    doc = _parse_docx(part_map, strip_invisible, include_hidden)
    refs = _extract_docx_refs_and_terms(part_map, doc, strip_invisible, include_hidden)

    bookmarks_lower = {b.lower() for b in refs["bookmarks"]}
    raw_cross_refs: list[tuple[str, dict[str, Any]]] = []
    seen_cross: set[str] = set()
    for anc in refs["hyperlink_anchors"]:
        k = f"hyperlink:{anc.lower()}"
        if k in seen_cross:
            continue
        seen_cross.add(k)
        raw_cross_refs.append((anc, {"kind": "hyperlink", "target_bookmark": _slice_cp(anc, 64), "resolved": anc.lower() in bookmarks_lower}))
    for fr in refs["field_refs"]:
        k = f"{fr['kind']}:{fr['target'].lower()}"
        if k in seen_cross:
            continue
        seen_cross.add(k)
        raw_cross_refs.append((fr["target"], {"kind": fr["kind"], "target_bookmark": _slice_cp(fr["target"], 64), "resolved": fr["target"].lower() in bookmarks_lower}))
    cross_refs = [entry for _, entry in raw_cross_refs]

    broken_cnt = sum(1 for c in cross_refs if not c["resolved"])
    dup_cnt = sum(1 for t in refs["defined_terms"] if t["duplicate_definition"])
    sorted_bms = sorted(refs["bookmarks"])

    if target:
        raw = str(target).strip()
        force_bm = bool(re.match(r"^bookmark:", raw, re.IGNORECASE))
        force_term = bool(re.match(r"^term:", raw, re.IGNORECASE))
        if force_bm:
            raw = raw[9:].strip()
        elif force_term:
            raw = raw[5:].strip()
        clean_raw = _sanitize_text(raw, strip_invisible).strip()

        if not force_bm:
            hit = next((t for t in refs["defined_terms"] if t["term"].lower() == clean_raw.lower()), None)
            if hit:
                return {
                    "mode": "target",
                    "normalized_target": f"term:{hit['term']}",
                    "summary": {
                        "target_kind": "defined_term",
                        "definitions_count": len(hit["definitions"]),
                        "usage_count": hit["usage_count"],
                        "duplicate_definition": hit["duplicate_definition"],
                    },
                    "lineage": {"defined_term": hit},
                }
        if not force_term:
            bm_match = next((b for b in sorted_bms if b.lower() == clean_raw.lower()), None)
            m_refs = [entry for rt, entry in raw_cross_refs if rt.lower() == clean_raw.lower()]
            if bm_match or m_refs:
                return {
                    "mode": "target",
                    "normalized_target": f"bookmark:{bm_match or clean_raw}",
                    "summary": {
                        "target_kind": "bookmark",
                        "bookmark_exists": bool(bm_match),
                        "incoming_refs_count": len(m_refs),
                    },
                    "lineage": {
                        "bookmark": bm_match or _slice_cp(clean_raw, 64),
                        "exists": bool(bm_match),
                        "incoming_references": m_refs,
                    },
                }
        return {"error": f'DOCX trace target "{_slice_cp(_sanitize_text(target, strip_invisible), 80)}" not found among visible defined terms or bookmarks.'}

    return {
        "mode": "summary",
        "normalized_target": None,
        "summary": {
            "paragraphs": len(doc["paragraphs"]),
            "tables": len(doc["tables"]),
            "defined_terms_count": len(refs["defined_terms"]),
            "duplicate_definitions_count": dup_cnt,
            "bookmarks_count": len(sorted_bms),
            "internal_links_count": len(cross_refs),
            "broken_refs_count": broken_cnt,
            "footnotes_count": refs["footnotes_count"],
            "endnotes_count": refs["endnotes_count"],
        },
        "lineage": {
            "defined_terms": refs["defined_terms"][:40],
            "cross_references": cross_refs[:60],
            "bookmarks": sorted_bms[:60],
        },
    }


def _trace_pptx(part_map: dict[str, str], target: str, strip_invisible: bool, include_hidden: bool) -> dict[str, Any]:
    deck = _parse_pptx(part_map, strip_invisible)
    diag = _extract_pptx_slide_diagnostics(part_map, deck, strip_invisible, include_hidden)

    total_imgs = sum(s["image_count"] for s in diag["slide_diagnostics"])
    missing_alt = sum(s["missing_alt_text_images"] for s in diag["slide_diagnostics"])
    micro_slides = sum(1 for s in diag["slide_diagnostics"] if s["micro_text_runs"] > 0)
    broken_links = sum(1 for e in diag["slide_graph"] if not e["resolved"])

    if target:
        m = re.match(r"^(?:slide:)?(\d+)$", str(target).strip(), re.IGNORECASE)
        if not m:
            return {"error": f'Invalid PPTX trace target "{_slice_cp(target, 80)}". Use "slide:<N>" (e.g. "slide:2").'}
        num = int(m.group(1))
        raw_s = next((s for s in (deck.get("slides") or []) if s["slide_number"] == num), None)
        if not raw_s:
            return {"error": f"Slide {num} does not exist (deck has {len(deck.get('slides') or [])} slide(s))."}
        if not include_hidden and raw_s["hidden"]:
            return {"error": f"Slide {num} is hidden; pass include_hidden=true to trace hidden slides."}
        sd = next((s for s in diag["slide_diagnostics"] if s["slide_number"] == num), None)
        incoming = [e for e in diag["slide_graph"] if e["to_slide"] == num]
        return {
            "mode": "target",
            "normalized_target": f"slide:{num}",
            "summary": {
                "target_kind": "slide",
                "slide_number": num,
                "outgoing_links_count": len(sd["outgoing_links"]) if sd else 0,
                "incoming_links_count": len(incoming),
                "missing_alt_text_images": sd["missing_alt_text_images"] if sd else 0,
                "micro_text_runs": sd["micro_text_runs"] if sd else 0,
            },
            "lineage": {"slide": sd, "incoming_links": incoming},
        }

    return {
        "mode": "summary",
        "normalized_target": None,
        "summary": {
            "slides_inspected": len(diag["eligible_slides"]),
            "hidden_slides_skipped": diag["hidden_slides_skipped"],
            "internal_slide_links": len(diag["slide_graph"]),
            "broken_slide_links": broken_links,
            "total_images": total_imgs,
            "missing_alt_text_images": missing_alt,
            "micro_text_slides": micro_slides,
            "distinct_font_families": len(diag["font_families"]),
        },
        "lineage": {
            "slide_graph": diag["slide_graph"][:60],
            "font_families": diag["font_families"][:30],
            "slides": diag["slide_diagnostics"][:40],
        },
    }


def _apply_lineage_budget(lineage: dict[str, Any], max_tokens: int) -> tuple[dict[str, Any], int, bool]:
    current = copy.deepcopy(lineage)
    cost = estimate_tokens(current)
    if cost <= max_tokens:
        return current, cost, False
    for _ in range(64):
        if cost <= max_tokens:
            break
        best_owner: dict[str, Any] | None = None
        best_k: str | None = None
        best_len = 0
        for k, v in current.items():
            if isinstance(v, list) and len(v) > best_len:
                best_len = len(v)
                best_owner = current
                best_k = k
            elif isinstance(v, dict):
                for sub_k, sub_v in v.items():
                    if isinstance(sub_v, list) and len(sub_v) > best_len:
                        best_len = len(sub_v)
                        best_owner = v
                        best_k = sub_k
        if best_owner is None or not best_k or best_len == 0:
            break
        best_owner[best_k] = best_owner[best_k][: (0 if best_len <= 1 else best_len // 2)]
        cost = estimate_tokens(current)
    if cost > max_tokens:
        compact = {"truncated_notice": f"Lineage payload trimmed to fit max_tokens={max_tokens}."}
        return compact, estimate_tokens(compact), True
    return current, cost, True


def _to_well_formed(text: str) -> str:
    if not text:
        return ""
    if not any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        return text
    return "".join("\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in text)


def trace_ooxml_bytes(
    data: bytes,
    *,
    target: str | None = None,
    direction: str = "both",
    max_depth: int | None = None,
    max_tokens: int | None = None,
    include_hidden: bool = False,
    strip_invisible_unicode: bool = True,
) -> dict[str, Any]:
    tok_cap = _clamp_max_tokens("L2", max_tokens)
    depth_cap = _clamp_int(max_depth, _DEFAULT_MAX_DEPTH, 1, 6)
    raw_dir = str(direction or "both").strip().lower()
    norm_dir = raw_dir if raw_dir in ("both", "precedents", "dependents") else "both"
    norm_target = _to_well_formed(target.strip()) if isinstance(target, str) else ""
    strip_inv = bool(strip_invisible_unicode)
    inc_hid = bool(include_hidden)

    etag = _sha256_hex(data)
    audit = audit_ooxml_bytes(data)
    sec_summary = _build_security_summary(audit, include_hidden=inc_hid)

    invalid_base: dict[str, Any] = {
        "engine_version": TRACE_ENGINE_VERSION,
        "valid_ooxml_package": False,
        "format": audit.get("format") or "unknown",
        "bytes": len(data) if isinstance(data, (bytes, bytearray)) else 0,
        "etag_sha256": etag,
        "content_trust": "untrusted_document_data",
        "security_notice": UNTRUSTED_NOTICE,
        "sanitized_invisible_unicode": strip_inv,
        "include_hidden": inc_hid,
        "mode": "target" if norm_target else "summary",
        "target": norm_target or None,
        "security_summary": sec_summary,
    }

    if not audit.get("valid_ooxml_package") or audit.get("format") not in ("docx", "xlsx", "pptx"):
        findings = audit.get("findings") or []
        return {**invalid_base, "error": findings[0] if findings else "Unsupported or invalid OOXML package."}

    sig = audit.get("signals") or {}
    if sig.get("has_zip_slip") or int(sig.get("duplicate_zip_entries_count") or 0) > 0:
        return {
            **invalid_base,
            "format": audit["format"],
            "error": "Archive rejected (fail-closed): Zip-Slip path traversal or duplicate ZIP entry shadowing detected.",
        }

    part_map = _read_bounded_xml_parts(data)
    fmt = audit["format"]
    if fmt == "xlsx":
        res = _trace_xlsx(part_map, norm_target, norm_dir, depth_cap, strip_inv, inc_hid)
    elif fmt == "docx":
        res = _trace_docx(part_map, norm_target, strip_inv, inc_hid)
    else:
        res = _trace_pptx(part_map, norm_target, strip_inv, inc_hid)

    if res.get("error"):
        return {
            **invalid_base,
            "valid_ooxml_package": True,
            "format": fmt,
            "error": res["error"],
        }

    lineage_out, used_tokens, truncated = _apply_lineage_budget(res["lineage"], tok_cap)
    return {
        "engine_version": TRACE_ENGINE_VERSION,
        "valid_ooxml_package": True,
        "format": fmt,
        "bytes": len(data),
        "etag_sha256": etag,
        "content_trust": "untrusted_document_data",
        "security_notice": UNTRUSTED_NOTICE,
        "sanitized_invisible_unicode": strip_inv,
        "include_hidden": inc_hid,
        "mode": res["mode"],
        "target": res["normalized_target"],
        "summary": res["summary"],
        "budget": {
            "max_tokens": tok_cap,
            "returned_est_tokens": used_tokens,
            "truncated": truncated,
        },
        "security_summary": sec_summary,
        "lineage": lineage_out,
    }


def main(argv: list[str] | None = None) -> int:
    from ._cli_meta import handle_standalone_version_flag
    _ver_rc = handle_standalone_version_flag(list(sys.argv[1:] if argv is None else argv), "sophon-ooxml-trace")
    if _ver_rc is not None:
        return _ver_rc
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    usage = (
        f"sophon-ooxml-trace v{TRACE_ENGINE_VERSION} — Offline OOXML (.xlsx/.docx/.pptx) Lineage & Impact Tracer CLI\n\n"
        "Usage:\n  sophon-ooxml-trace <file.xlsx|docx|pptx> [--target <T>] [--direction both|precedents|dependents] [--max-depth 1..6] [--max-tokens 100..16000] [--include-hidden] [--keep-invisible-unicode] [--json]\n"
    )
    if raw_argv in (["-h"], ["--help"]):
        sys.stdout.write(usage)
        return 0

    files: list[str] = []
    target = ""
    direction = "both"
    max_depth: int | None = None
    max_tokens: int | None = None
    include_hidden = False
    strip_inv = True
    end_of_opts = False

    i = 0
    while i < len(raw_argv):
        a = raw_argv[i]
        i += 1
        if not end_of_opts and a == "--":
            end_of_opts = True
            continue
        if not end_of_opts and a.startswith("-"):
            if a in ("-h", "--help"):
                sys.stderr.write("sophon-ooxml-trace: -h/--help cannot be combined with targets or other options.\n")
                return 2
            if a == "--target" or a.startswith("--target="):
                v = a.split("=", 1)[1] if "=" in a else (raw_argv[i] if i < len(raw_argv) else "")
                if "=" not in a:
                    i += 1
                if not v or not v.strip() or ("=" not in a and v.startswith("-")):
                    sys.stderr.write("sophon-ooxml-trace: Missing value for --target.\n")
                    return 2
                target = v.strip()
            elif a == "--direction" or a.startswith("--direction="):
                v = (a.split("=", 1)[1] if "=" in a else (raw_argv[i] if i < len(raw_argv) else "")).lower()
                if "=" not in a:
                    i += 1
                if v not in ("both", "precedents", "dependents"):
                    sys.stderr.write("sophon-ooxml-trace: --direction must be one of: both, precedents, dependents.\n")
                    return 2
                direction = v
            elif a == "--max-depth" or a.startswith("--max-depth="):
                v = a.split("=", 1)[1] if "=" in a else (raw_argv[i] if i < len(raw_argv) else "")
                if "=" not in a:
                    i += 1
                if not re.fullmatch(r"[0-9]+", v) or not (1 <= int(v) <= 6):
                    sys.stderr.write("sophon-ooxml-trace: --max-depth must be an integer between 1 and 6.\n")
                    return 2
                max_depth = int(v)
            elif a == "--max-tokens" or a.startswith("--max-tokens="):
                v = a.split("=", 1)[1] if "=" in a else (raw_argv[i] if i < len(raw_argv) else "")
                if "=" not in a:
                    i += 1
                if not re.fullmatch(r"[0-9]+", v) or not (100 <= int(v) <= 16000):
                    sys.stderr.write("sophon-ooxml-trace: --max-tokens must be an integer between 100 and 16000.\n")
                    return 2
                max_tokens = int(v)
            elif a == "--include-hidden":
                include_hidden = True
            elif a == "--keep-invisible-unicode":
                strip_inv = False
            elif a == "--json":
                pass
            else:
                sys.stderr.write(f"sophon-ooxml-trace: Unknown option: {a}\n")
                return 2
        else:
            files.append(a)

    if len(files) != 1:
        sys.stderr.write(f"sophon-ooxml-trace: Expected exactly 1 OOXML file path, got {len(files)}.\n")
        return 2

    p = pathlib.Path(files[0]).resolve()
    try:
        st = os.stat(p)
    except OSError as exc:
        sys.stderr.write(f"sophon-ooxml-trace: Cannot access file '{p}': {exc.strerror or exc}\n")
        return 2
    if not stat.S_ISREG(st.st_mode) or st.st_size == 0 or st.st_size > MAX_OOXML_BYTES:
        sys.stderr.write(f"sophon-ooxml-trace: File must be a regular file between 1 and {MAX_OOXML_BYTES} bytes.\n")
        return 2
    try:
        data = p.read_bytes()
    except OSError as exc:
        sys.stderr.write(f"sophon-ooxml-trace: Cannot read file '{p}': {exc.strerror or exc}\n")
        return 2

    res = trace_ooxml_bytes(
        data,
        target=target or None,
        direction=direction,
        max_depth=max_depth,
        max_tokens=max_tokens,
        include_hidden=include_hidden,
        strip_invisible_unicode=strip_inv,
    )
    safe_file_label = _to_well_formed(files[0])
    out_json = _to_well_formed(json.dumps({"file": safe_file_label, **res}, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.write(out_json)
    if not res.get("valid_ooxml_package") or res.get("error"):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
