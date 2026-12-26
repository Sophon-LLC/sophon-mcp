"""Zero-dependency L3 Structural & Semantic OOXML (.docx / .xlsx / .pptx) Diff Engine (v1.4.0).

Pure Python 3.9+ stdlib mirror of src/ooxml-diff.mjs & bin/ooxml-diff.mjs with exact deep-equality
parity: DOCX paragraph LCS / table / comment diff, XLSX sheet / cell / formula / hardcoded-override
diff with hidden-sheet redaction, PPTX slide / visibility / speaker-notes diff, security delta,
untrusted-content envelope, and strict token budgeting.

MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from typing import Any

from .ooxml import MAX_OOXML_BYTES, OOXML_ENGINE_VERSION, audit_ooxml_bytes
from .ooxml_context import (
    UNTRUSTED_NOTICE,
    _build_security_summary,
    _clamp_max_tokens,
    _parse_docx,
    _parse_pptx,
    _parse_xlsx,
    _read_bounded_xml_parts,
    _truncate_by_tokens,
    estimate_tokens,
)

DIFF_ENGINE_VERSION = OOXML_ENGINE_VERSION

_RISK_RANK = {"clean": 0, "low": 1, "medium": 2, "high": 3, "invalid": 4}
_FORMULA_ERR_RE = re.compile(r"^#(?:REF!|DIV/0!|VALUE!|NAME\?|N/A|NUM!|NULL!)$")
_MAX_LCS_ITEMS = 600
_MAX_TABLE_CELL_DIFFS = 300
_MAX_RAW_CHANGES = 1000
_TRUNCATABLE_FIELDS = (
    "before",
    "after",
    "value_before",
    "value_after",
    "formula_before",
    "formula_after",
    "title",
    "author",
    "sheet_name",
    "anchor",
    "ref",
    "comment_id",
)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest() if isinstance(data, (bytes, bytearray)) and len(data) > 0 else ""


def _compute_security_delta(
    before_audit: dict[str, Any], after_audit: dict[str, Any], include_hidden: bool = False
) -> dict[str, Any]:
    b = _build_security_summary(before_audit, include_hidden=include_hidden)
    a = _build_security_summary(after_audit, include_hidden=include_hidden)
    new_risks: list[str] = []

    if not b["has_macros"] and a["has_macros"]:
        new_risks.append("macros_added")
    if not b["has_dde_or_external_fields"] and a["has_dde_or_external_fields"]:
        new_risks.append("dde_or_external_fields_added")
    if a["external_beacons_count"] > b["external_beacons_count"]:
        new_risks.append(f"external_beacons_increased (+{a['external_beacons_count'] - b['external_beacons_count']})")
    if not b["has_xml_dtd_or_xxe"] and a["has_xml_dtd_or_xxe"]:
        new_risks.append("xml_dtd_or_xxe_added")
    if not b["has_zip_slip"] and a["has_zip_slip"]:
        new_risks.append("zip_slip_added")
    if a["duplicate_zip_entries_count"] > b["duplicate_zip_entries_count"]:
        new_risks.append(f"duplicate_zip_entries_increased (+{a['duplicate_zip_entries_count'] - b['duplicate_zip_entries_count']})")
    if a["tracked_deletions_count"] > b["tracked_deletions_count"]:
        new_risks.append(f"tracked_deletions_increased (+{a['tracked_deletions_count'] - b['tracked_deletions_count']})")
    if not b["has_hidden_text"] and a["has_hidden_text"]:
        new_risks.append("hidden_text_added")
    if a["very_hidden_sheets_count"] > b["very_hidden_sheets_count"]:
        new_risks.append(f"very_hidden_sheets_increased (+{a['very_hidden_sheets_count'] - b['very_hidden_sheets_count']})")
    if a["hidden_sheets_count"] > b["hidden_sheets_count"]:
        new_risks.append(f"hidden_sheets_increased (+{a['hidden_sheets_count'] - b['hidden_sheets_count']})")
    if a["hidden_slides_count"] > b["hidden_slides_count"]:
        new_risks.append(f"hidden_slides_increased (+{a['hidden_slides_count'] - b['hidden_slides_count']})")
    if a["speaker_notes_slides_count"] > b["speaker_notes_slides_count"]:
        new_risks.append(f"speaker_notes_increased (+{a['speaker_notes_slides_count'] - b['speaker_notes_slides_count']})")
    if a["comments_count"] > b["comments_count"]:
        new_risks.append(f"comments_increased (+{a['comments_count'] - b['comments_count']})")
    if a["formula_error_count"] > b["formula_error_count"]:
        new_risks.append(f"formula_errors_increased (+{a['formula_error_count'] - b['formula_error_count']})")

    b_tags = int((b.get("invisible_unicode_counts") or {}).get("unicode_tag") or 0)
    a_tags = int((a.get("invisible_unicode_counts") or {}).get("unicode_tag") or 0)
    if a_tags > b_tags:
        new_risks.append(f"invisible_unicode_tags_increased (+{a_tags - b_tags})")
    b_bidi = int((b.get("invisible_unicode_counts") or {}).get("bidi_control") or 0)
    a_bidi = int((a.get("invisible_unicode_counts") or {}).get("bidi_control") or 0)
    if a_bidi > b_bidi:
        new_risks.append(f"invisible_bidi_controls_increased (+{a_bidi - b_bidi})")

    risk_before = b.get("risk_level") or "unknown"
    risk_after = a.get("risk_level") or "unknown"
    risk_escalated = _RISK_RANK.get(risk_after, 0) > _RISK_RANK.get(risk_before, 0)

    return {
        "risk_before": risk_before,
        "risk_after": risk_after,
        "risk_escalated": risk_escalated,
        "new_risks": new_risks,
        "before": b,
        "after": a,
    }


def _lcs_diff_ops(a_keys: list[str], b_keys: list[str]) -> list[dict[str, Any]]:
    m = len(a_keys)
    n = len(b_keys)
    if m > _MAX_LCS_ITEMS or n > _MAX_LCS_ITEMS:
        ops: list[dict[str, Any]] = []
        for idx in range(max(m, n)):
            if idx < m and idx < n:
                if a_keys[idx] == b_keys[idx]:
                    ops.append({"op": "equal", "i": idx, "j": idx})
                else:
                    ops.append({"op": "remove", "i": idx})
                    ops.append({"op": "add", "j": idx})
            elif idx < m:
                ops.append({"op": "remove", "i": idx})
            else:
                ops.append({"op": "add", "j": idx})
        return ops

    dp = [[0] * (n + 1) for _ in range(m + 1)]
    for i in range(m - 1, -1, -1):
        row = dp[i]
        next_row = dp[i + 1]
        ai = a_keys[i]
        for j in range(n - 1, -1, -1):
            if ai == b_keys[j]:
                row[j] = next_row[j + 1] + 1
            else:
                row[j] = next_row[j] if next_row[j] >= row[j + 1] else row[j + 1]

    ops = []
    i = 0
    j = 0
    while i < m or j < n:
        if i < m and j < n and a_keys[i] == b_keys[j]:
            ops.append({"op": "equal", "i": i, "j": j})
            i += 1
            j += 1
        elif i < m and (j == n or dp[i + 1][j] >= dp[i][j + 1]):
            ops.append({"op": "remove", "i": i})
            i += 1
        else:
            ops.append({"op": "add", "j": j})
            j += 1
    return ops


def _diff_docx(
    before_doc: dict[str, Any], after_doc: dict[str, Any], include_hidden: bool
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    raw_changes: list[dict[str, Any]] = []
    paragraphs_added = 0
    paragraphs_removed = 0
    paragraphs_modified = 0
    table_changes = 0
    comment_changes = 0

    b_paras = before_doc.get("paragraphs") or []
    a_paras = after_doc.get("paragraphs") or []
    ops = _lcs_diff_ops(
        [f"{p['heading_level']}|{p['text']}" for p in b_paras],
        [f"{p['heading_level']}|{p['text']}" for p in a_paras],
    )

    idx = 0
    while idx < len(ops):
        if ops[idx]["op"] == "equal":
            idx += 1
            continue
        removed: list[dict[str, Any]] = []
        added: list[dict[str, Any]] = []
        while idx < len(ops) and ops[idx]["op"] != "equal":
            if ops[idx]["op"] == "remove":
                removed.append(b_paras[ops[idx]["i"]])
            else:
                added.append(a_paras[ops[idx]["j"]])
            idx += 1
        paired = min(len(removed), len(added))
        for k in range(paired):
            paragraphs_modified += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                raw_changes.append({
                    "kind": "paragraph_modified",
                    "anchor": f"para:{added[k]['para_index']}",
                    "before_para_index": removed[k]["para_index"],
                    "after_para_index": added[k]["para_index"],
                    "heading_level_before": removed[k]["heading_level"],
                    "heading_level_after": added[k]["heading_level"],
                    "before": removed[k]["text"],
                    "after": added[k]["text"],
                })
        for k in range(paired, len(removed)):
            paragraphs_removed += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                raw_changes.append({
                    "kind": "paragraph_removed",
                    "anchor": f"para:{removed[k]['para_index']}",
                    "before_para_index": removed[k]["para_index"],
                    "heading_level": removed[k]["heading_level"],
                    "before": removed[k]["text"],
                })
        for k in range(paired, len(added)):
            paragraphs_added += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                raw_changes.append({
                    "kind": "paragraph_added",
                    "anchor": f"para:{added[k]['para_index']}",
                    "after_para_index": added[k]["para_index"],
                    "heading_level": added[k]["heading_level"],
                    "after": added[k]["text"],
                })

    b_tables = before_doc.get("tables") or []
    a_tables = after_doc.get("tables") or []
    for t in range(max(len(b_tables), len(a_tables))):
        bt = b_tables[t] if t < len(b_tables) else None
        at = a_tables[t] if t < len(a_tables) else None
        if bt is None and at is not None:
            table_changes += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                raw_changes.append({
                    "kind": "table_added",
                    "anchor": f"tbl:{t}",
                    "rows": len(at["rows"]),
                    "cols": len(at["rows"][0]) if at["rows"] else 0,
                })
            continue
        if bt is not None and at is None:
            table_changes += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                raw_changes.append({
                    "kind": "table_removed",
                    "anchor": f"tbl:{t}",
                    "rows": len(bt["rows"]),
                    "cols": len(bt["rows"][0]) if bt["rows"] else 0,
                })
            continue
        assert bt is not None and at is not None
        per_table = 0
        max_rows = max(len(bt["rows"]), len(at["rows"]))
        for r in range(max_rows):
            if per_table >= _MAX_TABLE_CELL_DIFFS:
                break
            br = bt["rows"][r] if r < len(bt["rows"]) else []
            ar = at["rows"][r] if r < len(at["rows"]) else []
            for c in range(max(len(br), len(ar))):
                if per_table >= _MAX_TABLE_CELL_DIFFS:
                    break
                bv = str(br[c]) if c < len(br) else ""
                av = str(ar[c]) if c < len(ar) else ""
                if bv != av:
                    table_changes += 1
                    per_table += 1
                    if len(raw_changes) < _MAX_RAW_CHANGES:
                        raw_changes.append({
                            "kind": "table_cell_changed",
                            "anchor": f"tbl:{t}",
                            "row": r,
                            "col": c,
                            "before": bv,
                            "after": av,
                        })

    a_comments = {str(c["id"]): c for c in (after_doc.get("comments") or [])}
    seen_ids: set[str] = set()
    for c in before_doc.get("comments") or []:
        cid = str(c["id"])
        seen_ids.add(cid)
        ac = a_comments.get(cid)
        if ac is None:
            comment_changes += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                raw_changes.append(
                    {
                        "kind": "comment_removed",
                        "anchor": "comments",
                        "comment_id": cid,
                        "author": c["author"],
                        "before": c["text"],
                    }
                    if include_hidden
                    else {
                        "kind": "comment_removed",
                        "anchor": "comments",
                        "comment_id": cid,
                        "hidden_data_omitted": True,
                    }
                )
        elif c["text"] != ac["text"] or c["author"] != ac["author"]:
            comment_changes += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                raw_changes.append(
                    {
                        "kind": "comment_modified",
                        "anchor": "comments",
                        "comment_id": cid,
                        "author": ac["author"],
                        "before": c["text"],
                        "after": ac["text"],
                    }
                    if include_hidden
                    else {
                        "kind": "comment_modified",
                        "anchor": "comments",
                        "comment_id": cid,
                        "hidden_data_omitted": True,
                    }
                )
    for c in after_doc.get("comments") or []:
        cid = str(c["id"])
        if cid not in seen_ids:
            comment_changes += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                raw_changes.append(
                    {
                        "kind": "comment_added",
                        "anchor": "comments",
                        "comment_id": cid,
                        "author": c["author"],
                        "after": c["text"],
                    }
                    if include_hidden
                    else {
                        "kind": "comment_added",
                        "anchor": "comments",
                        "comment_id": cid,
                        "hidden_data_omitted": True,
                    }
                )

    summary = {
        "total_changes": paragraphs_added + paragraphs_removed + paragraphs_modified + table_changes + comment_changes,
        "paragraphs_added": paragraphs_added,
        "paragraphs_removed": paragraphs_removed,
        "paragraphs_modified": paragraphs_modified,
        "table_changes": table_changes,
        "comment_changes": comment_changes,
    }
    return summary, raw_changes


def _build_sheet_cell_map(sheet: dict[str, Any]) -> dict[str, dict[str, Any]]:
    cell_map: dict[str, dict[str, Any]] = {}
    for r in sheet.get("rows") or []:
        for c in r.get("cells") or []:
            key = c.get("ref") or f"R{r['row']}C{c['col']}"
            cell_map[key] = {
                "ref": key,
                "row": r["row"],
                "col": c["col"],
                "value": str(c.get("value") if c.get("value") is not None else ""),
                "formula": str(c["formula"]) if c.get("formula") else None,
            }
    return cell_map


def _diff_xlsx(
    before_wb: dict[str, Any], after_wb: dict[str, Any], include_hidden: bool
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    raw_changes: list[dict[str, Any]] = []
    sheets_added = 0
    sheets_removed = 0
    sheet_state_changes = 0
    cell_value_changes = 0
    formula_changes = 0
    formula_hardcoded_overrides = 0
    formula_errors_introduced = 0
    hidden_sheets_modified_redacted = 0

    a_by_key = {s["name"].lower(): s for s in (after_wb.get("sheets") or [])}
    visited: set[str] = set()

    def _disp_sheet(sheet: dict[str, Any]) -> tuple[str, str]:
        if sheet["state"] != "visible" and not include_hidden:
            return f"sheet:{sheet['index']}", f"[hidden#{sheet['index'] + 1}]"
        return sheet["anchor"], sheet["name"]

    for b_sheet in before_wb.get("sheets") or []:
        key = b_sheet["name"].lower()
        visited.add(key)
        a_sheet = a_by_key.get(key)
        if a_sheet is None:
            sheets_removed += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                d_anc, d_name = _disp_sheet(b_sheet)
                raw_changes.append({
                    "kind": "sheet_removed",
                    "anchor": d_anc,
                    "sheet_name": d_name,
                    "state": b_sheet["state"],
                    "row_count": 0 if (b_sheet["state"] != "visible" and not include_hidden) else b_sheet["row_count"],
                })
            continue

        is_hidden_fenced = (b_sheet["state"] != "visible" or a_sheet["state"] != "visible") and not include_hidden
        d_anc, d_name = (
            (f"sheet:{a_sheet['index']}", f"[hidden#{a_sheet['index'] + 1}]")
            if is_hidden_fenced
            else _disp_sheet(a_sheet)
        )

        if b_sheet["state"] != a_sheet["state"]:
            sheet_state_changes += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                raw_changes.append({
                    "kind": "sheet_state_changed",
                    "anchor": d_anc,
                    "sheet_name": d_name,
                    "state_before": b_sheet["state"],
                    "state_after": a_sheet["state"],
                })

        if is_hidden_fenced:
            if (b_sheet.get("raw_xml_sha256") or "") != (a_sheet.get("raw_xml_sha256") or ""):
                hidden_sheets_modified_redacted += 1
                if len(raw_changes) < _MAX_RAW_CHANGES:
                    raw_changes.append({
                        "kind": "hidden_sheet_modified",
                        "anchor": d_anc,
                        "sheet_name": d_name,
                        "state_before": b_sheet["state"],
                        "state_after": a_sheet["state"],
                        "hidden_data_omitted": True,
                    })
            continue

        b_cells = _build_sheet_cell_map(b_sheet)
        a_cells = _build_sheet_cell_map(a_sheet)
        all_keys = set(b_cells.keys()) | set(a_cells.keys())
        ordered_keys = sorted(
            all_keys,
            key=lambda ref: (
                (a_cells.get(ref) or b_cells[ref])["row"],
                (a_cells.get(ref) or b_cells[ref])["col"],
                ref,
            ),
        )

        for ref in ordered_keys:
            bc = b_cells.get(ref)
            ac = a_cells.get(ref)
            bv = bc["value"] if bc else ""
            av = ac["value"] if ac else ""
            bf = bc["formula"] if bc else None
            af = ac["formula"] if ac else None
            if bv == av and bf == af:
                continue

            introduced_error = bool(_FORMULA_ERR_RE.match(av)) and not bool(_FORMULA_ERR_RE.match(bv))
            if introduced_error:
                formula_errors_introduced += 1

            if bf and not af and av != "":
                formula_hardcoded_overrides += 1
                if len(raw_changes) < _MAX_RAW_CHANGES:
                    entry: dict[str, Any] = {
                        "kind": "formula_hardcoded_override",
                        "anchor": f"{a_sheet['anchor']}!{ref}",
                        "sheet_name": a_sheet["name"],
                        "ref": ref,
                        "formula_before": bf,
                        "value_before": bv,
                        "value_after": av,
                    }
                    if introduced_error:
                        entry["introduced_error"] = True
                    raw_changes.append(entry)
            elif bf != af:
                formula_changes += 1
                if len(raw_changes) < _MAX_RAW_CHANGES:
                    entry = {
                        "kind": "cell_formula_changed",
                        "anchor": f"{a_sheet['anchor']}!{ref}",
                        "sheet_name": a_sheet["name"],
                        "ref": ref,
                        "formula_before": bf,
                        "formula_after": af,
                        "value_before": bv,
                        "value_after": av,
                    }
                    if introduced_error:
                        entry["introduced_error"] = True
                    raw_changes.append(entry)
            else:
                cell_value_changes += 1
                if len(raw_changes) < _MAX_RAW_CHANGES:
                    entry = {
                        "kind": "cell_value_changed",
                        "anchor": f"{a_sheet['anchor']}!{ref}",
                        "sheet_name": a_sheet["name"],
                        "ref": ref,
                        "value_before": bv,
                        "value_after": av,
                    }
                    if introduced_error:
                        entry["introduced_error"] = True
                    raw_changes.append(entry)

    for a_sheet in after_wb.get("sheets") or []:
        key = a_sheet["name"].lower()
        if key not in visited:
            sheets_added += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                d_anc, d_name = _disp_sheet(a_sheet)
                redact = a_sheet["state"] != "visible" and not include_hidden
                raw_changes.append({
                    "kind": "sheet_added",
                    "anchor": d_anc,
                    "sheet_name": d_name,
                    "state": a_sheet["state"],
                    "row_count": 0 if redact else a_sheet["row_count"],
                    "formula_count": 0 if redact else a_sheet["formula_count"],
                })

    total_changes = (
        sheets_added
        + sheets_removed
        + sheet_state_changes
        + cell_value_changes
        + formula_changes
        + formula_hardcoded_overrides
        + hidden_sheets_modified_redacted
    )
    summary = {
        "total_changes": total_changes,
        "sheets_added": sheets_added,
        "sheets_removed": sheets_removed,
        "sheet_state_changes": sheet_state_changes,
        "cell_value_changes": cell_value_changes,
        "formula_changes": formula_changes,
        "formula_hardcoded_overrides": formula_hardcoded_overrides,
        "formula_errors_introduced": formula_errors_introduced,
        "hidden_sheets_modified_redacted": hidden_sheets_modified_redacted,
    }
    return summary, raw_changes


def _diff_pptx(
    before_deck: dict[str, Any], after_deck: dict[str, Any], include_hidden: bool
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    raw_changes: list[dict[str, Any]] = []
    slides_added = 0
    slides_removed = 0
    slides_modified = 0
    visibility_changes = 0
    speaker_notes_changes = 0

    b_slides = before_deck.get("slides") or []
    a_slides = after_deck.get("slides") or []
    for i in range(max(len(b_slides), len(a_slides))):
        num = i + 1
        bs = b_slides[i] if i < len(b_slides) else None
        as_ = a_slides[i] if i < len(a_slides) else None

        if bs is None and as_ is not None:
            slides_added += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                if as_["hidden"] and not include_hidden:
                    raw_changes.append({"kind": "hidden_slide_added", "anchor": as_["anchor"], "slide_number": num, "hidden_data_omitted": True})
                else:
                    raw_changes.append({
                        "kind": "slide_added",
                        "anchor": as_["anchor"],
                        "slide_number": num,
                        "title": as_["title"],
                        "paragraphs_count": len(as_["paragraphs"]),
                        "table_count": as_["table_count"],
                    })
            continue
        if bs is not None and as_ is None:
            slides_removed += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                if bs["hidden"] and not include_hidden:
                    raw_changes.append({"kind": "hidden_slide_removed", "anchor": bs["anchor"], "slide_number": num, "hidden_data_omitted": True})
                else:
                    raw_changes.append({"kind": "slide_removed", "anchor": bs["anchor"], "slide_number": num, "title": bs["title"]})
            continue

        assert bs is not None and as_ is not None
        if bs["hidden"] != as_["hidden"]:
            visibility_changes += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                raw_changes.append({
                    "kind": "slide_visibility_changed",
                    "anchor": as_["anchor"],
                    "slide_number": num,
                    "hidden_before": bs["hidden"],
                    "hidden_after": as_["hidden"],
                })

        b_body = "\n".join(bs.get("paragraphs") or [])
        a_body = "\n".join(as_.get("paragraphs") or [])
        b_tables_json = json.dumps(bs.get("tables") or [], ensure_ascii=False, separators=(",", ":"))
        a_tables_json = json.dumps(as_.get("tables") or [], ensure_ascii=False, separators=(",", ":"))
        body_differs = bs["title"] != as_["title"] or b_body != a_body or b_tables_json != a_tables_json

        if body_differs:
            slides_modified += 1
            if (bs["hidden"] or as_["hidden"]) and not include_hidden:
                if len(raw_changes) < _MAX_RAW_CHANGES:
                    raw_changes.append({"kind": "hidden_slide_modified", "anchor": as_["anchor"], "slide_number": num, "hidden_data_omitted": True})
            else:
                if bs["title"] != as_["title"] and len(raw_changes) < _MAX_RAW_CHANGES:
                    raw_changes.append({"kind": "slide_title_changed", "anchor": as_["anchor"], "slide_number": num, "before": bs["title"], "after": as_["title"]})
                if b_body != a_body and len(raw_changes) < _MAX_RAW_CHANGES:
                    raw_changes.append({"kind": "slide_body_changed", "anchor": as_["anchor"], "slide_number": num, "before": b_body, "after": a_body})
                if b_tables_json != a_tables_json and len(raw_changes) < _MAX_RAW_CHANGES:
                    raw_changes.append({
                        "kind": "slide_tables_changed",
                        "anchor": as_["anchor"],
                        "slide_number": num,
                        "before_table_count": bs["table_count"],
                        "after_table_count": as_["table_count"],
                    })

        if (bs.get("notes") or "") != (as_.get("notes") or ""):
            speaker_notes_changes += 1
            if len(raw_changes) < _MAX_RAW_CHANGES:
                if not include_hidden:
                    raw_changes.append({"kind": "speaker_notes_modified", "anchor": as_["notes_anchor"], "slide_number": num, "hidden_data_omitted": True})
                else:
                    raw_changes.append({
                        "kind": "speaker_notes_modified",
                        "anchor": as_["notes_anchor"],
                        "slide_number": num,
                        "before": bs.get("notes") or "",
                        "after": as_.get("notes") or "",
                    })

    summary = {
        "total_changes": slides_added + slides_removed + slides_modified + visibility_changes + speaker_notes_changes,
        "slides_added": slides_added,
        "slides_removed": slides_removed,
        "slides_modified": slides_modified,
        "visibility_changes": visibility_changes,
        "speaker_notes_changes": speaker_notes_changes,
    }
    return summary, raw_changes


def _trim_single_change_to_budget(entry: dict[str, Any], max_tokens: int) -> dict[str, Any]:
    known = [k for k in _TRUNCATABLE_FIELDS if isinstance(entry.get(k), str) and len(entry[k]) > 0]
    dynamic = [k for k in entry if k != "kind" and k not in known and isinstance(entry.get(k), str) and len(entry[k]) > 0]
    active = known + dynamic
    if not active:
        return entry
    skeleton = dict(entry)
    for k in active:
        skeleton[k] = ""
    overhead = estimate_tokens(skeleton)
    field_cap = max(4, (max(8, max_tokens - overhead) // len(active)) - 2)

    candidate = dict(entry)
    for _ in range(10):
        candidate = dict(entry)
        for k in active:
            candidate[k] = _truncate_by_tokens(entry[k], field_cap)[0] if field_cap > 0 else ""
        if estimate_tokens(candidate) <= max_tokens or field_cap == 0:
            break
        field_cap = 0 if field_cap <= 2 else max(1, int(field_cap * 0.6))
    return candidate


def _apply_token_budget(raw_changes: list[dict[str, Any]], max_tokens: int) -> tuple[list[dict[str, Any]], int, bool]:
    changes_out: list[dict[str, Any]] = []
    used_tokens = 0
    truncated = False

    for item in raw_changes:
        entry = item
        total_cost = estimate_tokens([*changes_out, entry])
        if total_cost > max_tokens and changes_out:
            truncated = True
            break
        if total_cost > max_tokens:
            entry = _trim_single_change_to_budget(entry, max(16, max_tokens - 2))
            total_cost = estimate_tokens([entry])
            truncated = True
        changes_out.append(entry)
        used_tokens = total_cost
        if truncated:
            break

    return changes_out, used_tokens, truncated


def diff_ooxml_bytes(
    before_data: bytes,
    after_data: bytes,
    *,
    max_tokens: int | None = None,
    include_hidden: bool = False,
    strip_invisible_unicode: bool = True,
) -> dict[str, Any]:
    budget_cap = _clamp_max_tokens("L2", max_tokens)
    before_etag = _sha256_hex(before_data)
    after_etag = _sha256_hex(after_data)
    before_audit = audit_ooxml_bytes(before_data)
    after_audit = audit_ooxml_bytes(after_data)
    security_delta = _compute_security_delta(before_audit, after_audit, include_hidden)

    invalid_base: dict[str, Any] = {
        "engine_version": DIFF_ENGINE_VERSION,
        "level": "L3",
        "valid_ooxml_pair": False,
        "before_etag_sha256": before_etag,
        "after_etag_sha256": after_etag,
        "content_trust": "untrusted_document_data",
        "security_notice": UNTRUSTED_NOTICE,
        "sanitized_invisible_unicode": strip_invisible_unicode,
        "include_hidden": include_hidden,
        "security_delta": security_delta,
    }

    b_fmt = before_audit.get("format") or "unknown"
    a_fmt = after_audit.get("format") or "unknown"
    if not before_audit.get("valid_ooxml_package") or b_fmt not in ("docx", "xlsx", "pptx"):
        reason = (before_audit.get("findings") or ["unsupported format"])[0]
        return {**invalid_base, "format": b_fmt, "error": f"Invalid or unsupported before OOXML package: {reason}"}
    if not after_audit.get("valid_ooxml_package") or a_fmt not in ("docx", "xlsx", "pptx"):
        reason = (after_audit.get("findings") or ["unsupported format"])[0]
        return {**invalid_base, "format": a_fmt, "error": f"Invalid or unsupported after OOXML package: {reason}"}
    if b_fmt != a_fmt:
        return {
            **invalid_base,
            "format": f"{b_fmt}_vs_{a_fmt}",
            "error": f"Format mismatch: cannot diff before ({b_fmt}) against after ({a_fmt}).",
        }
    b_sig = before_audit.get("signals") or {}
    a_sig = after_audit.get("signals") or {}
    if (
        b_sig.get("has_zip_slip")
        or int(b_sig.get("duplicate_zip_entries_count") or 0) > 0
        or a_sig.get("has_zip_slip")
        or int(a_sig.get("duplicate_zip_entries_count") or 0) > 0
    ):
        return {
            **invalid_base,
            "format": b_fmt,
            "error": "Archive pair rejected (fail-closed): Zip-Slip path traversal or duplicate ZIP entry shadowing detected.",
        }

    base: dict[str, Any] = {
        "engine_version": DIFF_ENGINE_VERSION,
        "level": "L3",
        "valid_ooxml_pair": True,
        "format": b_fmt,
        "identical_bytes": before_etag == after_etag,
        "before_etag_sha256": before_etag,
        "after_etag_sha256": after_etag,
        "content_trust": "untrusted_document_data",
        "security_notice": UNTRUSTED_NOTICE,
        "sanitized_invisible_unicode": strip_invisible_unicode,
        "include_hidden": include_hidden,
        "security_delta": security_delta,
    }

    if before_etag == after_etag:
        return {
            **base,
            "has_changes": False,
            "budget": {"max_tokens": budget_cap, "returned_est_tokens": 0, "truncated": False},
            "summary": {"total_changes": 0},
            "changes": [],
        }

    before_parts = _read_bounded_xml_parts(before_data)
    after_parts = _read_bounded_xml_parts(after_data)

    if b_fmt == "docx":
        b_doc = _parse_docx(before_parts, strip_invisible_unicode, include_hidden)
        a_doc = _parse_docx(after_parts, strip_invisible_unicode, include_hidden)
        summary, raw_changes = _diff_docx(b_doc, a_doc, include_hidden)
    elif b_fmt == "xlsx":
        b_wb = _parse_xlsx(before_parts, strip_invisible_unicode, include_hidden)
        a_wb = _parse_xlsx(after_parts, strip_invisible_unicode, include_hidden)
        summary, raw_changes = _diff_xlsx(b_wb, a_wb, include_hidden)
    else:
        b_deck = _parse_pptx(before_parts, strip_invisible_unicode)
        a_deck = _parse_pptx(after_parts, strip_invisible_unicode)
        summary, raw_changes = _diff_pptx(b_deck, a_deck, include_hidden)

    changes_out, used_tokens, truncated = _apply_token_budget(raw_changes, budget_cap)
    has_changes = (
        summary["total_changes"] > 0
        or len(security_delta["new_risks"]) > 0
        or security_delta["risk_before"] != security_delta["risk_after"]
    )

    return {
        **base,
        "has_changes": has_changes,
        "budget": {
            "max_tokens": budget_cap,
            "returned_est_tokens": used_tokens,
            "truncated": truncated or len(raw_changes) >= _MAX_RAW_CHANGES,
        },
        "summary": summary,
        "changes": changes_out,
    }


def _usage() -> str:
    return (
        f"sophon-ooxml-diff v{DIFF_ENGINE_VERSION} — Offline L3 Structural OOXML (.docx/.xlsx/.pptx) Diff CLI\n\n"
        "Usage:\n  sophon-ooxml-diff <before.docx|xlsx|pptx> <after.docx|xlsx|pptx> [options]\n\n"
        "Options:\n"
        "  --max-tokens <N>           Token budget cap (100..16000, default 2000)\n"
        "  --include-hidden           Include tracked deletions, vanished text, hidden sheets/slides & notes\n"
        "  --keep-invisible-unicode   Do not strip hidden Unicode Tag / Bidi / zero-width chars from text\n"
        "  --json                     Emit machine-readable JSON (default)\n"
        "  -h, --help                 Show this help (only when passed alone)\n"
    )


def _read_bounded_file(target_path: str, label: str) -> tuple[bytes | None, str]:
    resolved = os.path.abspath(target_path)
    try:
        st = os.stat(resolved)
    except OSError as exc:
        return None, f"Cannot access {label} file '{resolved}': {exc}"
    if not os.path.isfile(resolved):
        return None, f"{label} path is not a regular file: {resolved}"
    if st.st_size == 0 or st.st_size > MAX_OOXML_BYTES:
        return None, f"{label} file size ({st.st_size} bytes) must be between 1 byte and {MAX_OOXML_BYTES} bytes."
    try:
        with open(resolved, "rb") as fh:
            return fh.read(), ""
    except OSError as exc:
        return None, f"Cannot read {label} file '{resolved}': {exc}"


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) == 1 and args[0] in ("-h", "--help"):
        sys.stdout.write(_usage())
        return 0

    files: list[str] = []
    max_tokens: int | None = None
    include_hidden = False
    strip_invisible = True
    end_of_opts = False
    i = 0
    while i < len(args):
        a = args[i]
        if not end_of_opts and a == "--":
            end_of_opts = True
            i += 1
            continue
        if not end_of_opts and a.startswith("-"):
            if a in ("-h", "--help"):
                sys.stderr.write("sophon-ooxml-diff: -h/--help cannot be combined with targets or other options.\n")
                return 2
            if a == "--max-tokens" or a.startswith("--max-tokens="):
                if "=" in a:
                    raw_val = a.split("=", 1)[1]
                else:
                    i += 1
                    raw_val = args[i] if i < len(args) else ""
                if not raw_val.isdigit() or not (100 <= int(raw_val) <= 16000):
                    sys.stderr.write("sophon-ooxml-diff: --max-tokens must be an integer between 100 and 16000.\n")
                    return 2
                max_tokens = int(raw_val)
            elif a == "--include-hidden":
                include_hidden = True
            elif a == "--keep-invisible-unicode":
                strip_invisible = False
            elif a == "--json":
                pass
            else:
                sys.stderr.write(f"sophon-ooxml-diff: Unknown option: {a}\n")
                return 2
        else:
            files.append(a)
        i += 1

    if len(files) != 2:
        sys.stderr.write(f"sophon-ooxml-diff: Expected exactly 2 OOXML file paths (<before> <after>), got {len(files)}.\n")
        return 2

    before_bytes, b_err = _read_bounded_file(files[0], "before")
    if b_err or before_bytes is None:
        sys.stderr.write(f"sophon-ooxml-diff: {b_err}\n")
        return 2
    after_bytes, a_err = _read_bounded_file(files[1], "after")
    if a_err or after_bytes is None:
        sys.stderr.write(f"sophon-ooxml-diff: {a_err}\n")
        return 2

    res = diff_ooxml_bytes(
        before_bytes,
        after_bytes,
        max_tokens=max_tokens,
        include_hidden=include_hidden,
        strip_invisible_unicode=strip_invisible,
    )
    out = {"before_file": files[0], "after_file": files[1], **res}
    sys.stdout.write(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
    if not res.get("valid_ooxml_pair") or res.get("error"):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
