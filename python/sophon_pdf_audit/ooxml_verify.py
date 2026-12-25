"""Zero-dependency Python stdlib Deterministic OOXML Quality & Formula-Graph Verifier (v1.4.0).

Exact 1:1 mirror of src/ooxml-verify.mjs & bin/ooxml-verify.mjs:
  - XLSX: shared-formula expansion, directed precedent graph + iterative 3-color DFS cycle detection,
    missing cached <v> + fullCalcOnLoad check, dangling worksheet reference detection, vertical &
    horizontal R1C1 formula consistency checks (hardcoded plug overrides & pattern breaks), cached
    formula errors with precedents, volatile function inventory.
  - DOCX: unresolved template placeholders, broken internal bookmark hyperlinks, heading hierarchy
    skips, ragged/empty tables, unaccepted tracked changes & comments readiness.
  - PPTX: unresolved slide placeholders (incl. PowerPoint defaults), missing titles, empty slides,
    slide word/bullet density overflow, hidden slides & speaker-notes readiness.

MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import sys
import unicodedata
import urllib.parse
from typing import Any

from .ooxml import MAX_OOXML_BYTES, OOXML_ENGINE_VERSION, audit_ooxml_bytes
from .ooxml_context import (
    UNTRUSTED_NOTICE,
    _JS_WS_RE,
    _build_security_summary,
    _clamp_max_tokens,
    _get_clean_xml,
    _js_word_count,
    _parse_docx,
    _parse_pptx,
    _parse_rels_map,
    _parse_shared_strings,
    _read_bounded_xml_parts,
    _sanitize_text,
    _truncate_by_tokens,
    decode_xml_entities,
    estimate_tokens,
    scan_xml_linear,
)

VERIFY_ENGINE_VERSION = OOXML_ENGINE_VERSION

SARIF_VERIFY_RULES: list[dict[str, Any]] = [
    {
        "id": "SOPHON-VERIFY-001",
        "name": "CachedExcelFormulaError",
        "shortDescription": {"text": "Cached Excel formula error (#REF!, #DIV/0!, #VALUE!, #NAME?, #N/A, #NUM!, #NULL!)"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-VERIFY-002",
        "name": "ExcelCircularReference",
        "shortDescription": {"text": "Circular formula reference cycle detected in spreadsheet dependency graph"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-VERIFY-003",
        "name": "MissingFormulaCachedValue",
        "shortDescription": {"text": "Formula cell missing cached <v> value (stale-cache / zero-display risk)"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-VERIFY-004",
        "name": "DanglingWorksheetReference",
        "shortDescription": {"text": "Formula references a worksheet name that does not exist in workbook.xml"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-VERIFY-005",
        "name": "FormulaPatternBreakOrHardcodedOverride",
        "shortDescription": {"text": "Numeric hardcoded plug or divergent formula inside a consistent R1C1 formula column/row"},
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SOPHON-VERIFY-006",
        "name": "VolatileExcelFunction",
        "shortDescription": {"text": "Formula uses a volatile Excel function (INDIRECT, OFFSET, NOW, TODAY, RAND, RANDBETWEEN, INFO, CELL)"},
        "defaultConfiguration": {"level": "note"},
    },
    {
        "id": "SOPHON-VERIFY-007",
        "name": "UnresolvedTemplatePlaceholder",
        "shortDescription": {"text": "Unresolved template placeholder ({{...}}, [TBD], [TODO], [INSERT ...], Lorem ipsum) found in document"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-VERIFY-008",
        "name": "BrokenInternalBookmarkLink",
        "shortDescription": {"text": "DOCX internal hyperlink anchor references a missing bookmark"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-VERIFY-009",
        "name": "DocumentStructureOrSlideDensityIssue",
        "shortDescription": {"text": "Heading hierarchy skip, ragged/empty table, missing slide title, empty slide, or slide density overflow"},
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SOPHON-VERIFY-010",
        "name": "OutboundDeliveryReadinessReview",
        "shortDescription": {"text": "Unaccepted tracked changes, comments, hidden slides, or speaker notes present before delivery"},
        "defaultConfiguration": {"level": "warning"},
    },
]

_JS_WS_CH = r"[\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]"
_JS_TRIM_RE = re.compile(rf"^{_JS_WS_CH}+|{_JS_WS_CH}+$")
_ASCII_INT_RE = re.compile(r"^[0-9]+$")

_FORMULA_ERR_RE = re.compile(r"^#(?:REF!|DIV/0!|VALUE!|NAME\?|N/A|NUM!|NULL!)$")
_VOLATILE_FUNC_RE = re.compile(rf"(INDIRECT|OFFSET|NOW|TODAY|RAND|RANDBETWEEN|INFO|CELL){_JS_WS_CH}*\(", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(
    rf"(\{{\{{[^{{}}\r\n]{{1,80}}\}}\}}|\[{_JS_WS_CH}*(?:TBD|TODO|FIXME|INSERT(?:{_JS_WS_CH}+[^\]\r\n]{{1,60}})?|PLACEHOLDER(?:{_JS_WS_CH}*[:\-]?{_JS_WS_CH}*[^\]\r\n]{{0,40}})?){_JS_WS_CH}*\]|<<[^<>\r\n]{{1,60}}>>|(?<![A-Za-z0-9_])Lorem{_JS_WS_CH}+ipsum(?![A-Za-z0-9_]))",
    re.IGNORECASE,
)
_PPTX_DEFAULT_PLACEHOLDER_RE = re.compile(
    rf"(?<![A-Za-z0-9_])Click{_JS_WS_CH}+to{_JS_WS_CH}+add{_JS_WS_CH}+(?:title|subtitle|text)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_NUMERIC_LITERAL_RE = re.compile(r"^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")
_CELL_REF_RE = re.compile(r"^([A-Za-z]{1,3})([0-9]{1,7})$")
_A1_HEAD_RE = re.compile(r"^(\$?)([A-Za-z]{1,3})(\$?)([0-9]{1,7})")
_EDGE_SUMMARY_RE = re.compile(rf"^=?{_JS_WS_CH}*(?:SUM|AVERAGE|SUBTOTAL|AGGREGATE){_JS_WS_CH}*\(", re.IGNORECASE)


def _js_trim(text: str) -> str:
    return _JS_TRIM_RE.sub("", text) if text else ""
_OOXML_EXT_RE = re.compile(r"\.(docx|xlsx|pptx|docm|xlsm|pptm)$", re.IGNORECASE)
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", ".next"}
_STATUS_RANK = {"pass": 0, "warning": 1, "fail": 2, "invalid": 3}

_MAX_XLSX_CELLS_VERIFY = 60000
_MAX_RANGE_EXPANSION = 512
_MAX_GRAPH_NODES = 10000
_MAX_CYCLES = 20
_MAX_RAW_CHECKS = 500
_DEFAULT_MAX_WORDS_PER_SLIDE = 120
_DEFAULT_MAX_BULLETS_PER_SLIDE = 8


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest() if isinstance(data, (bytes, bytearray)) and len(data) > 0 else ""


def _slice_cp(text: Any, max_len: int) -> str:
    s = str(text if text is not None else "")
    return "" if max_len <= 0 else s[:max_len]


def _col_letters_to_num(letters: str) -> int:
    n = 0
    for ch in letters:
        n = n * 26 + (ord(ch) - 64)
    return n


def _col_num_to_letters(num: int) -> str:
    if not isinstance(num, int) or num < 1 or num > 16384:
        return ""
    out: list[str] = []
    n = num
    while n > 0:
        rem = (n - 1) % 26
        out.append(chr(65 + rem))
        n = (n - 1) // 26
    return "".join(reversed(out))


def _parse_cell_ref_strict(ref: str) -> tuple[int, int, str] | None:
    m = _CELL_REF_RE.match(str(ref or "").strip())
    if not m:
        return None
    col_l = m.group(1).upper()
    row_n = int(m.group(2))
    if row_n <= 0 or row_n > 1048576:
        return None
    col_n = _col_letters_to_num(col_l)
    if col_n <= 0 or col_n > 16384:
        return None
    return col_n, row_n, f"{col_l}{row_n}"


def _strip_formula_strings(formula: str) -> str:
    out: list[str] = []
    in_quote = False
    i = 0
    n = len(formula)
    while i < n:
        ch = formula[i]
        if ch == '"':
            if in_quote and i + 1 < n and formula[i + 1] == '"':
                i += 2
                out.append(" ")
                continue
            in_quote = not in_quote
            out.append(" ")
        else:
            out.append(" " if in_quote else ch)
        i += 1
    return "".join(out)


def _is_formula_ident_char(ch: str) -> bool:
    if not ch:
        return False
    if ch in ("_", "."):
        return True
    return unicodedata.category(ch)[0] in ("L", "N")


def _parse_a1_at(s: str, pos: int) -> dict[str, Any] | None:
    m = _A1_HEAD_RE.match(s[pos : pos + 16])
    if not m:
        return None
    end_pos = pos + len(m.group(0))
    next_ch = s[end_pos] if end_pos < len(s) else ""
    if next_ch in ("(", "!") or _is_formula_ident_char(next_ch):
        return None
    col_num = _col_letters_to_num(m.group(2).upper())
    row_num = int(m.group(4))
    if not (1 <= col_num <= 16384 and 1 <= row_num <= 1048576):
        return None
    return {
        "colAbs": m.group(1) == "$",
        "colNum": col_num,
        "rowAbs": m.group(3) == "$",
        "rowNum": row_num,
        "endPos": end_pos,
    }


def _scan_unquoted_sheet_prefix_end(s: str, start_idx: int) -> int:
    u1 = _parse_unquoted_sheet_span_at(s, start_idx)
    if u1 is None:
        return -1
    j = u1[1]
    n = len(s)
    if j < n and s[j] == "!":
        return j + 1
    if j < n and s[j] == ":":
        u2 = _parse_unquoted_sheet_span_at(s, j + 1)
        if u2 is not None and u2[1] < n and s[u2[1]] == "!":
            return u2[1] + 1
    return -1


def shift_shared_formula(master_formula: str, d_row: int, d_col: int) -> str:
    if not master_formula or (d_row == 0 and d_col == 0):
        return master_formula
    out: list[str] = []
    i = 0
    in_quote = False
    n = len(master_formula)
    while i < n:
        ch = master_formula[i]
        if ch == '"':
            out.append(ch)
            if in_quote and i + 1 < n and master_formula[i + 1] == '"':
                out.append('"')
                i += 2
                continue
            in_quote = not in_quote
            i += 1
            continue
        if in_quote:
            out.append(ch)
            i += 1
            continue
        if ch == "'":
            j = i + 1
            while j < n:
                if master_formula[j] == "'" and j + 1 < n and master_formula[j + 1] == "'":
                    j += 2
                elif master_formula[j] == "'":
                    j += 1
                    break
                else:
                    j += 1
            out.append(master_formula[i:j])
            i = j
            continue
        prev = master_formula[i - 1] if i > 0 else ""
        if not _is_formula_ident_char(prev):
            sheet_prefix_end = _scan_unquoted_sheet_prefix_end(master_formula, i)
            if sheet_prefix_end != -1:
                out.append(master_formula[i:sheet_prefix_end])
                i = sheet_prefix_end
                continue
            a1 = _parse_a1_at(master_formula, i)
            if a1 is not None:
                new_col = a1["colNum"] if a1["colAbs"] else a1["colNum"] + d_col
                new_row = a1["rowNum"] if a1["rowAbs"] else a1["rowNum"] + d_row
                if 1 <= new_col <= 16384 and 1 <= new_row <= 1048576:
                    out.append(
                        f"{'$' if a1['colAbs'] else ''}{_col_num_to_letters(new_col)}{'$' if a1['rowAbs'] else ''}{new_row}"
                    )
                else:
                    out.append("#REF!")
                i = a1["endPos"]
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def normalize_formula_to_r1c1(formula: str, base_row: int, base_col: int) -> str:
    out: list[str] = []
    i = 0
    in_quote = False
    src = _js_trim(str(formula or "").lstrip("="))
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == '"':
            out.append(ch)
            if in_quote and i + 1 < n and src[i + 1] == '"':
                out.append('"')
                i += 2
                continue
            in_quote = not in_quote
            i += 1
            continue
        if in_quote:
            out.append(ch)
            i += 1
            continue
        if _JS_WS_RE.fullmatch(ch):
            i += 1
            continue
        if ch == "'":
            j = i + 1
            while j < n:
                if src[j] == "'" and j + 1 < n and src[j + 1] == "'":
                    j += 2
                elif src[j] == "'":
                    j += 1
                    break
                else:
                    j += 1
            out.append(src[i:j].upper())
            i = j
            continue
        prev = src[i - 1] if i > 0 else ""
        if not _is_formula_ident_char(prev):
            sheet_prefix_end = _scan_unquoted_sheet_prefix_end(src, i)
            if sheet_prefix_end != -1:
                out.append(src[i:sheet_prefix_end].upper())
                i = sheet_prefix_end
                continue
            a1 = _parse_a1_at(src, i)
            if a1 is not None:
                r_tok = f"R{a1['rowNum']}" if a1["rowAbs"] else f"R[{a1['rowNum'] - base_row}]"
                c_tok = f"C{a1['colNum']}" if a1["colAbs"] else f"C[{a1['colNum'] - base_col}]"
                out.append(f"{r_tok}{c_tok}")
                i = a1["endPos"]
                continue
        out.append(ch.upper())
        i += 1
    return "".join(out)


def _is_attr_truthy(val: Any) -> bool:
    if val is None:
        return True
    return str(val).strip().lower() not in ("0", "false", "off")


def _parse_cell_range_box(ref_str: str) -> dict[str, int] | None:
    parts = str(ref_str or "").strip().split(":")
    p1 = _parse_cell_ref_strict(parts[0])
    if not p1:
        return None
    p2 = _parse_cell_ref_strict(parts[1]) if len(parts) > 1 else p1
    if not p2:
        return None
    return {
        "r1": min(p1[1], p2[1]),
        "r2": max(p1[1], p2[1]),
        "c1": min(p1[0], p2[0]),
        "c2": max(p1[0], p2[0]),
        "masterRow": p1[1],
        "masterCol": p1[0],
    }


def _parse_quoted_sheet_at(s: str, start_idx: int) -> tuple[bool, str, int]:
    n = len(s)
    j = start_idx + 1
    chunks: list[str] = []
    while j < n:
        if s[j] == "'":
            if j + 1 < n and s[j + 1] == "'":
                chunks.append("'")
                j += 2
                continue
            return True, "".join(chunks), j + 1
        chunks.append(s[j])
        j += 1
    return False, "".join(chunks), n


def _parse_unquoted_sheet_span_at(s: str, start_idx: int) -> tuple[str, int] | None:
    n = len(s)
    j = start_idx
    cnt = 0
    while j < n and cnt < 64:
        if not _is_formula_ident_char(s[j]):
            break
        j += 1
        cnt += 1
    return (s[start_idx:j], j) if cnt > 0 else None


def _parse_a1_range_at(s: str, pos: int) -> dict[str, int] | None:
    p1 = _parse_a1_at(s, pos)
    if p1 is None:
        return None
    c2 = p1["colNum"]
    r2 = p1["rowNum"]
    end_pos = p1["endPos"]
    if end_pos < len(s) and s[end_pos] == ":":
        p2 = _parse_a1_at(s, end_pos + 1)
        if p2 is not None:
            c2 = p2["colNum"]
            r2 = p2["rowNum"]
            end_pos = p2["endPos"]
    return {
        "r1": min(p1["rowNum"], r2),
        "r2": max(p1["rowNum"], r2),
        "c1": min(p1["colNum"], c2),
        "c2": max(p1["colNum"], c2),
        "endPos": end_pos,
    }


def extract_formula_refs(formula: str, current_sheet: str) -> list[dict[str, Any]]:
    # Strictly monotonic O(N) single-pass Unicode lexer (zero ReDoS backtracking)
    s = _strip_formula_strings(str(formula or ""))
    n = len(s)
    refs: list[dict[str, Any]] = []
    last_close_bracket = s.rfind("]")
    i = 0

    while i < n:
        ch = s[i]

        # 1. Unquoted external workbook reference: [1]Sheet!A1 or [1]财务!A1 or [1]S1:S3!A1 or [1]'Q1 '!A1
        if ch == "[":
            if i >= last_close_bracket:
                i += 1
                continue
            close_idx = s.find("]", i + 1)
            if close_idx == -1:
                i += 1
                continue
            j = close_idx + 1
            if j < n and s[j] == "'":
                q1_closed, _q1_txt, j = _parse_quoted_sheet_at(s, j)
                if q1_closed and j < n and s[j] == ":" and j + 1 < n and s[j + 1] == "'":
                    _, _, j = _parse_quoted_sheet_at(s, j + 1)
            else:
                u1 = _parse_unquoted_sheet_span_at(s, j)
                if u1 is not None:
                    j = u1[1]
                    if j < n and s[j] == ":":
                        u2 = _parse_unquoted_sheet_span_at(s, j + 1)
                        if u2 is not None:
                            j = u2[1]
            if j < n and s[j] == "!":
                j += 1
                rng = _parse_a1_range_at(s, j)
                if rng is not None:
                    j = rng["endPos"]
            i = j
            continue

        # 2. Quoted worksheet reference: 'Sheet 1'!A1, 'Q1 '!A1, 'Sheet 1:Sheet 3'!A1, 'Sheet 1':'Sheet 3'!A1
        if ch == "'":
            q1_closed, q1_txt, j = _parse_quoted_sheet_at(s, i)
            if not q1_closed:
                i = j
                continue
            q2_txt: str | None = None
            if j < n and s[j] == ":" and j + 1 < n and s[j + 1] == "'":
                q2_closed, q2_val, j2 = _parse_quoted_sheet_at(s, j + 1)
                if not q2_closed:
                    i = j2
                    continue
                q2_txt = q2_val
                j = j2
            if j < n and s[j] == "!":
                j += 1
                rng = _parse_a1_range_at(s, j)
                if rng is not None:
                    is_ext = ("[" in q1_txt) or (q2_txt is not None and "[" in q2_txt)
                    if (not is_ext) and q1_txt:
                        sheet_name = q1_txt
                        end_sheet_name = q2_txt
                        if end_sheet_name is None and ":" in sheet_name:
                            c_idx = sheet_name.index(":")
                            end_sheet_name = sheet_name[c_idx + 1 :]
                            sheet_name = sheet_name[:c_idx]
                        ref_obj: dict[str, Any] = {
                            "sheet": sheet_name,
                            "explicitSheet": True,
                            "r1": rng["r1"],
                            "r2": rng["r2"],
                            "c1": rng["c1"],
                            "c2": rng["c2"],
                        }
                        if end_sheet_name is not None:
                            ref_obj["endSheet"] = end_sheet_name
                        refs.append(ref_obj)
                    i = rng["endPos"]
                    continue
                i = j
                continue
            i = j
            continue

        # 3. Unquoted worksheet reference (ASCII or Unicode, e.g. 财务!A1, Sheet1:Sheet3!A1) or bare A1 ref
        prev = s[i - 1] if i > 0 else ""
        if (not _is_formula_ident_char(prev)) and prev not in ("]", "!"):
            u1 = _parse_unquoted_sheet_span_at(s, i)
            if u1 is not None:
                j = u1[1]
                u2_txt: str | None = None
                if j < n and s[j] == ":":
                    u2 = _parse_unquoted_sheet_span_at(s, j + 1)
                    if u2 is not None and u2[1] < n and s[u2[1]] == "!":
                        u2_txt = u2[0]
                        j = u2[1]
                if j < n and s[j] == "!":
                    j += 1
                    rng = _parse_a1_range_at(s, j)
                    if rng is not None:
                        ref_obj = {
                            "sheet": u1[0],
                            "explicitSheet": True,
                            "r1": rng["r1"],
                            "r2": rng["r2"],
                            "c1": rng["c1"],
                            "c2": rng["c2"],
                        }
                        if u2_txt is not None:
                            ref_obj["endSheet"] = u2_txt
                        refs.append(ref_obj)
                        i = rng["endPos"]
                        continue
                    i = j
                    continue

            rng = _parse_a1_range_at(s, i)
            if rng is not None:
                refs.append({
                    "sheet": current_sheet,
                    "explicitSheet": False,
                    "r1": rng["r1"],
                    "r2": rng["r2"],
                    "c1": rng["c1"],
                    "c2": rng["c2"],
                })
                i = rng["endPos"]
                continue

            if u1 is not None:
                i = u1[1]
                continue

        i += 1
    return refs


def _parse_xlsx_for_verify(part_map: dict[str, str], strip_invisible: bool, include_hidden: bool = False) -> dict[str, Any]:
    shared_strings = _parse_shared_strings(part_map, strip_invisible)
    wb_xml = _get_clean_xml(part_map, "xl/workbook.xml")
    wb_rels = _parse_rels_map(part_map, "xl/_rels/workbook.xml.rels")
    sheet_defs: list[dict[str, Any]] = []
    full_calc_on_load = False

    def on_wb_open(local: str, attrs: dict[str, str], _sc: bool) -> None:
        nonlocal full_calc_on_load
        if local == "sheet":
            name = _slice_cp(_sanitize_text(attrs.get("name") or f"Sheet{len(sheet_defs) + 1}", strip_invisible), 120)
            st_raw = str(attrs.get("state") or "visible").strip().lower()
            state = "veryHidden" if st_raw == "veryhidden" else ("hidden" if st_raw == "hidden" else "visible")
            rid = attrs.get("r:id") or attrs.get("id") or ""
            rel = wb_rels.get(rid)
            part_path = rel["target"] if rel else f"xl/worksheets/sheet{len(sheet_defs) + 1}.xml"
            sheet_defs.append({"index": len(sheet_defs), "name": name, "state": state, "partPath": part_path})
        elif local == "calcPr":
            fcol = str(attrs.get("fullCalcOnLoad") or "").strip().lower()
            if fcol in ("1", "true"):
                full_calc_on_load = True

    if wb_xml:
        scan_xml_linear(wb_xml, on_open=on_wb_open)

    if not sheet_defs:
        ws_names = sorted(p for p in part_map.keys() if p.startswith("xl/worksheets/") and p.endswith(".xml"))
        for idx, p in enumerate(ws_names):
            sheet_defs.append({"index": idx, "name": f"Sheet{idx + 1}", "state": "visible", "partPath": p})

    parsed_cell_total = 0
    sheets: list[dict[str, Any]] = []

    for sdef in sheet_defs:
        if not include_hidden and sdef["state"] != "visible":
            sheets.append({**sdef, "cells": []})
            continue
        ws_xml = _get_clean_xml(part_map, sdef["partPath"])
        raw_cells: list[dict[str, Any]] = []
        shared_masters: dict[str, dict[str, Any]] = {}
        special_boxes: list[dict[str, Any]] = []
        state_box: dict[str, Any] = {
            "row": 0,
            "row_cell_idx": 0,
            "cell": None,
            "in_v": False,
            "in_f": False,
            "in_is": False,
            "in_is_t": False,
        }

        def on_ws_open(local: str, attrs: dict[str, str], sc: bool) -> None:
            nonlocal parsed_cell_total
            if local == "row":
                try:
                    r_num = int(attrs.get("r") or 0)
                except ValueError:
                    r_num = 0
                state_box["row"] = r_num if r_num > 0 else state_box["row"] + 1
                state_box["row_cell_idx"] = 0
            elif local == "c" and parsed_cell_total < _MAX_XLSX_CELLS_VERIFY:
                state_box["row_cell_idx"] += 1
                parsed = _parse_cell_ref_strict(_sanitize_text(attrs.get("r") or "", strip_invisible))
                row = parsed[1] if parsed else max(state_box["row"], 1)
                col = parsed[0] if parsed else state_box["row_cell_idx"]
                ref = parsed[2] if parsed else f"{_col_num_to_letters(col) or 'A'}{row}"
                state_box["cell"] = {
                    "ref": ref,
                    "row": row,
                    "col": col,
                    "type": str(attrs.get("t") or ""),
                    "hasF": False,
                    "fType": "",
                    "fSi": "",
                    "fRef": "",
                    "fChunks": [],
                    "hasVTag": False,
                    "vChunks": [],
                    "isChunks": [],
                }
                parsed_cell_total += 1
            elif state_box["cell"] is not None:
                c = state_box["cell"]
                if local == "f":
                    c["hasF"] = True
                    c["fType"] = str(attrs.get("t") or "").strip().lower()
                    c["fSi"] = str(attrs.get("si")) if "si" in attrs else ""
                    c["fRef"] = str(attrs.get("ref") or "").strip()
                    if not sc:
                        state_box["in_f"] = True
                elif local == "v":
                    c["hasVTag"] = True
                    if not sc:
                        state_box["in_v"] = True
                elif local == "is" and not sc:
                    state_box["in_is"] = True
                elif state_box["in_is"] and local == "t" and not sc:
                    state_box["in_is_t"] = True

        def on_ws_text(raw: str) -> None:
            c = state_box["cell"]
            if c is None:
                return
            if state_box["in_v"]:
                c["vChunks"].append(decode_xml_entities(raw))
            elif state_box["in_f"]:
                c["fChunks"].append(decode_xml_entities(raw))
            elif state_box["in_is"] and state_box["in_is_t"]:
                c["isChunks"].append(decode_xml_entities(raw))

        def on_ws_close(local: str) -> None:
            if local == "v":
                state_box["in_v"] = False
            elif local == "f":
                state_box["in_f"] = False
            elif local == "t" and state_box["in_is"]:
                state_box["in_is_t"] = False
            elif local == "is":
                state_box["in_is"] = False
            elif local == "c" and state_box["cell"] is not None:
                c = state_box["cell"]
                raw_v = "".join(c["vChunks"])
                raw_f = _js_trim(_sanitize_text(_js_trim("".join(c["fChunks"])), strip_invisible).lstrip("="))
                if c["hasF"] and c["fType"] == "shared" and c["fSi"] != "" and raw_f:
                    shared_masters[c["fSi"]] = {"row": c["row"], "col": c["col"], "formula": raw_f}
                if c["hasF"] and c["fType"] in ("array", "datatable") and c["fRef"] and len(special_boxes) < 2000:
                    box = _parse_cell_range_box(c["fRef"])
                    if box is not None:
                        special_boxes.append({**box, "kind": c["fType"]})

                if c["type"] == "s":
                    idx_str = _js_trim(raw_v)
                    idx = int(idx_str) if _ASCII_INT_RE.match(idx_str) else -1
                    value = shared_strings[idx] if 0 <= idx < len(shared_strings) else _sanitize_text(raw_v, strip_invisible)
                elif c["type"] == "inlineStr":
                    value = _sanitize_text("".join(c["isChunks"]), strip_invisible)
                elif c["type"] == "b":
                    value = "TRUE" if raw_v == "1" else "FALSE"
                else:
                    value = _sanitize_text(raw_v, strip_invisible)

                has_cached_value = (value != "") if c["type"] == "inlineStr" else (c["hasVTag"] and _js_trim(raw_v) != "")
                val_trimmed = _js_trim(value)
                is_numeric = (
                    (not c["hasF"])
                    and c["type"] in ("", "n")
                    and val_trimmed != ""
                    and bool(_NUMERIC_LITERAL_RE.match(val_trimmed))
                )
                if c["hasF"] or value != "":
                    raw_cells.append({
                        "ref": c["ref"],
                        "row": c["row"],
                        "col": c["col"],
                        "type": c["type"],
                        "hasF": c["hasF"],
                        "fType": c["fType"],
                        "fSi": c["fSi"],
                        "rawF": raw_f,
                        "hasCachedValue": has_cached_value,
                        "value": value,
                        "isNumeric": is_numeric,
                    })
                state_box["cell"] = None

        if ws_xml:
            scan_xml_linear(ws_xml, on_open=on_ws_open, on_text=on_ws_text, on_close=on_ws_close)

        cells: list[dict[str, Any]] = []
        for c in raw_cells:
            resolved_f = c["rawF"]
            if c["hasF"] and c["fType"] == "shared" and not resolved_f and c["fSi"] != "" and c["fSi"] in shared_masters:
                m = shared_masters[c["fSi"]]
                resolved_f = shift_shared_formula(m["formula"], c["row"] - m["row"], c["col"] - m["col"])
            is_data_table = c["hasF"] and c["fType"] == "datatable"
            is_array_or_table_child = False
            for b in special_boxes:
                if b["r1"] <= c["row"] <= b["r2"] and b["c1"] <= c["col"] <= b["c2"]:
                    if b["kind"] == "datatable" or not (c["row"] == b["masterRow"] and c["col"] == b["masterCol"] and c["hasF"]):
                        is_array_or_table_child = True
                        break
            cells.append({
                "ref": c["ref"],
                "row": c["row"],
                "col": c["col"],
                "type": c["type"],
                "hasF": c["hasF"],
                "isDataTable": is_data_table,
                "isArrayOrTableChild": is_array_or_table_child,
                "formula": f"={resolved_f}" if resolved_f else None,
                "hasCachedValue": c["hasCachedValue"],
                "value": c["value"],
                "isNumeric": c["isNumeric"],
            })
        sheets.append({**sdef, "cells": cells})

    return {"sheets": sheets, "fullCalcOnLoad": full_calc_on_load}


def _find_circular_cycles(adj: dict[str, list[str]]) -> list[list[str]]:
    color: dict[str, int] = {}
    cycles: list[list[str]] = []
    seen_keys: set[str] = set()

    for start in sorted(adj.keys()):
        if len(cycles) >= _MAX_CYCLES:
            break
        if color.get(start, 0) != 0:
            continue
        stack: list[list[Any]] = [[start, 0]]
        path_nodes = [start]
        path_pos = {start: 0}
        color[start] = 1

        while stack and len(cycles) < _MAX_CYCLES:
            top = stack[-1]
            node = top[0]
            neighbors = adj.get(node, [])
            if top[1] < len(neighbors):
                nxt = neighbors[top[1]]
                top[1] += 1
                c = color.get(nxt, 0)
                if c == 0:
                    color[nxt] = 1
                    path_pos[nxt] = len(path_nodes)
                    path_nodes.append(nxt)
                    stack.append([nxt, 0])
                elif c == 1 and nxt in path_pos:
                    cyc = path_nodes[path_pos[nxt] :]
                    min_idx = min(range(len(cyc)), key=lambda k: cyc[k])
                    canon = cyc[min_idx:] + cyc[:min_idx]
                    key = "->".join(canon)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        cycles.append(canon + [canon[0]])
            else:
                stack.pop()
                path_nodes.pop()
                path_pos.pop(node, None)
                color[node] = 2

    return cycles


def _verify_xlsx(part_map: dict[str, str], strip_invisible: bool, include_hidden: bool) -> dict[str, Any]:
    wb = _parse_xlsx_for_verify(part_map, strip_invisible, include_hidden)
    checks: list[dict[str, Any]] = []
    all_sheet_names_lower = {s["name"].lower(): s["name"] for s in wb["sheets"]}
    sheet_index_lower = {s["name"].lower(): idx for idx, s in enumerate(wb["sheets"])}
    eligible_sheets = [s for s in wb["sheets"] if include_hidden or s["state"] == "visible"]
    hidden_sheets_skipped = len(wb["sheets"]) - len(eligible_sheets)

    formula_cells_count = 0
    formula_errors_count = 0
    missing_cache_count = 0
    dangling_sheet_refs_count = 0
    hardcoded_overrides_count = 0
    pattern_breaks_count = 0
    volatile_formulas_count = 0

    adj: dict[str, list[str]] = {}
    graph_nodes_count = 0

    def push_check(entry: dict[str, Any]) -> None:
        if len(checks) < _MAX_RAW_CHECKS:
            checks.append(entry)

    for sheet in eligible_sheets:
        by_col: dict[int, list[dict[str, Any]]] = {}
        by_row: dict[int, list[dict[str, Any]]] = {}
        for cell in sheet["cells"]:
            by_col.setdefault(cell["col"], []).append(cell)
            by_row.setdefault(cell["row"], []).append(cell)

        for cell in sheet["cells"]:
            node_id = f"{sheet['name']}!{cell['ref']}"
            is_err = cell["type"] == "e" or bool(_FORMULA_ERR_RE.match(cell["value"]))
            scrubbed_formula = _strip_formula_strings(cell["formula"]) if (cell["hasF"] and cell["formula"]) else ""
            has_formula_ref_error = bool(scrubbed_formula and re.search(r"#REF!", scrubbed_formula, re.IGNORECASE))
            precedents: list[str] = []

            if cell["hasF"] and cell["formula"]:
                formula_cells_count += 1
                refs = extract_formula_refs(cell["formula"], sheet["name"])
                edge_set: set[str] = set()
                dangling_seen: set[str] = set()

                for r in refs:
                    target_sheets: list[str] = []
                    if "endSheet" in r and r["endSheet"] is not None:
                        start_low = r["sheet"].lower()
                        end_low = r["endSheet"].lower()
                        missing_eps: list[str] = []
                        if start_low not in all_sheet_names_lower:
                            missing_eps.append(r["sheet"])
                        if end_low not in all_sheet_names_lower:
                            missing_eps.append(r["endSheet"])
                        for miss in missing_eps:
                            ml = miss.lower()
                            if ml not in dangling_seen:
                                dangling_seen.add(ml)
                                dangling_sheet_refs_count += 1
                                push_check({
                                    "rule_id": "SOPHON-VERIFY-004",
                                    "severity": "error",
                                    "category": "formula_graph",
                                    "anchor": f"sheet:{sheet['name']}!{cell['ref']}",
                                    "message": f'Formula references non-existent worksheet "{_slice_cp(miss, 80)}".',
                                    "evidence": {
                                        "formula": _truncate_by_tokens(cell["formula"], 40)[0],
                                        "missing_sheet": _slice_cp(miss, 80),
                                    },
                                })
                        if missing_eps:
                            continue
                        i1 = sheet_index_lower[start_low]
                        i2 = sheet_index_lower[end_low]
                        for si in range(min(i1, i2), max(i1, i2) + 1):
                            tab = wb["sheets"][si]
                            if include_hidden or tab["state"] == "visible":
                                target_sheets.append(tab["name"])
                    else:
                        target_low = r["sheet"].lower()
                        if r["explicitSheet"] and target_low not in all_sheet_names_lower:
                            if target_low not in dangling_seen:
                                dangling_seen.add(target_low)
                                dangling_sheet_refs_count += 1
                                push_check({
                                    "rule_id": "SOPHON-VERIFY-004",
                                    "severity": "error",
                                    "category": "formula_graph",
                                    "anchor": f"sheet:{sheet['name']}!{cell['ref']}",
                                    "message": f'Formula references non-existent worksheet "{_slice_cp(r["sheet"], 80)}".',
                                    "evidence": {
                                        "formula": _truncate_by_tokens(cell["formula"], 40)[0],
                                        "missing_sheet": _slice_cp(r["sheet"], 80),
                                    },
                                })
                            continue
                        target_sheets.append(all_sheet_names_lower.get(target_low, r["sheet"]))

                    area = (r["r2"] - r["r1"] + 1) * (r["c2"] - r["c1"] + 1) * max(1, len(target_sheets))
                    for canon_sheet in target_sheets:
                        if area <= _MAX_RANGE_EXPANSION:
                            for rr in range(r["r1"], r["r2"] + 1):
                                for cc in range(r["c1"], r["c2"] + 1):
                                    col_l = _col_num_to_letters(cc)
                                    if col_l:
                                        edge_set.add(f"{canon_sheet}!{col_l}{rr}")
                        else:
                            c1_l = _col_num_to_letters(r["c1"])
                            c2_l = _col_num_to_letters(r["c2"])
                            if c1_l:
                                edge_set.add(f"{canon_sheet}!{c1_l}{r['r1']}")
                            if c2_l:
                                edge_set.add(f"{canon_sheet}!{c2_l}{r['r2']}")

                precedents = sorted(edge_set)
                if graph_nodes_count < _MAX_GRAPH_NODES:
                    adj[node_id] = precedents
                    graph_nodes_count += 1

                if not cell["hasCachedValue"]:
                    missing_cache_count += 1
                    push_check({
                        "rule_id": "SOPHON-VERIFY-003",
                        "severity": "warning" if wb["fullCalcOnLoad"] else "error",
                        "category": "formula_integrity",
                        "anchor": f"sheet:{sheet['name']}!{cell['ref']}",
                        "message": (
                            "Formula cell has no cached <v> value (fullCalcOnLoad=1 is set, but static viewers see blank/0)."
                            if wb["fullCalcOnLoad"]
                            else 'Formula cell has no cached <v> value and workbook lacks fullCalcOnLoad="1" (stale-cache / zero-display risk).'
                        ),
                        "evidence": {
                            "formula": _truncate_by_tokens(cell["formula"], 40)[0],
                            "full_calc_on_load": wb["fullCalcOnLoad"],
                        },
                    })

                vol_hits = sorted({
                    m.group(1).upper()
                    for m in _VOLATILE_FUNC_RE.finditer(scrubbed_formula)
                    if not (m.start() > 0 and _is_formula_ident_char(scrubbed_formula[m.start() - 1]))
                })
                if vol_hits:
                    volatile_formulas_count += 1
                    push_check({
                        "rule_id": "SOPHON-VERIFY-006",
                        "severity": "info",
                        "category": "formula_graph",
                        "anchor": f"sheet:{sheet['name']}!{cell['ref']}",
                        "message": f"Formula uses volatile function(s): {', '.join(vol_hits)}.",
                        "evidence": {
                            "functions": vol_hits,
                            "formula": _truncate_by_tokens(cell["formula"], 40)[0],
                        },
                    })

            if is_err or has_formula_ref_error:
                formula_errors_count += 1
                err_val = _slice_cp(cell["value"], 24) if is_err else "#REF!"
                ev: dict[str, Any] = {"value": err_val}
                if cell["formula"]:
                    ev["formula"] = _truncate_by_tokens(cell["formula"], 40)[0]
                if precedents:
                    ev["precedents"] = precedents[:6]
                push_check({
                    "rule_id": "SOPHON-VERIFY-001",
                    "severity": "error",
                    "category": "formula_integrity",
                    "anchor": f"sheet:{sheet['name']}!{cell['ref']}",
                    "message": (
                        f"Cached Excel formula error {err_val} detected."
                        if is_err
                        else "Formula contains out-of-bounds or invalid #REF! error token."
                    ),
                    "evidence": ev,
                })

        flagged_consistency: set[str] = set()

        def check_series(groups: dict[int, list[dict[str, Any]]], axis: str) -> None:
            nonlocal hardcoded_overrides_count, pattern_breaks_count
            for key in sorted(groups.keys()):
                grp = sorted(groups[key], key=lambda c: c["row"] if axis == "column" else c["col"])
                data_cells = [c for c in grp if not c["isDataTable"] and not c["isArrayOrTableChild"] and (c["hasF"] or c["isNumeric"])]
                if len(data_cells) < 4:
                    continue
                r1c1_counts: dict[str, int] = {}
                r1c1_by_ref: dict[str, str] = {}
                for c in data_cells:
                    if c["hasF"] and c["formula"]:
                        sig = normalize_formula_to_r1c1(c["formula"], c["row"], c["col"])
                        r1c1_by_ref[c["ref"]] = sig
                        r1c1_counts[sig] = r1c1_counts.get(sig, 0) + 1
                if not r1c1_counts:
                    continue
                dom_sig = ""
                dom_cnt = 0
                for sig, cnt in r1c1_counts.items():
                    if cnt > dom_cnt or (cnt == dom_cnt and sig < dom_sig):
                        dom_sig = sig
                        dom_cnt = cnt
                last_cell = data_cells[-1]
                has_distinct_edge_summary = (
                    bool(last_cell["hasF"])
                    and r1c1_by_ref.get(last_cell["ref"]) != dom_sig
                    and bool(_EDGE_SUMMARY_RE.match(last_cell["formula"] or ""))
                )
                effective_series_len = len(data_cells) - 1 if has_distinct_edge_summary else len(data_cells)
                if dom_cnt < 3 or effective_series_len < 4 or (dom_cnt / effective_series_len) < 0.75:
                    continue
                for idx, c in enumerate(data_cells):
                    if c["ref"] in flagged_consistency:
                        continue
                    if (not c["hasF"]) and c["isNumeric"]:
                        flagged_consistency.add(c["ref"])
                        hardcoded_overrides_count += 1
                        push_check({
                            "rule_id": "SOPHON-VERIFY-005",
                            "severity": "warning",
                            "category": "formula_integrity",
                            "anchor": f"sheet:{sheet['name']}!{c['ref']}",
                            "message": f"Hardcoded numeric plug ({_slice_cp(c['value'], 32)}) breaks consistent {axis} formula pattern ({dom_cnt}/{effective_series_len} cells match).",
                            "evidence": {
                                "kind": "hardcoded_plug_override",
                                "axis": axis,
                                "value": _slice_cp(c["value"], 32),
                                "dominant_r1c1": _truncate_by_tokens(dom_sig, 32)[0],
                                "matching_cells": dom_cnt,
                                "series_cells": effective_series_len,
                            },
                        })
                    elif c["hasF"] and r1c1_by_ref.get(c["ref"]) != dom_sig:
                        is_edge_summary = idx == len(data_cells) - 1 and has_distinct_edge_summary
                        if not is_edge_summary:
                            flagged_consistency.add(c["ref"])
                            pattern_breaks_count += 1
                            push_check({
                                "rule_id": "SOPHON-VERIFY-005",
                                "severity": "warning",
                                "category": "formula_integrity",
                                "anchor": f"sheet:{sheet['name']}!{c['ref']}",
                                "message": f"Formula deviates from dominant {axis} R1C1 pattern ({dom_cnt}/{effective_series_len} cells match).",
                                "evidence": {
                                    "kind": "formula_pattern_break",
                                    "axis": axis,
                                    "formula": _truncate_by_tokens(c["formula"] or "", 40)[0],
                                    "cell_r1c1": _truncate_by_tokens(r1c1_by_ref.get(c["ref"]) or "", 32)[0],
                                    "dominant_r1c1": _truncate_by_tokens(dom_sig, 32)[0],
                                },
                            })

        check_series(by_col, "column")
        check_series(by_row, "row")

    cycles = _find_circular_cycles(adj)
    for cyc in cycles:
        suffix = " -> ..." if len(cyc) > 8 else ""
        push_check({
            "rule_id": "SOPHON-VERIFY-002",
            "severity": "error",
            "category": "formula_graph",
            "anchor": f"sheet:{cyc[0]}",
            "message": f"Circular formula reference cycle detected: {' -> '.join(cyc[:8])}{suffix}.",
            "evidence": {
                "cycle": cyc[:12],
                "cycle_length": len(cyc) - 1,
            },
        })

    return {
        "summary": {
            "sheets_inspected": len(eligible_sheets),
            "hidden_sheets_skipped": hidden_sheets_skipped,
            "full_calc_on_load": wb["fullCalcOnLoad"],
            "formula_cells": formula_cells_count,
            "formula_graph_nodes": len(adj),
            "formula_errors": formula_errors_count,
            "circular_cycles": len(cycles),
            "missing_formula_caches": missing_cache_count,
            "dangling_sheet_refs": dangling_sheet_refs_count,
            "hardcoded_plug_overrides": hardcoded_overrides_count,
            "formula_pattern_breaks": pattern_breaks_count,
            "volatile_formulas": volatile_formulas_count,
        },
        "checks": checks,
    }


def _find_placeholders(text: str, include_pptx_defaults: bool = False) -> list[str]:
    hits: list[str] = []
    for m in _PLACEHOLDER_RE.finditer(text or ""):
        hits.append(m.group(1))
        if len(hits) >= 10:
            break
    if include_pptx_defaults and len(hits) < 10:
        for m in _PPTX_DEFAULT_PLACEHOLDER_RE.finditer(text or ""):
            hits.append(m.group(0))
            if len(hits) >= 10:
                break
    return hits


def _verify_docx(part_map: dict[str, str], audit: dict[str, Any], strip_invisible: bool, include_hidden: bool) -> dict[str, Any]:
    doc = _parse_docx(part_map, strip_invisible, include_hidden)
    checks: list[dict[str, Any]] = []

    def push_check(entry: dict[str, Any]) -> None:
        if len(checks) < _MAX_RAW_CHECKS:
            checks.append(entry)

    placeholder_count = 0
    heading_skips = 0
    broken_bookmarks = 0
    ragged_tables = 0

    prev_heading = 0
    for p in doc["paragraphs"]:
        if p["heading_level"] > 0:
            if prev_heading > 0 and p["heading_level"] > prev_heading + 1:
                heading_skips += 1
                push_check({
                    "rule_id": "SOPHON-VERIFY-009",
                    "severity": "warning",
                    "category": "structure",
                    "anchor": f"para:{p['para_index']}",
                    "message": f"Heading hierarchy skip from H{prev_heading} to H{p['heading_level']}.",
                    "evidence": {
                        "from_level": prev_heading,
                        "to_level": p["heading_level"],
                        "heading_preview": _truncate_by_tokens(p["text"], 24)[0],
                    },
                })
            prev_heading = p["heading_level"]

        for tok in _find_placeholders(p["text"], False):
            placeholder_count += 1
            push_check({
                "rule_id": "SOPHON-VERIFY-007",
                "severity": "error",
                "category": "placeholders",
                "anchor": f"para:{p['para_index']}",
                "message": f'Unresolved template placeholder "{_slice_cp(tok, 60)}" found in paragraph.',
                "evidence": {
                    "placeholder": _slice_cp(tok, 60),
                    "excerpt": _truncate_by_tokens(p["text"], 28)[0],
                },
            })

    for tbl in doc["tables"]:
        rows = tbl["rows"]
        expected_cols = len(rows[0]) if rows else 0
        ragged_row = -1
        non_empty = 0
        for r_idx, row in enumerate(rows):
            if len(row) != expected_cols and ragged_row == -1:
                ragged_row = r_idx
            for c_idx, cell_val in enumerate(row):
                cell_txt = str(cell_val or "")
                if cell_txt.strip():
                    non_empty += 1
                for tok in _find_placeholders(cell_txt, False):
                    placeholder_count += 1
                    push_check({
                        "rule_id": "SOPHON-VERIFY-007",
                        "severity": "error",
                        "category": "placeholders",
                        "anchor": f"tbl:{tbl['table_index']}",
                        "message": f'Unresolved template placeholder "{_slice_cp(tok, 60)}" found in table row {r_idx + 1}, col {c_idx + 1}.',
                        "evidence": {"row": r_idx, "col": c_idx, "placeholder": _slice_cp(tok, 60)},
                    })
        if non_empty == 0:
            ragged_tables += 1
            push_check({
                "rule_id": "SOPHON-VERIFY-009",
                "severity": "warning",
                "category": "structure",
                "anchor": f"tbl:{tbl['table_index']}",
                "message": f"Table tbl:{tbl['table_index']} contains zero non-empty cells.",
                "evidence": {"rows": len(rows), "cols": expected_cols},
            })
        elif ragged_row != -1:
            ragged_tables += 1
            push_check({
                "rule_id": "SOPHON-VERIFY-009",
                "severity": "warning",
                "category": "structure",
                "anchor": f"tbl:{tbl['table_index']}",
                "message": f"Ragged table column count at row {ragged_row + 1} (expected {expected_cols} columns, found {len(rows[ragged_row])}).",
                "evidence": {"row": ragged_row, "expected_cols": expected_cols, "actual_cols": len(rows[ragged_row])},
            })

    doc_xml = _get_clean_xml(part_map, "word/document.xml")
    if doc_xml:
        bookmarks: set[str] = set()
        anchors: list[str] = []
        bm_st: dict[str, Any] = {
            "del_depth": 0,
            "in_run": False,
            "in_rpr": False,
            "run_hidden": False,
            "hl_stack": [],
        }

        def on_doc_open(local: str, attrs: dict[str, str], sc: bool) -> None:
            if local in ("del", "moveFrom") and not sc:
                bm_st["del_depth"] += 1
                if bm_st["hl_stack"]:
                    bm_st["hl_stack"][-1]["hadAnyRunOrDel"] = True
            elif local == "bookmarkStart":
                if include_hidden or bm_st["del_depth"] == 0:
                    nm = str(attrs.get("w:name") or attrs.get("name") or "").strip()
                    if nm:
                        bookmarks.add(nm)
            elif local == "hyperlink":
                anc = str(attrs.get("w:anchor") or attrs.get("anchor") or "").strip()
                entry = {
                    "anchor": anc,
                    "inDeleted": bm_st["del_depth"] > 0,
                    "hadAnyRunOrDel": False,
                    "visibleRunCount": 0,
                }
                if sc:
                    if anc and anc.lower() != "_top" and (include_hidden or not entry["inDeleted"]):
                        anchors.append(anc)
                else:
                    bm_st["hl_stack"].append(entry)
            elif local == "r":
                bm_st["in_run"] = not sc
                bm_st["run_hidden"] = False
                if bm_st["hl_stack"]:
                    cur = bm_st["hl_stack"][-1]
                    cur["hadAnyRunOrDel"] = True
                    if sc and bm_st["del_depth"] == 0:
                        cur["visibleRunCount"] += 1
            elif bm_st["in_run"] and local == "rPr" and not sc:
                bm_st["in_rpr"] = True
            elif bm_st["in_rpr"] and local in ("vanish", "webHidden"):
                val = attrs.get("w:val") if "w:val" in attrs else attrs.get("val")
                if _is_attr_truthy(val):
                    bm_st["run_hidden"] = True

        def on_doc_close(local: str) -> None:
            if local == "rPr":
                bm_st["in_rpr"] = False
            elif local == "r":
                if bm_st["in_run"] and bm_st["hl_stack"] and bm_st["del_depth"] == 0 and not bm_st["run_hidden"]:
                    bm_st["hl_stack"][-1]["visibleRunCount"] += 1
                bm_st["in_run"] = False
                bm_st["run_hidden"] = False
            elif local in ("del", "moveFrom"):
                if bm_st["del_depth"] > 0:
                    bm_st["del_depth"] -= 1
            elif local == "hyperlink" and bm_st["hl_stack"]:
                entry = bm_st["hl_stack"].pop()
                anc = entry["anchor"]
                if anc and anc.lower() != "_top":
                    if include_hidden or (not entry["inDeleted"] and (not entry["hadAnyRunOrDel"] or entry["visibleRunCount"] > 0)):
                        anchors.append(anc)

        scan_xml_linear(doc_xml, on_open=on_doc_open, on_close=on_doc_close)
        reported: set[str] = set()
        for anc in anchors:
            if anc not in bookmarks and anc not in reported:
                reported.add(anc)
                broken_bookmarks += 1
                clean_anc = _slice_cp(_sanitize_text(anc, strip_invisible), 64)
                push_check({
                    "rule_id": "SOPHON-VERIFY-008",
                    "severity": "error",
                    "category": "structure",
                    "anchor": "all",
                    "message": f'Internal hyperlink references missing bookmark "{clean_anc}".',
                    "evidence": {"missing_bookmark": clean_anc},
                })

    sig = audit.get("signals") or {}
    del_cnt = int(sig.get("tracked_deletions_count") or 0)
    ins_cnt = int(sig.get("tracked_insertions_count") or 0)
    com_cnt = int(sig.get("comments_count") or 0)
    if del_cnt > 0 or ins_cnt > 0:
        push_check({
            "rule_id": "SOPHON-VERIFY-010",
            "severity": "warning",
            "category": "readiness",
            "anchor": "all",
            "message": f"Document retains unaccepted tracked changes (deletions={del_cnt}, insertions={ins_cnt}).",
            "evidence": {"tracked_deletions_count": del_cnt, "tracked_insertions_count": ins_cnt},
        })
    if com_cnt > 0:
        push_check({
            "rule_id": "SOPHON-VERIFY-010",
            "severity": "warning",
            "category": "readiness",
            "anchor": "comments",
            "message": f"Document retains {com_cnt} internal comment(s) prior to delivery.",
            "evidence": {"comments_count": com_cnt},
        })

    return {
        "summary": {
            "paragraphs": len(doc["paragraphs"]),
            "sections": len(doc["sections"]),
            "tables": len(doc["tables"]),
            "word_count": doc["word_count"],
            "unresolved_placeholders": placeholder_count,
            "heading_skips": heading_skips,
            "broken_bookmarks": broken_bookmarks,
            "ragged_or_empty_tables": ragged_tables,
            "tracked_deletions": del_cnt,
            "tracked_insertions": ins_cnt,
            "comments": com_cnt,
        },
        "checks": checks,
    }


def _verify_pptx(
    part_map: dict[str, str],
    audit: dict[str, Any],
    strip_invisible: bool,
    include_hidden: bool,
    max_words: int,
    max_bullets: int,
) -> dict[str, Any]:
    deck = _parse_pptx(part_map, strip_invisible)
    checks: list[dict[str, Any]] = []

    def push_check(entry: dict[str, Any]) -> None:
        if len(checks) < _MAX_RAW_CHECKS:
            checks.append(entry)

    eligible_slides = [s for s in deck["slides"] if include_hidden or not s["hidden"]]
    hidden_skipped = len(deck["slides"]) - len(eligible_slides)

    placeholder_count = 0
    missing_titles = 0
    empty_slides = 0
    dense_slides = 0

    for s in eligible_slides:
        combined = "\n".join(s.get("paragraphs") or [])
        words = _js_word_count(combined) if combined else 0
        bullets = len(s.get("paragraphs") or [])
        if words == 0 and s["table_count"] == 0:
            empty_slides += 1
            push_check({
                "rule_id": "SOPHON-VERIFY-009",
                "severity": "warning",
                "category": "structure",
                "anchor": s["anchor"],
                "message": f"Slide {s['slide_number']} is empty (0 body words and 0 tables).",
                "evidence": {"slide_number": s["slide_number"]},
            })
        else:
            if not s["title"] or s["title"] == f"(Slide {s['slide_number']})":
                missing_titles += 1
                push_check({
                    "rule_id": "SOPHON-VERIFY-009",
                    "severity": "warning",
                    "category": "structure",
                    "anchor": s["anchor"],
                    "message": f"Slide {s['slide_number']} is missing a slide title.",
                    "evidence": {"slide_number": s["slide_number"]},
                })
            if words > max_words or bullets > max_bullets:
                dense_slides += 1
                push_check({
                    "rule_id": "SOPHON-VERIFY-009",
                    "severity": "warning",
                    "category": "density",
                    "anchor": s["anchor"],
                    "message": f"Slide {s['slide_number']} exceeds executive density budget (words={words}/{max_words}, blocks={bullets}/{max_bullets}).",
                    "evidence": {
                        "slide_number": s["slide_number"],
                        "word_count": words,
                        "max_words_per_slide": max_words,
                        "block_count": bullets,
                        "max_bullets_per_slide": max_bullets,
                    },
                })

        for tok in _find_placeholders(combined, True):
            placeholder_count += 1
            push_check({
                "rule_id": "SOPHON-VERIFY-007",
                "severity": "error",
                "category": "placeholders",
                "anchor": s["anchor"],
                "message": f'Unresolved template placeholder "{_slice_cp(tok, 60)}" on slide {s["slide_number"]}.',
                "evidence": {"slide_number": s["slide_number"], "placeholder": _slice_cp(tok, 60)},
            })
        for t_idx, tbl in enumerate(s.get("tables") or []):
            for r_idx, row in enumerate(tbl):
                for c_idx, cell_val in enumerate(row):
                    for tok in _find_placeholders(str(cell_val or ""), True):
                        placeholder_count += 1
                        push_check({
                            "rule_id": "SOPHON-VERIFY-007",
                            "severity": "error",
                            "category": "placeholders",
                            "anchor": s["anchor"],
                            "message": f'Unresolved placeholder "{_slice_cp(tok, 60)}" in slide {s["slide_number"]} table.',
                            "evidence": {
                                "slide_number": s["slide_number"],
                                "table_index": t_idx,
                                "row": r_idx,
                                "col": c_idx,
                                "placeholder": _slice_cp(tok, 60),
                            },
                        })

    sig = audit.get("signals") or {}
    hidden_cnt = int(sig.get("hidden_slides_count") or 0)
    notes_cnt = int(sig.get("speaker_notes_slides_count") or 0)
    if hidden_cnt > 0 or notes_cnt > 0:
        push_check({
            "rule_id": "SOPHON-VERIFY-010",
            "severity": "warning",
            "category": "readiness",
            "anchor": "all",
            "message": f"Deck retains hidden slides ({hidden_cnt}) or speaker notes ({notes_cnt} slide(s)) — confirm before external sharing.",
            "evidence": {"hidden_slides_count": hidden_cnt, "speaker_notes_slides_count": notes_cnt},
        })

    return {
        "summary": {
            "slides_inspected": len(eligible_slides),
            "hidden_slides_skipped": hidden_skipped,
            "unresolved_placeholders": placeholder_count,
            "missing_titles": missing_titles,
            "empty_slides": empty_slides,
            "dense_slides": dense_slides,
            "speaker_notes_slides": notes_cnt,
        },
        "checks": checks,
    }


def _apply_checks_token_budget(raw_checks: list[dict[str, Any]], max_tokens: int) -> tuple[list[dict[str, Any]], int, bool]:
    out: list[dict[str, Any]] = []
    used = 0
    truncated = False
    for item in raw_checks:
        tentative = out + [item]
        cost = estimate_tokens(tentative)
        if cost > max_tokens and out:
            truncated = True
            break
        if cost > max_tokens:
            compact = {
                "rule_id": item["rule_id"],
                "severity": item["severity"],
                "category": item["category"],
                "anchor": _truncate_by_tokens(str(item.get("anchor") or ""), min(16, max(4, max_tokens // 6)))[0],
                "message": _truncate_by_tokens(str(item.get("message") or ""), max(8, max_tokens - 36))[0],
            }
            guard = 0
            while estimate_tokens([compact]) > max_tokens and guard < 32:
                guard += 1
                if compact["message"]:
                    m = compact["message"]
                    compact["message"] = "" if len(m) <= 1 else m[: len(m) // 2]
                elif compact["anchor"]:
                    a = compact["anchor"]
                    compact["anchor"] = "" if len(a) <= 1 else a[: len(a) // 2]
                else:
                    break
            if estimate_tokens([compact]) <= max_tokens:
                out.append(compact)
                used = estimate_tokens(out)
            else:
                used = estimate_tokens(out)
            truncated = True
            break
        out.append(item)
        used = cost
    return out, used, truncated


def _clamp_int(raw: int | None, fallback: int, lo: int, hi: int) -> int:
    if raw is None:
        return fallback
    try:
        n = int(raw)
    except (TypeError, ValueError):
        return fallback
    return min(max(n, lo), hi)


def verify_ooxml_bytes(
    data: bytes,
    *,
    max_tokens: int | None = None,
    max_words_per_slide: int | None = None,
    max_bullets_per_slide: int | None = None,
    include_hidden: bool = False,
    strip_invisible_unicode: bool = True,
) -> dict[str, Any]:
    tok_cap = _clamp_max_tokens("L2", max_tokens)
    words_cap = _clamp_int(max_words_per_slide, _DEFAULT_MAX_WORDS_PER_SLIDE, 30, 1000)
    bullets_cap = _clamp_int(max_bullets_per_slide, _DEFAULT_MAX_BULLETS_PER_SLIDE, 3, 50)
    strip_inv = bool(strip_invisible_unicode)
    inc_hid = bool(include_hidden)

    etag = _sha256_hex(data)
    audit = audit_ooxml_bytes(data)
    sec_summary = _build_security_summary(audit)

    invalid_base: dict[str, Any] = {
        "engine_version": VERIFY_ENGINE_VERSION,
        "valid_ooxml_package": False,
        "format": audit.get("format") or "unknown",
        "bytes": len(data) if isinstance(data, (bytes, bytearray)) else 0,
        "etag_sha256": etag,
        "content_trust": "untrusted_document_data",
        "security_notice": UNTRUSTED_NOTICE,
        "sanitized_invisible_unicode": strip_inv,
        "include_hidden": inc_hid,
        "passed": False,
        "status": "invalid",
        "score": 0,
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
        res = _verify_xlsx(part_map, strip_inv, inc_hid)
    elif fmt == "docx":
        res = _verify_docx(part_map, audit, strip_inv, inc_hid)
    else:
        res = _verify_pptx(part_map, audit, strip_inv, inc_hid, words_cap, bullets_cap)

    error_count = sum(1 for c in res["checks"] if c["severity"] == "error")
    warning_count = sum(1 for c in res["checks"] if c["severity"] == "warning")
    info_count = len(res["checks"]) - error_count - warning_count

    sev_rank = {"error": 0, "warning": 1, "info": 2}
    ordered = [c for _, c in sorted(enumerate(res["checks"]), key=lambda x: (sev_rank.get(x[1]["severity"], 3), x[0]))]
    checks_out, used_tokens, truncated = _apply_checks_token_budget(ordered, tok_cap)
    status = "fail" if error_count > 0 else ("warning" if warning_count > 0 else "pass")
    score = max(0, 100 - error_count * 15 - warning_count * 5)

    return {
        "engine_version": VERIFY_ENGINE_VERSION,
        "valid_ooxml_package": True,
        "format": fmt,
        "bytes": len(data),
        "etag_sha256": etag,
        "content_trust": "untrusted_document_data",
        "security_notice": UNTRUSTED_NOTICE,
        "sanitized_invisible_unicode": strip_inv,
        "include_hidden": inc_hid,
        "passed": error_count == 0,
        "status": status,
        "score": score,
        "summary": {
            **res["summary"],
            "total_checks": len(ordered),
            "error_count": error_count,
            "warning_count": warning_count,
            "info_count": info_count,
        },
        "budget": {
            "max_tokens": tok_cap,
            "returned_est_tokens": used_tokens,
            "truncated": truncated or len(res["checks"]) >= _MAX_RAW_CHECKS,
        },
        "security_summary": sec_summary,
        "checks": checks_out,
    }


def _display_rel(file_path: str) -> str:
    try:
        rel = os.path.relpath(os.path.abspath(file_path), os.getcwd())
    except ValueError:
        return os.path.basename(file_path)
    if not rel or rel.startswith("..") or os.path.isabs(rel):
        return os.path.basename(file_path)
    return rel.replace(os.sep, "/")


def _safe_sarif_uri(file_path: str) -> str:
    return "/".join(urllib.parse.quote(seg, safe="") for seg in _display_rel(file_path).split("/"))


def _escape_md_cell(text: str) -> str:
    s = re.sub(r"[\x00-\x1f\x7f]", " ", str(text or ""))
    s = re.sub(r"\s+", " ", s).strip()
    for ch, rep in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ("[", "\\["), ("]", "\\]"), ("`", "\\`"), ("|", "\\|")):
        s = s.replace(ch, rep)
    return s


def _escape_md_code(text: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f`|<>\[\]&]", "_", str(text or ""))


def _build_sarif(results: list[dict[str, Any]]) -> dict[str, Any]:
    sarif_results: list[dict[str, Any]] = []
    for r in results:
        uri = _safe_sarif_uri(r["file"])
        if not r.get("valid_ooxml_package"):
            sarif_results.append({
                "ruleId": "SOPHON-VERIFY-009",
                "level": "error",
                "message": {"text": f"Invalid or rejected OOXML archive ({r.get('error') or 'unreadable'}) in {uri}."},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            })
            continue
        for c in r.get("checks") or []:
            lvl = "error" if c["severity"] == "error" else ("warning" if c["severity"] == "warning" else "note")
            sarif_results.append({
                "ruleId": c["rule_id"],
                "level": lvl,
                "message": {"text": f"[{c['anchor']}] {c['message']}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sophon-ooxml-verify",
                        "version": VERIFY_ENGINE_VERSION,
                        "informationUri": "https://github.com/Sophon-LLC/sophon-mcp",
                        "rules": SARIF_VERIFY_RULES,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def _write_text_fail_closed(path_str: str, content: str, append: bool = False) -> None:
    try:
        mode = "a" if append else "w"
        with open(path_str, mode, encoding="utf-8") as fh:
            fh.write(content)
    except OSError as exc:
        sys.stderr.write(f"Cannot write '{path_str}': {exc.strerror or exc}\n")
        raise SystemExit(2)


def _collect_files(targets: list[str]) -> list[str]:
    files: list[str] = []
    seen: set[str] = set()
    for t in targets:
        p = pathlib.Path(t).resolve()
        try:
            st = os.stat(p)
        except OSError as exc:
            sys.stderr.write(f"Cannot access target '{t}': {exc.strerror or exc}\n")
            raise SystemExit(2)
        import stat as _stat
        if _stat.S_ISREG(st.st_mode):
            key = str(p)
            if key not in seen:
                seen.add(key)
                files.append(key)
        elif _stat.S_ISDIR(st.st_mode):
            def _on_walk_err(err: OSError) -> None:
                sys.stderr.write(f"Cannot read directory '{err.filename or p}': {err.strerror or err}\n")
                raise SystemExit(2)

            for root, dirs, names in os.walk(p, onerror=_on_walk_err):
                dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
                for nm in sorted(names):
                    if _OOXML_EXT_RE.search(nm):
                        full = str(pathlib.Path(root, nm).resolve())
                        if full not in seen:
                            seen.add(full)
                            files.append(full)
        else:
            sys.stderr.write(f"Unsupported non-regular file target '{t}'.\n")
            raise SystemExit(2)
    return sorted(files)


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if len(args_list) == 1 and args_list[0] in ("-h", "--help"):
        print(
            f"sophon-ooxml-verify v{VERIFY_ENGINE_VERSION} — Offline OOXML Quality & Formula-Graph Gate CLI\n"
            "Usage: sophon-ooxml-verify [--fail-on error|warning|none] [--max-tokens N] [--max-words-per-slide N] "
            "[--max-bullets-per-slide N] [--include-hidden] [--keep-invisible-unicode] [--json] [--sarif PATH] "
            "[--summary-file PATH] [--allow-empty] <file-or-dir...>"
        )
        return 0

    fail_on = "error"
    max_tokens: int | None = None
    max_words: int | None = None
    max_bullets: int | None = None
    include_hidden = False
    strip_inv = True
    as_json = False
    sarif_file = ""
    summary_file = ""
    allow_empty = False
    targets: list[str] = []

    end_of_opts = False
    i = 0

    def take_val(flag: str, cur: str) -> str:
        nonlocal i
        if "=" in cur:
            return cur.split("=", 1)[1]
        if i + 1 >= len(args_list) or args_list[i + 1].startswith("-"):
            sys.stderr.write(f"Missing value for option: {flag}\n")
            raise SystemExit(2)
        i += 1
        return args_list[i]

    def parse_int_opt(raw: str, flag: str, lo: int, hi: int) -> int:
        if not _ASCII_INT_RE.match(raw):
            sys.stderr.write(f"Invalid {flag}: must be an integer between {lo} and {hi}.\n")
            raise SystemExit(2)
        v = int(raw)
        if v < lo or v > hi:
            sys.stderr.write(f"Invalid {flag}: must be an integer between {lo} and {hi}.\n")
            raise SystemExit(2)
        return v

    while i < len(args_list):
        a = args_list[i]
        if end_of_opts:
            targets.append(a)
        elif a == "--":
            end_of_opts = True
        elif a == "--fail-on" or a.startswith("--fail-on="):
            fail_on = take_val("--fail-on", a).lower()
        elif a == "--max-tokens" or a.startswith("--max-tokens="):
            max_tokens = parse_int_opt(take_val("--max-tokens", a), "--max-tokens", 100, 16000)
        elif a == "--max-words-per-slide" or a.startswith("--max-words-per-slide="):
            max_words = parse_int_opt(take_val("--max-words-per-slide", a), "--max-words-per-slide", 30, 1000)
        elif a == "--max-bullets-per-slide" or a.startswith("--max-bullets-per-slide="):
            max_bullets = parse_int_opt(take_val("--max-bullets-per-slide", a), "--max-bullets-per-slide", 3, 50)
        elif a == "--sarif" or a.startswith("--sarif="):
            sarif_file = take_val("--sarif", a)
            if not sarif_file:
                sys.stderr.write("Invalid --sarif path: value must be non-empty.\n")
                return 2
        elif a == "--summary-file" or a.startswith("--summary-file="):
            summary_file = take_val("--summary-file", a)
            if not summary_file:
                sys.stderr.write("Invalid --summary-file path: value must be non-empty.\n")
                return 2
        elif a == "--include-hidden":
            include_hidden = True
        elif a == "--keep-invisible-unicode":
            strip_inv = False
        elif a == "--json":
            as_json = True
        elif a == "--allow-empty":
            allow_empty = True
        elif a.startswith("-"):
            sys.stderr.write(f"Unknown option: {a}\n")
            return 2
        else:
            targets.append(a)
        i += 1

    if fail_on not in ("error", "warning", "none"):
        sys.stderr.write(f"Invalid --fail-on level: {fail_on}\n")
        return 2
    if sarif_file and ("\r" in sarif_file or "\n" in sarif_file):
        sys.stderr.write("Invalid --sarif path: must not contain CR/LF newline characters.\n")
        return 2
    if summary_file and ("\r" in summary_file or "\n" in summary_file):
        sys.stderr.write("Invalid --summary-file path: must not contain CR/LF newline characters.\n")
        return 2
    if not targets:
        sys.stderr.write("Missing <file-or-dir> target.\n")
        return 2

    files = _collect_files(targets)
    gh_out = os.environ.get("GITHUB_OUTPUT", "")
    if not files:
        if allow_empty:
            if sarif_file:
                _write_text_fail_closed(sarif_file, json.dumps(_build_sarif([]), indent=2) + "\n", append=False)
            if gh_out:
                extra = f"sarif-file={sarif_file}\n" if sarif_file else ""
                _write_text_fail_closed(gh_out, f"checked-count=0\nfailed-count=0\nhighest-risk=pass\n{extra}", append=True)
            if as_json:
                print(json.dumps({"checked_count": 0, "failed_count": 0, "results": []}, indent=2))
            else:
                print("sophon-ooxml-verify: 0 OOXML files found (--allow-empty).")
            return 0
        sys.stderr.write("sophon-ooxml-verify: 0 OOXML files matched.\n")
        return 2

    results: list[dict[str, Any]] = []
    failed_count = 0
    invalid_count = 0
    highest = "pass"

    for fpath in files:
        try:
            size = os.path.getsize(fpath)
            if size == 0 or size > MAX_OOXML_BYTES:
                report: dict[str, Any] = {
                    "engine_version": VERIFY_ENGINE_VERSION,
                    "valid_ooxml_package": False,
                    "format": "unknown",
                    "bytes": size,
                    "passed": False,
                    "status": "invalid",
                    "score": 0,
                    "error": f"File size ({size} bytes) must be between 1 byte and {MAX_OOXML_BYTES} bytes.",
                }
            else:
                raw = pathlib.Path(fpath).read_bytes()
                report = verify_ooxml_bytes(
                    raw,
                    max_tokens=max_tokens,
                    max_words_per_slide=max_words,
                    max_bullets_per_slide=max_bullets,
                    include_hidden=include_hidden,
                    strip_invisible_unicode=strip_inv,
                )
        except OSError as exc:
            report = {
                "engine_version": VERIFY_ENGINE_VERSION,
                "valid_ooxml_package": False,
                "format": "unknown",
                "bytes": 0,
                "passed": False,
                "status": "invalid",
                "score": 0,
                "error": f"Cannot read file: {exc.strerror or exc}",
            }
        entry = {"file": _display_rel(fpath), **report}
        results.append(entry)
        cur = str(report.get("status") or "invalid")
        if _STATUS_RANK.get(cur, 3) > _STATUS_RANK.get(highest, 0):
            highest = cur
        if not report.get("valid_ooxml_package"):
            invalid_count += 1
            failed_count += 1
        elif fail_on == "error" and report["summary"]["error_count"] > 0:
            failed_count += 1
        elif fail_on == "warning" and (report["summary"]["error_count"] > 0 or report["summary"]["warning_count"] > 0):
            failed_count += 1

    if sarif_file:
        _write_text_fail_closed(sarif_file, json.dumps(_build_sarif(results), indent=2) + "\n", append=False)
    if summary_file:
        lines = [
            f"## Sophon OOXML Quality & Formula-Graph Gate (`v{VERIFY_ENGINE_VERSION}`)",
            "",
            f"- **Files checked:** {len(results)} · **Threshold:** `{fail_on}` · **Failed:** {failed_count}",
            "",
            "| File | Format | Status | Score | Errors | Warnings | Top Check |",
            "| :--- | :--- | :--- | ---: | ---: | ---: | :--- |",
        ]
        for r in results:
            nm = _escape_md_code(r["file"])
            fmt = _escape_md_code(r.get("format") or "unknown")
            st = _escape_md_code(str(r.get("status") or "invalid").upper())
            errs = r["summary"]["error_count"] if r.get("summary") else 1
            warns = r["summary"]["warning_count"] if r.get("summary") else 0
            top = (
                _escape_md_cell(r["error"])
                if r.get("error")
                else (
                    _escape_md_cell(f"[{r['checks'][0]['rule_id']} · {r['checks'][0]['anchor']}] {r['checks'][0]['message']}")
                    if r.get("checks")
                    else "All quality checks passed"
                )
            )
            lines.append(f"| `{nm}` | `{fmt}` | `{st}` | {r.get('score', 0)} | {errs} | {warns} | {top} |")
        _write_text_fail_closed(summary_file, "\n".join(lines) + "\n\n", append=True)
    if gh_out:
        extra = f"sarif-file={sarif_file}\n" if sarif_file else ""
        _write_text_fail_closed(
            gh_out,
            f"checked-count={len(results)}\nfailed-count={failed_count}\nhighest-risk={highest}\n{extra}",
            append=True,
        )

    if as_json:
        print(json.dumps({"checked_count": len(results), "failed_count": failed_count, "highest_status": highest, "results": results}, ensure_ascii=False, indent=2))
    else:
        for r in results:
            errs = r["summary"]["error_count"] if r.get("summary") else 1
            warns = r["summary"]["warning_count"] if r.get("summary") else 0
            print(f"[{str(r['status']).upper()}] {r['file']} ({r['format']}, score={r['score']}/100, errors={errs}, warnings={warns})")
            if r.get("error"):
                print(f"  - ERROR: {r['error']}")
            for c in (r.get("checks") or [])[:10]:
                print(f"  - [{c['severity'].upper()} · {c['rule_id']} · {c['anchor']}] {c['message']}")

    if invalid_count > 0:
        return 2
    if failed_count > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
