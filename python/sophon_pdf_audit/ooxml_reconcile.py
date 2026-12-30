"""Zero-dependency Python stdlib Cross-Document OOXML Numeric, Chart & KPI Reconciler (v1.6.0).

Exact 1:1 mirror of src/ooxml-reconcile.mjs & bin/ooxml-reconcile.mjs.
MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
"""

from __future__ import annotations

import json
import math
import os
import pathlib
import re
import stat
import sys
import urllib.parse
from typing import Any

from .ooxml import MAX_OOXML_BYTES, OOXML_ENGINE_VERSION, audit_ooxml_bytes
from .ooxml_context import (
    UNTRUSTED_NOTICE,
    _build_security_summary,
    _clamp_max_tokens,
    _get_clean_xml,
    _is_attr_truthy,
    _parse_docx,
    _parse_pptx,
    _parse_rels_map,
    _read_bounded_xml_parts,
    _sanitize_text,
    _truncate_by_tokens,
    decode_xml_entities,
    estimate_tokens,
    scan_xml_linear,
)
from .ooxml_verify import (
    _FORMULA_ERR_RE,
    _parse_workbook_defined_names,
    _parse_xlsx_for_verify,
    _sha256_hex,
    _slice_cp,
)

RECONCILE_ENGINE_VERSION = OOXML_ENGINE_VERSION

SARIF_RECONCILE_RULES = [
    {
        "id": "SOPHON-RECONCILE-001",
        "name": "CrossDocumentNumericMismatch",
        "shortDescription": {
            "text": "Numeric KPI or metric in target deliverable contradicts source-of-truth document beyond tolerance",
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-RECONCILE-002",
        "name": "UngroundedNumericClaim",
        "shortDescription": {
            "text": "Material numeric KPI claim in target deliverable has no matching value in source-of-truth document",
        },
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SOPHON-RECONCILE-003",
        "name": "SourceFormulaErrorOrMissingCache",
        "shortDescription": {
            "text": "Target numeric claim maps to a source-of-truth Excel cell with a cached error (#REF!/#DIV/0!) or missing cached <v>",
        },
        "defaultConfiguration": {"level": "error"},
    },
]

_MAX_SOURCE_FACTS = 2000
_MAX_TARGET_CLAIMS = 500
_MAX_CHARTS = 30
_MAX_CHART_POINTS = 200
_MAX_TEXT_SCAN_CHARS = 16000
_DEFAULT_TOLERANCE_PCT = 0.5

_BUILTIN_PERCENT_IDS = {9, 10}
_BUILTIN_CURRENCY_IDS = {5, 6, 7, 8, 42, 44}

_STOPWORDS = {
    "the", "a", "an", "of", "in", "on", "at", "to", "for", "by", "with", "and", "or",
    "is", "are", "was", "were", "be", "been", "being", "as", "from", "that", "this",
    "these", "those", "under", "per", "will", "shall", "should", "can", "may", "has",
    "have", "had", "its", "our", "we", "their", "they", "it", "approximately", "approx",
    "about", "roughly", "nearly", "over", "around", "reached", "grew", "held", "rose",
    "fell", "increased", "decreased", "remained", "stands", "stood", "reported", "projected",
    "estimated", "actual", "vs", "versus", "than", "up", "down", "into", "out", "all",
    "figures", "usd", "eur", "gbp", "cny", "rmb", "jpy", "millions", "million", "billions",
    "billion", "thousands", "thousand", "percent", "pct", "bps", "mm", "mn", "bn", "k", "m", "b",
    "万元", "亿元", "达到", "实现", "约为", "共计",
}

_KPI_CONTEXT_WORDS = {
    "revenue", "revenues", "sales", "arr", "mrr", "margin", "margins", "gross", "net",
    "ebitda", "ebit", "profit", "profits", "loss", "income", "earnings", "cost", "costs",
    "cogs", "opex", "capex", "headcount", "employees", "staff", "fte", "customers",
    "clients", "users", "seats", "accounts", "subscribers", "growth", "cagr", "churn",
    "retention", "nrr", "grr", "ltv", "cac", "payback", "burn", "runway", "cash", "debt",
    "equity", "assets", "liabilities", "liability", "cap", "fee", "fees", "price", "pricing",
    "budget", "forecast", "target", "valuation", "bookings", "pipeline", "backlog", "arpu",
    "acv", "tcv", "aov", "gmv", "volume", "units", "orders", "shipments", "inventory",
    "sla", "uptime", "latency", "throughput", "score", "rate", "rates", "ratio", "multiple",
    "yield", "tax", "discount", "commission", "bonus", "salary", "compensation", "spend",
    "savings", "roi", "irr", "npv", "wacc", "eps", "tam", "sam", "som", "share", "market",
    "total", "subtotal", "balance", "principal", "interest", "dividend", "fcf", "operating",
    "营收", "收入", "利润", "毛利", "毛利率", "净利", "净利润", "成本", "费用", "人数", "员工", "客户", "用户", "现金", "负债", "预算", "估值", "增长",
}

_CJK_KPI_MULTI = ("毛利率", "净利润")
_PERIOD_TOKEN_RE = re.compile(r"^(?:q[1-4]|h[1-2]|fy(?:20[0-9]{2}|[0-9]{2})|20[0-9]{2}|19[0-9]{2}|cy[0-9]{2,4})$", re.IGNORECASE)
_NUMERIC_LITERAL_RE = re.compile(r"^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")
_MAX_RECONCILE_MAGNITUDE = 4500000000000000.0
_ASCII_INT_RE = re.compile(r"^[0-9]+$")
_ASCII_FLOAT_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")
_SKIP_PREFIX_WORD_RE = re.compile(
    r'(?:^|[\s(\[{"\'])(?:section|sec\.?|slide|table|tbl\.?|figure|fig\.?|page|pg\.?|row|col\.?|column|iso|rfc|part|chapter|article|art\.?|clause|appendix|exhibit|schedule|step|phase|wave|tier|level|version|ver\.?|no\.?|#)\s*$',
    re.IGNORECASE,
)
_NUM_SCAN_RE = re.compile(
    r"([+-])?(?:(US\$|USD|EUR|GBP|CNY|RMB|JPY|CHF|CAD|AUD|\$|€|£|¥)\s*([+-])?)?([0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)(?:\.([0-9]+))?(?:\s*(%|万|亿|(?:bps|pp|thousand|million|billion|trillion|MM|bn|mn|K|k|M|m|B|b|T|t)(?![A-Za-z0-9_])))?"
)
_TRAIL_CURR_RE = re.compile(r"^\s+(USD|EUR|GBP|CNY|RMB|JPY|CHF|CAD|AUD)(?![A-Za-z0-9_])", re.IGNORECASE)
_CONJ_RE = re.compile(r",\s+(?:while|whereas|and|but)\s+", re.IGNORECASE)
_CAMEL_RE = re.compile(r"([a-z])([A-Z])")
_ASCII_TO_CJK_RE = re.compile(r"([A-Za-z0-9])([\u4e00-\u9fff])")
_CJK_TO_ASCII_RE = re.compile(r"([\u4e00-\u9fff])([A-Za-z0-9])")
_SEP_RE = re.compile(r"[_\-/]+")
_BRACKET_CURR_RE = re.compile(r"\[\$([^\]-]{1,4})")
_FY_4_RE = re.compile(r"^(?:fy|cy)((?:19|20)[0-9]{2})$")
_FY_2_RE = re.compile(r"^(?:fy|cy)([0-9]{2})$")
_Q_BUCKET_RE = re.compile(r"^q[1-4]$")
_H_BUCKET_RE = re.compile(r"^h[1-2]$")
_Y_BUCKET_RE = re.compile(r"^(?:19|20)[0-9]{2}$")
_CJK_RUN_RE = re.compile(r"^[\u4e00-\u9fff]+$")
_BILLION_HDR_RE = re.compile(r"(?:\(\s*[^()]{0,20}\b(?:billions?|bn)\b|\(\s*(?:\$|USD|EUR|GBP|US\$)\s*B\s*\)|\(亿元\))", re.IGNORECASE)
_MILLION_HDR_RE = re.compile(r"(?:\(\s*[^()]{0,20}\b(?:millions?|mm|mn)\b|\(\s*(?:\$|USD|EUR|GBP|US\$)\s*M{1,2}\s*\)|in\s+\$?\s*millions?\b)", re.IGNORECASE)
_THOUSAND_HDR_RE = re.compile(r"(?:\(\s*[^()]{0,20}\b(?:thousands?|000s?)\b|\(\s*(?:\$|USD|EUR|GBP|US\$)\s*K\s*\)|in\s+\$?\s*(?:thousands?|000s?)\b)", re.IGNORECASE)
_PERCENT_HDR_RE = re.compile(r"(?:\(\s*%\s*\)|\(\s*percent\s*\)|%\s*of\b|\bmargin\s*\(\s*%\s*\)|\bgrowth\s*\(\s*%\s*\))", re.IGNORECASE)
_BPS_HDR_RE = re.compile(r"\(\s*bps\s*\)", re.IGNORECASE)


def _is_numeric_literal(raw: Any) -> bool:
    return isinstance(raw, str) and 0 < len(raw) <= 64 and bool(_NUMERIC_LITERAL_RE.match(raw))


def _is_safe_reconcile_number(n: Any) -> bool:
    return isinstance(n, (int, float)) and not isinstance(n, bool) and math.isfinite(float(n)) and abs(float(n)) <= _MAX_RECONCILE_MAGNITUDE


def _well_formed(val: Any) -> str:
    s = "" if val is None else str(val)
    return "".join("\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in s)


def _round4(n: float) -> float | int:
    if not math.isfinite(n):
        return 0
    if abs(n) >= 1e12:
        r = float(math.floor(n + 0.5))
    else:
        r = math.floor(n * 10000.0 + 0.5) / 10000.0
    if r == 0.0:
        return 0
    if abs(r) <= 9007199254740991 and r == int(r):
        return int(r)
    return r


def _normalize_zip_path(raw_name: str) -> str:
    s = str(raw_name or "").replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _clamp_tolerance(raw: Any) -> float | int:
    if raw is None or raw == "" or isinstance(raw, bool):
        return _DEFAULT_TOLERANCE_PCT
    if not isinstance(raw, (int, float, str)):
        return _DEFAULT_TOLERANCE_PCT
    try:
        n = float(raw)
    except (TypeError, ValueError):
        return _DEFAULT_TOLERANCE_PCT
    if not math.isfinite(n):
        return _DEFAULT_TOLERANCE_PCT
    v = min(max(n, 0.0), 25.0)
    return int(v) if v == int(v) else v


def _normalize_currency(sym: str) -> str | None:
    s = str(sym or "").strip().upper()
    if not s:
        return None
    if s in ("$", "US$", "USD"):
        return "USD"
    if s in ("€", "EUR"):
        return "EUR"
    if s in ("£", "GBP"):
        return "GBP"
    if s in ("¥", "CNY", "RMB", "JPY"):
        return "JPY_CNY"
    if s in ("CHF", "CAD", "AUD"):
        return s
    return s


_NUM_SCALE_TOK_RE = re.compile(r"^[0-9]+(?:k|m|mm|mn|b|bn|t|x|bps|pp)?$")


def _normalize_period_token(tok: str) -> str:
    m4 = _FY_4_RE.match(tok)
    if m4:
        return m4.group(1)
    m2 = _FY_2_RE.match(tok)
    if m2:
        return "20" + m2.group(1)
    return tok


def _period_bucket(tok: str) -> str | None:
    if _Q_BUCKET_RE.match(tok):
        return "Q"
    if _H_BUCKET_RE.match(tok):
        return "H"
    if _Y_BUCKET_RE.match(tok):
        return "Y"
    return None


def _tokenize_label(text: str) -> list[str]:
    s = _CAMEL_RE.sub(r"\1 \2", str(text or ""))
    s = _ASCII_TO_CJK_RE.sub(r"\1 \2", s)
    s = _CJK_TO_ASCII_RE.sub(r"\1 \2", s)
    clean = _SEP_RE.sub(" ", s).lower()
    out: list[str] = []
    seen: set[str] = set()

    def _add(tok: str) -> None:
        if not tok or len(out) >= 24:
            return
        if tok in _STOPWORDS:
            return
        if tok not in seen:
            seen.add(tok)
            out.append(tok)

    buf: list[str] = []
    buf_is_cjk = False

    def _flush() -> None:
        nonlocal buf_is_cjk
        if not buf:
            return
        raw_tok = "".join(buf)
        was_cjk = buf_is_cjk
        buf.clear()
        buf_is_cjk = False
        if was_cjk:
            if len(raw_tok) == 1:
                _add(raw_tok)
            else:
                for kw in _CJK_KPI_MULTI:
                    if kw in raw_tok:
                        _add(kw)
                for idx in range(len(raw_tok) - 1):
                    if len(out) >= 24:
                        break
                    _add(raw_tok[idx : idx + 2])
            return
        tok = _normalize_period_token(raw_tok)
        if len(tok) < 2:
            return
        if _NUM_SCALE_TOK_RE.match(tok) and not _PERIOD_TOKEN_RE.match(tok):
            return
        _add(tok)

    for ch in clean:
        is_cjk = "\u4e00" <= ch <= "\u9fff"
        if is_cjk:
            if buf and not buf_is_cjk:
                _flush()
            buf_is_cjk = True
            buf.append(ch)
        elif ch.isalnum():
            if buf and buf_is_cjk:
                _flush()
            buf_is_cjk = False
            buf.append(ch)
        else:
            _flush()
            if len(out) >= 24:
                break
    _flush()
    return out


def _combine_label_tokens(primary_text: str, ambient_text: str, periods_only_ambient: bool = False) -> list[str]:
    primary = _tokenize_label(primary_text)
    if not ambient_text:
        return primary
    ambient = _tokenize_label(ambient_text)
    primary_buckets = {b for t in primary if (b := _period_bucket(t)) is not None}
    out = list(primary)
    seen = set(primary)
    for tok in ambient:
        if len(out) >= 24:
            break
        b = _period_bucket(tok)
        if periods_only_ambient and b is None:
            continue
        if b is not None and b in primary_buckets:
            continue
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def _detect_header_scale(text: str) -> dict[str, Any]:
    s = str(text or "")
    scale = 1.0
    unit_hint: str | None = None
    currency_hint: str | None = None

    if re.search(r"\$|US\$|\bUSD\b", s, re.IGNORECASE):
        currency_hint = "USD"
    elif re.search(r"€|\bEUR\b", s, re.IGNORECASE):
        currency_hint = "EUR"
    elif re.search(r"£|\bGBP\b", s, re.IGNORECASE):
        currency_hint = "GBP"
    elif re.search(r"¥|\bCNY\b|\bRMB\b|\bJPY\b|元", s, re.IGNORECASE):
        currency_hint = "JPY_CNY"

    if _BILLION_HDR_RE.search(s):
        scale = 1e9
    elif _MILLION_HDR_RE.search(s):
        scale = 1e6
    elif _THOUSAND_HDR_RE.search(s):
        scale = 1e3
    elif "(万元)" in s or "(万)" in s:
        scale = 1e4

    if _PERCENT_HDR_RE.search(s):
        unit_hint = "percent"
    elif _BPS_HDR_RE.search(s):
        unit_hint = "bps"
    elif currency_hint:
        unit_hint = "currency"

    return {"scale": scale, "unitHint": unit_hint, "currencyHint": currency_hint}


def _classify_format_code(code_raw: str) -> dict[str, Any]:
    code = str(code_raw or "")
    is_percent = False
    currency: str | None = None
    for bm in _BRACKET_CURR_RE.finditer(code):
        c = _normalize_currency(bm.group(1))
        if c:
            currency = c
            break
    stripped_chars: list[str] = []
    literal_chars: list[str] = []
    in_q = False
    in_br = False
    i = 0
    while i < len(code):
        ch = code[i]
        if ch == ";" and not in_q and not in_br:
            break
        if ch == "\\" and not in_q and not in_br:
            if i + 1 < len(code):
                literal_chars.append(code[i + 1])
            i += 2
            continue
        if ch == '"' and not in_br:
            in_q = not in_q
            i += 1
            continue
        if in_q:
            literal_chars.append(ch)
            i += 1
            continue
        if ch == "[":
            in_br = True
            i += 1
            continue
        if ch == "]":
            in_br = False
            i += 1
            continue
        if not in_br:
            stripped_chars.append(ch)
            literal_chars.append(ch)
        i += 1
    stripped_pos = "".join(stripped_chars)
    literal_pos = "".join(literal_chars)
    if "%" in stripped_pos:
        is_percent = True
    if not currency:
        if "$" in literal_pos or re.search(r"\bUSD\b", literal_pos, re.IGNORECASE):
            currency = "USD"
        elif "€" in literal_pos or re.search(r"\bEUR\b", literal_pos, re.IGNORECASE):
            currency = "EUR"
        elif "£" in literal_pos or re.search(r"\bGBP\b", literal_pos, re.IGNORECASE):
            currency = "GBP"
        elif "¥" in literal_pos or re.search(r"\b(?:CNY|RMB|JPY)\b", literal_pos, re.IGNORECASE):
            currency = "JPY_CNY"
    return {"isPercent": is_percent, "isCurrency": bool(currency), "currency": currency}


def parse_xlsx_style_hints(part_map: dict[str, str]) -> list[dict[str, Any]]:
    styles_xml = _get_clean_xml(part_map, "xl/styles.xml")
    hints: list[dict[str, Any]] = []
    if not styles_xml:
        return hints

    custom_fmts: dict[int, str] = {}
    state = {"in_cell_xfs": False}

    def on_open(local: str, attrs: dict[str, str], sc: bool) -> None:
        if local == "numFmt":
            id_raw = str(attrs.get("numFmtId") or "").strip()
            code = str(attrs.get("formatCode") or "")
            if _ASCII_INT_RE.match(id_raw):
                custom_fmts[int(id_raw)] = code
        elif local == "cellXfs" and not sc:
            state["in_cell_xfs"] = True
        elif state["in_cell_xfs"] and local == "xf":
            id_raw = str(attrs.get("numFmtId") or "0").strip()
            fmt_id = int(id_raw) if _ASCII_INT_RE.match(id_raw) else 0
            if fmt_id in _BUILTIN_PERCENT_IDS:
                info = {"isPercent": True, "isCurrency": False, "currency": None}
            elif fmt_id in _BUILTIN_CURRENCY_IDS:
                info = {"isPercent": False, "isCurrency": True, "currency": None}
            elif fmt_id in custom_fmts:
                info = _classify_format_code(custom_fmts[fmt_id])
            else:
                info = {"isPercent": False, "isCurrency": False, "currency": None}
            hints.append(info)

    def on_close(local: str) -> None:
        if local == "cellXfs":
            state["in_cell_xfs"] = False

    scan_xml_linear(styles_xml, on_open=on_open, on_close=on_close)
    return hints


def _resolve_suffix_scale(raw_suffix: str, has_currency: bool) -> tuple[float, str | None, bool]:
    if not raw_suffix:
        return 1.0, None, False
    exact = raw_suffix
    low = exact.lower()
    if exact == "%":
        return 1.0, "percent", True
    if low == "bps":
        return 0.01, "percent", True
    if low == "pp":
        return 1.0, "percent", True
    if exact == "万":
        return 1e4, None, True
    if exact == "亿":
        return 1e8, None, True
    if low == "thousand":
        return 1e3, None, True
    if low in ("million", "mn") or exact in ("MM", "M"):
        return 1e6, None, True
    if low in ("billion", "bn") or exact == "B":
        return 1e9, None, True
    if low == "trillion" or exact == "T":
        return 1e12, None, True
    if exact == "K":
        return 1e3, None, True
    if has_currency:
        if exact == "k":
            return 1e3, None, True
        if exact == "m":
            return 1e6, None, True
        if exact == "b":
            return 1e9, None, True
        if exact == "t":
            return 1e12, None, True
    return 1.0, None, False


def _extract_clause_context(text: str, start_idx: int, end_idx: int) -> str:
    left = max(0, start_idx - 96)
    left_slice = text[left:start_idx]
    sep_left = max(
        left_slice.rfind(";"),
        left_slice.rfind("\n"),
        left_slice.rfind(". "),
        left_slice.rfind("! "),
        left_slice.rfind("? "),
        left_slice.rfind(" | "),
        left_slice.rfind("。"),
        left_slice.rfind("；"),
        left_slice.rfind("！"),
        left_slice.rfind("？"),
    )
    if sep_left != -1:
        left = left + sep_left + 1
    before_str = text[left:start_idx]
    last_conj_end = -1
    for cm in _CONJ_RE.finditer(before_str):
        last_conj_end = cm.end()
    if last_conj_end != -1:
        left += last_conj_end

    right = min(len(text), end_idx + 48)
    right_slice = text[end_idx:right]
    sep_cands = [
        idx
        for idx in (
            right_slice.find(";"),
            right_slice.find("\n"),
            right_slice.find(". "),
            right_slice.find(","),
            right_slice.find(" | "),
            right_slice.find("。"),
            right_slice.find("；"),
            right_slice.find("！"),
            right_slice.find("？"),
            right_slice.find("，"),
        )
        if idx != -1
    ]
    if sep_cands:
        right = end_idx + min(sep_cands)
    return re.sub(r"\s+", " ", text[left:right]).strip()


def extract_numeric_claims_from_text(
    text: str,
    *,
    in_table: bool = False,
    header_scale: float = 1.0,
    header_unit: str | None = None,
    header_currency: str | None = None,
) -> list[dict[str, Any]]:
    src = str(text or "")[:_MAX_TEXT_SCAN_CHARS]
    if not src.strip():
        return []

    trimmed_all = src.strip()
    has_outer_parens = (
        in_table
        and trimmed_all.startswith("(")
        and trimmed_all.endswith(")")
        and trimmed_all.find("(", 1) == -1
        and trimmed_all.find(")") == len(trimmed_all) - 1
    )
    scan_str = trimmed_all[1:-1].strip() if has_outer_parens else src
    claims: list[dict[str, Any]] = []

    for m in _NUM_SCAN_RE.finditer(scan_str):
        match_start = m.start()
        sign_before = m.group(1) or ""
        curr_sym = m.group(2) or ""
        sign_after = m.group(3) or ""
        if sign_before and sign_after:
            continue
        sign_str = sign_before or sign_after
        int_part = m.group(4) or ""
        frac_part = m.group(5) or ""
        raw_suffix = m.group(6) or ""

        full_end = m.end()
        trailing_curr = ""
        trail_len = 0
        if not curr_sym:
            tm = _TRAIL_CURR_RE.match(scan_str[full_end : full_end + 8])
            if tm:
                trailing_curr = tm.group(1)
                trail_len = len(tm.group(0))

        eff_curr = curr_sym or trailing_curr
        has_currency = bool(eff_curr)
        scale, unit_override, consumed = _resolve_suffix_scale(raw_suffix, has_currency)

        match_end = full_end
        if trailing_curr:
            match_end = full_end + trail_len
        elif raw_suffix and not consumed:
            suf_idx = m.group(0).rfind(raw_suffix)
            match_end = match_start + suf_idx
            while match_end > match_start and scan_str[match_end - 1].isspace():
                match_end -= 1

        left_ch = scan_str[match_start - 1] if match_start > 0 else ""
        if left_ch and (left_ch.isascii() and (left_ch.isalnum() or left_ch == "_")):
            continue
        if left_ch == "." and match_start >= 2 and scan_str[match_start - 2].isdigit():
            continue
        if sign_str and left_ch == "-" and not has_currency:
            continue

        right_ch = scan_str[match_end] if match_end < len(scan_str) else ""
        if right_ch and (right_ch.isascii() and (right_ch.isalnum() or right_ch == "_")) and not consumed and not trailing_curr:
            if not has_currency:
                continue
        if right_ch == "." and match_end + 1 < len(scan_str) and scan_str[match_end + 1].isdigit():
            continue
        if right_ch in ("-", "/") and match_end + 1 < len(scan_str) and scan_str[match_end + 1].isdigit():
            if not has_currency and not consumed:
                continue
        if left_ch in ("-", "/") and match_start >= 2 and scan_str[match_start - 2].isdigit():
            if not has_currency and not consumed:
                continue

        raw_num_str = int_part.replace(",", "") + (f".{frac_part}" if frac_part else "")
        try:
            num_val = float(raw_num_str)
        except ValueError:
            continue
        if not _is_safe_reconcile_number(num_val):
            continue
        is_acct_neg = has_outer_parens and match_start == 0 and match_end == len(scan_str) and sign_str != "+"
        if sign_str == "-" or is_acct_neg:
            num_val = -num_val

        unit = "number"
        currency = _normalize_currency(eff_curr)
        if unit_override == "percent":
            unit = "percent"
        elif has_currency:
            unit = "currency"
        elif in_table and header_unit == "percent":
            unit = "percent"
        elif in_table and header_unit == "bps":
            unit = "percent"
            scale = 0.01
        elif in_table and header_unit == "currency":
            unit = "currency"
            currency = header_currency

        has_comma = "," in int_part
        has_decimal = bool(frac_part)
        has_scale_suffix = consumed and unit_override != "percent"
        is_standalone_year = (
            unit == "number" and not has_comma and not has_decimal and not has_scale_suffix and 1900 <= num_val <= 2100
        )
        if is_standalone_year:
            continue

        before_slice = scan_str[max(0, match_start - 32) : match_start]
        if not in_table and not has_currency and unit_override != "percent" and _SKIP_PREFIX_WORD_RE.search(before_slice):
            continue

        clause_ctx = trimmed_all if in_table else _extract_clause_context(scan_str, match_start, match_end)
        clause_tokens = _tokenize_label(clause_ctx)

        if not in_table:
            has_explicit = has_currency or unit == "percent" or has_scale_suffix or has_comma or has_decimal
            if not has_explicit:
                if abs(num_val) < 10:
                    continue
                if not any(t in _KPI_CONTEXT_WORDS for t in clause_tokens):
                    continue
            if not has_currency and unit == "number" and not has_scale_suffix and not has_comma and has_decimal:
                if abs(num_val) < 1 and not clause_tokens:
                    continue

        norm_val = num_val * scale
        if not _is_safe_reconcile_number(norm_val):
            continue
        alt_values: list[float | int] = []
        if in_table and not has_scale_suffix and unit != "percent" and header_scale > 1:
            scaled_hdr = num_val * header_scale
            if _is_safe_reconcile_number(scaled_hdr):
                alt_values.append(_round4(norm_val))
                norm_val = scaled_hdr

        raw_tok = (f"({scan_str[match_start:match_end]})" if is_acct_neg else scan_str[match_start:match_end]).strip()
        claims.append({
            "raw": _slice_cp(raw_tok, 48),
            "value": _round4(norm_val),
            "altValues": alt_values,
            "unit": unit,
            "currency": currency,
            "clauseContext": _slice_cp(clause_ctx, 140),
            "clauseTokens": clause_tokens,
        })
        if len(claims) >= 40:
            break

    return claims


def _parse_chart_xml(chart_xml: str, strip_invisible: bool) -> dict[str, Any]:
    if not chart_xml:
        return {"title": "", "series": []}
    title_chunks: list[str] = []
    series_list: list[dict[str, Any]] = []
    st: dict[str, Any] = {
        "in_title": False,
        "in_title_t": False,
        "cur_ser": None,
        "section": "",
        "in_pt": False,
        "pt_idx": 0,
        "in_v": False,
        "v_chunks": [],
        "in_f": False,
        "f_chunks": [],
        "in_fmt": False,
        "fmt_chunks": [],
    }

    def on_open(local: str, attrs: dict[str, str], sc: bool) -> None:
        if local == "title" and st["cur_ser"] is None and not sc:
            st["in_title"] = True
        elif st["in_title"] and local == "t" and not sc:
            st["in_title_t"] = True
        elif local == "ser" and not sc:
            st["cur_ser"] = {"name": "", "categories": {}, "values": [], "formatCode": "", "formula": ""}
        elif st["cur_ser"] is not None:
            if local == "tx" and not sc:
                st["section"] = "tx"
            elif local in ("cat", "xVal") and not sc:
                st["section"] = "cat"
            elif local in ("val", "yVal") and not sc:
                st["section"] = "val"
            elif local == "pt" and st["section"] in ("cat", "val") and not sc:
                st["in_pt"] = True
                idx_raw = str(attrs.get("idx") or "").strip()
                st["pt_idx"] = int(idx_raw) if _ASCII_INT_RE.match(idx_raw) else len(st["cur_ser"]["values"])
            elif local == "v" and not sc:
                st["in_v"] = True
                st["v_chunks"] = []
            elif local == "f" and st["section"] == "val" and not sc:
                st["in_f"] = True
                st["f_chunks"] = []
            elif local == "formatCode" and st["section"] == "val" and not sc:
                st["in_fmt"] = True
                st["fmt_chunks"] = []

    def on_text(raw: str) -> None:
        if st["in_title"] and st["in_title_t"]:
            title_chunks.append(decode_xml_entities(raw))
        elif st["cur_ser"] is not None:
            if st["in_v"]:
                st["v_chunks"].append(decode_xml_entities(raw))
            elif st["in_f"]:
                st["f_chunks"].append(decode_xml_entities(raw))
            elif st["in_fmt"]:
                st["fmt_chunks"].append(decode_xml_entities(raw))

    def on_close(local: str) -> None:
        if local == "t" and st["in_title"]:
            st["in_title_t"] = False
        elif local == "title" and st["in_title"]:
            st["in_title"] = False
        elif local == "v" and st["in_v"]:
            st["in_v"] = False
            val_str = _sanitize_text("".join(st["v_chunks"]).strip(), strip_invisible)
            ser = st["cur_ser"]
            if ser is not None:
                if st["section"] == "tx" and val_str and not ser["name"]:
                    ser["name"] = _slice_cp(val_str, 80)
                elif st["section"] == "cat" and st["in_pt"] and val_str:
                    ser["categories"][st["pt_idx"]] = _slice_cp(val_str, 80)
                elif st["section"] == "val" and st["in_pt"] and len(ser["values"]) < _MAX_CHART_POINTS:
                    ser["values"].append({"idx": st["pt_idx"], "raw": val_str})
        elif local == "f" and st["in_f"]:
            st["in_f"] = False
            if st["cur_ser"] is not None and not st["cur_ser"]["formula"]:
                st["cur_ser"]["formula"] = _sanitize_text("".join(st["f_chunks"]).strip(), strip_invisible)
        elif local == "formatCode" and st["in_fmt"]:
            st["in_fmt"] = False
            if st["cur_ser"] is not None and not st["cur_ser"]["formatCode"]:
                st["cur_ser"]["formatCode"] = _sanitize_text("".join(st["fmt_chunks"]).strip(), strip_invisible)
        elif local == "pt":
            st["in_pt"] = False
        elif local in ("tx", "cat", "xVal", "val", "yVal"):
            st["section"] = ""
        elif local == "ser" and st["cur_ser"] is not None:
            series_list.append(st["cur_ser"])
            st["cur_ser"] = None
            st["section"] = ""

    scan_xml_linear(chart_xml, on_open=on_open, on_text=on_text, on_close=on_close)
    title = _slice_cp(_sanitize_text(re.sub(r"\s+", " ", " ".join(title_chunks)).strip(), strip_invisible), 120)
    return {"title": title, "series": series_list}


def _rels_path_for_part(part_path: str) -> str:
    norm = _normalize_zip_path(part_path)
    slash = norm.rfind("/")
    if slash == -1:
        return f"_rels/{norm}.rels"
    return f"{norm[:slash]}/_rels/{norm[slash + 1:]}.rels"


def extract_visible_charts(
    part_map: dict[str, str],
    fmt: str,
    owners: list[dict[str, Any]],
    *,
    strip_invisible: bool,
    include_hidden: bool,
) -> list[dict[str, Any]]:
    chart_targets: list[dict[str, str]] = []
    seen_paths: set[str] = set()

    if fmt == "pptx":
        for slide in owners:
            if not include_hidden and slide.get("hidden"):
                continue
            rels = _parse_rels_map(part_map, _rels_path_for_part(slide.get("part_path") or ""))
            for rel in rels.values():
                if not re.search(r"/chart$", rel.get("type") or "", re.IGNORECASE):
                    continue
                c_path = _normalize_zip_path(rel.get("target") or "").lower()
                if not c_path or c_path in seen_paths:
                    continue
                seen_paths.add(c_path)
                chart_targets.append({"ownerAnchor": slide["anchor"], "ownerTitle": slide.get("title") or "", "chartPath": c_path})
                if len(chart_targets) >= _MAX_CHARTS:
                    break
            if len(chart_targets) >= _MAX_CHARTS:
                break
    elif fmt == "xlsx":
        for sheet in owners:
            if not include_hidden and sheet.get("state") != "visible":
                continue
            ws_rels = _parse_rels_map(part_map, _rels_path_for_part(sheet.get("partPath") or ""))
            for rel in ws_rels.values():
                if not re.search(r"/drawing$", rel.get("type") or "", re.IGNORECASE):
                    continue
                draw_rels = _parse_rels_map(part_map, _rels_path_for_part(rel.get("target") or ""))
                for drel in draw_rels.values():
                    if not re.search(r"/chart$", drel.get("type") or "", re.IGNORECASE):
                        continue
                    c_path = _normalize_zip_path(drel.get("target") or "").lower()
                    if not c_path or c_path in seen_paths:
                        continue
                    seen_paths.add(c_path)
                    chart_targets.append({"ownerAnchor": f"sheet:{sheet['name']}", "ownerTitle": sheet["name"], "chartPath": c_path})
                    if len(chart_targets) >= _MAX_CHARTS:
                        break
                if len(chart_targets) >= _MAX_CHARTS:
                    break
            if len(chart_targets) >= _MAX_CHARTS:
                break
    elif fmt == "docx":
        doc_xml = _get_clean_xml(part_map, "word/document.xml")
        doc_rels = _parse_rels_map(part_map, "word/_rels/document.xml.rels")
        visible_rids: list[str] = []
        if doc_xml:
            st = {"del_depth": 0, "in_run": False, "in_rpr": False, "run_hidden": False}

            def on_doc_open(local: str, attrs: dict[str, str], sc: bool) -> None:
                if local in ("del", "moveFrom") and not sc:
                    st["del_depth"] += 1
                elif local == "r":
                    st["in_run"] = not sc
                    st["run_hidden"] = False
                elif st["in_run"] and local == "rPr" and not sc:
                    st["in_rpr"] = True
                elif st["in_rpr"] and local in ("vanish", "webHidden"):
                    val = attrs.get("w:val") if "w:val" in attrs else attrs.get("val")
                    if _is_attr_truthy(val):
                        st["run_hidden"] = True
                elif local == "chart":
                    if include_hidden or (st["del_depth"] == 0 and not st["run_hidden"]):
                        rid = attrs.get("r:id") or attrs.get("id") or ""
                        if rid:
                            visible_rids.append(rid)

            def on_doc_close(local: str) -> None:
                if local == "rPr":
                    st["in_rpr"] = False
                elif local == "r":
                    st["in_run"] = False
                    st["run_hidden"] = False
                elif local in ("del", "moveFrom") and st["del_depth"] > 0:
                    st["del_depth"] -= 1

            scan_xml_linear(doc_xml, on_open=on_doc_open, on_close=on_doc_close)

        idx = 0
        for rid in visible_rids:
            rel = doc_rels.get(rid)
            if not rel or not re.search(r"/chart$", rel.get("type") or "", re.IGNORECASE):
                continue
            c_path = _normalize_zip_path(rel.get("target") or "").lower()
            if not c_path or c_path in seen_paths:
                continue
            seen_paths.add(c_path)
            chart_targets.append({"ownerAnchor": f"chart:{idx}", "ownerTitle": "", "chartPath": c_path})
            idx += 1
            if len(chart_targets) >= _MAX_CHARTS:
                break

    parsed_charts: list[dict[str, Any]] = []
    for ci, ct in enumerate(chart_targets):
        xml = _get_clean_xml(part_map, ct["chartPath"])
        if not xml:
            continue
        parsed = _parse_chart_xml(xml, strip_invisible)
        parsed_charts.append({
            "chartIndex": ci,
            "ownerAnchor": ct["ownerAnchor"],
            "ownerTitle": ct["ownerTitle"],
            "partPath": ct["chartPath"],
            "title": parsed["title"],
            "series": parsed["series"],
        })
    return parsed_charts


def _chart_points_to_facts(charts: list[dict[str, Any]], max_items: int) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for ch in charts:
        ch_hdr = _detect_header_scale(f"{ch['title']} {ch['ownerTitle']}")
        for si, ser in enumerate(ch["series"]):
            fmt_info = _classify_format_code(ser["formatCode"]) if ser["formatCode"] else {"isPercent": False, "isCurrency": False, "currency": None}
            ser_scale = _detect_header_scale(ser["name"] or "")
            scale = ser_scale["scale"] if ser_scale["scale"] > 1 else ch_hdr["scale"]
            is_pct = fmt_info["isPercent"] or ser_scale["unitHint"] == "percent" or ch_hdr["unitHint"] == "percent"
            currency = fmt_info["currency"] or ser_scale["currencyHint"] or ch_hdr["currencyHint"]

            for pt in ser["values"]:
                if len(items) >= max_items:
                    return items
                if not _is_numeric_literal(pt["raw"]):
                    continue
                try:
                    raw_num = float(pt["raw"])
                except ValueError:
                    continue
                if not _is_safe_reconcile_number(raw_num):
                    continue
                cat_label = ser["categories"].get(pt["idx"]) or f"#{pt['idx'] + 1}"
                label_parts = [x for x in (ch["title"], ser["name"], cat_label, ch["ownerTitle"]) if x]
                label = _slice_cp(" · ".join(label_parts), 140)
                tokens = _combine_label_tokens(" ".join(x for x in (ser["name"], cat_label, ch["title"]) if x), ch["ownerTitle"])

                unit = "number"
                value = raw_num
                alt_values: list[float | int] = []
                if is_pct:
                    unit = "percent"
                    if fmt_info["isPercent"]:
                        value = raw_num * 100.0
                    else:
                        value = raw_num * 100.0 if (abs(raw_num) <= 1 and raw_num != 0) else raw_num
                        if abs(raw_num) <= 1 and raw_num != 0:
                            alt_values.append(_round4(raw_num))
                elif fmt_info["isCurrency"] or currency:
                    unit = "currency"
                    if scale > 1:
                        alt_values.append(_round4(raw_num))
                        value = raw_num * scale
                elif scale > 1:
                    alt_values.append(_round4(raw_num))
                    value = raw_num * scale

                if not _is_safe_reconcile_number(value):
                    continue
                anchor = f"{ch['ownerAnchor']}#chart:{ch['chartIndex']}[{_slice_cp(ser['name'] or f'ser{si + 1}', 32)}/{_slice_cp(cat_label, 32)}]"
                items.append({
                    "anchor": anchor,
                    "kind": "chart_point",
                    "raw": pt["raw"],
                    "value": _round4(value),
                    "altValues": alt_values,
                    "unit": unit,
                    "currency": currency,
                    "formula": ser["formula"] or None,
                    "sourceStatus": "ok",
                    "label": label,
                    "tokens": tokens,
                })
    return items


def _extract_xlsx_facts(
    part_map: dict[str, str],
    *,
    strip_invisible: bool,
    include_hidden: bool,
    max_items: int,
) -> dict[str, Any]:
    wb = _parse_xlsx_for_verify(part_map, strip_invisible, include_hidden)
    style_hints = parse_xlsx_style_hints(part_map)
    defined_names, _ = _parse_workbook_defined_names(part_map, wb["sheets"], strip_invisible, include_hidden)

    cell_dns: dict[str, list[str]] = {}
    for dn in defined_names:
        if dn.get("hidden_fenced") or dn.get("is_builtin"):
            continue
        for r in dn.get("resolved_refs") or []:
            if r["r1"] == r["r2"] and r["c1"] == r["c2"]:
                cell_dns.setdefault(r["label"].lower(), []).append(dn["name"])

    eligible = [s for s in wb["sheets"] if include_hidden or s["state"] == "visible"]
    hidden_skipped = len(wb["sheets"]) - len(eligible)
    facts: list[dict[str, Any]] = []

    for sheet in eligible:
        text_grid: dict[tuple[int, int], str] = {}
        banners = [sheet["name"]]
        for c in sheet["cells"]:
            is_txt = (not c["hasF"]) and (not c["isNumeric"]) and bool(c["value"]) and not _FORMULA_ERR_RE.match(c["value"])
            if is_txt:
                text_grid[(c["row"], c["col"])] = c["value"]
                if c["row"] <= 2 and len(banners) < 12:
                    banners.append(c["value"])
        sheet_scale = _detect_header_scale(" ".join(banners))

        for c in sheet["cells"]:
            if len(facts) >= max_items:
                break
            is_err = c["type"] == "e" or bool(_FORMULA_ERR_RE.match(c["value"]))
            is_missing_cache = c["hasF"] and not c["hasCachedValue"]
            val_trimmed = str(c["value"] or "").strip()
            is_formula_num = c["hasF"] and c["hasCachedValue"] and _is_numeric_literal(val_trimmed)
            if not c["isNumeric"] and not is_formula_num and not is_err and not is_missing_cache:
                continue

            col_headers = [text_grid[(rr, c["col"])] for rr in range(1, min(c["row"] - 1, 3) + 1) if (rr, c["col"]) in text_grid]
            row_labels = [text_grid[(c["row"], cc)] for cc in range(1, min(c["col"] - 1, 2) + 1) if (c["row"], cc) in text_grid]
            node_id = f"{sheet['name']}!{c['ref']}"
            dn_names = cell_dns.get(node_id.lower(), [])
            label_parts = row_labels + col_headers + dn_names
            has_explicit_labels = bool(label_parts)
            if not has_explicit_labels:
                label_parts = [sheet["name"]]
            label = _slice_cp(" · ".join(label_parts), 140)
            tokens = _combine_label_tokens(" ".join(label_parts), sheet["name"], True) if has_explicit_labels else _tokenize_label(sheet["name"])

            s_idx = c.get("styleIdx", -1)
            style = style_hints[s_idx] if 0 <= s_idx < len(style_hints) else {"isPercent": False, "isCurrency": False, "currency": None}
            local_scale = _detect_header_scale(" ".join(row_labels) + " " + " ".join(col_headers))
            scale = local_scale["scale"] if local_scale["scale"] > 1 else sheet_scale["scale"]
            currency = style["currency"] or local_scale["currencyHint"] or sheet_scale["currencyHint"]
            is_pct = style["isPercent"] or local_scale["unitHint"] == "percent" or sheet_scale["unitHint"] == "percent"
            is_bps = (not is_pct) and (local_scale["unitHint"] == "bps" or sheet_scale["unitHint"] == "bps")

            formula_str = _truncate_by_tokens(c["formula"], 40)[0] if c["formula"] else None

            if is_err or is_missing_cache:
                facts.append({
                    "anchor": f"sheet:{node_id}",
                    "kind": "xlsx_cell",
                    "raw": _slice_cp(c["value"], 24) if is_err else "[missing <v>]",
                    "value": None,
                    "altValues": [],
                    "unit": "percent" if is_pct else ("currency" if (style["isCurrency"] or currency) else "number"),
                    "currency": currency,
                    "formula": formula_str,
                    "sourceStatus": "formula_error" if is_err else "missing_cache",
                    "label": label,
                    "tokens": tokens,
                })
                continue

            if not _is_numeric_literal(val_trimmed):
                continue
            try:
                raw_num = float(val_trimmed)
            except ValueError:
                continue
            if not _is_safe_reconcile_number(raw_num):
                continue

            unit = "number"
            value = raw_num
            alt_values: list[float | int] = []
            if is_pct:
                unit = "percent"
                if style["isPercent"]:
                    value = raw_num * 100.0
                else:
                    value = raw_num * 100.0 if (abs(raw_num) <= 1 and raw_num != 0) else raw_num
                    if abs(raw_num) <= 1 and raw_num != 0:
                        alt_values.append(_round4(raw_num))
            elif is_bps:
                unit = "percent"
                value = raw_num / 100.0
                alt_values.append(_round4(raw_num))
            elif style["isCurrency"] or local_scale["unitHint"] == "currency" or sheet_scale["unitHint"] == "currency":
                unit = "currency"
                if scale > 1:
                    alt_values.append(_round4(raw_num))
                    value = raw_num * scale
            elif scale > 1:
                alt_values.append(_round4(raw_num))
                value = raw_num * scale

            if not _is_safe_reconcile_number(value):
                continue
            if c["row"] == 1 and unit == "number" and scale == 1 and 1900 <= raw_num <= 2100:
                continue

            facts.append({
                "anchor": f"sheet:{node_id}",
                "kind": "xlsx_cell",
                "raw": _slice_cp(val_trimmed, 32),
                "value": _round4(value),
                "altValues": alt_values,
                "unit": unit,
                "currency": currency,
                "formula": formula_str,
                "sourceStatus": "ok",
                "label": label,
                "tokens": tokens,
            })

    charts = extract_visible_charts(part_map, "xlsx", eligible, strip_invisible=strip_invisible, include_hidden=include_hidden)
    facts.extend(_chart_points_to_facts(charts, max(0, max_items - len(facts))))
    return {"facts": facts, "hiddenSkipped": hidden_skipped, "chartsInspected": len(charts)}


def _extract_table_facts(rows: list[list[str]], anchor_prefix: str, extra_ctx: str, max_items: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not rows:
        return out
    header_row = rows[0] or []
    banner_scale = _detect_header_scale(f"{extra_ctx} {' '.join(str(x) for x in header_row)}")

    for r, row in enumerate(rows):
        row_label = str(row[0] if row else "").strip()
        for c, cell_raw in enumerate(row):
            if len(out) >= max_items:
                return out
            cell_text = str(cell_raw or "").strip()
            if not cell_text:
                continue
            col_label = str(header_row[c]).strip() if (r > 0 and c < len(header_row)) else ""
            local_scale = _detect_header_scale(f"{row_label} {col_label}")
            scale = local_scale["scale"] if local_scale["scale"] > 1 else banner_scale["scale"]
            unit_hint = local_scale["unitHint"] or banner_scale["unitHint"]
            curr_hint = local_scale["currencyHint"] or banner_scale["currencyHint"]

            claims = extract_numeric_claims_from_text(
                cell_text,
                in_table=True,
                header_scale=scale,
                header_unit=unit_hint,
                header_currency=curr_hint,
            )
            if not claims:
                continue
            label_parts = [x for x in (row_label if (r > 0 and c > 0) else "", col_label, extra_ctx) if x]
            label = _slice_cp(" · ".join(label_parts) or cell_text, 140)
            primary_parts = [x for x in (row_label if (r > 0 and c > 0) else "", col_label, cell_text) if x]
            tokens = _combine_label_tokens(" ".join(primary_parts), extra_ctx)
            for cl in claims:
                if len(out) >= max_items:
                    return out
                out.append({
                    "anchor": f"{anchor_prefix}[r{r + 1}c{c + 1}]",
                    "kind": "table_cell",
                    "raw": cl["raw"],
                    "value": cl["value"],
                    "altValues": cl["altValues"],
                    "unit": cl["unit"],
                    "currency": cl["currency"],
                    "formula": None,
                    "sourceStatus": "ok",
                    "label": label,
                    "tokens": tokens,
                })
    return out


def _extract_docx_facts(
    part_map: dict[str, str],
    *,
    strip_invisible: bool,
    include_hidden: bool,
    max_items: int,
) -> dict[str, Any]:
    doc = _parse_docx(part_map, strip_invisible, include_hidden)
    facts: list[dict[str, Any]] = []
    cur_heading = ""

    for p in doc.get("paragraphs") or []:
        if p.get("heading_level", 0) > 0:
            cur_heading = p["text"]
        if len(facts) >= max_items:
            break
        for cl in extract_numeric_claims_from_text(p["text"], in_table=False):
            if len(facts) >= max_items:
                break
            label = _slice_cp(" · ".join(x for x in (cur_heading, cl["clauseContext"]) if x), 140)
            tokens = _combine_label_tokens(cl["clauseContext"], cur_heading)
            facts.append({
                "anchor": f"para:{p['para_index']}",
                "kind": "docx_paragraph",
                "raw": cl["raw"],
                "value": cl["value"],
                "altValues": cl["altValues"],
                "unit": cl["unit"],
                "currency": cl["currency"],
                "formula": None,
                "sourceStatus": "ok",
                "label": label,
                "tokens": tokens,
            })

    for tbl in doc.get("tables") or []:
        if len(facts) >= max_items:
            break
        facts.extend(_extract_table_facts(tbl["rows"], f"tbl:{tbl['table_index']}", "", max_items - len(facts)))

    charts = extract_visible_charts(part_map, "docx", [], strip_invisible=strip_invisible, include_hidden=include_hidden)
    facts.extend(_chart_points_to_facts(charts, max(0, max_items - len(facts))))
    return {"facts": facts, "hiddenSkipped": 0, "chartsInspected": len(charts)}


def _extract_pptx_facts(
    part_map: dict[str, str],
    *,
    strip_invisible: bool,
    include_hidden: bool,
    max_items: int,
) -> dict[str, Any]:
    deck = _parse_pptx(part_map, strip_invisible)
    slides = deck.get("slides") or []
    eligible = [s for s in slides if include_hidden or not s.get("hidden")]
    hidden_skipped = len(slides) - len(eligible)
    facts: list[dict[str, Any]] = []

    for s in eligible:
        if (not include_hidden) and s.get("has_notes") and s.get("notes"):
            hidden_skipped += 1
        if len(facts) >= max_items:
            break
        for para in s.get("paragraphs") or []:
            if len(facts) >= max_items:
                break
            for cl in extract_numeric_claims_from_text(para, in_table=False):
                if len(facts) >= max_items:
                    break
                label = _slice_cp(" · ".join(x for x in (s.get("title") or "", cl["clauseContext"]) if x), 140)
                tokens = _combine_label_tokens(cl["clauseContext"], s.get("title") or "")
                facts.append({
                    "anchor": s["anchor"],
                    "kind": "pptx_text",
                    "raw": cl["raw"],
                    "value": cl["value"],
                    "altValues": cl["altValues"],
                    "unit": cl["unit"],
                    "currency": cl["currency"],
                    "formula": None,
                    "sourceStatus": "ok",
                    "label": label,
                    "tokens": tokens,
                })

        for ti, tbl in enumerate(s.get("tables") or []):
            if len(facts) >= max_items:
                break
            facts.extend(_extract_table_facts(tbl, f"{s['anchor']}#tbl:{ti}", s.get("title") or "", max_items - len(facts)))

        if include_hidden and s.get("has_notes") and s.get("notes") and len(facts) < max_items:
            for cl in extract_numeric_claims_from_text(s["notes"], in_table=False):
                if len(facts) >= max_items:
                    break
                facts.append({
                    "anchor": s["notes_anchor"],
                    "kind": "pptx_notes",
                    "raw": cl["raw"],
                    "value": cl["value"],
                    "altValues": cl["altValues"],
                    "unit": cl["unit"],
                    "currency": cl["currency"],
                    "formula": None,
                    "sourceStatus": "ok",
                    "label": _slice_cp(" · ".join(x for x in (s.get("title") or "", cl["clauseContext"]) if x), 140),
                    "tokens": _combine_label_tokens(cl["clauseContext"], s.get("title") or ""),
                })

    charts = extract_visible_charts(part_map, "pptx", eligible, strip_invisible=strip_invisible, include_hidden=include_hidden)
    facts.extend(_chart_points_to_facts(charts, max(0, max_items - len(facts))))
    return {"facts": facts, "hiddenSkipped": hidden_skipped, "chartsInspected": len(charts)}


def _extract_document_facts(
    part_map: dict[str, str],
    fmt: str,
    *,
    strip_invisible: bool,
    include_hidden: bool,
    max_items: int,
) -> dict[str, Any]:
    if fmt == "xlsx":
        return _extract_xlsx_facts(part_map, strip_invisible=strip_invisible, include_hidden=include_hidden, max_items=max_items)
    if fmt == "docx":
        return _extract_docx_facts(part_map, strip_invisible=strip_invisible, include_hidden=include_hidden, max_items=max_items)
    return _extract_pptx_facts(part_map, strip_invisible=strip_invisible, include_hidden=include_hidden, max_items=max_items)


def _units_compatible(src: dict[str, Any], tgt: dict[str, Any]) -> bool:
    if tgt["unit"] == "percent":
        if src["unit"] == "currency":
            return False
        return src["unit"] in ("percent", "number")
    if tgt["unit"] == "currency":
        if src["unit"] == "percent":
            return False
        if src["currency"] and tgt["currency"] and src["currency"] != tgt["currency"]:
            return False
        return True
    if src["unit"] == "percent":
        return False
    return True


def _score_label_similarity(src_tokens: list[str], tgt_tokens: list[str]) -> tuple[float | int, int, bool]:
    if not src_tokens or not tgt_tokens:
        return 0, 0, False
    src_set = set(src_tokens)
    tgt_set = set(tgt_tokens)

    src_by_b: dict[str, list[str]] = {"Q": [], "H": [], "Y": []}
    tgt_by_b: dict[str, list[str]] = {"Q": [], "H": [], "Y": []}
    for t in src_set:
        b = _period_bucket(t)
        if b:
            src_by_b[b].append(t)
    for t in tgt_set:
        b = _period_bucket(t)
        if b:
            tgt_by_b[b].append(t)
    period_conflict = False
    for b in ("Q", "H", "Y"):
        if src_by_b[b] and tgt_by_b[b] and not any(p in tgt_set for p in src_by_b[b]):
            period_conflict = True
            break

    shared_w = 0.0
    substantive_shared = 0
    for t in tgt_set:
        if t in src_set:
            is_p = _period_bucket(t) is not None
            shared_w += 1.0 if is_p else 2.0
            if not is_p:
                substantive_shared += 1
    if substantive_shared == 0:
        return 0, 0, period_conflict

    src_w = sum(1.0 if _period_bucket(t) is not None else 2.0 for t in src_set)
    tgt_w = sum(1.0 if _period_bucket(t) is not None else 2.0 for t in tgt_set)
    dice = (2.0 * shared_w) / (src_w + tgt_w)
    containment = shared_w / min(src_w, tgt_w)
    score = max(dice, 0.65 * containment + 0.35 * dice)
    if period_conflict:
        score *= 0.25
    return _round4(score), substantive_shared, period_conflict


def _compare_candidate_values(src: dict[str, Any], tgt: dict[str, Any], tolerance_pct: float) -> dict[str, Any] | None:
    if src["value"] is None or tgt["value"] is None:
        return None
    src_vals = [float(src["value"])] + [float(x) for x in (src.get("altValues") or [])]
    if tgt["unit"] == "percent" and src["unit"] == "number" and abs(float(src["value"])) <= 1 and float(src["value"]) != 0:
        src_vals.append(float(_round4(float(src["value"]) * 100.0)))
    tgt_vals = [float(tgt["value"])] + [float(x) for x in (tgt.get("altValues") or [])]

    best: dict[str, Any] | None = None
    for sv in src_vals:
        if not _is_safe_reconcile_number(sv):
            continue
        for tv in tgt_vals:
            if not _is_safe_reconcile_number(tv):
                continue
            delta_abs = tv - sv
            if not math.isfinite(delta_abs):
                continue
            if abs(sv) < 1e-12:
                delta_pct = 0.0 if abs(tv) < 1e-12 else 100.0
                within = abs(tv) < 1e-12
            else:
                delta_pct = (abs(delta_abs) / abs(sv)) * 100.0
                within = delta_pct <= tolerance_pct + 1e-9
            if not math.isfinite(delta_pct):
                continue
            if best is None or delta_pct + 1e-9 < best["_raw_pct"]:
                best = {
                    "_raw_pct": delta_pct,
                    "srcVal": _round4(sv),
                    "tgtVal": _round4(tv),
                    "deltaAbs": _round4(delta_abs),
                    "deltaPct": _round4(delta_pct),
                    "within": within,
                }
    return best


def _apply_reconcile_budget(items: list[dict[str, Any]], max_tokens: int) -> tuple[list[dict[str, Any]], int, bool]:
    out: list[dict[str, Any]] = []
    used = 0
    truncated = False
    for item in items:
        tentative = out + [item]
        cost = estimate_tokens(tentative)
        if cost > max_tokens and out:
            truncated = True
            break
        if cost > max_tokens:
            compact = {
                "status": item["status"],
                "rule_id": item["rule_id"],
                "target_anchor": _truncate_by_tokens(str(item.get("target_anchor") or ""), 16)[0],
                "target_raw": _truncate_by_tokens(str(item.get("target_raw") or ""), 12)[0],
                "source_anchor": _truncate_by_tokens(str(item["source_anchor"]), 16)[0] if item.get("source_anchor") else None,
            }
            if estimate_tokens([compact]) <= max_tokens:
                out.append(compact)
                used = estimate_tokens(out)
            truncated = True
            break
        out.append(item)
        used = cost
    return out, used, truncated


def reconcile_ooxml_bytes(
    source_bytes: bytes,
    target_bytes: bytes,
    *,
    tolerance_pct: Any = _DEFAULT_TOLERANCE_PCT,
    max_tokens: Any = None,
    include_hidden: bool = False,
    strip_invisible_unicode: bool = True,
) -> dict[str, Any]:
    max_tok = _clamp_max_tokens("L2", max_tokens)
    tol = _clamp_tolerance(tolerance_pct)
    strip_inv = strip_invisible_unicode is not False
    inc_hid = bool(include_hidden)

    src_etag = _sha256_hex(source_bytes)
    tgt_etag = _sha256_hex(target_bytes)
    src_audit = audit_ooxml_bytes(source_bytes)
    tgt_audit = audit_ooxml_bytes(target_bytes)

    invalid_base: dict[str, Any] = {
        "engine_version": RECONCILE_ENGINE_VERSION,
        "valid_ooxml_pair": False,
        "source_format": src_audit.get("format") or "unknown",
        "target_format": tgt_audit.get("format") or "unknown",
        "source_bytes": len(source_bytes) if isinstance(source_bytes, (bytes, bytearray)) else 0,
        "target_bytes": len(target_bytes) if isinstance(target_bytes, (bytes, bytearray)) else 0,
        "source_etag_sha256": src_etag,
        "target_etag_sha256": tgt_etag,
        "content_trust": "untrusted_document_data",
        "security_notice": UNTRUSTED_NOTICE,
        "sanitized_invisible_unicode": strip_inv,
        "include_hidden": inc_hid,
        "tolerance_pct": tol,
        "passed": False,
        "status": "invalid",
        "score": 0,
        "source_security_summary": _build_security_summary(src_audit, include_hidden=inc_hid),
        "target_security_summary": _build_security_summary(tgt_audit, include_hidden=inc_hid),
    }

    if not src_audit.get("valid_ooxml_package") or src_audit.get("format") not in ("docx", "xlsx", "pptx"):
        findings = src_audit.get("findings") or []
        return {**invalid_base, "error": f"Invalid source OOXML package: {findings[0] if findings else 'unsupported format.'}"}
    if not tgt_audit.get("valid_ooxml_package") or tgt_audit.get("format") not in ("docx", "xlsx", "pptx"):
        findings = tgt_audit.get("findings") or []
        return {**invalid_base, "error": f"Invalid target OOXML package: {findings[0] if findings else 'unsupported format.'}"}

    src_sig = src_audit.get("signals") or {}
    tgt_sig = tgt_audit.get("signals") or {}
    if (
        src_sig.get("has_zip_slip")
        or int(src_sig.get("duplicate_zip_entries_count") or 0) > 0
        or tgt_sig.get("has_zip_slip")
        or int(tgt_sig.get("duplicate_zip_entries_count") or 0) > 0
    ):
        return {
            **invalid_base,
            "error": "Archive rejected (fail-closed): Zip-Slip path traversal or duplicate ZIP entry shadowing detected in source or target.",
        }

    src_parts = _read_bounded_xml_parts(source_bytes)
    tgt_parts = _read_bounded_xml_parts(target_bytes)

    src_ext = _extract_document_facts(src_parts, src_audit["format"], strip_invisible=strip_inv, include_hidden=inc_hid, max_items=_MAX_SOURCE_FACTS)
    tgt_ext = _extract_document_facts(tgt_parts, tgt_audit["format"], strip_invisible=strip_inv, include_hidden=inc_hid, max_items=_MAX_TARGET_CLAIMS)

    source_facts = src_ext["facts"]
    target_claims = [c for c in tgt_ext["facts"] if c["sourceStatus"] == "ok" and c["value"] is not None]

    reconciliations: list[dict[str, Any]] = []
    matched_count = 0
    matched_by_value_count = 0
    mismatch_count = 0
    ungrounded_count = 0
    stale_source_error_count = 0

    for claim in target_claims:
        best_exact: dict[str, Any] | None = None
        best_label: dict[str, Any] | None = None
        best_val_only: dict[str, Any] | None = None

        for src in source_facts:
            if not _units_compatible(src, claim):
                continue
            score, sub_shared, period_conflict = _score_label_similarity(src["tokens"], claim["tokens"])

            if src["sourceStatus"] != "ok":
                if sub_shared >= 1 and not period_conflict and score >= 0.3:
                    if best_label is None or score > best_label["score"]:
                        best_label = {"src": src, "score": score, "cmp": None}
                continue

            cmp = _compare_candidate_values(src, claim, tol)
            if cmp is None:
                continue

            if sub_shared >= 1 and not period_conflict and score >= 0.25:
                if cmp["within"]:
                    if (
                        best_exact is None
                        or score > best_exact["score"]
                        or (score == best_exact["score"] and cmp["deltaPct"] < best_exact["cmp"]["deltaPct"])
                    ):
                        best_exact = {"src": src, "score": score, "cmp": cmp}
                if (
                    best_label is None
                    or score > best_label["score"]
                    or (score == best_label["score"] and best_label["cmp"] is not None and cmp["deltaPct"] < best_label["cmp"]["deltaPct"])
                ):
                    best_label = {"src": src, "score": score, "cmp": cmp}
            elif cmp["within"] and not period_conflict:
                meaningful = (
                    claim["unit"] in ("currency", "percent")
                    or abs(float(claim["value"])) >= 100
                    or abs(float(claim["value"]) % 1.0) > 1e-6
                )
                if meaningful:
                    if (
                        best_val_only is None
                        or cmp["deltaPct"] < best_val_only["cmp"]["deltaPct"]
                        or (cmp["deltaPct"] == best_val_only["cmp"]["deltaPct"] and src["anchor"] < best_val_only["src"]["anchor"])
                    ):
                        best_val_only = {"src": src, "score": score, "cmp": cmp}

        cand_thresh = 0.3 if (best_label is not None and best_label["src"]["sourceStatus"] != "ok") else 0.35
        exact_beats_best = bool(
            best_exact is not None
            and (
                best_label is None
                or best_label["score"] < cand_thresh
                or best_exact["score"] >= best_label["score"] - 0.1
            )
        )

        if exact_beats_best:
            matched_count += 1
            reconciliations.append({
                "status": "matched",
                "rule_id": None,
                "target_anchor": _well_formed(claim["anchor"]),
                "target_kind": claim["kind"],
                "target_raw": _well_formed(claim["raw"]),
                "target_value": best_exact["cmp"]["tgtVal"],
                "target_unit": claim["unit"],
                "target_label": _well_formed(claim["label"]),
                "source_anchor": _well_formed(best_exact["src"]["anchor"]),
                "source_value": best_exact["cmp"]["srcVal"],
                "source_formula": best_exact["src"]["formula"],
                "source_label": _well_formed(best_exact["src"]["label"]),
                "delta_abs": best_exact["cmp"]["deltaAbs"],
                "delta_pct": best_exact["cmp"]["deltaPct"],
                "label_score": best_exact["score"],
            })
        elif best_label is not None and best_label["src"]["sourceStatus"] != "ok":
            stale_source_error_count += 1
            reconciliations.append({
                "status": "stale_source_error",
                "rule_id": "SOPHON-RECONCILE-003",
                "target_anchor": _well_formed(claim["anchor"]),
                "target_kind": claim["kind"],
                "target_raw": _well_formed(claim["raw"]),
                "target_value": claim["value"],
                "target_unit": claim["unit"],
                "target_label": _well_formed(claim["label"]),
                "source_anchor": _well_formed(best_label["src"]["anchor"]),
                "source_status": best_label["src"]["sourceStatus"],
                "source_raw": _well_formed(best_label["src"]["raw"]),
                "source_formula": best_label["src"]["formula"],
                "source_label": _well_formed(best_label["src"]["label"]),
                "label_score": best_label["score"],
            })
        elif best_label is not None and best_label["score"] >= 0.35 and best_label["cmp"] is not None:
            mismatch_count += 1
            reconciliations.append({
                "status": "mismatch",
                "rule_id": "SOPHON-RECONCILE-001",
                "target_anchor": _well_formed(claim["anchor"]),
                "target_kind": claim["kind"],
                "target_raw": _well_formed(claim["raw"]),
                "target_value": best_label["cmp"]["tgtVal"],
                "target_unit": claim["unit"],
                "target_label": _well_formed(claim["label"]),
                "source_anchor": _well_formed(best_label["src"]["anchor"]),
                "source_value": best_label["cmp"]["srcVal"],
                "source_formula": best_label["src"]["formula"],
                "source_label": _well_formed(best_label["src"]["label"]),
                "delta_abs": best_label["cmp"]["deltaAbs"],
                "delta_pct": best_label["cmp"]["deltaPct"],
                "label_score": best_label["score"],
            })
        elif best_val_only is not None:
            matched_by_value_count += 1
            reconciliations.append({
                "status": "matched_by_value",
                "rule_id": None,
                "label_unverified": True,
                "target_anchor": _well_formed(claim["anchor"]),
                "target_kind": claim["kind"],
                "target_raw": _well_formed(claim["raw"]),
                "target_value": best_val_only["cmp"]["tgtVal"],
                "target_unit": claim["unit"],
                "target_label": _well_formed(claim["label"]),
                "source_anchor": _well_formed(best_val_only["src"]["anchor"]),
                "source_value": best_val_only["cmp"]["srcVal"],
                "source_formula": best_val_only["src"]["formula"],
                "source_label": _well_formed(best_val_only["src"]["label"]),
                "delta_abs": best_val_only["cmp"]["deltaAbs"],
                "delta_pct": best_val_only["cmp"]["deltaPct"],
                "label_score": best_val_only["score"],
            })
        else:
            ungrounded_count += 1
            reconciliations.append({
                "status": "ungrounded",
                "rule_id": "SOPHON-RECONCILE-002",
                "target_anchor": _well_formed(claim["anchor"]),
                "target_kind": claim["kind"],
                "target_raw": _well_formed(claim["raw"]),
                "target_value": claim["value"],
                "target_unit": claim["unit"],
                "target_label": _well_formed(claim["label"]),
                "source_anchor": None,
                "source_value": None,
            })

    status_rank = {"mismatch": 0, "stale_source_error": 1, "ungrounded": 2, "matched": 3, "matched_by_value": 4}
    ordered = [item for _, item in sorted(enumerate(reconciliations), key=lambda pair: (status_rank[pair[1]["status"]], pair[0]))]
    items_out, used_tokens, truncated = _apply_reconcile_budget(ordered, max_tok)

    status = "fail" if (mismatch_count > 0 or stale_source_error_count > 0) else ("warning" if ungrounded_count > 0 else "pass")
    score_val = max(0, 100 - mismatch_count * 20 - stale_source_error_count * 20 - ungrounded_count * 5)

    return {
        "engine_version": RECONCILE_ENGINE_VERSION,
        "valid_ooxml_pair": True,
        "source_format": src_audit["format"],
        "target_format": tgt_audit["format"],
        "source_bytes": len(source_bytes),
        "target_bytes": len(target_bytes),
        "source_etag_sha256": src_etag,
        "target_etag_sha256": tgt_etag,
        "content_trust": "untrusted_document_data",
        "security_notice": UNTRUSTED_NOTICE,
        "sanitized_invisible_unicode": strip_inv,
        "include_hidden": inc_hid,
        "tolerance_pct": tol,
        "passed": mismatch_count == 0 and stale_source_error_count == 0,
        "status": status,
        "score": score_val,
        "summary": {
            "source_facts_extracted": len(source_facts),
            "target_claims_extracted": len(target_claims),
            "source_charts_inspected": src_ext["chartsInspected"],
            "target_charts_inspected": tgt_ext["chartsInspected"],
            "source_hidden_skipped": src_ext["hiddenSkipped"],
            "target_hidden_skipped": tgt_ext["hiddenSkipped"],
            "matched_count": matched_count,
            "matched_by_value_count": matched_by_value_count,
            "mismatch_count": mismatch_count,
            "stale_source_error_count": stale_source_error_count,
            "ungrounded_count": ungrounded_count,
            "total_reconciliations": len(ordered),
        },
        "budget": {
            "max_tokens": max_tok,
            "returned_est_tokens": used_tokens,
            "truncated": truncated or len(target_claims) >= _MAX_TARGET_CLAIMS,
        },
        "source_security_summary": _build_security_summary(src_audit, include_hidden=inc_hid),
        "target_security_summary": _build_security_summary(tgt_audit, include_hidden=inc_hid),
        "reconciliations": items_out,
    }


def _display_rel_path(file_path: str) -> str:
    try:
        rel = os.path.relpath(os.path.abspath(file_path), os.getcwd())
    except ValueError:
        return os.path.basename(file_path)
    if not rel or rel.startswith("..") or os.path.isabs(rel):
        return os.path.basename(file_path)
    return rel.replace(os.sep, "/")


def _safe_sarif_uri(file_path: str) -> str:
    return "/".join(urllib.parse.quote(seg, safe="") for seg in _display_rel_path(file_path).split("/"))


_INVISIBLE_DISP_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f\U000e0000-\U000e007f]"
)


def _strip_invisible_display(text: Any) -> str:
    return _INVISIBLE_DISP_RE.sub("", str(text if text is not None else ""))


def _escape_markdown_code(text: Any) -> str:
    return re.sub(r"[`|<>\[\]&]", "_", _strip_invisible_display(text))


def _build_sarif(target_file: str, source_file: str, res: dict[str, Any]) -> dict[str, Any]:
    uri = _safe_sarif_uri(target_file)
    src_name = _display_rel_path(source_file)
    results: list[dict[str, Any]] = []
    for item in res.get("reconciliations") or []:
        if not isinstance(item, dict):
            continue
        rule_id = item.get("rule_id")
        if not rule_id:
            continue
        level = "warning" if rule_id == "SOPHON-RECONCILE-002" else "error"
        tgt_anchor = str(item.get("target_anchor") or "")
        tgt_raw = str(item.get("target_raw") or "")
        tgt_label = str(item.get("target_label") or "")
        src_anchor = str(item.get("source_anchor") or "")
        lbl_part = f" ({tgt_label})" if tgt_label else ""
        if item.get("status") == "mismatch":
            src_val = item.get("source_value")
            src_val_str = str(src_val) if src_val is not None else "unknown"
            dp = item.get("delta_pct")
            dp_str = f"{dp}%" if dp is not None else "unknown"
            msg = f'[{tgt_anchor}] "{tgt_raw}"{lbl_part} contradicts {src_name} [{src_anchor}] value={src_val_str} (delta={dp_str}).'
        elif item.get("status") == "stale_source_error":
            st_str = str(item.get("source_status") or "error")
            raw_str = str(item.get("source_raw") or "")
            detail = f"{st_str}: {raw_str}" if raw_str else st_str
            msg = f'[{tgt_anchor}] "{tgt_raw}"{lbl_part} maps to errored/uncached source cell {src_name} [{src_anchor}] ({detail}).'
        else:
            msg = f'[{tgt_anchor}] Ungrounded numeric claim "{tgt_raw}"{lbl_part} not found in {src_name}.'
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": _strip_invisible_display(msg)},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sophon-ooxml-reconcile",
                        "version": RECONCILE_ENGINE_VERSION,
                        "informationUri": "https://github.com/Sophon-LLC/sophon-mcp",
                        "rules": SARIF_RECONCILE_RULES,
                    }
                },
                "results": results,
            }
        ],
    }


def _read_regular_ooxml(file_path: str, label: str) -> bytes:
    resolved = pathlib.Path(file_path).resolve()
    try:
        st = os.stat(resolved)
    except OSError as exc:
        sys.stderr.write(f"sophon-ooxml-reconcile: Cannot access {label} file '{resolved}': {exc}\n")
        raise SystemExit(2)
    if not stat.S_ISREG(st.st_mode):
        sys.stderr.write(f"sophon-ooxml-reconcile: {label} path is not a regular file: {resolved}\n")
        raise SystemExit(2)
    if st.st_size == 0 or st.st_size > MAX_OOXML_BYTES:
        sys.stderr.write(f"sophon-ooxml-reconcile: {label} file size ({st.st_size} bytes) must be between 1 and {MAX_OOXML_BYTES} bytes.\n")
        raise SystemExit(2)
    try:
        return resolved.read_bytes()
    except OSError as exc:
        sys.stderr.write(f"sophon-ooxml-reconcile: Cannot read {label} file '{resolved}': {exc}\n")
        raise SystemExit(2)


def main(argv: list[str] | None = None) -> int:
    from ._cli_meta import handle_standalone_version_flag
    _ver_rc = handle_standalone_version_flag(list(sys.argv[1:] if argv is None else argv), "sophon-ooxml-reconcile")
    if _ver_rc is not None:
        return _ver_rc
    args = list(sys.argv[1:] if argv is None else argv)
    usage = (
        f"sophon-ooxml-reconcile v{RECONCILE_ENGINE_VERSION} — Offline Cross-Document OOXML Numeric & Chart Reconciler CLI\n\n"
        "Usage:\n"
        "  sophon-ooxml-reconcile <source.xlsx|docx|pptx> <target.pptx|docx|xlsx> [options]\n\n"
        "Options:\n"
        "  --tolerance-pct <N>        Rounding/scale tolerance percentage (0..25, default 0.5)\n"
        "  --fail-on <LEVEL>          Fail threshold: mismatch (default), ungrounded, or none\n"
        "  --max-tokens <N>           Token budget cap (100..16000, default 2000)\n"
        "  --include-hidden           Include hidden sheets/slides, speaker notes & deleted Word runs\n"
        "  --keep-invisible-unicode   Do not strip hidden Unicode Tag / Bidi / zero-width chars\n"
        "  --sarif <PATH>             Write OASIS SARIF 2.1.0 report\n"
        "  --summary-file <PATH>      Append Markdown summary table (e.g. $GITHUB_STEP_SUMMARY)\n"
        "  --json                     Emit machine-readable JSON (default)\n"
        "  -h, --help                 Show this help (only when passed alone)\n"
    )
    if len(args) == 1 and args[0] in ("-h", "--help"):
        sys.stdout.write(usage)
        return 0

    files: list[str] = []
    tol_pct: Any = None
    fail_on = "mismatch"
    max_tokens: Any = None
    include_hidden = False
    strip_invisible = True
    sarif_file = ""
    summary_file = ""
    end_opts = False
    i = 0
    while i < len(args):
        a = args[i]
        if not end_opts and a == "--":
            end_opts = True
            i += 1
            continue
        if not end_opts and a.startswith("-"):
            if a in ("-h", "--help"):
                sys.stderr.write("sophon-ooxml-reconcile: -h/--help cannot be combined with targets or other options.\n")
                return 2
            if a == "--tolerance-pct" or a.startswith("--tolerance-pct="):
                v = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
                if "=" not in a:
                    i += 1
                if not v or not _ASCII_FLOAT_RE.match(v.strip()):
                    sys.stderr.write("sophon-ooxml-reconcile: --tolerance-pct must be a number between 0 and 25.\n")
                    return 2
                n = float(v.strip())
                if not math.isfinite(n) or n < 0 or n > 25:
                    sys.stderr.write("sophon-ooxml-reconcile: --tolerance-pct must be a number between 0 and 25.\n")
                    return 2
                tol_pct = n
            elif a == "--fail-on" or a.startswith("--fail-on="):
                v = (a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")).lower()
                if "=" not in a:
                    i += 1
                if v not in ("mismatch", "ungrounded", "none"):
                    sys.stderr.write("sophon-ooxml-reconcile: --fail-on must be one of: mismatch, ungrounded, none.\n")
                    return 2
                fail_on = v
            elif a == "--max-tokens" or a.startswith("--max-tokens="):
                v = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
                if "=" not in a:
                    i += 1
                if not v or not _ASCII_INT_RE.match(v.strip()):
                    sys.stderr.write("sophon-ooxml-reconcile: --max-tokens must be an integer between 100 and 16000.\n")
                    return 2
                n_int = int(v.strip())
                if n_int < 100 or n_int > 16000:
                    sys.stderr.write("sophon-ooxml-reconcile: --max-tokens must be an integer between 100 and 16000.\n")
                    return 2
                max_tokens = n_int
            elif a == "--sarif" or a.startswith("--sarif="):
                v = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
                if "=" not in a:
                    i += 1
                if not v or "\r" in v or "\n" in v or ("=" not in a and v.startswith("-")):
                    sys.stderr.write("sophon-ooxml-reconcile: Invalid --sarif path.\n")
                    return 2
                sarif_file = v
            elif a == "--summary-file" or a.startswith("--summary-file="):
                v = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
                if "=" not in a:
                    i += 1
                if not v or "\r" in v or "\n" in v or ("=" not in a and v.startswith("-")):
                    sys.stderr.write("sophon-ooxml-reconcile: Invalid --summary-file path.\n")
                    return 2
                summary_file = v
            elif a == "--include-hidden":
                include_hidden = True
            elif a == "--keep-invisible-unicode":
                strip_invisible = False
            elif a == "--json":
                pass
            else:
                sys.stderr.write(f"sophon-ooxml-reconcile: Unknown option: {a}\n")
                return 2
        else:
            files.append(a)
        i += 1

    if len(files) != 2:
        sys.stderr.write(f"sophon-ooxml-reconcile: Expected exactly 2 OOXML file paths (<source> <target>), got {len(files)}.\n")
        return 2

    src_bytes = _read_regular_ooxml(files[0], "source")
    tgt_bytes = _read_regular_ooxml(files[1], "target")
    res = reconcile_ooxml_bytes(
        src_bytes,
        tgt_bytes,
        tolerance_pct=tol_pct,
        max_tokens=max_tokens,
        include_hidden=include_hidden,
        strip_invisible_unicode=strip_invisible,
    )
    payload = {"source_file": _well_formed(files[0]), "target_file": _well_formed(files[1]), **res}
    sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")

    if not res.get("valid_ooxml_pair") or res.get("error"):
        return 2
    if sarif_file:
        try:
            sarif_src_res = (
                reconcile_ooxml_bytes(
                    src_bytes,
                    tgt_bytes,
                    tolerance_pct=tol_pct,
                    max_tokens=16000,
                    include_hidden=include_hidden,
                    strip_invisible_unicode=strip_invisible,
                )
                if (res.get("budget") or {}).get("truncated")
                else res
            )
            sarif_json = json.dumps(_build_sarif(files[1], files[0], sarif_src_res), indent=2, ensure_ascii=False) + "\n"
            with open(sarif_file, "w", encoding="utf-8") as fh:
                fh.write(sarif_json)
        except OSError as exc:
            sys.stderr.write(f"sophon-ooxml-reconcile: Cannot write SARIF '{sarif_file}': {exc}\n")
            return 2

    s = res.get("summary") or {}
    if summary_file:
        md_lines = [
            f"## Sophon Cross-Document OOXML Reconciler (`v{RECONCILE_ENGINE_VERSION}`)",
            "",
            f"- **Source:** `{_escape_markdown_code(_display_rel_path(files[0]))}` (`{res.get('source_format')}`) · **Target:** `{_escape_markdown_code(_display_rel_path(files[1]))}` (`{res.get('target_format')}`)",
            f"- **Status:** `{str(res.get('status')).upper()}` · **Score:** {res.get('score')}/100 · **Matched:** {s.get('matched_count', 0)} (+{s.get('matched_by_value_count', 0)} value-only) · **Mismatches:** {s.get('mismatch_count', 0)} · **Stale Source Errors:** {s.get('stale_source_error_count', 0)} · **Ungrounded:** {s.get('ungrounded_count', 0)}",
            "",
        ]
        try:
            with open(summary_file, "a", encoding="utf-8") as fh:
                fh.write("\n".join(md_lines) + "\n")
        except OSError as exc:
            sys.stderr.write(f"sophon-ooxml-reconcile: Cannot write summary '{summary_file}': {exc}\n")
            return 2

    has_err = (s.get("mismatch_count") or 0) > 0 or (s.get("stale_source_error_count") or 0) > 0
    has_un = (s.get("ungrounded_count") or 0) > 0
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        failed_count = (
            (1 if has_err else 0)
            if fail_on == "mismatch"
            else ((1 if (has_err or has_un) else 0) if fail_on == "ungrounded" else 0)
        )
        gh_lines = [
            "checked-count=1",
            f"failed-count={failed_count}",
            f"highest-risk={res.get('status')}",
        ]
        if sarif_file:
            gh_lines.append(f"sarif-file={sarif_file}")
        try:
            with open(gh_out, "a", encoding="utf-8") as fh:
                fh.write("\n".join(gh_lines) + "\n")
        except OSError as exc:
            sys.stderr.write(f"sophon-ooxml-reconcile: Cannot write GITHUB_OUTPUT: {exc}\n")
            return 2

    if fail_on == "mismatch" and has_err:
        return 1
    if fail_on == "ungrounded" and (has_err or has_un):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
