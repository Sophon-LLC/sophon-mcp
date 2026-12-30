"""Zero-dependency Python stdlib Deterministic Document Redline, Track-Changes & Review-Comment Audit Engine (v1.10.0).

Exact 1:1 parity mirror of Sophon-LLC/sophon-mcp src/doc-redline.mjs & bin/doc-redline.mjs
across .docx, .xlsx, .pptx, and .pdf files.
Strictly read-only (zero filesystem mutation, zero network egress, zero persistence).
MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import re
import stat
import struct
import sys
import urllib.parse
import zipfile
import zlib
from pathlib import Path
from typing import Any, Callable

from .core import (
    MAX_PDF_BYTES,
    _inspect_pdf_streams,
    _normalize_pdf_dict_names,
    _skip_hex_string_if_valid,
)
from .doc_injection import (
    collect_injection_spans_for_prepare,
    collect_orphan_cred_spans_for_prepare,
    defang_anchor,
    defang_residual_fence_and_urls_for_prepare,
    defang_untrusted_text,
    normalize_visible_text_for_prepare,
)
from .doc_pii import (
    collect_pii_spans_for_prepare,
    mask_visible_text_pii_for_prepare,
)
from .ooxml import (
    MAX_OOXML_BYTES,
    OOXML_ENGINE_VERSION,
    _decode_xml_bytes,
    _is_zip_slip,
    _norm_zip_path,
    _resolve_internal_rel,
    _scan_unicode,
    _strip_xml_comments_and_unwrap_cdata,
)
from .ooxml_context import (
    UNTRUSTED_NOTICE,
    decode_xml_entities,
    estimate_tokens,
    scan_xml_linear,
)

REDLINE_ENGINE_VERSION = OOXML_ENGINE_VERSION
VALID_REDLINE_POLICIES = ("review_audit", "signoff_gate")
REDLINE_DISCLAIMER = (
    "Static technical revision and review-comment hygiene audit on supported document layers only; "
    "does not verify substantive legal terms or constitute legal sign-off advice."
)

SARIF_REDLINE_RULES: list[dict[str, Any]] = [
    {
        "id": "SOPHON-REDLINE-001",
        "name": "UnacceptedTrackedChanges",
        "shortDescription": {
            "text": "Unaccepted tracked insertions, deletions, moves, formatting changes, or workbook revision logs remain in the document",
        },
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SOPHON-REDLINE-002",
        "name": "UnresolvedReviewComments",
        "shortDescription": {
            "text": "Unresolved review comments, threaded discussions, or unflattened PDF review annotations remain open",
        },
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SOPHON-REDLINE-003",
        "name": "MaterialCommercialValueRedlineShift",
        "shortDescription": {
            "text": "Tracked redline modifies a monetary amount, percentage, basis-point figure, or contractual duration/term",
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-REDLINE-004",
        "name": "LegalObligationPolarityFlip",
        "shortDescription": {
            "text": "Tracked redline reverses or weakens a legal/commercial obligation polarity (e.g., shall <-> shall not, exclusive <-> non-exclusive)",
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SOPHON-REDLINE-005",
        "name": "SignoffHygieneAndAttributionTrail",
        "shortDescription": {
            "text": "Residual multi-author redline/comment trail, anonymous revision attribution, uninspected PDF streams, or multi-revision PDF incremental saves detected",
        },
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SOPHON-REDLINE-006",
        "name": "SensitiveDataOrInjectionInRedlineOrComment",
        "shortDescription": {
            "text": "PII, secret credential, prompt-injection directive, or invisible Unicode stealth payload detected inside tracked changes or comments (Zero-Echo & Zero-Reinjection applied)",
        },
        "defaultConfiguration": {"level": "error"},
    },
]

_DEFAULT_MAX_PREVIEW_TOKENS = 1200
_MIN_PREVIEW_TOKENS = 128
_MAX_PREVIEW_TOKENS = 8000
_MAX_REDLINE_EVENTS = 500
_MAX_COMMENTS = 500
_MAX_FINDINGS = 200
_MAX_PREVIEW_PARAS = 80
_MAX_ANCHOR_QUOTE_CP = 260
_MAX_FIELD_CP = 360
_MAX_CONTEXT_CP = 120
_MAX_XML_SCAN_BYTES = 4_000_000
_MAX_PDF_DICT_SCAN = 32768
_MAX_PDF_ANNOTS = 500
_MAX_PDF_DICT_DEPTH = 64
_MAX_ZIP_ENTRIES = 2000
_MAX_ENTRY_UNCOMPRESSED = 4 * 1024 * 1024
_MAX_TOTAL_UNCOMPRESSED = 20 * 1024 * 1024

_TEXT_PART_EXT_RE = re.compile(r"\.(xml|rels|vml|txt|csv|htm|html|json)$", re.IGNORECASE | re.ASCII)
_DOC_EXT_RE = re.compile(r"\.(docx|xlsx|pptx|docm|xlsm|pptm|pdf)$", re.IGNORECASE | re.ASCII)
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", ".next"}
_MAX_DOC_BYTES = max(MAX_OOXML_BYTES, MAX_PDF_BYTES)

_PDF_REVIEW_SUBTYPES = {
    "Text",
    "FreeText",
    "Highlight",
    "Underline",
    "Squiggly",
    "StrikeOut",
    "Caret",
    "Redact",
    "Stamp",
    "Ink",
}
_PDF_RESOLVED_STATES = {"accepted", "completed", "cancelled", "canceled", "rejected"}

_FORMATTING_CHANGE_TAGS = {
    "rprchange",
    "pprchange",
    "tblprchange",
    "sectprchange",
    "tblgridchange",
    "trprchange",
    "tcprchange",
    "tblprexchange",
    "numberingchange",
}
_NON_TEXT_CHILD_TAGS = {"drawing", "pict", "object", "tbl", "oleobject"}

_RE_COMPLETE_SOPHON_TOKEN = re.compile(
    r"[A-Za-z][A-Za-z0-9+.-]{0,31}://\[redacted\](?:/\.\.\.)?|\[(?:REDACTED:[^\]]+|STRIPPED_INJECTION:[^\]]+|HTML_COMMENT_OPEN|HTML_COMMENT_CLOSE|HTML_TAG_DEFANGED|SOPHON_FENCE_TOKEN|DEFANGED_DELIMITER|defanged-uri:[^\]]+|heading|html-img|redacted)\]|\[img:"
)
_RE_REDLINE_FENCE = re.compile(r"(?:BEGIN|END)_SOPHON_REDLINE_REPORT", re.IGNORECASE | re.ASCII)
_RE_HTML_EXFIL_TAG = re.compile(
    r"<(?:/)?(?:iframe|svg|image|embed|object|video|audio|source|link|script|style|form|meta|base)\b[^>]{0,2048}>?",
    re.IGNORECASE | re.ASCII,
)

_RE_CURRENCY_PREFIX = re.compile(
    r"(USD|EUR|GBP|CNY|RMB|JPY|CHF|CAD|AUD|HKD|SGD|人民币|美元|欧元|英镑|港币|日元|\$|€|£|¥)\s{0,3}(\d{1,3}(?:,\d{3}){0,6}|\d{1,15})(?:\.(\d{1,6}))?\s{0,2}(thousand|million|billion|trillion|k|m|b|bn|mm|mn|万|亿)?(?:元)?(?![A-Za-z0-9_])",
    re.IGNORECASE | re.ASCII,
)
_RE_CURRENCY_SUFFIX = re.compile(
    r"(?<![A-Za-z0-9_.])(\d{1,3}(?:,\d{3}){0,6}|\d{1,15})(?:\.(\d{1,6}))?\s{0,2}(thousand|million|billion|trillion|k|m|b|bn|mm|mn|万|亿)?\s{0,3}(USD|EUR|GBP|CNY|RMB|JPY|CHF|CAD|AUD|HKD|SGD|dollars|euros|pounds|元|美元|欧元|人民币)(?![A-Za-z0-9_])",
    re.IGNORECASE | re.ASCII,
)
_RE_PERCENT_OR_BPS = re.compile(
    r"(?<![A-Za-z0-9_.])(\d{1,6}(?:\.\d{1,6})?)\s{0,2}(%|percent|pct|bps|basis\s{1,2}points?)(?![A-Za-z0-9_])",
    re.IGNORECASE | re.ASCII,
)
_RE_DURATION_EN = re.compile(
    r"(?<![A-Za-z0-9_.])(?:(net)\s{1,3}(\d{1,4})|(\d{1,4}(?:\.\d{1,2})?)\s{0,2}(business\s{1,2}days?|calendar\s{1,2}days?|days?|weeks?|months?|years?|quarters?|hours?))(?![A-Za-z0-9_])",
    re.IGNORECASE | re.ASCII,
)
_RE_DURATION_ZH = re.compile(
    r"([0-9]{1,4}(?:\.[0-9]{1,2})?)\s{0,2}(个?工作日|个?自然日|天|日|周|个?月|年|个?季度|小时)"
)

_RE_CALENDAR_MAY_FOLLOW = re.compile(r"\bMay(?=\s{1,2}(?:[1-3]?\d(?:st|nd|rd|th)?(?:\b|,)|\d{4}\b))")
_RE_CALENDAR_MAY_PREP = re.compile(
    r"(\b(?:in|of|on|by|from|through|thru|before|after|until|during|dated|month)\s{1,2})May\b"
)

_OBLIGATION_RULES = (
    (
        "shall_negation",
        "shall <-> shall not",
        re.compile(r"(?<![A-Za-z0-9_])shall(?!\s{1,3}(?:not|never)\b)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
        re.compile(r"(?<![A-Za-z0-9_])shall\s{1,3}(?:not|never)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
    ),
    (
        "must_negation",
        "must <-> must not",
        re.compile(r"(?<![A-Za-z0-9_])must(?!\s{1,3}(?:not|never)\b)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
        re.compile(r"(?<![A-Za-z0-9_])must\s{1,3}(?:not|never)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
    ),
    (
        "will_negation",
        "will <-> will not",
        re.compile(r"(?<![A-Za-z0-9_])will(?!\s{1,3}(?:not|never)\b)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
        re.compile(r"(?<![A-Za-z0-9_])(?:will\s{1,3}(?:not|never)|won't)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
    ),
    (
        "may_negation",
        "may <-> may not",
        re.compile(r"(?<![A-Za-z0-9_])may(?!\s{1,3}(?:not|never)\b)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
        re.compile(r"(?<![A-Za-z0-9_])may\s{1,3}(?:not|never)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
    ),
    (
        "mandatory_vs_discretionary",
        "mandatory (shall/must) <-> discretionary (may)",
        re.compile(r"(?<![A-Za-z0-9_])(?:shall|must)(?!\s{1,3}(?:not|never)\b)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
        re.compile(r"(?<![A-Za-z0-9_])may(?!\s{1,3}(?:not|never)\b)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
    ),
    (
        "prohibition_vs_permission",
        "prohibition (shall/must not) <-> permission (may)",
        re.compile(r"(?<![A-Za-z0-9_])may(?!\s{1,3}(?:not|never)\b)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
        re.compile(r"(?<![A-Za-z0-9_])(?:shall|must)\s{1,3}(?:not|never)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
    ),
    (
        "exclusivity_flip",
        "exclusive <-> non-exclusive",
        re.compile(r"(?<![A-Za-z0-9_-])exclusive(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
        re.compile(r"(?<![A-Za-z0-9_])non-?\s{0,2}exclusive(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
    ),
    (
        "revocability_flip",
        "irrevocable <-> revocable",
        re.compile(r"(?<![A-Za-z0-9_])irrevocable(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
        re.compile(r"(?<![A-Za-z0-9_])revocable(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
    ),
    (
        "liability_cap_flip",
        "unlimited <-> limited/capped",
        re.compile(r"(?<![A-Za-z0-9_])(?:unlimited|uncapped)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
        re.compile(r"(?<![A-Za-z0-9_])(?:limited|capped)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
    ),
    (
        "inclusion_flip",
        "including <-> excluding",
        re.compile(r"(?<![A-Za-z0-9_])(?:including|includes)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
        re.compile(r"(?<![A-Za-z0-9_])(?:excluding|excludes)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
    ),
    (
        "cause_flip",
        "with cause <-> without cause",
        re.compile(r"(?<![A-Za-z0-9_])(?:with|for)\s{1,3}cause(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
        re.compile(r"(?<![A-Za-z0-9_])without\s{1,3}cause(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
    ),
    (
        "perpetuity_flip",
        "perpetual <-> terminable",
        re.compile(r"(?<![A-Za-z0-9_])perpetual(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
        re.compile(r"(?<![A-Za-z0-9_])terminable(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
    ),
    (
        "sole_vs_joint",
        "sole <-> joint",
        re.compile(r"(?<![A-Za-z0-9_])sole(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
        re.compile(r"(?<![A-Za-z0-9_])joint(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
    ),
    (
        "zh_mandatory_flip",
        "应当/必须 <-> 不得/不应/无需",
        re.compile(r"(?<![不无免非])(?:应当|必须|须)"),
        re.compile(r"(?:不得|不应|不应当|无需|免除|不承担)"),
    ),
    (
        "zh_prohibition_vs_permission",
        "允许/承担 (可以/有权/承担) <-> 禁止/免除 (不得/禁止/不承担)",
        re.compile(r"(?:可以|有权|(?<![不无免非])承担|(?<![不无免非获取])得(?![不到]))"),
        re.compile(r"(?:不得|禁止|严禁|无权|不承担|免除)"),
    ),
    (
        "zh_exclusivity_flip",
        "排他/独家 <-> 非排他/非独家",
        re.compile(r"(?<!非)(?:排他|独家)"),
        re.compile(r"(?:非排他|非独家)"),
    ),
    (
        "zh_revocability_flip",
        "不可撤销 <-> 可撤销",
        re.compile(r"不可撤销"),
        re.compile(r"(?<!不)可撤销"),
    ),
    (
        "zh_cap_flip",
        "无上限/不设上限 <-> 上限/不超过",
        re.compile(r"(?:无上限|不设上限)"),
        re.compile(r"(?<![无不设])(?:上限|不超过)"),
    ),
    (
        "zh_inclusion_flip",
        "包含/包括 <-> 不包含/不包括/除外",
        re.compile(r"(?<!不)(?:包含|包括)"),
        re.compile(r"(?:不包含|不包括|除外)"),
    ),
)

_RE_HIGH_STAKES_LEGAL_TERM = re.compile(
    r"(?<![A-Za-z0-9_])(?:indemnif(?:y|ies|ication|ied)|liabilit(?:y|ies)|liable|warrant(?:y|ies)|auto-?renew(?:al|s)?|automatic\s{1,3}renewal|liquidated\s{1,3}damages|arbitration|governing\s{1,3}law|termination|assign(?:ment|able)?|confidential(?:ity)?|intellectual\s{1,3}property|subcontract(?:ing|s|ed)?)(?![A-Za-z0-9_])",
    re.IGNORECASE | re.ASCII,
)
_RE_NEGATION_WORD_EN = re.compile(
    r"(?<![A-Za-z0-9_])(?:not|no|never|without|waive[sd]?|disclaim(?:s|ed|ing)?|exempt(?:s|ed)?|none)(?![A-Za-z0-9_])",
    re.IGNORECASE | re.ASCII,
)
_RE_HIGH_STAKES_LEGAL_TERM_ZH = re.compile(r"(?:赔偿|责任|担保|违约|转让|转包|保密|知识产权|解除|终止|上限)")
_RE_NEGATION_WORD_ZH = re.compile(r"(?:不得|禁止|严禁|免除|不承担|无需|不|无)")
_RE_PURE_NUM = re.compile(r"^-?[0-9]{1,15}(?:\.[0-9]{1,6})?$")
_RE_PDF_DATE_STRICT = re.compile(r"^D:([0-9]{4})([0-9]{2})?([0-9]{2})?([0-9]{2})?([0-9]{2})?([0-9]{2})?(?:[Zz]|[+-][0-9]{2}'?[0-9]{2}'?)?$")
_RE_ISO_DATE_STRICT = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,6})?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?$")
_RE_PDF_EOF = re.compile(r"%%EOF\b")
_RE_PDF_ENCRYPT_KEY = re.compile(r"/Encrypt(?=[ \t\r\n\f\x00<(/\[])")
_RE_WS_RUN = re.compile(r"[ \t\r\n]+")


def _normalize_policy(raw: Any) -> str:
    if isinstance(raw, str) and raw in VALID_REDLINE_POLICIES:
        return raw
    return "review_audit"


def _clamp_preview_tokens(raw: Any) -> int:
    if raw is None or raw == "":
        return _DEFAULT_MAX_PREVIEW_TOKENS
    try:
        f = float(raw)
    except (TypeError, ValueError):
        return _DEFAULT_MAX_PREVIEW_TOKENS
    if not math.isfinite(f):
        return _DEFAULT_MAX_PREVIEW_TOKENS
    n = math.floor(f)
    if n <= 0:
        return _DEFAULT_MAX_PREVIEW_TOKENS
    if n < _MIN_PREVIEW_TOKENS:
        return _MIN_PREVIEW_TOKENS
    if n > _MAX_PREVIEW_TOKENS:
        return _MAX_PREVIEW_TOKENS
    return int(n)


def _round1_half_away(val: float) -> float:
    if not math.isfinite(val):
        return 0.0
    if val >= 0:
        return math.floor(val * 10.0 + 0.5) / 10.0
    return -math.floor(-val * 10.0 + 0.5) / 10.0


def _defang_redline_anchor(
    raw: Any,
    inj_counter: dict[str, int] | None = None,
    pii_counter: dict[str, int] | None = None,
    rec: Callable[[str, list[str]], None] | None = None,
) -> str:
    s = "" if raw is None else str(raw)
    if not s:
        return "document"
    ic = inj_counter if inj_counter is not None else {"count": 0}
    pc = pii_counter if pii_counter is not None else {"count": 0}
    a, _, _ = _sanitize_redline_field(s, ic, pc, rec, 160)
    cleaned = re.sub(r" {2,}", " ", re.sub(r"[\r\n]+", " ", re.sub(r"[`|]", "_", a))).strip()
    if cleaned != a:
        a2, _, _ = _sanitize_redline_field(cleaned, ic, pc, rec, 160)
        a = re.sub(r" {2,}", " ", re.sub(r"[\r\n]+", " ", re.sub(r"[`|]", "_", a2))).strip()
    else:
        a = cleaned
    return a or "document"


def _get_attr(attrs: dict[str, str] | None, *names: str) -> str:
    if not attrs:
        return ""
    for name in names:
        if name in attrs:
            return str(attrs[name])
    want = {n.lower() for n in names}
    for k, v in attrs.items():
        low = k.lower()
        idx = low.find(":")
        local = low if idx == -1 else low[idx + 1 :]
        if low in want or local in want:
            return str(v)
    return ""


def _safe_truncate_preserve_tokens(text: str, max_cp: int) -> str:
    if not text or len(text) <= max_cp:
        return text
    cut = max(1, max_cp - 1)
    if "[" in text or "UNC://" in text:
        for m in _RE_COMPLETE_SOPHON_TOKEN.finditer(text):
            if m.start() < cut < m.end():
                cut = m.start()
                break
            if m.start() >= cut:
                break
    prefix = text[:cut].rstrip()
    return f"{prefix}…" if prefix else "…"


def _truncate_by_token_budget(text: str, max_tokens: int) -> str:
    if not text or estimate_tokens(text) <= max_tokens:
        return text
    suffix = "… [truncated]"
    avail = max(8, max_tokens - estimate_tokens(suffix))
    lo = 1
    hi = len(text)
    best = 1
    while lo <= hi:
        mid = (lo + hi) >> 1
        if estimate_tokens(text[:mid]) <= avail:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    safe_prefix = _safe_truncate_preserve_tokens(text, best + 1)
    if safe_prefix.endswith("…"):
        safe_prefix = safe_prefix[:-1]
    return f"{safe_prefix.rstrip()}{suffix}"


def _safe_tail_preserve_tokens(text: str, max_cp: int) -> str:
    if not text or len(text) <= max_cp:
        return text
    start = len(text) - max_cp
    if "[" in text:
        for m in _RE_COMPLETE_SOPHON_TOKEN.finditer(text):
            if m.start() < start < m.end():
                start = m.end()
                break
            if m.start() >= start:
                break
    return text[start:].lstrip()


def _sanitize_redline_field(
    raw_text: Any,
    inj_counter: dict[str, int],
    pii_counter: dict[str, int],
    record_security_finding: Callable[[str, list[str]], None] | None,
    max_cp: int = _MAX_FIELD_CP,
    from_tail: bool = False,
) -> tuple[str, bool, list[str]]:
    raw = "" if raw_text is None else str(raw_text)
    if not raw:
        return "", False, []

    security_kinds: list[str] = []
    max_sev: str | None = None
    rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}

    def bump_sev(sev: str) -> None:
        nonlocal max_sev
        if max_sev is None or rank.get(sev, 0) > rank.get(max_sev, 0):
            max_sev = sev

    uni_counts, _ = _scan_unicode(raw)
    if uni_counts.get("unicode_tag", 0) > 0 or uni_counts.get("bidi_control", 0) > 0:
        security_kinds.append("invisible_unicode_stealth")
        bump_sev("critical")
    elif uni_counts.get("zero_width", 0) >= 3:
        security_kinds.append("invisible_zero_width_cluster")
        bump_sev("high")

    norm_raw, _inv_stripped, _trunc_over = normalize_visible_text_for_prepare(raw)
    norm_text = re.sub(r" {2,}", " ", re.sub(r"[\r\n]+", " ", norm_raw)).strip() if norm_raw else ""
    text = norm_text

    if text:
        inj_spans = collect_injection_spans_for_prepare(text)
        pii_spans = collect_pii_spans_for_prepare(text)
        if inj_spans or pii_spans:
            combined: list[dict[str, Any]] = []
            for sp in inj_spans:
                combined.append({"type": "inj", **sp})
            for sp in pii_spans:
                combined.append({"type": "pii", **sp})
            combined.sort(
                key=lambda sp: (
                    sp["start"],
                    -(sp["end"] - sp["start"]),
                    0 if sp["type"] == "pii" else 1,
                    sp["rule_id"],
                )
            )
            clusters: list[dict[str, Any]] = []
            for sp in combined:
                last = clusters[-1] if clusters else None
                if last is not None and sp["start"] < last["end"]:
                    if sp["end"] > last["end"]:
                        last["end"] = sp["end"]
                    last["items"].append(sp)
                else:
                    clusters.append({"start": sp["start"], "end": sp["end"], "items": [sp]})

            out: list[str] = []
            cursor = 0
            for cl in clusters:
                if cl["start"] > cursor:
                    out.append(text[cursor : cl["start"]])
                cl_inj = [x for x in cl["items"] if x["type"] == "inj"]
                cl_pii = [x for x in cl["items"] if x["type"] == "pii"]
                tokens: list[str] = []

                if cl_inj:
                    primary = cl_inj[0]
                    inj_counter["count"] += 1
                    tokens.append(f"[STRIPPED_INJECTION:{primary['rule_id']}#{inj_counter['count']}]")
                    security_kinds.append(f"injection:{primary['rule_id']}")
                    bump_sev("critical")
                for p in cl_pii:
                    pii_counter["count"] += 1
                    tokens.append(f"[REDACTED:{p['rule_id']}#{pii_counter['count']}]")
                    security_kinds.append(f"pii:{p['rule_id']}")
                    bump_sev("critical" if p["severity"] == "high" else "high")
                out.append(" ".join(tokens))
                cursor = cl["end"]
            if cursor < len(text):
                out.append(text[cursor:])
            text = "".join(out)

    if text:
        res_text, res_spans = mask_visible_text_pii_for_prepare(text, pii_counter)
        if res_spans:
            text = res_text
            for p in res_spans:
                security_kinds.append(f"pii:{p['rule_id']}")
                bump_sev("critical" if p["severity"] == "high" else "high")

    if text:
        def _apply_redline_defang(inp: str) -> str:
            d = _RE_REDLINE_FENCE.sub("[SOPHON_FENCE_TOKEN]", inp)
            d = defang_residual_fence_and_urls_for_prepare(d)
            d = _RE_HTML_EXFIL_TAG.sub("[HTML_TAG_DEFANGED]", d)
            return re.sub(r" {2,}", " ", re.sub(r"[\r\n]+", " ", d)).strip()

        def _converge_redline_inj() -> bool:
            nonlocal text
            if not text:
                return False
            changed = False
            for _ in range(32):
                post_inj = collect_injection_spans_for_prepare(text)
                if not post_inj:
                    break
                post_inj.sort(key=lambda sp: (sp["start"], -(sp["end"] - sp["start"]), sp["rule_id"]))
                merged_inj: list[dict[str, Any]] = []
                for sp in post_inj:
                    if merged_inj and sp["start"] < merged_inj[-1]["end"]:
                        if sp["end"] > merged_inj[-1]["end"]:
                            merged_inj[-1]["end"] = sp["end"]
                    else:
                        merged_inj.append({"start": sp["start"], "end": sp["end"], "rule_id": sp["rule_id"]})
                out2: list[str] = []
                cur2 = 0
                for sp in merged_inj:
                    if sp["start"] > cur2:
                        out2.append(text[cur2 : sp["start"]])
                    inj_counter["count"] += 1
                    out2.append(f"[STRIPPED_INJECTION:{sp['rule_id']}#{inj_counter['count']}]")
                    security_kinds.append(f"injection:{sp['rule_id']}")
                    bump_sev("critical")
                    cur2 = sp["end"]
                if cur2 < len(text):
                    out2.append(text[cur2:])
                next_text = "".join(out2)
                if next_text == text:
                    break
                text = next_text
                changed = True
            rem_inj = collect_injection_spans_for_prepare(text)
            if rem_inj:
                rem_inj.sort(key=lambda sp: (0 if sp["severity"] == "high" else 1, sp["start"], sp["rule_id"]))
                inj_counter["count"] += 1
                text = f"[STRIPPED_INJECTION:{rem_inj[0]['rule_id']}#{inj_counter['count']}]"
                security_kinds.append(f"injection:{rem_inj[0]['rule_id']}")
                bump_sev("critical")
                changed = True
            return changed

        def _apply_redline_pii() -> bool:
            nonlocal text
            if not text:
                return False
            post_text, post_spans = mask_visible_text_pii_for_prepare(text, pii_counter)
            if not post_spans:
                return False
            text = post_text
            for p in post_spans:
                security_kinds.append(f"pii:{p['rule_id']}")
                bump_sev("critical" if p["severity"] == "high" else "high")
            return True

        inj_dirty = text != norm_text
        pii_dirty = False
        for _ in range(16):
            j_changed = False
            defanged = _apply_redline_defang(text)
            if defanged != text:
                text = defanged
                if not any(k.startswith("injection:") for k in security_kinds):
                    security_kinds.append("defanged_fence_or_uri")
                    bump_sev("high")
                pii_dirty = True
                inj_dirty = True
                j_changed = True
            if pii_dirty:
                pii_dirty = False
                if _apply_redline_pii():
                    inj_dirty = True
                    j_changed = True
            if inj_dirty:
                inj_dirty = False
                if _converge_redline_inj():
                    pii_dirty = True
                    j_changed = True
            if not j_changed and not inj_dirty and not pii_dirty:
                break
        if text and (inj_dirty or pii_dirty):
            if _apply_redline_pii():
                text = _apply_redline_defang(text)
            if _converge_redline_inj():
                text = _apply_redline_defang(text)
            rem_pii = collect_pii_spans_for_prepare(text)
            if rem_pii:
                pii_counter["count"] += 1
                text = f"[REDACTED:{rem_pii[0]['rule_id']}#{pii_counter['count']}]"
                security_kinds.append(f"pii:{rem_pii[0]['rule_id']}")
                bump_sev("critical" if rem_pii[0]["severity"] == "high" else "high")
            rem_inj = collect_injection_spans_for_prepare(text)
            if rem_inj:
                inj_counter["count"] += 1
                text = f"[STRIPPED_INJECTION:{rem_inj[0]['rule_id']}#{inj_counter['count']}]"
                security_kinds.append(f"injection:{rem_inj[0]['rule_id']}")
                bump_sev("critical")

    if text:
        text = re.sub(r" {2,}", " ", re.sub(r"[\r\n]+", " ", text)).strip()

    if max_cp > 0:
        text = _safe_tail_preserve_tokens(text, max_cp) if from_tail else _safe_truncate_preserve_tokens(text, max_cp)

    dedup_kinds = sorted(set(security_kinds))
    if dedup_kinds and record_security_finding is not None:
        record_security_finding(max_sev or "high", dedup_kinds)

    return text, bool(dedup_kinds), dedup_kinds


def _normalize_sanitized_date(
    raw_date: Any,
    inj_counter: dict[str, int],
    pii_counter: dict[str, int],
    rec: Callable[[str, list[str]], None] | None,
) -> str:
    if not raw_date:
        return ""
    s = str(raw_date).strip()
    if not s:
        return ""
    m = _RE_PDF_DATE_STRICT.match(s)
    if m:
        yr = m.group(1)
        mo = m.group(2) or "01"
        da = m.group(3) or "01"
        hh = m.group(4) or "00"
        mi = m.group(5) or "00"
        ss = m.group(6) or "00"
        return f"{yr}-{mo}-{da}T{hh}:{mi}:{ss}Z"
    if _RE_ISO_DATE_STRICT.match(s):
        return s[:40]
    sanitized, _, _ = _sanitize_redline_field(s, inj_counter, pii_counter, rec, 40)
    return sanitized


def _scale_multiplier(unit: str | None) -> float:
    if not unit:
        return 1.0
    u = unit.lower()
    if u in ("k", "thousand"):
        return 1e3
    if u in ("m", "mm", "mn", "million"):
        return 1e6
    if u in ("b", "bn", "billion"):
        return 1e9
    if u == "trillion":
        return 1e12
    if u == "万":
        return 1e4
    if u == "亿":
        return 1e8
    return 1.0


def _duration_unit_days(unit: str) -> float:
    u = re.sub(r"\s+", " ", unit.lower()).strip()
    if "hour" in u or u == "小时":
        return 1.0 / 24.0
    if "day" in u or u in ("天", "日", "net") or "工作日" in u or "自然日" in u:
        return 1.0
    if "week" in u or u == "周":
        return 7.0
    if "month" in u or "月" in u:
        return 30.0
    if "quarter" in u or "季度" in u:
        return 90.0
    if "year" in u or u == "年":
        return 365.0
    return 1.0


def _normalize_unicode_digits(text: str) -> str:
    if not text:
        return ""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if 0xFF10 <= code <= 0xFF19:
            out.append(chr(code - 0xFF10 + 0x30))
        elif 0x0660 <= code <= 0x0669:
            out.append(chr(code - 0x0660 + 0x30))
        elif 0x06F0 <= code <= 0x06F9:
            out.append(chr(code - 0x06F0 + 0x30))
        else:
            out.append(ch)
    return "".join(out)


def _normalize_currency_code(sym: str) -> str:
    s = str(sym or "").strip().lower()
    if s in ("$", "usd", "dollars", "美元"):
        return "USD"
    if s in ("€", "eur", "euros", "欧元"):
        return "EUR"
    if s in ("£", "gbp", "pounds", "英镑"):
        return "GBP"
    if s in ("¥", "cny", "rmb", "人民币", "元"):
        return "CNY"
    if s in ("jpy", "日元"):
        return "JPY"
    if s in ("hkd", "港币"):
        return "HKD"
    if s in ("chf", "cad", "aud", "sgd"):
        return s.upper()
    return s.upper() if s else "UNKNOWN"


def _duration_unit_basis(unit: str) -> str:
    u = re.sub(r"\s+", " ", unit.lower()).strip()
    if "business" in u or "工作日" in u:
        return "business_days"
    if "calendar" in u or "自然日" in u:
        return "calendar_days"
    if u == "net":
        return "net_days"
    if "hour" in u or u == "小时":
        return "hours"
    if "day" in u or u in ("天", "日"):
        return "days"
    if "week" in u or u == "周":
        return "weeks"
    if "month" in u or "月" in u:
        return "months"
    if "quarter" in u or "季度" in u:
        return "quarters"
    if "year" in u or u == "年":
        return "years"
    return "days"


def _extract_commercial_values(raw_text: str) -> list[dict[str, Any]]:
    if not raw_text:
        return []
    text = _normalize_unicode_digits(raw_text)
    found: list[dict[str, Any]] = []
    seen_spans: list[tuple[int, int]] = []

    def overlaps(s: int, e: int) -> bool:
        return any(s < b and e > a for a, b in seen_spans)

    def scan(pat: re.Pattern[str], builder: Callable[[re.Match[str]], dict[str, Any] | None]) -> None:
        for m in pat.finditer(text):
            s, e = m.start(), m.end()
            if overlaps(s, e):
                continue
            item = builder(m)
            if item is not None:
                seen_spans.append((s, e))
                found.append(item)
            if len(found) >= 20:
                break

    def _build_curr_pref(m: re.Match[str]) -> dict[str, Any] | None:
        num_s = m.group(2).replace(",", "") + (f".{m.group(3)}" if m.group(3) else "")
        try:
            raw_num = float(num_s)
        except ValueError:
            return None
        if not math.isfinite(raw_num):
            return None
        return {
            "category": "currency",
            "raw": m.group(0).strip(),
            "value": raw_num * _scale_multiplier(m.group(4)),
            "currency_code": _normalize_currency_code(m.group(1)),
        }

    def _build_curr_suf(m: re.Match[str]) -> dict[str, Any] | None:
        num_s = m.group(1).replace(",", "") + (f".{m.group(2)}" if m.group(2) else "")
        try:
            raw_num = float(num_s)
        except ValueError:
            return None
        if not math.isfinite(raw_num):
            return None
        return {
            "category": "currency",
            "raw": m.group(0).strip(),
            "value": raw_num * _scale_multiplier(m.group(3)),
            "currency_code": _normalize_currency_code(m.group(4)),
        }

    scan(_RE_CURRENCY_PREFIX, _build_curr_pref)
    scan(_RE_CURRENCY_SUFFIX, _build_curr_suf)

    def _build_pct(m: re.Match[str]) -> dict[str, Any] | None:
        try:
            raw_num = float(m.group(1))
        except ValueError:
            return None
        if not math.isfinite(raw_num):
            return None
        unit = m.group(2).lower()
        is_bps = unit.startswith("bps") or unit.startswith("basis")
        return {"category": "bps" if is_bps else "percentage", "raw": m.group(0).strip(), "value": raw_num}

    scan(_RE_PERCENT_OR_BPS, _build_pct)

    def _build_dur_en(m: re.Match[str]) -> dict[str, Any] | None:
        is_net = bool(m.group(1))
        num_str = m.group(2) if is_net else m.group(3)
        unit_str = "net" if is_net else m.group(4)
        try:
            raw_num = float(num_str)
        except ValueError:
            return None
        if not math.isfinite(raw_num):
            return None
        return {
            "category": "duration",
            "raw": m.group(0).strip(),
            "value": raw_num * _duration_unit_days(unit_str),
            "duration_basis": _duration_unit_basis(unit_str),
        }

    scan(_RE_DURATION_EN, _build_dur_en)

    def _build_dur_zh(m: re.Match[str]) -> dict[str, Any] | None:
        try:
            raw_num = float(m.group(1))
        except ValueError:
            return None
        if not math.isfinite(raw_num):
            return None
        return {
            "category": "duration",
            "raw": m.group(0).strip(),
            "value": raw_num * _duration_unit_days(m.group(2)),
            "duration_basis": _duration_unit_basis(m.group(2)),
        }

    scan(_RE_DURATION_ZH, _build_dur_zh)
    return found


def _compare_commercial_value_lists(
    b_vals: list[dict[str, Any]], a_vals: list[dict[str, Any]], kind: str
) -> dict[str, Any] | None:
    if not b_vals and not a_vals:
        return None
    rem_a = [{**x, "used": False} for x in a_vals]
    diff_b: list[dict[str, Any]] = []
    for b in b_vals:
        matched = False
        for a in rem_a:
            if (
                not a["used"]
                and a["category"] == b["category"]
                and a.get("currency_code", "") == b.get("currency_code", "")
                and a.get("duration_basis", "") == b.get("duration_basis", "")
                and abs(a["value"] - b["value"]) < 1e-9
                and a["raw"].lower() == b["raw"].lower()
            ):
                a["used"] = True
                matched = True
                break
        if not matched:
            diff_b.append(b)
    diff_a = [a for a in rem_a if not a["used"]]

    if not diff_b and not diff_a:
        return None

    if diff_b and diff_a:
        b = diff_b[0]
        a = next((x for x in diff_a if x["category"] == b["category"]), diff_a[0])
        delta_note = f"{b['raw']} -> {a['raw']}"
        comp_status = "NOT_COMPARABLE"
        if b["category"] == a["category"]:
            if b["category"] == "currency" and b.get("currency_code") and a.get("currency_code") and b["currency_code"] != a["currency_code"]:
                comp_status = "CURRENCY_CHANGED"
                delta_note = f"{b['raw']} -> {a['raw']} (currency changed: {b['currency_code']} -> {a['currency_code']})"
            elif (
                b["category"] == "duration"
                and b.get("duration_basis")
                and a.get("duration_basis")
                and b["duration_basis"] != a["duration_basis"]
                and (
                    b["duration_basis"] in ("business_days", "calendar_days", "net_days")
                    or a["duration_basis"] in ("business_days", "calendar_days", "net_days")
                    or abs(a["value"] - b["value"]) < 1e-9
                )
            ):
                day_set = ("business_days", "calendar_days", "days", "net_days")
                is_day_basis = b["duration_basis"] in day_set and a["duration_basis"] in day_set
                comp_status = "DAY_BASIS_CHANGED" if is_day_basis else "DURATION_BASIS_CHANGED"
                lbl = "day basis" if is_day_basis else "duration basis"
                delta_note = f"{b['raw']} -> {a['raw']} ({lbl} changed: {b['duration_basis']} -> {a['duration_basis']})"
            elif b["value"] != 0:
                comp_status = "COMPARABLE"
                pct = _round1_half_away(((a["value"] - b["value"]) / abs(b["value"])) * 100.0)
                sign = "+" if pct >= 0 else ""
                delta_note = f"{b['raw']} -> {a['raw']} ({sign}{pct:.1f}%)"
        return {
            "category": b["category"],
            "comparison_status": comp_status,
            "before_tokens": [x["raw"] for x in diff_b[:4]],
            "after_tokens": [x["raw"] for x in diff_a[:4]],
            "magnitude_note": delta_note,
        }

    items = diff_b if diff_b else diff_a
    direction = "removed" if diff_b else "added"
    return {
        "category": items[0]["category"],
        "comparison_status": "ADDED" if direction == "added" else "REMOVED",
        "before_tokens": [x["raw"] for x in diff_b[:4]],
        "after_tokens": [x["raw"] for x in diff_a[:4]],
        "magnitude_note": f"{direction} {items[0]['category']} ({items[0]['raw']}) [{kind}]",
    }


def _detect_commercial_value_shift(
    before_text: str,
    after_text: str,
    kind: str,
    is_workbook_cell: bool = False,
    local_before: str = "",
    local_after: str = "",
) -> dict[str, Any] | None:
    direct = _compare_commercial_value_lists(
        _extract_commercial_values(before_text),
        _extract_commercial_values(after_text),
        kind,
    )
    if direct is not None:
        return direct

    norm_b = _normalize_unicode_digits(before_text)
    norm_a = _normalize_unicode_digits(after_text)
    if (local_before or local_after) and (re.search(r"[0-9]", norm_b) or re.search(r"[0-9]", norm_a)):
        contextual = _compare_commercial_value_lists(
            _extract_commercial_values(local_before),
            _extract_commercial_values(local_after),
            kind,
        )
        if contextual is not None:
            return contextual

    if is_workbook_cell and _RE_PURE_NUM.match(before_text.strip()) and _RE_PURE_NUM.match(after_text.strip()):
        bv = float(before_text.strip())
        av = float(after_text.strip())
        if math.isfinite(bv) and math.isfinite(av) and abs(av - bv) > 1e-9:
            sign_flipped = (bv > 0 and av < 0) or (bv < 0 and av > 0)
            rel_diff = abs((av - bv) / abs(bv)) if bv != 0 else 1.0
            if sign_flipped or rel_diff >= 0.1:
                note = f"{before_text.strip()} -> {after_text.strip()}"
                if bv != 0:
                    pct = _round1_half_away(((av - bv) / abs(bv)) * 100.0)
                    sign = "+" if pct >= 0 else ""
                    note = f"{before_text.strip()} -> {after_text.strip()} ({sign}{pct:.1f}%)"
                return {
                    "category": "workbook_numeric",
                    "comparison_status": "COMPARABLE" if bv != 0 else "NOT_COMPARABLE",
                    "before_tokens": [before_text.strip()],
                    "after_tokens": [after_text.strip()],
                    "magnitude_note": note,
                }
    return None


def _mask_calendar_may(text: str) -> str:
    if not text or "May" not in text:
        return text
    out = _RE_CALENDAR_MAY_FOLLOW.sub("[MONTH]", text)
    return _RE_CALENDAR_MAY_PREP.sub(r"\g<1>[MONTH]", out)


def _detect_obligation_polarity_flip(
    before_text: str, after_text: str, before_clause: str, after_clause: str
) -> dict[str, str] | None:
    b_clause = _mask_calendar_may(before_clause or before_text or "")
    a_clause = _mask_calendar_may(after_clause or after_text or "")
    if not b_clause and not a_clause:
        return None

    for rule_id, label, pos_re, neg_re in _OBLIGATION_RULES:
        b_pos = len(pos_re.findall(b_clause))
        b_neg = len(neg_re.findall(b_clause))
        a_pos = len(pos_re.findall(a_clause))
        a_neg = len(neg_re.findall(a_clause))

        if a_neg > b_neg and a_pos < b_pos:
            return {"flip_id": rule_id, "flip_label": label, "direction": "positive_to_negative"}
        if a_pos > b_pos and a_neg < b_neg:
            return {"flip_id": rule_id, "flip_label": label, "direction": "negative_to_positive"}

    delta_text = f"{before_text or ''} {after_text or ''}"
    if _RE_NEGATION_WORD_EN.search(delta_text):
        m_term = _RE_HIGH_STAKES_LEGAL_TERM.search(f"{b_clause} {a_clause}")
        if m_term:
            b_cnt = len(_RE_NEGATION_WORD_EN.findall(b_clause))
            a_cnt = len(_RE_NEGATION_WORD_EN.findall(a_clause))
            if b_cnt != a_cnt:
                return {
                    "flip_id": "high_stakes_clause_negation",
                    "flip_label": f"negation toggled on '{m_term.group(0).lower()}' clause",
                    "direction": "positive_to_negative" if a_cnt > b_cnt else "negative_to_positive",
                }

    if _RE_NEGATION_WORD_ZH.search(delta_text):
        m_zh = _RE_HIGH_STAKES_LEGAL_TERM_ZH.search(f"{b_clause} {a_clause}")
        if m_zh:
            b_zh = len(_RE_NEGATION_WORD_ZH.findall(b_clause))
            a_zh = len(_RE_NEGATION_WORD_ZH.findall(a_clause))
            if b_zh != a_zh:
                return {
                    "flip_id": "zh_high_stakes_clause_negation",
                    "flip_label": f"negation toggled on '{m_zh.group(0)}' clause",
                    "direction": "positive_to_negative" if a_zh > b_zh else "negative_to_positive",
                }
    return None


def _parse_zip64_extra(extra: bytes, need_uncomp: bool, need_comp: bool, need_off: bool) -> dict[str, int] | None:
    p = 0
    n = len(extra)
    while p + 4 <= n:
        hid, sz = struct.unpack_from("<HH", extra, p)
        if p + 4 + sz > n:
            return None
        if hid == 0x0001:
            cur = p + 4
            end = cur + sz
            out: dict[str, int] = {}
            if need_uncomp:
                if cur + 8 > end:
                    return None
                out["uncomp_size"] = struct.unpack_from("<Q", extra, cur)[0]
                cur += 8
            if need_comp:
                if cur + 8 > end:
                    return None
                out["comp_size"] = struct.unpack_from("<Q", extra, cur)[0]
                cur += 8
            if need_off:
                if cur + 8 > end:
                    return None
                out["local_offset"] = struct.unpack_from("<Q", extra, cur)[0]
                cur += 8
            return out
        p += 4 + sz
    return None


def _verify_zip_lfh_consistency(data: bytes) -> bool:
    """Verify EOCD/ZIP64 bounds, archive comment safety, and CD/LFH filename/flags/method consistency on ALL entries."""
    n = len(data)
    if n < 22:
        return False
    eocd_offset = -1
    min_pos = max(0, n - 65557)
    for i in range(n - 22, min_pos - 1, -1):
        if data[i : i + 4] == b"PK\x05\x06":
            comment_len = struct.unpack_from("<H", data, i + 20)[0]
            if i + 22 + comment_len == n:
                eocd_offset = i
                break
    if eocd_offset == -1:
        return False
    # Fail closed on fake/smuggled EOCD signatures inside ZIP trailing comment (parser differential / polyglot defense)
    if b"PK\x05\x06" in data[eocd_offset + 22 :]:
        return False
    total_entries = struct.unpack_from("<H", data, eocd_offset + 10)[0]
    cd_size = struct.unpack_from("<I", data, eocd_offset + 12)[0]
    cd_offset = struct.unpack_from("<I", data, eocd_offset + 16)[0]
    if cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF or total_entries == 0xFFFF:
        if eocd_offset < 20 or data[eocd_offset - 20 : eocd_offset - 16] != b"PK\x06\x07":
            return False
        zip64_eocd_off = struct.unpack_from("<Q", data, eocd_offset - 12)[0]
        if zip64_eocd_off + 56 > eocd_offset or data[zip64_eocd_off : zip64_eocd_off + 4] != b"PK\x06\x06":
            return False
        total_entries = struct.unpack_from("<Q", data, zip64_eocd_off + 32)[0]
        cd_size = struct.unpack_from("<Q", data, zip64_eocd_off + 40)[0]
        cd_offset = struct.unpack_from("<Q", data, zip64_eocd_off + 48)[0]
    if total_entries > _MAX_ZIP_ENTRIES:
        return False
    if cd_offset > eocd_offset or cd_offset + cd_size > eocd_offset:
        return False
    ptr = cd_offset
    cd_end = cd_offset + cd_size
    seen = 0
    while seen < total_entries and ptr + 46 <= cd_end:
        if data[ptr : ptr + 4] != b"PK\x01\x02":
            return False
        flags, method = struct.unpack_from("<HH", data, ptr + 8)
        if (flags & 0x1) != 0 or method not in (0, 8):
            return False
        comp_size, uncomp_size = struct.unpack_from("<II", data, ptr + 20)
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", data, ptr + 28)
        local_offset = struct.unpack_from("<I", data, ptr + 42)[0]
        rec_end = ptr + 46 + name_len + extra_len + comment_len
        if rec_end > cd_end:
            return False
        cd_name = data[ptr + 46 : ptr + 46 + name_len]
        extra = data[ptr + 46 + name_len : ptr + 46 + name_len + extra_len]
        need_uncomp = uncomp_size == 0xFFFFFFFF
        need_comp = comp_size == 0xFFFFFFFF
        need_off = local_offset == 0xFFFFFFFF
        if need_uncomp or need_comp or need_off:
            z64 = _parse_zip64_extra(extra, need_uncomp, need_comp, need_off)
            if z64 is None:
                return False
            if need_uncomp:
                uncomp_size = z64["uncomp_size"]
            if need_comp:
                comp_size = z64["comp_size"]
            if need_off:
                local_offset = z64["local_offset"]
        if local_offset + 30 > cd_offset or data[local_offset : local_offset + 4] != b"PK\x03\x04":
            return False
        lfh_flags, lfh_method = struct.unpack_from("<HH", data, local_offset + 6)
        if (lfh_flags & 0x1) != 0 or lfh_method != method:
            return False
        lfh_name_len, lfh_extra_len = struct.unpack_from("<HH", data, local_offset + 26)
        if lfh_name_len != name_len or local_offset + 30 + lfh_name_len + lfh_extra_len > cd_offset:
            return False
        if data[local_offset + 30 : local_offset + 30 + lfh_name_len] != cd_name:
            return False
        ptr = rec_end
        seen += 1
    return seen == total_entries


def _parse_zip_fail_closed(data: bytes) -> dict[str, Any]:
    if not _verify_zip_lfh_consistency(data):
        return {"valid": False}
    xml_texts: dict[str, str] = {}
    entries: list[str] = []
    seen_lower: set[str] = set()
    total_uncomp = 0
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except Exception:
        return {"valid": False}

    with zf:
        infos = zf.infolist()
        if len(infos) > _MAX_ZIP_ENTRIES:
            return {"valid": False}
        for info in infos:
            raw_name = info.filename
            if _is_zip_slip(raw_name):
                return {"valid": False}
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                return {"valid": False}
            norm = _norm_zip_path(raw_name)
            low = norm.lower()
            if low in seen_lower:
                return {"valid": False}
            seen_lower.add(low)
            if info.flag_bits & 0x1:
                return {"valid": False}
            entries.append(norm)
            if info.is_dir() or norm.endswith("/"):
                continue
            if not (_TEXT_PART_EXT_RE.search(norm) or low == "[content_types].xml"):
                continue
            remaining = _MAX_TOTAL_UNCOMPRESSED - total_uncomp
            budget = min(_MAX_ENTRY_UNCOMPRESSED, remaining)
            if budget <= 0 or info.file_size > budget:
                return {"valid": False}
            try:
                with zf.open(info, "r") as fh:
                    chunk = fh.read(budget + 1)
            except Exception:
                return {"valid": False}
            if len(chunk) > budget:
                return {"valid": False}
            total_uncomp += len(chunk)
            xml_texts[norm] = _decode_xml_bytes(chunk)

    return {"valid": True, "entries": entries, "xml_texts": xml_texts}


def _detect_ooxml_format(xml_texts: dict[str, str], entries: list[str]) -> str:
    lower_names = {e.lower() for e in entries}
    if "word/document.xml" in lower_names:
        return "docx"
    if "xl/workbook.xml" in lower_names:
        return "xlsx"
    if "ppt/presentation.xml" in lower_names:
        return "pptx"
    ct_xml = ""
    for k, v in xml_texts.items():
        if k.lower() == "[content_types].xml":
            ct_xml = v
            break
    if ct_xml:
        low = ct_xml.lower()
        if "wordprocessingml.document" in low:
            return "docx"
        if "spreadsheetml.sheet" in low:
            return "xlsx"
        if "presentationml.presentation" in low:
            return "pptx"
    for n in lower_names:
        if n.startswith("word/"):
            return "docx"
        if n.startswith("xl/"):
            return "xlsx"
        if n.startswith("ppt/"):
            return "pptx"
    return "unknown"


def _get_xml_part_ci(xml_texts: dict[str, str], target_path: str) -> str | None:
    want = _norm_zip_path(target_path).lower()
    for k, v in xml_texts.items():
        if k.lower() == want:
            return v
    return None


def _list_xml_parts_matching(xml_texts: dict[str, str], pred: Callable[[str], bool]) -> list[tuple[str, str]]:
    matches = [(k, v) for k, v in xml_texts.items() if pred(k.lower())]
    matches.sort(key=lambda pair: pair[0])
    return matches


def _join_clause(raw_left: str, s_left: str, raw_mid: str, s_mid: str, raw_right: str, s_right: str) -> str:
    out = s_left
    if s_mid:
        need_left = bool(out and ((raw_left and raw_left[-1].isspace()) or (raw_mid and raw_mid[0].isspace())))
        out = (f"{out} {s_mid}" if need_left else f"{out}{s_mid}") if out else s_mid
    if s_right:
        if s_mid:
            need_right = bool(out and ((raw_mid and raw_mid[-1].isspace()) or (raw_right and raw_right[0].isspace())))
        else:
            need_right = bool(out and ((raw_left and raw_left[-1].isspace()) or (raw_right and raw_right[0].isspace())))
        out = (f"{out} {s_right}" if need_right else f"{out}{s_right}") if out else s_right
    return out


def _resolve_internal_path(base_part: str, target: str) -> str | None:
    resolved, is_slip = _resolve_internal_rel(base_part, target)
    return None if (is_slip or not resolved) else resolved


def _check_xml_budget(xml: str | None, state: dict[str, Any]) -> bool:
    if not xml:
        return True
    if len(xml.encode("utf-8")) > _MAX_XML_SCAN_BYTES:
        state["xml_cap_exceeded"] = True
        return False
    return True


def _parse_rels_map(rels_xml: str | None, state: dict[str, Any] | None = None) -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    if not rels_xml:
        return out
    if state is not None and not _check_xml_budget(rels_xml, state):
        return out
    clean, _ = _strip_xml_comments_and_unwrap_cdata(rels_xml)

    def on_open(local: str, attrs: dict[str, str], _self_closing: bool) -> None:
        if local.lower() == "relationship":
            rid = _get_attr(attrs, "Id", "id")
            target = _get_attr(attrs, "Target", "target")
            rtype = _get_attr(attrs, "Type", "type")
            mode = _get_attr(attrs, "TargetMode", "targetMode")
            if rid and target and mode.lower() != "external":
                out[rid] = (target, rtype)

    scan_xml_linear(clean, on_open=on_open)
    return out


_REDLINE_ZERO_WIDTH_ALL = frozenset({
    0x00AD, 0x034F, 0x180E, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF,
})
_REDLINE_BIDI_CONTROLS = frozenset({
    0x061C, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069,
})
_MAX_RAW_COMMENT_QUOTE_CP = 4096
_MAX_STORED_COMMENT_INV_CP = 16


def _is_redline_stealth_cp(cp: int) -> bool:
    return (
        (0xE0000 <= cp <= 0xE007F)
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xE0100 <= cp <= 0xE01EF)
        or cp in _REDLINE_ZERO_WIDTH_ALL
        or cp in _REDLINE_BIDI_CONTROLS
        or (0x80 <= cp <= 0x9F)
        or (cp < 0x20 and cp not in (0x09, 0x0A, 0x0D))
        or cp == 0x7F
    )


def _is_redline_ws_cp(cp: int) -> bool:
    return (
        cp in (0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x00A0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000)
        or (0x2000 <= cp <= 0x200A)
    )


def _strip_stealth_with_offsets(raw: str) -> tuple[str, list[int]]:
    chars: list[str] = []
    raw_idx: list[int] = []
    for idx, ch in enumerate(raw):
        if not _is_redline_stealth_cp(ord(ch)):
            chars.append(ch)
            raw_idx.append(idx)
    return "".join(chars), raw_idx


def _mask_cross_segment_secrets(norm_segs: list[dict[str, Any]], anchor_base: str, state: dict[str, Any]) -> bool:
    if len(norm_segs) < 2:
        return False
    stripped: list[tuple[str, list[int]] | None] = [
        None if (s.get("non_text") or not s.get("text")) else _strip_stealth_with_offsets(s["text"])
        for s in norm_segs
    ]
    views: list[list[int]] = []
    seen_sig: set[tuple[int, ...]] = set()

    def add_view(indices: list[int]) -> None:
        if len(indices) < 2:
            return
        sig = tuple(indices)
        if sig in seen_sig:
            return
        seen_sig.add(sig)
        views.append(indices)

    add_view([
        i
        for i, s in enumerate(norm_segs)
        if not s.get("non_text")
        and stripped[i]
        and stripped[i][0]
        and (s["in_accept"] if "in_accept" in s else (s["type"] == "plain" or (not s.get("nested") and s["type"] in ("ins", "moveTo"))))
    ])
    add_view([
        i
        for i, s in enumerate(norm_segs)
        if not s.get("non_text")
        and stripped[i]
        and stripped[i][0]
        and (s["in_reject"] if "in_reject" in s else (s["type"] == "plain" or (not s.get("nested") and s["type"] in ("del", "moveFrom"))))
    ])
    add_view([i for i, s in enumerate(norm_segs) if not s.get("non_text") and stripped[i] and stripped[i][0] and s["type"] == "plain"])
    add_view([i for i, s in enumerate(norm_segs) if not s.get("non_text") and stripped[i] and stripped[i][0]])

    seg_masks: dict[int, list[tuple[int, int]]] = {}
    hit_kinds: set[str] = set()
    max_sev: str | None = None
    sev_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}

    def bump_sev(sev: str) -> None:
        nonlocal max_sev
        if max_sev is None or sev_rank.get(sev, 0) > sev_rank.get(max_sev, 0):
            max_sev = sev

    for idxs in views:
        pieces: list[str] = []
        bounds: list[tuple[int, int, int]] = []
        off = 0
        for seg_idx in idxs:
            st_pair = stripped[seg_idx]
            assert st_pair is not None
            c = st_pair[0]
            pieces.append(c)
            bounds.append((seg_idx, off, off + len(c)))
            off += len(c)
        view_text = "".join(pieces)
        if not view_text:
            continue
        pii_spans = collect_pii_spans_for_prepare(view_text)
        orphan_spans = collect_orphan_cred_spans_for_prepare(view_text)
        inj_spans = collect_injection_spans_for_prepare(view_text)
        if not pii_spans and not orphan_spans and not inj_spans:
            continue
        all_spans: list[tuple[int, int, str, str]] = []
        for sp in pii_spans:
            all_spans.append((sp["start"], sp["end"], f"pii:{sp['rule_id']}", "critical" if sp["severity"] == "high" else "high"))
        for sp in orphan_spans:
            all_spans.append((sp["start"], sp["end"], f"pii:{sp['rule_id']}", "critical"))
        for sp in inj_spans:
            all_spans.append((sp["start"], sp["end"], f"injection:{sp['rule_id']}", "critical"))
        for sp_start, sp_end, sp_kind, sp_sev in all_spans:
            lo = 0
            hi = len(bounds)
            while lo < hi:
                mid = (lo + hi) >> 1
                if bounds[mid][2] <= sp_start:
                    lo = mid + 1
                else:
                    hi = mid
            touched: list[tuple[int, int, int]] = []
            for bi in range(lo, len(bounds)):
                b = bounds[bi]
                if b[1] >= sp_end:
                    break
                touched.append(b)
            if len(touched) < 2:
                continue
            hit_kinds.add(sp_kind)
            bump_sev(sp_sev)
            for seg_idx, b_start, b_end in touched:
                ls = max(sp_start, b_start) - b_start
                le = min(sp_end, b_end) - b_start
                if le <= ls:
                    continue
                st_pair = stripped[seg_idx]
                assert st_pair is not None
                raw_idx = st_pair[1]
                rs = raw_idx[ls]
                re_end = raw_idx[le - 1] + 1
                seg_masks.setdefault(seg_idx, []).append((rs, re_end))

    if not seg_masks:
        return False
    for seg_idx, raw_ranges in seg_masks.items():
        raw_ranges.sort()
        merged: list[list[int]] = []
        for a, b in raw_ranges:
            if merged and a <= merged[-1][1]:
                if b > merged[-1][1]:
                    merged[-1][1] = b
            else:
                merged.append([a, b])
        raw = norm_segs[seg_idx]["text"]
        out_parts: list[str] = []
        cur = 0
        for a, b in merged:
            sl = raw[a:b]
            uni_counts, _ = _scan_unicode(sl)
            if uni_counts.get("unicode_tag", 0) > 0 or uni_counts.get("bidi_control", 0) > 0:
                hit_kinds.add("invisible_unicode_stealth")
                bump_sev("critical")
            elif uni_counts.get("zero_width", 0) >= 3:
                hit_kinds.add("invisible_zero_width_cluster")
                bump_sev("high")
            if a > cur:
                out_parts.append(raw[cur:a])
            state["seam_mask_seq"] += 1
            out_parts.append(f"[REDACTED:SOPHON-REDLINE-006#{state['seam_mask_seq']}]")
            cur = b
        if cur < len(raw):
            out_parts.append(raw[cur:])
        norm_segs[seg_idx]["text"] = "".join(out_parts)
    state["seam_security_hits"].append(
        {"anchor": anchor_base, "severity": max_sev or "critical", "kinds": sorted(hit_kinds)}
    )
    return True


def _finalize_comment_quotes(state: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for cid, st in state["comment_quote_state"].items():
        q = "".join(st["parts"])
        if st["hit_cap"] and q and not q.endswith(" "):
            last_sp = q.rfind(" ")
            trimmed = q[:last_sp] if last_sp >= 0 else ""
            q = trimmed or st["inv_prefix"]
        out[cid] = q
    return out


def _collapse_ws_preserve_ends(raw: str) -> str:
    if not raw:
        return ""
    return _RE_WS_RUN.sub(" ", raw)


def _parse_docx_part(part_path: str, raw_xml: str, state: dict[str, Any]) -> None:
    if not _check_xml_budget(raw_xml, state):
        return
    clean, _ = _strip_xml_comments_and_unwrap_cdata(raw_xml)

    para_stack: list[dict[str, Any]] = []
    change_stack: list[dict[str, Any]] = []
    active_comment_set: dict[str, None] = {}
    active_comment_snap: tuple[list[str], str] | None = None
    comment_snap_ver = 0
    total_segment_comment_refs = 0

    def get_active_comment_snap() -> tuple[list[str], str] | None:
        nonlocal active_comment_snap, comment_snap_ver
        if not active_comment_set:
            return None
        if active_comment_snap is None:
            comment_snap_ver += 1
            active_comment_snap = (list(active_comment_set.keys()), str(comment_snap_ver))
        return active_comment_snap

    in_text = False
    in_del_text = False
    in_del_instr_text = False
    in_instr_text = False
    p_counter = 0

    def append_comment_quote(chunk: str, cids: list[str] | None = None) -> None:
        if cids is None:
            snap = get_active_comment_snap()
            ids = snap[0] if snap is not None else None
        else:
            ids = cids
        if not chunk or not ids:
            return
        q_state = state["comment_quote_state"]
        for cid in ids:
            st = q_state.get(cid)
            if st is None:
                st = {"parts": [], "visible_cps": 0, "inv_cps": 0, "inv_prefix": "", "last_was_ws": True, "hit_cap": False}
                q_state[cid] = st
            if st["hit_cap"]:
                continue
            for ch in chunk:
                cp = ord(ch)
                if _is_redline_stealth_cp(cp):
                    if st["inv_cps"] < _MAX_STORED_COMMENT_INV_CP:
                        st["parts"].append(ch)
                        st["inv_prefix"] += ch
                        st["inv_cps"] += 1
                    continue
                if _is_redline_ws_cp(cp):
                    if not st["last_was_ws"] and st["visible_cps"] > 0:
                        if st["visible_cps"] >= _MAX_RAW_COMMENT_QUOTE_CP:
                            st["hit_cap"] = True
                            break
                        st["parts"].append(" ")
                        st["visible_cps"] += 1
                        st["last_was_ws"] = True
                    continue
                if st["visible_cps"] >= _MAX_RAW_COMMENT_QUOTE_CP:
                    st["hit_cap"] = True
                    break
                st["parts"].append(ch)
                st["visible_cps"] += 1
                st["last_was_ws"] = False

    def has_ancestor_kind(kinds: tuple[str, ...]) -> bool:
        return any(c["kind"] in kinds for c in change_stack)

    def emit_change_text_to_para(
        chg: dict[str, Any], chunk_text: str, snap: tuple[list[str], str] | None = None, use_default_snap: bool = True
    ) -> None:
        nonlocal total_segment_comment_refs
        if not chunk_text or state.get("event_cap_exceeded"):
            return
        c_snap = get_active_comment_snap() if use_default_snap else snap
        if para_stack:
            p = para_stack[-1]
            prev = p["segments"][-1] if p["segments"] else None
            if prev is None or prev["type"] != chg["kind"]:
                p["non_coalesced_changes"] += 1
                if len(state["raw_redlines"]) + (p["non_coalesced_changes"] // 2) > 4000:
                    state["event_cap_exceeded"] = True
                    return
            if c_snap is not None:
                total_segment_comment_refs += len(c_snap[0])
                if total_segment_comment_refs > 200000:
                    state["event_cap_exceeded"] = True
                    return
            p["segments"].append(
                {
                    "type": chg["kind"],
                    "id": chg["id"],
                    "author": chg["author"],
                    "date": chg["date"],
                    "text": chunk_text,
                    "nested": chg["nested"],
                    "in_accept": chg.get("in_accept", True),
                    "in_reject": chg.get("in_reject", True),
                    "comment_ids": c_snap[0] if c_snap is not None else None,
                    "comment_key": c_snap[1] if c_snap is not None else "",
                }
            )

    def append_text(chunk: str, is_del_tag: bool) -> None:
        nonlocal total_segment_comment_refs
        if not chunk or state.get("event_cap_exceeded"):
            return
        if not para_stack:
            append_comment_quote(chunk, None)
        if change_stack:
            change_stack[-1]["text_parts"].append(chunk)
            if para_stack:
                p = para_stack[-1]
                if not has_ancestor_kind(("del", "moveFrom")):
                    p["accept_parts"].append(chunk)
                if not has_ancestor_kind(("ins", "moveTo")):
                    p["reject_parts"].append(chunk)
            return
        if is_del_tag:
            return
        if para_stack:
            p = para_stack[-1]
            c_snap = get_active_comment_snap()
            if c_snap is not None:
                total_segment_comment_refs += len(c_snap[0])
                if total_segment_comment_refs > 200000:
                    state["event_cap_exceeded"] = True
                    return
            p["segments"].append(
                {
                    "type": "plain",
                    "text": chunk,
                    "in_accept": True,
                    "in_reject": True,
                    "comment_ids": c_snap[0] if c_snap is not None else None,
                    "comment_key": c_snap[1] if c_snap is not None else "",
                }
            )
            p["accept_parts"].append(chunk)
            p["reject_parts"].append(chunk)

    def finalize_paragraph(p: dict[str, Any]) -> tuple[str, str] | None:
        if state.get("event_cap_exceeded"):
            return None
        if p.get("leading_comment_ids"):
            append_comment_quote(" ", p["leading_comment_ids"])
        segs = p["segments"]
        has_changes = any(s["type"] != "plain" for s in segs)
        anchor_base = f"{part_path}#para:{p['index']}"

        norm_segs: list[dict[str, Any]] = []
        for s in segs:
            prev = norm_segs[-1] if norm_segs else None
            same_comment = prev is not None and (prev.get("comment_key") or "") == (s.get("comment_key") or "")
            if s["type"] == "plain" and prev is not None and prev["type"] == "plain" and same_comment:
                prev["text"] += s["text"]
            elif (
                s["type"] in ("ins", "del", "moveTo", "moveFrom")
                and prev is not None
                and prev["type"] == s["type"]
                and same_comment
                and bool(prev.get("nested")) == bool(s.get("nested"))
                and bool(prev.get("in_accept", True)) == bool(s.get("in_accept", True))
                and bool(prev.get("in_reject", True)) == bool(s.get("in_reject", True))
                and not s.get("non_text")
                and not prev.get("non_text")
            ):
                prev["text"] += s["text"]
                if not prev.get("secondary_author") and s.get("author") and prev.get("author") and s["author"] != prev["author"]:
                    prev["secondary_author"] = s["author"]
                elif not prev.get("author") and s.get("author"):
                    prev["author"] = s["author"]
            else:
                norm_segs.append(dict(s))

        if has_changes:
            est_events = 0
            ei = 0
            n_ns = len(norm_segs)
            while ei < n_ns:
                ec = norm_segs[ei]
                if ec["type"] == "plain":
                    ei += 1
                    continue
                eni = ei + 1
                while eni < n_ns and norm_segs[eni]["type"] == "plain" and norm_segs[eni]["text"].strip() == "":
                    eni += 1
                en = norm_segs[eni] if eni < n_ns else None
                if (
                    en is not None
                    and not ec.get("nested")
                    and not en.get("nested")
                    and not ec.get("non_text")
                    and not en.get("non_text")
                    and ((ec["type"] == "del" and en["type"] == "ins") or (ec["type"] == "ins" and en["type"] == "del"))
                ):
                    if ec.get("text", "").strip() or en.get("text", "").strip():
                        est_events += 1
                    ei = eni + 1
                else:
                    if len(ec.get("text", "")) > 0 or ec.get("non_text"):
                        est_events += 1
                    ei += 1
                if len(state["raw_redlines"]) + est_events > 4000:
                    state["event_cap_exceeded"] = True
                    return None

        has_comment_split = len(norm_segs) >= 2 and any(s.get("comment_ids") for s in norm_segs)
        had_cross_mask = _mask_cross_segment_secrets(norm_segs, anchor_base, state) if (has_changes or has_comment_split) else False

        for seg in norm_segs:
            if seg.get("comment_ids") and seg.get("text"):
                append_comment_quote(seg["text"], seg["comment_ids"])
        if not has_changes:
            return None

        _MAX_RAW_CONTEXT_CP = 2048

        def _build_ctx_index(include_ins: bool) -> tuple[str, list[int], list[bool], list[int], list[int]]:
            parts: list[str] = []
            seg_start = [0] * (len(norm_segs) + 1)
            cur_len = 0
            last_space = False
            prev_included = False
            for k, s in enumerate(norm_segs):
                seg_start[k] = cur_len
                if (s["type"] == "plain" or (include_ins and s["type"] == "ins" and not s.get("nested"))) and s.get("text"):
                    t = _collapse_ws_preserve_ends(s["text"])
                    if t:
                        if prev_included and last_space and t[0] == " ":
                            t = t[1:]
                        if t:
                            parts.append(t)
                            cur_len += len(t)
                            last_space = t[-1] == " "
                        prev_included = True
                else:
                    prev_included = False
            seg_start[len(norm_segs)] = cur_len
            joined = "".join(parts)
            n_j = len(joined)
            is_ws = [ch.isspace() for ch in joined]
            prev_ws = [-1] * (n_j + 1)
            next_ws = [-1] * (n_j + 1)
            last_w = -1
            for k in range(n_j):
                prev_ws[k] = last_w
                if is_ws[k]:
                    last_w = k
            prev_ws[n_j] = last_w
            nxt_w = -1
            for k in range(n_j - 1, -1, -1):
                if is_ws[k]:
                    nxt_w = k
                next_ws[k] = nxt_w
            return (joined, seg_start, is_ws, prev_ws, next_ws)

        plain_ctx_idx = _build_ctx_index(False)
        nested_ctx_idx: list[Any] = [None]

        def _get_ctx_idx(for_nested: bool) -> tuple[str, list[int], list[bool], list[int], list[int]]:
            if not for_nested:
                return plain_ctx_idx
            if nested_ctx_idx[0] is None:
                nested_ctx_idx[0] = _build_ctx_index(True)
            return nested_ctx_idx[0]

        def prefix_at(idx: int, for_nested: bool) -> str:
            joined, seg_start, is_ws, prev_ws, next_ws = _get_ctx_idx(for_nested)
            hi = seg_start[idx]
            if hi <= 0:
                return ""
            lo = max(0, hi - _MAX_RAW_CONTEXT_CP)
            hit_cap = lo > 0
            if hi - lo <= _MAX_CONTEXT_CP:
                return joined[lo:hi]
            target = hi - _MAX_CONTEXT_CP
            ws = prev_ws[target]
            if ws >= lo:
                return joined[ws + 1 : hi]
            if not hit_cap:
                return joined[:hi]
            w1 = next_ws[lo]
            if w1 == -1 or w1 >= hi:
                return ""
            drop = w1
            while drop < hi and is_ws[drop]:
                drop += 1
            return joined[drop:hi]

        def suffix_at(idx: int, for_nested: bool) -> str:
            joined, seg_start, _is_ws, prev_ws, next_ws = _get_ctx_idx(for_nested)
            lo = seg_start[idx + 1]
            n_j = len(joined)
            if lo >= n_j:
                return ""
            hi = min(n_j, lo + _MAX_RAW_CONTEXT_CP)
            hit_cap = hi < n_j
            if hi - lo <= _MAX_CONTEXT_CP:
                return joined[lo:hi]
            target = lo + _MAX_CONTEXT_CP
            ws = next_ws[target]
            if ws != -1 and ws < hi:
                return joined[lo:ws]
            if not hit_cap:
                return joined[lo:hi]
            w_last = prev_ws[hi]
            if w_last < lo:
                return ""
            return joined[lo : w_last + 1]

        idx = 0
        while idx < len(norm_segs):
            if len(state["raw_redlines"]) > 4000:
                state["event_cap_exceeded"] = True
                break
            cur = norm_segs[idx]
            if cur["type"] == "plain":
                idx += 1
                continue

            next_idx = idx + 1
            while next_idx < len(norm_segs) and norm_segs[next_idx]["type"] == "plain" and norm_segs[next_idx]["text"].strip() == "":
                next_idx += 1
            nxt = norm_segs[next_idx] if next_idx < len(norm_segs) else None
            can_pair = (
                nxt is not None
                and not cur.get("nested")
                and not nxt.get("nested")
                and not cur.get("non_text")
                and not nxt.get("non_text")
                and ((cur["type"] == "del" and nxt["type"] == "ins") or (cur["type"] == "ins" and nxt["type"] == "del"))
            )

            if can_pair and nxt is not None:
                del_seg = cur if cur["type"] == "del" else nxt
                ins_seg = nxt if cur["type"] == "del" else cur
                ctx_before = prefix_at(idx, False)
                ctx_after = suffix_at(next_idx, False)
                before_text = del_seg.get("text", "")
                after_text = ins_seg.get("text", "")
                if before_text.strip() or after_text.strip():
                    del_auth = del_seg.get("author", "")
                    ins_auth = ins_seg.get("author", "")
                    sec_auth = (
                        del_auth
                        if (del_auth and ins_auth and del_auth != ins_auth)
                        else (del_seg.get("secondary_author") or ins_seg.get("secondary_author") or "")
                    )
                    state["raw_redlines"].append(
                        {
                            "kind": "substitution",
                            "anchor": anchor_base,
                            "part": part_path,
                            "change_id": del_seg.get("id") or ins_seg.get("id") or "",
                            "author": ins_auth or del_auth or "",
                            "secondary_author": sec_auth,
                            "date": ins_seg.get("date") or del_seg.get("date") or "",
                            "before_text": before_text,
                            "after_text": after_text,
                            "context_before": ctx_before,
                            "context_after": ctx_after,
                            "nested": False,
                        }
                    )
                idx = next_idx + 1
                continue

            is_nested = bool(cur.get("nested"))
            ctx_before = prefix_at(idx, is_nested)
            ctx_after = suffix_at(idx, is_nested)
            text_val = cur.get("text", "")
            if len(text_val) > 0 or cur.get("non_text"):
                is_del = cur["type"] in ("del", "moveFrom")
                display_val = text_val if text_val.strip() else ("[non-text element]" if cur.get("non_text") else "[whitespace]")
                if cur.get("non_text"):
                    kind = "non_text_deletion" if is_del else "non_text_insertion"
                else:
                    kind_map = {"ins": "insertion", "del": "deletion", "moveFrom": "move_from", "moveTo": "move_to"}
                    kind = kind_map.get(cur["type"], cur["type"])
                state["raw_redlines"].append(
                    {
                        "kind": kind,
                        "anchor": anchor_base,
                        "part": part_path,
                        "change_id": cur.get("id") or "",
                        "author": cur.get("author") or "",
                        "secondary_author": cur.get("secondary_author") or "",
                        "date": cur.get("date") or "",
                        "before_text": display_val if is_del else "",
                        "after_text": "" if is_del else display_val,
                        "context_before": ctx_before,
                        "context_after": ctx_after,
                        "nested": is_nested,
                    }
                )
            idx += 1

        acc_text = "".join(p["accept_parts"]).strip()
        rej_text = "".join(p["reject_parts"]).strip()
        if had_cross_mask:
            masked_acc = "".join(
                s["text"]
                for s in norm_segs
                if not s.get("non_text")
                and s.get("text")
                and (
                    s["in_accept"]
                    if "in_accept" in s
                    else (s["type"] == "plain" or (not s.get("nested") and s["type"] in ("ins", "moveTo")))
                )
            )
            masked_rej = "".join(
                s["text"]
                for s in norm_segs
                if not s.get("non_text")
                and s.get("text")
                and (
                    s["in_reject"]
                    if "in_reject" in s
                    else (s["type"] == "plain" or (not s.get("nested") and s["type"] in ("del", "moveFrom")))
                )
            )
            extra_acc = (" " + " ".join(p["textbox_accept_parts"])) if p.get("textbox_accept_parts") else ""
            extra_rej = (" " + " ".join(p["textbox_reject_parts"])) if p.get("textbox_reject_parts") else ""
            acc_text = (masked_acc + extra_acc).strip()
            rej_text = (masked_rej + extra_rej).strip()
        if (acc_text or rej_text) and acc_text != rej_text and len(state["raw_previews"]) < _MAX_PREVIEW_PARAS:
            state["raw_previews"].append(
                {"anchor": anchor_base, "accept_all": acc_text, "reject_all": rej_text}
            )
        return (acc_text, rej_text)

    def on_open(local: str, attrs: dict[str, str], self_closing: bool) -> None:
        nonlocal p_counter, in_text, in_del_text, in_del_instr_text, in_instr_text, active_comment_snap
        if state.get("event_cap_exceeded"):
            return
        tag = local.lower()
        if tag == "p":
            lead_snap = get_active_comment_snap()
            para_stack.append({
                "index": p_counter,
                "segments": [],
                "non_coalesced_changes": 0,
                "accept_parts": [],
                "reject_parts": [],
                "textbox_accept_parts": [],
                "textbox_reject_parts": [],
                "leading_comment_ids": lead_snap[0] if lead_snap is not None else [],
            })
            p_counter += 1
            return
        if tag == "commentrangestart":
            if change_stack:
                parent = change_stack[-1]
                flushed = "".join(parent["text_parts"])
                parent["text_parts"] = []
                if flushed:
                    emit_change_text_to_para(parent, flushed, get_active_comment_snap(), False)
            cid = _get_attr(attrs, "w:id", "id")
            if cid and cid not in active_comment_set:
                active_comment_set[cid] = None
                active_comment_snap = None
                if len(active_comment_set) > 64:
                    state["event_cap_exceeded"] = True
                    return
            return
        if tag == "commentrangeend":
            if change_stack:
                parent = change_stack[-1]
                flushed = "".join(parent["text_parts"])
                parent["text_parts"] = []
                if flushed:
                    emit_change_text_to_para(parent, flushed, get_active_comment_snap(), False)
            cid = _get_attr(attrs, "w:id", "id")
            if cid and cid in active_comment_set:
                del active_comment_set[cid]
                active_comment_snap = None
            return
        if tag in ("ins", "del", "movefrom", "moveto"):
            norm_kind = "moveFrom" if tag == "movefrom" else "moveTo" if tag == "moveto" else tag
            if self_closing:
                p_idx = para_stack[-1]["index"] if para_stack else p_counter
                is_del = norm_kind in ("del", "moveFrom")
                state["raw_redlines"].append(
                    {
                        "kind": "structural_deletion" if is_del else "structural_insertion",
                        "anchor": f"{part_path}#para:{p_idx}",
                        "part": part_path,
                        "change_id": _get_attr(attrs, "w:id", "id"),
                        "author": _get_attr(attrs, "w:author", "author"),
                        "secondary_author": "",
                        "date": _get_attr(attrs, "w:date", "date"),
                        "before_text": "[structural break/row deleted]" if is_del else "",
                        "after_text": "" if is_del else "[structural break/row inserted]",
                        "context_before": "",
                        "context_after": "",
                        "nested": len(change_stack) > 0,
                    }
                )
                if len(state["raw_redlines"]) > 4000:
                    state["event_cap_exceeded"] = True
                return
            if change_stack:
                parent = change_stack[-1]
                flushed = "".join(parent["text_parts"])
                parent["text_parts"] = []
                if flushed:
                    emit_change_text_to_para(parent, flushed)
            next_in_accept = not has_ancestor_kind(("del", "moveFrom")) and norm_kind not in ("del", "moveFrom")
            next_in_reject = not has_ancestor_kind(("ins", "moveTo")) and norm_kind not in ("ins", "moveTo")
            change_stack.append(
                {
                    "kind": norm_kind,
                    "id": _get_attr(attrs, "w:id", "id"),
                    "author": _get_attr(attrs, "w:author", "author"),
                    "date": _get_attr(attrs, "w:date", "date"),
                    "text_parts": [],
                    "nested": len(change_stack) > 0,
                    "in_accept": next_in_accept,
                    "in_reject": next_in_reject,
                    "has_non_text_child": False,
                }
            )
            return
        if tag in ("cellins", "celldel", "cellmerge"):
            p_idx = para_stack[-1]["index"] if para_stack else p_counter
            is_del = tag == "celldel"
            kind = "table_cell_insertion" if tag == "cellins" else ("table_cell_deletion" if tag == "celldel" else "table_cell_merge")
            state["raw_redlines"].append(
                {
                    "kind": kind,
                    "anchor": f"{part_path}#para:{p_idx}",
                    "part": part_path,
                    "change_id": _get_attr(attrs, "w:id", "id"),
                    "author": _get_attr(attrs, "w:author", "author"),
                    "secondary_author": "",
                    "date": _get_attr(attrs, "w:date", "date"),
                    "before_text": "[table cell deleted]" if is_del else "",
                    "after_text": "" if is_del else ("[table cells merged]" if tag == "cellmerge" else "[table cell inserted]"),
                    "context_before": "",
                    "context_after": "",
                    "nested": len(change_stack) > 0,
                }
            )
            if len(state["raw_redlines"]) > 4000:
                state["event_cap_exceeded"] = True
            return
        if tag == "fldsimple" and change_stack:
            instr = _get_attr(attrs, "w:instr", "instr")
            if instr:
                append_text(decode_xml_entities(instr), False)
            return
        if tag in _FORMATTING_CHANGE_TAGS:
            p_idx = para_stack[-1]["index"] if para_stack else p_counter
            state["raw_formatting_changes"].append(
                {
                    "kind": "formatting_change",
                    "change_element": local,
                    "anchor": f"{part_path}#para:{p_idx}",
                    "part": part_path,
                    "change_id": _get_attr(attrs, "w:id", "id"),
                    "author": _get_attr(attrs, "w:author", "author"),
                    "date": _get_attr(attrs, "w:date", "date"),
                }
            )
            if len(state["raw_formatting_changes"]) > 4000:
                state["event_cap_exceeded"] = True
            return
        if change_stack and tag in _NON_TEXT_CHILD_TAGS:
            change_stack[-1]["has_non_text_child"] = True
        if tag == "t" and not self_closing:
            in_text = True
        elif tag == "deltext" and not self_closing:
            in_del_text = True
        elif tag == "delinstrtext" and not self_closing:
            in_del_instr_text = True
        elif tag == "instrtext" and not self_closing:
            in_instr_text = True
        elif tag == "nobreakhyphen":
            append_text("-", False)
        elif tag in ("tab", "br", "cr"):
            append_text(" ", False)

    def on_close(local: str) -> None:
        nonlocal in_text, in_del_text, in_del_instr_text, in_instr_text
        if state.get("event_cap_exceeded"):
            return
        tag = local.lower()
        if tag == "t":
            in_text = False
        elif tag == "deltext":
            in_del_text = False
        elif tag == "delinstrtext":
            in_del_instr_text = False
        elif tag == "instrtext":
            in_instr_text = False
        elif tag in ("ins", "del", "movefrom", "moveto"):
            if change_stack:
                popped = change_stack.pop()
                joined = "".join(popped["text_parts"])
                if para_stack:
                    if joined:
                        emit_change_text_to_para(popped, joined)
                    elif popped["has_non_text_child"]:
                        cur_p = para_stack[-1]
                        cur_p["non_coalesced_changes"] += 1
                        if len(state["raw_redlines"]) + (cur_p["non_coalesced_changes"] // 2) > 4000:
                            state["event_cap_exceeded"] = True
                            return
                        cur_p["segments"].append(
                            {
                                "type": popped["kind"],
                                "id": popped["id"],
                                "author": popped["author"],
                                "date": popped["date"],
                                "text": "",
                                "nested": popped["nested"],
                                "non_text": True,
                            }
                        )
                elif len(joined) > 0 or popped["has_non_text_child"]:
                    is_del = popped["kind"] in ("del", "moveFrom")
                    display_val = joined if joined.strip() else ("[non-text element]" if popped["has_non_text_child"] else "[whitespace]")
                    if popped["has_non_text_child"] and not joined.strip():
                        kind = "non_text_deletion" if is_del else "non_text_insertion"
                    else:
                        kind_map = {"ins": "insertion", "del": "deletion", "moveFrom": "move_from", "moveTo": "move_to"}
                        kind = kind_map.get(popped["kind"], popped["kind"])
                    state["raw_redlines"].append(
                        {
                            "kind": kind,
                            "anchor": f"{part_path}#change:{popped['id'] or len(state['raw_redlines'])}",
                            "part": part_path,
                            "change_id": popped["id"] or "",
                            "author": popped["author"] or "",
                            "secondary_author": "",
                            "date": popped["date"] or "",
                            "before_text": display_val if is_del else "",
                            "after_text": "" if is_del else display_val,
                            "context_before": "",
                            "context_after": "",
                            "nested": bool(popped["nested"]),
                        }
                    )
                    if len(state["raw_redlines"]) > 4000:
                        state["event_cap_exceeded"] = True
        elif tag == "p":
            if para_stack:
                popped_p = para_stack.pop()
                masked_preview = finalize_paragraph(popped_p)
                if para_stack:
                    parent_p = para_stack[-1]
                    inner_acc = (masked_preview[0] if masked_preview is not None else "".join(popped_p["accept_parts"])).strip()
                    inner_rej = (masked_preview[1] if masked_preview is not None else "".join(popped_p["reject_parts"])).strip()
                    if inner_acc:
                        parent_p["accept_parts"].append(f" {inner_acc}" if parent_p["accept_parts"] else inner_acc)
                        parent_p["textbox_accept_parts"].append(inner_acc)
                    if inner_rej:
                        parent_p["reject_parts"].append(f" {inner_rej}" if parent_p["reject_parts"] else inner_rej)
                        parent_p["textbox_reject_parts"].append(inner_rej)

    def on_text(chunk: str) -> None:
        if state.get("event_cap_exceeded"):
            return
        if in_del_instr_text:
            append_text(decode_xml_entities(chunk), True)
            return
        if in_instr_text:
            if change_stack:
                append_text(decode_xml_entities(chunk), False)
            return
        if in_text or in_del_text:
            append_text(decode_xml_entities(chunk), in_del_text)

    scan_xml_linear(clean, on_open=on_open, on_close=on_close, on_text=on_text)
    while para_stack and not state.get("event_cap_exceeded"):
        finalize_paragraph(para_stack.pop())


def _parse_docx_comments(
    xml_texts: dict[str, str], comment_quotes: dict[str, str], state: dict[str, Any]
) -> list[dict[str, Any]]:
    comments_xml = _get_xml_part_ci(xml_texts, "word/comments.xml")
    if not comments_xml:
        return []
    if not _check_xml_budget(comments_xml, state):
        return []

    ext_by_para_id: dict[str, dict[str, Any]] = {}
    ext_xml = _get_xml_part_ci(xml_texts, "word/commentsExtended.xml")
    if ext_xml:
        if not _check_xml_budget(ext_xml, state):
            return []
        clean_ext, _ = _strip_xml_comments_and_unwrap_cdata(ext_xml)

        def on_open_ext(local: str, attrs: dict[str, str], _sc: bool) -> None:
            if local.lower() == "commentex":
                pid = _get_attr(attrs, "w15:paraId", "paraId").upper()
                ppid = _get_attr(attrs, "w15:paraIdParent", "paraIdParent").upper()
                done_raw = _get_attr(attrs, "w15:done", "done").lower()
                if pid:
                    ext_by_para_id[pid] = {"parent_para_id": ppid, "done": done_raw in ("1", "true")}

        scan_xml_linear(clean_ext, on_open=on_open_ext)

    clean, _ = _strip_xml_comments_and_unwrap_cdata(comments_xml)
    raw_comments: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    in_text = False

    def on_open_c(local: str, attrs: dict[str, str], self_closing: bool) -> None:
        nonlocal cur, in_text
        if state.get("event_cap_exceeded"):
            return
        tag = local.lower()
        if tag == "comment" and not self_closing:
            cur = {
                "id": _get_attr(attrs, "w:id", "id"),
                "author": _get_attr(attrs, "w:author", "author"),
                "initials": _get_attr(attrs, "w:initials", "initials"),
                "date": _get_attr(attrs, "w:date", "date"),
                "para_ids": [],
                "text_parts": [],
            }
            return
        if cur is None:
            return
        if tag == "p":
            pid = _get_attr(attrs, "w14:paraId", "w15:paraId", "paraId").upper()
            if pid:
                cur["para_ids"].append(pid)
            if cur["text_parts"]:
                cur["text_parts"].append(" ")
        elif tag in ("t", "deltext") and not self_closing:
            in_text = True
        elif tag in ("br", "cr", "tab"):
            cur["text_parts"].append(" ")

    def on_close_c(local: str) -> None:
        nonlocal cur, in_text
        if state.get("event_cap_exceeded"):
            return
        tag = local.lower()
        if tag in ("t", "deltext"):
            in_text = False
        elif tag == "comment" and cur is not None:
            raw_comments.append(cur)
            cur = None
            if len(raw_comments) > 4000:
                state["event_cap_exceeded"] = True

    def on_text_c(chunk: str) -> None:
        if state.get("event_cap_exceeded"):
            return
        if cur is not None and in_text:
            cur["text_parts"].append(decode_xml_entities(chunk))

    scan_xml_linear(clean, on_open=on_open_c, on_close=on_close_c, on_text=on_text_c)
    if state.get("event_cap_exceeded"):
        return []

    para_id_to_idx: dict[str, int] = {}
    for idx, c in enumerate(raw_comments):
        for pid in c["para_ids"]:
            if pid not in para_id_to_idx:
                para_id_to_idx[pid] = idx

    direct_resolved = [False] * len(raw_comments)
    parent_index = [-1] * len(raw_comments)
    for idx, c in enumerate(raw_comments):
        ext = None
        for pid in reversed(c["para_ids"]):
            if pid in ext_by_para_id:
                ext = ext_by_para_id[pid]
                break
        if ext is not None:
            direct_resolved[idx] = bool(ext["done"])
            ppid = ext["parent_para_id"]
            if ppid and ppid in para_id_to_idx:
                p_idx = para_id_to_idx[ppid]
                if p_idx != idx:
                    parent_index[idx] = p_idx

    results: list[dict[str, Any]] = []
    for idx, c in enumerate(raw_comments):
        resolved = direct_resolved[idx]
        quote = comment_quotes.get(c["id"], "")
        p_idx_direct = parent_index[idx]
        parent_id = raw_comments[p_idx_direct]["id"] if p_idx_direct >= 0 else ""

        visited = {idx}
        walk = p_idx_direct
        hops = 0
        while walk >= 0 and walk not in visited and hops < 32:
            visited.add(walk)
            if direct_resolved[walk]:
                resolved = True
            if not quote and comment_quotes.get(raw_comments[walk]["id"]):
                quote = comment_quotes[raw_comments[walk]["id"]]
            walk = parent_index[walk]
            hops += 1

        cid = c["id"] or str(idx)
        results.append(
            {
                "id": cid,
                "parent_id": parent_id,
                "anchor": f"word/comments.xml#comment:{cid}",
                "author": c["author"] or "",
                "date": c["date"] or "",
                "resolved": resolved,
                "kind": "reply_comment" if parent_id else "comment",
                "anchored_quote": quote,
                "text": "".join(c["text_parts"]).strip(),
            }
        )
    return results


def _parse_xlsx_shared_strings(xml_texts: dict[str, str], state: dict[str, Any]) -> list[str]:
    ss_xml = _get_xml_part_ci(xml_texts, "xl/sharedStrings.xml")
    if not ss_xml:
        return []
    if not _check_xml_budget(ss_xml, state):
        return []
    clean, _ = _strip_xml_comments_and_unwrap_cdata(ss_xml)
    strings: list[str] = []
    in_si = False
    in_t = False
    in_rph = 0
    parts: list[str] = []

    def on_open(local: str, _attrs: dict[str, str], self_closing: bool) -> None:
        nonlocal in_si, in_t, in_rph, parts
        tag = local.lower()
        if tag == "si" and not self_closing:
            in_si = True
            parts = []
        elif in_si and tag == "rph" and not self_closing:
            in_rph += 1
        elif in_si and in_rph == 0 and tag == "t" and not self_closing:
            in_t = True

    def on_close(local: str) -> None:
        nonlocal in_si, in_t, in_rph
        tag = local.lower()
        if tag == "t":
            in_t = False
        elif tag == "rph" and in_rph > 0:
            in_rph -= 1
        elif tag == "si" and in_si:
            in_si = False
            in_rph = 0
            strings.append("".join(parts))

    def on_text(chunk: str) -> None:
        if in_si and in_rph == 0 and in_t:
            parts.append(decode_xml_entities(chunk))

    scan_xml_linear(clean, on_open=on_open, on_close=on_close, on_text=on_text)
    return strings


def _parse_xlsx_redlines_and_comments(xml_texts: dict[str, str], state: dict[str, Any]) -> None:
    shared_strings = _parse_xlsx_shared_strings(xml_texts, state)
    if state["xml_cap_exceeded"]:
        return

    sheet_path_to_name: dict[str, str] = {}
    sheet_id_to_name: dict[str, str] = {}
    wb_xml = _get_xml_part_ci(xml_texts, "xl/workbook.xml")
    wb_rels = _parse_rels_map(_get_xml_part_ci(xml_texts, "xl/_rels/workbook.xml.rels"), state)
    if state["xml_cap_exceeded"]:
        return

    if wb_xml:
        if not _check_xml_budget(wb_xml, state):
            return
        clean_wb, _ = _strip_xml_comments_and_unwrap_cdata(wb_xml)

        def on_open_wb(local: str, attrs: dict[str, str], _sc: bool) -> None:
            if local.lower() == "sheet":
                name = _get_attr(attrs, "name")
                sid = _get_attr(attrs, "sheetId")
                rid = _get_attr(attrs, "r:id", "id")
                if sid and name:
                    sheet_id_to_name[sid] = name
                rel = wb_rels.get(rid)
                if rel:
                    resolved = _resolve_internal_path("xl/workbook.xml", rel[0])
                    if resolved:
                        sheet_path_to_name[resolved.lower()] = name or resolved

        scan_xml_linear(clean_wb, on_open=on_open_wb)

    comment_part_to_sheet: dict[str, str] = {}
    ws_rels = _list_xml_parts_matching(xml_texts, lambda p: bool(re.match(r"^xl/worksheets/_rels/[^/]+\.rels$", p)))
    for rels_path, rels_xml in ws_rels:
        base_name = re.sub(r"\.rels$", "", rels_path.split("/")[-1], flags=re.IGNORECASE)
        sheet_part = f"xl/worksheets/{base_name}"
        sheet_name = sheet_path_to_name.get(sheet_part.lower(), re.sub(r"\.xml$", "", base_name, flags=re.IGNORECASE))
        rmap = _parse_rels_map(rels_xml, state)
        if state["xml_cap_exceeded"]:
            return
        for target, _ in rmap.values():
            resolved = _resolve_internal_path(sheet_part, target)
            if resolved:
                comment_part_to_sheet[resolved.lower()] = sheet_name

    person_by_id: dict[str, str] = {}
    persons_xml = _get_xml_part_ci(xml_texts, "xl/persons/person.xml")
    if persons_xml:
        if not _check_xml_budget(persons_xml, state):
            return
        clean_p, _ = _strip_xml_comments_and_unwrap_cdata(persons_xml)

        def on_open_p(local: str, attrs: dict[str, str], _sc: bool) -> None:
            if local.lower() == "person":
                pid = _get_attr(attrs, "id")
                if pid:
                    person_by_id[pid] = _get_attr(attrs, "displayName", "userId")

        scan_xml_linear(clean_p, on_open=on_open_p)

    threaded_parts = _list_xml_parts_matching(xml_texts, lambda p: bool(re.match(r"^xl/threadedcomments/[^/]+\.xml$", p)))
    raw_threaded: list[dict[str, Any]] = []
    for part_path, xml in threaded_parts:
        if not _check_xml_budget(xml, state):
            return
        sheet_name = comment_part_to_sheet.get(part_path.lower(), "Workbook")
        clean, _ = _strip_xml_comments_and_unwrap_cdata(xml)
        cur_tc: dict[str, Any] | None = None
        in_text = False

        def on_open_tc(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            nonlocal cur_tc, in_text
            tag = local.lower()
            if tag == "threadedcomment" and not self_closing:
                done_attr = _get_attr(attrs, "done").lower()
                status_attr = _get_attr(attrs, "status").lower()
                pid = _get_attr(attrs, "personId")
                cur_tc = {
                    "id": _get_attr(attrs, "id"),
                    "parent_id": _get_attr(attrs, "parentId"),
                    "ref": _get_attr(attrs, "ref"),
                    "sheet_name": sheet_name,
                    "part_path": part_path,
                    "author": person_by_id.get(pid, pid),
                    "date": _get_attr(attrs, "dT"),
                    "resolved": done_attr in ("1", "true") or status_attr == "resolved",
                    "text_parts": [],
                }
            elif cur_tc is not None and tag == "text" and not self_closing:
                in_text = True

        def on_close_tc(local: str) -> None:
            nonlocal cur_tc, in_text
            tag = local.lower()
            if tag == "text":
                in_text = False
            elif tag == "threadedcomment" and cur_tc is not None:
                raw_threaded.append(cur_tc)
                cur_tc = None

        def on_text_tc(chunk: str) -> None:
            if cur_tc is not None and in_text:
                cur_tc["text_parts"].append(decode_xml_entities(chunk))

        scan_xml_linear(clean, on_open=on_open_tc, on_close=on_close_tc, on_text=on_text_tc)

    threaded_by_id: dict[str, dict[str, Any]] = {}
    for c in raw_threaded:
        if c["id"] and c["id"] not in threaded_by_id:
            threaded_by_id[c["id"]] = c
    for c in raw_threaded:
        resolved = c["resolved"]
        visited = {c["id"]}
        pid = c["parent_id"]
        hops = 0
        while pid and pid not in visited and hops < 32:
            visited.add(pid)
            p_node = threaded_by_id.get(pid)
            if p_node is None:
                break
            if p_node["resolved"]:
                resolved = True
                break
            pid = p_node["parent_id"]
            hops += 1
        anchor = f"{c['sheet_name']}!{c['ref']}" if c["ref"] else c["part_path"]
        state["raw_comments"].append(
            {
                "id": c["id"] or str(len(state["raw_comments"])),
                "parent_id": c["parent_id"] or "",
                "anchor": anchor,
                "author": c["author"] or "",
                "date": c["date"] or "",
                "resolved": resolved,
                "kind": "reply_comment" if c["parent_id"] else "threaded_comment",
                "anchored_quote": f"Cell {anchor}" if c["ref"] else "",
                "text": "".join(c["text_parts"]).strip(),
            }
        )

    threaded_anchors = {f"{c['sheet_name']}!{c['ref']}".lower() for c in raw_threaded}
    legacy_parts = _list_xml_parts_matching(xml_texts, lambda p: bool(re.match(r"^xl/comments\d*\.xml$", p)))
    for part_path, xml in legacy_parts:
        if not _check_xml_budget(xml, state):
            return
        sheet_name = comment_part_to_sheet.get(part_path.lower(), "Workbook")
        clean, _ = _strip_xml_comments_and_unwrap_cdata(xml)
        authors: list[str] = []
        in_author = False
        cur_author_parts: list[str] = []
        cur_comment: dict[str, Any] | None = None
        in_t = False

        def on_open_lc(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            nonlocal in_author, cur_author_parts, cur_comment, in_t
            tag = local.lower()
            if tag == "author" and not self_closing:
                in_author = True
                cur_author_parts = []
            elif tag == "comment" and not self_closing:
                ref = _get_attr(attrs, "ref")
                aid_s = _get_attr(attrs, "authorId").strip()
                author_val = ""
                if aid_s and aid_s.isascii() and aid_s.isdigit():
                    idx_a = int(aid_s)
                    if 0 <= idx_a < len(authors):
                        author_val = authors[idx_a]
                cur_comment = {"ref": ref, "author": author_val, "text_parts": []}
            elif cur_comment is not None and tag == "t" and not self_closing:
                in_t = True

        def on_close_lc(local: str) -> None:
            nonlocal in_author, cur_comment, in_t
            tag = local.lower()
            if tag == "author":
                in_author = False
                authors.append("".join(cur_author_parts).strip())
            elif tag == "t":
                in_t = False
            elif tag == "comment" and cur_comment is not None:
                anchor = f"{sheet_name}!{cur_comment['ref']}" if cur_comment["ref"] else part_path
                body = "".join(cur_comment["text_parts"]).strip()
                if not (anchor.lower() in threaded_anchors and "[Threaded comment]" in body):
                    state["raw_comments"].append(
                        {
                            "id": f"{part_path}:{cur_comment['ref'] or len(state['raw_comments'])}",
                            "parent_id": "",
                            "anchor": anchor,
                            "author": cur_comment["author"] or "",
                            "date": "",
                            "resolved": False,
                            "kind": "cell_note",
                            "anchored_quote": f"Cell {anchor}" if cur_comment["ref"] else "",
                            "text": body,
                        }
                    )
                cur_comment = None

        def on_text_lc(chunk: str) -> None:
            if in_author:
                cur_author_parts.append(decode_xml_entities(chunk))
            elif cur_comment is not None and in_t:
                cur_comment["text_parts"].append(decode_xml_entities(chunk))

        scan_xml_linear(clean, on_open=on_open_lc, on_close=on_close_lc, on_text=on_text_lc)

    rev_header_by_log: dict[str, tuple[str, str]] = {}
    rev_headers_xml = _get_xml_part_ci(xml_texts, "xl/revisions/revisionHeaders.xml")
    rev_headers_rels = _parse_rels_map(_get_xml_part_ci(xml_texts, "xl/revisions/_rels/revisionHeaders.xml.rels"), state)
    if state["xml_cap_exceeded"]:
        return
    if rev_headers_xml:
        if not _check_xml_budget(rev_headers_xml, state):
            return
        clean_rh, _ = _strip_xml_comments_and_unwrap_cdata(rev_headers_xml)

        def on_open_rh(local: str, attrs: dict[str, str], _sc: bool) -> None:
            if local.lower() == "header":
                rid = _get_attr(attrs, "r:id", "id")
                author = _get_attr(attrs, "userName")
                dt = _get_attr(attrs, "dateTime")
                rel = rev_headers_rels.get(rid)
                if rel:
                    resolved = _resolve_internal_path("xl/revisions/revisionHeaders.xml", rel[0])
                    if resolved:
                        rev_header_by_log[resolved.lower()] = (author, dt)

        scan_xml_linear(clean_rh, on_open=on_open_rh)

    def resolve_cell_text(cell_type: str, val_parts: list[str], formula_parts: list[str]) -> str:
        val_raw = "".join(val_parts).strip()
        formula_raw = "".join(formula_parts).strip()
        if cell_type == "s" and val_raw and val_raw.isascii() and val_raw.isdigit():
            idx_s = int(val_raw)
            if 0 <= idx_s < len(shared_strings):
                return shared_strings[idx_s]
        if val_raw:
            return val_raw
        if formula_raw:
            return f"={formula_raw}"
        return ""

    rev_log_parts = _list_xml_parts_matching(xml_texts, lambda p: bool(re.match(r"^xl/revisions/revisionlog[^/]*\.xml$", p)))
    for part_path, xml in rev_log_parts:
        if not _check_xml_budget(xml, state):
            return
        hdr_author, hdr_date = rev_header_by_log.get(part_path.lower(), ("", ""))
        clean, _ = _strip_xml_comments_and_unwrap_cdata(xml)
        cur_rcc: dict[str, Any] | None = None
        side = ""
        val_tag = ""

        def on_open_rl(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            nonlocal cur_rcc, side, val_tag
            tag = local.lower()
            if tag == "rcc" and not self_closing:
                sid = _get_attr(attrs, "sId")
                cur_rcc = {
                    "r_id": _get_attr(attrs, "rId"),
                    "sheet_name": sheet_id_to_name.get(sid, f"Sheet{sid}" if sid else "Sheet"),
                    "ref": "",
                    "oc_type": "",
                    "nc_type": "",
                    "oc_val_parts": [],
                    "oc_formula_parts": [],
                    "nc_val_parts": [],
                    "nc_formula_parts": [],
                }
            elif cur_rcc is not None and tag in ("oc", "nc"):
                side = tag
                r_attr = _get_attr(attrs, "r")
                if r_attr:
                    cur_rcc["ref"] = r_attr
                t_attr = _get_attr(attrs, "t").lower()
                if side == "oc":
                    cur_rcc["oc_type"] = t_attr
                else:
                    cur_rcc["nc_type"] = t_attr
            elif cur_rcc is not None and side and tag in ("v", "t", "f") and not self_closing:
                val_tag = tag
            elif tag in ("rrc", "rsnm", "rm", "rdn", "rfmt", "rcmt", "rcft"):
                sid = _get_attr(attrs, "sId") or _get_attr(attrs, "sheetId")
                s_name = sheet_id_to_name.get(sid, f"Sheet{sid}" if sid else "Sheet")
                action = _get_attr(attrs, "action") or local
                ref = _get_attr(attrs, "ref") or _get_attr(attrs, "source") or _get_attr(attrs, "oldName") or _get_attr(attrs, "name") or _get_attr(attrs, "cell") or ""
                new_name = _get_attr(attrs, "destination") or _get_attr(attrs, "newName") or _get_attr(attrs, "formula") or ""
                r_id = _get_attr(attrs, "rId")
                if tag == "rfmt":
                    state["raw_formatting_changes"].append(
                        {
                            "kind": "formatting_change",
                            "change_element": local,
                            "anchor": f"{s_name}!{ref}" if ref else f"{part_path}#rev:{r_id or len(state['raw_formatting_changes'])}",
                            "part": part_path,
                            "change_id": r_id,
                            "author": hdr_author,
                            "date": hdr_date,
                        }
                    )
                else:
                    before_t = ref if tag == "rsnm" else f"{action} {ref}".strip()
                    state["raw_redlines"].append(
                        {
                            "kind": "substitution" if tag == "rsnm" else ("move_to" if tag == "rm" else "workbook_revision"),
                            "anchor": f"{s_name}!{ref}" if ref else f"{part_path}#rev:{r_id or len(state['raw_redlines'])}",
                            "part": part_path,
                            "change_id": r_id,
                            "author": hdr_author,
                            "secondary_author": "",
                            "date": hdr_date,
                            "before_text": before_t,
                            "after_text": new_name,
                            "context_before": "",
                            "context_after": "",
                            "nested": False,
                        }
                    )

        def on_close_rl(local: str) -> None:
            nonlocal cur_rcc, side, val_tag
            tag = local.lower()
            if tag in ("v", "t", "f"):
                val_tag = ""
            elif tag in ("oc", "nc"):
                side = ""
            elif tag == "rcc" and cur_rcc is not None:
                old_val = resolve_cell_text(cur_rcc["oc_type"], cur_rcc["oc_val_parts"], cur_rcc["oc_formula_parts"])
                new_val = resolve_cell_text(cur_rcc["nc_type"], cur_rcc["nc_val_parts"], cur_rcc["nc_formula_parts"])
                if old_val or new_val:
                    kind = "substitution" if (old_val and new_val) else ("insertion" if new_val else "deletion")
                    anchor = f"{cur_rcc['sheet_name']}!{cur_rcc['ref']}" if cur_rcc["ref"] else f"{part_path}#rev:{cur_rcc['r_id']}"
                    state["raw_redlines"].append(
                        {
                            "kind": kind,
                            "anchor": anchor,
                            "part": part_path,
                            "change_id": cur_rcc["r_id"] or "",
                            "author": hdr_author,
                            "secondary_author": "",
                            "date": hdr_date,
                            "before_text": old_val,
                            "after_text": new_val,
                            "context_before": "",
                            "context_after": "",
                            "nested": False,
                        }
                    )
                cur_rcc = None

        def on_text_rl(chunk: str) -> None:
            if cur_rcc is not None and side and val_tag:
                dec = decode_xml_entities(chunk)
                if side == "oc":
                    if val_tag == "f":
                        cur_rcc["oc_formula_parts"].append(dec)
                    else:
                        cur_rcc["oc_val_parts"].append(dec)
                elif side == "nc":
                    if val_tag == "f":
                        cur_rcc["nc_formula_parts"].append(dec)
                    else:
                        cur_rcc["nc_val_parts"].append(dec)

        scan_xml_linear(clean, on_open=on_open_rl, on_close=on_close_rl, on_text=on_text_rl)


def _parse_pptx_comments(xml_texts: dict[str, str], state: dict[str, Any]) -> None:
    slide_path_to_num: dict[str, int] = {}
    pres_xml = _get_xml_part_ci(xml_texts, "ppt/presentation.xml")
    pres_rels = _parse_rels_map(_get_xml_part_ci(xml_texts, "ppt/_rels/presentation.xml.rels"), state)
    if state["xml_cap_exceeded"]:
        return
    slide_idx = 0
    if pres_xml:
        if not _check_xml_budget(pres_xml, state):
            return
        clean_pres, _ = _strip_xml_comments_and_unwrap_cdata(pres_xml)

        def on_open_pres(local: str, attrs: dict[str, str], _sc: bool) -> None:
            nonlocal slide_idx
            if local.lower() == "sldid":
                slide_idx += 1
                rid = _get_attr(attrs, "r:id", "id")
                rel = pres_rels.get(rid)
                if rel:
                    resolved = _resolve_internal_path("ppt/presentation.xml", rel[0])
                    if resolved:
                        slide_path_to_num[resolved.lower()] = slide_idx

        scan_xml_linear(clean_pres, on_open=on_open_pres)

    comment_part_to_slide: dict[str, str] = {}
    slide_rels = _list_xml_parts_matching(xml_texts, lambda p: bool(re.match(r"^ppt/slides/_rels/slide\d+\.xml\.rels$", p)))
    for rels_path, rels_xml in slide_rels:
        base_name = re.sub(r"\.rels$", "", rels_path.split("/")[-1], flags=re.IGNORECASE)
        slide_part = f"ppt/slides/{base_name}"
        num = slide_path_to_num.get(slide_part.lower())
        label = f"slide:{num}" if num else re.sub(r"\.xml$", "", base_name, flags=re.IGNORECASE)
        rmap = _parse_rels_map(rels_xml, state)
        if state["xml_cap_exceeded"]:
            return
        for target, _ in rmap.values():
            resolved = _resolve_internal_path(slide_part, target)
            if resolved:
                comment_part_to_slide[resolved.lower()] = label

    author_by_id: dict[str, str] = {}
    for author_part in ("ppt/commentAuthors.xml", "ppt/authors.xml"):
        axml = _get_xml_part_ci(xml_texts, author_part)
        if not axml:
            continue
        if not _check_xml_budget(axml, state):
            return
        clean_a, _ = _strip_xml_comments_and_unwrap_cdata(axml)

        def on_open_a(local: str, attrs: dict[str, str], _sc: bool) -> None:
            if local.lower() in ("cmauthor", "author"):
                aid = _get_attr(attrs, "id")
                if aid:
                    author_by_id[aid] = _get_attr(attrs, "name", "userId")

        scan_xml_linear(clean_a, on_open=on_open_a)

    comment_parts = _list_xml_parts_matching(xml_texts, lambda p: bool(re.match(r"^ppt/comments/[^/]+\.xml$", p)))
    for part_path, xml in comment_parts:
        if not _check_xml_budget(xml, state):
            return
        slide_label = comment_part_to_slide.get(part_path.lower(), part_path)
        clean, _ = _strip_xml_comments_and_unwrap_cdata(xml)
        comment_stack: list[dict[str, Any]] = []
        in_text = False

        def on_open_pc(local: str, attrs: dict[str, str], self_closing: bool) -> None:
            nonlocal in_text
            tag = local.lower()
            if tag in ("cm", "reply") and not self_closing:
                aid = _get_attr(attrs, "authorId")
                status = _get_attr(attrs, "status").lower()
                parent = comment_stack[-1] if comment_stack else None
                own_resolved = status in ("resolved", "closed")
                comment_stack.append(
                    {
                        "id": _get_attr(attrs, "id", "idx") or str(len(state["raw_comments"]) + len(comment_stack)),
                        "parent_id": _get_attr(attrs, "parentCmId")
                        or (parent["id"] if parent is not None else ("thread" if tag == "reply" else "")),
                        "author": author_by_id.get(aid, aid),
                        "date": _get_attr(attrs, "dt", "created"),
                        "resolved": own_resolved or bool(parent and parent["resolved"]),
                        "kind": "reply_comment" if tag == "reply" else "slide_comment",
                        "text_parts": [],
                        "children": [],
                    }
                )
            elif comment_stack and tag in ("text", "t") and not self_closing:
                in_text = True

        def on_close_pc(local: str) -> None:
            nonlocal in_text
            tag = local.lower()
            if tag in ("text", "t"):
                in_text = False
            elif tag in ("cm", "reply") and comment_stack:
                finished = comment_stack.pop()
                record = {
                    "id": finished["id"],
                    "parent_id": finished["parent_id"],
                    "anchor": f"{slide_label}#comment:{finished['id']}",
                    "author": finished["author"],
                    "date": finished["date"],
                    "resolved": finished["resolved"],
                    "kind": finished["kind"],
                    "anchored_quote": slide_label,
                    "text": "".join(finished["text_parts"]).strip(),
                }
                if comment_stack:
                    comment_stack[-1]["children"].append(record)
                    comment_stack[-1]["children"].extend(finished["children"])
                else:
                    state["raw_comments"].append(record)
                    state["raw_comments"].extend(finished["children"])

        def on_text_pc(chunk: str) -> None:
            if comment_stack and in_text:
                comment_stack[-1]["text_parts"].append(decode_xml_entities(chunk))

        scan_xml_linear(clean, on_open=on_open_pc, on_close=on_close_pc, on_text=on_text_pc)


_PDF_WS_CHARS = frozenset(" \t\r\n\f\x00")
_PDF_DELIM_CHARS = _PDF_WS_CHARS | frozenset("()<>[]{}/%")
_RE_PDF_INDIRECT_REF = re.compile(r"^([0-9]{1,10})[ \t\r\n]{1,8}([0-9]{1,6})[ \t\r\n]{1,8}R(?=[ \t\r\n\f\x00()<>[\]{}/%]|$)")
_RE_PDF_OBJ_DEF = re.compile(r"(?:^|[\r\n \t])([0-9]{1,10})[ \t]+([0-9]{1,6})[ \t]+obj\b")


def _decode_pdf_string_bytes(buf: bytes) -> str:
    if not buf:
        return ""
    if len(buf) >= 2 and buf[0] == 0xFE and buf[1] == 0xFF:
        return buf[2 : len(buf) - ((len(buf) - 2) % 2)].decode("utf-16-be", errors="replace")
    if len(buf) >= 2 and buf[0] == 0xFF and buf[1] == 0xFE:
        return buf[2 : len(buf) - ((len(buf) - 2) % 2)].decode("utf-16-le", errors="replace")
    if len(buf) >= 3 and buf[:3] == b"\xef\xbb\xbf":
        return buf[3:].decode("utf-8", errors="replace")
    return buf.decode("latin1")


def _decode_pdf_literal_body(raw: str) -> str:
    out = bytearray()
    n = len(raw)
    i = 0
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "n":
                out.append(0x0A); i += 2; continue
            if nxt == "r":
                out.append(0x0D); i += 2; continue
            if nxt == "t":
                out.append(0x09); i += 2; continue
            if nxt == "b":
                out.append(0x08); i += 2; continue
            if nxt == "f":
                out.append(0x0C); i += 2; continue
            if nxt == "\r":
                i += 3 if (i + 2 < n and raw[i + 2] == "\n") else 2; continue
            if nxt == "\n":
                i += 2; continue
            if "0" <= nxt <= "7":
                oct_s = nxt
                k = i + 2
                while k < n and len(oct_s) < 3 and "0" <= raw[k] <= "7":
                    oct_s += raw[k]
                    k += 1
                out.append(int(oct_s, 8) & 0xFF)
                i = k
                continue
            out.append(ord(nxt) & 0xFF)
            i += 2
            continue
        out.append(ord(ch) & 0xFF)
        i += 1
    return _decode_pdf_string_bytes(bytes(out))


def _decode_pdf_hex_body(hex_raw: str) -> str:
    clean = "".join(c for c in hex_raw if c in "0123456789abcdefABCDEF")
    if not clean:
        return ""
    if len(clean) % 2 == 1:
        clean += "0"
    try:
        return _decode_pdf_string_bytes(bytes.fromhex(clean))
    except ValueError:
        return ""


def _strip_pdf_nested_dicts(dict_body: str) -> str:
    out: list[str] = []
    n = len(dict_body)
    i = 0
    depth = 0
    while i < n:
        ch = dict_body[i]
        if ch == "%":
            i += 1
            while i < n and dict_body[i] not in ("\n", "\r"):
                i += 1
            if depth == 0:
                out.append("\n")
            continue
        if ch == "(":
            p_depth = 1
            start = i
            i += 1
            while i < n and p_depth > 0:
                if dict_body[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if dict_body[i] == "(":
                    p_depth += 1
                elif dict_body[i] == ")":
                    p_depth -= 1
                i += 1
            if depth == 0:
                out.append(dict_body[start:i])
            continue
        if ch == "<" and i + 1 < n and dict_body[i + 1] == "<":
            depth += 1
            out.append(" ")
            i += 2
            continue
        if ch == ">" and i + 1 < n and dict_body[i + 1] == ">":
            if depth > 0:
                depth -= 1
            out.append(" ")
            i += 2
            continue
        if ch == "<":
            start = i
            nxt = _skip_hex_string_if_valid(dict_body, i, n)
            if depth == 0:
                out.append(dict_body[start:nxt])
            i = nxt
            continue
        if depth == 0:
            out.append(ch)
        i += 1
    return "".join(out)


def _strip_pdf_strings_and_comments(text: str) -> str:
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "%":
            i += 1
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
            out.append("\n")
            continue
        if ch == "(":
            p_depth = 1
            i += 1
            while i < n and p_depth > 0:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == "(":
                    p_depth += 1
                elif text[i] == ")":
                    p_depth -= 1
                i += 1
            out.append(" ")
            continue
        if ch == "<":
            if i + 1 < n and text[i + 1] == "<":
                out.append("<<")
                i += 2
                continue
            nxt = _skip_hex_string_if_valid(text, i, n)
            if nxt > i + 1:
                out.append(" ")
                i = nxt
                continue
            out.append("<")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_top_level_pdf_dict_fields(top_body: str) -> dict[str, tuple[str, str]]:
    fields: dict[str, tuple[str, str]] = {}
    n = len(top_body)
    i = 0
    arr_depth = 0

    def skip_ws_and_comments() -> None:
        nonlocal i
        while i < n:
            c = top_body[i]
            if c in _PDF_WS_CHARS:
                i += 1
                continue
            if c == "%":
                i += 1
                while i < n and top_body[i] not in ("\n", "\r"):
                    i += 1
                continue
            break

    def read_value() -> tuple[str, str] | None:
        nonlocal i
        skip_ws_and_comments()
        if i >= n:
            return None
        ch = top_body[i]
        if ch == "(":
            p_depth = 1
            start = i + 1
            i += 1
            while i < n and p_depth > 0:
                if top_body[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if top_body[i] == "(":
                    p_depth += 1
                elif top_body[i] == ")":
                    p_depth -= 1
                i += 1
            end = i - 1 if p_depth == 0 else i
            return ("string", _decode_pdf_literal_body(top_body[start:end]))
        if ch == "<" and not (i + 1 < n and top_body[i + 1] == "<"):
            nxt = _skip_hex_string_if_valid(top_body, i, n)
            if nxt > i + 1:
                val = _decode_pdf_hex_body(top_body[i + 1 : nxt - 1])
                i = nxt
                return ("string", val)
            i += 1
            return None
        if ch == "/":
            start = i + 1
            i += 1
            while i < n and top_body[i] not in _PDF_DELIM_CHARS:
                i += 1
            return ("name", top_body[start:i])
        if ch == "[":
            d = 1
            i += 1
            while i < n and d > 0:
                if top_body[i] == "(":
                    pd = 1
                    i += 1
                    while i < n and pd > 0:
                        if top_body[i] == "\\" and i + 1 < n:
                            i += 2
                            continue
                        if top_body[i] == "(":
                            pd += 1
                        elif top_body[i] == ")":
                            pd -= 1
                        i += 1
                    continue
                if top_body[i] == "[":
                    d += 1
                elif top_body[i] == "]":
                    d -= 1
                i += 1
            return ("array", "")
        rem = top_body[i : min(n, i + 40)]
        rm = _RE_PDF_INDIRECT_REF.match(rem)
        if rm:
            i += rm.end()
            return ("ref", f"{rm.group(1)} {rm.group(2)} R")
        start = i
        while i < n and top_body[i] not in _PDF_DELIM_CHARS:
            i += 1
        return ("atom", top_body[start:i])

    while i < n:
        skip_ws_and_comments()
        if i >= n:
            break
        ch = top_body[i]
        if ch == "[":
            arr_depth += 1
            i += 1
            continue
        if ch == "]":
            if arr_depth > 0:
                arr_depth -= 1
            i += 1
            continue
        if arr_depth == 0 and ch == "/":
            start = i + 1
            i += 1
            while i < n and top_body[i] not in _PDF_DELIM_CHARS:
                i += 1
            key_name = top_body[start:i]
            val = read_value()
            if key_name and val is not None and key_name not in fields:
                fields[key_name] = val
            continue
        if ch == "(":
            p_depth = 1
            i += 1
            while i < n and p_depth > 0:
                if top_body[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if top_body[i] == "(":
                    p_depth += 1
                elif top_body[i] == ")":
                    p_depth -= 1
                i += 1
            continue
        if ch == "<" and not (i + 1 < n and top_body[i + 1] == "<"):
            i = _skip_hex_string_if_valid(top_body, i, n)
            continue
        i += 1
    return fields


def _build_pdf_indirect_string_map(non_stream_latin1: str) -> dict[str, str]:
    out: dict[str, str] = {}
    if not non_stream_latin1:
        return out
    n = len(non_stream_latin1)
    count = 0
    for m in _RE_PDF_OBJ_DEF.finditer(non_stream_latin1):
        count += 1
        if count > 2000:
            break
        p = m.end()
        while p < n and non_stream_latin1[p] in _PDF_WS_CHARS:
            p += 1
        if p >= n:
            break
        key = f"{m.group(1)} {m.group(2)} R"
        if non_stream_latin1[p] == "(":
            pd = 1
            start = p + 1
            p += 1
            cap = min(n, p + 16384)
            while p < cap and pd > 0:
                if non_stream_latin1[p] == "\\" and p + 1 < cap:
                    p += 2
                    continue
                if non_stream_latin1[p] == "(":
                    pd += 1
                elif non_stream_latin1[p] == ")":
                    pd -= 1
                p += 1
            if pd == 0:
                out[key] = _decode_pdf_literal_body(non_stream_latin1[start : p - 1])
        elif non_stream_latin1[p] == "<" and not (p + 1 < n and non_stream_latin1[p + 1] == "<"):
            nxt = _skip_hex_string_if_valid(non_stream_latin1, p, n)
            if nxt > p + 1 and nxt - p <= 16384:
                out[key] = _decode_pdf_hex_body(non_stream_latin1[p + 1 : nxt - 1])
    return out


def _has_pdf_encrypt_key(non_stream_latin1: str) -> bool:
    norm = _normalize_pdf_dict_names(non_stream_latin1)
    return bool(_RE_PDF_ENCRYPT_KEY.search(_strip_pdf_strings_and_comments(norm)))


def _parse_pdf_review_annotations(
    latin1: str,
    decoded_parts: list[str],
    stripped_latin1: str,
    non_stream_latin1: str,
    uninspected_streams: int,
    state: dict[str, Any],
) -> None:
    eof_count = len(_RE_PDF_EOF.findall(latin1))
    state["pdf_eof_marker_count"] = eof_count
    state["pdf_incremental_revisions"] = max(0, eof_count - 1)
    state["pdf_uninspected_streams"] = uninspected_streams
    indirect_strings = _build_pdf_indirect_string_map(non_stream_latin1)
    corpora = [stripped_latin1, *decoded_parts]

    def resolve_field_text(entry: tuple[str, str] | None) -> str:
        if entry is None:
            return ""
        if entry[0] == "string":
            return entry[1]
        if entry[0] == "ref" and entry[1] in indirect_strings:
            return indirect_strings[entry[1]]
        return ""

    annot_idx = 0
    for corpus in corpora:
        if not corpus:
            continue
        n = len(corpus)
        dict_starts: list[int] = []
        overflow_depth = 0
        i = 0
        while i < n and annot_idx < _MAX_PDF_ANNOTS:
            ch = corpus[i]
            if ch == "%":
                i += 1
                while i < n and corpus[i] not in ("\n", "\r"):
                    i += 1
                continue
            if ch == "(":
                p_depth = 1
                i += 1
                while i < n and p_depth > 0:
                    if corpus[i] == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if corpus[i] == "(":
                        p_depth += 1
                    elif corpus[i] == ")":
                        p_depth -= 1
                    i += 1
                continue
            if ch == "<":
                if i + 1 < n and corpus[i + 1] == "<":
                    if len(dict_starts) < _MAX_PDF_DICT_DEPTH:
                        dict_starts.append(i + 2)
                    else:
                        overflow_depth += 1
                    i += 2
                    continue
                i = _skip_hex_string_if_valid(corpus, i, n)
                continue
            if ch == ">" and i + 1 < n and corpus[i + 1] == ">":
                if overflow_depth > 0:
                    overflow_depth -= 1
                elif dict_starts:
                    start = dict_starts.pop()
                    if i - start <= _MAX_PDF_DICT_SCAN:
                        raw_body = corpus[start:i]
                        norm_body = _normalize_pdf_dict_names(raw_body)
                        if "/Subtype" in norm_body:
                            top = _strip_pdf_nested_dicts(norm_body)
                            fields = _extract_top_level_pdf_dict_fields(top)
                            st_entry = fields.get("Subtype")
                            subtype = st_entry[1] if (st_entry and st_entry[0] == "name") else ""
                            if subtype in _PDF_REVIEW_SUBTYPES:
                                annot_idx += 1
                                author = resolve_field_text(fields.get("T"))
                                contents = resolve_field_text(fields.get("Contents"))
                                subj = resolve_field_text(fields.get("Subj"))
                                date_val = resolve_field_text(fields.get("M")) or resolve_field_text(fields.get("CreationDate"))
                                nm_val = resolve_field_text(fields.get("NM"))
                                state_entry = fields.get("State")
                                state_val = state_entry[1] if (state_entry and state_entry[0] in ("string", "name")) else ""
                                irt_entry = fields.get("IRT")
                                has_irt = bool(irt_entry and irt_entry[0] == "ref")
                                resolved = str(state_val or "").strip().lower() in _PDF_RESOLVED_STATES

                                state["raw_comments"].append(
                                    {
                                        "id": nm_val or f"annot-{annot_idx}",
                                        "parent_id": "pdf-irt" if has_irt else "",
                                        "anchor": f"pdf:annot:{annot_idx} ({subtype})",
                                        "author": author,
                                        "date": date_val,
                                        "resolved": resolved,
                                        "kind": "pdf_reply_annotation" if has_irt else f"pdf_{subtype.lower()}_annotation",
                                        "anchored_quote": subj or subtype,
                                        "text": contents or f"[{subtype} annotation without text]",
                                    }
                                )
                i += 2
                continue
            i += 1


def _build_fail_closed_result(
    fmt: str, byte_len: int, etag: str, policy: str, reason: str
) -> dict[str, Any]:
    return {
        "engine_version": REDLINE_ENGINE_VERSION,
        "valid_document": False,
        "format": fmt,
        "bytes": byte_len,
        "etag_sha256": etag,
        "policy": policy,
        "verdict": "REVIEW_BLOCKERS_DETECTED",
        "status": "blockers_detected",
        "manual_review_required": True,
        "review_hygiene_score": 0,
        "zero_echo_masked": True,
        "zero_reinjection_neutralized": True,
        "untrusted_data_notice": UNTRUSTED_NOTICE,
        "disclaimer": REDLINE_DISCLAIMER,
        "inspection_coverage": {
            "supported_format": fmt in ("docx", "xlsx", "pptx", "pdf"),
            "processing_complete": False,
            "uninspected_streams": 0,
            "truncated": False,
        },
        "preview_budget": {
            "requested_tokens": _DEFAULT_MAX_PREVIEW_TOKENS,
            "estimated_tokens": 0,
            "truncated": False,
        },
        "summary": {
            "tracked_changes_count": 0,
            "content_redlines_count": 0,
            "formatting_changes_count": 0,
            "comments_total": 0,
            "unresolved_comments_count": 0,
            "resolved_comments_count": 0,
            "material_numeric_shifts_count": 0,
            "obligation_polarity_flips_count": 0,
            "sensitive_or_injection_hits_count": 1,
            "authors_count": 0,
            "anonymous_events_count": 0,
            "eof_marker_count": 0,
            "pdf_incremental_revisions": 0,
            "incremental_update_suspected": False,
            "findings_by_rule": {"SOPHON-REDLINE-006": 1},
        },
        "authors": [],
        "findings": [
            {
                "id": "RF-001",
                "rule_id": "SOPHON-REDLINE-006",
                "severity": "critical",
                "anchor": "document:archive",
                "message": reason,
            }
        ],
        "redlines": [],
        "formatting_changes": [],
        "comments": [],
        "changed_paragraph_previews": [],
        "markdown_digest": "",
    }


def audit_document_revisions_bytes(
    data: bytes,
    policy: str = "review_audit",
    include_previews: bool = True,
    max_preview_tokens: int = _DEFAULT_MAX_PREVIEW_TOKENS,
    include_markdown_digest: bool = True,
    include_resolved_comments: bool = True,
) -> dict[str, Any]:
    raw = bytes(data or b"")
    pol = _normalize_policy(policy)
    max_tok = _clamp_preview_tokens(max_preview_tokens)
    etag = hashlib.sha256(raw).hexdigest()

    if not raw:
        return _build_fail_closed_result("unknown", 0, etag, pol, "Empty document buffer; fail-closed.")

    head1k = raw[:1024].decode("latin1")
    is_pdf = "%PDF-" in head1k
    is_ole2 = len(raw) >= 8 and raw[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    is_zip = len(raw) >= 4 and raw[:2] == b"PK" and raw[2] in (3, 5, 7)

    if is_ole2:
        return _build_fail_closed_result(
            "ole2_encrypted",
            len(raw),
            etag,
            pol,
            "Encrypted or legacy OLE2 compound Office file cannot be verified statically; fail-closed.",
        )
    if is_pdf and len(raw) > MAX_PDF_BYTES:
        return _build_fail_closed_result(
            "pdf",
            len(raw),
            etag,
            pol,
            f"PDF exceeds {MAX_PDF_BYTES}-byte offline audit cap; fail-closed.",
        )
    if not is_pdf and is_zip and len(raw) > MAX_OOXML_BYTES:
        return _build_fail_closed_result(
            "ooxml",
            len(raw),
            etag,
            pol,
            f"OOXML document exceeds {MAX_OOXML_BYTES}-byte offline audit cap; fail-closed.",
        )
    if not is_pdf and not is_zip:
        return _build_fail_closed_result(
            "unknown",
            len(raw),
            etag,
            pol,
            "Unsupported file format (expected .docx, .xlsx, .pptx, or .pdf); fail-closed.",
        )

    state: dict[str, Any] = {
        "raw_redlines": [],
        "raw_formatting_changes": [],
        "raw_comments": [],
        "raw_previews": [],
        "comment_quote_state": {},
        "seam_security_hits": [],
        "seam_mask_seq": 0,
        "pdf_eof_marker_count": 0,
        "pdf_incremental_revisions": 0,
        "pdf_uninspected_streams": 0,
        "xml_cap_exceeded": False,
    }
    fmt = "pdf" if is_pdf else "unknown"

    if is_pdf:
        latin1 = raw.decode("latin1")
        decoded_parts, stripped_latin1, non_stream_latin1, _flate, uninspected = _inspect_pdf_streams(raw, latin1)
        if _has_pdf_encrypt_key(non_stream_latin1):
            return _build_fail_closed_result(
                "pdf",
                len(raw),
                etag,
                pol,
                "Encrypted PDF (/Encrypt dictionary) cannot be verified statically; fail-closed.",
            )
        _parse_pdf_review_annotations(latin1, decoded_parts, stripped_latin1, non_stream_latin1, uninspected, state)
    else:
        pkg = _parse_zip_fail_closed(raw)
        if not pkg.get("valid"):
            return _build_fail_closed_result(
                "ooxml",
                len(raw),
                etag,
                pol,
                "Unsafe, unsupported-compression, or malformed OOXML archive (Zip-Slip, duplicate entry shadowing, LFH mismatch, uninspected/encrypted entry, or ZIP cap exceeded); fail-closed.",
            )
        xml_texts = pkg["xml_texts"]
        fmt = _detect_ooxml_format(xml_texts, pkg["entries"])
        if fmt == "unknown":
            return _build_fail_closed_result(
                "unknown",
                len(raw),
                etag,
                pol,
                "ZIP archive is not a recognized Word, Excel, or PowerPoint OOXML package; fail-closed.",
            )
        if fmt == "docx":
            docx_parts = _list_xml_parts_matching(
                xml_texts,
                lambda p: p in ("word/document.xml", "word/footnotes.xml", "word/endnotes.xml")
                or bool(re.match(r"^word/(?:header|footer)\d*\.xml$", p)),
            )
            for part_path, xml in docx_parts:
                _parse_docx_part(part_path, xml, state)
                if state["xml_cap_exceeded"] or state.get("event_cap_exceeded"):
                    break
            if not state["xml_cap_exceeded"] and not state.get("event_cap_exceeded"):
                finalized_quotes = _finalize_comment_quotes(state)
                state["raw_comments"].extend(_parse_docx_comments(xml_texts, finalized_quotes, state))
        elif fmt == "xlsx":
            _parse_xlsx_redlines_and_comments(xml_texts, state)
        elif fmt == "pptx":
            _parse_pptx_comments(xml_texts, state)

        if state["xml_cap_exceeded"]:
            return _build_fail_closed_result(
                fmt,
                len(raw),
                etag,
                pol,
                f"OOXML XML part exceeds {_MAX_XML_SCAN_BYTES}-byte offline scan cap; fail-closed.",
            )
        if (
            state.get("event_cap_exceeded")
            or len(state["raw_redlines"]) > 4000
            or len(state["raw_formatting_changes"]) > 4000
            or len(state["raw_comments"]) > 4000
        ):
            return _build_fail_closed_result(
                fmt,
                len(raw),
                etag,
                pol,
                "Document exceeds 4000-event offline redline/comment scan cap; fail-closed.",
            )

    inj_counter = {"count": 0}
    pii_counter = {"count": 0}
    findings: list[dict[str, Any]] = []
    findings_by_rule: dict[str, int] = {}
    author_stats: dict[str, dict[str, Any]] = {}
    anonymous_events_count = 0
    sensitive_or_injection_hits = 0

    def push_finding(rule_id: str, severity: str, anchor: str, message: str, extra: dict[str, Any] | None = None) -> None:
        findings_by_rule[rule_id] = findings_by_rule.get(rule_id, 0) + 1
        if len(findings) < _MAX_FINDINGS:
            item: dict[str, Any] = {
                "id": f"RF-{len(findings) + 1:03d}",
                "rule_id": rule_id,
                "severity": severity,
                "anchor": _defang_redline_anchor(anchor),
                "message": message,
            }
            if extra:
                item.update(extra)
            findings.append(item)

    def track_author(sanitized_author: str, bucket: str) -> None:
        nonlocal anonymous_events_count
        key = sanitized_author or "(anonymous)"
        if not sanitized_author:
            anonymous_events_count += 1
        if key not in author_stats:
            author_stats[key] = {
                "author": key,
                "redlines": 0,
                "formatting_changes": 0,
                "open_comments": 0,
                "resolved_comments": 0,
            }
        author_stats[key][bucket] += 1

    anchors_with_sec_hit: set[str] = set()

    def make_sec_recorder(anchor: str, source_label: str) -> Callable[[str, list[str]], None]:
        def _rec(sev: str, kinds: list[str]) -> None:
            nonlocal sensitive_or_injection_hits
            sensitive_or_injection_hits += 1
            if anchor:
                anchors_with_sec_hit.add(anchor)
            push_finding(
                "SOPHON-REDLINE-006",
                sev,
                anchor,
                f"Sensitive PII/secret or prompt-injection payload detected in {source_label} ({', '.join(kinds)}); masked/neutralized (Zero-Echo + Zero-Reinjection).",
                {"security_kinds": kinds},
            )

        return _rec

    clean_field_cache: dict[tuple[int, bool, str], str] = {}
    clean_clause_cache: set[str] = set()
    clean_anchor_cache: dict[str, str] = {}

    def sanitize_field_cached(raw_val: str, rec: Callable[[str, list[str]], None], max_cp: int, keep_tail: bool = False) -> str:
        if not raw_val:
            return ""
        ck = (max_cp, keep_tail, raw_val)
        cached = clean_field_cache.get(ck)
        if cached is not None:
            return cached
        p_b = pii_counter["count"]
        i_b = inj_counter["count"]
        s_b = sensitive_or_injection_hits
        res, _, _ = _sanitize_redline_field(raw_val, inj_counter, pii_counter, rec, max_cp, keep_tail)
        if pii_counter["count"] == p_b and inj_counter["count"] == i_b and sensitive_or_injection_hits == s_b and len(clean_field_cache) < 1024:
            clean_field_cache[ck] = res
        return res

    def sanitize_anchor_tracked(raw_anchor: str, source_label: str) -> str:
        cached = clean_anchor_cache.get(raw_anchor)
        if cached is not None:
            return cached
        p_b = pii_counter["count"]
        i_b = inj_counter["count"]
        s_b = sensitive_or_injection_hits
        res = _defang_redline_anchor(
            raw_anchor,
            inj_counter,
            pii_counter,
            make_sec_recorder("document:anchor", f"{source_label} anchor"),
        )
        if pii_counter["count"] == p_b and inj_counter["count"] == i_b and sensitive_or_injection_hits == s_b and len(clean_anchor_cache) < 1024:
            clean_anchor_cache[raw_anchor] = res
        return res

    for hit in state["seam_security_hits"]:
        h_anchor = sanitize_anchor_tracked(hit["anchor"], "split-run redline")
        make_sec_recorder(h_anchor, "split-run redline")(hit["severity"], hit["kinds"])

    redlines: list[dict[str, Any]] = []
    material_numeric_shifts_count = 0
    obligation_polarity_flips_count = 0

    for raw_rl in state["raw_redlines"]:
        anchor = sanitize_anchor_tracked(raw_rl["anchor"], f"tracked {raw_rl['kind']}")
        rec = make_sec_recorder(anchor, f"tracked {raw_rl['kind']}")

        s_author = sanitize_field_cached(raw_rl["author"], rec, 80)
        s_sec_author = sanitize_field_cached(raw_rl["secondary_author"], rec, 80) if raw_rl.get("secondary_author") else ""
        s_date = _normalize_sanitized_date(raw_rl.get("date", ""), inj_counter, pii_counter, rec) if raw_rl.get("date") else ""
        s_before = sanitize_field_cached(raw_rl["before_text"], rec, _MAX_FIELD_CP)
        s_after = sanitize_field_cached(raw_rl["after_text"], rec, _MAX_FIELD_CP)
        s_ctx_before = sanitize_field_cached(raw_rl["context_before"], rec, _MAX_CONTEXT_CP, True)
        s_ctx_after = sanitize_field_cached(raw_rl["context_after"], rec, _MAX_CONTEXT_CP, False)

        safe_before_clause = _join_clause(raw_rl["context_before"], s_ctx_before, raw_rl["before_text"], s_before, raw_rl["context_after"], s_ctx_after)
        safe_after_clause = _join_clause(raw_rl["context_before"], s_ctx_before, raw_rl["after_text"], s_after, raw_rl["context_after"], s_ctx_after)

        boundary_sanitized = False
        for clause_str, side_name in ((safe_before_clause, "before"), (safe_after_clause, "after")):
            if not clause_str or clause_str in clean_clause_cache:
                continue
            cross_pii = collect_pii_spans_for_prepare(clause_str)
            cross_inj = collect_injection_spans_for_prepare(clause_str)
            if cross_pii or cross_inj:
                kinds: list[str] = []
                sev = "high"
                for sp in cross_inj:
                    kinds.append(f"injection:{sp['rule_id']}")
                    sev = "critical"
                for sp in cross_pii:
                    kinds.append(f"pii:{sp['rule_id']}")
                    if sp["severity"] == "high":
                        sev = "critical"
                rec(sev, sorted(set(kinds)))
                masked_clause, _, _ = _sanitize_redline_field(clause_str, inj_counter, pii_counter, None, _MAX_FIELD_CP)
                if side_name == "before":
                    safe_before_clause = masked_clause
                    if s_before:
                        pii_counter["count"] += 1
                        s_before = f"[REDACTED:SOPHON-REDLINE-006#{pii_counter['count']}]"
                else:
                    safe_after_clause = masked_clause
                    if s_after:
                        pii_counter["count"] += 1
                        s_after = f"[REDACTED:SOPHON-REDLINE-006#{pii_counter['count']}]"
                boundary_sanitized = True
            elif len(clean_clause_cache) < 1024:
                clean_clause_cache.add(clause_str)
        if boundary_sanitized:
            s_ctx_before = ""
            s_ctx_after = ""

        local_before = _join_clause(
            raw_rl["context_before"][-24:],
            s_ctx_before[-24:],
            raw_rl["before_text"],
            s_before,
            raw_rl["context_after"][:24],
            s_ctx_after[:24],
        )
        local_after = _join_clause(
            raw_rl["context_before"][-24:],
            s_ctx_before[-24:],
            raw_rl["after_text"],
            s_after,
            raw_rl["context_after"][:24],
            s_ctx_after[:24],
        )

        is_wb_cell = fmt == "xlsx" and str(raw_rl.get("part") or "").lower().startswith("xl/revisions/")
        numeric_shift = _detect_commercial_value_shift(s_before, s_after, raw_rl["kind"], is_wb_cell, local_before, local_after)
        polarity_flip = _detect_obligation_polarity_flip(s_before, s_after, safe_before_clause, safe_after_clause)

        risk_flags: list[str] = []
        if numeric_shift:
            material_numeric_shifts_count += 1
            risk_flags.append("SOPHON-REDLINE-003")
            push_finding(
                "SOPHON-REDLINE-003",
                "high",
                anchor,
                f"Material {numeric_shift['category']} redline change by {s_author or '(anonymous)'}: {numeric_shift['magnitude_note']}",
                {
                    "change_kind": raw_rl["kind"],
                    "author": s_author or "(anonymous)",
                    "magnitude_note": numeric_shift["magnitude_note"],
                },
            )
        if polarity_flip:
            obligation_polarity_flips_count += 1
            risk_flags.append("SOPHON-REDLINE-004")
            push_finding(
                "SOPHON-REDLINE-004",
                "critical",
                anchor,
                f"Obligation polarity flip ({polarity_flip['flip_label']}, {polarity_flip['direction']}) by {s_author or '(anonymous)'}",
                {
                    "change_kind": raw_rl["kind"],
                    "author": s_author or "(anonymous)",
                    "flip_id": polarity_flip["flip_id"],
                    "direction": polarity_flip["direction"],
                },
            )

        track_author(s_author, "redlines")
        if s_sec_author:
            track_author(s_sec_author, "redlines")

        if len(redlines) < _MAX_REDLINE_EVENTS:
            entry: dict[str, Any] = {
                "id": f"RL-{len(redlines) + 1:03d}",
                "kind": raw_rl["kind"],
                "anchor": anchor,
                "author": s_author or "(anonymous)",
            }
            if s_sec_author:
                entry["secondary_author"] = s_sec_author
            entry.update(
                {
                    "date": s_date,
                    "before_text": s_before,
                    "after_text": s_after,
                    "context_before": s_ctx_before,
                    "context_after": s_ctx_after,
                    "nested": bool(raw_rl.get("nested")),
                    "risk_flags": risk_flags,
                }
            )
            if numeric_shift:
                entry["numeric_shift"] = numeric_shift
            if polarity_flip:
                entry["polarity_flip"] = polarity_flip
            redlines.append(entry)

    formatting_changes: list[dict[str, Any]] = []
    for raw_fc in state["raw_formatting_changes"]:
        anchor = sanitize_anchor_tracked(raw_fc["anchor"], f"formatting change ({raw_fc['change_element']})")
        rec = make_sec_recorder(anchor, f"formatting change ({raw_fc['change_element']})")
        s_author = sanitize_field_cached(raw_fc["author"], rec, 80)
        s_date = _normalize_sanitized_date(raw_fc.get("date", ""), inj_counter, pii_counter, rec) if raw_fc.get("date") else ""
        track_author(s_author, "formatting_changes")
        if len(formatting_changes) < _MAX_REDLINE_EVENTS:
            formatting_changes.append(
                {
                    "id": f"FC-{len(formatting_changes) + 1:03d}",
                    "element": raw_fc["change_element"],
                    "anchor": anchor,
                    "author": s_author or "(anonymous)",
                    "date": s_date,
                }
            )

    total_content_redlines = len(state["raw_redlines"])
    total_formatting_changes = len(state["raw_formatting_changes"])
    total_tracked_changes = total_content_redlines + total_formatting_changes

    if total_tracked_changes > 0:
        sev = "high" if (total_content_redlines > 0 or pol == "signoff_gate") else "medium"
        first_anchor = (
            redlines[0]["anchor"]
            if redlines
            else (formatting_changes[0]["anchor"] if formatting_changes else "document:revisions")
        )
        push_finding(
            "SOPHON-REDLINE-001",
            sev,
            first_anchor,
            f"{total_tracked_changes} unaccepted tracked change(s) remain ({total_content_redlines} content edit(s), {total_formatting_changes} formatting edit(s)).",
        )

    comments: list[dict[str, Any]] = []
    unresolved_comments_count = 0
    resolved_comments_count = 0

    for raw_c in state["raw_comments"]:
        anchor = sanitize_anchor_tracked(raw_c["anchor"], f"review {raw_c['kind']}")
        rec = make_sec_recorder(anchor, f"review {raw_c['kind']}")
        s_source_id, _, _ = _sanitize_redline_field(raw_c.get("id", ""), inj_counter, pii_counter, rec, 64)
        s_parent_id, _, _ = _sanitize_redline_field(raw_c.get("parent_id", ""), inj_counter, pii_counter, rec, 64)
        s_author, _, _ = _sanitize_redline_field(raw_c["author"], inj_counter, pii_counter, rec, 80)
        s_date = _normalize_sanitized_date(raw_c.get("date", ""), inj_counter, pii_counter, rec)
        s_quote, _, _ = _sanitize_redline_field(raw_c["anchored_quote"], inj_counter, pii_counter, rec, _MAX_ANCHOR_QUOTE_CP)
        s_text, _, _ = _sanitize_redline_field(raw_c["text"], inj_counter, pii_counter, rec, _MAX_FIELD_CP)

        if raw_c["resolved"]:
            resolved_comments_count += 1
            track_author(s_author, "resolved_comments")
        else:
            unresolved_comments_count += 1
            track_author(s_author, "open_comments")

        if (include_resolved_comments or not raw_c["resolved"]) and len(comments) < _MAX_COMMENTS:
            comments.append(
                {
                    "id": f"CM-{len(comments) + 1:03d}",
                    "source_id": s_source_id,
                    "parent_id": s_parent_id,
                    "kind": raw_c["kind"],
                    "anchor": anchor,
                    "author": s_author or "(anonymous)",
                    "date": s_date,
                    "resolved": bool(raw_c["resolved"]),
                    "anchored_quote": s_quote,
                    "text": s_text,
                }
            )

    if unresolved_comments_count > 0:
        first_open = next((c for c in comments if not c["resolved"]), None)
        push_finding(
            "SOPHON-REDLINE-002",
            "high" if pol == "signoff_gate" else "medium",
            first_open["anchor"] if first_open else "document:comments",
            f"{unresolved_comments_count} unresolved review comment(s) / annotation(s) remain open ({resolved_comments_count} resolved).",
        )

    authors_list = sorted(author_stats.values(), key=lambda a: a["author"])
    named_authors = [a for a in authors_list if a["author"] != "(anonymous)"]
    if len(named_authors) >= 2 and (total_tracked_changes > 0 or unresolved_comments_count > 0):
        push_finding(
            "SOPHON-REDLINE-005",
            "medium",
            "document:authors",
            f"{len(named_authors)} distinct reviewers left residual redlines or open comments ({', '.join(a['author'] for a in named_authors[:6])}).",
        )
    if anonymous_events_count > 0 and (total_tracked_changes > 0 or unresolved_comments_count > 0):
        push_finding(
            "SOPHON-REDLINE-005",
            "medium",
            "document:authors",
            f"{anonymous_events_count} tracked change(s) or comment(s) lack author attribution metadata.",
        )
    if fmt == "pdf" and state["pdf_incremental_revisions"] >= 1 and state["raw_comments"]:
        push_finding(
            "SOPHON-REDLINE-005",
            "medium",
            "pdf:revisions",
            f"PDF contains {state['pdf_eof_marker_count']} %%EOF markers ({state['pdf_incremental_revisions']} incremental revision update(s) suspected) alongside {len(state['raw_comments'])} review annotation(s).",
        )
    if fmt == "pdf" and state["pdf_uninspected_streams"] > 0:
        push_finding(
            "SOPHON-REDLINE-005",
            "high" if pol == "signoff_gate" else "medium",
            "pdf:streams",
            f"{state['pdf_uninspected_streams']} PDF stream(s) used unsupported/multi-stage filters or exceeded stream inflation limits; verify annotations manually.",
        )

    sanitized_previews_all: list[dict[str, str]] = []
    for p in state["raw_previews"]:
        p_anchor = _defang_redline_anchor(p["anchor"])
        p_rec = make_sec_recorder(p_anchor, "changed paragraph context") if p_anchor not in anchors_with_sec_hit else None
        s_acc, _, _ = _sanitize_redline_field(p["accept_all"], inj_counter, pii_counter, p_rec, _MAX_FIELD_CP * 2)
        s_rej, _, _ = _sanitize_redline_field(p["reject_all"], inj_counter, pii_counter, p_rec, _MAX_FIELD_CP * 2)
        sanitized_previews_all.append({"anchor": p_anchor, "accept_all": s_acc, "reject_all": s_rej})

    changed_paragraph_previews: list[dict[str, str]] = []
    preview_tokens_used = 0
    previews_truncated = False
    if include_previews and sanitized_previews_all:
        entry_overhead = 12
        for p in sanitized_previews_all:
            avail_for_content = max_tok - preview_tokens_used - entry_overhead
            if avail_for_content < 16:
                previews_truncated = True
                break
            half = max(8, avail_for_content // 2)
            acc_out = _truncate_by_token_budget(p["accept_all"], half)
            rem_for_rej = max(8, avail_for_content - estimate_tokens(acc_out))
            rej_out = _truncate_by_token_budget(p["reject_all"], rem_for_rej)
            if acc_out != p["accept_all"] or rej_out != p["reject_all"]:
                previews_truncated = True
            entry_tokens = estimate_tokens(acc_out) + estimate_tokens(rej_out) + entry_overhead
            if preview_tokens_used + entry_tokens > max_tok:
                tight = max(4, (max_tok - preview_tokens_used - entry_overhead) // 2)
                if tight < 6:
                    previews_truncated = True
                    break
                acc_out = _truncate_by_token_budget(p["accept_all"], tight)
                rej_out = _truncate_by_token_budget(p["reject_all"], tight)
                entry_tokens = estimate_tokens(acc_out) + estimate_tokens(rej_out) + entry_overhead
                if preview_tokens_used + entry_tokens > max_tok:
                    previews_truncated = True
                    break
                previews_truncated = True
            preview_tokens_used += entry_tokens
            changed_paragraph_previews.append(
                {
                    "anchor": p["anchor"],
                    "accept_all": acc_out,
                    "reject_all": rej_out,
                }
            )

    penalty = 0
    penalty += min(50, obligation_polarity_flips_count * 25)
    penalty += min(50, sensitive_or_injection_hits * 25)
    penalty += min(36, material_numeric_shifts_count * 18)
    if total_content_redlines > 0:
        penalty += min(25, 10 + max(0, total_content_redlines - 1) * 2)
    elif total_formatting_changes > 0:
        penalty += 5
    if unresolved_comments_count > 0:
        penalty += min(20, 8 + max(0, unresolved_comments_count - 1) * 2)
    hygiene_count = findings_by_rule.get("SOPHON-REDLINE-005", 0)
    if hygiene_count > 0:
        penalty += min(10, hygiene_count * 5)
    score = max(0, 100 - penalty)

    has_critical = any(f["severity"] == "critical" for f in findings)
    has_high = any(f["severity"] == "high" for f in findings)
    verdict = "NO_REVIEW_ARTIFACTS_DETECTED"
    if has_critical or has_high:
        verdict = "REVIEW_BLOCKERS_DETECTED"
    elif pol == "signoff_gate" and (total_tracked_changes > 0 or unresolved_comments_count > 0):
        verdict = "REVIEW_BLOCKERS_DETECTED"
    elif total_tracked_changes > 0 or unresolved_comments_count > 0 or hygiene_count > 0:
        verdict = "REVIEW_REQUIRED"

    status = "clean" if verdict == "NO_REVIEW_ARTIFACTS_DETECTED" else ("review_required" if verdict == "REVIEW_REQUIRED" else "blockers_detected")

    markdown_digest = ""
    if include_markdown_digest:
        lines = [
            f'<!-- BEGIN_SOPHON_REDLINE_REPORT sha256="{etag[:16]}" format="{fmt}" policy="{pol}" verdict="{verdict}" score="{score}" -->',
            f"# Document Redline & Review-Comment Audit ({verdict} · {score}/100)",
            f"- **Format**: `{fmt}` · **Tracked Changes**: {total_tracked_changes} ({total_content_redlines} content, {total_formatting_changes} formatting) · **Open Comments**: {unresolved_comments_count} ({resolved_comments_count} resolved)",
            f"- **Material Commercial Shifts**: {material_numeric_shifts_count} · **Obligation Polarity Flips**: {obligation_polarity_flips_count} · **PII/Injection Neutralized**: {sensitive_or_injection_hits}",
            f"- **Notice**: {REDLINE_DISCLAIMER}",
        ]
        if findings:
            lines.extend(["", "## Findings"])
            for f in findings[:25]:
                lines.append(f"- [{f['severity'].upper()}] `{f['rule_id']}` (`{f['anchor']}`): {f['message']}")
        if redlines:
            lines.extend(["", "## Tracked Redlines"])
            for rl in redlines[:30]:
                flags = f" [{', '.join(rl['risk_flags'])}]" if rl["risk_flags"] else ""
                dt_part = f" · {rl['date']}" if rl["date"] else ""
                lines.append(
                    f"- **{rl['id']}** (`{rl['kind']}` · `{rl['anchor']}` · {rl['author']}{dt_part}){flags}: ~~{rl['before_text'] or '(none)'}~~ -> **{rl['after_text'] or '(deleted)'}**"
                )
        if comments:
            lines.extend(["", "## Review Comments & Annotations"])
            for c in comments[:30]:
                st = "RESOLVED" if c["resolved"] else "OPEN"
                q = f' on "{c["anchored_quote"]}"' if c["anchored_quote"] else ""
                dt_part = f" · {c['date']}" if c["date"] else ""
                lines.append(f"- **{c['id']}** [{st}] (`{c['anchor']}` · {c['author']}{dt_part}){q}: {c['text']}")
        lines.append("<!-- END_SOPHON_REDLINE_REPORT -->")
        markdown_digest = "\n".join(lines)

    return {
        "engine_version": REDLINE_ENGINE_VERSION,
        "valid_document": True,
        "format": fmt,
        "bytes": len(raw),
        "etag_sha256": etag,
        "policy": pol,
        "verdict": verdict,
        "status": status,
        "manual_review_required": True,
        "review_hygiene_score": score,
        "zero_echo_masked": True,
        "zero_reinjection_neutralized": True,
        "untrusted_data_notice": UNTRUSTED_NOTICE,
        "disclaimer": REDLINE_DISCLAIMER,
        "inspection_coverage": {
            "supported_format": True,
            "processing_complete": state["pdf_uninspected_streams"] == 0 and not state["xml_cap_exceeded"],
            "uninspected_streams": state["pdf_uninspected_streams"],
            "truncated": (
                previews_truncated
                or len(state["raw_redlines"]) > _MAX_REDLINE_EVENTS
                or len(state["raw_comments"]) > _MAX_COMMENTS
                or len(findings) >= _MAX_FINDINGS
            ),
        },
        "preview_budget": {
            "requested_tokens": max_tok,
            "estimated_tokens": preview_tokens_used,
            "truncated": previews_truncated,
        },
        "summary": {
            "tracked_changes_count": total_tracked_changes,
            "content_redlines_count": total_content_redlines,
            "formatting_changes_count": total_formatting_changes,
            "comments_total": len(state["raw_comments"]),
            "unresolved_comments_count": unresolved_comments_count,
            "resolved_comments_count": resolved_comments_count,
            "material_numeric_shifts_count": material_numeric_shifts_count,
            "obligation_polarity_flips_count": obligation_polarity_flips_count,
            "sensitive_or_injection_hits_count": sensitive_or_injection_hits,
            "authors_count": len(authors_list),
            "anonymous_events_count": anonymous_events_count,
            "eof_marker_count": state["pdf_eof_marker_count"],
            "pdf_incremental_revisions": state["pdf_incremental_revisions"],
            "incremental_update_suspected": state["pdf_eof_marker_count"] > 1,
            "findings_by_rule": findings_by_rule,
        },
        "authors": authors_list,
        "findings": findings,
        "redlines": redlines,
        "formatting_changes": formatting_changes,
        "comments": comments,
        "changed_paragraph_previews": changed_paragraph_previews,
        "markdown_digest": markdown_digest,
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


def _escape_md_code(text: str) -> str:
    out: list[str] = []
    for ch in str(text or ""):
        cp = ord(ch)
        if (
            (0xE0000 <= cp <= 0xE007F)
            or (0xFE00 <= cp <= 0xFE0F)
            or (0xE0100 <= cp <= 0xE01EF)
            or (0x202A <= cp <= 0x202E)
            or (0x2066 <= cp <= 0x2069)
            or (0x200B <= cp <= 0x200F)
            or (0x2060 <= cp <= 0x2064)
            or cp in (0x061C, 0x00AD, 0x034F, 0x180E, 0xFEFF, 0x2028, 0x2029)
            or (0x80 <= cp <= 0x9F)
        ):
            continue
        if cp < 0x20 or cp == 0x7F or ch in "`|<>[]&":
            out.append("_")
        else:
            out.append(ch)
    return "".join(out)


def _collect_files(targets: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()

    def walk_dir(dir_abs: str) -> None:
        with os.scandir(dir_abs) as it:
            entries = sorted(it, key=lambda e: e.name)
        for ent in entries:
            if ent.is_symlink():
                continue
            full = os.path.join(dir_abs, ent.name)
            if ent.is_dir(follow_symlinks=False):
                if ent.name in _SKIP_DIRS:
                    continue
                walk_dir(full)
            elif ent.is_file(follow_symlinks=False) and _DOC_EXT_RE.search(ent.name) and full not in seen:
                seen.add(full)
                out.append(full)

    for t in targets:
        abs_p = os.path.abspath(t)
        if not os.path.exists(abs_p):
            raise ValueError(f"Cannot access '{t}': path does not exist")
        if os.path.isdir(abs_p):
            walk_dir(abs_p)
        elif os.path.isfile(abs_p):
            if not _DOC_EXT_RE.search(abs_p):
                raise ValueError(f"Unsupported explicit file extension: '{t}' (expected .docx/.xlsx/.pptx/.pdf)")
            if abs_p not in seen:
                seen.add(abs_p)
                out.append(abs_p)
        else:
            raise ValueError(f"Unsupported target type: '{t}'")
    return out


def _build_sarif_report(file_results: list[dict[str, Any]]) -> dict[str, Any]:
    sarif_results: list[dict[str, Any]] = []
    for r in file_results:
        uri = _safe_sarif_uri(r["abs_file"])
        for f in r["report"].get("findings") or []:
            sev = f.get("severity")
            level = "error" if sev in ("critical", "high") else ("warning" if sev == "medium" else "note")
            sarif_results.append(
                {
                    "ruleId": f["rule_id"],
                    "level": level,
                    "message": {"text": defang_untrusted_text(f["message"], 280)},
                    "locations": [
                        {
                            "physicalLocation": {"artifactLocation": {"uri": uri}},
                            "logicalLocations": [{"name": _defang_redline_anchor(f["anchor"]), "kind": "document-anchor"}],
                        }
                    ],
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sophon-doc-redline",
                        "version": REDLINE_ENGINE_VERSION,
                        "informationUri": "https://cueoffice.ai/docs/cli",
                        "rules": SARIF_REDLINE_RULES,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def _format_summary_markdown(file_results: list[dict[str, Any]], policy: str) -> str:
    lines = [
        f"### Sophon Document Redline & Review-Comment Audit (`policy={policy}`)",
        "",
        "| Document | Verdict | Score | Tracked Changes | Open Comments | Value Shifts | Polarity Flips | Security Hits |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in file_results:
        s = r["report"].get("summary") or {}
        lines.append(
            f"| `{_escape_md_code(r['file'])}` | **{r['report']['verdict']}** | {r['report']['review_hygiene_score']}/100 | {s.get('tracked_changes_count', 0)} | {s.get('unresolved_comments_count', 0)} | {s.get('material_numeric_shifts_count', 0)} | {s.get('obligation_polarity_flips_count', 0)} | {s.get('sensitive_or_injection_hits_count', 0)} |"
        )
    lines.append("")
    return "\n".join(lines)


def _validate_output_path(flag_name: str, val: str) -> str:
    if not val:
        raise ValueError(f"Missing path for {flag_name}")
    if val.startswith("-"):
        raise ValueError(f"Invalid path for {flag_name} (looks like a flag): '{val}'")
    if "\r" in val or "\n" in val or "\x00" in val:
        raise ValueError(f"{flag_name} must not contain newline or NUL characters.")
    return val


def main(argv: list[str] | None = None) -> int:
    from ._cli_meta import handle_standalone_version_flag
    _ver_rc = handle_standalone_version_flag(list(sys.argv[1:] if argv is None else argv), "sophon-doc-redline")
    if _ver_rc is not None:
        return _ver_rc
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    usage = (
        f"sophon-doc-redline v{REDLINE_ENGINE_VERSION} — Offline Document Redline, Track-Changes & Review-Comment Audit CLI\n\n"
        "Usage:\n  sophon-doc-redline [options] <file-or-dir...>\n\n"
        "Options:\n"
        "  --policy <PROFILE>           review_audit (default) or signoff_gate\n"
        "  --fail-on <LEVEL>            block (default), review, or none\n"
        "  --max-preview-tokens <N>     Accept-all vs reject-all preview token budget (128..8000, default 1200)\n"
        "  --no-previews                Omit changed-paragraph accept_all/reject_all previews\n"
        "  --no-resolved-comments       Omit resolved comments from comments[] output\n"
        "  --markdown-out <PATH>        Write fenced markdown_digest (single-file mode) to PATH\n"
        "  --sarif <PATH>               Write OASIS SARIF 2.1.0 report (Zero-Echo & Zero-Reinjection)\n"
        "  --summary-file <PATH>        Append Markdown audit table (e.g. $GITHUB_STEP_SUMMARY)\n"
        "  --allow-empty                Exit 0 when target directories contain 0 matching documents\n"
        "  --json                       Emit machine-readable JSON (default)\n"
        "  -h, --help                   Show this help (only when passed alone)\n"
    )
    if raw_argv in (["-h"], ["--help"]):
        sys.stdout.write(usage)
        return 0

    policy = "review_audit"
    fail_on = "block"
    max_preview_tokens = _DEFAULT_MAX_PREVIEW_TOKENS
    include_previews = True
    include_resolved_comments = True
    markdown_out = ""
    sarif_path = ""
    summary_file = ""
    allow_empty = False
    targets: list[str] = []

    positional_only = False
    i = 0
    try:
        while i < len(raw_argv):
            tok = raw_argv[i]
            if not positional_only and tok == "--":
                positional_only = True
                i += 1
                continue
            if not positional_only and tok in ("-h", "--help"):
                raise ValueError("-h/--help cannot be combined with other options or targets.")
            if not positional_only and tok.startswith("-"):
                if "=" in tok:
                    flag, eq_val = tok.split("=", 1)
                else:
                    flag, eq_val = tok, None

                def _take() -> str:
                    nonlocal i
                    if eq_val is not None:
                        return eq_val
                    i += 1
                    return raw_argv[i] if i < len(raw_argv) else ""

                if flag == "--policy":
                    v = _take()
                    if v not in VALID_REDLINE_POLICIES:
                        raise ValueError(f"Invalid --policy '{v}'")
                    policy = v
                elif flag == "--fail-on":
                    v = _take()
                    if v not in ("block", "review", "none"):
                        raise ValueError(f"Invalid --fail-on '{v}'")
                    fail_on = v
                elif flag == "--max-preview-tokens":
                    v = _take()
                    if not (v and v.isascii() and v.isdigit()):
                        raise ValueError(f"Invalid --max-preview-tokens '{v}'")
                    max_preview_tokens = int(v)
                elif flag == "--no-previews" and eq_val is None:
                    include_previews = False
                elif flag == "--no-resolved-comments" and eq_val is None:
                    include_resolved_comments = False
                elif flag == "--markdown-out":
                    markdown_out = _validate_output_path("--markdown-out", _take())
                elif flag == "--sarif":
                    sarif_path = _validate_output_path("--sarif", _take())
                elif flag == "--summary-file":
                    summary_file = _validate_output_path("--summary-file", _take())
                elif flag == "--allow-empty" and eq_val is None:
                    allow_empty = True
                elif flag == "--json" and eq_val is None:
                    pass
                else:
                    raise ValueError(f"Unknown option: {tok}")
            else:
                targets.append(tok)
            i += 1
    except ValueError as exc:
        sys.stderr.write(f"sophon-doc-redline: {exc}\n")
        return 2

    if not targets:
        sys.stderr.write("sophon-doc-redline: At least one file or directory target is required.\n")
        return 2

    try:
        files = _collect_files(targets)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"sophon-doc-redline: {exc}\n")
        return 2

    gh_output = os.environ.get("GITHUB_OUTPUT", "")

    if not files:
        if allow_empty:
            try:
                if sarif_path:
                    out_p = Path(sarif_path).resolve()
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    out_p.write_text(json.dumps(_build_sarif_report([]), indent=2) + "\n", encoding="utf-8")
                if summary_file:
                    out_p = Path(summary_file).resolve()
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    with out_p.open("a", encoding="utf-8") as fh:
                        fh.write(_format_summary_markdown([], policy))
                if gh_output:
                    gh_lines = "checked-count=0\nfailed-count=0\nhighest-risk=NO_DOCUMENTS_CHECKED\n"
                    if sarif_path:
                        gh_lines += f"sarif-file={sarif_path}\n"
                    with open(gh_output, "a", encoding="utf-8") as fh:
                        fh.write(gh_lines)
            except (OSError, ValueError) as exc:
                sys.stderr.write(f"sophon-doc-redline: failed to write output file: {exc}\n")
                return 2
            sys.stdout.write(
                json.dumps(
                    {
                        "engine_version": REDLINE_ENGINE_VERSION,
                        "status": "NO_DOCUMENTS_CHECKED",
                        "checked_count": 0,
                        "failed_count": 0,
                        "results": [],
                    },
                    indent=2,
                )
                + "\n"
            )
            return 0
        sys.stderr.write("sophon-doc-redline: 0 matching documents found. Pass --allow-empty to permit empty directories.\n")
        return 2

    if markdown_out and len(files) != 1:
        sys.stderr.write("sophon-doc-redline: --markdown-out requires exactly 1 target document.\n")
        return 2

    def _read_regular_file_bounded(fp_str: str) -> tuple[bytes | None, int | None, str | None]:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(fp_str, flags)
        except OSError as exc:
            return None, None, str(exc)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None, None, "Target is not a regular file (symlink/FIFO/device rejected)."
            if st.st_size > _MAX_DOC_BYTES:
                return None, st.st_size, None
            chunks: list[bytes] = []
            total = 0
            while True:
                buf_chunk = os.read(fd, 65536)
                if not buf_chunk:
                    break
                total += len(buf_chunk)
                if total > _MAX_DOC_BYTES:
                    return None, total, None
                chunks.append(buf_chunk)
            return b"".join(chunks), total, None
        except OSError as exc:
            return None, None, str(exc)
        finally:
            os.close(fd)

    file_results: list[dict[str, Any]] = []
    failed_count = 0
    error_count = 0

    for fp in files:
        raw_bytes, size_seen, read_err = _read_regular_file_bounded(fp)
        if read_err is not None:
            error_count += 1
            sys.stderr.write(f"[ERROR] {_display_rel_path(fp)}: {read_err}\n")
            continue
        if raw_bytes is None:
            error_count += 1
            fc = _build_fail_closed_result(
                "pdf" if fp.lower().endswith(".pdf") else "ooxml",
                int(size_seen or 0),
                "",
                policy,
                f"File exceeds {_MAX_DOC_BYTES}-byte offline audit cap; fail-closed.",
            )
            breached_over = fail_on != "none"
            if breached_over:
                failed_count += 1
            file_results.append({"file": _display_rel_path(fp), "abs_file": fp, "breached": breached_over, "report": fc})
            sys.stderr.write(f"[ERROR] {_display_rel_path(fp)}: exceeds {_MAX_DOC_BYTES}-byte limit\n")
            continue

        report = audit_document_revisions_bytes(
            raw_bytes,
            policy=policy,
            include_previews=include_previews,
            max_preview_tokens=max_preview_tokens,
            include_markdown_digest=True,
            include_resolved_comments=include_resolved_comments,
        )
        if not report["valid_document"]:
            error_count += 1
        breached = False
        if fail_on == "block":
            breached = report["verdict"] == "REVIEW_BLOCKERS_DETECTED"
        elif fail_on == "review":
            breached = report["verdict"] in ("REVIEW_BLOCKERS_DETECTED", "REVIEW_REQUIRED")
        if breached:
            failed_count += 1
        file_results.append({"file": _display_rel_path(fp), "abs_file": fp, "breached": breached, "report": report})

    try:
        if sarif_path:
            out_p = Path(sarif_path).resolve()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(_build_sarif_report(file_results), indent=2) + "\n", encoding="utf-8")
        if summary_file:
            out_p = Path(summary_file).resolve()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            with out_p.open("a", encoding="utf-8") as fh:
                fh.write(_format_summary_markdown(file_results, policy))
        if markdown_out and len(file_results) == 1 and file_results[0]["report"].get("markdown_digest"):
            out_p = Path(markdown_out).resolve()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(file_results[0]["report"]["markdown_digest"] + "\n", encoding="utf-8")
        if gh_output:
            highest_risk = "blockers_detected" if error_count > 0 else "clean"
            for r in file_results:
                if r["report"]["status"] == "blockers_detected":
                    highest_risk = "blockers_detected"
                    break
                if r["report"]["status"] == "review_required" and highest_risk != "blockers_detected":
                    highest_risk = "review_required"
            gh_lines = f"checked-count={len(file_results)}\nfailed-count={failed_count}\nhighest-risk={highest_risk}\n"
            if sarif_path:
                gh_lines += f"sarif-file={sarif_path}\n"
            with open(gh_output, "a", encoding="utf-8") as fh:
                fh.write(gh_lines)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"sophon-doc-redline: failed to write output file: {exc}\n")
        return 2

    public_results = [{"file": r["file"], "breached": r["breached"], "report": r["report"]} for r in file_results]
    if len(public_results) == 1:
        output: dict[str, Any] = {"file": public_results[0]["file"], "breached": public_results[0]["breached"], **public_results[0]["report"]}
    else:
        output = {
            "engine_version": REDLINE_ENGINE_VERSION,
            "policy": policy,
            "fail_on": fail_on,
            "checked_count": len(public_results),
            "failed_count": failed_count,
            "error_count": error_count,
            "results": public_results,
        }
    sys.stdout.write(json.dumps(output, indent=2) + "\n")
    if error_count > 0:
        return 2
    return 1 if failed_count > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
