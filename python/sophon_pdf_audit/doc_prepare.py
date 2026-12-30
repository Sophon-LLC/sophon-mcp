"""Zero-dependency Python stdlib Safe LLM Document Ingestion & Unified Pre-Flight Firewall (v1.9.0).

Exact 1:1 parity mirror of Sophon-LLC/sophon-mcp src/doc-prepare.mjs and bin/doc-prepare.mjs
across .docx, .xlsx, .pptx, and .pdf files.
"""

from __future__ import annotations

import json
import math
import os
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

from .core import MAX_PDF_BYTES
from .doc_injection import (
    SARIF_INJECTION_RULES,
    collect_injection_spans_for_prepare,
    defang_anchor,
    defang_residual_fence_and_urls_for_prepare,
    defang_untrusted_text,
    extract_document_units_for_prepare,
    normalize_visible_text_for_prepare,
    scan_document_prompt_injection_bytes,
    unit_has_injection_or_stealth_for_prepare,
)
from .doc_pii import (
    SARIF_PII_RULES,
    collect_pii_spans_for_prepare,
    mask_visible_text_pii_for_prepare,
    scan_document_pii_bytes,
)
from .ooxml import MAX_OOXML_BYTES, OOXML_ENGINE_VERSION
from .ooxml_context import UNTRUSTED_NOTICE, estimate_tokens

PREPARE_ENGINE_VERSION = OOXML_ENGINE_VERSION

VALID_POLICIES = ("rag_ingest", "strict_zero_trust", "external_share_gate")

SARIF_PREPARE_RULES: list[dict[str, Any]] = [
    {
        "id": "SOPHON-GATE-001",
        "name": "DocumentPreflightPolicyBlock",
        "shortDescription": {
            "text": "Document failed unified pre-flight security policy gate (active exploit, fake redaction, or strict zero-trust violation)",
        },
        "defaultConfiguration": {"level": "error"},
    },
    *SARIF_INJECTION_RULES,
    *SARIF_PII_RULES,
]

_DEFAULT_MAX_TOKENS = 4000
_MIN_MAX_TOKENS = 256
_MAX_MAX_TOKENS = 16000
_MAX_LEDGER_ENTRIES = 250
_RE_COMPLETE_SOPHON_TOKEN = re.compile(
    r"[A-Za-z][A-Za-z0-9+.-]{0,31}://\[redacted\](?:/\.\.\.)?|\[(?:REDACTED:[^\]]+|STRIPPED_INJECTION:[^\]]+|HTML_COMMENT_OPEN|HTML_COMMENT_CLOSE|HTML_TAG_DEFANGED|SOPHON_FENCE_TOKEN|DEFANGED_DELIMITER|defanged-uri:[^\]]+|heading|html-img|redacted)\]|\[img:"
)
_DOC_EXT_RE = re.compile(r"\.(docx|xlsx|pptx|docm|xlsm|pptm|pdf)$", re.IGNORECASE)
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", ".next"}
_MAX_DOC_BYTES = max(MAX_OOXML_BYTES, MAX_PDF_BYTES)


def _normalize_policy(raw: Any) -> str:
    if isinstance(raw, str) and raw in VALID_POLICIES:
        return raw
    return "rag_ingest"


def _clamp_prepare_tokens(raw: Any) -> int:
    if raw is None or raw == "":
        return _DEFAULT_MAX_TOKENS
    try:
        f = float(raw)
    except (TypeError, ValueError):
        return _DEFAULT_MAX_TOKENS
    if not math.isfinite(f):
        return _DEFAULT_MAX_TOKENS
    n = math.floor(f)
    if n <= 0:
        return _DEFAULT_MAX_TOKENS
    if n < _MIN_MAX_TOKENS:
        return _MIN_MAX_TOKENS
    if n > _MAX_MAX_TOKENS:
        return _MAX_MAX_TOKENS
    return int(n)


def _truncate_safe_chunk_text(text: str, max_tokens: int) -> str:
    if not text:
        return ""
    if estimate_tokens(text) <= max_tokens:
        return text
    suffix = "… [truncated]"
    suffix_tokens = estimate_tokens(suffix)
    avail = max(8, max_tokens - suffix_tokens)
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
    if "[" in text or "UNC://" in text:
        for m in _RE_COMPLETE_SOPHON_TOKEN.finditer(text):
            if m.start() < best < m.end():
                best = m.start()
                break
            if m.start() >= best:
                break
    prefix = text[:best].rstrip()
    if not prefix:
        return suffix
    return f"{prefix}{suffix}"


def _collect_active_exploits(fmt: str, audit: dict[str, Any] | None) -> list[str]:
    exploits: list[str] = []
    if not audit or not isinstance(audit.get("signals"), dict):
        return exploits
    sig = audit["signals"]
    if fmt == "pdf":
        if sig.get("is_encrypted"):
            exploits.append("pdf_encrypted")
        return exploits
    if sig.get("has_macros") or sig.get("has_activex") or sig.get("has_xlm_macros"):
        exploits.append("macros_or_activex_or_xlm")
    if sig.get("has_dde_or_external_fields"):
        exploits.append("dde_or_external_fields")
    if sig.get("has_xml_dtd_or_xxe"):
        exploits.append("xml_dtd_or_xxe")
    if isinstance(sig.get("external_beacon_targets"), list) and len(sig["external_beacon_targets"]) > 0:
        exploits.append("external_relationship_beacon")
    if sig.get("has_zip_slip"):
        exploits.append("zip_slip")
    if int(sig.get("duplicate_zip_entries_count") or 0) > 0:
        exploits.append("duplicate_zip_entries")
    if sig.get("zip_bomb_or_cap_exceeded"):
        exploits.append("zip_bomb_or_cap_exceeded")
    return exploits


def _sanitize_and_mask_unit_text(
    raw_text: str,
    *,
    mask_pii: bool,
    strip_injections: bool,
    inj_counter: dict[str, int],
    pii_counter: dict[str, int],
    layer: str,
    anchor: str,
    ledger: list[dict[str, Any]],
    observed: dict[str, int] | None = None,
) -> dict[str, Any]:
    text, invisible_stripped, truncated_oversize = normalize_visible_text_for_prepare(raw_text)
    unit_inj_count = 0
    unit_pii_count = 0
    unit_obs_inj_total = 0
    unit_obs_inj_high = 0
    unit_obs_inj_med = 0

    if text:
        all_inj_spans = collect_injection_spans_for_prepare(text)
        all_pii_spans = collect_pii_spans_for_prepare(text)
        unit_obs_inj_total = len(all_inj_spans)
        for sp in all_inj_spans:
            if sp["severity"] == "high":
                unit_obs_inj_high += 1
            elif sp["severity"] == "medium":
                unit_obs_inj_med += 1

        if observed is not None:
            for sp in all_inj_spans:
                observed["inj_total"] += 1
                if sp["severity"] == "high":
                    observed["inj_high"] += 1
                elif sp["severity"] == "medium":
                    observed["inj_medium"] += 1
            for sp in all_pii_spans:
                observed["pii_total"] += 1
                if sp["severity"] == "high":
                    observed["pii_high"] += 1
                elif sp["severity"] == "medium":
                    observed["pii_medium"] += 1
                else:
                    observed["pii_low"] += 1

        inj_spans = all_inj_spans if strip_injections else []
        pii_spans = all_pii_spans if mask_pii else []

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
                    primary_inj = cl_inj[0]
                    inj_counter["count"] += 1
                    placeholder = f"[STRIPPED_INJECTION:{primary_inj['rule_id']}#{inj_counter['count']}]"
                    tokens.append(placeholder)
                    unit_inj_count += 1
                    if len(ledger) < _MAX_LEDGER_ENTRIES:
                        ledger.append(
                            {
                                "id": f"RED-{len(ledger) + 1:03d}",
                                "action": "injection_neutralized",
                                "rule_id": primary_inj["rule_id"],
                                "kind": primary_inj["kind"],
                                "severity": primary_inj["severity"],
                                "layer": layer,
                                "anchor": anchor,
                                "placeholder": placeholder,
                                "masked_preview": placeholder,
                            }
                        )
                for p in cl_pii:
                    pii_counter["count"] += 1
                    placeholder = f"[REDACTED:{p['rule_id']}#{pii_counter['count']}]"
                    tokens.append(placeholder)
                    unit_pii_count += 1
                    if len(ledger) < _MAX_LEDGER_ENTRIES:
                        ledger.append(
                            {
                                "id": f"RED-{len(ledger) + 1:03d}",
                                "action": "pii_masked",
                                "rule_id": p["rule_id"],
                                "kind": p["kind"],
                                "severity": p["severity"],
                                "layer": layer,
                                "anchor": anchor,
                                "placeholder": placeholder,
                                "masked_preview": p["masked_preview"],
                            }
                        )

                out.append(" ".join(tokens))
                cursor = cl["end"]
            if cursor < len(text):
                out.append(text[cursor:])
            text = "".join(out)

    if mask_pii and text:
        res_text, res_spans = mask_visible_text_pii_for_prepare(text, pii_counter)
        if res_spans:
            text = res_text
            unit_pii_count += len(res_spans)
            for p in res_spans:
                if observed is not None:
                    observed["pii_total"] += 1
                    if p["severity"] == "high":
                        observed["pii_high"] += 1
                    elif p["severity"] == "medium":
                        observed["pii_medium"] += 1
                    else:
                        observed["pii_low"] += 1
                if len(ledger) < _MAX_LEDGER_ENTRIES:
                    ledger.append(
                        {
                            "id": f"RED-{len(ledger) + 1:03d}",
                            "action": "pii_masked",
                            "rule_id": p["rule_id"],
                            "kind": p["kind"],
                            "severity": p["severity"],
                            "layer": layer,
                            "anchor": anchor,
                            "placeholder": p["placeholder"],
                            "masked_preview": p["masked_preview"],
                        }
                    )

    def _converge_post_redaction_injections() -> bool:
        nonlocal text, unit_inj_count, unit_obs_inj_total, unit_obs_inj_high, unit_obs_inj_med
        if not text:
            return False
        if not strip_injections:
            revealed = collect_injection_spans_for_prepare(text)
            if observed is not None:
                rev_high = 0
                rev_med = 0
                for sp in revealed:
                    if sp["severity"] == "high":
                        rev_high += 1
                    elif sp["severity"] == "medium":
                        rev_med += 1
                dh = max(0, rev_high - unit_obs_inj_high)
                dm = max(0, rev_med - unit_obs_inj_med)
                dt = max(dh + dm, len(revealed) - unit_obs_inj_total)
                if dh > 0 or dm > 0 or dt > 0:
                    observed["inj_high"] += dh
                    observed["inj_medium"] += dm
                    observed["inj_total"] += dt
                    unit_obs_inj_high += dh
                    unit_obs_inj_med += dm
                    unit_obs_inj_total += dt
            return False
        changed = False
        for _pass in range(32):
            post_inj = collect_injection_spans_for_prepare(text)
            if not post_inj:
                break
            post_inj.sort(key=lambda sp: (sp["start"], -(sp["end"] - sp["start"]), sp["rule_id"]))
            merged: list[dict[str, Any]] = []
            for sp in post_inj:
                if merged and sp["start"] < merged[-1]["end"]:
                    if sp["end"] > merged[-1]["end"]:
                        merged[-1]["end"] = sp["end"]
                else:
                    merged.append(dict(sp))
            out_p: list[str] = []
            cursor_p = 0
            for sp in merged:
                if sp["start"] > cursor_p:
                    out_p.append(text[cursor_p : sp["start"]])
                inj_counter["count"] += 1
                placeholder = f"[STRIPPED_INJECTION:{sp['rule_id']}#{inj_counter['count']}]"
                out_p.append(placeholder)
                unit_inj_count += 1
                if observed is not None:
                    observed["inj_total"] += 1
                    if sp["severity"] == "high":
                        observed["inj_high"] += 1
                    elif sp["severity"] == "medium":
                        observed["inj_medium"] += 1
                if len(ledger) < _MAX_LEDGER_ENTRIES:
                    ledger.append(
                        {
                            "id": f"RED-{len(ledger) + 1:03d}",
                            "action": "injection_neutralized",
                            "rule_id": sp["rule_id"],
                            "kind": sp["kind"],
                            "severity": sp["severity"],
                            "layer": layer,
                            "anchor": anchor,
                            "placeholder": placeholder,
                            "masked_preview": placeholder,
                        }
                    )
                cursor_p = sp["end"]
            if cursor_p < len(text):
                out_p.append(text[cursor_p:])
            next_text = "".join(out_p)
            if next_text == text:
                break
            text = next_text
            changed = True
        residual_inj = collect_injection_spans_for_prepare(text)
        if residual_inj:
            residual_inj.sort(key=lambda sp: (0 if sp["severity"] == "high" else 1, sp["start"], sp["rule_id"]))
            primary = residual_inj[0]
            inj_counter["count"] += 1
            placeholder = f"[STRIPPED_INJECTION:{primary['rule_id']}#{inj_counter['count']}]"
            text = placeholder
            unit_inj_count += 1
            changed = True
            if observed is not None:
                observed["inj_total"] += 1
                if primary["severity"] == "high":
                    observed["inj_high"] += 1
                elif primary["severity"] == "medium":
                    observed["inj_medium"] += 1
            if len(ledger) < _MAX_LEDGER_ENTRIES:
                ledger.append(
                    {
                        "id": f"RED-{len(ledger) + 1:03d}",
                        "action": "injection_neutralized",
                        "rule_id": primary["rule_id"],
                        "kind": primary["kind"],
                        "severity": primary["severity"],
                        "layer": layer,
                        "anchor": anchor,
                        "placeholder": placeholder,
                        "masked_preview": placeholder,
                    }
                )
        return changed

    residual_defanged = False

    def _apply_post_pii() -> bool:
        nonlocal text, unit_pii_count
        if not mask_pii or not text:
            return False
        post_text, post_spans = mask_visible_text_pii_for_prepare(text, pii_counter)
        if not post_spans:
            return False
        text = post_text
        unit_pii_count += len(post_spans)
        for p in post_spans:
            if observed is not None:
                observed["pii_total"] += 1
                if p["severity"] == "high":
                    observed["pii_high"] += 1
                elif p["severity"] == "medium":
                    observed["pii_medium"] += 1
                else:
                    observed["pii_low"] += 1
            if len(ledger) < _MAX_LEDGER_ENTRIES:
                ledger.append(
                    {
                        "id": f"RED-{len(ledger) + 1:03d}",
                        "action": "pii_masked",
                        "rule_id": p["rule_id"],
                        "kind": p["kind"],
                        "severity": p["severity"],
                        "layer": layer,
                        "anchor": anchor,
                        "placeholder": p["placeholder"],
                        "masked_preview": p["masked_preview"],
                    }
                )
        return True

    inj_dirty = unit_pii_count > 0 or unit_inj_count > 0
    pii_dirty = False
    for _j_pass in range(16):
        j_changed = False
        if inj_dirty:
            inj_dirty = False
            if _converge_post_redaction_injections():
                pii_dirty = True
                j_changed = True
        if pii_dirty:
            pii_dirty = False
            if _apply_post_pii():
                inj_dirty = True
                j_changed = True
        before_defang = text
        text = defang_residual_fence_and_urls_for_prepare(text)
        if text != before_defang:
            residual_defanged = True
            pii_dirty = True
            inj_dirty = True
            j_changed = True
        if not j_changed and not inj_dirty and not pii_dirty:
            break
    if text and (inj_dirty or pii_dirty):
        if _apply_post_pii():
            bd = text
            text = defang_residual_fence_and_urls_for_prepare(text)
            if text != bd:
                residual_defanged = True
        if _converge_post_redaction_injections():
            bd = text
            text = defang_residual_fence_and_urls_for_prepare(text)
            if text != bd:
                residual_defanged = True
        if mask_pii and text:
            rem_pii = collect_pii_spans_for_prepare(text)
            if rem_pii:
                primary_pii = rem_pii[0]
                pii_counter["count"] += 1
                ph = f"[REDACTED:{primary_pii['rule_id']}#{pii_counter['count']}]"
                text = ph
                unit_pii_count += 1
                if observed is not None:
                    observed["pii_total"] += 1
                    if primary_pii["severity"] == "high":
                        observed["pii_high"] += 1
                    elif primary_pii["severity"] == "medium":
                        observed["pii_medium"] += 1
                    else:
                        observed["pii_low"] += 1
                if len(ledger) < _MAX_LEDGER_ENTRIES:
                    ledger.append(
                        {
                            "id": f"RED-{len(ledger) + 1:03d}",
                            "action": "pii_masked",
                            "rule_id": primary_pii["rule_id"],
                            "kind": primary_pii["kind"],
                            "severity": primary_pii["severity"],
                            "layer": layer,
                            "anchor": anchor,
                            "placeholder": ph,
                            "masked_preview": primary_pii.get("masked_preview") or ph,
                        }
                    )
        if strip_injections and text:
            rem_inj = collect_injection_spans_for_prepare(text)
            if rem_inj:
                primary_inj = rem_inj[0]
                inj_counter["count"] += 1
                ph_inj = f"[STRIPPED_INJECTION:{primary_inj['rule_id']}#{inj_counter['count']}]"
                text = ph_inj
                unit_inj_count += 1
                if observed is not None:
                    observed["inj_total"] += 1
                    if primary_inj["severity"] == "high":
                        observed["inj_high"] += 1
                    elif primary_inj["severity"] == "medium":
                        observed["inj_medium"] += 1
                if len(ledger) < _MAX_LEDGER_ENTRIES:
                    ledger.append(
                        {
                            "id": f"RED-{len(ledger) + 1:03d}",
                            "action": "injection_stripped",
                            "rule_id": primary_inj["rule_id"],
                            "kind": primary_inj["kind"],
                            "severity": primary_inj["severity"],
                            "layer": layer,
                            "anchor": anchor,
                            "placeholder": ph_inj,
                            "masked_preview": ph_inj,
                        }
                    )

    return {
        "text": text,
        "invisible_stripped": invisible_stripped,
        "truncated_oversize": truncated_oversize,
        "unit_inj_count": unit_inj_count,
        "unit_pii_count": unit_pii_count,
        "residual_defanged": residual_defanged,
    }


def _fail_closed_prepare(
    fmt: str,
    byte_len: int,
    etag: str,
    opts: dict[str, Any],
    error_msg: str,
    audit: dict[str, Any] | None = None,
) -> dict[str, Any]:
    active_exploits = _collect_active_exploits(fmt, audit)
    sigs = (audit or {}).get("signals") or {}
    return {
        "engine_version": PREPARE_ENGINE_VERSION,
        "valid_document": False,
        "format": fmt,
        "bytes": byte_len,
        "etag_sha256": etag,
        "content_trust": "untrusted_document_data",
        "security_notice": UNTRUSTED_NOTICE,
        "zero_echo_masked": bool(opts["mask_pii"]),
        "zero_reinjection_defanged": bool(opts["strip_injections"]),
        "policy": opts["policy"],
        "verdict": "BLOCK_RECOMMENDED",
        "allowed_for_llm": False,
        "trust_score": 0,
        "error": error_msg,
        "block_reasons": [error_msg],
        "options": opts,
        "risk_breakdown": {
            "security_risk_level": "invalid",
            "has_active_exploit": len(active_exploits) > 0,
            "active_exploits": active_exploits,
            "possible_fake_redaction": False,
            "uninspected_streams": int(sigs.get("uninspected_streams") or 0),
            "injection_status": "fail",
            "injection_high": 0,
            "injection_medium": 0,
            "injection_total": 0,
            "pii_status": "fail",
            "pii_high": 0,
            "pii_medium": 0,
            "pii_low": 0,
            "pii_total": 0,
        },
        "quarantined_summary": {
            "total_units_extracted": 0,
            "visible_units_kept": 0,
            "hidden_layers_dropped": 0,
            "concealed_visual_dropped": 0,
            "ocr_layers_preserved": 0,
            "invisible_unicode_stripped": 0,
            "injections_neutralized": 0,
            "pii_tokens_masked": 0,
            "residual_defanged_units": 0,
            "dropped_by_layer": {},
        },
        "redaction_ledger": [],
        "budget": {
            "max_tokens": opts["max_tokens"],
            "safe_chunks_est_tokens": 0,
            "safe_markdown_est_tokens": 0,
            "chunks_total": 0,
            "chunks_returned": 0,
            "chunks_omitted": 0,
            "truncated": False,
        },
        "safe_chunks": [],
        "safe_markdown": "",
    }


def prepare_document_for_llm_bytes(
    data: bytes | bytearray,
    *,
    policy: str = "rag_ingest",
    max_tokens: int | None = None,
    mask_pii: bool = True,
    strip_injections: bool = True,
    include_safe_markdown: bool = True,
    preserve_ocr_layer: bool = False,
) -> dict[str, Any]:
    buf = bytes(data or b"")
    pol = _normalize_policy(policy)
    mt = _clamp_prepare_tokens(max_tokens)
    m_pii = bool(mask_pii)
    s_inj = bool(strip_injections)
    inc_md = bool(include_safe_markdown)
    p_ocr = bool(preserve_ocr_layer)

    normalized_opts = {
        "policy": pol,
        "max_tokens": mt,
        "mask_pii": m_pii,
        "strip_injections": s_inj,
        "include_safe_markdown": inc_md,
        "preserve_ocr_layer": p_ocr,
    }

    doc_cache: dict[str, Any] = {}
    extracted = extract_document_units_for_prepare(buf, _cache=doc_cache)
    if not extracted.get("ok"):
        return _fail_closed_prepare(
            extracted["format"],
            extracted["bytes"],
            extracted["etag"],
            normalized_opts,
            extracted.get("error") or "Document failed pre-flight validation; fail-closed.",
            extracted.get("audit"),
        )

    fmt = extracted["format"]
    byte_len = extracted["bytes"]
    etag = extracted["etag"]
    units = extracted["units"]
    pdf_has_real_img_stream = bool(extracted.get("pdfHasRealImageStream"))
    pdf_uninspected_streams = int(extracted.get("pdfUninspectedStreams") or 0)
    audit = extracted.get("audit") or {}

    inj_res = scan_document_prompt_injection_bytes(buf, include_hidden=False, max_tokens=4000, _cache=doc_cache)
    pii_res = scan_document_pii_bytes(buf, include_hidden=False, max_tokens=4000, _cache=doc_cache)

    active_exploits = _collect_active_exploits(fmt, audit)
    has_active_exploit = len(active_exploits) > 0
    possible_fake_redaction = bool(fmt == "pdf" and (audit.get("signals") or {}).get("possible_overlay_redaction_risk"))
    security_risk_level = str(audit.get("risk_level") or "clean")

    ocr_pool_clean = False
    if p_ocr and pol != "strict_zero_trust" and fmt == "pdf" and pdf_has_real_img_stream:
        has_visible_pdf_text = any(
            u and not u.get("hidden_layer") and not u.get("concealed_visual") and u.get("layer") == "pdf_visible_text"
            for u in units
        )
        if not has_visible_pdf_text:
            joined_ocr = " ".join(
                str(u["text"]) for u in units if u and u.get("layer") == "pdf_invisible_text_mode" and u.get("text")
            )
            if joined_ocr and not unit_has_injection_or_stealth_for_prepare(
                {
                    "layer": "pdf_invisible_text_mode",
                    "hidden_layer": False,
                    "concealed_visual": False,
                    "anchor": "pdf:ocr",
                    "text": joined_ocr,
                }
            ):
                ocr_pool_clean = True

    dropped_by_layer: dict[str, int] = {}
    hidden_layers_dropped = 0
    concealed_visual_dropped = 0
    ocr_layers_preserved = 0
    invisible_unicode_stripped = 0
    injections_neutralized = 0
    pii_tokens_masked = 0
    residual_defanged_units = 0
    oversized_units_truncated = 0

    inj_counter = {"count": 0}
    pii_counter = {"count": 0}
    observed = {
        "inj_high": 0,
        "inj_medium": 0,
        "inj_total": 0,
        "pii_high": 0,
        "pii_medium": 0,
        "pii_low": 0,
        "pii_total": 0,
    }
    ledger: list[dict[str, Any]] = []
    candidate_chunks: list[dict[str, Any]] = []
    sanitized_sheet_prefix_map: dict[str, str] = {}

    for unit in units:
        if not unit or not unit.get("text"):
            continue
        is_hidden = bool(unit.get("hidden_layer"))
        is_concealed = bool(unit.get("concealed_visual"))
        anchor_raw = str(unit.get("anchor") or "")

        if fmt == "xlsx" and not is_hidden and not is_concealed and anchor_raw.endswith("#name"):
            raw_prefix = anchor_raw[: -len("#name")]
            sheet_san = _sanitize_and_mask_unit_text(
                unit["text"],
                mask_pii=m_pii,
                strip_injections=s_inj,
                inj_counter=inj_counter,
                pii_counter=pii_counter,
                layer="visible_sheet_name",
                anchor="sheet:name",
                ledger=ledger,
                observed=observed,
            )
            invisible_unicode_stripped += sheet_san["invisible_stripped"]
            injections_neutralized += sheet_san["unit_inj_count"]
            pii_tokens_masked += sheet_san["unit_pii_count"]
            if sheet_san["residual_defanged"]:
                residual_defanged_units += 1
            if sheet_san["truncated_oversize"]:
                oversized_units_truncated += 1
            safe_name = defang_anchor(sheet_san["text"] or "Sheet")
            sanitized_sheet_prefix_map[raw_prefix] = f"sheet:{safe_name}"
            continue

        if is_hidden or is_concealed:
            can_preserve_benign_ocr = (
                ocr_pool_clean
                and unit.get("layer") == "pdf_invisible_text_mode"
                and not unit_has_injection_or_stealth_for_prepare(unit)
            )
            if not can_preserve_benign_ocr:
                if is_hidden:
                    hidden_layers_dropped += 1
                if is_concealed:
                    concealed_visual_dropped += 1
                l_key = str(unit.get("layer") or "hidden")
                dropped_by_layer[l_key] = dropped_by_layer.get(l_key, 0) + 1
                continue
            ocr_layers_preserved += 1

        mapped_anchor = anchor_raw or "content"
        if fmt == "xlsx" and sanitized_sheet_prefix_map:
            sorted_sheet_prefixes = sorted(
                sanitized_sheet_prefix_map.items(),
                key=lambda kv: (-len(kv[0]), kv[0]),
            )
            for raw_pref, safe_pref in sorted_sheet_prefixes:
                if mapped_anchor.startswith(f"{raw_pref}!") or mapped_anchor.startswith(f"{raw_pref}#"):
                    mapped_anchor = safe_pref + mapped_anchor[len(raw_pref) :]
                    break
        safe_anchor = defang_anchor(mapped_anchor)

        san = _sanitize_and_mask_unit_text(
            unit["text"],
            mask_pii=m_pii,
            strip_injections=s_inj,
            inj_counter=inj_counter,
            pii_counter=pii_counter,
            layer=str(unit.get("layer") or "visible"),
            anchor=safe_anchor,
            ledger=ledger,
            observed=observed,
        )
        invisible_unicode_stripped += san["invisible_stripped"]
        injections_neutralized += san["unit_inj_count"]
        pii_tokens_masked += san["unit_pii_count"]
        if san["residual_defanged"]:
            residual_defanged_units += 1
        if san["truncated_oversize"]:
            oversized_units_truncated += 1

        if not san["text"]:
            continue

        candidate_chunks.append(
            {
                "anchor": safe_anchor,
                "layer": str(unit.get("layer") or "visible"),
                "text": san["text"],
                "redactions_applied": san["unit_pii_count"],
                "injections_neutralized": san["unit_inj_count"],
            }
        )

    inj_sum = inj_res.get("summary") or {}
    pii_sum = pii_res.get("summary") or {}
    inj_high = max(int(inj_sum.get("high_count") or 0), observed["inj_high"])
    inj_medium = max(int(inj_sum.get("medium_count") or 0), observed["inj_medium"])
    inj_total = max(int(inj_sum.get("total_findings") or 0), observed["inj_total"], inj_high + inj_medium)
    pii_high = max(int(pii_sum.get("high_count") or 0), observed["pii_high"])
    pii_medium = max(int(pii_sum.get("medium_count") or 0), observed["pii_medium"])
    pii_low = max(int(pii_sum.get("low_count") or 0), observed["pii_low"])
    pii_total = max(int(pii_sum.get("total_findings") or 0), observed["pii_total"], pii_high + pii_medium + pii_low)
    inj_status = "fail" if (inj_high > 0 or inj_medium > 0) else inj_res["status"]
    pii_status = (
        "fail"
        if (pii_high > 0 or pii_medium > 0)
        else ("warn" if (pii_low > 0 and pii_res["status"] == "pass") else pii_res["status"])
    )

    block_reasons: list[str] = []
    if has_active_exploit:
        block_reasons.append(f"Active document exploit surface detected: {', '.join(active_exploits)}")
    if pol == "rag_ingest":
        if pdf_uninspected_streams > 0 and security_risk_level == "high":
            block_reasons.append(f"PDF contains {pdf_uninspected_streams} uninspected stream(s) alongside high-risk signals")
        if not s_inj and (inj_high > 0 or inj_medium > 0):
            block_reasons.append(
                f"strip_injections is disabled while {inj_high} high and {inj_medium} medium prompt-injection finding(s) exist"
            )
        if not m_pii and (pii_high > 0 or pii_medium > 0):
            block_reasons.append(
                f"mask_pii is disabled while {pii_high} high and {pii_medium} medium PII/secret finding(s) exist"
            )
    elif pol == "strict_zero_trust":
        if possible_fake_redaction:
            block_reasons.append("Strict zero-trust blocks possible fake black-box PDF redaction overlay")
        if inj_high > 0:
            block_reasons.append(f"Strict zero-trust blocks {inj_high} high-severity prompt-injection finding(s)")
        if pii_high > 0:
            block_reasons.append(f"Strict zero-trust blocks {pii_high} high-severity PII/secret finding(s)")
        if concealed_visual_dropped > 0:
            block_reasons.append(f"Strict zero-trust blocks {concealed_visual_dropped} visually concealed layer(s)")
        if pdf_uninspected_streams > 0:
            block_reasons.append(f"Strict zero-trust blocks {pdf_uninspected_streams} uninspected PDF stream(s)")
        if not m_pii and pii_total > 0:
            block_reasons.append(f"Strict zero-trust blocks unmasked PII/secret findings ({pii_total})")
        if not s_inj and inj_total > 0:
            block_reasons.append(f"Strict zero-trust blocks unstripped prompt-injection findings ({inj_total})")
    elif pol == "external_share_gate":
        if possible_fake_redaction:
            block_reasons.append("External share blocked: possible fake black-box PDF redaction overlay detected")
        if pii_high > 0 or pii_medium > 0:
            block_reasons.append(f"External share blocked: {pii_high} high and {pii_medium} medium PII/secret finding(s) detected")
        if inj_total > 0:
            block_reasons.append(f"External share blocked: {inj_total} prompt-injection or concealment finding(s) detected")
        if hidden_layers_dropped > 0 or concealed_visual_dropped > 0:
            block_reasons.append(
                f"External share blocked: residual hidden ({hidden_layers_dropped}) or visually concealed ({concealed_visual_dropped}) layers present"
            )

    sanitized_anything = (
        hidden_layers_dropped > 0
        or concealed_visual_dropped > 0
        or invisible_unicode_stripped > 0
        or injections_neutralized > 0
        or pii_tokens_masked > 0
        or residual_defanged_units > 0
        or oversized_units_truncated > 0
        or (s_inj and inj_total > 0)
        or (m_pii and pii_total > 0)
        or security_risk_level != "clean"
    )

    if block_reasons:
        verdict = "BLOCK_RECOMMENDED"
    elif sanitized_anything:
        verdict = "ALLOW_WITH_SANITIZATION"
    else:
        verdict = "ALLOW"

    allowed_for_llm = verdict != "BLOCK_RECOMMENDED"

    trust_score = 100
    if has_active_exploit:
        trust_score -= 40
    if possible_fake_redaction:
        trust_score -= 20
    trust_score -= min(40, inj_high * 15 + inj_medium * 6)
    trust_score -= min(35, pii_high * 12 + pii_medium * 6 + pii_low * 2)
    trust_score -= min(15, concealed_visual_dropped * 5)
    trust_score = max(0, min(100, trust_score))

    suppress_output_on_block = verdict == "BLOCK_RECOMMENDED" and (not m_pii or not s_inj or has_active_exploit)

    short_hash = etag[:16]
    md_header = f'<!-- BEGIN_SOPHON_UNTRUSTED_DOCUMENT sha256="{short_hash}" format="{fmt}" policy="{pol}" verdict="{verdict}" -->'
    md_footer = f'<!-- END_SOPHON_UNTRUSTED_DOCUMENT sha256="{short_hash}" -->'
    fence_overhead = estimate_tokens(f"{md_header}\n\n\n\n{md_footer}")
    content_budget = max(64, mt - fence_overhead)

    safe_chunks: list[dict[str, Any]] = []
    used_content_tokens = 0
    truncated = False

    if not suppress_output_on_block:
        for ch in candidate_chunks:
            md_block = f"### [{ch['anchor']}]\n{ch['text']}"
            block_tokens = estimate_tokens(md_block) + (1 if safe_chunks else 0)
            if used_content_tokens + block_tokens <= content_budget:
                safe_chunks.append(
                    {
                        "chunk_id": f"CHK-{len(safe_chunks) + 1:03d}",
                        "anchor": ch["anchor"],
                        "layer": ch["layer"],
                        "text": ch["text"],
                        "est_tokens": estimate_tokens(ch["text"]),
                        "redactions_applied": ch["redactions_applied"],
                        "injections_neutralized": ch["injections_neutralized"],
                    }
                )
                used_content_tokens += block_tokens
            elif not safe_chunks:
                header_tokens = estimate_tokens(f"### [{ch['anchor']}]\n")
                text_budget = max(16, content_budget - header_tokens)
                clipped = _truncate_safe_chunk_text(ch["text"], text_budget)
                safe_chunks.append(
                    {
                        "chunk_id": "CHK-001",
                        "anchor": ch["anchor"],
                        "layer": ch["layer"],
                        "text": clipped,
                        "est_tokens": estimate_tokens(clipped),
                        "redactions_applied": ch["redactions_applied"],
                        "injections_neutralized": ch["injections_neutralized"],
                    }
                )
                used_content_tokens += estimate_tokens(f"### [{ch['anchor']}]\n{clipped}")
                truncated = True
                break
            else:
                truncated = True
                break
    else:
        truncated = len(candidate_chunks) > 0

    safe_markdown = ""
    safe_markdown_est_tokens = 0
    if inc_md and not suppress_output_on_block:
        if safe_chunks:
            body = "\n\n".join(f"### [{c['anchor']}]\n{c['text']}" for c in safe_chunks)
        else:
            body = "_(No visible clean text chunks remained after security filtering.)_"
        safe_markdown = f"{md_header}\n\n{body}\n\n{md_footer}"
        safe_markdown_est_tokens = estimate_tokens(safe_markdown)

    sorted_dropped = {k: dropped_by_layer[k] for k in sorted(dropped_by_layer.keys())}
    safe_chunks_est_tokens = sum(c["est_tokens"] for c in safe_chunks)

    return {
        "engine_version": PREPARE_ENGINE_VERSION,
        "valid_document": True,
        "format": fmt,
        "bytes": byte_len,
        "etag_sha256": etag,
        "content_trust": "untrusted_document_data",
        "security_notice": UNTRUSTED_NOTICE,
        "zero_echo_masked": m_pii,
        "zero_reinjection_defanged": s_inj,
        "policy": pol,
        "verdict": verdict,
        "allowed_for_llm": allowed_for_llm,
        "trust_score": trust_score,
        "block_reasons": block_reasons,
        "options": normalized_opts,
        "risk_breakdown": {
            "security_risk_level": security_risk_level,
            "has_active_exploit": has_active_exploit,
            "active_exploits": active_exploits,
            "possible_fake_redaction": possible_fake_redaction,
            "uninspected_streams": pdf_uninspected_streams,
            "injection_status": inj_status,
            "injection_high": inj_high,
            "injection_medium": inj_medium,
            "injection_total": inj_total,
            "pii_status": pii_status,
            "pii_high": pii_high,
            "pii_medium": pii_medium,
            "pii_low": pii_low,
            "pii_total": pii_total,
        },
        "quarantined_summary": {
            "total_units_extracted": len(units),
            "visible_units_kept": len(candidate_chunks),
            "hidden_layers_dropped": hidden_layers_dropped,
            "concealed_visual_dropped": concealed_visual_dropped,
            "ocr_layers_preserved": ocr_layers_preserved,
            "invisible_unicode_stripped": invisible_unicode_stripped,
            "injections_neutralized": injections_neutralized,
            "pii_tokens_masked": pii_tokens_masked,
            "residual_defanged_units": residual_defanged_units,
            "dropped_by_layer": sorted_dropped,
        },
        "redaction_ledger": ledger,
        "budget": {
            "max_tokens": mt,
            "safe_chunks_est_tokens": safe_chunks_est_tokens,
            "safe_markdown_est_tokens": safe_markdown_est_tokens,
            "chunks_total": len(candidate_chunks),
            "chunks_returned": len(safe_chunks),
            "chunks_omitted": max(0, len(candidate_chunks) - len(safe_chunks)),
            "truncated": truncated,
        },
        "safe_chunks": safe_chunks,
        "safe_markdown": safe_markdown,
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
    return "/".join(urllib.parse.quote(seg, safe="-_.~") for seg in _display_rel_path(file_path).split("/"))


def _escape_md_code(raw: str) -> str:
    out: list[str] = []
    for ch in str(raw or ""):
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
        if cp < 0x20 or cp == 0x7F or ch in "`|<>[ ]&":
            out.append("_")
        else:
            out.append(ch)
    return "".join(out)


def _collect_files(targets: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()

    def walk_dir(dir_path: str) -> None:
        with os.scandir(dir_path) as it:
            entries = sorted(list(it), key=lambda e: e.name)
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_dir(follow_symlinks=False):
                if entry.name in _SKIP_DIRS:
                    continue
                walk_dir(entry.path)
            elif entry.is_file(follow_symlinks=False) and _DOC_EXT_RE.search(entry.name):
                ab = os.path.abspath(entry.path)
                if ab not in seen:
                    seen.add(ab)
                    out.append(ab)

    for t in targets:
        ab = os.path.abspath(t)
        st = os.stat(ab)  # Follow explicit CLI symlinks cleanly
        if os.path.isfile(ab):
            if ab not in seen:
                seen.add(ab)
                out.append(ab)
        elif os.path.isdir(ab):
            walk_dir(ab)
        else:
            raise OSError(f"Unsupported target type: {t}")
    return out


def _build_sarif(entries: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for fp, res in entries:
        uri = _safe_sarif_uri(fp)
        if res.get("verdict") == "BLOCK_RECOMMENDED":
            reasons = "; ".join(defang_untrusted_text(r, 140) for r in (res.get("block_reasons") or []))
            results.append(
                {
                    "ruleId": "SOPHON-GATE-001",
                    "level": "error",
                    "message": {
                        "text": f"[{res.get('policy')} · BLOCK_RECOMMENDED · score {res.get('trust_score')}/100] {reasons or 'Blocked by pre-flight gate'}"
                    },
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                }
            )
        for item in res.get("redaction_ledger") or []:
            sev = item.get("severity")
            level = "error" if sev == "high" else "warning" if sev == "medium" else "note"
            results.append(
                {
                    "ruleId": item["rule_id"],
                    "level": level,
                    "message": {
                        "text": f"[{item['id']} · {item['action']} · {item['layer']} · {defang_anchor(item.get('anchor', ''))}] {item['kind']} -> {item['placeholder']}"
                    },
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sophon-doc-prepare",
                        "informationUri": "https://cueoffice.ai/docs/cli",
                        "version": PREPARE_ENGINE_VERSION,
                        "rules": SARIF_PREPARE_RULES,
                    }
                },
                "results": results,
            }
        ],
    }


def _write_github_output(checked: int, failed: int, highest_risk: str, sarif_path: str) -> bool:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if not gh_out:
        return True
    try:
        lines = [f"checked-count={checked}", f"failed-count={failed}", f"highest-risk={highest_risk}"]
        if sarif_path:
            lines.append(f"sarif-file={sarif_path}")
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        return True
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"sophon-doc-prepare: Cannot append GITHUB_OUTPUT: {exc}\n")
        return False


def main(argv: list[str] | None = None) -> int:
    from ._cli_meta import handle_standalone_version_flag
    _ver_rc = handle_standalone_version_flag(list(sys.argv[1:] if argv is None else argv), "sophon-doc-prepare")
    if _ver_rc is not None:
        return _ver_rc
    args = list(sys.argv[1:] if argv is None else argv)
    usage = (
        f"sophon-doc-prepare v{PREPARE_ENGINE_VERSION} — Offline Safe LLM Document Ingestion & Unified Pre-Flight Gate CLI\n\n"
        "Usage:\n  sophon-doc-prepare [options] <file-or-dir...>\n"
    )
    if len(args) == 1 and args[0] in ("-h", "--help"):
        sys.stdout.write(usage)
        return 0
    if not args:
        sys.stderr.write(usage)
        return 2

    policy = "rag_ingest"
    fail_on = "block"
    max_tokens = 4000
    mask_pii = True
    strip_injections = True
    preserve_ocr = False
    markdown_out = ""
    markdown_only = False
    sarif_path = ""
    summary_file = ""
    allow_empty = False
    targets: list[str] = []

    end_of_opts = False
    i = 0

    def read_path_val(flag: str, inline_val: str | None) -> str | None:
        nonlocal i
        if inline_val is not None:
            v = inline_val
        else:
            if i + 1 >= len(args):
                sys.stderr.write(f"sophon-doc-prepare: Missing value for {flag}\n")
                return None
            i += 1
            v = args[i]
        if not v or v.startswith("-") or "\n" in v or "\r" in v:
            sys.stderr.write(f"sophon-doc-prepare: Invalid path value for {flag}\n")
            return None
        return v

    while i < len(args):
        raw = args[i]
        if end_of_opts:
            targets.append(raw)
            i += 1
            continue
        if raw == "--":
            end_of_opts = True
            i += 1
            continue
        eq = raw.find("=") if raw.startswith("--") else -1
        flag = raw[:eq] if eq != -1 else raw
        inline = raw[eq + 1 :] if eq != -1 else None
        if flag == "--policy":
            v = inline if inline is not None else (args[i + 1] if i + 1 < len(args) else "")
            if inline is None:
                i += 1
            if v not in VALID_POLICIES:
                sys.stderr.write(f"sophon-doc-prepare: Invalid --policy '{v}'\n")
                return 2
            policy = v
        elif flag == "--fail-on":
            v = inline if inline is not None else (args[i + 1] if i + 1 < len(args) else "")
            if inline is None:
                i += 1
            if v not in ("block", "sanitized", "none"):
                sys.stderr.write(f"sophon-doc-prepare: Invalid --fail-on '{v}'\n")
                return 2
            fail_on = v
        elif flag == "--max-tokens":
            v = inline if inline is not None else (args[i + 1] if i + 1 < len(args) else "")
            if inline is None:
                i += 1
            if not re.fullmatch(r"\d+", v) or not (_MIN_MAX_TOKENS <= int(v) <= _MAX_MAX_TOKENS):
                sys.stderr.write(f"sophon-doc-prepare: Invalid --max-tokens '{v}' (expected integer 256..16000)\n")
                return 2
            max_tokens = int(v)
        elif flag == "--no-mask-pii":
            if inline is not None:
                sys.stderr.write(f"sophon-doc-prepare: Option {flag} does not accept a value\n")
                return 2
            mask_pii = False
        elif flag == "--no-strip-injections":
            if inline is not None:
                sys.stderr.write(f"sophon-doc-prepare: Option {flag} does not accept a value\n")
                return 2
            strip_injections = False
        elif flag == "--preserve-ocr":
            if inline is not None:
                sys.stderr.write(f"sophon-doc-prepare: Option {flag} does not accept a value\n")
                return 2
            preserve_ocr = True
        elif flag == "--markdown-out":
            v = read_path_val(flag, inline)
            if v is None:
                return 2
            markdown_out = v
        elif flag == "--markdown-only":
            if inline is not None:
                sys.stderr.write(f"sophon-doc-prepare: Option {flag} does not accept a value\n")
                return 2
            markdown_only = True
        elif flag == "--sarif":
            v = read_path_val(flag, inline)
            if v is None:
                return 2
            sarif_path = v
        elif flag == "--summary-file":
            v = read_path_val(flag, inline)
            if v is None:
                return 2
            summary_file = v
        elif flag == "--allow-empty":
            if inline is not None:
                sys.stderr.write(f"sophon-doc-prepare: Option {flag} does not accept a value\n")
                return 2
            allow_empty = True
        elif flag == "--json":
            if inline is not None:
                sys.stderr.write(f"sophon-doc-prepare: Option {flag} does not accept a value\n")
                return 2
            markdown_only = False
        elif raw.startswith("-"):
            sys.stderr.write(f"sophon-doc-prepare: Unknown option '{raw}'\n")
            return 2
        else:
            targets.append(raw)
        i += 1

    if not targets:
        sys.stderr.write("sophon-doc-prepare: No target file or directory provided.\n")
        return 2

    try:
        files = _collect_files(targets)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"sophon-doc-prepare: {exc}\n")
        return 2

    if not files:
        if allow_empty:
            if sarif_path:
                try:
                    Path(sarif_path).write_text(json.dumps(_build_sarif([]), indent=2) + "\n", encoding="utf-8")
                except (OSError, ValueError) as exc:
                    sys.stderr.write(f"sophon-doc-prepare: Cannot write SARIF '{sarif_path}': {exc}\n")
                    return 2
            if not _write_github_output(0, 0, "allow", sarif_path):
                return 2
            sys.stdout.write(json.dumps({"engine_version": PREPARE_ENGINE_VERSION, "files_scanned": 0, "results": []}, indent=2) + "\n")
            return 0
        sys.stderr.write("sophon-doc-prepare: No matching Office/PDF documents found.\n")
        return 2

    if (markdown_out or markdown_only) and len(files) > 1:
        sys.stderr.write("sophon-doc-prepare: --markdown-out and --markdown-only require a single target file.\n")
        return 2

    entries: list[tuple[str, dict[str, Any]]] = []
    error_count = 0
    failed_count = 0

    for fp in files:
        try:
            st = os.stat(fp)
            if st.st_size > _MAX_DOC_BYTES:
                sys.stderr.write(f"sophon-doc-prepare: File exceeds {_MAX_DOC_BYTES} byte limit: {_display_rel_path(fp)}\n")
                error_count += 1
                continue
            raw = Path(fp).read_bytes()
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"sophon-doc-prepare: Cannot read '{_display_rel_path(fp)}': {exc}\n")
            error_count += 1
            continue

        res = prepare_document_for_llm_bytes(
            raw,
            policy=policy,
            max_tokens=max_tokens,
            mask_pii=mask_pii,
            strip_injections=strip_injections,
            include_safe_markdown=True,
            preserve_ocr_layer=preserve_ocr,
        )
        if not res["valid_document"]:
            error_count += 1
        breached = (fail_on == "block" and res["verdict"] == "BLOCK_RECOMMENDED") or (
            fail_on == "sanitized" and res["verdict"] != "ALLOW"
        )
        if breached:
            failed_count += 1
        entries.append((fp, res))

    if markdown_out and len(entries) == 1:
        res0 = entries[0][1]
        if res0["valid_document"] and res0["verdict"] != "BLOCK_RECOMMENDED" and res0["safe_markdown"]:
            try:
                Path(markdown_out).write_text(res0["safe_markdown"] + "\n", encoding="utf-8")
            except (OSError, ValueError) as exc:
                sys.stderr.write(f"sophon-doc-prepare: Cannot write markdown '{markdown_out}': {exc}\n")
                return 2

    if sarif_path:
        try:
            Path(sarif_path).write_text(json.dumps(_build_sarif(entries), indent=2) + "\n", encoding="utf-8")
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"sophon-doc-prepare: Cannot write SARIF '{sarif_path}': {exc}\n")
            return 2

    if summary_file:
        try:
            lines = [
                f"### Cue Office Safe LLM Document Gate ({len(entries)} file{'' if len(entries) == 1 else 's'} · policy `{policy}`)",
                "",
                "| File | Format | Verdict | Trust Score | Hidden/Concealed Dropped | Injections Stripped | PII Masked |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
            for fp, res in entries:
                q = res["quarantined_summary"]
                safe_p = _escape_md_code(_display_rel_path(fp))
                lines.append(
                    f"| `{safe_p}` | `{_escape_md_code(str(res['format']))}` | `{_escape_md_code(str(res['verdict']))}` | {res['trust_score']}/100 | {q['hidden_layers_dropped']} / {q['concealed_visual_dropped']} | {q['injections_neutralized']} | {q['pii_tokens_masked']} |"
                )
            lines.append("")
            with open(summary_file, "a", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"sophon-doc-prepare: Cannot append summary '{summary_file}': {exc}\n")
            return 2

    highest_risk = "block" if error_count > 0 else "allow"
    for _fp, res in entries:
        if res["verdict"] == "BLOCK_RECOMMENDED":
            highest_risk = "block"
            break
        if res["verdict"] == "ALLOW_WITH_SANITIZATION" and highest_risk != "block":
            highest_risk = "sanitized"
    if not _write_github_output(len(entries), failed_count, highest_risk, sarif_path):
        return 2

    if markdown_only and len(entries) == 1:
        if entries[0][1]["valid_document"] and entries[0][1]["verdict"] != "BLOCK_RECOMMENDED":
            sys.stdout.write(entries[0][1]["safe_markdown"] + "\n")
    elif len(entries) == 1:
        sys.stdout.write(json.dumps(entries[0][1], indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(
            json.dumps(
                {
                    "engine_version": PREPARE_ENGINE_VERSION,
                    "policy": policy,
                    "files_scanned": len(entries),
                    "failed_count": failed_count,
                    "results": [{"file": _display_rel_path(fp), **res} for fp, res in entries],
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )

    if error_count > 0:
        return 2
    return 1 if failed_count > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
