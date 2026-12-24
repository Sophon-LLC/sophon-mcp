"""
title: Sophon Offline PDF Redaction & Metadata Auditor
author: Sophon LLC
author_url: https://github.com/Sophon-LLC/sophon-mcp
version: 1.0.0
license: MIT
description: Zero-dependency offline PDF static auditor for Open WebUI. Detects fake black-box overlay redactions, residual /Info and XMP metadata, and multiple %%EOF incremental updates before sharing or RAG ingestion.
"""

import base64
import json
import re
import zlib
from typing import Optional

INFO_KEYS = ("Author", "Creator", "Producer", "Title", "Subject", "Keywords", "CreationDate", "ModDate")
MAX_PDF_BYTES = 5 * 1024 * 1024
MAX_FLATE_STREAMS = 64
MAX_INFLATED_PER_STREAM = 2 * 1024 * 1024


DARK_COLOR_RE = (
    r"(?:0(?:\.0+)?\s+g|0(?:\.0+)?\s+0(?:\.0+)?\s+0(?:\.0+)?\s+rg|"
    r"0(?:\.0+)?\s+0(?:\.0+)?\s+0(?:\.0+)?\s+1(?:\.0+)?\s+k)"
)
RECT_RE = re.compile(
    r"(?:^|[\s\r\n])"
    + DARK_COLOR_RE
    + r"(?:[\s\r\n]+(?:q[\s\r\n]+)?([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+cm)?"
    + r"[\s\r\n]+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+re\s+(?:f\*?|B\*?)\b",
    re.MULTILINE,
)
POLY_RE = re.compile(
    r"(?:^|[\s\r\n])"
    + DARK_COLOR_RE
    + r"[\s\r\n]+([-\d.]+)\s+([-\d.]+)\s+m\s+([-\d.]+)\s+([-\d.]+)\s+l\s+([-\d.]+)\s+([-\d.]+)\s+l\s+([-\d.]+)\s+([-\d.]+)\s+l\s+h\s+(?:f\*?|B\*?)\b",
    re.MULTILINE,
)
TEXT_OP_RE = re.compile(
    r"([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+Tm\b|"
    r"([-\d.]+)\s+([-\d.]+)\s+T[dD]\b|"
    r"\[((?:[^\]\\]|\\.)*)\]\s*TJ\b|"
    r"\(((?:[^)\\]|\\.)*)\)\s*Tj\b"
)


def _decode_pdf_literals(fragment: str) -> str:
    parts = []
    i = 0
    n = len(fragment)
    while i < n:
        if fragment[i] == "(":
            depth = 1
            buf = []
            i += 1
            while i < n and depth > 0:
                ch = fragment[i]
                if ch == "\\" and i + 1 < n:
                    nxt = fragment[i + 1]
                    buf.append({"n": "\n", "r": "\r", "t": "\t"}.get(nxt, nxt))
                    i += 2
                    continue
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                buf.append(ch)
                i += 1
            cleaned = "".join(c for c in "".join(buf) if c in "\n\t" or 32 <= ord(c) <= 126).strip()
            if cleaned:
                parts.append(cleaned)
        else:
            i += 1
    return "".join(parts)


def _extract_positioned_spans(stream_content: str) -> list[tuple[str, float, float]]:
    spans = []
    for bm in re.finditer(r"\bBT\b([\s\S]*?)\bET\b", stream_content):
        tx, ty = 0.0, 0.0
        for om in TEXT_OP_RE.finditer(bm.group(1)):
            if om.group(5) is not None:
                tx, ty = float(om.group(5)), float(om.group(6))
            elif om.group(7) is not None:
                tx += float(om.group(7))
                ty += float(om.group(8))
            elif om.group(9) is not None:
                txt = _decode_pdf_literals(om.group(9))
                if txt:
                    spans.append((txt, tx, ty))
            elif om.group(10) is not None:
                txt = _decode_pdf_literals("(" + om.group(10) + ")")
                if txt:
                    spans.append((txt, tx, ty))
    return spans


def _extract_dark_rects(stream_content: str) -> list[tuple[float, float, float, float]]:
    rects = []
    for m in RECT_RE.finditer(stream_content):
        tx = float(m.group(5)) if m.group(5) is not None else 0.0
        ty = float(m.group(6)) if m.group(6) is not None else 0.0
        x, y, w, h = float(m.group(7)) + tx, float(m.group(8)) + ty, float(m.group(9)), float(m.group(10))
        if abs(w) < 4.0 or abs(h) < 4.0:
            continue
        rects.append((min(x, x + w), min(y, y + h), max(x, x + w), max(y, y + h)))
    for m in POLY_RE.finditer(stream_content):
        xs = [float(m.group(1)), float(m.group(3)), float(m.group(5)), float(m.group(7))]
        ys = [float(m.group(2)), float(m.group(4)), float(m.group(6)), float(m.group(8))]
        x1, x2, y1, y2 = min(xs), max(xs), min(ys), max(ys)
        if x2 - x1 < 4.0 or y2 - y1 < 4.0:
            continue
        rects.append((x1, y1, x2, y2))
    return rects


def _extract_dark_annot_rects(latin1: str) -> list[tuple[float, float, float, float]]:
    rects = []
    for m in re.finditer(r"<<[\s\S]{0,600}?/Subtype\s*/(Square|Redact|Highlight|Ink)[\s\S]{0,600}?>>", latin1):
        d, subtype = m.group(0), m.group(1)
        rm = re.search(r"/Rect\s*\[\s*([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s*\]", d)
        if not rm:
            continue
        ic = re.search(r"/(?:IC|C)\s*\[\s*([-\d.]+)(?:\s+([-\d.]+)\s+([-\d.]+))?\s*\]", d)
        is_dark = subtype == "Redact" or (
            ic is not None
            and float(ic.group(1)) <= 0.15
            and (ic.group(2) is None or (float(ic.group(2)) <= 0.15 and float(ic.group(3)) <= 0.15))
        )
        if not is_dark:
            continue
        x1, x2 = sorted((float(rm.group(1)), float(rm.group(3))))
        y1, y2 = sorted((float(rm.group(2)), float(rm.group(4))))
        if x2 - x1 < 4.0 or y2 - y1 < 4.0:
            continue
        rects.append((x1, y1, x2, y2))
    return rects


def _overlaps(sp: tuple[str, float, float], rc: tuple[float, float, float, float]) -> bool:
    txt, x, y = sp
    if re.match(r"^\[?\s*REDACTED\s*\]?$", txt.strip(), re.I):
        return False
    x1, y1, x2, y2 = rc
    return (x1 - 8.0) <= x <= (x2 + 4.0) and (y1 - 8.0) <= y <= (y2 + 8.0)


def audit_pdf_bytes_stdlib(pdf_bytes: bytes, canary: Optional[str] = None) -> dict:
    """Pure Python stdlib read-only static PDF redaction & metadata audit."""
    if not isinstance(pdf_bytes, (bytes, bytearray)) or len(pdf_bytes) == 0:
        return {"valid_pdf_header": False, "risk_level": "error", "findings": ["Empty PDF input."]}
    if len(pdf_bytes) > MAX_PDF_BYTES:
        return {"valid_pdf_header": False, "risk_level": "error", "findings": [f"PDF exceeds {MAX_PDF_BYTES} byte cap."]}
    if not bytes(pdf_bytes[:5]).startswith(b"%PDF-"):
        return {"valid_pdf_header": False, "risk_level": "error", "findings": ["Missing %PDF- header."]}

    latin1 = bytes(pdf_bytes).decode("latin-1", errors="ignore")
    corpora = [latin1]
    flate_decompressed = 0
    uninspected_streams = 0

    for m in re.finditer(r"(<<[\s\S]{0,1024}?>>)\s*stream\r?\n([\s\S]*?)\r?\n?endstream", latin1):
        dict_str, raw_stream = m.group(1), m.group(2)
        if "/FlateDecode" in dict_str and flate_decompressed < MAX_FLATE_STREAMS:
            if re.search(r"/Filter\s*\[", dict_str) and dict_str.count("/") > 2:
                uninspected_streams += 1
                continue
            try:
                raw_bytes = raw_stream.encode("latin-1", errors="ignore")
                dobj = zlib.decompressobj()
                inflated = dobj.decompress(raw_bytes, MAX_INFLATED_PER_STREAM + 1)
                if len(inflated) <= MAX_INFLATED_PER_STREAM:
                    corpora.append(inflated.decode("latin-1", errors="ignore"))
                    flate_decompressed += 1
                else:
                    uninspected_streams += 1
            except zlib.error:
                uninspected_streams += 1
        elif "/Filter" in dict_str:
            uninspected_streams += 1

    eof_count = len(re.findall(r"%%EOF", latin1))
    has_incremental = eof_count > 1
    is_encrypted = bool(re.search(r"/Encrypt\b", latin1))
    has_xmp = ("<x:xmpmeta" in latin1) or ("/Subtype /XML" in latin1)
    has_acroform = bool(re.search(r"/AcroForm\b", latin1))
    annot_contents = [m.group(1).strip() for m in re.finditer(r"/Contents\s*\(([^)\r\n]{1,240})\)", latin1) if m.group(1).strip()]
    annotation_contents_count = len(annot_contents)
    has_annotations = bool(re.search(r"/Annots\b", latin1)) or annotation_contents_count > 0

    info_metadata = {}
    for key in INFO_KEYS:
        km = re.search(rf"/{key}\s*\(([^)\r\n]{{1,200}})\)", latin1)
        if km and km.group(1).strip():
            info_metadata[key] = km.group(1).strip()

    all_spans = []
    all_rects = _extract_dark_annot_rects(latin1)
    overlay_risk = False
    for c in corpora:
        spans = _extract_positioned_spans(c)
        rects = _extract_dark_rects(c)
        all_spans.extend(spans)
        all_rects.extend(rects)
        if not overlay_risk and spans and rects:
            overlay_risk = any(_overlaps(sp, rc) for sp in spans for rc in rects)
    if not overlay_risk and all_spans and all_rects:
        overlay_risk = any(_overlaps(sp, rc) for sp in all_spans for rc in all_rects)

    canary_found = None
    if canary and canary.strip():
        canary_found = any(canary in c for c in corpora)

    findings = []
    if canary_found:
        findings.append("CRITICAL: Supplied redacted canary string is still present in raw or FlateDecode streams.")
    if overlay_risk:
        findings.append("HIGH: Live PDF text coordinates overlap a dark filled rectangle or dark redaction annotation (verify true content removal).")
    if is_encrypted:
        findings.append("MEDIUM: /Encrypt dictionary detected — decrypt locally before redaction verification.")
    if info_metadata:
        findings.append(f"MEDIUM: Residual /Info metadata detected ({', '.join(info_metadata.keys())}).")
    if has_xmp:
        findings.append("MEDIUM: Embedded XMP XML metadata packet detected.")
    if has_incremental:
        findings.append(f"MEDIUM: Multiple %%EOF markers ({eof_count}) indicate incremental saves.")
    if has_acroform:
        findings.append("MEDIUM: Unflattened /AcroForm interactive fields detected.")
    if annotation_contents_count > 0:
        findings.append(f"MEDIUM: Unflattened PDF annotation /Contents strings detected ({annotation_contents_count}).")
    if uninspected_streams > 0:
        findings.append(f"INFO: {uninspected_streams} stream(s) could not be statically inflated — verify with qpdf/pdftotext.")

    if canary_found or overlay_risk:
        risk_level = "high"
    elif is_encrypted or info_metadata or has_xmp or has_incremental or has_acroform or annotation_contents_count > 0:
        risk_level = "medium"
    elif uninspected_streams > 0:
        risk_level = "low"
    else:
        risk_level = "clean"

    return {
        "valid_pdf_header": True,
        "bytes": len(pdf_bytes),
        "risk_level": risk_level,
        "signals": {
            "eof_markers": eof_count,
            "incremental_updates": has_incremental,
            "is_encrypted": is_encrypted,
            "flate_streams_decompressed": flate_decompressed,
            "uninspected_streams": uninspected_streams,
            "info_metadata": info_metadata,
            "has_xmp_metadata": has_xmp,
            "has_acroform": has_acroform,
            "has_annotations": has_annotations,
            "annotation_contents_count": annotation_contents_count,
            "possible_overlay_redaction_risk": overlay_risk,
            "canary_found_in_bytes": canary_found,
        },
        "findings": findings,
        "scope_note": "Read-only offline static audit (Python stdlib, geometric text/box overlap across grayscale/RGB/CMYK, ignoring <4pt rules). Does not perform OCR or modify PDFs. Full MCP server, CLI & GitHub Action: https://github.com/Sophon-LLC/sophon-mcp",
    }

SEVERITY_RANK = {"clean": 0, "low": 1, "medium": 2, "high": 3, "error": 4}


class PdfRedactionLeakError(RuntimeError):
    """Raised when a PDF exceeds the configured pre-ingestion risk threshold."""

    def __init__(self, path: str, report: dict):
        self.path = path
        self.report = report
        summary = "; ".join(report.get("findings") or ["Unknown risk"])
        super().__init__(f"Blocked '{path}' (risk={report.get('risk_level')}): {summary}")


def audit_pdf_file(path, canary: Optional[str] = None) -> dict:
    import pathlib
    p = pathlib.Path(path)
    return audit_pdf_bytes_stdlib(p.read_bytes(), canary=canary)


def assert_pdf_safe_for_rag(path, fail_on: str = "high", canary: Optional[str] = None) -> dict:
    if fail_on not in ("low", "medium", "high"):
        raise ValueError(f"fail_on must be 'low', 'medium', or 'high' (got {fail_on!r})")
    report = audit_pdf_file(path, canary=canary)
    if SEVERITY_RANK.get(report.get("risk_level", "error"), 4) >= SEVERITY_RANK[fail_on]:
        raise PdfRedactionLeakError(str(path), report)
    return report


def filter_safe_pdfs(paths, fail_on: str = "high", canary: Optional[str] = None):
    import pathlib
    roots = [pathlib.Path(paths)] if isinstance(paths, (str, pathlib.Path)) else [pathlib.Path(x) for x in paths]
    pdfs = []
    for root in roots:
        if root.is_file() and root.suffix.lower() == ".pdf":
            pdfs.append(root)
        elif root.is_dir():
            pdfs.extend(sorted(p for p in root.rglob("*.pdf") if p.is_file()))
    safe, quarantined = [], []
    threshold = SEVERITY_RANK[fail_on]
    for pdf in pdfs:
        rep = audit_pdf_file(pdf, canary=canary)
        if SEVERITY_RANK.get(rep.get("risk_level", "error"), 4) >= threshold:
            quarantined.append((pdf, rep))
        else:
            safe.append(pdf)
    return safe, quarantined
