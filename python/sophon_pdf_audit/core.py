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

    info_metadata = {}
    for key in INFO_KEYS:
        km = re.search(rf"/{key}\s*\(([^)\r\n]{{1,200}})\)", latin1)
        if km and km.group(1).strip():
            info_metadata[key] = km.group(1).strip()

    has_black_rect = any(
        re.search(r"(?:0\s+0\s+0\s+rg|0\s+g)[\s\S]{0,120}\bre\b[\s\S]{0,20}\bf\b", c) for c in corpora
    )
    has_text_ops = any(re.search(r"\bBT\b[\s\S]{0,2000}\bT[jJ]\b", c) for c in corpora)
    overlay_risk = has_black_rect and has_text_ops

    canary_found = None
    if canary and canary.strip():
        canary_found = any(canary in c for c in corpora)

    findings = []
    if canary_found:
        findings.append("CRITICAL: Supplied redacted canary string is still present in raw or FlateDecode streams.")
    if overlay_risk:
        findings.append("HIGH: Black filled rectangle drawing operators co-occur with PDF text operators (verify true redaction).")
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
    if uninspected_streams > 0:
        findings.append(f"INFO: {uninspected_streams} stream(s) could not be statically inflated — verify with qpdf/pdftotext.")

    if canary_found or overlay_risk:
        risk_level = "high"
    elif is_encrypted or info_metadata or has_xmp or has_incremental or has_acroform:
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
            "possible_overlay_redaction_risk": overlay_risk,
            "canary_found_in_bytes": canary_found,
        },
        "findings": findings,
        "scope_note": "Read-only offline static audit (Python stdlib). Does not perform OCR or modify PDFs. Full MCP server, CLI & GitHub Action: https://github.com/Sophon-LLC/sophon-mcp",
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
