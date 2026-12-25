"""
Zero-dependency offline PDF redaction & metadata pre-ingestion guard for RAG pipelines
(Docling, LlamaIndex, LangChain, Unstructured, RAGFlow, Open WebUI, Paperless-ngx).

Usage:
    from rag_pdf_redaction_guard import assert_pdf_safe_for_rag, filter_safe_pdfs

    # Option 1: Guard a single PDF before calling Docling / PyPDFLoader / LlamaIndex SimpleDirectoryReader
    report = assert_pdf_safe_for_rag("incoming/contract.pdf", fail_on="high")

    # Option 2: Partition a directory into safe vs quarantined PDFs before batch indexing
    safe_files, quarantined = filter_safe_pdfs("incoming/", fail_on="medium")

License: MIT (Sophon LLC — https://github.com/Sophon-LLC/sophon-mcp)
"""

from __future__ import annotations

import os
import pathlib
from typing import Dict, Iterable, List, Tuple

try:
    from open_webui_pdf_redaction_audit_tool import MAX_PDF_BYTES, audit_pdf_bytes_stdlib
except ImportError:
    import importlib.util

    _sibling = pathlib.Path(__file__).with_name("open-webui-pdf-redaction-audit-tool.py")
    _spec = importlib.util.spec_from_file_location("sophon_pdf_audit_stdlib", _sibling)
    assert _spec is not None and _spec.loader is not None
    _mod = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_mod)
    audit_pdf_bytes_stdlib = _mod.audit_pdf_bytes_stdlib
    MAX_PDF_BYTES = getattr(_mod, "MAX_PDF_BYTES", 5 * 1024 * 1024)

SEVERITY_RANK = {"clean": 0, "low": 1, "medium": 2, "high": 3, "invalid": 4, "error": 4}
SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "dist", "build", ".next"})


class PdfRedactionLeakError(RuntimeError):
    """Raised when a PDF exceeds the configured pre-ingestion redaction risk threshold."""

    def __init__(self, path: str, report: Dict):
        self.path = path
        self.report = report
        summary = "; ".join(report.get("findings") or ["Unknown risk"])
        super().__init__(f"Blocked '{path}' from RAG ingestion (risk={report.get('risk_level')}): {summary}")


def _walk_pdf_dir(root: pathlib.Path) -> List[pathlib.Path]:
    """Fail-closed case-insensitive recursive PDF walker (never swallows PermissionError, skips symlinks)."""
    collected: List[pathlib.Path] = []
    with os.scandir(root) as it:
        entries = list(it)
    for entry in entries:
        if entry.is_symlink():
            continue
        if entry.is_dir(follow_symlinks=False):
            if entry.name in SKIP_DIRS:
                continue
            collected.extend(_walk_pdf_dir(pathlib.Path(entry.path)))
        elif entry.is_file(follow_symlinks=False) and entry.name.lower().endswith(".pdf"):
            collected.append(pathlib.Path(entry.path))
    return sorted(collected)


def audit_pdf_file(path: str | pathlib.Path, canary: str | None = None) -> Dict:
    p = pathlib.Path(path)
    try:
        st = p.stat()
        if st.st_size == 0:
            return {"valid_pdf_header": False, "risk_level": "invalid", "findings": ["Empty 0-byte PDF file."]}
        if st.st_size > MAX_PDF_BYTES:
            return {"valid_pdf_header": False, "risk_level": "invalid", "findings": [f"PDF exceeds {MAX_PDF_BYTES} byte cap ({st.st_size} bytes)."]}
        data = p.read_bytes()
    except OSError as exc:
        return {"valid_pdf_header": False, "risk_level": "invalid", "findings": [f"Unreadable file: {exc.strerror or exc}"]}
    return audit_pdf_bytes_stdlib(data, canary=canary)


def assert_pdf_safe_for_rag(
    path: str | pathlib.Path,
    fail_on: str = "high",
    canary: str | None = None,
) -> Dict:
    """Audit a local PDF offline and raise PdfRedactionLeakError if risk >= fail_on."""
    if fail_on not in ("low", "medium", "high"):
        raise ValueError(f"fail_on must be 'low', 'medium', or 'high' (got {fail_on!r})")
    report = audit_pdf_file(path, canary=canary)
    if SEVERITY_RANK.get(report.get("risk_level", "invalid"), 4) >= SEVERITY_RANK[fail_on]:
        raise PdfRedactionLeakError(str(path), report)
    return report


def filter_safe_pdfs(
    paths: str | pathlib.Path | Iterable[str | pathlib.Path],
    fail_on: str = "high",
    canary: str | None = None,
) -> Tuple[List[pathlib.Path], List[Tuple[pathlib.Path, Dict]]]:
    """Partition PDF files or directories into (safe_paths, [(quarantined_path, report), ...])."""
    if fail_on not in ("low", "medium", "high"):
        raise ValueError(f"fail_on must be 'low', 'medium', or 'high' (got {fail_on!r})")
    if isinstance(paths, (str, pathlib.Path)):
        roots = [pathlib.Path(paths)]
    else:
        roots = [pathlib.Path(p) for p in paths]

    pdf_files: List[pathlib.Path] = []
    for root in roots:
        root.stat()  # Fail closed on nonexistent or unreadable root paths
        if root.is_file():
            if root.suffix.lower() != ".pdf":
                raise ValueError(f"Explicit target is not a .pdf file: {root}")
            pdf_files.append(root)
        elif root.is_dir():
            pdf_files.extend(_walk_pdf_dir(root))
        else:
            raise ValueError(f"Unsupported target type: {root}")

    safe: List[pathlib.Path] = []
    quarantined: List[Tuple[pathlib.Path, Dict]] = []
    threshold = SEVERITY_RANK[fail_on]
    for pdf in sorted(set(pdf_files)):
        rep = audit_pdf_file(pdf, canary=canary)
        if SEVERITY_RANK.get(rep.get("risk_level", "invalid"), 4) >= threshold:
            quarantined.append((pdf, rep))
        else:
            safe.append(pdf)
    return safe, quarantined
