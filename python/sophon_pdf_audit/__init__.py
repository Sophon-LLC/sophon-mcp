"""Sophon offline PDF redaction & OOXML security/leak auditor (zero-dependency Python stdlib)."""

from .core import (
    PdfRedactionLeakError,
    SEVERITY_RANK,
    assert_pdf_safe_for_rag,
    audit_pdf_bytes_stdlib,
    audit_pdf_file,
    filter_safe_pdfs,
)
from .ooxml import audit_ooxml_bytes, redact_beacon_target
from .ooxml_context import extract_ooxml_context
from .ooxml_diff import diff_ooxml_bytes
from .ooxml_verify import verify_ooxml_bytes
from .ooxml_trace import trace_ooxml_bytes
from .ooxml_reconcile import reconcile_ooxml_bytes
from .doc_pii import scan_document_pii_bytes
from .doc_injection import scan_document_prompt_injection_bytes
from .doc_prepare import prepare_document_for_llm_bytes
from .doc_redline import audit_document_revisions_bytes
from .ooxml_sanitize import sanitize_ooxml_bytes

from .pdf_cmap import build_pdf_font_context, parse_to_unicode_cmap

__version__ = "1.14.5"
__all__ = [
    "__version__",
    "PdfRedactionLeakError",
    "SEVERITY_RANK",
    "assert_pdf_safe_for_rag",
    "audit_pdf_bytes_stdlib",
    "audit_pdf_file",
    "audit_ooxml_bytes",
    "redact_beacon_target",
    "extract_ooxml_context",
    "diff_ooxml_bytes",
    "verify_ooxml_bytes",
    "trace_ooxml_bytes",
    "reconcile_ooxml_bytes",
    "scan_document_pii_bytes",
    "scan_document_prompt_injection_bytes",
    "prepare_document_for_llm_bytes",
    "audit_document_revisions_bytes",
    "sanitize_ooxml_bytes",
    "filter_safe_pdfs",
]
