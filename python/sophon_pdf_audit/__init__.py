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

__version__ = "1.3.0"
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
    "filter_safe_pdfs",
]
