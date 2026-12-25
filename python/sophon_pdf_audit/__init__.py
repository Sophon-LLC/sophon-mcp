"""Sophon offline PDF redaction & OOXML security/leak auditor (zero-dependency Python stdlib)."""

from .core import (
    PdfRedactionLeakError,
    SEVERITY_RANK,
    assert_pdf_safe_for_rag,
    audit_pdf_bytes_stdlib,
    audit_pdf_file,
    filter_safe_pdfs,
)
from .ooxml import audit_ooxml_bytes
from .ooxml_context import extract_ooxml_context

__version__ = "1.2.0"
__all__ = [
    "__version__",
    "PdfRedactionLeakError",
    "SEVERITY_RANK",
    "assert_pdf_safe_for_rag",
    "audit_pdf_bytes_stdlib",
    "audit_pdf_file",
    "audit_ooxml_bytes",
    "extract_ooxml_context",
    "filter_safe_pdfs",
]
