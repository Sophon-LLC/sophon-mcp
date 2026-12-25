"""Sophon offline PDF redaction & metadata leak auditor (zero-dependency Python stdlib)."""

from .core import (
    PdfRedactionLeakError,
    SEVERITY_RANK,
    assert_pdf_safe_for_rag,
    audit_pdf_bytes_stdlib,
    audit_pdf_file,
    filter_safe_pdfs,
)

__version__ = "1.0.10"
__all__ = [
    "__version__",
    "PdfRedactionLeakError",
    "SEVERITY_RANK",
    "assert_pdf_safe_for_rag",
    "audit_pdf_bytes_stdlib",
    "audit_pdf_file",
    "filter_safe_pdfs",
]
