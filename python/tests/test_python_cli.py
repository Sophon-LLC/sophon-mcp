import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout

import sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from sophon_pdf_audit import (
    PdfRedactionLeakError,
    assert_pdf_safe_for_rag,
    audit_pdf_bytes_stdlib,
    filter_safe_pdfs,
)
from sophon_pdf_audit.cli import main


CLEAN_PDF = b"%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF\n"
LEAKY_PDF = (
    b"%PDF-1.4\n"
    b"1 0 obj<< /Author (Internal Engineer) >>endobj\n"
    b"2 0 obj<< /Length 64 >>stream\n"
    b"0 0 0 rg 10 10 100 20 re f BT /F1 12 Tf (SYNTH-CANARY-9942) Tj ET\n"
    b"endstream\nendobj\n%%EOF\n%%EOF\n"
)


class TestSophonPdfAuditPython(unittest.TestCase):
    def test_clean_pdf(self):
        rep = audit_pdf_bytes_stdlib(CLEAN_PDF)
        self.assertEqual(rep["risk_level"], "clean")

    def test_leaky_pdf_overlay_and_canary(self):
        rep = audit_pdf_bytes_stdlib(LEAKY_PDF, canary="SYNTH-CANARY-9942")
        self.assertEqual(rep["risk_level"], "high")
        self.assertTrue(rep["signals"]["possible_overlay_redaction_risk"])
        self.assertTrue(rep["signals"]["canary_found_in_bytes"])
        self.assertTrue(rep["signals"]["incremental_updates"])

    def test_rag_guard_and_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            clean_p = pathlib.Path(td) / "clean.pdf"
            leaky_p = pathlib.Path(td) / "leaky.pdf"
            clean_p.write_bytes(CLEAN_PDF)
            leaky_p.write_bytes(LEAKY_PDF)

            assert_pdf_safe_for_rag(clean_p, fail_on="high")
            with self.assertRaises(PdfRedactionLeakError):
                assert_pdf_safe_for_rag(leaky_p, fail_on="high")

            safe, blocked = filter_safe_pdfs(td, fail_on="high")
            self.assertEqual([p.name for p in safe], ["clean.pdf"])
            self.assertEqual([p.name for p, _ in blocked], ["leaky.pdf"])

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["--json", "--fail-on", "high", str(leaky_p)])
            self.assertEqual(rc, 1)
            data = json.loads(buf.getvalue())
            self.assertEqual(data["failed_count"], 1)


if __name__ == "__main__":
    unittest.main()
