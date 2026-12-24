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
    b"2 0 obj<< /Length 78 >>stream\n"
    b"0 0 0 rg 10 10 100 20 re f\nBT /F1 12 Tf 14 16 Td (SYNTH-CANARY-9942) Tj ET\n"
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

    def test_geometric_precision_cmyk_whitebox_table_rule_and_annot_contents(self):
        # 1. White box (1.0 g) over text -> clean
        white_pdf = (
            b"%PDF-1.7\n1 0 obj << /Length 70 >> stream\n"
            b"BT /F1 12 Tf 72 720 Td (Public Text) Tj ET\n1.0 g 68 714 200 18 re f\n"
            b"endstream endobj\n%%EOF\n"
        )
        rep_w = audit_pdf_bytes_stdlib(white_pdf)
        self.assertEqual(rep_w["risk_level"], "clean")
        self.assertFalse(rep_w["signals"]["possible_overlay_redaction_risk"])

        # 2. Thin black table rule + distant box -> clean
        rule_pdf = (
            b"%PDF-1.7\n1 0 obj << /Length 120 >> stream\n"
            b"BT /F1 12 Tf 72 650 Td (Table Cell) Tj ET\n"
            b"0 0 0 rg 72 648 400 1 re f\n0 0 0 rg 0 760 612 32 re f\n"
            b"endstream endobj\n%%EOF\n"
        )
        rep_r = audit_pdf_bytes_stdlib(rule_pdf)
        self.assertEqual(rep_r["risk_level"], "clean")
        self.assertFalse(rep_r["signals"]["possible_overlay_redaction_risk"])

        # 3. CMYK black box (0 0 0 1 k) overlapping text -> high
        cmyk_pdf = (
            b"%PDF-1.7\n1 0 obj << /Length 85 >> stream\n"
            b"BT /F1 12 Tf 72 720 Td (CMYK-SECRET-8811) Tj ET\n"
            b"0 0 0 1 k 68 714 220 18 re f\n"
            b"endstream endobj\n%%EOF\n"
        )
        rep_c = audit_pdf_bytes_stdlib(cmyk_pdf)
        self.assertEqual(rep_c["risk_level"], "high")
        self.assertTrue(rep_c["signals"]["possible_overlay_redaction_risk"])

        # 4. Annotation /Contents -> medium
        annot_pdf = b"%PDF-1.7\n1 0 obj << /Type /Annot /Subtype /Text /Contents (Draft note) >> endobj\n%%EOF\n"
        rep_a = audit_pdf_bytes_stdlib(annot_pdf)
        self.assertEqual(rep_a["risk_level"], "medium")
        self.assertEqual(rep_a["signals"]["annotation_contents_count"], 1)

    def test_open_webui_and_rag_guard_examples_stay_in_parity(self):
        import importlib.util
        ow_path = pathlib.Path(__file__).resolve().parents[2] / "examples" / "integrations" / "open-webui-pdf-redaction-audit-tool.py"
        spec = importlib.util.spec_from_file_location("open_webui_parity", ow_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        white_pdf = (
            b"%PDF-1.7\n1 0 obj << /Length 70 >> stream\n"
            b"BT /F1 12 Tf 72 720 Td (Public Text) Tj ET\n1.0 g 68 714 200 18 re f\n"
            b"endstream endobj\n%%EOF\n"
        )
        cmyk_pdf = (
            b"%PDF-1.7\n1 0 obj << /Length 85 >> stream\n"
            b"BT /F1 12 Tf 72 720 Td (CMYK-SECRET-8811) Tj ET\n0 0 0 1 k 68 714 220 18 re f\n"
            b"endstream endobj\n%%EOF\n"
        )
        self.assertEqual(mod.audit_pdf_bytes_stdlib(white_pdf)["risk_level"], "clean")
        self.assertEqual(mod.audit_pdf_bytes_stdlib(cmyk_pdf)["risk_level"], "high")


if __name__ == "__main__":
    unittest.main()
