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

    def test_v108_hex_text_objstm_utf16be_and_fail_closed_cli(self):
        import time
        import zlib as _zlib

        # 1. Hex-encoded text under dark rectangle -> high
        hex_pdf = (
            b"%PDF-1.7\n1 0 obj << /Length 80 >> stream\n"
            b"BT /F1 12 Tf 72 700 Td [<00360037> -20 <0038>] TJ ET\n"
            b"0 0 0 rg 68 694 240 20 re f\nendstream endobj\n%%EOF\n"
        )
        rep_hex = audit_pdf_bytes_stdlib(hex_pdf)
        self.assertEqual(rep_hex["risk_level"], "high")
        self.assertTrue(rep_hex["signals"]["possible_overlay_redaction_risk"])

        # 2. Compressed /ObjStm with hex UTF-16BE /Author -> medium
        obj_payload = _zlib.compress(b"10 0 << /Author <FEFF004A0061006E0065> >>")
        objstm_pdf = (
            b"%PDF-1.5\n1 0 obj << /Type /ObjStm /Filter /FlateDecode /Length "
            + str(len(obj_payload)).encode()
            + b" >>\nstream\n"
            + obj_payload
            + b"\nendstream\nendobj\n%%EOF\n"
        )
        rep_obj = audit_pdf_bytes_stdlib(objstm_pdf)
        self.assertEqual(rep_obj["risk_level"], "medium")
        self.assertEqual(rep_obj["signals"]["info_metadata"].get("Author"), "Jane")

        # 3. Linear O(N) ReDoS protection (< 2s on ~1-4.9 MB hostile payloads)
        for payload in (
            b"%PDF-1.4\n" + b"BT " * 200_000 + b"\n%%EOF\n",
            b"%PDF-1.4\n" + b"BT < ET\n" * 200_000 + b"%%EOF\n",
            b"%PDF-1.4\n" + b"<< /Length 2500000 >>\nstream\nendstream\n" * 40_000 + b"endstrea" * 200_000 + b"\n%%EOF\n",
        ):
            t0 = time.monotonic()
            rep = audit_pdf_bytes_stdlib(payload)
            self.assertEqual(rep["risk_level"], "clean")
            self.assertLess(time.monotonic() - t0, 2.0)

        # 4. Fail-closed CLI exit 2 on missing path, non-PDF, corrupt .pdf, empty dir without --allow-empty
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            empty_dir = td_p / "empty"
            empty_dir.mkdir()
            txt_p = td_p / "notes.txt"
            txt_p.write_text("hello", encoding="utf-8")
            fake_pdf = td_p / "fake.pdf"
            fake_pdf.write_text("<html>not a pdf</html>", encoding="utf-8")

            self.assertEqual(main([str(td_p / "missing.pdf")]), 2)
            self.assertEqual(main([str(txt_p)]), 2)
            self.assertEqual(main([str(fake_pdf)]), 2)
            self.assertEqual(main([str(empty_dir)]), 2)
            self.assertEqual(main(["--allow-empty", str(empty_dir)]), 0)

    def test_v108_parity_stream_space_stateful_fill_utf16_surrogates_and_cli_fail_closed(self):
        import os
        import zlib as _zlib

        # 1. Trailing space after `stream` (`stream \n`) must still inflate /FlateDecode
        inner = b"BT /F1 12 Tf 14 16 Td (CANARY-TRAIL-SPACE) Tj ET\n0 0 0 rg 10 10 180 20 re f\n"
        comp = _zlib.compress(inner)
        trail_pdf = (
            b"%PDF-1.7\n1 0 obj << /Filter /FlateDecode /Length "
            + str(len(comp)).encode()
            + b" >>\nstream \n"
            + comp
            + b"\nendstream\nendobj\n%%EOF\n"
        )
        rep_t = audit_pdf_bytes_stdlib(trail_pdf, canary="CANARY-TRAIL-SPACE")
        self.assertEqual(rep_t["risk_level"], "high")
        self.assertTrue(rep_t["signals"]["canary_found_in_bytes"])
        self.assertTrue(rep_t["signals"]["possible_overlay_redaction_risk"])

        # 2. Stateful `0 0 0 rg` across table rule + `1 w /GS0 gs` catches black redaction rect
        stateful_pdf = (
            b"%PDF-1.7\n1 0 obj << /Length 120 >> stream\n"
            b"BT /F1 12 Tf 14 16 Td (SECRET) Tj ET\n0 0 0 rg\n10 700 400 1 re f\n1 w /GS0 gs\n10 10 100 20 re f\n"
            b"endstream endobj\n%%EOF\n"
        )
        self.assertEqual(audit_pdf_bytes_stdlib(stateful_pdf)["risk_level"], "high")

        # 3. Hex whitespace `<20> Tj` does NOT false-positive
        hex_space_pdf = (
            b"%PDF-1.7\n1 0 obj << /Length 80 >> stream\n"
            b"BT /F1 12 Tf 14 16 Td <20> Tj ET\n0 0 0 rg 10 10 100 20 re f\nendstream endobj\n%%EOF\n"
        )
        self.assertEqual(audit_pdf_bytes_stdlib(hex_space_pdf)["risk_level"], "clean")

        # 4. UTF-16BE surrogate pair (🔒 Report) & lone surrogate stay valid UTF-8
        surr_pdf = b"%PDF-1.7\n1 0 obj << /Title <FEFFD83DDD120020005200650070006F00720074> /Author <FEFFD83D0041> /Contents <FEFF004E006F00740065> >> endobj\n%%EOF\n"
        rep_s = audit_pdf_bytes_stdlib(surr_pdf)
        self.assertEqual(rep_s["signals"]["info_metadata"].get("Title"), "\U0001f512 Report")
        self.assertEqual(rep_s["signals"]["annotation_contents_count"], 1)
        json.dumps(rep_s, ensure_ascii=False).encode("utf-8")

        # 5. Compact /Subtype/XML, /OCProperties, /CropBox+/MediaBox parity with Node
        self.assertEqual(audit_pdf_bytes_stdlib(b"%PDF-1.7\n1 0 obj << /Type/Metadata/Subtype/XML >> endobj\n%%EOF\n")["risk_level"], "medium")
        self.assertEqual(audit_pdf_bytes_stdlib(b"%PDF-1.7\n1 0 obj << /OCProperties << >> >> endobj\n%%EOF\n")["risk_level"], "low")
        self.assertEqual(audit_pdf_bytes_stdlib(b"%PDF-1.7\n1 0 obj << /MediaBox [0 0 612 792] /CropBox [0 0 500 700] >> endobj\n%%EOF\n")["risk_level"], "low")

        # 6. CLI fail-closed: -h/--help paired with target, uppercase .PDF, unreadable subdir, order-independent highest_risk, `failed` JSON key
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            upper_leak = td_p / "LEAK.PDF"
            upper_leak.write_bytes(LEAKY_PDF)
            self.assertEqual(main([str(upper_leak), "--help"]), 2)
            self.assertEqual(main(["-h", str(upper_leak)]), 2)
            self.assertEqual(main(["--help"]), 0)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_up = main(["--json", str(td_p)])
            self.assertEqual(rc_up, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["checked_count"], 1)
            self.assertTrue(payload["results"][0]["failed"])

            # Order-independent highest_risk when mixing invalid + high PDFs
            bad_pdf = td_p / "00_bad.pdf"
            bad_pdf.write_text("not pdf", encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_mix = main(["--json", str(bad_pdf), str(upper_leak)])
            self.assertEqual(rc_mix, 2)
            self.assertEqual(json.loads(buf2.getvalue())["highest_risk"], "high")

            # Unreadable subdir fails closed (exit 2)
            locked = td_p / "locked"
            locked.mkdir()
            (locked / "hidden.pdf").write_bytes(LEAKY_PDF)
            os.chmod(locked, 0o000)
            try:
                if os.geteuid() != 0:
                    self.assertEqual(main(["--allow-empty", str(td_p)]), 2)
            finally:
                os.chmod(locked, 0o700)

        # 7. Unified CTM-aware text/graphics parity + truncated Flate EOF + /Filter\b word boundary
        for label, pdf_bytes in (
            (
                "skia-cm",
                b"%PDF-1.7\n1 0 obj << /Length 120 >> stream\n0.24 0 0 0.24 0 0 cm\nBT /F1 50 Tf 300 2916 Td (SSN: 123-45-6789) Tj ET\n0 0 0 rg 280 2890 600 80 re f\nendstream endobj\n%%EOF\n",
            ),
            (
                "cairo-flip",
                b"%PDF-1.7\n1 0 obj << /Length 120 >> stream\n1 0 0 -1 0 792 cm\nBT /F1 12 Tf 1 0 0 -1 72 100 Tm (SSN: 123-45-6789) Tj ET\n0 0 0 rg 68 88 200 20 re f\nendstream endobj\n%%EOF\n",
            ),
            (
                "ctm-text",
                b"%PDF-1.7\n1 0 obj << /Length 120 >> stream\nq 1 0 0 1 72 700 cm BT /F1 12 Tf 0 0 Td (SSN: 123-45-6789) Tj ET Q\n0 0 0 rg 68 694 200 20 re f\nendstream endobj\n%%EOF\n",
            ),
            (
                "embedded-et",
                b"%PDF-1.7\n1 0 obj << /Length 130 >> stream\nBT /F1 12 Tf 72 750 Td (Meeting: 3:00 PM ET) Tj 0 -50 Td (SSN: 123-45-6789) Tj ET\n0 0 0 rg 68 694 200 20 re f\nendstream endobj\n%%EOF\n",
            ),
            (
                "plus-signed",
                b"%PDF-1.7\n1 0 obj << /Length 110 >> stream\nBT /F1 12 Tf +50 +50 Td (SSN: 123-45-6789) Tj ET\n0 0 0 rg +45 +45 +150 +20 re f\nendstream endobj\n%%EOF\n",
            ),
            (
                "pill-80-verts",
                b"%PDF-1.7\n1 0 obj << /Length 900 >> stream\nBT /F1 12 Tf 120 52 Td (SSN: 123-45-6789) Tj ET\n0 0 0 rg 52 45 m "
                + b" ".join(f"48 {45 + (k % 20)} l".encode() for k in range(70))
                + b" 220 65 l 220 45 l h f\nendstream endobj\n%%EOF\n",
            ),
            (
                "default-black",
                b"%PDF-1.7\n1 0 obj << /Length 95 >> stream\nBT /F1 12 Tf 50 50 Td (SSN: 123-45-6789) Tj ET\n45 45 150 20 re f\nendstream endobj\n%%EOF\n",
            ),
            (
                "devicegray-cs-reset",
                b"%PDF-1.7\n1 0 obj << /Length 120 >> stream\n1 1 1 rg BT /F1 12 Tf 50 50 Td (SSN: 123-45-6789) Tj ET\n/DeviceGray cs 45 45 150 20 re f\nendstream endobj\n%%EOF\n",
            ),
            (
                "array-of-dict-lex",
                b"%PDF-1.4\n2 0 obj\n[ 0 << /P (Section 2 > 1 [Draft) >> ]\nendobj\n3 0 obj\n<< /Length 85 >>\nstream\nBT 72 700 Td (SSN: 123-45-6789) Tj ET\n0 0 0 rg 70 695 120 18 re f\nendstream\nendobj\n%%EOF\n",
            ),
            (
                "tl-before-bt",
                b"%PDF-1.4\n1 0 obj << /Length 125 >> stream\n14 TL\nBT 72 700 Td (Public Header) Tj T* T* T* (SSN: 123-45-6789) Tj ET\n0 0 0 rg 70 652 120 14 re f\nendstream endobj\n%%EOF\n",
            ),
            (
                "tl-across-bt-qq",
                b"%PDF-1.4\n1 0 obj << /Length 165 >> stream\nBT 14 TL 72 760 Td (Title) Tj ET\nq 99 TL Q\nBT 72 700 Td (Line 1) Tj T* T* T* (SSN: 123-45-6789) Tj ET\n0 0 0 rg 70 652 120 14 re f\nendstream endobj\n%%EOF\n",
            ),
            (
                "zero-padded-num",
                b"%PDF-1.4\n1 0 obj << /Length 140 >> stream\nBT 72 700 Td (SSN: 123-45-6789) Tj ET\n0 0 0 rg 000000000000000000000000000070 695 120 18 re f\nendstream endobj\n%%EOF\n",
            ),
        ):
            self.assertEqual(audit_pdf_bytes_stdlib(pdf_bytes)["risk_level"], "high", f"Failed {label}")

        # Truncated zlib & raw-deflate /FlateDecode streams with endstream must NOT fail open
        trunc_zlib = _zlib.compress(b"BT /F1 12 Tf 10 10 Td (SECRET) Tj ET\n0 0 0 rg 5 5 100 20 re f\n")[:10]
        trunc_pdf = (
            b"%PDF-1.7\n1 0 obj << /Filter /FlateDecode /Length "
            + str(len(trunc_zlib)).encode()
            + b" >>\nstream\n"
            + trunc_zlib
            + b"\nendstream\nendobj\n%%EOF\n"
        )
        rep_trunc = audit_pdf_bytes_stdlib(trunc_pdf)
        self.assertEqual(rep_trunc["risk_level"], "low")
        self.assertEqual(rep_trunc["signals"]["flate_streams_decompressed"], 0)
        self.assertEqual(rep_trunc["signals"]["uninspected_streams"], 1)

        # /FilterCustom key must NOT match /Filter\b
        custom_filter_pdf = b"%PDF-1.7\n1 0 obj << /FilterCustom /Foo /Length 12 >>\nstream\nhello world!\nendstream\nendobj\n%%EOF\n"
        rep_cf = audit_pdf_bytes_stdlib(custom_filter_pdf)
        self.assertEqual(rep_cf["risk_level"], "clean")
        self.assertEqual(rep_cf["signals"]["uninspected_streams"], 0)

        # filter_safe_pdfs fails closed on nonexistent root
        with self.assertRaises(FileNotFoundError):
            filter_safe_pdfs("/nonexistent/sophon_test_dir_12345")

    def test_v109_annot_ic_c_cmyk_nested_ap_rotated_rules_escaped_meta_and_open_webui_parity(self):
        import importlib.util as _ilu
        import time as _time

        spec = _ilu.spec_from_file_location(
            "open_webui_tool_v109",
            str(pathlib.Path(__file__).resolve().parents[2] / "examples" / "integrations" / "open-webui-pdf-redaction-audit-tool.py"),
        )
        ow = _ilu.module_from_spec(spec)
        spec.loader.exec_module(ow)

        base_text = b"BT /F1 12 Tf 100 700 Td (SECRET-TARGET) Tj ET\n"
        wrap = lambda extra: b"%PDF-1.5\n1 0 obj << /Length " + str(len(base_text)).encode() + b" >>\nstream\n" + base_text + b"endstream\nendobj\n" + extra + b"\n%%EOF\n"

        cases = [
            ("white-border-black-fill", wrap(b"2 0 obj << /Type /Annot /Subtype /Square /Rect [70 690 300 720] /C [1 1 1] /IC [0 0 0] >> endobj"), "high"),
            ("cmyk-nested-ap", wrap(b"2 0 obj << /Type /Annot /Subtype /Square /AP << /N 9 0 R >> /Rect [70 690 300 720] /IC [0 0 0 1] >> endobj"), "high"),
            ("black-border-white-fill", wrap(b"2 0 obj << /Type /Annot /Subtype /Square /Rect [70 690 300 720] /C [0 0 0] /IC [1 1 1] >> endobj"), "clean"),
            ("black-border-transparent-ic", wrap(b"2 0 obj << /Type /Annot /Subtype /Square /Rect [70 690 300 720] /C [0 0 0] /IC [] >> endobj"), "clean"),
            ("rotated-1pt-rule", b"%PDF-1.5\n1 0 obj << /Length 120 >>\nstream\nBT /F1 12 Tf 120 120 Td (NEAR-RULE) Tj ET\nq 0.7071 0.7071 -0.7071 0.7071 100 100 cm 0 g 0 0 100 1 re f Q\nendstream\nendobj\n%%EOF\n", "clean"),
            ("rotated-box", b"%PDF-1.5\n1 0 obj << /Length 125 >>\nstream\nBT /F1 12 Tf 120 130 Td (UNDER-ROT-BOX) Tj ET\nq 0.7071 0.7071 -0.7071 0.7071 100 100 cm 0 g 0 0 100 20 re f Q\nendstream\nendobj\n%%EOF\n", "high"),
        ]
        for label, pdf_bytes, expected in cases:
            self.assertEqual(audit_pdf_bytes_stdlib(pdf_bytes)["risk_level"], expected, f"core failed {label}")
            self.assertEqual(ow.audit_pdf_bytes_stdlib(pdf_bytes)["risk_level"], expected, f"open-webui failed {label}")

        meta_pdf = b"%PDF-1.5\n1 0 obj << /Author (Acrobat \\(Internal\\) Draft) /Title <FFFE41004200> /Contents (Note \\(secret\\) text) >> endobj\n%%EOF\n"
        for engine_name, fn in (("core", audit_pdf_bytes_stdlib), ("open-webui", ow.audit_pdf_bytes_stdlib)):
            rep = fn(meta_pdf)
            self.assertEqual(rep["signals"]["info_metadata"].get("Author"), "Acrobat (Internal) Draft", engine_name)
            self.assertEqual(rep["signals"]["info_metadata"].get("Title"), "AB", engine_name)
            self.assertEqual(rep["signals"]["annotation_contents_count"], 1, engine_name)
            self.assertTrue(
                any("https://cueoffice.ai/tools/pdf-redaction-checker" in item for item in rep.get("remediation", [])),
                f"{engine_name} missing remediation browser checker URL",
            )

        dos_pdf = b"%PDF-1.5\n" + (b"/Author < " * 150000) + b"\n%%EOF\n"
        t0 = _time.perf_counter()
        rep_dos = audit_pdf_bytes_stdlib(dos_pdf)
        elapsed_ms = (_time.perf_counter() - t0) * 1000.0
        self.assertEqual(rep_dos["risk_level"], "clean")
        self.assertLess(elapsed_ms, 1000.0, f"Python unclosed /Author < flood too slow: {elapsed_ms:.1f}ms")

    def test_v1010_literal_evasion_big_ap_rotated_polygon_and_nested_annot_dos(self):
        import importlib.util as _ilu
        import time as _time

        spec = _ilu.spec_from_file_location(
            "open_webui_tool_v1010",
            str(pathlib.Path(__file__).resolve().parents[2] / "examples" / "integrations" / "open-webui-pdf-redaction-audit-tool.py"),
        )
        ow = _ilu.module_from_spec(spec)
        spec.loader.exec_module(ow)

        base_text = b"BT /F1 12 Tf 100 700 Td (SECRET-V1010) Tj ET\n"
        wrap = lambda extra: b"%PDF-1.5\n1 0 obj << /Length " + str(len(base_text)).encode() + b" >>\nstream\n" + base_text + b"endstream\nendobj\n" + extra + b"\n%%EOF\n"

        big_ap = b"/AP << /N << /IC [1 1 1] /Pad (" + (b"x" * 3000) + b") >> >>"
        cases = [
            ("literal-lt-lt-evasion", wrap(b"2 0 obj << /IC [0 0 0] /Rect [70 690 300 720] /Contents (Note << secret /IC [1 1 1]) /Subtype /Square >> endobj"), "high", True),
            ("spoofed-subtype-in-literal", wrap(b"2 0 obj << /Type /Annot /Subtype /Text /Contents (See << /Subtype /Square /Rect [70 690 300 720] /IC [0 0 0] >>) >> endobj"), "medium", False),
            ("big-3kb-inline-ap", wrap(b"2 0 obj << /Type /Annot " + big_ap + b" /Subtype /Square /Rect [70 690 300 720] /IC [0 0 0] >> endobj"), "high", True),
            ("rotated-45-poly-1pt-thin", b"%PDF-1.5\n1 0 obj << /Length 145 >>\nstream\nBT /F1 12 Tf 135 135 Td (NEAR-DIAG-POLY) Tj ET\nq 0.7071 0.7071 -0.7071 0.7071 100 100 cm 0 g 0 0 m 100 0 l 100 1 l 0 1 l h f Q\nendstream\nendobj\n%%EOF\n", "clean", False),
            ("rotated-45-poly-100x20-box", b"%PDF-1.5\n1 0 obj << /Length 148 >>\nstream\nBT /F1 12 Tf 135 140 Td (UNDER-DIAG-POLY) Tj ET\nq 0.7071 0.7071 -0.7071 0.7071 100 100 cm 0 g 0 0 m 100 0 l 100 20 l 0 20 l h f Q\nendstream\nendobj\n%%EOF\n", "high", True),
        ]
        for label, pdf_bytes, exp_risk, exp_overlay in cases:
            for eng, fn in (("core", audit_pdf_bytes_stdlib), ("open-webui", ow.audit_pdf_bytes_stdlib)):
                rep = fn(pdf_bytes)
                self.assertEqual(rep["risk_level"], exp_risk, f"{eng} failed risk on {label}")
                self.assertEqual(rep["signals"]["possible_overlay_redaction_risk"], exp_overlay, f"{eng} failed overlay on {label}")

        nested_flood = b"%PDF-1.5\n" + (b"<< /Subtype /Square " * 50000) + b"\n%%EOF\n"
        t0 = _time.perf_counter()
        rep_flood = audit_pdf_bytes_stdlib(nested_flood)
        elapsed_ms = (_time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 1500.0, f"Python nested << /Subtype flood too slow: {elapsed_ms:.1f}ms")
        self.assertGreaterEqual(rep_flood["signals"]["uninspected_streams"], 1)

        # Unclosed `(` / `<` before dark annotation or /FlateDecode stream MUST NOT fail open
        import zlib as _zlib
        unclosed_annot = wrap(b"5 0 obj (unclosed literal\nendobj\n6 0 obj << /Type /Annot /Subtype /Square /Rect [70 690 300 720] /IC [0 0 0] >> endobj")
        flate_ov = _zlib.compress(b"BT /F1 12 Tf 100 700 Td (FLATE-AFTER-UNCLOSED) Tj ET\n0 0 0 rg 70 690 230 30 re f\n")
        unclosed_flate_paren = (
            b"%PDF-1.5\n1 0 obj (unclosed\nendobj\n2 0 obj << /Filter /FlateDecode /Length "
            + str(len(flate_ov)).encode()
            + b" >>\nstream\n"
            + flate_ov
            + b"\nendstream\nendobj\n%%EOF\n"
        )
        unclosed_flate_angle = (
            b"%PDF-1.5\n1 0 obj <unclosed\nendobj\n2 0 obj << /Filter /FlateDecode /Length "
            + str(len(flate_ov)).encode()
            + b" >>\nstream\n"
            + flate_ov
            + b"\nendstream\nendobj\n%%EOF\n"
        )
        solo_unclosed = b"%PDF-1.5\n1 0 obj (unclosed\nendobj\n%%EOF\n"
        for eng, fn in (("core", audit_pdf_bytes_stdlib), ("open-webui", ow.audit_pdf_bytes_stdlib)):
            r1 = fn(unclosed_annot)
            self.assertEqual(r1["risk_level"], "high", eng)
            self.assertTrue(r1["signals"]["possible_overlay_redaction_risk"], eng)
            self.assertGreaterEqual(r1["signals"]["uninspected_streams"], 1, eng)
            for payload in (unclosed_flate_paren, unclosed_flate_angle):
                rf = fn(payload)
                self.assertEqual(rf["risk_level"], "high", eng)
                self.assertEqual(rf["signals"]["flate_streams_decompressed"], 1, eng)
            rs = fn(solo_unclosed)
            self.assertEqual(rs["risk_level"], "low", eng)
            self.assertGreaterEqual(rs["signals"]["uninspected_streams"], 1, eng)

        paren_flood = b"%PDF-1.5\n" + (b"( " * 2_200_000) + b"\n%%EOF\n"
        t1 = _time.perf_counter()
        rep_pf = audit_pdf_bytes_stdlib(paren_flood)
        self.assertLess((_time.perf_counter() - t1) * 1000.0, 1500.0)
        self.assertEqual(rep_pf["risk_level"], "low")
        self.assertGreaterEqual(rep_pf["signals"]["uninspected_streams"], 1)

    def test_wave37_python_pdf_sarif_210_summary_and_node_parity(self):
        import json as _json
        import subprocess as _sp
        import tempfile as _tf
        from sophon_pdf_audit import cli as _cli

        repo_root = pathlib.Path(__file__).resolve().parents[2]
        with _tf.TemporaryDirectory() as tmp:
            td = pathlib.Path(tmp)
            leaky = td / "leaky contract.pdf"
            leaky.write_bytes(
                b"%PDF-1.5\n"
                b"1 0 obj << /Author (Internal Reviewer) >> endobj\n"
                b"2 0 obj << /Length 96 >>\nstream\n"
                b"BT /F1 12 Tf 100 700 Td (CANARY-SARIF-42) Tj ET\n"
                b"0 0 0 rg 70 690 230 30 re f\n"
                b"endstream\nendobj\n%%EOF\n%%EOF\n"
            )
            bad = td / "broken.pdf"
            bad.write_bytes(b"NOT A PDF")
            empty_dir = td / "empty"
            empty_dir.mkdir()

            py_sarif = td / "py.sarif"
            py_summary = td / "summary.md"
            rc = _cli.main([
                "--canary", "CANARY-SARIF-42",
                "--sarif", str(py_sarif),
                "--summary-file", str(py_summary),
                str(leaky),
            ])
            self.assertEqual(rc, 1)
            sarif = _json.loads(py_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
            driver = sarif["runs"][0]["tool"]["driver"]
            self.assertEqual(driver["name"], "sophon-pdf-audit")
            self.assertEqual([r["id"] for r in driver["rules"]], [f"SOPHON-PDF-00{i}" for i in range(1, 7)])
            py_rule_ids = sorted(res["ruleId"] for res in sarif["runs"][0]["results"])
            self.assertEqual(py_rule_ids, ["SOPHON-PDF-001", "SOPHON-PDF-002", "SOPHON-PDF-003", "SOPHON-PDF-004"])
            self.assertIn("leaky%20contract.pdf", sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
            self.assertIn("### Sophon PDF Redaction & Metadata Audit", py_summary.read_text(encoding="utf-8"))

            # Cross-engine parity with Node CLI on identical PDF bytes
            node_sarif = td / "node.sarif"
            nres = _sp.run(
                ["node", str(repo_root / "bin" / "audit-pdfs.mjs"), "--canary", "CANARY-SARIF-42", "--sarif", str(node_sarif), str(leaky)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(nres.returncode, 1)
            node_doc = _json.loads(node_sarif.read_text(encoding="utf-8"))
            node_rule_ids = sorted(res["ruleId"] for res in node_doc["runs"][0]["results"])
            self.assertEqual(py_rule_ids, node_rule_ids)

            # Invalid PDF emits SOPHON-PDF-006 (error) and exits 2
            bad_sarif = td / "bad.sarif"
            self.assertEqual(_cli.main(["--sarif", str(bad_sarif), str(bad)]), 2)
            bad_doc = _json.loads(bad_sarif.read_text(encoding="utf-8"))
            self.assertEqual([(r["ruleId"], r["level"]) for r in bad_doc["runs"][0]["results"]], [("SOPHON-PDF-006", "error")])

            # --allow-empty writes valid empty SARIF 2.1.0 and exits 0
            empty_sarif = td / "empty.sarif"
            self.assertEqual(_cli.main(["--allow-empty", "--sarif", str(empty_sarif), str(empty_dir)]), 0)
            self.assertEqual(_json.loads(empty_sarif.read_text(encoding="utf-8"))["runs"][0]["results"], [])

            # Fail closed on CR/LF, NUL bytes, empty paths, and abbreviated flags; accept case-insensitive --fail-on
            self.assertEqual(_cli.main(["--sarif", "bad\npath.sarif", str(leaky)]), 2)
            self.assertEqual(_cli.main(["--summary-file", "bad\rpath.md", str(leaky)]), 2)
            self.assertEqual(_cli.main(["--sarif", "bad\x00path.sarif", str(leaky)]), 2)
            self.assertEqual(_cli.main(["--summary-file", "bad\x00path.md", str(leaky)]), 2)
            self.assertEqual(_cli.main(["bad\x00target.pdf"]), 2)
            self.assertEqual(_cli.main(["--sarif", "", str(leaky)]), 2)
            self.assertEqual(_cli.main(["--sar", str(py_sarif), str(leaky)]), 2)
            self.assertEqual(_cli.main(["--fail-on", "HIGH", str(leaky)]), 1)

    def test_wave62_version_flag_and_module_entrypoint(self):
        import io
        import os
        import pathlib
        import subprocess as _sp
        import sys
        from contextlib import redirect_stdout, redirect_stderr
        from sophon_pdf_audit import __version__, cli as _cli

        for flag in ("--version", "-V"):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = _cli.main([flag])
            self.assertEqual(rc, 0)
            self.assertEqual(buf.getvalue().strip(), f"sophon-pdf-audit {__version__}")

        err = io.StringIO()
        with redirect_stderr(err):
            rc = _cli.main(["--version", "target.pdf"])
        self.assertEqual(rc, 2)
        self.assertIn("cannot be combined", err.getvalue())

        # python3 -m sophon_pdf_audit --version executes cleanly via __main__.py
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        env = dict(os.environ, PYTHONPATH=str(repo_root / "python"))
        mod_res = _sp.run(
            [sys.executable, "-m", "sophon_pdf_audit", "--version"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(mod_res.returncode, 0, mod_res.stderr)
        self.assertEqual(mod_res.stdout.strip(), f"sophon-pdf-audit {__version__}")

    def test_wave69_all_12_python_clis_version_and_sanitize_help_parity(self):
        import importlib
        import io
        import pathlib
        import re
        from contextlib import redirect_stdout, redirect_stderr
        from sophon_pdf_audit import __version__, ooxml_sanitize

        repo_root = pathlib.Path(__file__).resolve().parents[2]
        toml_text = (repo_root / "python" / "pyproject.toml").read_text(encoding="utf-8")
        section = toml_text.split("[project.scripts]")[1].split("[")[0]
        scripts = re.findall(r'^([a-z0-9-]+)\s*=\s*"([^"]+):main"', section, re.M)
        self.assertEqual(len(scripts), 12)

        for cli_name, mod_name in scripts:
            mod = importlib.import_module(mod_name)
            for flag in ("--version", "-V"):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = mod.main([flag])
                self.assertEqual(rc, 0, f"{cli_name} {flag}")
                self.assertEqual(buf.getvalue().strip(), f"{cli_name} {__version__}")
            err = io.StringIO()
            with redirect_stderr(err):
                rc2 = mod.main(["--version", "dummy.docx"])
            self.assertEqual(rc2, 2, f"{cli_name} combined --version must fail closed")
            self.assertIn("cannot be combined", err.getvalue())

        # sophon-ooxml-sanitize sole-arg --help parity with Node CLI
        help_buf = io.StringIO()
        with redirect_stdout(help_buf):
            self.assertEqual(ooxml_sanitize.main(["--help"]), 0)
        self.assertIn("sophon-ooxml-sanitize", help_buf.getvalue())
        help_err = io.StringIO()
        with redirect_stderr(help_err):
            self.assertEqual(ooxml_sanitize.main(["--help", "doc.docx"]), 2)
        self.assertIn("cannot be combined", help_err.getvalue())

    def test_p1_paint_order_dark_banner_evasions_and_non_ocr_image_only_parity(self):
        import importlib.util as _ilu
        import tempfile
        import zlib
        from sophon_pdf_audit import cli as _cli

        spec = _ilu.spec_from_file_location(
            "open_webui_tool_p1",
            str(pathlib.Path(__file__).resolve().parents[2] / "examples" / "integrations" / "open-webui-pdf-redaction-audit-tool.py"),
        )
        ow = _ilu.module_from_spec(spec)
        spec.loader.exec_module(ow)

        def wrap_stream(body: str, extra: str = "") -> bytes:
            b = body.encode("latin-1")
            return (
                b"%PDF-1.4\n1 0 obj << /Length "
                + str(len(b)).encode("ascii")
                + b" >>\nstream\n"
                + b
                + b"\nendstream\nendobj\n"
                + extra.encode("latin-1")
                + b"%%EOF\n"
            )

        benign = [
            ("charcoal-banner-white-rgb", "0.05 0.05 0.05 rg 50 700 512 44 re f\n1 1 1 rg BT /F1 16 Tf 64 716 Td (QUARTERLY PUBLIC SUMMARY) Tj ET"),
            ("black-table-white-rgb", "0 0 0 rg 50 680 512 24 re f\n1 1 1 rg BT /F1 11 Tf 64 688 Td (Region Q1 Revenue Status) Tj ET"),
            ("gray-black-banner-light-gray", "0 g 50 700 400 32 re f\n0.9 g BT /F1 14 Tf 64 712 Td (Executive Header) Tj ET"),
            ("cmyk-black-banner-white-cmyk", "0 0 0 1 k 50 700 400 32 re f\n0 0 0 0 k BT /F1 14 Tf 64 712 Td (CMYK White Header) Tj ET"),
            ("explicit-rgb-cs-scn", "0 0 0 rg 50 700 400 32 re f\n/DeviceRGB cs 1 1 1 scn BT /F1 14 Tf 64 712 Td (SCN White Header) Tj ET"),
            ("tm-scaled-font-size", "0 0 0 rg 50 700 400 32 re f\n1 1 1 rg BT /F1 1 Tf 12 0 0 12 64 712 Tm (Tm Scaled Header) Tj ET"),
            ("saved-gs-banner-white", "0 0 0 rg 50 700 400 32 re f\nq 1 1 1 rg BT /F1 14 Tf 64 712 Td (Scoped White Header) Tj ET Q"),
        ]
        for label, body in benign:
            pdf = wrap_stream(body)
            for eng, fn in (("core", audit_pdf_bytes_stdlib), ("open-webui", ow.audit_pdf_bytes_stdlib)):
                rep = fn(pdf)
                self.assertFalse(rep["signals"]["possible_overlay_redaction_risk"], f"{eng} FP on {label}")
                self.assertEqual(rep["risk_level"], "clean", f"{eng} risk on {label}")

        evasions = [
            ("white-text-before-black-box", "1 1 1 rg BT /F1 14 Tf 64 712 Td (SECRET-BEFORE-BOX) Tj ET\n0 0 0 rg 50 700 400 32 re f", ""),
            ("sandwich-second-black-box", "0 0 0 rg 50 700 400 32 re f\n1 1 1 rg BT /F1 14 Tf 64 712 Td (SECRET-SANDWICH) Tj ET\n0 0 0 rg 55 704 220 20 re f", ""),
            ("dark-on-dark-after-rect", "0 0 0 rg 50 700 400 32 re f\n0.1 0.1 0.1 rg BT /F1 14 Tf 64 712 Td (SECRET-DARK-ON-DARK) Tj ET", ""),
            ("invisible-3tr-white-after-rect", "0 0 0 rg 50 700 400 32 re f\n1 1 1 rg 3 Tr BT /F1 14 Tf 64 712 Td (SECRET-3TR) Tj ET", ""),
            ("stroked-1tr-white-after-rect", "0 0 0 rg 50 700 400 32 re f\n1 1 1 rg 1 Tr BT /F1 14 Tf 64 712 Td (SECRET-1TR) Tj ET", ""),
            ("fill-and-thick-stroke-2tr-after-rect", "0 g 0 0 220 80 re f\n0 G 5 w 1 g BT 2 Tr /F1 12 Tf 20 30 Td (SECRET-2TR) Tj ET", ""),
            ("zero-tz-white-after-rect", "0 g 0 0 220 80 re f\n1 g BT 0 Tz /F1 12 Tf 20 30 Td (SECRET-0TZ) Tj ET", ""),
            ("degenerate-singular-tm-after-rect", "0 g 0 0 220 80 re f\n1 g BT /F1 12 Tf 1 0 1 0 20 30 Tm (SECRET-SINGULAR-TM) Tj ET", ""),
            (
                "extgstate-ca0-white-after-rect",
                "0 g 0 0 220 80 re f\n/GS1 gs 1 g BT /F1 12 Tf 20 30 Td (SECRET-CA0) Tj ET",
                "2 0 obj << /Type /ExtGState /ca 0 >> endobj\n",
            ),
            (
                "extgstate-bm-multiply-after-rect",
                "0 g 0 0 220 80 re f\n/GS1 gs 1 g BT /F1 12 Tf 20 30 Td (SECRET-BM-MULT) Tj ET",
                "2 0 obj << /Type /ExtGState /BM /Multiply >> endobj\n",
            ),
            ("micro-font-white-after-rect", "0 0 0 rg 50 700 400 32 re f\n1 1 1 rg BT /F1 0.5 Tf 64 712 Td (SECRET-MICRO) Tj ET", ""),
            ("y-collapsed-tm-white-after-rect", "0 0 0 rg 50 700 400 32 re f\n1 1 1 rg BT /F1 12 Tf 1 0 0 0.001 64 712 Tm (SECRET-COLLAPSED) Tj ET", ""),
            ("mid-bt-color-switch-no-coalesce", "0 0 0 rg 50 700 400 32 re f\nBT /F1 12 Tf 64 712 Td 1 1 1 rg (Public ) Tj 0 0 0 rg (SECRET-HIDDEN) Tj ET", ""),
            ("separation-cs-1-scn-failsafe", "0 0 0 rg 50 700 400 32 re f\n/Separation cs 1 scn BT /F1 12 Tf 64 712 Td (SECRET-SEP-INK) Tj ET", ""),
            (
                "annot-over-white-text",
                "1 1 1 rg BT /F1 14 Tf 64 712 Td (SECRET-UNDER-ANNOT) Tj ET",
                "2 0 obj << /Type /Annot /Subtype /Square /Rect [50 700 300 732] /IC [0 0 0] >> endobj\n",
            ),
            (
                "cross-stream-black-overlay",
                "1 1 1 rg BT /F1 14 Tf 64 712 Td (SECRET-CROSS-STREAM) Tj ET",
                "2 0 obj << /Length 30 >>\nstream\n0 0 0 rg 50 700 300 32 re f\nendstream\nendobj\n",
            ),
        ]
        for label, body, extra in evasions:
            pdf = wrap_stream(body, extra)
            for eng, fn in (("core", audit_pdf_bytes_stdlib), ("open-webui", ow.audit_pdf_bytes_stdlib)):
                rep = fn(pdf)
                self.assertTrue(rep["signals"]["possible_overlay_redaction_risk"], f"{eng} missed {label}")
                self.assertEqual(rep["risk_level"], "high", f"{eng} risk on {label}")

        multi_tr_pdf = (
            b"%PDF-1.7\n"
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Contents [4 0 R 5 0 R] >> endobj\n"
            b"4 0 obj << /Length 10 >>\nstream\nBT 3 Tr ET\nendstream\nendobj\n"
            b"5 0 obj << /Length 62 >>\nstream\n0 g 0 0 220 80 re f\n1 g BT /F1 12 Tf 20 30 Td (TEST) Tj ET\nendstream\nendobj\n%%EOF\n"
        )
        split_canary_pdf = wrap_stream("BT /F1 12 Tf 20 30 Td (Test ) Tj 0 g (D) Tj 0 g (oc) Tj ET")
        switch_canary_pdf = wrap_stream("BT /F1 12 Tf 20 30 Td 1 1 1 rg (Test ) Tj 0 0 0 rg (Doc) Tj ET")
        indirect_img_pdf = (
            b"%PDF-1.7\n1 0 obj << /Length 28 >>\nstream\nq 100 0 0 100 0 0 cm /Im1 Do Q\nendstream\nendobj\n"
            b"2 0 obj << /Type /XObject /Subtype 6 0 R /Width 2 /Height 2 /Length 4 >>\nstream\n\x00\x00\x00\x00\nendstream\nendobj\n"
            b"6 0 obj /Image endobj\n%%EOF\n"
        )
        wide_ws_img_pdf = (
            b"%PDF-1.7\n1 0 obj << /Length 28 >>\nstream\nq 100 0 0 100 0 0 cm /Im1 Do Q\nendstream\nendobj\n"
            b"2 0 obj << /Type /XObject /Subtype                         /Image /Width 2 /Height 2 /Length 4 >>\nstream\n\x00\x00\x00\x00\nendstream\nendobj\n%%EOF\n"
        )
        for eng, fn in (("core", audit_pdf_bytes_stdlib), ("open-webui", ow.audit_pdf_bytes_stdlib)):
            mt = fn(multi_tr_pdf)
            self.assertTrue(mt["signals"]["possible_overlay_redaction_risk"], eng)
            self.assertEqual(mt["risk_level"], "high", eng)

            sc = fn(split_canary_pdf, canary="Test Doc")
            self.assertTrue(sc["signals"]["canary_found_in_bytes"], eng)
            self.assertEqual(sc["risk_level"], "high", eng)

            sw = fn(switch_canary_pdf, canary="Test Doc")
            self.assertTrue(sw["signals"]["canary_found_in_bytes"], eng)
            self.assertEqual(sw["risk_level"], "high", eng)

            ii = fn(indirect_img_pdf)
            self.assertEqual(ii["risk_level"], "low", eng)
            self.assertEqual(ii["signals"]["image_xobjects_count"], 1, eng)
            self.assertTrue(ii["signals"]["image_only_unverified_without_ocr"], eng)

            ww = fn(wide_ws_img_pdf)
            self.assertEqual(ww["risk_level"], "low", eng)
            self.assertEqual(ww["signals"]["image_xobjects_count"], 1, eng)
            self.assertTrue(ww["signals"]["image_only_unverified_without_ocr"], eng)

        shared_hdr_pdf = (
            b"%PDF-1.7\n"
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            b"2 0 obj << /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >> endobj\n"
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Contents [6 0 R 7 0 R] >> endobj\n"
            b"4 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Contents [6 0 R 8 0 R] >> endobj\n"
            b"6 0 obj << /Length 64 >>\nstream\n0 g 0 50 220 30 re f\n1 g BT /F1 12 Tf 20 60 Td (Summary) Tj ET\nendstream\nendobj\n"
            b"7 0 obj << /Length 42 >>\nstream\n0 g BT /F1 12 Tf 20 20 Td (Page 1) Tj ET\nendstream\nendobj\n"
            b"8 0 obj << /Length 42 >>\nstream\n0 g BT /F1 12 Tf 20 20 Td (Page 2) Tj ET\nendstream\nendobj\n%%EOF\n"
        )

        def build_extgs_pdf(gs_inv: str) -> bytes:
            body = f"{gs_inv}\n0 g 0 0 220 80 re f\n1 g BT /F1 12 Tf 20 30 Td (Summary) Tj ET".encode("latin-1")
            return (
                b"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
                b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
                b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Resources << /ExtGState << /A << /ca 1 >> /B << /ca 0.25 >> >> >> /Contents 4 0 R >> endobj\n"
                + f"4 0 obj << /Length {len(body)} >>\nstream\n".encode("ascii")
                + body
                + b"\nendstream\nendobj\n%%EOF\n"
            )

        for eng, fn in (("core", audit_pdf_bytes_stdlib), ("open-webui", ow.audit_pdf_bytes_stdlib)):
            sh = fn(shared_hdr_pdf)
            self.assertFalse(sh["signals"]["possible_overlay_redaction_risk"], eng)
            self.assertEqual(sh["risk_level"], "clean", eng)

            ok_gs = fn(build_extgs_pdf("/A gs"))
            self.assertFalse(ok_gs["signals"]["possible_overlay_redaction_risk"], eng)
            self.assertEqual(ok_gs["risk_level"], "clean", eng)

            bad_gs = fn(build_extgs_pdf("/B gs"))
            self.assertTrue(bad_gs["signals"]["possible_overlay_redaction_risk"], eng)
            self.assertEqual(bad_gs["risk_level"], "high", eng)

            restored_gs = fn(build_extgs_pdf("/B gs /A gs"))
            self.assertFalse(restored_gs["signals"]["possible_overlay_redaction_risk"], eng)
            self.assertEqual(restored_gs["risk_level"], "clean", eng)

        sticky_bm_pdf = (
            b"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Resources << /ExtGState << /A << /ca 1 >> /C << /ca 0.25 /BM /Multiply >> >> >> /Contents 4 0 R >> endobj\n"
            b"4 0 obj << /Length 80 >>\nstream\n/C gs /A gs\n0 g 0 0 220 80 re f\n1 g BT /F1 12 Tf 20 30 Td (Summary) Tj ET\nendstream\nendobj\n%%EOF\n"
        )
        page_kids = " ".join(f"{idx + 4} 0 R" for idx in range(450))
        page_objs = "".join(
            f"{idx + 4} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Contents 3 0 R >> endobj\n"
            for idx in range(450)
        )
        many_page_pdf = (
            "%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            f"2 0 obj << /Type /Pages /Kids [{page_kids}] /Count 450 >> endobj\n"
            "3 0 obj << /Length 64 >>\nstream\n0 g 0 0 220 80 re f\n1 g BT /F1 12 Tf 20 30 Td (Summary) Tj ET\nendstream\nendobj\n"
            + page_objs
            + "%%EOF\n"
        ).encode("latin-1")
        for eng, fn in (("core", audit_pdf_bytes_stdlib), ("open-webui", ow.audit_pdf_bytes_stdlib)):
            self.assertEqual(fn(sticky_bm_pdf)["risk_level"], "high", eng)
            mp = fn(many_page_pdf)
            self.assertEqual(mp["risk_level"], "clean", eng)
            self.assertEqual(mp["signals"]["uninspected_streams"], 0, eng)

        img_only_pdf = (
            b"%PDF-1.4\n1 0 obj << /Length 30 >>\nstream\nq 200 0 0 200 72 500 cm /Im1 Do Q\nendstream\nendobj\n"
            b"2 0 obj << /Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length 12 >>\n"
            b"stream\n\xf0\xf0\xf0\x14\x14\x14\x14\x14\x14\xf0\xf0\xf0\nendstream\nendobj\n%%EOF\n"
        )
        z_img = zlib.compress(bytes([240, 240, 240, 20, 20, 20]))
        flate_img_pdf = (
            b"%PDF-1.4\n1 0 obj << /Length 28 >>\nstream\nq 100 0 0 100 0 0 cm /Im1 Do Q\nendstream\nendobj\n"
            + f"2 0 obj << /Type /XObject /Sub#74ype /Im#61ge /Width 2 /Height 1 /Filter /FlateDecode /Length {len(z_img)} >>\nstream\n".encode("ascii")
            + z_img
            + b"\nendstream\nendobj\n%%EOF\n"
        )
        img_with_text_pdf = (
            b"%PDF-1.4\n1 0 obj << /Length 48 >>\nstream\nBT /F1 12 Tf 72 720 Td (Visible Document Text) Tj ET\nendstream\nendobj\n"
            b"2 0 obj << /Type /XObject /Subtype /Image /Width 2 /Height 2 /Length 4 >>\nstream\n\x00\x00\x00\x00\nendstream\nendobj\n%%EOF\n"
        )
        a85_img_pdf = (
            b"%PDF-1.4\n1 0 obj << /Filter /ASCII85Decode /Length 4 >>\nstream\n!!!!\nendstream\nendobj\n"
            b"2 0 obj << /Type /XObject /Subtype /Image /Width 2 /Height 2 /Length 4 >>\nstream\n\x00\x00\x00\x00\nendstream\nendobj\n%%EOF\n"
        )

        for eng, fn in (("core", audit_pdf_bytes_stdlib), ("open-webui", ow.audit_pdf_bytes_stdlib)):
            r1 = fn(img_only_pdf)
            self.assertEqual(r1["risk_level"], "low", eng)
            self.assertTrue(r1["signals"]["image_only_unverified_without_ocr"], eng)
            self.assertEqual(r1["signals"]["image_xobjects_count"], 1, eng)
            self.assertEqual(r1["signals"]["extracted_text_spans_count"], 0, eng)

            r2 = fn(flate_img_pdf)
            self.assertEqual(r2["risk_level"], "low", eng)
            self.assertTrue(r2["signals"]["image_only_unverified_without_ocr"], eng)

            r3 = fn(img_with_text_pdf)
            self.assertEqual(r3["risk_level"], "clean", eng)
            self.assertFalse(r3["signals"]["image_only_unverified_without_ocr"], eng)

            r4 = fn(a85_img_pdf)
            self.assertEqual(r4["risk_level"], "low", eng)
            self.assertFalse(r4["signals"]["image_only_unverified_without_ocr"], eng)

        # Python CLI SARIF SOPHON-PDF-006 parity
        with tempfile.TemporaryDirectory() as td:
            p_pdf = pathlib.Path(td) / "scanned-image-only.pdf"
            p_sarif = pathlib.Path(td) / "img-only.sarif"
            p_pdf.write_bytes(img_only_pdf)
            self.assertEqual(_cli.main(["--fail-on", "high", "--sarif", str(p_sarif), str(p_pdf)]), 0)
            self.assertEqual(_cli.main(["--fail-on", "low", str(p_pdf)]), 1)
            sarif = json.loads(p_sarif.read_text(encoding="utf-8"))
            pdf006 = [x for x in sarif["runs"][0]["results"] if x["ruleId"] == "SOPHON-PDF-006"]
            self.assertEqual(len(pdf006), 1)
            self.assertEqual(pdf006[0]["level"], "note")
            self.assertIn("Image-only PDF", pdf006[0]["message"]["text"])


if __name__ == "__main__":
    unittest.main()
