"""Pure Python stdlib tests for ISO 32000-1 /ToUnicode CMap, /ObjStm, /Encoding + /Differences,
single-pass prepare cache, and CMap bomb DoS bounds (Wave 25 / v1.13.0)."""

from __future__ import annotations

import time
import unittest
import zlib
from unittest import mock

from sophon_pdf_audit import core as pdf_core
from sophon_pdf_audit import doc_injection, doc_pii, doc_prepare, ooxml
from sophon_pdf_audit.pdf_cmap import decode_cmap_bytes, parse_to_unicode_cmap


def _flate(text: str) -> bytes:
    return zlib.compress(text.encode("latin-1"))


def _build_pdf(objects: list[dict]) -> bytes:
    parts = [b"%PDF-1.7\n"]
    for obj in objects:
        if "stream" in obj:
            raw = obj["stream"] if isinstance(obj["stream"], bytes) else obj["stream"].encode("latin-1")
            hdr = f"{obj['id']} 0 obj\n<< {obj.get('dict', '')} /Length {len(raw)} >>\nstream\n".encode("latin-1")
            parts.extend([hdr, raw, b"\nendstream\nendobj\n"])
        else:
            parts.append(f"{obj['id']} 0 obj\n{obj['body']}\nendobj\n".encode("latin-1"))
    parts.append(b"%%EOF\n")
    return b"".join(parts)


class TestPdfCMapAndW25(unittest.TestCase):
    def test_cmap_bfchar_bfrange_surrogate_and_bomb_bounds(self) -> None:
        cmap = parse_to_unicode_cmap(
            "begincmap\n"
            "1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n"
            "2 beginbfchar\n<0001> <5B63>\n<0002> <D83DDE00>\nendbfchar\n"
            "2 beginbfrange\n<0010> <0012> <0041>\n<0020> <0021> [<00660069> <0021>]\nendbfrange\n"
            "endcmap"
        )
        self.assertIsNotNone(cmap)
        txt, matched, _unmapped, _fallback = decode_cmap_bytes(bytes.fromhex("0001000200100011001200200021"), cmap)
        self.assertEqual(matched, 7)
        self.assertEqual(txt, "季😀ABCfi!")

        bomb_ranges = "\n".join("<0000> <FFFF> <0000>" for _ in range(50))
        bomb = f"begincmap\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n50 beginbfrange\n{bomb_ranges}\nendbfrange\nendcmap"
        t0 = time.perf_counter()
        parsed_bomb = parse_to_unicode_cmap(bomb)
        self.assertIsNotNone(parsed_bomb)
        self.assertLessEqual(parsed_bomb["total_mappings"], 16384)
        self.assertLess(time.perf_counter() - t0, 3.0)

    def test_single_pass_prepare_cache_pdf_runs_inspect_once(self) -> None:
        cmap = "begincmap 1 begincodespacerange <00> <FF> endcodespacerange 3 beginbfchar <01> <0048> <02> <0069> <03> <0021> endbfchar endcmap"
        content = "BT 1 0 0 1 72 720 Tm /F1 12 Tf <010203> Tj ET"
        pdf = _build_pdf([
            {"id": 1, "body": "<< /Type /Catalog /Pages 2 0 R >>"},
            {"id": 2, "body": "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
            {"id": 3, "body": "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R >>"},
            {"id": 4, "body": "<< /Type /Font /Subtype /TrueType /ToUnicode 5 0 R >>"},
            {"id": 5, "dict": "/Filter /FlateDecode", "stream": _flate(cmap)},
            {"id": 6, "dict": "/Filter /FlateDecode", "stream": _flate(content)},
        ])
        with mock.patch.object(pdf_core, "_inspect_pdf_streams", wraps=pdf_core._inspect_pdf_streams) as spy:
            res = doc_prepare.prepare_document_for_llm_bytes(pdf)
            self.assertEqual(res["valid_document"], True)
            self.assertEqual(res["safe_chunks"][0]["text"], "Hi!")
            self.assertEqual(spy.call_count, 1, f"Expected single-pass PDF stream inflation, got {spy.call_count} calls")

    def test_pdf_fake_redaction_overlay_and_canary_on_cmap_text(self) -> None:
        cmap = (
            "begincmap 1 begincodespacerange <00> <FF> endcodespacerange "
            "6 beginbfchar <01> <0053> <02> <0045> <03> <0043> <04> <0052> <05> <0054> <06> <0021> endbfchar endcmap"
        )
        content = "BT 1 0 0 1 100 700 Tm /F1 12 Tf <01020304020506> Tj ET\n0 0 0 rg 90 690 120 24 re f\n"
        pdf = _build_pdf([
            {"id": 1, "body": "<< /Type /Page /Resources << /Font << /F1 2 0 R >> >> /Contents 4 0 R >>"},
            {"id": 2, "body": "<< /Type /Font /Subtype /TrueType /ToUnicode 3 0 R >>"},
            {"id": 3, "dict": "/Filter /FlateDecode", "stream": _flate(cmap)},
            {"id": 4, "dict": "/Filter /FlateDecode", "stream": _flate(content)},
        ])
        aud = pdf_core.audit_pdf_bytes_stdlib(pdf, canary="SECRET!")
        self.assertEqual(aud["risk_level"], "high")
        self.assertTrue(aud["signals"]["possible_overlay_redaction_risk"])
        self.assertTrue(aud["signals"]["canary_found_in_bytes"])
        self.assertEqual(aud["signals"]["cmap_fonts_decoded"], 1)

    def test_w251_cache_invalidation_and_spoofed_binary_stream_and_split_tj(self) -> None:
        clean_pdf = _build_pdf([
            {"id": 1, "body": "<< /Type /Page /Contents 2 0 R >>"},
            {"id": 2, "stream": "BT /F1 12 Tf 72 720 Td (Clean text) Tj ET"},
        ])
        spoof_stream = (
            "BT /F1 12 Tf 72 720 Td (AKIA) Tj (IOSFODNN7EXAMPLE) Tj ET\n"
            "0 0 0 rg 60 710 240 24 re f\n"
        )
        spoof_pdf = _build_pdf([
            {"id": 1, "body": "<< /Type /Page /Contents 2 0 R >>"},
            {"id": 2, "dict": "/Filter /FlateDecode /Length1 123 /Subtype /Image /Width 100 /Height 100", "stream": _flate(spoof_stream)},
        ])
        cache: dict = {}
        self.assertEqual(pdf_core.audit_pdf_bytes_stdlib(clean_pdf, _cache=cache)["risk_level"], "clean")
        dirty_aud = pdf_core.audit_pdf_bytes_stdlib(spoof_pdf, _cache=cache)
        self.assertEqual(dirty_aud["risk_level"], "high")
        self.assertTrue(dirty_aud["signals"]["possible_overlay_redaction_risk"])
        dirty_pii = doc_pii.scan_document_pii_bytes(spoof_pdf, _cache=cache)
        self.assertGreaterEqual(dirty_pii["summary"]["by_rule"].get("SOPHON-PII-001", 0), 1)


if __name__ == "__main__":
    unittest.main()
