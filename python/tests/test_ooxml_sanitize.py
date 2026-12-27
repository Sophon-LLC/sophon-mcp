"""Unit & parity tests for Copy-Only Deterministic OOXML Sanitizer (Wave 26 / v1.14.0)."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest

from sophon_pdf_audit.ooxml import audit_ooxml_bytes
from sophon_pdf_audit.ooxml_sanitize import (
    SANITIZE_ENGINE_VERSION,
    build_deterministic_zip_bytes,
    main as sanitize_cli_main,
    sanitize_ooxml_bytes,
)


def _make_zip(entries: dict[str, str | bytes]) -> bytes:
    return build_deterministic_zip_bytes(
        [(k, v if isinstance(v, (bytes, bytearray)) else v.encode("utf-8")) for k, v in entries.items()]
    )


def _leaky_docx() -> bytes:
    return _make_zip(
        {
            "[Content_Types].xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/>'
                '<Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>'
                '<Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>'
                '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
                "</Types>"
            ),
            "_rels/.rels": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
                '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
                "</Relationships>"
            ),
            "word/_rels/document.xml.rels": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>'
                '<Relationship Id="rId2" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>'
                '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://evil.example/tpl.dotm" TargetMode="External"/>'
                "</Relationships>"
            ),
            "word/document.xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
                "<w:p><w:r><w:t>Public &#x202E;Amount: </w:t></w:r>"
                '<w:del w:id="1" w:author="Alice"><w:r><w:delText>SECRET_FLOOR_40M</w:delText></w:r></w:del>'
                '<w:ins w:id="2" w:author="Bob"><w:r><w:t>$52M</w:t></w:r></w:ins>'
                '<w:r><w:rPr><w:vanish/></w:rPr><w:t>SECRET_VANISHED</w:t></w:r></w:p>'
                '<w:p><w:fldSimple w:instr="DDEAUTO cmd /c calc.exe"><w:r><w:t>bad</w:t></w:r></w:fldSimple></w:p>'
                "</w:body></w:document>"
            ),
            "word/comments.xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                '<w:comment w:id="1" w:author="Legal"><w:p><w:r><w:t>INTERNAL_COMMENT</w:t></w:r></w:p></w:comment>'
                "</w:comments>"
            ),
            "word/vbaProject.bin": bytes([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]),
            "docProps/core.xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Alice Secret</dc:creator></cp:coreProperties>'
            ),
        }
    )


class TestOoxmlSanitizePython(unittest.TestCase):
    def test_docx_remediation_and_determinism(self) -> None:
        self.assertEqual(SANITIZE_ENGINE_VERSION, "1.12.0")
        raw = _leaky_docx()
        res = sanitize_ooxml_bytes(raw, preset="external_share", redline_mode="accept_all")
        self.assertTrue(res["ok"])
        self.assertEqual(res["format"], "docx")
        self.assertEqual(res["before_vs_after"]["before"]["risk_level"], "high")
        self.assertEqual(res["before_vs_after"]["after"]["risk_level"], "clean")
        self.assertTrue(res["before_vs_after"]["verified_clean"])
        self.assertIsInstance(res["sanitized_bytes"], bytes)

        res2 = sanitize_ooxml_bytes(raw, preset="external_share", redline_mode="accept_all")
        self.assertEqual(res["after_sha256"], res2["after_sha256"])

        post = audit_ooxml_bytes(res["sanitized_bytes"], canary="SECRET_FLOOR_40M")
        self.assertEqual(post["risk_level"], "clean")
        self.assertFalse(post["signals"]["canary_found_in_ooxml"])
        self.assertEqual(len(post["signals"].get("broken_internal_rels") or []), 0)

    def test_fail_closed_etag_and_security(self) -> None:
        raw = _leaky_docx()
        sha = hashlib.sha256(raw).hexdigest()
        bad = sanitize_ooxml_bytes(raw, if_match_sha256="0" * 64)
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["error_code"], "ETAG_MISMATCH")

        ok = sanitize_ooxml_bytes(raw, if_match_sha256=sha)
        self.assertTrue(ok["ok"])

        ole2 = bytes([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) + b"EncryptionInfo\x00EncryptedPackage"
        enc = sanitize_ooxml_bytes(ole2)
        self.assertFalse(enc["ok"])
        self.assertEqual(enc["error_code"], "ENCRYPTED_PACKAGE")

        with self.assertRaises(ValueError):
            _make_zip({"../evil.xml": "<x/>", "word/document.xml": "<w:document/>"})
        raw_slip = _make_zip({"aa/evil.xml": "<x/>", "word/document.xml": "<w:document/>"}).replace(b"aa/evil.xml", b"../evil.xml")
        self.assertFalse(sanitize_ooxml_bytes(raw_slip)["ok"])

    def test_copy_only_cli_invariants(self) -> None:
        raw = _leaky_docx()
        sha = hashlib.sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "in.docx")
            dst = os.path.join(td, "out.clean.docx")
            with open(src, "wb") as f:
                f.write(raw)

            # Refuses in-place overwrite
            self.assertEqual(sanitize_cli_main([src, "--out", src]), 2)

            # Dry run creates no output file
            self.assertEqual(sanitize_cli_main([src, "--dry-run", "--json"]), 0)
            self.assertFalse(os.path.exists(dst))

            # Writes copy cleanly
            self.assertEqual(sanitize_cli_main([src, "--out", dst, "--if-match", sha, "--fail-on-remaining", "--json"]), 0)
            self.assertTrue(os.path.exists(dst))

            # Refuses overwrite without --force
            self.assertEqual(sanitize_cli_main([src, "--out", dst]), 2)

            # Implicit default accept_all emits caution warning via CLI; explicit --redline-mode suppresses it
            import io
            from contextlib import redirect_stdout
            buf_def = io.StringIO()
            with redirect_stdout(buf_def):
                self.assertEqual(sanitize_cli_main([src, "--dry-run", "--json"]), 0)
            rep_def = json.loads(buf_def.getvalue())
            self.assertTrue(any('default redline_mode="accept_all"' in w for w in rep_def.get("warnings", [])))

            buf_exp = io.StringIO()
            with redirect_stdout(buf_exp):
                self.assertEqual(sanitize_cli_main([src, "--dry-run", "--redline-mode", "accept_all", "--json"]), 0)
            rep_exp = json.loads(buf_exp.getvalue())
            self.assertFalse(any('default redline_mode="accept_all"' in w for w in rep_exp.get("warnings", [])))


if __name__ == "__main__":
    unittest.main()
