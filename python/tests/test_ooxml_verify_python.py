"""Tests for zero-dependency Python stdlib verify_ooxml_bytes & sophon-ooxml-verify CLI."""

from __future__ import annotations

import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from sophon_pdf_audit.ooxml_verify import VERIFY_ENGINE_VERSION, verify_ooxml_bytes

CONTENT_TYPES = '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'
ROOT_RELS = '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>'


def make_zip(parts: list[tuple[str, str | bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in parts:
            zf.writestr(name, data)
    return buf.getvalue()


class TestOoxmlVerifyPython(unittest.TestCase):
    def test_xlsx_cycle_missing_cache_dangling_sheet_and_hardcoded_plug(self) -> None:
        self.assertEqual(VERIFY_ENGINE_VERSION, "1.10.0")
        xlsx = make_zip([
            ("[Content_Types].xml", CONTENT_TYPES),
            ("_rels/.rels", ROOT_RELS),
            ("xl/workbook.xml", '<workbook><sheets><sheet name="Model" sheetId="1" r:id="rId1"/></sheets></workbook>'),
            ("xl/_rels/workbook.xml.rels", '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>'),
            (
                "xl/worksheets/sheet1.xml",
                "<worksheet><sheetData>"
                '<row r="1"><c r="A1"><v>1</v></c><c r="B1"><f>A1*10</f><v>10</v></c></row>'
                '<row r="2"><c r="A2"><v>2</v></c><c r="B2"><f>A2*10</f><v>20</v></c></row>'
                '<row r="3"><c r="A3"><v>3</v></c><c r="B3"><v>777</v></c></row>'
                '<row r="4"><c r="A4"><v>4</v></c><c r="B4"><f>A4*10</f><v>40</v></c></row>'
                '<row r="5"><c r="C1"><f>C2+1</f><v>1</v></c><c r="C2"><f>C1+1</f></c></row>'
                '<row r="6"><c r="D1"><f>GhostSheet!A1</f><v>0</v></c></row>'
                "</sheetData></worksheet>",
            ),
        ])
        res = verify_ooxml_bytes(xlsx)
        self.assertTrue(res["valid_ooxml_package"])
        self.assertFalse(res["passed"])
        self.assertEqual(res["summary"]["circular_cycles"], 1)
        self.assertEqual(res["summary"]["missing_formula_caches"], 1)
        self.assertEqual(res["summary"]["dangling_sheet_refs"], 1)
        self.assertEqual(res["summary"]["hardcoded_plug_overrides"], 1)

    def test_docx_placeholders_bookmarks_and_cli_sarif(self) -> None:
        docx = make_zip([
            ("[Content_Types].xml", CONTENT_TYPES),
            ("_rels/.rels", ROOT_RELS),
            (
                "word/document.xml",
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
                '<w:p><w:r><w:t>Agreement for {{PARTY_A}}</w:t></w:r></w:p>'
                '<w:p><w:hyperlink w:anchor="broken_anchor"><w:r><w:t>Ref</w:t></w:r></w:hyperlink></w:p>'
                "</w:body></w:document>",
            ),
        ])
        with tempfile.TemporaryDirectory() as td:
            doc_path = pathlib.Path(td) / "draft.docx"
            sarif_path = pathlib.Path(td) / "verify.sarif"
            doc_path.write_bytes(docx)
            proc = subprocess.run(
                [sys.executable, "-m", "sophon_pdf_audit.ooxml_verify", "--fail-on", "error", "--sarif", str(sarif_path), "--json", str(doc_path)],
                cwd=str(pathlib.Path(__file__).resolve().parents[1]),
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 1)
            out = json.loads(proc.stdout)
            self.assertEqual(out["failed_count"], 1)
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("SOPHON-VERIFY-007", rule_ids)
            self.assertIn("SOPHON-VERIFY-008", rule_ids)


if __name__ == "__main__":
    unittest.main()
