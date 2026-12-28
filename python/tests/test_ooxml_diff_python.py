"""Unit & CLI tests for pure-Python stdlib L3 Structural & Semantic OOXML Diff Engine."""

from __future__ import annotations

import io
import json
import pathlib
import sys
import tempfile
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sophon_pdf_audit.ooxml_context import estimate_tokens  # noqa: E402
from sophon_pdf_audit.ooxml_diff import diff_ooxml_bytes, main as cli_main  # noqa: E402

CT = '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'
RELS = '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>'


def _make_zip(entries: list[tuple[str, bytes | str]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


class TestOoxmlDiffPython(unittest.TestCase):
    def test_docx_diff_comment_fencing_and_identical_fastpath(self) -> None:
        a = _make_zip([
            ("[Content_Types].xml", CT),
            ("_rels/.rels", RELS),
            ("word/document.xml", '<w:document><w:body><w:p w:rsidR="001"><w:r><w:t>Line A</w:t></w:r></w:p></w:body></w:document>'),
            ("word/comments.xml", '<w:comments><w:comment w:id="1" w:author="Alice"><w:p><w:r><w:t>Old Note</w:t></w:r></w:p></w:comment></w:comments>'),
        ])
        b = _make_zip([
            ("[Content_Types].xml", CT),
            ("_rels/.rels", RELS),
            ("word/document.xml", '<w:document><w:body><w:p w:rsidR="999"><w:r><w:t>Line B</w:t></w:r></w:p></w:body></w:document>'),
            ("word/comments.xml", '<w:comments><w:comment w:id="1" w:author="BobSecret"><w:p><w:r><w:t>New Secret Note</w:t></w:r></w:p></w:comment></w:comments>'),
        ])

        same = diff_ooxml_bytes(a, a)
        self.assertTrue(same["identical_bytes"])
        self.assertFalse(same["has_changes"])

        res = diff_ooxml_bytes(a, b)
        self.assertTrue(res["valid_ooxml_pair"])
        self.assertEqual(res["summary"]["paragraphs_modified"], 1)
        self.assertEqual(res["summary"]["comment_changes"], 1)
        dumped = json.dumps(res["changes"])
        self.assertNotIn("New Secret Note", dumped)
        self.assertNotIn("BobSecret", dumped)

        res_inc = diff_ooxml_bytes(a, b, include_hidden=True)
        self.assertIn("New Secret Note", json.dumps(res_inc["changes"]))

    def test_xlsx_formula_override_and_dup_zip_fail_closed_and_cli(self) -> None:
        a = _make_zip([
            ("[Content_Types].xml", CT),
            ("_rels/.rels", RELS),
            ("xl/workbook.xml", '<workbook><sheets><sheet name="M" sheetId="1" r:id="r1"/></sheets></workbook>'),
            ("xl/_rels/workbook.xml.rels", '<Relationships><Relationship Id="r1" Type="worksheet" Target="worksheets/s1.xml"/></Relationships>'),
            ("xl/worksheets/s1.xml", '<worksheet><sheetData><row r="1"><c r="A1"><f>SUM(B1:B5)</f><v>10</v></c></row></sheetData></worksheet>'),
        ])
        b = _make_zip([
            ("[Content_Types].xml", CT),
            ("_rels/.rels", RELS),
            ("xl/workbook.xml", '<workbook><sheets><sheet name="M" sheetId="1" r:id="r1"/></sheets></workbook>'),
            ("xl/_rels/workbook.xml.rels", '<Relationships><Relationship Id="r1" Type="worksheet" Target="worksheets/s1.xml"/></Relationships>'),
            ("xl/worksheets/s1.xml", '<worksheet><sheetData><row r="1"><c r="A1"><v>999</v></c></row></sheetData></worksheet>'),
        ])
        res = diff_ooxml_bytes(a, b)
        self.assertEqual(res["summary"]["formula_hardcoded_overrides"], 1)

        dup = _make_zip([
            ("[Content_Types].xml", CT),
            ("_rels/.rels", RELS),
            ("xl/workbook.xml", '<workbook><sheets><sheet name="M" sheetId="1" r:id="r1"/></sheets></workbook>'),
            ("xl/workbook.xml", '<workbook><sheets><sheet name="Evil" sheetId="1" r:id="r1"/></sheets></workbook>'),
        ])
        fail = diff_ooxml_bytes(a, dup)
        self.assertFalse(fail["valid_ooxml_pair"])
        self.assertIn("fail-closed", fail.get("error", "").lower())

        # Strict max_tokens on huge author/body
        huge = _make_zip([
            ("[Content_Types].xml", CT),
            ("_rels/.rels", RELS),
            ("word/document.xml", "<w:document><w:body><w:p><w:r><w:t>X</w:t></w:r></w:p></w:body></w:document>"),
            ("word/comments.xml", f'<w:comments><w:comment w:id="1" w:author="{"A" * 5000}"><w:p><w:r><w:t>{"B" * 5000}</w:t></w:r></w:p></w:comment></w:comments>'),
        ])
        base_doc = _make_zip([
            ("[Content_Types].xml", CT),
            ("_rels/.rels", RELS),
            ("word/document.xml", "<w:document><w:body><w:p><w:r><w:t>X</w:t></w:r></w:p></w:body></w:document>"),
        ])
        capped = diff_ooxml_bytes(base_doc, huge, max_tokens=100, include_hidden=True)
        self.assertTrue(capped["budget"]["truncated"])
        self.assertLessEqual(capped["budget"]["returned_est_tokens"], 100)
        self.assertLessEqual(estimate_tokens(capped["changes"]), 100)

        self.assertEqual(cli_main(["--help"]), 0)
        with tempfile.TemporaryDirectory() as td:
            p1 = pathlib.Path(td) / "a.xlsx"
            p2 = pathlib.Path(td) / "b.xlsx"
            p1.write_bytes(a)
            p2.write_bytes(b)
            self.assertEqual(cli_main([str(p1), str(p2)]), 0)
            self.assertEqual(cli_main(["--help", str(p1), str(p2)]), 2)

            # Wave 39: --fail-on, OASIS SARIF 2.1.0, --summary-file & fail-closed checks
            sarif_out = pathlib.Path(td) / "diff.sarif"
            summary_out = pathlib.Path(td) / "summary.md"
            self.assertEqual(
                cli_main([str(p1), str(p2), "--fail-on", "regression", "--sarif", str(sarif_out), "--summary-file", str(summary_out)]),
                1,
            )
            doc = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(doc["version"], "2.1.0")
            self.assertEqual(doc["runs"][0]["tool"]["driver"]["name"], "sophon-ooxml-diff")
            rule_ids = [r["ruleId"] for r in doc["runs"][0]["results"]]
            self.assertIn("SOPHON-DIFF-001", rule_ids)
            self.assertIn("SOPHON-DIFF-004", rule_ids)
            self.assertIn("### Sophon L3 Semantic OOXML Diff Gate", summary_out.read_text(encoding="utf-8"))

            # security-only gate passes on pure formula override without security escalation
            self.assertEqual(cli_main([str(p1), str(p2), "--fail-on", "security"]), 0)
            # Identical pair passes even under --fail-on any
            same_sarif = pathlib.Path(td) / "same.sarif"
            self.assertEqual(cli_main([str(p1), str(p1), "--fail-on", "any", "--sarif", str(same_sarif)]), 0)
            self.assertEqual(json.loads(same_sarif.read_text(encoding="utf-8"))["runs"][0]["results"], [])

            # Fail closed (exit 2) on NUL, CR/LF, empty paths, invalid --fail-on, and non-ASCII/superscript --max-tokens
            self.assertEqual(cli_main([str(p1), str(p2), "--fail-on", "invalid"]), 2)
            self.assertEqual(cli_main([str(p1), str(p2), "--sarif", "bad\n.sarif"]), 2)
            self.assertEqual(cli_main([str(p1), str(p2), "--sarif", "bad\x00.sarif"]), 2)
            self.assertEqual(cli_main([str(p1), str(p2), "--summary-file", "bad\x00.md"]), 2)
            self.assertEqual(cli_main(["bad\x00a.xlsx", str(p2)]), 2)
            self.assertEqual(cli_main([str(p1), str(p2), "--sarif="]), 2)
            self.assertEqual(cli_main([str(p1), str(p2), "--max-tokens", "\u00b200"]), 2)
            self.assertEqual(cli_main([str(p1), str(p2), "--max-tokens", "\u0661\u0660\u0660"]), 2)


if __name__ == "__main__":
    unittest.main()
