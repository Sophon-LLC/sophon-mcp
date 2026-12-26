"""Python stdlib 1:1 parity tests for sophon_pdf_audit.ooxml_reconcile vs Node ooxml-reconcile.mjs."""

from __future__ import annotations

import io
import json
import pathlib
import subprocess
import tempfile
import unittest
import zipfile

from sophon_pdf_audit.ooxml_reconcile import (
    RECONCILE_ENGINE_VERSION,
    SARIF_RECONCILE_RULES,
    main as reconcile_cli_main,
    reconcile_ooxml_bytes,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CT = '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'
RELS = '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>'


def _make_zip(parts: list[tuple[str, str]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in parts:
            zf.writestr(name, data.encode("utf-8"))
    return buf.getvalue()


def _build_source_xlsx() -> bytes:
    styles = (
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<numFmts count="2">'
        '<numFmt numFmtId="164" formatCode="$#,##0.0"/>'
        '<numFmt numFmtId="165" formatCode="0.0%"/>'
        "</numFmts>"
        '<cellXfs count="3"><xf numFmtId="0"/><xf numFmtId="164"/><xf numFmtId="165"/></cellXfs>'
        "</styleSheet>"
    )
    sheet1 = (
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        '<row r="1">'
        '<c r="A1" t="inlineStr"><is><t>Metric</t></is></c>'
        '<c r="B1" t="inlineStr"><is><t>Q4 Actual ($M)</t></is></c>'
        '<c r="C1" t="inlineStr"><is><t>Q1 Actual ($M)</t></is></c>'
        '<c r="D1" t="inlineStr"><is><t>Q2 Actual ($M)</t></is></c>'
        "</row>"
        '<row r="2"><c r="A2" t="inlineStr"><is><t>Revenue</t></is></c><c r="B2" s="1"><f>C2+D2</f><v>12.4</v></c><c r="C2" s="1"><v>5.4</v></c><c r="D2" s="1"><v>7.0</v></c></row>'
        '<row r="3"><c r="A3" t="inlineStr"><is><t>EBITDA</t></is></c><c r="B3" s="1"><f>B2*0.25</f><v>3.1</v></c></row>'
        '<row r="4"><c r="A4" t="inlineStr"><is><t>Gross Margin</t></is></c><c r="B4" s="2"><f>9.0/12.4</f><v>0.725</v></c></row>'
        '<row r="5"><c r="A5" t="inlineStr"><is><t>Net Income</t></is></c><c r="B5" t="e"><f>B3-#REF!</f><v>#REF!</v></c></row>'
        '<row r="6"><c r="A6" t="inlineStr"><is><t>Operating Loss</t></is></c><c r="B6" s="1"><v>-1.25</v></c></row>'
        "</sheetData></worksheet>"
    )
    sheet2 = (
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>Metric</t></is></c><c r="B1" t="inlineStr"><is><t>Amount ($M)</t></is></c></row>'
        '<row r="2"><c r="A2" t="inlineStr"><is><t>Executive Bonus Pool</t></is></c><c r="B2" s="1"><v>8.5</v></c></row>'
        "</sheetData></worksheet>"
    )
    return _make_zip([
        ("[Content_Types].xml", CT),
        ("_rels/.rels", RELS),
        (
            "xl/workbook.xml",
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="Q4 Summary" sheetId="1" r:id="rId1"/><sheet name="SecretBonus" sheetId="2" state="veryHidden" r:id="rId2"/></sheets></workbook>',
        ),
        (
            "xl/_rels/workbook.xml.rels",
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
            "</Relationships>",
        ),
        ("xl/styles.xml", styles),
        ("xl/worksheets/sheet1.xml", sheet1),
        ("xl/worksheets/sheet2.xml", sheet2),
    ])


def _build_target_pptx() -> bytes:
    slide1 = (
        '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        "<p:cSld><p:spTree>"
        '<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr>'
        "<p:txBody><a:p><a:r><a:t>Q4 Board Financial Review</a:t></a:r></a:p></p:txBody></p:sp>"
        '<p:sp><p:nvSpPr><p:cNvPr id="3" name="Body"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:txBody>'
        "<a:p><a:r><a:t>Q4 Revenue reached $12.4M with Gross Margin at 72.5%.</a:t></a:r></a:p>"
        "<a:p><a:r><a:t>Q4 EBITDA reached $3.9M in the executive deck.</a:t></a:r></a:p>"
        "<a:p><a:r><a:t>Q4 Net Income reached $2.2M.</a:t></a:r></a:p>"
        "<a:p><a:r><a:t>Q2 Revenue reached $5.4M.</a:t></a:r></a:p>"
        "<a:p><a:r><a:t>Annual ARR Bookings hit $99.9M.</a:t></a:r></a:p>"
        "</p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
    )
    chart1 = (
        '<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        "<c:chart><c:title><c:tx><c:rich><a:p><a:r><a:t>Quarterly Performance ($M)</a:t></a:r></a:p></c:rich></c:tx></c:title>"
        "<c:plotArea><c:barChart><c:ser><c:tx><c:v>Q4 Actual</c:v></c:tx>"
        '<c:cat><c:strRef><c:strCache><c:pt idx="0"><c:v>Revenue</c:v></c:pt><c:pt idx="1"><c:v>EBITDA</c:v></c:pt></c:strCache></c:strRef></c:cat>'
        '<c:val><c:numRef><c:numCache><c:formatCode>$#,##0.0</c:formatCode><c:pt idx="0"><c:v>12.4</c:v></c:pt><c:pt idx="1"><c:v>4.5</c:v></c:pt></c:numCache></c:numRef></c:val>'
        "</c:ser></c:barChart></c:plotArea></c:chart></c:chartSpace>"
    )
    slide2 = (
        '<p:sld show="0" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        "<p:cSld><p:spTree>"
        '<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr>'
        "<p:txBody><a:p><a:r><a:t>Confidential Appendix</a:t></a:r></a:p></p:txBody></p:sp>"
        '<p:sp><p:nvSpPr><p:cNvPr id="3" name="Body"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:txBody>'
        "<a:p><a:r><a:t>Executive Bonus Pool is $9.2M.</a:t></a:r></a:p>"
        "</p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
    )
    return _make_zip([
        ("[Content_Types].xml", CT),
        ("_rels/.rels", RELS),
        (
            "ppt/presentation.xml",
            '<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst></p:presentation>',
        ),
        (
            "ppt/_rels/presentation.xml.rels",
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide2.xml"/>'
            "</Relationships>",
        ),
        ("ppt/slides/slide1.xml", slide1),
        (
            "ppt/slides/_rels/slide1.xml.rels",
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart" Target="../charts/chart1.xml"/>'
            "</Relationships>",
        ),
        ("ppt/charts/chart1.xml", chart1),
        ("ppt/slides/slide2.xml", slide2),
    ])


def _build_target_docx() -> bytes:
    body = (
        "<w:p><w:r><w:t>Q4 Revenue reached 12.4m USD and $12.4 margin stays strong.</w:t></w:r></w:p>"
        "<w:p><w:del><w:r><w:delText>Q4 EBITDA was $9.9M.</w:delText></w:r></w:del></w:p>"
        "<w:tbl>"
        "<w:tr><w:tc><w:p><w:r><w:t>Metric</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Q4 Actual ($M)</w:t></w:r></w:p></w:tc></w:tr>"
        "<w:tr><w:tc><w:p><w:r><w:t>Operating Loss</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>($1.25)</w:t></w:r></w:p></w:tc></w:tr>"
        "<w:tr><w:tc><w:p><w:r><w:t>EBITDA</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>$3.1</w:t></w:r></w:p></w:tc></w:tr>"
        "</w:tbl>"
    )
    return _make_zip([
        ("[Content_Types].xml", CT),
        ("_rels/.rels", RELS),
        ("word/document.xml", f'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{body}</w:body></w:document>'),
    ])


def _run_node(src_path: str, tgt_path: str, opts: dict) -> dict:
    expr = (
        "import fs from 'node:fs'; import { reconcileOoxmlBuffers } from './src/ooxml-reconcile.mjs'; "
        f"console.log(JSON.stringify(reconcileOoxmlBuffers(fs.readFileSync(process.argv[1]), fs.readFileSync(process.argv[2]), {json.dumps(opts)})));"
    )
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", expr, src_path, tgt_path],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)


class TestOoxmlReconcilePythonParity(unittest.TestCase):
    def test_exact_node_python_json_parity_and_cli(self) -> None:
        self.assertEqual(RECONCILE_ENGINE_VERSION, "1.10.0")
        self.assertEqual(len(SARIF_RECONCILE_RULES), 3)

        with tempfile.TemporaryDirectory() as td:
            src_p = pathlib.Path(td) / "model.xlsx"
            pptx_p = pathlib.Path(td) / "board-deck.pptx"
            docx_p = pathlib.Path(td) / "memo.docx"
            sarif_p = pathlib.Path(td) / "reconcile.sarif"

            src_b = _build_source_xlsx()
            pptx_b = _build_target_pptx()
            docx_b = _build_target_docx()
            src_p.write_bytes(src_b)
            pptx_p.write_bytes(pptx_b)
            docx_p.write_bytes(docx_b)

            cases = [
                (src_p, src_b, pptx_p, pptx_b, {}),
                (src_p, src_b, pptx_p, pptx_b, {"include_hidden": True}),
                (src_p, src_b, pptx_p, pptx_b, {"tolerance_pct": 1.0, "max_tokens": 300}),
                (src_p, src_b, docx_p, docx_b, {}),
                (src_p, src_b, docx_p, docx_b, {"include_hidden": True}),
            ]

            for sp, sb, tp, tb, opts in cases:
                py_out = reconcile_ooxml_bytes(sb, tb, **opts)
                node_out = _run_node(str(sp), str(tp), opts)
                self.assertEqual(py_out, node_out, f"Node vs Python mismatch on {sp.name}->{tp.name} ({opts})")

            self.assertEqual(reconcile_cli_main(["--help"]), 0)
            sum_p = pathlib.Path(td) / "summary.md"
            gh_p = pathlib.Path(td) / "gh_out.txt"
            import os as _os
            prev_gh = _os.environ.get("GITHUB_OUTPUT")
            _os.environ["GITHUB_OUTPUT"] = str(gh_p)
            try:
                self.assertEqual(
                    reconcile_cli_main([str(src_p), str(pptx_p), "--max-tokens", "100", "--sarif", str(sarif_p), "--summary-file", str(sum_p)]),
                    1,
                )
            finally:
                if prev_gh is None:
                    _os.environ.pop("GITHUB_OUTPUT", None)
                else:
                    _os.environ["GITHUB_OUTPUT"] = prev_gh
            sarif = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 3)
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 4)
            self.assertIn("Sophon Cross-Document OOXML Reconciler", sum_p.read_text(encoding="utf-8"))
            self.assertIn("failed-count=1", gh_p.read_text(encoding="utf-8"))
            self.assertEqual(reconcile_cli_main([str(src_p), str(pptx_p), "--fail-on", "none"]), 0)
            self.assertEqual(reconcile_cli_main([str(src_p), str(docx_p)]), 0)

    def test_qa_gate_w20_edge_cases_node_python_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cjk_xlsx = _make_zip([
                ("[Content_Types].xml", CT),
                ("_rels/.rels", RELS),
                ("xl/workbook.xml", '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="财务" sheetId="1" r:id="rId1"/></sheets></workbook>'),
                ("xl/_rels/workbook.xml.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>'),
                (
                    "xl/worksheets/sheet1.xml",
                    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                    '<row r="1"><c r="A1" t="inlineStr"><is><t>指标</t></is></c><c r="B1" t="inlineStr"><is><t>Q4实际 (万元)</t></is></c></row>'
                    '<row r="2"><c r="A2" t="inlineStr"><is><t>营收</t></is></c><c r="B2"><v>1240</v></c></row>'
                    '<row r="3"><c r="A3" t="inlineStr"><is><t>客户</t></is></c><c r="B3"><v>350</v></c></row>'
                    '<row r="4"><c r="A4" t="inlineStr"><is><t>超大</t></is></c><c r="B4"><v>1e305</v></c></row>'
                    '<row r="5"><c r="A5" t="inlineStr"><is><t>超安全整数</t></is></c><c r="B5"><v>333333333333333333</v></c></row>'
                    "</sheetData></worksheet>",
                ),
            ])
            cjk_docx = _make_zip([
                ("[Content_Types].xml", CT),
                ("_rels/.rels", RELS),
                (
                    "word/document.xml",
                    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
                    "<w:p><w:r><w:t>Q4营收达到9999万元。Q1营收为1240万元。公司现有客户350家。①营收达到8888万元。</w:t></w:r></w:p>"
                    "</w:body></w:document>",
                ),
            ])
            sp = pathlib.Path(td) / "cjk.xlsx"
            tp = pathlib.Path(td) / "cjk.docx"
            sp.write_bytes(cjk_xlsx)
            tp.write_bytes(cjk_docx)
            py_out = reconcile_ooxml_bytes(cjk_xlsx, cjk_docx)
            node_out = _run_node(str(sp), str(tp), {})
            self.assertEqual(py_out, node_out)
            self.assertEqual(py_out["summary"]["mismatch_count"], 2)
            self.assertEqual(py_out["summary"]["matched_count"], 1)
            self.assertEqual(py_out["summary"]["ungrounded_count"], 1)


if __name__ == "__main__":
    unittest.main()
