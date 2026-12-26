"""Python stdlib parity tests for sophon_pdf_audit.ooxml_trace & SOPHON-VERIFY-011..014."""

from __future__ import annotations

import io
import json
import pathlib
import subprocess
import tempfile
import unittest
import zipfile

from sophon_pdf_audit.ooxml_trace import TRACE_ENGINE_VERSION, main as trace_cli_main, trace_ooxml_bytes
from sophon_pdf_audit.ooxml_verify import SARIF_VERIFY_RULES, verify_ooxml_bytes

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


def _make_zip(parts: list[tuple[str, str]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in parts:
            zf.writestr(name, data.encode("utf-8"))
    return buf.getvalue()


def _build_model_xlsx(include_hidden: bool = False, broken_dn: bool = False, ext_link: bool = False) -> bytes:
    sheets = [
        ("Assumptions", "visible", 1),
        ("Model", "visible", 2),
        ("Summary", "visible", 3),
    ]
    if include_hidden:
        sheets.append(("SecretCalc", "veryHidden", 4))
    sheet_tags = "".join(
        f'<sheet name="{n}" sheetId="{i}"' + (f' state="{st}"' if st != "visible" else "") + f' r:id="rId{i}"/>'
        for n, st, i in sheets
    )
    dn_tags = '<definedName name="TaxRate">Assumptions!$B$2</definedName>'
    if include_hidden:
        dn_tags += '<definedName name="SecretRate">SecretCalc!$B$1</definedName><definedName name="HiddenConst" hidden="1">Assumptions!$B$2</definedName>'
    if broken_dn:
        dn_tags += '<definedName name="BrokenName">#REF!</definedName><definedName name="GhostName">NoSuchTab!$A$1</definedName>'
    rel_tags = "".join(
        f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>'
        for _, _, i in sheets
    )
    parts = [
        ("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'),
        ("_rels/.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>'),
        (
            "xl/workbook.xml",
            f'<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>{sheet_tags}</sheets><definedNames>{dn_tags}</definedNames></workbook>',
        ),
        (
            "xl/_rels/workbook.xml.rels",
            f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{rel_tags}</Relationships>',
        ),
        (
            "xl/worksheets/sheet1.xml",
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            '<row r="1"><c r="A1" t="inlineStr"><is><t>Input</t></is></c><c r="B1" t="inlineStr"><is><t>Value</t></is></c></row>'
            '<row r="2"><c r="A2" t="inlineStr"><is><t>TaxRate</t></is></c><c r="B2"><v>0.25</v></c></row>'
            '<row r="3"><c r="A3" t="inlineStr"><is><t>Units</t></is></c><c r="B3"><v>1200</v></c></row>'
            '<row r="4"><c r="A4" t="inlineStr"><is><t>UnitPrice</t></is></c><c r="B4"><v>85</v></c></row>'
            "</sheetData></worksheet>",
        ),
        (
            "xl/worksheets/sheet2.xml",
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            '<row r="1"><c r="A1" t="inlineStr"><is><t>Line</t></is></c><c r="B1" t="inlineStr"><is><t>Amount</t></is></c></row>'
            '<row r="2"><c r="A2" t="inlineStr"><is><t>Revenue</t></is></c><c r="B2"><f>Assumptions!B3*Assumptions!B4</f><v>102000</v></c></row>'
            '<row r="3"><c r="A3" t="inlineStr"><is><t>COGS</t></is></c><c r="B3"><f>B2*0.35</f><v>35700</v></c></row>'
            '<row r="4"><c r="A4" t="inlineStr"><is><t>EBITDA</t></is></c><c r="B4"><f>B2-B3</f><v>66300</v></c></row>'
            "</sheetData></worksheet>",
        ),
        (
            "xl/worksheets/sheet3.xml",
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            '<row r="1"><c r="A1" t="inlineStr"><is><t>KPI</t></is></c><c r="B1" t="inlineStr"><is><t>FY26</t></is></c></row>'
            '<row r="2"><c r="A2" t="inlineStr"><is><t>Revenue</t></is></c><c r="B2"><f>Model!B2</f><v>102000</v></c></row>'
            '<row r="3"><c r="A3" t="inlineStr"><is><t>EBITDA</t></is></c><c r="B3"><f>Model!B4</f><v>66300</v></c></row>'
            '<row r="4"><c r="A4" t="inlineStr"><is><t>NetIncome</t></is></c><c r="B4"><f>B3*(1-TaxRate)</f><v>49725</v></c></row>'
            "</sheetData></worksheet>",
        ),
    ]
    if include_hidden:
        parts.append((
            "xl/worksheets/sheet4.xml",
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="B1"><v>0.99</v></c></row></sheetData></worksheet>',
        ))
    if ext_link:
        parts.append(("xl/externalLinks/externalLink1.xml", '<externalLink xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><externalBook/></externalLink>'))
        parts.append((
            "xl/externalLinks/_rels/externalLink1.xml.rels",
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLinkPath" Target="file:///C:/Users/alice/SecretQ4Budget.xlsx" TargetMode="External"/></Relationships>',
        ))
    return _make_zip(parts)


def _build_contract_docx() -> bytes:
    body = (
        '<w:p><w:bookmarkStart w:id="1" w:name="sec_defs"/><w:r><w:t>This ("Agreement") starts on ("Effective Date").</w:t></w:r><w:bookmarkEnd w:id="1"/></w:p>'
        '<w:p><w:r><w:t>"Confidential Information" means technical specs.</w:t></w:r></w:p>'
        '<w:p><w:r><w:t>"Confidential Information" shall mean written secrets.</w:t></w:r></w:p>'
        '<w:p><w:fldSimple w:instr=" REF sec_defs \\h "><w:r><w:t>Sec 1</w:t></w:r></w:fldSimple></w:p>'
        '<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> PAGEREF missing_clause \\h </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>9</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>'
    )
    return _make_zip([
        ("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'),
        ("_rels/.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>'),
        ("word/document.xml", f'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{body}</w:body></w:document>'),
    ])


def _build_deck_pptx() -> bytes:
    runs = "".join(
        f'<a:r><a:rPr sz="{800 if i == 0 else 1600}"><a:latin typeface="{f}"/></a:rPr><a:t>Item {i}</a:t></a:r>'
        for i, f in enumerate(["Inter", "Georgia", "Courier New", "Comic Sans MS"])
    )
    s1 = (
        '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<p:cSld><p:spTree>'
        '<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:txBody><a:p><a:r><a:rPr sz="2400"><a:latin typeface="Inter"/></a:rPr><a:t>Exec Deck</a:t></a:r></a:p></p:txBody></p:sp>'
        f'<p:sp><p:nvSpPr><p:cNvPr id="3" name="Body"><a:hlinkClick r:id="rId2" action="ppaction://hlinksldjump"/></p:cNvPr><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:txBody><a:p>{runs}</a:p></p:txBody></p:sp>'
        '<p:pic><p:nvPicPr><p:cNvPr id="5" name="Img1"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr></p:pic>'
        "</p:spTree></p:cSld></p:sld>"
    )
    return _make_zip([
        ("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'),
        ("_rels/.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>'),
        ("ppt/presentation.xml", '<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>'),
        ("ppt/_rels/presentation.xml.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/></Relationships>'),
        ("ppt/slides/slide1.xml", s1),
        ("ppt/slides/_rels/slide1.xml.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slide99.xml"/></Relationships>'),
    ])


def _run_node(expr: str, path_str: str) -> dict:
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", expr, path_str],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)


class TestOoxmlTraceAndDeepVerifyParity(unittest.TestCase):
    def test_exact_node_python_parity_xlsx_docx_pptx(self) -> None:
        self.assertEqual(TRACE_ENGINE_VERSION, "1.11.0")
        self.assertEqual(len(SARIF_VERIFY_RULES), 14)

        with tempfile.TemporaryDirectory() as td:
            xlsx_p = pathlib.Path(td) / "model.xlsx"
            xlsx_bad_p = pathlib.Path(td) / "bad.xlsx"
            docx_p = pathlib.Path(td) / "contract.docx"
            pptx_p = pathlib.Path(td) / "deck.pptx"

            xlsx_bytes = _build_model_xlsx(include_hidden=True)
            xlsx_bad_bytes = _build_model_xlsx(broken_dn=True, ext_link=True)
            docx_bytes = _build_contract_docx()
            pptx_bytes = _build_deck_pptx()

            xlsx_p.write_bytes(xlsx_bytes)
            xlsx_bad_p.write_bytes(xlsx_bad_bytes)
            docx_p.write_bytes(docx_bytes)
            pptx_p.write_bytes(pptx_bytes)

            cases = [
                (xlsx_p, xlsx_bytes, "trace", {}),
                (xlsx_p, xlsx_bytes, "trace", {"target": "Summary!B4", "max_depth": 4}),
                (xlsx_p, xlsx_bytes, "trace", {"target": "TaxRate", "direction": "dependents"}),
                (xlsx_p, xlsx_bytes, "trace", {"target": "SecretRate"}),
                (xlsx_p, xlsx_bytes, "trace", {"target": "SecretRate", "include_hidden": True}),
                (xlsx_bad_p, xlsx_bad_bytes, "verify", {}),
                (docx_p, docx_bytes, "verify", {}),
                (docx_p, docx_bytes, "trace", {}),
                (docx_p, docx_bytes, "trace", {"target": "Confidential Information"}),
                (pptx_p, pptx_bytes, "verify", {}),
                (pptx_p, pptx_bytes, "trace", {}),
            ]

            for file_path, raw_bytes, mode, opts in cases:
                if mode == "trace":
                    py_out = trace_ooxml_bytes(raw_bytes, **opts)
                    js_expr = (
                        "import fs from 'node:fs'; import { traceOoxmlBuffer } from './src/ooxml-trace.mjs'; "
                        f"console.log(JSON.stringify(traceOoxmlBuffer(fs.readFileSync(process.argv[1]), {json.dumps(opts)})));"
                    )
                else:
                    py_out = verify_ooxml_bytes(raw_bytes, **opts)
                    js_expr = (
                        "import fs from 'node:fs'; import { verifyOoxmlBuffer } from './src/ooxml-verify.mjs'; "
                        f"console.log(JSON.stringify(verifyOoxmlBuffer(fs.readFileSync(process.argv[1]), {json.dumps(opts)})));"
                    )
                node_out = _run_node(js_expr, str(file_path))
                self.assertEqual(py_out, node_out, f"Node vs Python mismatch on {file_path.name} ({mode}, {opts})")

            self.assertEqual(trace_cli_main(["--help"]), 0)
            self.assertEqual(trace_cli_main([str(xlsx_p), "--target", "Summary!B4"]), 0)
            self.assertEqual(trace_cli_main([str(xlsx_p), "--target", "SecretCalc!B1"]), 2)


if __name__ == "__main__":
    unittest.main()
