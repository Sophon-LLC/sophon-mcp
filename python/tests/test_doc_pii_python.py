"""Unit & 1:1 Node vs Python deep-equality parity tests for sophon_pdf_audit.doc_pii."""

from __future__ import annotations

import base64
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
import zipfile

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "python"))

from sophon_pdf_audit.doc_pii import (  # noqa: E402
    PII_ENGINE_VERSION,
    SARIF_PII_RULES,
    luhn_check,
    main as doc_pii_main,
    scan_document_pii_bytes,
    verify_cn_resident_id,
    verify_iban_mod97,
)

CT = '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'
RR = '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>'

TEST_AWS = "".join(["AKIA", "IOSFODNN7", "EXAMPL9"])
TEST_GH = "".join(["ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"])
TEST_VISA = "-".join(["4532", "0151", "1283", "0366"])
TEST_SSN = "-".join(["123", "45", "6789"])
TEST_CN_ID = "11010519491231002X"
TEST_IBAN = "DE89 3704 0044 0532 0130 00"
TEST_JWT = (
    base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    + "."
    + base64.urlsafe_b64encode(json.dumps({"sub": "acct-991", "role": "admin"}).encode()).decode().rstrip("=")
    + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
TEST_DB_URI = "".join(["postgres://", "fin_admin", ":", "Pr0d_S3cr3t_99", "@10.24.8.15:5432/ledger"])
TEST_EMAIL = "cfo.patel@northstar-holdings.co"
TEST_PHONE = "+1 (415) 890-4321"
TEST_PATH = "/Users/jpatel/Documents/board-secrets.xlsx"


def _make_zip(parts: list[tuple[str, str | bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in parts:
            zf.writestr(name, data)
    return buf.getvalue()


def _make_docx() -> bytes:
    return _make_zip(
        [
            ("[Content_Types].xml", CT),
            ("_rels/.rels", RR),
            (
                "word/document.xml",
                "<w:document><w:body>"
                f"<w:p><w:r><w:t>Primary card {TEST_VISA} and SSN {TEST_SSN} on the same visible line.</w:t></w:r></w:p>"
                f"<w:p><w:r><w:t>EU wire {TEST_IBAN}, CN ID {TEST_CN_ID}, contact {TEST_EMAIL} or {TEST_PHONE}.</w:t></w:r></w:p>"
                f"<w:p><w:del><w:r><w:delText>DELETED_PROSE_SECRET_CONTEXT AWS key {TEST_AWS} and token {TEST_GH}</w:delText></w:r></w:del></w:p>"
                f"<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>VANISHED_PROSE_CONTEXT JWT {TEST_JWT}</w:t></w:r></w:p>"
                "</w:body></w:document>",
            ),
            (
                "word/comments.xml",
                f'<w:comments><w:comment w:id="1" w:author="Counsel"><w:p><w:r><w:t>Check internal server 192.168.14.88 and file {TEST_PATH}</w:t></w:r></w:p></w:comment></w:comments>',
            ),
            ("docProps/core.xml", "<cp:coreProperties><dc:creator>treasury.lead@northstar-holdings.co</dc:creator></cp:coreProperties>"),
        ]
    )


def _make_xlsx() -> bytes:
    return _make_zip(
        [
            ("[Content_Types].xml", CT),
            ("_rels/.rels", RR),
            ("xl/workbook.xml", '<workbook><sheets><sheet name="Summary" sheetId="1" r:id="rId1"/><sheet name="Credentials" sheetId="2" state="veryHidden" r:id="rId2"/></sheets></workbook>'),
            ("xl/_rels/workbook.xml.rels", '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>'),
            ("xl/worksheets/sheet1.xml", '<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Public Revenue 12400000</t></is></c></row></sheetData></worksheet>'),
            ("xl/worksheets/sheet2.xml", f'<worksheet><sheetData><row r="1"><c r="A1"><f>WEBSERVICE("{TEST_DB_URI}")</f><v>OK</v></c></row></sheetData></worksheet>'),
        ]
    )


def _make_pptx() -> bytes:
    return _make_zip(
        [
            ("[Content_Types].xml", CT),
            ("_rels/.rels", RR),
            ("ppt/presentation.xml", '<p:presentation><p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst></p:presentation>'),
            ("ppt/_rels/presentation.xml.rels", '<Relationships><Relationship Id="rId1" Target="slides/slide1.xml"/><Relationship Id="rId2" Target="slides/slide2.xml"/></Relationships>'),
            ("ppt/slides/slide1.xml", "<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Public Q4 Board Overview</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"),
            ("ppt/slides/_rels/slide1.xml.rels", '<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide1.xml"/></Relationships>'),
            ("ppt/notesSlides/notesSlide1.xml", f"<p:notes><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Private CFO note: SSN {TEST_SSN}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>"),
            ("ppt/slides/slide2.xml", '<p:sld show="0"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Hidden slide -----BEGIN RSA PRIVATE KEY-----</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>'),
        ]
    )


def _make_pdf() -> bytes:
    stream = (
        f"BT /F1 12 Tf 1 0 0 1 72 700 Tm (Confidential SSN {TEST_SSN} card {TEST_VISA}) Tj ET\n"
        "0 0 0 rg 68 692 320 20 re f\n"
        f"BT /F1 12 Tf 1 0 0 1 72 600 Tm (Public contact {TEST_EMAIL}) Tj ET"
    )
    pdf = (
        "%PDF-1.4\n"
        "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        f"2 0 obj << /Author (ops.sec@northstar-holdings.co) /Contents (Annot phone {TEST_PHONE}) /V ({TEST_IBAN}) >> endobj\n"
        f"3 0 obj << /Length {len(stream.encode('latin-1'))} >>\nstream\n{stream}\nendstream\nendobj\n"
        "%%EOF\n"
    )
    return pdf.encode("latin-1")


def _run_node_scan(raw: bytes, include_hidden: bool = False, max_tokens: int = 4000) -> dict:
    b64 = base64.b64encode(raw).decode("ascii")
    script = (
        "import { scanDocumentPiiBuffer } from './src/doc-pii.mjs';"
        f"const res = scanDocumentPiiBuffer(Buffer.from({json.dumps(b64)}, 'base64'), {{ max_tokens: {max_tokens}, include_hidden: {'true' if include_hidden else 'false'} }});"
        "console.log(JSON.stringify(res));"
    )
    proc = subprocess.run(["node", "--input-type=module", "-e", script], cwd=str(REPO_ROOT), capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


class TestDocPiiPythonParity(unittest.TestCase):
    def test_validators_and_version(self) -> None:
        self.assertEqual(PII_ENGINE_VERSION, "1.10.0")
        self.assertEqual(len(SARIF_PII_RULES), 8)
        self.assertTrue(luhn_check(TEST_VISA.replace("-", "")))
        self.assertFalse(luhn_check("4532015112830367"))
        self.assertEqual(verify_iban_mod97(TEST_IBAN), "DE89370400440532013000")
        self.assertTrue(verify_cn_resident_id(TEST_CN_ID))

    def test_exact_node_python_parity_across_docx_xlsx_pptx_pdf(self) -> None:
        for label, payload in (
            ("docx", _make_docx()),
            ("xlsx", _make_xlsx()),
            ("pptx", _make_pptx()),
            ("pdf", _make_pdf()),
        ):
            for inc in (False, True):
                py_res = scan_document_pii_bytes(payload, max_tokens=4000, include_hidden=inc)
                node_res = _run_node_scan(payload, include_hidden=inc)
                self.assertEqual(py_res, node_res, f"Node vs Python mismatch for {label} (include_hidden={inc})")

    def test_python_cli_exit_codes_and_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "leaky.docx"
            s = pathlib.Path(td) / "out.sarif"
            p.write_bytes(_make_docx())
            code = doc_pii_main([str(p), "--fail-on", "high", "--sarif", str(s)])
            self.assertEqual(code, 1)
            sarif_raw = s.read_text(encoding="utf-8")
            self.assertNotIn(TEST_SSN, sarif_raw)
            self.assertNotIn(TEST_AWS, sarif_raw)
            self.assertEqual(doc_pii_main([str(p), "--fail-on", "none"]), 0)

    def test_qa_gate_01_w21_adversarial_parity_and_cli(self) -> None:
        import zlib

        sftp_uri = "".join(["sftp://", "admin", ":", "Sup3rS3cr3tP4ss!", "@10.24.8.15/dump"])
        at_pass = "".join(["postgres://", "admin", ":", "P@ssw0rd_S3cr3t99", "@10.24.8.16:5432/prod"])
        invalid_utf8_jwt = base64.urlsafe_b64encode(b'{"alg":"HS256","k":"\xff"}').decode("ascii").rstrip("=") + "." + base64.urlsafe_b64encode(b'{"sub":"12345678"}').decode("ascii").rstrip("=") + ".Signature1234567890"
        rs256_jwt = (
            base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode("ascii").rstrip("=")
            + "."
            + base64.urlsafe_b64encode(json.dumps({"sub": "u", "r": "x" * 700}).encode()).decode("ascii").rstrip("=")
            + "."
            + "A" * 342
        )
        adv_docx = _make_zip(
            [
                ("[Content_Types].xml", CT),
                ("_rels/.rels", RR),
                (
                    "word/document.xml",
                    "<w:document><w:body>"
                    f"<w:p><w:r><w:t>-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ7VJTUt9Us8cKjMzEfYyjiWA4R99SecretKeyBytes\n-----END PRIVATE KEY-----</w:t></w:r></w:p>"
                    f"<w:p><w:r><w:t>-----BEGIN PGP PRIVATE KEY BLOCK----- lQOYBG1234567890abcdef==</w:t></w:r></w:p>"
                    f"<w:p><w:r><w:t>Start {'🔒'*19} key {TEST_AWS} {'🚀'*19} end</w:t></w:r></w:p>"
                    f"<w:p><w:r><w:t>SSN {'🔒'*16} 123 45 6789</w:t></w:r></w:p>"
                    f"<w:p><w:del><w:r><w:delText>A\u0085B {TEST_AWS}</w:delText></w:r></w:del><w:r><w:drawing><w:txbxContent><w:p><w:r><w:t>Box</w:t></w:r></w:p></w:txbxContent></w:drawing></w:r><w:r><w:t>After {TEST_SSN}</w:t></w:r></w:p>"
                    f"<w:p><w:r><w:t>BadJWT {invalid_utf8_jwt} GoodJWT {rs256_jwt} Path /Users/jpatel/keys/{TEST_AWS}.pem {sftp_uri} {at_pass}</w:t></w:r></w:p>"
                    f"<w:p><w:r><w:t>Code `postgres://admin:Pr0d_S3cr3t_99@10.24.8.15:5432`! Bang sftp://root:Sup3rS3cr3tP4ss@10.24.8.16! -----BEGIN PRIVATE KEY-----MC4CAQAwBQYDK2VwBCIEIJ7VJTUt9Us8cKjMzEfYyjiWA4R99Secret</w:t></w:r></w:p>"
                    f"<w:p><w:r><w:t>Before {TEST_SSN}</w:t></w:r><w:r><w:drawing><w:txbxContent><w:p><w:r><w:t>Inside {TEST_AWS}</w:t></w:r></w:p></w:txbxContent></w:drawing></w:r></w:p>"
                    f"<w:p><w:del><w:r><w:delText>{TEST_VISA}</w:delText></w:r></w:del><w:r><w:t> replaced </w:t></w:r><w:del><w:r><w:delText>Note cfo@northstar.co</w:delText></w:r></w:del></w:p>"
                    f"<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>{TEST_AWS}</w:t></w:r><w:r><w:t> vis </w:t></w:r><w:r><w:rPr><w:vanish/></w:rPr><w:t>Note ceo@northstar.co</w:t></w:r></w:p>"
                    f"<w:p><w:r><w:drawing><w:txbxContent><w:p><w:r><w:t>B1</w:t></w:r></w:p></w:txbxContent></w:drawing></w:r><w:r><w:t>{TEST_SSN}</w:t></w:r><w:r><w:drawing><w:txbxContent><w:p><w:r><w:t>B2</w:t></w:r></w:p></w:txbxContent></w:drawing></w:r><w:r><w:t>Note ops@northstar.co</w:t></w:r></w:p>"
                    "</w:body></w:document>",
                ),
                ("word/comments.xml", '<w:comments><w:comment w:id="1" w:author="Rev"><w:p><w:r><w:t>DE89370400440532013000</w:t><w:br/><w:t>Note fin@northstar.co</w:t></w:r></w:p></w:comment></w:comments>'),
                ("word/footnotes.xml", f"<w:footnotes><w:footnote><w:p><w:r><w:t>FN {TEST_IBAN}</w:t></w:r></w:p></w:footnote></w:footnotes>"),
                ("word/_rels/document.xml.rels", f'<Relationships><Relationship Id="rId9" Target="{sftp_uri}" TargetMode="External"/></Relationships>'),
                ("docProps/core.xml", f"<cp:coreProperties><dc:description>{TEST_AWS}<x></x></dc:description></cp:coreProperties>"),
                ("docProps/app.xml", f"<Properties><TitlesOfParts><vt:vector><vt:lpstr>{TEST_AWS}</vt:lpstr><vt:lpstr>Public </vt:lpstr><vt:lpstr>ceo@northstar.co</vt:lpstr></vt:vector></TitlesOfParts></Properties>"),
                ("docProps/custom.xml", f'<Properties><property name="ProjectFalcon_{TEST_SSN}"><vt:lpwstr>ceo@northstar.co</vt:lpwstr></property></Properties>'),
                ("customXml/item2.xml", f'<binding xmlns="urn:test" apiKey="{TEST_GH}" />'),
            ]
        )
        flate = zlib.compress(
            f"0 0 0 rg 50 760 500 12 re f\nBT /F1 12 Tf 1 0 0 1 72 500 Tm (HIDDEN_PROSE SSN {TEST_SSN}) Tj ET".encode("latin-1")
        )
        adv_pdf = (
            b"%PDF-1.4\n"
            b"1 0 obj << /Type /Annot /Subtype /Square /IC [0 0 0] /Rect [68 492 350 518] >> endobj\n"
            + f"2 0 obj << /S /URI /URI ({sftp_uri}) >> endobj\n".encode("latin-1")
            + b'3 0 obj << /Length 10 >> stream\n<x:xmpmeta><rdf:Description pdf:Author="xmp.attr@northstar-holdings.co"/></x:xmpmeta>\nendstream endobj\n'
            + f"4 0 obj << /Filter /FlateDecode /Length {len(flate)} >>\nstream\n".encode("latin-1")
            + flate
            + b"\nendstream\nendobj\n%%EOF\n"
        )
        for label, payload in (("adv_docx", adv_docx), ("adv_pdf", adv_pdf)):
            for inc in (False, True):
                py_res = scan_document_pii_bytes(payload, max_tokens=8000, include_hidden=inc)
                node_res = _run_node_scan(payload, include_hidden=inc, max_tokens=8000)
                self.assertEqual(py_res, node_res, f"Adversarial Node vs Python mismatch for {label} (include_hidden={inc})")

        # Multi-file + --summary-file + --allow-empty + GITHUB_OUTPUT parity in Python CLI
        with tempfile.TemporaryDirectory() as td:
            docs = pathlib.Path(td) / "docs"
            docs.mkdir()
            (docs / "a.docx").write_bytes(adv_docx)
            (docs / "b.pdf").write_bytes(adv_pdf)
            empty_d = pathlib.Path(td) / "empty"
            empty_d.mkdir()
            sum_file = pathlib.Path(td) / "summary.md"
            gh_out = pathlib.Path(td) / "gh_out.txt"
            old_gh = os.environ.get("GITHUB_OUTPUT")
            os.environ["GITHUB_OUTPUT"] = str(gh_out)
            try:
                self.assertEqual(doc_pii_main(["--allow-empty", str(empty_d)]), 0)
                self.assertEqual(doc_pii_main(["--fail-on", "high", "--summary-file", str(sum_file), str(docs)]), 1)
            finally:
                if old_gh is None:
                    os.environ.pop("GITHUB_OUTPUT", None)
                else:
                    os.environ["GITHUB_OUTPUT"] = old_gh
            self.assertIn("checked-count=2", gh_out.read_text(encoding="utf-8"))
            self.assertIn("2 files", sum_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
