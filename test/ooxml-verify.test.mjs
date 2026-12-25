import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import zlib from 'node:zlib';
import {
  verifyOoxmlBuffer,
  VERIFY_ENGINE_VERSION,
  normalizeFormulaToR1C1,
  shiftSharedFormula,
  extractFormulaRefs,
} from '../src/ooxml-verify.mjs';

const CONTENT_TYPES = '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>';
const ROOT_RELS = '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>';

function makeZip(parts) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const part of parts) {
    const nameBuf = Buffer.from(part.name, 'utf8');
    const raw = Buffer.isBuffer(part.data) ? part.data : Buffer.from(part.data, 'utf8');
    const comp = zlib.deflateRawSync(raw);
    const crc = zlib.crc32 ? zlib.crc32(raw) >>> 0 : 0;

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(8, 8);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(comp.length, 18);
    lh.writeUInt32LE(raw.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(8, 10);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(comp.length, 20);
    ch.writeUInt32LE(raw.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt32LE(offset, 42);

    locals.push(lh, nameBuf, comp);
    centrals.push(ch, nameBuf);
    offset += lh.length + nameBuf.length + comp.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(parts.length, 8);
  eocd.writeUInt16LE(parts.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

test('R1C1 normalization and shared-formula shifting handle absolute $, relative refs, quoted sheets, and string literals', () => {
  assert.equal(VERIFY_ENGINE_VERSION, '1.4.0');
  assert.equal(shiftSharedFormula('SUM(A2:B2)*$C$1', 3, 0), 'SUM(A5:B5)*$C$1');
  assert.equal(shiftSharedFormula("'Assumptions'!$B$1+A2+\"A2\"", 2, 1), "'Assumptions'!$B$1+B4+\"A2\"");
  assert.equal(normalizeFormulaToR1C1('=SUM(A2:B2)*$C$1', 2, 3), 'SUM(R[0]C[-2]:R[0]C[-1])*R1C3');
  assert.equal(normalizeFormulaToR1C1('=SUM(A5:B5)*$C$1', 5, 3), 'SUM(R[0]C[-2]:R[0]C[-1])*R1C3');
});

test('XLSX verifier catches circular cycles, missing <v> caches, dangling sheets, cached errors, shared-formula hardcoded plugs, and volatile funcs without string-literal FP', () => {
  const xlsx = makeZip([
    { name: '[Content_Types].xml', data: CONTENT_TYPES },
    { name: '_rels/.rels', data: ROOT_RELS },
    {
      name: 'xl/workbook.xml',
      data:
        '<workbook><sheets>' +
        '<sheet name="Model" sheetId="1" r:id="rId1"/>' +
        '<sheet name="Calc" sheetId="2" r:id="rId2"/>' +
        '<sheet name="SecretTab" sheetId="3" state="veryHidden" r:id="rId3"/>' +
        '</sheets></workbook>',
    },
    {
      name: 'xl/_rels/workbook.xml.rels',
      data:
        '<Relationships>' +
        '<Relationship Id="rId1" Target="worksheets/sheet1.xml"/>' +
        '<Relationship Id="rId2" Target="worksheets/sheet2.xml"/>' +
        '<Relationship Id="rId3" Target="worksheets/sheet3.xml"/>' +
        '</Relationships>',
    },
    {
      name: 'xl/worksheets/sheet1.xml',
      data:
        '<worksheet><sheetData>' +
        // Column C rows 1..5: shared formula B*2 except C3 hardcoded plug 999 & C5 bottom SUM (allowed!)
        '<row r="1"><c r="A1"><v>10</v></c><c r="B1"><v>5</v></c><c r="C1"><f t="shared" ref="C1:C4" si="0">B1*2</f><v>10</v></c><c r="D1"><f>Calc!A1+1</f><v>2</v></c></row>' +
        '<row r="2"><c r="B2"><v>6</v></c><c r="C2"><f t="shared" si="0"/><v>12</v></c><c r="D2"><f>B2+1</f></c></row>' +
        '<row r="3"><c r="B3"><v>7</v></c><c r="C3"><v>999</v></c><c r="D3"><f>MissingSheet!A1</f><v>0</v></c></row>' +
        '<row r="4"><c r="B4"><v>8</v></c><c r="C4"><f t="shared" si="0"/><v>16</v></c><c r="D4" t="e"><f>1/0</f><v>#DIV/0!</v></c></row>' +
        '<row r="5"><c r="C5"><f>SUM(C1:C4)</f><v>1037</v></c><c r="D5"><f>OFFSET(A1,0,0)</f><v>10</v></c></row>' +
        '<row r="6"><c r="D6"><f>"INDIRECT(A1)+D6"</f><v>literal</v></c><c r="E1"><f>SecretTab!A1</f><v>1</v></c></row>' +
        '</sheetData></worksheet>',
    },
    {
      name: 'xl/worksheets/sheet2.xml',
      data:
        '<worksheet><sheetData>' +
        // Cross-sheet cycle: Model!D1 -> Calc!A1 -> Model!D1
        '<row r="1"><c r="A1"><f>Model!D1+1</f><v>1</v></c></row>' +
        '</sheetData></worksheet>',
    },
    {
      name: 'xl/worksheets/sheet3.xml',
      data:
        '<worksheet><sheetData>' +
        // Hidden sheet contains its own circular ref that MUST be fenced when include_hidden=false
        '<row r="1"><c r="A1"><f>A1+1</f><v>1</v></c></row>' +
        '</sheetData></worksheet>',
    },
  ]);

  const res = verifyOoxmlBuffer(xlsx);
  assert.equal(res.valid_ooxml_package, true);
  assert.equal(res.format, 'xlsx');
  assert.equal(res.passed, false);
  assert.equal(res.status, 'fail');
  assert.equal(res.summary.hidden_sheets_skipped, 1);
  assert.equal(res.summary.circular_cycles, 1, 'Must find Model!D1 <-> Calc!A1 cycle and fence SecretTab!A1 cycle');
  assert.equal(res.summary.missing_formula_caches, 1, 'D2 missing <v>');
  assert.equal(res.summary.dangling_sheet_refs, 1, 'MissingSheet!A1 (while SecretTab!A1 is valid)');
  assert.equal(res.summary.formula_errors, 1, 'D4 #DIV/0!');
  assert.equal(res.summary.hardcoded_plug_overrides, 1, 'C3=999 hardcoded plug in shared formula col C');
  assert.equal(res.summary.formula_pattern_breaks, 0, 'Bottom C5 SUM(C1:C4) edge summary must not FP');
  assert.equal(res.summary.volatile_formulas, 1, 'D5 OFFSET flagged, D6 quoted "INDIRECT(A1)+D6" ignored');

  // Verify hidden sheet cycle IS surfaced when include_hidden=true
  const resHidden = verifyOoxmlBuffer(xlsx, { include_hidden: true });
  assert.equal(resHidden.summary.hidden_sheets_skipped, 0);
  assert.equal(resHidden.summary.circular_cycles, 2);
});

test('XLSX missing <v> with fullCalcOnLoad=1 downgrades SOPHON-VERIFY-003 to warning instead of error', () => {
  const xlsx = makeZip([
    { name: '[Content_Types].xml', data: CONTENT_TYPES },
    { name: '_rels/.rels', data: ROOT_RELS },
    {
      name: 'xl/workbook.xml',
      data: '<workbook><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets><calcPr fullCalcOnLoad="1"/></workbook>',
    },
    { name: 'xl/_rels/workbook.xml.rels', data: '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>' },
    { name: 'xl/worksheets/sheet1.xml', data: '<worksheet><sheetData><row r="1"><c r="A1"><v>5</v></c><c r="B1"><f>A1*2</f></c></row></sheetData></worksheet>' },
  ]);
  const res = verifyOoxmlBuffer(xlsx);
  assert.equal(res.summary.full_calc_on_load, true);
  assert.equal(res.summary.error_count, 0);
  assert.equal(res.summary.warning_count, 1);
  assert.equal(res.status, 'warning');
  assert.equal(res.passed, true);
  assert.equal(res.checks[0].rule_id, 'SOPHON-VERIFY-003');
  assert.equal(res.checks[0].severity, 'warning');
});

test('DOCX verifier catches placeholders, broken bookmark links, heading skips, ragged tables, and fences deleted/vanished runs when include_hidden=false', () => {
  const docx = makeZip([
    { name: '[Content_Types].xml', data: CONTENT_TYPES },
    { name: '_rels/.rels', data: ROOT_RELS },
    {
      name: 'word/document.xml',
      data:
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' +
        '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:bookmarkStart w:id="0" w:name="sec_one"/><w:r><w:t>1. Overview</w:t></w:r></w:p>' +
        '<w:p><w:pPr><w:pStyle w:val="Heading3"/></w:pPr><w:r><w:t>Skipped to H3 {{CLIENT_NAME}}</w:t></w:r></w:p>' +
        '<w:p><w:hyperlink w:anchor="sec_one"><w:r><w:t>Valid Link</w:t></w:r></w:hyperlink><w:hyperlink w:anchor="missing_bm"><w:r><w:t>Broken Link</w:t></w:r></w:hyperlink></w:p>' +
        '<w:p><w:del><w:r><w:delText>[TBD] hidden deleted placeholder</w:delText></w:r></w:del></w:p>' +
        '<w:tbl>' +
        '<w:tr><w:tc><w:p><w:r><w:t>A</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>B</w:t></w:r></w:p></w:tc></w:tr>' +
        '<w:tr><w:tc><w:p><w:r><w:t>[INSERT FEE]</w:t></w:r></w:p></w:tc></w:tr>' +
        '</w:tbl>' +
        '</w:body></w:document>',
    },
  ]);

  const res = verifyOoxmlBuffer(docx);
  assert.equal(res.format, 'docx');
  assert.equal(res.passed, false);
  assert.equal(res.summary.unresolved_placeholders, 2, 'Should find {{CLIENT_NAME}} and [INSERT FEE] while fencing deleted [TBD]');
  assert.equal(res.summary.heading_skips, 1);
  assert.equal(res.summary.broken_bookmarks, 1);
  assert.equal(res.summary.ragged_or_empty_tables, 1);
  assert.ok(res.checks.some((c) => c.rule_id === 'SOPHON-VERIFY-008' && c.evidence.missing_bookmark === 'missing_bm'));
  assert.ok(!JSON.stringify(res.checks).includes('hidden deleted placeholder'));

  const resHidden = verifyOoxmlBuffer(docx, { include_hidden: true });
  assert.equal(resHidden.summary.unresolved_placeholders, 3);
});

test('PPTX verifier catches placeholders, missing titles, empty slides, density overflow, and fences hidden slides', () => {
  const longBody = Array.from({ length: 140 }, (_, i) => `word${i}`).join(' ');
  const pptx = makeZip([
    { name: '[Content_Types].xml', data: CONTENT_TYPES },
    { name: '_rels/.rels', data: ROOT_RELS },
    {
      name: 'ppt/presentation.xml',
      data: '<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/><p:sldId id="258" r:id="rId3"/></p:sldIdLst></p:presentation>',
    },
    {
      name: 'ppt/_rels/presentation.xml.rels',
      data: '<Relationships><Relationship Id="rId1" Target="slides/slide1.xml"/><Relationship Id="rId2" Target="slides/slide2.xml"/><Relationship Id="rId3" Target="slides/slide3.xml"/></Relationships>',
    },
    {
      name: 'ppt/slides/slide1.xml',
      data: `<p:sld><p:cSld><p:spTree><p:sp><p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:txBody><a:p><a:r><a:t>Click to add title</a:t></a:r></a:p></p:txBody></p:sp><p:sp><p:txBody><a:p><a:r><a:t>${longBody}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>`,
    },
    {
      name: 'ppt/slides/slide2.xml',
      data: '<p:sld><p:cSld><p:spTree></p:spTree></p:cSld></p:sld>',
    },
    {
      name: 'ppt/slides/slide3.xml',
      data: '<p:sld show="0"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{{HIDDEN_SLIDE_TOKEN}}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
    },
  ]);

  const res = verifyOoxmlBuffer(pptx);
  assert.equal(res.format, 'pptx');
  assert.equal(res.passed, false);
  assert.equal(res.summary.slides_inspected, 2);
  assert.equal(res.summary.hidden_slides_skipped, 1);
  assert.equal(res.summary.unresolved_placeholders, 1);
  assert.equal(res.summary.dense_slides, 1);
  assert.equal(res.summary.empty_slides, 1);
  assert.ok(!JSON.stringify(res.checks).includes('HIDDEN_SLIDE_TOKEN'));
});

test('fail-closed on duplicate ZIP shadowing, strict max_tokens & CLI SARIF/summary escaping', () => {
  const dupDocx = makeZip([
    { name: '[Content_Types].xml', data: CONTENT_TYPES },
    { name: '_rels/.rels', data: ROOT_RELS },
    { name: 'word/document.xml', data: '<w:document><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>' },
    { name: 'Word/Document.xml', data: '<w:document><w:body><w:p><w:r><w:t>Shadow</w:t></w:r></w:p></w:body></w:document>' },
  ]);
  const dupRes = verifyOoxmlBuffer(dupDocx);
  assert.equal(dupRes.valid_ooxml_package, false);
  assert.equal(dupRes.status, 'invalid');
  assert.ok(dupRes.error.includes('fail-closed'));

  // CLI test with tricky filename + SARIF + summary-file
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sophon-verify-cli-'));
  try {
    const leakyDocx = makeZip([
      { name: '[Content_Types].xml', data: CONTENT_TYPES },
      { name: '_rels/.rels', data: ROOT_RELS },
      { name: 'word/document.xml', data: '<w:document><w:body><w:p><w:r><w:t>🚀 Draft {{TODO_AMOUNT}} 🔥</w:t></w:r></w:p></w:body></w:document>' },
    ]);
    const trickyName = 'bad|file<img src=x>.docx';
    const docPath = path.join(tmpDir, trickyName);
    const sarifPath = path.join(tmpDir, 'out.sarif');
    const summaryPath = path.join(tmpDir, 'summary.md');
    fs.writeFileSync(docPath, leakyDocx);

    const cli = spawnSync(
      process.execPath,
      [
        path.resolve('bin/ooxml-verify.mjs'),
        '--fail-on',
        'error',
        '--max-tokens',
        '100',
        '--sarif',
        sarifPath,
        '--summary-file',
        summaryPath,
        '--json',
        docPath,
      ],
      { encoding: 'utf8' }
    );
    assert.equal(cli.status, 1, `Expected exit 1, got ${cli.status}: ${cli.stderr}`);
    const jsonOut = JSON.parse(cli.stdout);
    assert.equal(jsonOut.failed_count, 1);
    assert.equal(jsonOut.results[0].checks[0].rule_id, 'SOPHON-VERIFY-007');
    assert.equal(cli.stdout.isWellFormed(), true);

    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].results[0].ruleId, 'SOPHON-VERIFY-007');
    assert.ok(!sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri.includes('<'));

    const summary = fs.readFileSync(summaryPath, 'utf8');
    assert.ok(!summary.includes('<img src=x>'), 'Markdown summary must escape HTML/table chars');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Node vs Python stdlib deep-equality parity on verify_ooxml_quality across XLSX, DOCX, and PPTX', () => {
  const xlsx = makeZip([
    { name: '[Content_Types].xml', data: CONTENT_TYPES },
    { name: '_rels/.rels', data: ROOT_RELS },
    { name: 'xl/workbook.xml', data: '<workbook><sheets><sheet name="Summary" sheetId="1" r:id="rId1"/></sheets></workbook>' },
    { name: 'xl/_rels/workbook.xml.rels', data: '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>' },
    {
      name: 'xl/worksheets/sheet1.xml',
      data:
        '<worksheet><sheetData>' +
        '<row r="1"><c r="A1"><v>10</v></c><c r="B1"><f>A1*2</f><v>20</v></c></row>' +
        '<row r="2"><c r="A2"><v>11</v></c><c r="B2"><f>A2*2</f><v>22</v></c></row>' +
        '<row r="3"><c r="A3"><v>12</v></c><c r="B3"><v>999</v></c></row>' +
        '<row r="4"><c r="A4"><v>13</v></c><c r="B4"><f>A4*2</f><v>26</v></c></row>' +
        '<row r="5"><c r="C1"><f>C1+1</f></c></row>' +
        '</sheetData></worksheet>',
    },
  ]);
  const nodeRes = verifyOoxmlBuffer(xlsx);
  const pyRun = spawnSync(
    'python3',
    [
      '-c',
      'import sys, json; sys.path.insert(0, "python"); from sophon_pdf_audit.ooxml_verify import verify_ooxml_bytes; print(json.dumps(verify_ooxml_bytes(sys.stdin.buffer.read())))',
    ],
    { input: xlsx, encoding: 'utf8' }
  );
  assert.equal(pyRun.status, 0, `Python parity check failed: ${pyRun.stderr}`);
  const pyRes = JSON.parse(pyRun.stdout);
  assert.deepEqual(pyRes, nodeRes, 'Python stdlib verify_ooxml_bytes must match Node verifyOoxmlBuffer 1:1');
});

test('Carbon High QA-GATE-01 R1 regressions: P0-1 bookmark fencing, P0-2 hidden cell cap, P1-1..P1-5 parity & strict max_tokens', () => {
  // P0-1: Deleted / vanished hyperlinks must NOT leak into SOPHON-VERIFY-008 when include_hidden=false,
  // and deleted bookmarks must NOT satisfy visible hyperlinks
  const p01Docx = makeZip([
    { name: '[Content_Types].xml', data: CONTENT_TYPES },
    { name: '_rels/.rels', data: ROOT_RELS },
    {
      name: 'word/document.xml',
      data:
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' +
        '<w:p><w:r><w:t>Clean {{FOO&copy;BAR}} one&nbsp;two alpha\u0085beta</w:t></w:r></w:p>' +
        '<w:p><w:del><w:hyperlink w:anchor="SECRET_DELETED_INJECTION"><w:r><w:delText>old</w:delText></w:r></w:hyperlink></w:del></w:p>' +
        '<w:p><w:hyperlink w:anchor="SECRET_VANISHED_LINK"><w:r><w:rPr><w:vanish/></w:rPr><w:t>hid</w:t></w:r></w:hyperlink></w:p>' +
        '<w:p><w:del><w:bookmarkStart w:id="1" w:name="DELETED_BM"/></w:del><w:hyperlink w:anchor="DELETED_BM"><w:r><w:t>visible link</w:t></w:r></w:hyperlink></w:p>' +
        '</w:body></w:document>',
    },
  ]);
  const p01Node = verifyOoxmlBuffer(p01Docx, { include_hidden: false });
  const p01Text = JSON.stringify(p01Node);
  assert.ok(!p01Text.includes('SECRET_DELETED_INJECTION'), 'Deleted hyperlink anchor must not leak');
  assert.ok(!p01Text.includes('SECRET_VANISHED_LINK'), 'Vanished hyperlink anchor must not leak');
  assert.equal(p01Node.summary.broken_bookmarks, 1, 'Visible hyperlink to deleted bookmark must fail');
  const p01Py = JSON.parse(
    spawnSync('python3', ['-c', 'import sys, json; sys.path.insert(0, "python"); from sophon_pdf_audit.ooxml_verify import verify_ooxml_bytes; print(json.dumps(verify_ooxml_bytes(sys.stdin.buffer.read())))'], { input: p01Docx, encoding: 'utf8' }).stdout
  );
  assert.deepEqual(p01Py, p01Node, 'DOCX P0-1 + XML entity + NEL whitespace must match 1:1 Node vs Python');

  // P0-2: veryHidden sheet with 60,005 dummy cells before visible sheet must NOT blind visible sheet verification
  const dummyRows = [];
  for (let i = 1; i <= 60005; i += 1) dummyRows.push(`<row r="${i}"><c r="A${i}"><v>1</v></c></row>`);
  const p02Xlsx = makeZip([
    { name: '[Content_Types].xml', data: CONTENT_TYPES },
    { name: '_rels/.rels', data: ROOT_RELS },
    {
      name: 'xl/workbook.xml',
      data: '<workbook><sheets><sheet name="HiddenFlood" sheetId="1" state="veryHidden" r:id="rId1"/><sheet name="Visible" sheetId="2" r:id="rId2"/></sheets></workbook>',
    },
    {
      name: 'xl/_rels/workbook.xml.rels',
      data: '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/my%20sheet.xml"/></Relationships>',
    },
    { name: 'xl/worksheets/sheet1.xml', data: `<worksheet><sheetData>${dummyRows.join('')}</sheetData></worksheet>` },
    { name: 'xl/worksheets/my sheet.xml', data: '<worksheet><sheetData><row r="1"><c r="A1" t="e"><f>A1+1</f><v>#REF!</v></c></row></sheetData></worksheet>' },
  ]);
  const p02Node = verifyOoxmlBuffer(p02Xlsx, { include_hidden: false });
  assert.equal(p02Node.status, 'fail', 'Visible sheet after 60k hidden flood + %20 rels target must be verified');
  assert.equal(p02Node.summary.circular_cycles, 1);
  assert.equal(p02Node.summary.formula_errors, 1);
  const p02Py = JSON.parse(
    spawnSync('python3', ['-c', 'import sys, json; sys.path.insert(0, "python"); from sophon_pdf_audit.ooxml_verify import verify_ooxml_bytes; print(json.dumps(verify_ooxml_bytes(sys.stdin.buffer.read())))'], { input: p02Xlsx, encoding: 'utf8' }).stdout
  );
  assert.deepEqual(p02Py, p02Node, 'P0-2 hidden cap + P1-5.1 %20 rels must match 1:1 Node vs Python');

  // P1-1 external workbook refs, P1-2 3D sheet ranges, P1-3 quoted space tab / dataTable / array / OOB shift, P1-4 strict max_tokens, P1-5.4 astral sort
  const p1Xlsx = makeZip([
    { name: '[Content_Types].xml', data: CONTENT_TYPES },
    { name: '_rels/.rels', data: ROOT_RELS },
    {
      name: 'xl/workbook.xml',
      data:
        '<workbook><sheets>' +
        '<sheet name="Q1 " sheetId="1" r:id="rId1"/>' +
        '<sheet name="🚀A" sheetId="2" r:id="rId2"/>' +
        '<sheet name="豈B" sheetId="3" r:id="rId3"/>' +
        '</sheets></workbook>',
    },
    {
      name: 'xl/_rels/workbook.xml.rels',
      data:
        '<Relationships>' +
        '<Relationship Id="rId1" Target="worksheets/sheet1.xml"/>' +
        '<Relationship Id="rId2" Target="worksheets/sheet2.xml"/>' +
        '<Relationship Id="rId3" Target="worksheets/sheet3.xml"/>' +
        '</Relationships>',
    },
    {
      name: 'xl/worksheets/sheet1.xml',
      data:
        '<worksheet><sheetData>' +
        '<row r="1"><c r="A1"><v>10</v></c><c r="B1"><f>[1]OtherSheet!A1+[1]\'Q1 \'!A1</f><v>10</v></c><c r="C1"><f>\'Q1 \':\'豈B\'!A1</f><v>10</v></c></row>' +
        '<row r="2"><c r="A2"><f t="array" ref="A2:A3">B1*10</f><v>100</v></c><c r="B2"><f>A2*2</f><v>200</v></c><c r="C2"><f>A2*2</f><v>200</v></c><c r="D2"><f>A2*2</f><v>200</v></c></row>' +
        '<row r="3"><c r="A3"><v>100</v></c><c r="B3"><f>A3*2</f><v>200</v></c><c r="C3"><f>A3*2</f><v>200</v></c><c r="D3"><f>A3*2</f><v>200</v></c></row>' +
        '<row r="4"><c r="B4"><f t="dataTable" ref="B4:B4" r1="A1"/><v>99</v></c><c r="G1"><f t="shared" si="9"/><v>0</v></c></row>' +
        '<row r="5"><c r="G2"><f t="shared" ref="G1:G2" si="9">A1*2</f><v>20</v></c></row>' +
        '</sheetData></worksheet>',
    },
    { name: 'xl/worksheets/sheet2.xml', data: '<worksheet><sheetData><row r="1"><c r="A1"><f>\'豈B\'!A1+1</f><v>1</v></c></row></sheetData></worksheet>' },
    { name: 'xl/worksheets/sheet3.xml', data: '<worksheet><sheetData><row r="1"><c r="A1"><f>\'🚀A\'!A1+1</f><v>1</v></c></row></sheetData></worksheet>' },
  ]);
  const p1Node = verifyOoxmlBuffer(p1Xlsx, { max_tokens: 100 });
  assert.equal(p1Node.summary.dangling_sheet_refs, 0, 'External [1] refs, trailing-space quoted tab, and valid 3D range must not FP');
  assert.equal(p1Node.summary.hardcoded_plug_overrides, 0, 'CSE array child A3 must not FP');
  assert.equal(p1Node.summary.formula_pattern_breaks, 0, 'dataTable B4 must not FP');
  assert.equal(p1Node.summary.circular_cycles, 1, 'Astral 🚀A <-> 豈B cycle detected');
  assert.ok(p1Node.summary.formula_errors >= 1, 'Out-of-order shared formula shifting G2(A1*2)->G1(#REF!*2) must trigger SOPHON-VERIFY-001');
  assert.ok(p1Node.budget.returned_est_tokens <= 100, `Strict max_tokens=100 breached: ${p1Node.budget.returned_est_tokens}`);
  const p1Py = JSON.parse(
    spawnSync('python3', ['-c', 'import sys, json; sys.path.insert(0, "python"); from sophon_pdf_audit.ooxml_verify import verify_ooxml_bytes; print(json.dumps(verify_ooxml_bytes(sys.stdin.buffer.read(), max_tokens=100)))'], { input: p1Xlsx, encoding: 'utf8' }).stdout
  );
  assert.deepEqual(p1Py, p1Node, 'P1-1..P1-5 complex XLSX + astral sort + max_tokens=100 must match 1:1 Node vs Python');

  // P1-5.2: Malformed non-ZIP error parity between Node and Python
  const badBuf = Buffer.from('%PDF-1.7\nnot a zip\n%%EOF', 'latin1');
  const badNode = verifyOoxmlBuffer(badBuf);
  const badPy = JSON.parse(
    spawnSync('python3', ['-c', 'import sys, json; sys.path.insert(0, "python"); from sophon_pdf_audit.ooxml_verify import verify_ooxml_bytes; print(json.dumps(verify_ooxml_bytes(sys.stdin.buffer.read())))'], { input: badBuf, encoding: 'utf8' }).stdout
  );
  assert.deepEqual(badPy, badNode, 'Malformed ZIP error output must match 1:1 Node vs Python');
});

test('Carbon High QA-GATE-01 R2 regressions: O(N) quote/bracket ReDoS immunity, unquoted CJK/Unicode tabs, and Unicode ident parity', () => {
  // P1-R2-1: 40,000 single quotes & 40,000 "[a" must complete in O(N) (<150ms in both Node and Python)
  const quoteFlood = "'".repeat(40000);
  const bracketFlood = '[a'.repeat(40000);
  const t0 = performance.now();
  assert.deepEqual(extractFormulaRefs(quoteFlood, 'S'), []);
  assert.deepEqual(extractFormulaRefs(bracketFlood, 'S'), []);
  assert.ok(performance.now() - t0 < 150, 'Node formula lexer must stay O(N)');

  const pyPerf = spawnSync(
    'python3',
    [
      '-c',
      'import sys, time; sys.path.insert(0, "python"); from sophon_pdf_audit.ooxml_verify import extract_formula_refs; t=time.perf_counter(); assert extract_formula_refs("\x27"*40000, "S")==[]; assert extract_formula_refs("[a"*40000, "S")==[]; ms=(time.perf_counter()-t)*1000; assert ms < 250, f"slow {ms}"; print(round(ms, 2))',
    ],
    { encoding: 'utf8' }
  );
  assert.equal(pyPerf.status, 0, `Python O(N) lexer ReDoS test failed: ${pyPerf.stderr}`);

  // P1-R2-2 & P1-R2-3: Unquoted CJK/Unicode worksheet refs & adjacent Unicode identifiers (Node === Python)
  assert.equal(shiftSharedFormula('财务A1+A1财务+B1', 1, 0), '财务A1+A1财务+B2');
  assert.equal(normalizeFormulaToR1C1('=财务A1+A1财务+B1', 1, 1), '财务A1+A1财务+R[0]C[1]');
  const cjkXlsx = makeZip([
    { name: '[Content_Types].xml', data: CONTENT_TYPES },
    { name: '_rels/.rels', data: ROOT_RELS },
    {
      name: 'xl/workbook.xml',
      data: '<workbook><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/><sheet name="财务" sheetId="2" r:id="rId2"/></sheets></workbook>',
    },
    {
      name: 'xl/_rels/workbook.xml.rels',
      data: '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>',
    },
    {
      name: 'xl/worksheets/sheet1.xml',
      data:
        '<worksheet><sheetData>' +
        '<row r="1"><c r="A1"><f>财务!A1+[1]财务!A1</f><v>100</v></c><c r="B1"><f>不存在的表!A1</f><v>0</v></c><c r="C1"><f>财务A1+A1财务+A1</f><v>100</v></c></row>' +
        '</sheetData></worksheet>',
    },
    { name: 'xl/worksheets/sheet2.xml', data: '<worksheet><sheetData><row r="1"><c r="A1"><v>50</v></c></row></sheetData></worksheet>' },
  ]);
  const nCjk = verifyOoxmlBuffer(cjkXlsx);
  assert.equal(nCjk.summary.circular_cycles, 0, 'Unquoted 财务!A1 & [1]财务!A1 must not fire false self-cycle');
  assert.equal(nCjk.summary.dangling_sheet_refs, 1, 'Unquoted 不存在的表!A1 must fire SOPHON-VERIFY-004');
  const pCjk = JSON.parse(
    spawnSync('python3', ['-c', 'import sys, json; sys.path.insert(0, "python"); from sophon_pdf_audit.ooxml_verify import verify_ooxml_bytes; print(json.dumps(verify_ooxml_bytes(sys.stdin.buffer.read())))'], { input: cjkXlsx, encoding: 'utf8' }).stdout
  );
  assert.deepEqual(pCjk, nCjk, 'Unquoted CJK/Unicode tabs & ident parity must match 1:1 Node vs Python');
});

test('QA-GATE-01 R3 regressions: ASCII-only digits, CJK-adjacent placeholders/UDFs, empty t=s cells, == prefix, Q1! sheet prefix, and CLI superscript int', () => {
  // P1-R3-1 + P1-R3-2 + P1-R3-3 + P2-R3-1 + P2-R3-2 across XLSX
  assert.equal(shiftSharedFormula('Q1!A1+S1:S3!B1', 1, 0), 'Q1!A2+S1:S3!B2');
  assert.equal(normalizeFormulaToR1C1('==Q1!A1', 1, 2), 'Q1!R[0]C[-1]');

  const xlsxR3 = makeZip([
    { name: '[Content_Types].xml', data: CONTENT_TYPES },
    { name: '_rels/.rels', data: ROOT_RELS },
    { name: 'xl/sharedStrings.xml', data: '<sst><si><t>#REF!</t></si></sst>' },
    {
      name: 'xl/workbook.xml',
      data: '<workbook><sheets><sheet name="Summary" sheetId="1" r:id="rId1"/><sheet name="Q1" sheetId="2" r:id="rId2"/></sheets></workbook>',
    },
    {
      name: 'xl/_rels/workbook.xml.rels',
      data: '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>',
    },
    {
      name: 'xl/worksheets/sheet1.xml',
      data:
        '<worksheet><sheetData>' +
        '<row r="1"><c r="A1" t="s"/><c r="B1" t="s"><v/></c><c r="C1"><f>A１+1</f><v>2</v></c><c r="D1"><f>财务NOW()</f><v>1</v></c><c r="E1"><f>1+1</f><v>\u0085</v></c></row>' +
        '<row r="2"><c r="F1"><f t="shared" ref="F1:F4" si="0">Q1!A1*2</f><v>10</v></c><c r="G1"><f>A1*2</f><v>2</v></c></row>' +
        '<row r="3"><c r="F2"><f t="shared" si="0"/><v>20</v></c><c r="G2"><f>=A2*2</f><v>4</v></c></row>' +
        '<row r="4"><c r="F3"><f t="shared" si="0"/><v>30</v></c><c r="G3"><f>A3*2</f><v>6</v></c></row>' +
        '<row r="5"><c r="F4"><f t="shared" si="0"/><v>40</v></c><c r="G4"><f>A4*2</f><v>8</v></c></row>' +
        '</sheetData></worksheet>',
    },
    { name: 'xl/worksheets/sheet2.xml', data: '<worksheet><sheetData><row r="1"><c r="A1"><v>5</v></c></row></sheetData></worksheet>' },
  ]);
  const nX = verifyOoxmlBuffer(xlsxR3);
  assert.equal(nX.status, 'pass', 'Empty t=s, fullwidth A１, Unicode UDF 财务NOW(), Q1! shared formula, and =A2*2 must all pass cleanly');
  assert.equal(nX.summary.dangling_sheet_refs, 0);
  assert.equal(nX.summary.volatile_formulas, 0);
  assert.equal(nX.summary.formula_errors, 0);
  assert.equal(nX.summary.formula_pattern_breaks, 0);
  const pX = JSON.parse(
    spawnSync('python3', ['-c', 'import sys, json; sys.path.insert(0, "python"); from sophon_pdf_audit.ooxml_verify import verify_ooxml_bytes; print(json.dumps(verify_ooxml_bytes(sys.stdin.buffer.read())))'], { input: xlsxR3, encoding: 'utf8' }).stdout
  );
  assert.deepEqual(pX, nX, 'R3 XLSX edge cases must match 1:1 Node vs Python');

  // P1-R3-2: CJK-adjacent placeholder & NEL inside [TBD\u0085]
  const docxR3 = makeZip([
    { name: '[Content_Types].xml', data: CONTENT_TYPES },
    { name: '_rels/.rels', data: ROOT_RELS },
    {
      name: 'word/document.xml',
      data: '<w:document><w:body><w:p><w:r><w:t>中文Lorem ipsum [TBD\u0085]</w:t></w:r></w:p></w:body></w:document>',
    },
  ]);
  const nD = verifyOoxmlBuffer(docxR3);
  assert.equal(nD.summary.unresolved_placeholders, 1);
  const pD = JSON.parse(
    spawnSync('python3', ['-c', 'import sys, json; sys.path.insert(0, "python"); from sophon_pdf_audit.ooxml_verify import verify_ooxml_bytes; print(json.dumps(verify_ooxml_bytes(sys.stdin.buffer.read())))'], { input: docxR3, encoding: 'utf8' }).stdout
  );
  assert.deepEqual(pD, nD, 'R3 DOCX CJK-adjacent placeholder & NEL must match 1:1 Node vs Python');

  // P2-R3-3: Python CLI rejects superscript --max-tokens ² and fullwidth １００ with exit 2 (matching Node)
  for (const badNum of ['²', '１００']) {
    const pr = spawnSync('python3', ['-m', 'sophon_pdf_audit.ooxml_verify', '--max-tokens', badNum, 'nonexistent.xlsx'], {
      env: { ...process.env, PYTHONPATH: 'python' },
      encoding: 'utf8',
    });
    assert.equal(pr.status, 2, `Python CLI must reject --max-tokens ${badNum} with exit 2`);
  }
});
