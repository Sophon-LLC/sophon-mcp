import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { traceOoxmlBuffer, TRACE_ENGINE_VERSION } from '../src/ooxml-trace.mjs';
import { verifyOoxmlBuffer, SARIF_VERIFY_RULES } from '../src/ooxml-verify.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TRACE_CLI = path.resolve(__dirname, '../bin/ooxml-trace.mjs');

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c ^= buf[i];
    for (let k = 0; k < 8; k += 1) {
      c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function buildZip(parts) {
  const localHeaders = [];
  const centralHeaders = [];
  let offset = 0;
  for (const part of parts) {
    const nameBuf = Buffer.from(part.name, 'utf8');
    const raw = Buffer.isBuffer(part.data) ? part.data : Buffer.from(String(part.data), 'utf8');
    const comp = zlib.deflateRawSync(raw);
    const crc = crc32(raw);

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(8, 8);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(comp.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    localHeaders.push(lfh, nameBuf, comp);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(8, 10);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(comp.length, 20);
    cdh.writeUInt32LE(raw.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt32LE(offset, 42);
    centralHeaders.push(cdh, nameBuf);

    offset += lfh.length + nameBuf.length + comp.length;
  }
  const cdSize = centralHeaders.reduce((acc, b) => acc + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(parts.length, 8);
  eocd.writeUInt16LE(parts.length, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localHeaders, ...centralHeaders, eocd]);
}

function buildFinancialModelXlsx({ includeHidden = false, brokenDefinedName = false, externalLink = false } = {}) {
  const sheets = [
    { name: 'Assumptions', state: 'visible', id: 1 },
    { name: 'Model', state: 'visible', id: 2 },
    { name: 'Summary', state: 'visible', id: 3 },
  ];
  if (includeHidden) {
    sheets.push({ name: 'SecretCalc', state: 'veryHidden', id: 4 });
  }
  const sheetTags = sheets
    .map(
      (s) =>
        `<sheet name="${s.name}" sheetId="${s.id}"${s.state !== 'visible' ? ` state="${s.state}"` : ''} r:id="rId${s.id}"/>`
    )
    .join('');
  const dnTags = [
    '<definedName name="TaxRate">Assumptions!$B$2</definedName>',
    ...(includeHidden ? ['<definedName name="SecretRate">SecretCalc!$B$1</definedName>', '<definedName name="HiddenConst" hidden="1">Assumptions!$B$2</definedName>'] : []),
    ...(brokenDefinedName ? ['<definedName name="BrokenName">#REF!</definedName>', '<definedName name="GhostName">NoSuchTab!$A$1</definedName>'] : []),
  ].join('');
  const relTags = sheets
    .map(
      (s) =>
        `<Relationship Id="rId${s.id}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${s.id}.xml"/>`
    )
    .join('');

  const parts = [
    { name: '[Content_Types].xml', data: '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>' },
    { name: '_rels/.rels', data: '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>' },
    {
      name: 'xl/workbook.xml',
      data: `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>${sheetTags}</sheets><definedNames>${dnTags}</definedNames></workbook>`,
    },
    {
      name: 'xl/_rels/workbook.xml.rels',
      data: `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${relTags}</Relationships>`,
    },
    {
      name: 'xl/worksheets/sheet1.xml',
      data:
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>' +
        '<row r="1"><c r="A1" t="inlineStr"><is><t>Input</t></is></c><c r="B1" t="inlineStr"><is><t>Value</t></is></c></row>' +
        '<row r="2"><c r="A2" t="inlineStr"><is><t>TaxRate</t></is></c><c r="B2"><v>0.25</v></c></row>' +
        '<row r="3"><c r="A3" t="inlineStr"><is><t>Units</t></is></c><c r="B3"><v>1200</v></c></row>' +
        '<row r="4"><c r="A4" t="inlineStr"><is><t>UnitPrice</t></is></c><c r="B4"><v>85</v></c></row>' +
        '</sheetData></worksheet>',
    },
    {
      name: 'xl/worksheets/sheet2.xml',
      data:
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>' +
        '<row r="1"><c r="A1" t="inlineStr"><is><t>Line</t></is></c><c r="B1" t="inlineStr"><is><t>Amount</t></is></c></row>' +
        '<row r="2"><c r="A2" t="inlineStr"><is><t>Revenue</t></is></c><c r="B2"><f>Assumptions!B3*Assumptions!B4</f><v>102000</v></c></row>' +
        '<row r="3"><c r="A3" t="inlineStr"><is><t>COGS</t></is></c><c r="B3"><f>B2*0.35</f><v>35700</v></c></row>' +
        '<row r="4"><c r="A4" t="inlineStr"><is><t>EBITDA</t></is></c><c r="B4"><f>B2-B3</f><v>66300</v></c></row>' +
        '</sheetData></worksheet>',
    },
    {
      name: 'xl/worksheets/sheet3.xml',
      data:
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>' +
        '<row r="1"><c r="A1" t="inlineStr"><is><t>KPI</t></is></c><c r="B1" t="inlineStr"><is><t>FY26</t></is></c></row>' +
        '<row r="2"><c r="A2" t="inlineStr"><is><t>Revenue</t></is></c><c r="B2"><f>Model!B2</f><v>102000</v></c></row>' +
        '<row r="3"><c r="A3" t="inlineStr"><is><t>EBITDA</t></is></c><c r="B3"><f>Model!B4</f><v>66300</v></c></row>' +
        '<row r="4"><c r="A4" t="inlineStr"><is><t>NetIncome</t></is></c><c r="B4"><f>B3*(1-TaxRate)</f><v>49725</v></c></row>' +
        '</sheetData></worksheet>',
    },
  ];
  if (includeHidden) {
    parts.push({
      name: 'xl/worksheets/sheet4.xml',
      data:
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>' +
        '<row r="1"><c r="B1"><v>0.99</v></c></row>' +
        '</sheetData></worksheet>',
    });
  }
  if (externalLink) {
    parts.push(
      {
        name: 'xl/externalLinks/externalLink1.xml',
        data: '<externalLink xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><externalBook/></externalLink>',
      },
      {
        name: 'xl/externalLinks/_rels/externalLink1.xml.rels',
        data: '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLinkPath" Target="file:///C:/Users/alice/SecretQ4Budget.xlsx" TargetMode="External"/></Relationships>',
      }
    );
  }
  return buildZip(parts);
}

function buildContractDocx({ brokenRef = false, duplicateTerm = false } = {}) {
  const body = [
    '<w:p><w:bookmarkStart w:id="1" w:name="sec_defs"/><w:r><w:t>This Agreement ("Agreement") is entered on the ("Effective Date") between Sophon LLC and Customer.</w:t></w:r><w:bookmarkEnd w:id="1"/></w:p>',
    '<w:p><w:r><w:t>"Confidential Information" means non-public technical specifications and pricing.</w:t></w:r></w:p>',
    duplicateTerm
      ? '<w:p><w:r><w:t>"Confidential Information" shall mean only written trade secrets marked secret.</w:t></w:r></w:p>'
      : '<w:p><w:r><w:t>Recipient shall protect Confidential Information after the Effective Date.</w:t></w:r></w:p>',
    '<w:p><w:fldSimple w:instr=" REF sec_defs \\h "><w:r><w:t>Section 1</w:t></w:r></w:fldSimple></w:p>',
    brokenRef
      ? '<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> PAGEREF missing_clause \\h </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>12</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>'
      : '',
  ].join('');
  return buildZip([
    { name: '[Content_Types].xml', data: '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>' },
    { name: '_rels/.rels', data: '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>' },
    {
      name: 'word/document.xml',
      data: `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>${body}</w:body></w:document>`,
    },
    {
      name: 'word/footnotes.xml',
      data: '<w:footnotes xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:footnote w:type="separator" w:id="-1"/><w:footnote w:id="1"><w:p><w:r><w:t>Note 1</w:t></w:r></w:p></w:footnote></w:footnotes>',
    },
  ]);
}

function buildDeckPptx({ missingAlt = false, microText = false, fontDrift = false, brokenJump = false, hiddenSlide = false } = {}) {
  const fonts = fontDrift ? ['Inter', 'Georgia', 'Courier New', 'Comic Sans MS'] : ['Inter'];
  const fontRuns = fonts
    .map((f, idx) => `<a:r><a:rPr sz="${microText && idx === 0 ? '800' : '1600'}"><a:latin typeface="${f}"/></a:rPr><a:t>Text ${idx}</a:t></a:r>`)
    .join('');
  const picXml = missingAlt
    ? '<p:pic><p:nvPicPr><p:cNvPr id="5" name="Chart 1"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr></p:pic>'
    : '<p:pic><p:nvPicPr><p:cNvPr id="5" name="Chart 1" descr="FY26 revenue bar chart"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr></p:pic>';
  const s1Xml =
    '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
    '<p:cSld><p:spTree>' +
    '<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:txBody><a:p><a:r><a:rPr sz="2400"><a:latin typeface="Inter"/></a:rPr><a:t>Executive Summary</a:t></a:r></a:p></p:txBody></p:sp>' +
    `<p:sp><p:nvSpPr><p:cNvPr id="3" name="Body"><a:hlinkClick r:id="rId2" action="ppaction://hlinksldjump"/></p:cNvPr><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:txBody><a:p>${fontRuns}</a:p></p:txBody></p:sp>` +
    picXml +
    '</p:spTree></p:cSld></p:sld>';
  const s2Xml =
    `<p:sld${hiddenSlide ? ' show="0"' : ''} xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">` +
    '<p:cSld><p:spTree><p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:txBody><a:p><a:r><a:rPr sz="2000"><a:latin typeface="Inter"/></a:rPr><a:t>Appendix Metrics</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>';

  const s1Rels =
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
    `<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="${brokenJump ? 'slide99.xml' : 'slide2.xml'}"/>` +
    '</Relationships>';

  return buildZip([
    { name: '[Content_Types].xml', data: '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>' },
    { name: '_rels/.rels', data: '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>' },
    {
      name: 'ppt/presentation.xml',
      data: '<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst></p:presentation>',
    },
    {
      name: 'ppt/_rels/presentation.xml.rels',
      data:
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>' +
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide2.xml"/>' +
        '</Relationships>',
    },
    { name: 'ppt/slides/slide1.xml', data: s1Xml },
    { name: 'ppt/slides/_rels/slide1.xml.rels', data: s1Rels },
    { name: 'ppt/slides/slide2.xml', data: s2Xml },
  ]);
}

test('traceOoxmlBuffer v1.5.0 traces 3-sheet Excel formula precedents, TaxRate <definedName> binding, and downstream blast radius', () => {
  assert.equal(TRACE_ENGINE_VERSION, '1.7.0');
  assert.equal(SARIF_VERIFY_RULES.length, 14);
  const xlsx = buildFinancialModelXlsx();

  const summary = traceOoxmlBuffer(xlsx);
  assert.equal(summary.valid_ooxml_package, true);
  assert.equal(summary.mode, 'summary');
  assert.equal(summary.summary.sheets_inspected, 3);
  assert.equal(summary.summary.defined_names_count, 1);
  assert.ok(summary.lineage.sheet_dependency_graph.some((e) => e.from_sheet === 'Summary' && e.to_sheet === 'Model'));
  assert.ok(summary.lineage.sheet_dependency_graph.some((e) => e.from_sheet === 'Summary' && e.to_sheet === 'Assumptions'));
  assert.ok(summary.lineage.top_drivers.some((d) => d.node === 'Assumptions!B3'));
  assert.ok(summary.lineage.top_outputs.some((o) => o.node === 'Summary!B4'));

  // Target cell Summary!B4 -> traces through TaxRate -> Assumptions!B2 AND Model!B4 -> Model!B2 -> Assumptions!B3/B4
  const cellTrace = traceOoxmlBuffer(xlsx, { target: 'Summary!B4', max_depth: 4 });
  assert.equal(cellTrace.mode, 'target');
  assert.equal(cellTrace.target, 'Summary!B4');
  assert.deepEqual(cellTrace.lineage.target_node.defined_name_refs, ['TaxRate']);
  const upNodes = cellTrace.lineage.upstream_precedents.map((x) => x.node);
  assert.ok(upNodes.includes('Summary!B3'));
  assert.ok(upNodes.includes('Assumptions!B2'));
  assert.ok(upNodes.includes('Model!B4'));
  assert.ok(upNodes.includes('Model!B2'));
  assert.ok(upNodes.includes('Assumptions!B3'));
  assert.equal(cellTrace.summary.cycle_involved, false);

  // Target defined name TaxRate -> downstream impact hits Summary!B4
  const dnTrace = traceOoxmlBuffer(xlsx, { target: 'TaxRate', direction: 'dependents' });
  assert.equal(dnTrace.target, 'name:TaxRate');
  assert.equal(dnTrace.summary.target_kind, 'defined_name');
  assert.ok(dnTrace.lineage.downstream_dependents.some((d) => d.node === 'Summary!B4'));

  // Target input driver Assumptions!B3 -> downstream impact hits Model!B2, Model!B3, Model!B4, Summary!B2, Summary!B3, Summary!B4
  const driverTrace = traceOoxmlBuffer(xlsx, { target: 'Assumptions!B3', direction: 'dependents', max_depth: 4 });
  const downNodes = driverTrace.lineage.downstream_dependents.map((x) => x.node);
  assert.ok(downNodes.includes('Model!B2'));
  assert.ok(downNodes.includes('Summary!B4'));
});

test('traceOoxmlBuffer enforces strict hidden sheet, hidden defined-name & hidden slide fencing when include_hidden=false', () => {
  const xlsx = buildFinancialModelXlsx({ includeHidden: true });
  const sum = traceOoxmlBuffer(xlsx);
  assert.equal(sum.summary.hidden_sheets_skipped, 1);
  assert.equal(sum.summary.hidden_defined_names_skipped, 2);
  assert.equal(sum.lineage.defined_names.some((d) => d.name === 'SecretRate' || d.name === 'HiddenConst'), false);

  const blockedSheet = traceOoxmlBuffer(xlsx, { target: 'SecretCalc!B1' });
  assert.match(blockedSheet.error, /veryHidden|hidden/i);

  const blockedDn = traceOoxmlBuffer(xlsx, { target: 'SecretRate' });
  assert.match(blockedDn.error, /hidden/i);

  const allowedDn = traceOoxmlBuffer(xlsx, { target: 'SecretRate', include_hidden: true });
  assert.equal(allowedDn.error, undefined);
  assert.equal(allowedDn.target, 'name:SecretRate');

  const pptx = buildDeckPptx({ hiddenSlide: true });
  const blockedSlide = traceOoxmlBuffer(pptx, { target: 'slide:2' });
  assert.match(blockedSlide.error, /hidden/i);
  const allowedSlide = traceOoxmlBuffer(pptx, { target: 'slide:2', include_hidden: true });
  assert.equal(allowedSlide.error, undefined);
  assert.equal(allowedSlide.target, 'slide:2');
});

test('SOPHON-VERIFY-011..014 catch broken definedNames, external workbooks (redacted), DOCX REF/duplicate terms, and PPTX WCAG/micro-text/brand fonts/broken slide links', () => {
  const badXlsx = buildFinancialModelXlsx({ brokenDefinedName: true, externalLink: true });
  const vx = verifyOoxmlBuffer(badXlsx);
  assert.equal(vx.passed, false);
  assert.equal(vx.summary.broken_defined_names, 2);
  assert.equal(vx.summary.external_workbooks, 1);
  assert.ok(vx.checks.some((c) => c.rule_id === 'SOPHON-VERIFY-011' && c.anchor === 'name:BrokenName'));
  assert.ok(vx.checks.some((c) => c.rule_id === 'SOPHON-VERIFY-011' && c.anchor === 'name:GhostName'));
  const extCheck = vx.checks.find((c) => c.rule_id === 'SOPHON-VERIFY-011' && c.severity === 'warning');
  assert.ok(extCheck);
  // Ensure full Windows user path is redacted to basename only
  assert.doesNotMatch(JSON.stringify(extCheck), /Users\/alice/i);
  assert.ok(JSON.stringify(extCheck).includes('SecretQ4Budget.xlsx'));

  const badDocx = buildContractDocx({ brokenRef: true, duplicateTerm: true });
  const vd = verifyOoxmlBuffer(badDocx);
  assert.equal(vd.passed, false);
  assert.equal(vd.summary.broken_field_refs, 1);
  assert.equal(vd.summary.duplicate_defined_terms, 1);
  assert.ok(vd.checks.some((c) => c.rule_id === 'SOPHON-VERIFY-012' && c.severity === 'error'));
  assert.ok(vd.checks.some((c) => c.rule_id === 'SOPHON-VERIFY-012' && c.severity === 'warning'));

  const td = traceOoxmlBuffer(badDocx);
  assert.equal(td.summary.defined_terms_count, 3);
  assert.equal(td.summary.duplicate_definitions_count, 1);
  assert.equal(td.summary.broken_refs_count, 1);
  assert.equal(td.summary.footnotes_count, 1);

  const termTarget = traceOoxmlBuffer(badDocx, { target: 'Confidential Information' });
  assert.equal(termTarget.target, 'term:Confidential Information');
  assert.equal(termTarget.summary.duplicate_definition, true);

  const badPptx = buildDeckPptx({ missingAlt: true, microText: true, fontDrift: true, brokenJump: true });
  const vp = verifyOoxmlBuffer(badPptx);
  assert.equal(vp.passed, false);
  assert.equal(vp.summary.missing_alt_text_images, 1);
  assert.equal(vp.summary.micro_text_slides, 1);
  assert.equal(vp.summary.distinct_font_families, 4);
  assert.equal(vp.summary.broken_slide_links, 1);
  assert.ok(vp.checks.some((c) => c.rule_id === 'SOPHON-VERIFY-013' && c.message.includes('alt-text')));
  assert.ok(vp.checks.some((c) => c.rule_id === 'SOPHON-VERIFY-013' && c.message.includes('micro-text')));
  assert.ok(vp.checks.some((c) => c.rule_id === 'SOPHON-VERIFY-014' && c.severity === 'error'));
  assert.ok(vp.checks.some((c) => c.rule_id === 'SOPHON-VERIFY-014' && c.severity === 'warning'));

  const tp = traceOoxmlBuffer(badPptx);
  assert.equal(tp.summary.broken_slide_links, 1);
  assert.equal(tp.summary.distinct_font_families, 4);
});

test('sophon-ooxml-trace CLI executes cleanly and enforces fail-closed exit codes (0 / 2)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sophon-trace-cli-'));
  try {
    const xlsxPath = path.join(tmpDir, 'model.xlsx');
    fs.writeFileSync(xlsxPath, buildFinancialModelXlsx());

    const ok = spawnSync(process.execPath, [TRACE_CLI, xlsxPath, '--target', 'Summary!B4', '--max-depth', '4'], { encoding: 'utf8' });
    assert.equal(ok.status, 0, ok.stderr);
    const parsed = JSON.parse(ok.stdout);
    assert.equal(parsed.target, 'Summary!B4');
    assert.ok(parsed.lineage.upstream_precedents.some((x) => x.node === 'Assumptions!B2'));

    const help = spawnSync(process.execPath, [TRACE_CLI, '--help'], { encoding: 'utf8' });
    assert.equal(help.status, 0);

    const badHelp = spawnSync(process.execPath, [TRACE_CLI, xlsxPath, '--help'], { encoding: 'utf8' });
    assert.equal(badHelp.status, 2);

    const badTarget = spawnSync(process.execPath, [TRACE_CLI, xlsxPath, '--target', 'NoSuchTab!A1'], { encoding: 'utf8' });
    assert.equal(badTarget.status, 2);

    const blankTarget = spawnSync(process.execPath, [TRACE_CLI, xlsxPath, '--target', '   '], { encoding: 'utf8' });
    assert.equal(blankTarget.status, 2, 'Whitespace-only --target must fail closed with exit 2');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Carbon High QA-GATE-01 W19 regressions: P0-1..P0-4, P1-1..P1-5, P2-1..P2-2 (Node & Python 1:1 parity)', async () => {
  const { handleToolCall } = await import('../src/server.mjs');
  const { default: worker } = await import('../examples/remote-mcp-worker/src/index.mjs');
  const runPy = (code, stdinBuf) => {
    const r = spawnSync('python3', ['-c', code], {
      input: stdinBuf,
      env: { ...process.env, PYTHONPATH: 'python' },
      encoding: 'utf8',
    });
    assert.equal(r.status, 0, `Python parity helper failed: ${r.stderr}`);
    return JSON.parse(r.stdout);
  };

  // P0-1 & P0-2 & P1-5: Invisible-Unicode sanitization in DOCX bookmarks/refs + deleted fldSimple fencing + case-insensitive bookmarks + >64-char bookmark lookup + nested max_tokens trim
  const longBm = 'missing_super_long_bookmark_name_' + 'x'.repeat(60);
  const manyUsages = Array.from({ length: 60 }, (_, idx) => `<w:p><w:r><w:t>Usage ${idx}: Project Alpha applies here.</w:t></w:r></w:p>`).join('');
  const advDocx = buildZip([
    { name: '[Content_Types].xml', data: '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>' },
    { name: '_rels/.rels', data: '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>' },
    {
      name: 'word/document.xml',
      data:
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' +
        '<w:p><w:bookmarkStart w:id="1" w:name="Sec_\u{E0049}\u{E0047}\u202EDefs"/><w:r><w:t>This defines ("Project Alpha").</w:t></w:r><w:bookmarkEnd w:id="1"/></w:p>' +
        '<w:p><w:fldSimple w:instr=" REF sec_defs \\h "><w:r><w:t>Visible Case-Insensitive Ref</w:t></w:r></w:fldSimple></w:p>' +
        '<w:p><w:fldSimple w:instr=" PAGEREF del_secret_bm \\h "><w:del><w:r><w:delText>Deleted</w:delText></w:r></w:del></w:fldSimple></w:p>' +
        '<w:p><w:fldSimple w:instr=" REF vanish_secret_bm \\h "><w:r><w:rPr><w:vanish/></w:rPr><w:t>Vanished</w:t></w:r></w:fldSimple></w:p>' +
        `<w:p><w:fldSimple w:instr=" REF ${longBm} \\h "><w:r><w:t>Long Missing</w:t></w:r></w:fldSimple></w:p>` +
        manyUsages +
        '</w:body></w:document>',
    },
  ]);

  const dTraceNode = traceOoxmlBuffer(advDocx);
  assert.deepEqual(dTraceNode.lineage.bookmarks, ['Sec_Defs'], 'P0-1: invisible Unicode stripped from bookmark');
  assert.ok(!JSON.stringify(dTraceNode).includes('del_secret_bm'), 'P0-2: deleted fldSimple fenced');
  assert.ok(!JSON.stringify(dTraceNode).includes('vanish_secret_bm'), 'P0-2: vanished fldSimple fenced');
  assert.equal(
    dTraceNode.lineage.cross_references.find((x) => x.target_bookmark === 'sec_defs').resolved,
    true,
    'P1-5: case-insensitive bookmark resolution'
  );
  const dVerifyNode = verifyOoxmlBuffer(advDocx);
  assert.equal(dVerifyNode.summary.broken_field_refs, 1, 'Only longBm is broken; sec_defs resolves case-insensitively and deleted/vanished fldSimple fenced');
  const dTracePy = runPy('import sys, json; from sophon_pdf_audit.ooxml_trace import trace_ooxml_bytes; print(json.dumps(trace_ooxml_bytes(sys.stdin.buffer.read())))', advDocx);
  assert.deepEqual(dTracePy, dTraceNode, 'DOCX P0-1/P0-2/P1-5 trace matches 1:1 Node vs Python');
  const dVerifyPy = runPy('import sys, json; from sophon_pdf_audit.ooxml_verify import verify_ooxml_bytes; print(json.dumps(verify_ooxml_bytes(sys.stdin.buffer.read())))', advDocx);
  assert.deepEqual(dVerifyPy, dVerifyNode, 'DOCX P0-1/P0-2/P1-5 verify matches 1:1 Node vs Python');

  // >64-char missing bookmark target lookup
  const longBmNode = traceOoxmlBuffer(advDocx, { target: `bookmark:${longBm}` });
  assert.equal(longBmNode.summary.incoming_refs_count, 1);
  // Accurate usage_count (60 > 50 cap) + nested max_tokens=100 trim preserves defined_term object
  const termFull = traceOoxmlBuffer(advDocx, { target: 'Project Alpha' });
  assert.equal(termFull.summary.usage_count, 60, 'P1-2: true usage_count not capped at 50');
  const termTight = traceOoxmlBuffer(advDocx, { target: 'Project Alpha', max_tokens: 100 });
  assert.ok(termTight.lineage.defined_term, 'P1-5: nested defined_term preserved instead of wiped');
  assert.ok(termTight.budget.returned_est_tokens <= 100);
  const termTightPy = runPy('import sys, json; from sophon_pdf_audit.ooxml_trace import trace_ooxml_bytes; print(json.dumps(trace_ooxml_bytes(sys.stdin.buffer.read(), target="Project Alpha", max_tokens=100)))', advDocx);
  assert.deepEqual(termTightPy, termTight, 'Nested budget trim matches 1:1 Node vs Python');

  // P0-2 (veryHidden canonical name leak), P0-3 (redactExternalWorkbookHint), P1-3 (HTML5 entity & negative row), P1-4 (DN max_depth & upstream cycle)
  const advXlsx = buildZip([
    { name: '[Content_Types].xml', data: '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>' },
    { name: '_rels/.rels', data: '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>' },
    {
      name: 'xl/workbook.xml',
      data:
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
        '<sheets>' +
        '<sheet name="R&amp;D&copy;1" sheetId="1" r:id="rId1"/>' +
        '<sheet name="SecretMergerTarget_ProjectOmega" sheetId="2" state="veryHidden" r:id="rId2"/>' +
        '</sheets>' +
        '<definedNames><definedName name="Rate">\'R&amp;D&copy;1\'!$A$1</definedName></definedNames>' +
        '</workbook>',
    },
    {
      name: 'xl/_rels/workbook.xml.rels',
      data:
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>' +
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>' +
        '</Relationships>',
    },
    {
      name: 'xl/worksheets/sheet1.xml',
      data:
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>' +
        '<row r="-5"><c><v>10</v></c></row>' +
        '<row><c r="A2" t="e"><f>secretmergertarget_projectomega!B9</f><v>#REF!</v></c><c r="C1"><f>A1*Rate</f><v>100</v></c><c r="C2"><f>C1+1</f><v>101</v></c><c r="D1"><f>D2+1</f><v>1</v></c><c r="D2"><f>D1+1</f><v>2</v></c><c r="D3"><f>D1*2</f><v>2</v></c></row>' +
        '</sheetData></worksheet>',
    },
    { name: 'xl/worksheets/sheet2.xml', data: '<worksheet><sheetData><row r="9"><c r="B9"><v>999</v></c></row></sheetData></worksheet>' },
    { name: 'xl/externalLinks/externalLink1.xml', data: '<externalLink><externalBook/></externalLink>' },
    { name: 'xl/externalLinks/_rels/externalLink1.xml.rels', data: '<Relationships><Relationship Id="r1" Target="ftp://admin:SuperSecretPass@10.0.0.5/" TargetMode="External"/></Relationships>' },
    { name: 'xl/externalLinks/externalLink2.xml', data: '<externalLink><externalBook/></externalLink>' },
    { name: 'xl/externalLinks/_rels/externalLink2.xml.rels', data: '<Relationships><Relationship Id="r1" Target="file:///C:%2FUsers%2Falice%2FSecret.xlsx?sas_token=SUPER_SECRET_123#frag" TargetMode="External"/></Relationships>' },
    { name: 'xl/externalLinks/externalLink3.xml', data: '<externalLink><externalBook/></externalLink>' },
    { name: 'xl/externalLinks/_rels/externalLink3.xml.rels', data: '<Relationships><Relationship Id="r1" Target="https://evil.com\\secret_dir\\file.xlsx" TargetMode="External"/></Relationships>' },
    { name: 'xl/externalLinks/externalLink4.xml', data: '<externalLink><externalBook/></externalLink>' },
    { name: 'xl/externalLinks/_rels/externalLink4.xml.rels', data: '<Relationships><Relationship Id="r1" Target="https://[2001:db8::1]/dir/v6.xlsx" TargetMode="External"/></Relationships>' },
  ]);

  const xvNode = verifyOoxmlBuffer(advXlsx);
  assert.ok(!JSON.stringify(xvNode).includes('SecretMergerTarget_ProjectOmega'), 'P0-2: veryHidden canonical sheet name must not leak');
  assert.ok(!JSON.stringify(xvNode).includes('SuperSecretPass'), 'P0-3: ftp credentials must not leak');
  assert.ok(!JSON.stringify(xvNode).includes('SUPER_SECRET_123'), 'P0-3: query SAS token must not leak');
  assert.ok(!JSON.stringify(xvNode).includes('Users/alice'), 'P0-3: percent-encoded user dir must not leak');
  assert.ok(!JSON.stringify(xvNode).includes('secret_dir'), 'P0-3: backslash URL path must not leak');
  const xvPy = runPy('import sys, json; from sophon_pdf_audit.ooxml_verify import verify_ooxml_bytes; print(json.dumps(verify_ooxml_bytes(sys.stdin.buffer.read())))', advXlsx);
  assert.deepEqual(xvPy, xvNode, 'XLSX P0-2/P0-3/P1-3 verify matches 1:1 Node vs Python');

  // P1-4: Defined name max_depth=1 returns only hop-1 C1 (NOT hop-2 C2)
  const dnDepth1 = traceOoxmlBuffer(advXlsx, { target: 'Rate', direction: 'dependents', max_depth: 1 });
  assert.deepEqual(dnDepth1.lineage.downstream_dependents.map((x) => [x.node, x.depth]), [['R&D&copy;1!C1', 1]]);
  // P1-4: Tracing D3 -> D1 <-> D2 detects cycle_involved=true
  const cycUp = traceOoxmlBuffer(advXlsx, { target: "'R&D&copy;1'!D3", direction: 'precedents', max_depth: 4 });
  assert.equal(cycUp.summary.cycle_involved, true, 'P1-4: upstream cycle D1 <-> D2 must set cycle_involved=true');
  const cycUpPy = runPy('import sys, json; from sophon_pdf_audit.ooxml_trace import trace_ooxml_bytes; print(json.dumps(trace_ooxml_bytes(sys.stdin.buffer.read(), target="\'R&D&copy;1\'!D3", direction="precedents", max_depth=4)))', advXlsx);
  assert.deepEqual(cycUpPy, cycUp, 'XLSX P1-4 cycle & HTML5 entity trace matches 1:1 Node vs Python');

  // P1-1: O(N) ReDoS immunity on PLACEHOLDER_RE and DOCX_PAREN_DEF_RE (<50ms)
  const redosDocx = buildZip([
    { name: '[Content_Types].xml', data: '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>' },
    { name: '_rels/.rels', data: '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>' },
    {
      name: 'word/document.xml',
      data: `<w:document><w:body><w:p><w:r><w:t>[PLACEHOLDER${'\u00a0'.repeat(4000)}! [PLACEHOLDER:${'\u00a0'.repeat(4000)}! (collectively${'\u00a0'.repeat(4000)}!</w:t></w:r></w:p></w:body></w:document>`,
    },
  ]);
  const t0 = performance.now();
  verifyOoxmlBuffer(redosDocx);
  assert.ok(performance.now() - t0 < 150, 'P1-1: Node PLACEHOLDER_RE / DOCX_PAREN_DEF_RE must be O(N)');
  const pyMs = runPy(
    'import sys, json, time; from sophon_pdf_audit.ooxml_verify import verify_ooxml_bytes; b=sys.stdin.buffer.read(); t=time.perf_counter(); verify_ooxml_bytes(b); print(json.dumps({"ms": (time.perf_counter()-t)*1000}))',
    redosDocx
  ).ms;
  assert.ok(pyMs < 250, `P1-1: Python PLACEHOLDER_RE / DOCX_PAREN_DEF_RE too slow: ${pyMs}ms`);

  // P0-4 & P2-1: Non-primitive numeric args, invalid direction enum, Python superscript --max-depth
  assert.equal(handleToolCall('search_voice_agent_benchmarks', { limit: { toString: 1 } }).isError, true);
  assert.equal(handleToolCall('trace_ooxml_lineage', { ooxml_base64: advXlsx.toString('base64'), direction: 'bogus' }).isError, true);
  assert.equal(handleToolCall('trace_ooxml_lineage', { ooxml_base64: advXlsx.toString('base64'), max_depth: { toString: 1 } }).isError, true);
  const wRes = await worker.fetch(
    new Request('https://mcp.example.com/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'tools/call', params: { name: 'search_voice_agent_benchmarks', arguments: { limit: { toString: 1 } } } }),
    })
  ).then((r) => r.json());
  assert.equal(wRes.result.isError, true);
  const pySup = spawnSync('python3', ['-m', 'sophon_pdf_audit.ooxml_trace', '--max-depth', '²', 'x.xlsx'], {
    env: { ...process.env, PYTHONPATH: 'python' },
    encoding: 'utf8',
  });
  assert.equal(pySup.status, 2, 'P0-4: Python CLI must reject superscript --max-depth ² with exit 2');

  // Round-2 regressions: RFC 8089 network file:// authority stripping, lone surrogate --target & verifyOoxmlBuffer(buf, null)
  const netFileXlsx = buildZip([
    { name: '[Content_Types].xml', data: '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>' },
    { name: '_rels/.rels', data: '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>' },
    { name: 'xl/workbook.xml', data: '<workbook><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>' },
    { name: 'xl/_rels/workbook.xml.rels', data: '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>' },
    { name: 'xl/worksheets/sheet1.xml', data: '<worksheet><sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></worksheet>' },
    { name: 'xl/externalLinks/externalLink1.xml', data: '<externalLink><externalBook/></externalLink>' },
    { name: 'xl/externalLinks/_rels/externalLink1.xml.rels', data: '<Relationships><Relationship Id="r1" Target="file://admin:SuperSecretPass@10.20.30.40/" TargetMode="External"/></Relationships>' },
    { name: 'xl/externalLinks/externalLink2.xml', data: '<externalLink><externalBook/></externalLink>' },
    { name: 'xl/externalLinks/_rels/externalLink2.xml.rels', data: '<Relationships><Relationship Id="r1" Target="file://corp-internal-host/share/Model.xlsx" TargetMode="External"/></Relationships>' },
    { name: 'xl/externalLinks/externalLink3.xml', data: '<externalLink><externalBook/></externalLink>' },
    { name: 'xl/externalLinks/_rels/externalLink3.xml.rels', data: '<Relationships><Relationship Id="r1" Target="file:///C:/" TargetMode="External"/></Relationships>' },
    { name: 'xl/externalLinks/externalLink4.xml', data: '<externalLink><externalBook/></externalLink>' },
    { name: 'xl/externalLinks/_rels/externalLink4.xml.rels', data: '<Relationships><Relationship Id="r1" Target="file:////admin:SuperSecretPass@10.20.30.40/" TargetMode="External"/></Relationships>' },
    { name: 'xl/externalLinks/externalLink5.xml', data: '<externalLink><externalBook/></externalLink>' },
    { name: 'xl/externalLinks/_rels/externalLink5.xml.rels', data: '<Relationships><Relationship Id="r1" Target="file:%2F%2Fadmin:SuperSecretPass@10.20.30.40/" TargetMode="External"/></Relationships>' },
    { name: 'xl/externalLinks/externalLink6.xml', data: '<externalLink><externalBook/></externalLink>' },
    { name: 'xl/externalLinks/_rels/externalLink6.xml.rels', data: '<Relationships><Relationship Id="r1" Target="C:\\\\Users\\\\alice\\\\Book.xlsx" TargetMode="External"/></Relationships>' },
    { name: 'xl/externalLinks/externalLink7.xml', data: '<externalLink><externalBook/></externalLink>' },
    { name: 'xl/externalLinks/_rels/externalLink7.xml.rels', data: '<Relationships><Relationship Id="r1" Target="C:\\\\" TargetMode="External"/></Relationships>' },
  ]);
  const nfNode = verifyOoxmlBuffer(netFileXlsx, null);
  const nfJson = JSON.stringify(nfNode);
  assert.ok(!nfJson.includes('SuperSecretPass') && !nfJson.includes('10.20.30.40') && !nfJson.includes('corp-internal-host'));
  assert.ok(!nfJson.includes('c://') && !nfJson.includes('"C:"'));
  assert.ok(nfJson.includes('UNC://.../Model.xlsx'));
  assert.ok(nfJson.includes('Book.xlsx'));
  assert.ok(nfJson.includes('UNC://[redacted]'));
  const nfPy = runPy('import sys, json; from sophon_pdf_audit.ooxml_verify import verify_ooxml_bytes; print(json.dumps(verify_ooxml_bytes(sys.stdin.buffer.read())))', netFileXlsx);
  assert.deepEqual(nfPy, nfNode, 'RFC 8089 network file:// redaction matches 1:1 Node vs Python');

  const surrNode = traceOoxmlBuffer(netFileXlsx, { target: 'bad_\ud800_tgt' });
  assert.equal(surrNode.target, 'bad_\ufffd_tgt');
  assert.equal(JSON.stringify(surrNode).isWellFormed(), true);
  const surrPy = runPy('import sys, json; from sophon_pdf_audit.ooxml_trace import trace_ooxml_bytes; print(json.dumps(trace_ooxml_bytes(sys.stdin.buffer.read(), target="bad_\\udcff_tgt"), ensure_ascii=False))', netFileXlsx);
  assert.deepEqual(surrPy, surrNode, 'Lone surrogate target well-formedness matches 1:1 Node vs Python');
});
