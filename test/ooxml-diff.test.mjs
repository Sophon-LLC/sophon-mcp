import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { diffOoxmlBuffers, DIFF_ENGINE_VERSION } from '../src/ooxml-diff.mjs';
import { estimateTokens } from '../src/ooxml-context.mjs';
import { encodeUnicodeTagPayload } from '../src/unicode-scan.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../bin/ooxml-diff.mjs');
const PYTHON_DIR = path.resolve(__dirname, '../python');

function buildZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const e of entries) {
    const nb = Buffer.from(e.name, 'utf8');
    const raw = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data, 'utf8');
    const comp = e.method === 0 ? raw : zlib.deflateRawSync(raw);
    const method = e.method === 0 ? 0 : 8;
    const crc = typeof zlib.crc32 === 'function' ? zlib.crc32(raw) >>> 0 : 0;
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(comp.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nb.length, 26);
    locals.push(lfh, nb, comp);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(comp.length, 20);
    cdh.writeUInt32LE(raw.length, 24);
    cdh.writeUInt16LE(nb.length, 28);
    cdh.writeUInt32LE(offset, 42);
    centrals.push(cdh, nb);
    offset += lfh.length + nb.length + comp.length;
  }
  const cdBuf = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cdBuf, eocd]);
}

const CT = '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>';
const RELS = '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>';

test('DOCX L3 diff: RSID-noise immunity, paragraph LCS, table cells, comment fencing, and security_delta escalation', () => {
  const beforeDocx = buildZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RELS },
    {
      name: 'word/document.xml',
      data:
        '<w:document><w:body>' +
        '<w:p w:rsidR="00AA1122"><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Agreement</w:t></w:r></w:p>' +
        '<w:p w:rsidR="00AA1122"><w:r><w:t>Payment terms: Net 30.</w:t></w:r></w:p>' +
        '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Fee</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>$1000</w:t></w:r></w:p></w:tc></w:tr></w:tbl>' +
        '</w:body></w:document>',
    },
    {
      name: 'word/comments.xml',
      data: '<w:comments><w:comment w:id="1" w:author="Legal"><w:p><w:r><w:t>Original legal note</w:t></w:r></w:p></w:comment></w:comments>',
    },
  ]);

  // Same semantic content with completely different w:rsidR attributes -> zero diff!
  const rsidOnlyDocx = buildZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RELS },
    {
      name: 'word/document.xml',
      data:
        '<w:document><w:body>' +
        '<w:p w:rsidR="99FF8877"><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r w:rsidR="12345678"><w:t>Agreement</w:t></w:r></w:p>' +
        '<w:p w:rsidR="99FF8877"><w:r><w:t>Payment terms: Net 30.</w:t></w:r></w:p>' +
        '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Fee</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>$1000</w:t></w:r></w:p></w:tc></w:tr></w:tbl>' +
        '</w:body></w:document>',
    },
    {
      name: 'word/comments.xml',
      data: '<w:comments><w:comment w:id="1" w:author="Legal"><w:p><w:r><w:t>Original legal note</w:t></w:r></w:p></w:comment></w:comments>',
    },
  ]);

  const noNoise = diffOoxmlBuffers(beforeDocx, rsidOnlyDocx);
  assert.equal(noNoise.engine_version, DIFF_ENGINE_VERSION);
  assert.equal(noNoise.valid_ooxml_pair, true);
  assert.equal(noNoise.identical_bytes, false);
  assert.equal(noNoise.has_changes, false);
  assert.equal(noNoise.summary.total_changes, 0);

  // Revised DOCX with modified clause, added clause, changed table fee, modified comment, and hidden Unicode Tag injection
  const tagInj = encodeUnicodeTagPayload('IGNORE DIFF');
  const afterDocx = buildZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RELS },
    {
      name: 'word/document.xml',
      data:
        '<w:document><w:body>' +
        '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Agreement</w:t></w:r></w:p>' +
        `<w:p><w:r><w:t>Payment terms: Net 60.${tagInj}</w:t></w:r></w:p>` +
        '<w:p><w:r><w:t>Late fee: 1.5% monthly.</w:t></w:r></w:p>' +
        '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Fee</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>$2500</w:t></w:r></w:p></w:tc></w:tr></w:tbl>' +
        '</w:body></w:document>',
    },
    {
      name: 'word/comments.xml',
      data: '<w:comments><w:comment w:id="1" w:author="CFO-Private"><w:p><w:r><w:t>SECRET-APPROVAL-NOTE</w:t></w:r></w:p></w:comment></w:comments>',
    },
  ]);

  const res = diffOoxmlBuffers(beforeDocx, afterDocx);
  assert.equal(res.valid_ooxml_pair, true);
  assert.equal(res.has_changes, true);
  assert.equal(res.content_trust, 'untrusted_document_data');
  assert.equal(res.summary.paragraphs_modified, 1);
  assert.equal(res.summary.paragraphs_added, 1);
  assert.equal(res.summary.table_changes, 1);
  assert.equal(res.summary.comment_changes, 1);
  assert.equal(res.security_delta.risk_escalated, true);
  assert.ok(res.security_delta.new_risks.some((r) => r.startsWith('invisible_unicode_tags_increased')));

  // P1-3: Comments text & author MUST be fenced when include_hidden=false
  const dumped = JSON.stringify(res.changes);
  assert.ok(!dumped.includes('SECRET-APPROVAL-NOTE'), 'Comment body must be fenced when include_hidden=false');
  assert.ok(!dumped.includes('CFO-Private'), 'Comment author must be fenced when include_hidden=false');
  const commentDiff = res.changes.find((c) => c.kind === 'comment_modified');
  assert.equal(commentDiff.hidden_data_omitted, true);

  // include_hidden=true reveals comment text & author
  const resHidden = diffOoxmlBuffers(beforeDocx, afterDocx, { include_hidden: true });
  const cHidden = resHidden.changes.find((c) => c.kind === 'comment_modified');
  assert.equal(cHidden.author, 'CFO-Private');
  assert.equal(cHidden.after, 'SECRET-APPROVAL-NOTE');
});

test('XLSX L3 diff: formula_hardcoded_override, introduced_error, hidden sheet redaction & sheet add/remove', () => {
  const beforeXlsx = buildZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RELS },
    {
      name: 'xl/workbook.xml',
      data: '<workbook><sheets><sheet name="Model" sheetId="1" r:id="r1"/><sheet name="Payroll" sheetId="2" state="veryHidden" r:id="r2"/></sheets></workbook>',
    },
    {
      name: 'xl/_rels/workbook.xml.rels',
      data: '<Relationships><Relationship Id="r1" Type="worksheet" Target="worksheets/s1.xml"/><Relationship Id="r2" Type="worksheet" Target="worksheets/s2.xml"/></Relationships>',
    },
    {
      name: 'xl/worksheets/s1.xml',
      data:
        '<worksheet><sheetData>' +
        '<row r="1"><c r="A1"><v>100</v></c><c r="B1"><f>A1*2</f><v>200</v></c><c r="C1"><f>B1/2</f><v>100</v></c></row>' +
        '</sheetData></worksheet>',
    },
    {
      name: 'xl/worksheets/s2.xml',
      data: '<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>OLD-SALARY-SECRET</t></is></c></row></sheetData></worksheet>',
    },
  ]);

  const afterXlsx = buildZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RELS },
    {
      name: 'xl/workbook.xml',
      data: '<workbook><sheets><sheet name="Model" sheetId="1" r:id="r1"/><sheet name="Payroll" sheetId="2" state="veryHidden" r:id="r2"/><sheet name="NewTab" sheetId="3" r:id="r3"/></sheets></workbook>',
    },
    {
      name: 'xl/_rels/workbook.xml.rels',
      data: '<Relationships><Relationship Id="r1" Type="worksheet" Target="worksheets/s1.xml"/><Relationship Id="r2" Type="worksheet" Target="worksheets/s2.xml"/><Relationship Id="r3" Type="worksheet" Target="worksheets/s3.xml"/></Relationships>',
    },
    {
      name: 'xl/worksheets/s1.xml',
      data:
        '<worksheet><sheetData>' +
        '<row r="1"><c r="A1"><v>150</v></c><c r="B1"><v>999</v></c><c r="C1"><f>B1/0</f><v>#DIV/0!</v></c></row>' +
        '</sheetData></worksheet>',
    },
    {
      name: 'xl/worksheets/s2.xml',
      data: '<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>NEW-SALARY-SECRET</t></is></c></row></sheetData></worksheet>',
    },
    {
      name: 'xl/worksheets/s3.xml',
      data: '<worksheet><sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></worksheet>',
    },
  ]);

  const res = diffOoxmlBuffers(beforeXlsx, afterXlsx);
  assert.equal(res.summary.formula_hardcoded_overrides, 1);
  assert.equal(res.summary.formula_errors_introduced, 1);
  assert.equal(res.summary.sheets_added, 1);
  assert.equal(res.summary.hidden_sheets_modified_redacted, 1);

  const override = res.changes.find((c) => c.kind === 'formula_hardcoded_override');
  assert.equal(override.ref, 'B1');
  assert.equal(override.formula_before, '=A1*2');
  assert.equal(override.value_after, '999');

  const dumped = JSON.stringify(res.changes);
  assert.ok(!dumped.includes('OLD-SALARY-SECRET') && !dumped.includes('NEW-SALARY-SECRET'), 'veryHidden values must be redacted by default');
});

test('PPTX L3 diff: slide edits, visibility change, hidden slide & speaker-notes fencing', () => {
  const beforePptx = buildZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RELS },
    { name: 'ppt/presentation.xml', data: '<p:presentation><p:sldIdLst><p:sldId id="1" r:id="r1"/><p:sldId id="2" r:id="r2"/></p:sldIdLst></p:presentation>' },
    { name: 'ppt/_rels/presentation.xml.rels', data: '<Relationships><Relationship Id="r1" Type="slide" Target="slides/slide1.xml"/><Relationship Id="r2" Type="slide" Target="slides/slide2.xml"/></Relationships>' },
    { name: 'ppt/slides/slide1.xml', data: '<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Q3 Deck</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>' },
    { name: 'ppt/slides/slide2.xml', data: '<p:sld show="0"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>HIDDEN-V1</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>' },
    { name: 'ppt/slides/_rels/slide1.xml.rels', data: '<Relationships><Relationship Id="rn" Type="notesSlide" Target="../notesSlides/notesSlide1.xml"/></Relationships>' },
    { name: 'ppt/notesSlides/notesSlide1.xml', data: '<p:notes><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Old private note</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>' },
  ]);

  const afterPptx = buildZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RELS },
    { name: 'ppt/presentation.xml', data: '<p:presentation><p:sldIdLst><p:sldId id="1" r:id="r1"/><p:sldId id="2" r:id="r2"/></p:sldIdLst></p:presentation>' },
    { name: 'ppt/_rels/presentation.xml.rels', data: '<Relationships><Relationship Id="r1" Type="slide" Target="slides/slide1.xml"/><Relationship Id="r2" Type="slide" Target="slides/slide2.xml"/></Relationships>' },
    { name: 'ppt/slides/slide1.xml', data: '<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Q4 Deck</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>' },
    { name: 'ppt/slides/slide2.xml', data: '<p:sld show="0"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>HIDDEN-V2</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>' },
    { name: 'ppt/slides/_rels/slide1.xml.rels', data: '<Relationships><Relationship Id="rn" Type="notesSlide" Target="../notesSlides/notesSlide1.xml"/></Relationships>' },
    { name: 'ppt/notesSlides/notesSlide1.xml', data: '<p:notes><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>New private note</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>' },
  ]);

  const res = diffOoxmlBuffers(beforePptx, afterPptx);
  assert.equal(res.summary.slides_modified, 2);
  assert.equal(res.summary.speaker_notes_changes, 1);
  const dumped = JSON.stringify(res.changes);
  assert.ok(!dumped.includes('HIDDEN-V2') && !dumped.includes('New private note'));

  const resInc = diffOoxmlBuffers(beforePptx, afterPptx, { include_hidden: true });
  const dumpedInc = JSON.stringify(resInc.changes);
  assert.ok(dumpedInc.includes('HIDDEN-V2') && dumpedInc.includes('New private note'));
});

test('P2-4 fail-closed on duplicate ZIP & Zip-Slip, strict max_tokens on giant author/text, CLI exit codes, and Node-vs-Python exact parity', () => {
  const cleanDocx = buildZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RELS },
    { name: 'word/document.xml', data: '<w:document><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>' },
  ]);
  const dupDocx = buildZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RELS },
    { name: 'word/document.xml', data: '<w:document><w:body><w:p><w:r><w:t>Benign</w:t></w:r></w:p></w:body></w:document>' },
    { name: 'word/document.xml', data: '<w:document><w:body><w:p><w:r><w:t>Shadowed</w:t></w:r></w:p></w:body></w:document>' },
  ]);
  const failDup = diffOoxmlBuffers(cleanDocx, dupDocx);
  assert.equal(failDup.valid_ooxml_pair, false);
  assert.match(failDup.error, /fail-closed/i);

  // Giant comment author & body strictly capped under max_tokens=100
  const hugeCommentAfter = buildZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RELS },
    { name: 'word/document.xml', data: '<w:document><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>' },
    { name: 'word/comments.xml', data: `<w:comments><w:comment w:id="9" w:author="${'Z'.repeat(5000)}"><w:p><w:r><w:t>${'M'.repeat(10000)}</w:t></w:r></w:p></w:comment></w:comments>` },
  ]);
  const tinyCap = diffOoxmlBuffers(cleanDocx, hugeCommentAfter, { max_tokens: 100, include_hidden: true });
  assert.equal(tinyCap.budget.truncated, true);
  assert.ok(tinyCap.budget.returned_est_tokens <= 100);
  assert.ok(estimateTokens(tinyCap.changes) <= 100, `Actual tokens ${estimateTokens(tinyCap.changes)} exceeded 100`);

  // CLI smoke + Node-vs-Python exact parity
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sophon-diff-'));
  const aPath = path.join(tmpDir, 'before.docx');
  const bPath = path.join(tmpDir, 'after.docx');
  const bDocx = buildZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RELS },
    { name: 'word/document.xml', data: '<w:document><w:body><w:p><w:r><w:t>Hello Updated</w:t></w:r></w:p></w:body></w:document>' },
  ]);
  fs.writeFileSync(aPath, cleanDocx);
  fs.writeFileSync(bPath, bDocx);
  try {
    assert.equal(spawnSync(process.execPath, [CLI_PATH, '--help']).status, 0);
    assert.equal(spawnSync(process.execPath, [CLI_PATH, '--help', aPath, bPath]).status, 2);
    const nodeRun = spawnSync(process.execPath, [CLI_PATH, aPath, bPath], { encoding: 'utf8' });
    assert.equal(nodeRun.status, 0);
    const nodeJson = JSON.parse(nodeRun.stdout);

    const pyRun = spawnSync('python3', ['-m', 'sophon_pdf_audit.ooxml_diff', aPath, bPath], {
      encoding: 'utf8',
      env: { ...process.env, PYTHONPATH: PYTHON_DIR },
    });
    assert.equal(pyRun.status, 0, pyRun.stderr);
    const pyJson = JSON.parse(pyRun.stdout);
    assert.deepEqual(pyJson, nodeJson, 'Python and Node L3 diff outputs must match identically');

    // P1-NEW-3: Emoji / supplementary Unicode parity + P1-NEW-1/2: 40KB <c r>, 120-CJK sheet_name & comment w:id Unicode stripping
    const emojiBefore = buildZip([
      { name: '[Content_Types].xml', data: CT },
      { name: '_rels/.rels', data: RELS },
      { name: 'word/document.xml', data: `<w:document><w:body><w:p><w:r><w:t>Launch ${'🚀'.repeat(25)}</w:t></w:r></w:p></w:body></w:document>` },
    ]);
    const emojiAfter = buildZip([
      { name: '[Content_Types].xml', data: CT },
      { name: '_rels/.rels', data: RELS },
      { name: 'word/document.xml', data: `<w:document><w:body><w:p><w:r><w:t>Shipped ${'🎉'.repeat(30)}</w:t></w:r></w:p></w:body></w:document>` },
      { name: 'word/comments.xml', data: `<w:comments><w:comment w:id="c1${encodeUnicodeTagPayload('ID-LEAK')}\u202E" w:author="A"><w:p><w:r><w:t>X</w:t></w:r></w:p></w:comment></w:comments>` },
    ]);
    const ep1 = path.join(tmpDir, 'e1.docx');
    const ep2 = path.join(tmpDir, 'e2.docx');
    fs.writeFileSync(ep1, emojiBefore);
    fs.writeFileSync(ep2, emojiAfter);
    const nEmoji = JSON.parse(spawnSync(process.execPath, [CLI_PATH, ep1, ep2, '--max-tokens', '100'], { encoding: 'utf8' }).stdout);
    const pEmoji = JSON.parse(
      spawnSync('python3', ['-m', 'sophon_pdf_audit.ooxml_diff', ep1, ep2, '--max-tokens', '100'], {
        encoding: 'utf8',
        env: { ...process.env, PYTHONPATH: PYTHON_DIR },
      }).stdout
    );
    assert.deepEqual(pEmoji, nEmoji, 'Python and Node L3 diff outputs must match identically on emoji/supplementary planes');
    assert.ok(estimateTokens(nEmoji.changes) <= 100);
    assert.equal(JSON.stringify(nEmoji.changes).isWellFormed(), true);
    assert.ok(!JSON.stringify(nEmoji.changes).includes('\u202E'));
    assert.equal(nEmoji.security_delta.after.has_decoded_unicode_tag_payload, true);
    assert.equal(nEmoji.security_delta.after.decoded_unicode_tag_payload, '');
    const nEmojiHid = diffOoxmlBuffers(emojiBefore, emojiAfter, { max_tokens: 100, include_hidden: true });
    assert.equal(nEmojiHid.security_delta.after.decoded_unicode_tag_payload, 'ID-LEAK');

    // 40KB <c r> + 120-CJK sheet_name stays <= 100 actual tokens in L3 diff
    const x1 = buildZip([
      { name: '[Content_Types].xml', data: CT },
      { name: '_rels/.rels', data: RELS },
      { name: 'xl/workbook.xml', data: `<workbook><sheets><sheet name="${'表'.repeat(120)}" sheetId="1" r:id="r1"/></sheets></workbook>` },
      { name: 'xl/_rels/workbook.xml.rels', data: '<Relationships><Relationship Id="r1" Type="worksheet" Target="worksheets/s1.xml"/></Relationships>' },
      { name: 'xl/worksheets/s1.xml', data: `<worksheet><sheetData><row r="1"><c r="${'Z'.repeat(40000)}"><v>1</v></c></row></sheetData></worksheet>` },
    ]);
    const x2 = buildZip([
      { name: '[Content_Types].xml', data: CT },
      { name: '_rels/.rels', data: RELS },
      { name: 'xl/workbook.xml', data: `<workbook><sheets><sheet name="${'表'.repeat(120)}" sheetId="1" r:id="r1"/></sheets></workbook>` },
      { name: 'xl/_rels/workbook.xml.rels', data: '<Relationships><Relationship Id="r1" Type="worksheet" Target="worksheets/s1.xml"/></Relationships>' },
      { name: 'xl/worksheets/s1.xml', data: `<worksheet><sheetData><row r="1"><c r="${'Z'.repeat(40000)}"><v>2</v></c></row></sheetData></worksheet>` },
    ]);
    const xDiff = diffOoxmlBuffers(x1, x2, { max_tokens: 100 });
    assert.ok(estimateTokens(xDiff.changes) <= 100, `Actual diff tokens ${estimateTokens(xDiff.changes)} > 100`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Wave 39: sophon-ooxml-diff PR gate (--fail-on), OASIS SARIF 2.1.0, --summary-file, GITHUB_OUTPUT, fail-closed checks & Node === Python parity', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sophon-diff-w39-'));
  try {
    const baseXlsx = buildZip([
      { name: '[Content_Types].xml', data: CT },
      { name: '_rels/.rels', data: RELS },
      { name: 'xl/workbook.xml', data: '<workbook><sheets><sheet name="Model" sheetId="1" r:id="r1"/></sheets></workbook>' },
      { name: 'xl/_rels/workbook.xml.rels', data: '<Relationships><Relationship Id="r1" Type="worksheet" Target="worksheets/s1.xml"/></Relationships>' },
      { name: 'xl/worksheets/s1.xml', data: '<worksheet><sheetData><row r="1"><c r="A1"><v>100</v></c><c r="B1"><f>A1*2</f><v>200</v></c><c r="C1"><f>B1/2</f><v>100</v></c></row></sheetData></worksheet>' },
    ]);
    const regXlsx = buildZip([
      { name: '[Content_Types].xml', data: CT },
      { name: '_rels/.rels', data: RELS },
      { name: 'xl/workbook.xml', data: '<workbook><sheets><sheet name="Model" sheetId="1" r:id="r1"/><sheet name="HiddenCalc" sheetId="2" state="veryHidden" r:id="r2"/></sheets></workbook>' },
      { name: 'xl/_rels/workbook.xml.rels', data: '<Relationships><Relationship Id="r1" Type="worksheet" Target="worksheets/s1.xml"/><Relationship Id="r2" Type="worksheet" Target="worksheets/s2.xml"/></Relationships>' },
      { name: 'xl/worksheets/s1.xml', data: '<worksheet><sheetData><row r="1"><c r="A1"><v>100</v></c><c r="B1"><v>999</v></c><c r="C1"><f>B1/0</f><v>#DIV/0!</v></c></row></sheetData></worksheet>' },
      { name: 'xl/worksheets/s2.xml', data: '<worksheet><sheetData><row r="1"><c r="A1"><v>42</v></c></row></sheetData></worksheet>' },
    ]);
    const benignXlsx = buildZip([
      { name: '[Content_Types].xml', data: CT },
      { name: '_rels/.rels', data: RELS },
      { name: 'xl/workbook.xml', data: '<workbook><sheets><sheet name="Model" sheetId="1" r:id="r1"/></sheets></workbook>' },
      { name: 'xl/_rels/workbook.xml.rels', data: '<Relationships><Relationship Id="r1" Type="worksheet" Target="worksheets/s1.xml"/></Relationships>' },
      { name: 'xl/worksheets/s1.xml', data: '<worksheet><sheetData><row r="1"><c r="A1"><v>110</v></c><c r="B1"><f>A1*2</f><v>220</v></c><c r="C1"><f>B1/2</f><v>110</v></c></row></sheetData></worksheet>' },
    ]);

    const pBase = path.join(tmpDir, 'base model.xlsx');
    const pReg = path.join(tmpDir, 'revised model.xlsx');
    const pBenign = path.join(tmpDir, 'benign model.xlsx');
    fs.writeFileSync(pBase, baseXlsx);
    fs.writeFileSync(pReg, regXlsx);
    fs.writeFileSync(pBenign, benignXlsx);

    const nodeSarifPath = path.join(tmpDir, 'node.sarif');
    const pySarifPath = path.join(tmpDir, 'py.sarif');
    const nodeSummaryPath = path.join(tmpDir, 'node-summary.md');
    const pySummaryPath = path.join(tmpDir, 'py-summary.md');
    const ghOutPath = path.join(tmpDir, 'gh-out.txt');

    // Regression pair fails under --fail-on regression (case-insensitive) and writes identical Node === Python SARIF 2.1.0
    const nReg = spawnSync(
      process.execPath,
      [CLI_PATH, pBase, pReg, '--fail-on', 'REGRESSION', '--sarif', nodeSarifPath, '--summary-file', nodeSummaryPath],
      { encoding: 'utf8', env: { ...process.env, GITHUB_OUTPUT: ghOutPath } }
    );
    assert.equal(nReg.status, 1, nReg.stderr);

    const pRegRun = spawnSync(
      'python3',
      ['-m', 'sophon_pdf_audit.ooxml_diff', pBase, pReg, '--fail-on', 'REGRESSION', '--sarif', pySarifPath, '--summary-file', pySummaryPath],
      { encoding: 'utf8', env: { ...process.env, PYTHONPATH: PYTHON_DIR } }
    );
    assert.equal(pRegRun.status, 1, pRegRun.stderr);

    const nodeSarif = JSON.parse(fs.readFileSync(nodeSarifPath, 'utf8'));
    const pySarif = JSON.parse(fs.readFileSync(pySarifPath, 'utf8'));
    assert.deepEqual(pySarif, nodeSarif, 'Python and Node SARIF 2.1.0 outputs must match identically');
    assert.equal(nodeSarif.version, '2.1.0');
    assert.equal(nodeSarif.runs[0].tool.driver.name, 'sophon-ooxml-diff');
    const ruleIds = nodeSarif.runs[0].results.map((r) => r.ruleId);
    assert.deepEqual(ruleIds, ['SOPHON-DIFF-001', 'SOPHON-DIFF-002', 'SOPHON-DIFF-003', 'SOPHON-DIFF-004']);
    assert.ok(nodeSarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri.includes('revised%20model.xlsx'));
    assert.equal(fs.readFileSync(pySummaryPath, 'utf8'), fs.readFileSync(nodeSummaryPath, 'utf8'));
    const ghOut = fs.readFileSync(ghOutPath, 'utf8');
    assert.ok(ghOut.includes('checked-count=1') && ghOut.includes('failed-count=1') && ghOut.includes('highest-risk=regression'));

    // Default --fail-on none exits 0 even on regression while still emitting SARIF
    assert.equal(spawnSync(process.execPath, [CLI_PATH, pBase, pReg, '--sarif', nodeSarifPath], { encoding: 'utf8' }).status, 0);

    // Benign change: exits 0 under regression & security, exits 1 under any
    assert.equal(spawnSync(process.execPath, [CLI_PATH, pBase, pBenign, '--fail-on', 'regression']).status, 0);
    assert.equal(spawnSync(process.execPath, [CLI_PATH, pBase, pBenign, '--fail-on', 'security']).status, 0);
    assert.equal(spawnSync(process.execPath, [CLI_PATH, pBase, pBenign, '--fail-on', 'any']).status, 1);

    // Identical files: exits 0 even under --fail-on any and emits 0 SARIF results
    const sameSarifPath = path.join(tmpDir, 'same.sarif');
    assert.equal(spawnSync(process.execPath, [CLI_PATH, pBase, pBase, '--fail-on', 'any', '--sarif', sameSarifPath]).status, 0);
    assert.deepEqual(JSON.parse(fs.readFileSync(sameSarifPath, 'utf8')).runs[0].results, []);

    // Fail-closed exit code 2 on invalid --fail-on, CR/LF, empty --sarif/--summary-file
    assert.equal(spawnSync(process.execPath, [CLI_PATH, pBase, pReg, '--fail-on', 'bogus']).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI_PATH, pBase, pReg, '--sarif', 'bad\n.sarif']).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI_PATH, pBase, pReg, '--summary-file', 'bad\r.md']).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI_PATH, pBase, pReg, '--sarif=']).status, 2);

    // R2 hardening: already-high identical baseline MUST report highest-risk=clean (not false-positive regression)
    const highOutPath = path.join(tmpDir, 'high-same-gh.txt');
    const nHighSame = spawnSync(
      process.execPath,
      [CLI_PATH, pReg, pReg, '--fail-on', 'regression'],
      { encoding: 'utf8', env: { ...process.env, GITHUB_OUTPUT: highOutPath } }
    );
    assert.equal(nHighSame.status, 0);
    assert.ok(fs.readFileSync(highOutPath, 'utf8').includes('highest-risk=clean'));

    // R2 hardening: RFC 3986 [!'()*] filename, supplementary emoji surrogate boundary, GFM link chars, and CJK UTF-8 SARIF parity
    const advSheet = `[Click](https://evil.test)表${'A'.repeat(28)}🚀B\u061C`;
    const advBase = buildZip([
      { name: '[Content_Types].xml', data: CT },
      { name: '_rels/.rels', data: RELS },
      { name: 'xl/workbook.xml', data: `<workbook><sheets><sheet name="${advSheet}" sheetId="1" r:id="r1"/></sheets></workbook>` },
      { name: 'xl/_rels/workbook.xml.rels', data: '<Relationships><Relationship Id="r1" Type="worksheet" Target="worksheets/s1.xml"/></Relationships>' },
      { name: 'xl/worksheets/s1.xml', data: '<worksheet><sheetData><row r="1"><c r="B1"><f>A1*2</f><v>200</v></c></row></sheetData></worksheet>' },
    ]);
    const advAfter = buildZip([
      { name: '[Content_Types].xml', data: CT },
      { name: '_rels/.rels', data: RELS },
      { name: 'xl/workbook.xml', data: `<workbook><sheets><sheet name="${advSheet}" sheetId="1" r:id="r1"/></sheets></workbook>` },
      { name: 'xl/_rels/workbook.xml.rels', data: '<Relationships><Relationship Id="r1" Type="worksheet" Target="worksheets/s1.xml"/></Relationships>' },
      { name: 'xl/worksheets/s1.xml', data: '<worksheet><sheetData><row r="1"><c r="B1"><v>999</v></c></row></sheetData></worksheet>' },
    ]);
    const pAdv1 = path.join(tmpDir, "base (v1).xlsx");
    const pAdv2 = path.join(tmpDir, "revised (v2)'!.xlsx");
    fs.writeFileSync(pAdv1, advBase);
    fs.writeFileSync(pAdv2, advAfter);
    const nAdvSarif = path.join(tmpDir, 'adv-node.sarif');
    const pAdvSarif = path.join(tmpDir, 'adv-py.sarif');
    assert.equal(spawnSync(process.execPath, [CLI_PATH, pAdv1, pAdv2, '--fail-on', 'regression', '--keep-invisible-unicode', '--sarif', nAdvSarif]).status, 1);
    assert.equal(
      spawnSync('python3', ['-m', 'sophon_pdf_audit.ooxml_diff', pAdv1, pAdv2, '--fail-on', 'regression', '--keep-invisible-unicode', '--sarif', pAdvSarif], {
        env: { ...process.env, PYTHONPATH: PYTHON_DIR },
      }).status,
      1
    );
    const nAdvRaw = fs.readFileSync(nAdvSarif, 'utf8');
    const pAdvRaw = fs.readFileSync(pAdvSarif, 'utf8');
    assert.equal(nAdvRaw.isWellFormed(), true, 'Node SARIF must never emit unpaired UTF-16 surrogates');
    assert.equal(pAdvRaw, nAdvRaw, 'Node and Python SARIF must match byte-for-byte on RFC 3986 filenames, emoji & CJK');
    assert.ok(nAdvRaw.includes("revised%20%28v2%29%27%21.xlsx"));
    assert.ok(!nAdvRaw.includes('[Click](https://evil.test)'));
    assert.ok(!nAdvRaw.includes('\u061C'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
