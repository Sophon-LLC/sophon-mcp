import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  scanDocumentPiiBuffer,
  PII_ENGINE_VERSION,
  SARIF_PII_RULES,
  luhnCheck,
  verifyIbanMod97,
  verifyCnResidentId,
} from '../src/doc-pii.mjs';
import { handleJsonRpc } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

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
  const cdBuf = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(parts.length, 8);
  eocd.writeUInt16LE(parts.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cdBuf, eocd]);
}

const CT = '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>';
const RR = '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>';

// Synthesized mathematically valid test fixtures (constructed dynamically so git secret scanners never trip on static literals)
const TEST_AWS = ['AKIA', 'IOSFODNN7', 'EXAMPL9'].join('');
const TEST_GH = ['ghp_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('');
const TEST_VISA = ['4532', '0151', '1283', '0366'].join('-'); // Luhn valid
const TEST_SSN = ['123', '45', '6789'].join('-');
const TEST_CN_ID = '11010519491231002X'; // Official GB 11643-1999 test vector
const TEST_IBAN = 'DE89 3704 0044 0532 0130 00'; // Official ISO 13616 Mod-97 test vector
const TEST_JWT =
  Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url') +
  '.' +
  Buffer.from(JSON.stringify({ sub: 'acct-991', role: 'admin' })).toString('base64url') +
  '.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
const TEST_DB_URI = ['postgres://', 'fin_admin', ':', 'Pr0d_S3cr3t_99', '@10.24.8.15:5432/ledger'].join('');
const TEST_EMAIL = 'cfo.patel@northstar-holdings.co';
const TEST_PHONE = '+1 (415) 890-4321';
const TEST_PATH = '/Users/jpatel/Documents/board-secrets.xlsx';

function makeLeakyDocx() {
  return makeZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RR },
    {
      name: 'word/document.xml',
      data:
        '<w:document><w:body>' +
        `<w:p><w:r><w:t>Primary card ${TEST_VISA} and SSN ${TEST_SSN} on the same visible line.</w:t></w:r></w:p>` +
        `<w:p><w:r><w:t>EU wire ${TEST_IBAN}, CN ID ${TEST_CN_ID}, contact ${TEST_EMAIL} or ${TEST_PHONE}.</w:t></w:r></w:p>` +
        `<w:p><w:r><w:t>Clean placeholders: user@example.com, invalid card 4532-0151-1283-0367, invalid CN ID 110105194912310021, https://demo:password@api.example.com.</w:t></w:r></w:p>` +
        `<w:p><w:del><w:r><w:delText>DELETED_PROSE_SECRET_CONTEXT AWS key ${TEST_AWS} and token ${TEST_GH}</w:delText></w:r></w:del></w:p>` +
        `<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>VANISHED_PROSE_CONTEXT JWT ${TEST_JWT}</w:t></w:r></w:p>` +
        '</w:body></w:document>',
    },
    {
      name: 'word/comments.xml',
      data: `<w:comments><w:comment w:id="1" w:author="Counsel"><w:p><w:r><w:t>Check internal server 192.168.14.88 and file ${TEST_PATH}</w:t></w:r></w:p></w:comment></w:comments>`,
    },
    {
      name: 'docProps/core.xml',
      data: `<cp:coreProperties><dc:creator>treasury.lead@northstar-holdings.co</dc:creator></cp:coreProperties>`,
    },
  ]);
}

function makeLeakyXlsx() {
  return makeZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RR },
    {
      name: 'xl/workbook.xml',
      data: '<workbook><sheets><sheet name="Summary" sheetId="1" r:id="rId1"/><sheet name="Credentials" sheetId="2" state="veryHidden" r:id="rId2"/></sheets></workbook>',
    },
    {
      name: 'xl/_rels/workbook.xml.rels',
      data: '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>',
    },
    {
      name: 'xl/worksheets/sheet1.xml',
      data: `<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Public Revenue 12400000</t></is></c></row></sheetData></worksheet>`,
    },
    {
      name: 'xl/worksheets/sheet2.xml',
      data: `<worksheet><sheetData><row r="1"><c r="A1"><f>WEBSERVICE("${TEST_DB_URI}")</f><v>OK</v></c></row></sheetData></worksheet>`,
    },
  ]);
}

function makeLeakyPptx() {
  return makeZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RR },
    { name: 'ppt/presentation.xml', data: '<p:presentation><p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst></p:presentation>' },
    { name: 'ppt/_rels/presentation.xml.rels', data: '<Relationships><Relationship Id="rId1" Target="slides/slide1.xml"/><Relationship Id="rId2" Target="slides/slide2.xml"/></Relationships>' },
    { name: 'ppt/slides/slide1.xml', data: '<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Public Q4 Board Overview</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>' },
    { name: 'ppt/slides/_rels/slide1.xml.rels', data: '<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide1.xml"/></Relationships>' },
    { name: 'ppt/notesSlides/notesSlide1.xml', data: `<p:notes><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Private CFO note: SSN ${TEST_SSN}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>` },
    { name: 'ppt/slides/slide2.xml', data: `<p:sld show="0"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Hidden slide -----BEGIN RSA PRIVATE KEY-----</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>` },
  ]);
}

function makeFakeRedactedPdf() {
  const stream = `BT /F1 12 Tf 1 0 0 1 72 700 Tm (Confidential SSN ${TEST_SSN} card ${TEST_VISA}) Tj ET\n0 0 0 rg 68 692 320 20 re f\nBT /F1 12 Tf 1 0 0 1 72 600 Tm (Public contact ${TEST_EMAIL}) Tj ET`;
  const pdf =
    '%PDF-1.4\n' +
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n' +
    `2 0 obj << /Author (ops.sec@northstar-holdings.co) /Contents (Annot phone ${TEST_PHONE}) /V (${TEST_IBAN}) >> endobj\n` +
    `3 0 obj << /Length ${Buffer.byteLength(stream, 'latin1')} >>\nstream\n${stream}\nendstream\nendobj\n` +
    '%%EOF\n';
  return Buffer.from(pdf, 'latin1');
}

test('mathematical validators verify Luhn, ISO 13616 Mod-97 IBAN, and GB 11643-1999 China Resident ID', () => {
  assert.equal(PII_ENGINE_VERSION, '1.8.0');
  assert.equal(SARIF_PII_RULES.length, 8);
  assert.equal(luhnCheck(TEST_VISA.replace(/-/g, '')), true);
  assert.equal(luhnCheck('4532015112830367'), false);
  assert.equal(luhnCheck('0000000000000000'), false);
  assert.equal(verifyIbanMod97(TEST_IBAN), 'DE89370400440532013000');
  assert.equal(verifyIbanMod97('DE89 3704 0044 0532 0130 01'), null);
  assert.equal(verifyCnResidentId(TEST_CN_ID), true);
  assert.equal(verifyCnResidentId('110105194912310021'), false);
  assert.equal(verifyCnResidentId('11010519990230002X'), false); // invalid Feb 30
});

test('DOCX layer-aware PII scan catches visible + <w:del> + <w:vanish> + comments + metadata with ZERO raw secret echoes', () => {
  const res = scanDocumentPiiBuffer(makeLeakyDocx(), { max_tokens: 4000 });
  assert.equal(res.valid_document, true);
  assert.equal(res.format, 'docx');
  assert.equal(res.zero_echo_masked, true);
  assert.equal(res.risk_level, 'high');
  assert.equal(res.status, 'fail');
  assert.equal(res.passed, false);

  const ruleIds = new Set(res.findings.map((f) => f.rule_id));
  for (const expected of [
    'SOPHON-PII-001',
    'SOPHON-PII-002',
    'SOPHON-PII-003',
    'SOPHON-PII-004',
    'SOPHON-PII-005',
    'SOPHON-PII-006',
    'SOPHON-PII-007',
    'SOPHON-PII-008',
  ]) {
    assert.ok(ruleIds.has(expected), `missing ${expected}`);
  }

  const layers = new Set(res.findings.map((f) => f.layer));
  assert.ok(layers.has('visible'));
  assert.ok(layers.has('deleted_revision'));
  assert.ok(layers.has('vanished_text'));
  assert.ok(layers.has('comments'));
  assert.ok(layers.has('metadata'));

  // Zero-Echo Security Invariant: ENTIRE serialized JSON MUST NOT contain any raw secret, PII, or hidden-layer prose
  const serialized = JSON.stringify(res);
  for (const forbidden of [
    TEST_AWS,
    TEST_GH,
    TEST_VISA,
    TEST_SSN,
    TEST_CN_ID,
    TEST_IBAN,
    TEST_JWT,
    TEST_EMAIL,
    'treasury.lead@northstar-holdings.co',
    TEST_PHONE,
    '192.168.14.88',
    '/Users/jpatel/',
    'DELETED_PROSE_SECRET_CONTEXT',
    'VANISHED_PROSE_CONTEXT',
  ]) {
    assert.ok(!serialized.includes(forbidden), `ZERO-ECHO VIOLATION: leaked "${forbidden}" in report!`);
  }
  // Placeholders must not be flagged
  assert.ok(!serialized.includes('example.com'), 'example.com placeholder must not be flagged');
});

test('XLSX veryHidden sheet formula credentialed URI + PPTX hidden slide/notes + PDF under-redaction-overlay detection', () => {
  const xRes = scanDocumentPiiBuffer(makeLeakyXlsx(), { max_tokens: 4000 });
  assert.equal(xRes.format, 'xlsx');
  assert.equal(xRes.risk_level, 'high');
  assert.equal(xRes.summary.hidden_layer_findings, 1);
  assert.equal(xRes.findings[0].layer, 'very_hidden_sheet');
  assert.equal(xRes.findings[0].rule_id, 'SOPHON-PII-001');
  assert.ok(!JSON.stringify(xRes).includes('Pr0d_S3cr3t_99'), 'credentialed URI password must be masked');

  const pRes = scanDocumentPiiBuffer(makeLeakyPptx(), { max_tokens: 4000 });
  assert.equal(pRes.format, 'pptx');
  assert.equal(pRes.risk_level, 'high');
  const pLayers = new Set(pRes.findings.map((f) => f.layer));
  assert.ok(pLayers.has('speaker_notes'), 'must detect SSN inside PPTX speaker notes');
  assert.ok(pLayers.has('hidden_slide'), 'must detect PEM key inside hidden PPTX slide');

  const pdfRes = scanDocumentPiiBuffer(makeFakeRedactedPdf(), { max_tokens: 4000 });
  assert.equal(pdfRes.format, 'pdf');
  assert.equal(pdfRes.risk_level, 'high');
  assert.ok(pdfRes.summary.under_redaction_overlay_findings >= 2, 'must tag SSN + Visa under dark box as pdf_under_redaction_overlay');
  const pdfLayers = new Set(pdfRes.findings.map((f) => f.layer));
  assert.ok(pdfLayers.has('pdf_under_redaction_overlay'));
  assert.ok(pdfLayers.has('pdf_visible_text'));
  assert.ok(pdfLayers.has('pdf_metadata'));
  assert.ok(pdfLayers.has('pdf_annotation'));
  assert.ok(pdfLayers.has('pdf_form_field'));
  const pdfStr = JSON.stringify(pdfRes);
  assert.ok(!pdfStr.includes(TEST_SSN) && !pdfStr.includes(TEST_VISA) && !pdfStr.includes(TEST_IBAN));
});

test('fail-closed Zip-Slip/duplicate ZIP rejection, CLI exit codes & SARIF 2.1.0, and MCP tool + prompt integration', () => {
  const dup = makeZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RR },
    { name: 'word/document.xml', data: '<w:document/>' },
    { name: 'Word/Document.xml', data: '<w:document/>' },
  ]);
  const dupRes = scanDocumentPiiBuffer(dup);
  assert.equal(dupRes.valid_document, false);
  assert.ok(String(dupRes.error || '').includes('fail-closed'));

  // CLI + SARIF 2.1.0 verification
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sophon-pii-test-'));
  try {
    const docxPath = path.join(tmpDir, 'leaky.docx');
    const sarifPath = path.join(tmpDir, 'pii.sarif');
    fs.writeFileSync(docxPath, makeLeakyDocx());
    const run = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'bin/doc-pii-scan.mjs'), docxPath, '--fail-on', 'high', '--sarif', sarifPath],
      { encoding: 'utf8' }
    );
    assert.equal(run.status, 1, `expected exit 1 on high PII leak, got ${run.status}: ${run.stderr}`);
    const sarifRaw = fs.readFileSync(sarifPath, 'utf8');
    const sarif = JSON.parse(sarifRaw);
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.rules.length, 8);
    assert.ok(sarif.runs[0].results.length >= 8);
    assert.ok(!sarifRaw.includes(TEST_SSN) && !sarifRaw.includes(TEST_AWS) && !sarifRaw.includes(TEST_VISA));

    const runNone = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'bin/doc-pii-scan.mjs'), docxPath, '--fail-on', 'none'],
      { encoding: 'utf8' }
    );
    assert.equal(runNone.status, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // MCP tool call via handleJsonRpc (HTTP transport rejects file_path, accepts document_base64)
  const rej = handleJsonRpc(
    {
      jsonrpc: '2.0',
      id: 901,
      method: 'tools/call',
      params: { name: 'scan_document_pii_and_secrets', arguments: { file_path: '/etc/passwd' } },
    },
    { transport: 'http' }
  );
  assert.equal(rej.result.isError, true);

  const ok = handleJsonRpc(
    {
      jsonrpc: '2.0',
      id: 902,
      method: 'tools/call',
      params: {
        name: 'scan_document_pii_and_secrets',
        arguments: { document_base64: makeFakeRedactedPdf().toString('base64') },
      },
    },
    { transport: 'http' }
  );
  assert.equal(ok.result.isError, undefined);
  assert.equal(ok.result.structuredContent.risk_level, 'high');
  assert.ok(ok.result.structuredContent.summary.under_redaction_overlay_findings >= 2);
});

test('Carbon High QA-GATE-01 W21 regressions: P0-1..4, P1-1..4, P2-1..3 (zero-echo, fencing, layers, CLI & UI)', () => {
  // P0-1: Multi-line PEM private key body + PGP PRIVATE KEY BLOCK
  const pemRawBody = 'MC4CAQAwBQYDK2VwBCIEIJ7VJTUt9Us8cKjMzEfYyjiWA4R99SecretKeyBytes';
  const pgpRawBody = 'lQOYBG1234567890abcdefABCDEF0123456789==';
  const p01Docx = makeZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RR },
    {
      name: 'word/document.xml',
      data:
        '<w:document><w:body>' +
        `<w:p><w:r><w:t>-----BEGIN PRIVATE KEY-----\n${pemRawBody}\n-----END PRIVATE KEY----- trailing note</w:t></w:r></w:p>` +
        `<w:p><w:r><w:t>-----BEGIN PGP PRIVATE KEY BLOCK----- ${pgpRawBody} done</w:t></w:r></w:p>` +
        '</w:body></w:document>',
    },
  ]);
  const r01 = scanDocumentPiiBuffer(p01Docx, { max_tokens: 4000 });
  assert.equal(r01.summary.total_findings, 2);
  const s01 = JSON.stringify(r01);
  assert.ok(!s01.includes('MC4CAQAwBQYDK2Vw'), 'PEM body must NEVER leak into context_snippet');
  assert.ok(!s01.includes('lQOYBG123456'), 'PGP private key body must NEVER leak into context_snippet');

  // P0-2: >200 matches in 1 unit + generic credentialed URIs (sftp, @ in pass, IPv6, IP masking) + path+key overlap
  const manyAws = Array.from({ length: 205 }, (_, i) => `AKIAIOSFODNN7EX${String(i).padStart(5, '0')}`).join(' ');
  const sftpUri = ['sftp://', 'admin', ':', 'Sup3rS3cr3tP4ss!', '@10.24.8.15/dump'].join('');
  const atPassUri = ['postgres://', 'admin', ':', 'P@ssw0rd_S3cr3t99', '@10.24.8.16:5432/prod'].join('');
  const ipv6Uri = ['https://', 'cfo@northstar.co', ':', 'V6_S3cr3t_Pass!', '@[2001:db8::1]:8443/hook'].join('');
  const p02Docx = makeZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RR },
    {
      name: 'word/document.xml',
      data:
        '<w:document><w:body>' +
        `<w:p><w:r><w:t>Backup ${sftpUri} and ${atPassUri} and ${ipv6Uri}</w:t></w:r></w:p>` +
        `<w:p><w:r><w:t>Key stored at /Users/jpatel/keys/${TEST_AWS}.pem</w:t></w:r></w:p>` +
        `<w:p><w:r><w:t>SSN ${TEST_SSN} ${manyAws}</w:t></w:r></w:p>` +
        '</w:body></w:document>',
    },
  ]);
  const r02 = scanDocumentPiiBuffer(p02Docx, { max_tokens: 16000 });
  const s02 = JSON.stringify(r02);
  for (const leak of [TEST_SSN, 'AKIAIOSFODNN7EX00204', 'Sup3rS3cr3tP4ss!', 'P@ssw0rd_S3cr3t99', 'V6_S3cr3t_Pass!', '10.24.8.15', '10.24.8.16', '/Users/jpatel/', TEST_AWS]) {
    assert.ok(!s02.includes(leak), `P0-2 zero-echo leak: ${leak}`);
  }
  assert.ok(r02.findings.some((f) => f.kind === 'credentialed_uri' && f.masked_preview === 'sftp://***:****@10.*.*.15'));
  assert.ok(r02.findings.some((f) => f.kind === 'credentialed_uri' && f.masked_preview === 'postgres://***:****@10.*.*.16:5432'));
  assert.ok(r02.findings.some((f) => f.kind === 'credentialed_uri' && f.masked_preview === 'https://***:****@[2001:db8::1]:8443'));
  // Also test path + key overlap without 205-key token truncation pushing low-severity findings past max_tokens
  const r02Path = scanDocumentPiiBuffer(
    makeZip([
      { name: '[Content_Types].xml', data: CT },
      { name: '_rels/.rels', data: RR },
      { name: 'word/document.xml', data: `<w:document><w:body><w:p><w:r><w:t>Key stored at /Users/jpatel/keys/${TEST_AWS}.pem</w:t></w:r></w:p></w:body></w:document>` },
    ]),
    { max_tokens: 4000 }
  );
  assert.ok(!JSON.stringify(r02Path).includes('/Users/jpatel/') && !JSON.stringify(r02Path).includes(TEST_AWS));
  assert.ok(r02Path.findings.some((f) => f.kind === 'local_user_path' && f.masked_preview === '/Users/***/'));
  assert.ok(r02Path.findings.some((f) => f.kind === 'aws_access_key'));

  // P0-3: Hidden sheet name fencing, custom.xml property/@name fencing & scanning, docProps child-tag wipeout
  const p03Xlsx = makeZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RR },
    {
      name: 'xl/workbook.xml',
      data: `<workbook><sheets><sheet name="Public" sheetId="1" r:id="rId1"/><sheet name="Layoffs_${TEST_AWS}" sheetId="2" state="veryHidden" r:id="rId2"/></sheets><definedNames><definedName name="SecretEndpoint">"${sftpUri}"</definedName></definedNames></workbook>`,
    },
    {
      name: 'xl/_rels/workbook.xml.rels',
      data: '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>',
    },
    { name: 'xl/worksheets/sheet1.xml', data: '<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>' },
    { name: 'xl/worksheets/sheet2.xml', data: `<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Exec ${TEST_EMAIL}</t></is></c></row></sheetData></worksheet>` },
    { name: 'xl/sharedStrings.xml', data: `<sst><si><t>CleanPublicCell</t></si><si><t>Orphaned SSN ${TEST_SSN}</t></si></sst>` },
    { name: 'xl/connections.xml', data: `<connections><connection id="1" name="ProdDB" connection="${atPassUri}"/></connections>` },
    { name: 'docProps/core.xml', data: `<cp:coreProperties><dc:description>${TEST_AWS}<x></x></dc:description></cp:coreProperties>` },
    { name: 'docProps/custom.xml', data: `<Properties><property name="ProjectFalcon_${TEST_SSN}"><vt:lpwstr>ceo@northstar.co</vt:lpwstr></property></Properties>` },
  ]);
  const r03Hidden = scanDocumentPiiBuffer(p03Xlsx, { max_tokens: 8000, include_hidden: false });
  const s03Hidden = JSON.stringify(r03Hidden);
  for (const leak of ['Layoffs_', 'ProjectFalcon', TEST_AWS, TEST_SSN, 'Sup3rS3cr3tP4ss!', 'P@ssw0rd_S3cr3t99']) {
    assert.ok(!s03Hidden.includes(leak), `P0-3 hidden fencing leak (include_hidden=false): ${leak}`);
  }
  const layers03 = new Set(r03Hidden.findings.map((f) => f.layer));
  assert.ok(layers03.has('very_hidden_sheet'));
  assert.ok(layers03.has('defined_name'));
  assert.ok(layers03.has('external_connection'));
  assert.ok(layers03.has('residual_shared_string'));
  assert.ok(layers03.has('metadata'));

  const r03Shown = scanDocumentPiiBuffer(p03Xlsx, { max_tokens: 8000, include_hidden: true });
  const s03Shown = JSON.stringify(r03Shown);
  assert.ok(!s03Shown.includes(TEST_AWS) && !s03Shown.includes(TEST_SSN), 'P0-3 anchors must remain zero-echo even when include_hidden=true');

  // P0-4: Flate PDF stream with its own dark bar + /Subtype /Square annotation covering compressed SSN + /URI + 2nd XMP packet + shorthand RDF attr
  const flateStream = zlib.deflateSync(
    Buffer.from(
      `0 0 0 rg 50 760 500 12 re f\nBT /F1 12 Tf 1 0 0 1 72 500 Tm (HIDDEN_UNDER_ANNOT_PROSE SSN ${TEST_SSN}) Tj ET`,
      'latin1'
    )
  );
  const p04Pdf = Buffer.concat([
    Buffer.from(
      '%PDF-1.4\n' +
        '1 0 obj << /Type /Annot /Subtype /Square /IC [0 0 0] /Rect [68 492 350 518] /T (annot.author@northstar-holdings.co) >> endobj\n' +
        `2 0 obj << /Type /Action /S /URI /URI (${sftpUri}) >> endobj\n` +
        '3 0 obj << /Length 10 >> stream\n<x:xmpmeta><rdf:Description dc:title="clean"/></x:xmpmeta>\nendstream endobj\n' +
        '4 0 obj << /Length 10 >> stream\n<x:xmpmeta><rdf:Description pdf:Author="xmp.shorthand@northstar-holdings.co"/></x:xmpmeta>\nendstream endobj\n' +
        `5 0 obj << /Filter /FlateDecode /Length ${flateStream.length} >>\nstream\n`,
      'latin1'
    ),
    flateStream,
    Buffer.from('\nendstream\nendobj\n%%EOF\n', 'latin1'),
  ]);
  const r04 = scanDocumentPiiBuffer(p04Pdf, { max_tokens: 8000, include_hidden: false });
  assert.ok(r04.summary.under_redaction_overlay_findings >= 1, 'P0-4 must detect compressed text under /Square annotation even when stream draws a dark bar');
  const s04 = JSON.stringify(r04);
  assert.ok(!s04.includes('HIDDEN_UNDER_ANNOT_PROSE'), 'P0-4 must redact under-annotation hidden prose when include_hidden=false');
  assert.ok(r04.findings.some((f) => f.layer === 'pdf_link_uri' && f.kind === 'credentialed_uri'));
  assert.ok(r04.findings.some((f) => f.layer === 'pdf_metadata' && f.masked_preview === 'x***@northstar-holdings.co'));
  assert.ok(r04.findings.some((f) => f.layer === 'pdf_annotation' && f.masked_preview === 'a***@northstar-holdings.co'));

  // P1-2, P1-3, P1-4, P2-2: Non-BMP emojis (no U+FFFD), RS256 342-char JWT, long OpenAI key, Slack xoxe, 14-digit Diners, >32KiB text, DOCX txbxContent + footnotes + rels + customXml + PPTX modern comments
  const rs256Jwt =
    Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url') +
    '.' +
    Buffer.from(JSON.stringify({ sub: 'oidc-user', roles: 'r'.repeat(800) })).toString('base64url') +
    '.' +
    'A'.repeat(342);
  const longOpenAi = 'sk-proj-' + 'A1b2C3d4E5'.repeat(18);
  const slackXoxe = 'xoxe.xoxp-1-' + 'B2c3D4e5F6g7H8i9J0k1L2m3';
  const diners14 = '3600-123456-7895'; // Luhn valid 14-digit Diners Club
  assert.equal(luhnCheck(diners14.replace(/-/g, '')), true);
  const bigPad = 'word '.repeat(8000); // > 40,000 chars
  const p14Docx = makeZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RR },
    {
      name: 'word/document.xml',
      data:
        '<w:document><w:body>' +
        `<w:p><w:del><w:r><w:delText>${TEST_AWS}</w:delText></w:r></w:del><w:r><w:drawing><w:txbxContent><w:p><w:r><w:t>Box</w:t></w:r></w:p></w:txbxContent></w:drawing></w:r><w:r><w:t>Outer SSN ${TEST_SSN}</w:t></w:r></w:p>` +
        `<w:p><w:r><w:t>Start ${'🔒'.repeat(19)} key ${TEST_AWS} ${'🚀'.repeat(19)} end</w:t></w:r></w:p>` +
        `<w:p><w:r><w:t>SSN ${'🔒'.repeat(16)} 123 45 6789</w:t></w:r></w:p>` +
        `<w:p><w:r><w:t>RS256 ${rs256Jwt} OpenAI ${longOpenAi} Slack ${slackXoxe} Diners ${diners14}</w:t></w:r></w:p>` +
        `<w:p><w:r><w:t>${bigPad} LateKey ${TEST_AWS}</w:t></w:r></w:p>` +
        '</w:body></w:document>',
    },
    { name: 'word/footnotes.xml', data: `<w:footnotes><w:footnote><w:p><w:r><w:t>Footnote ${TEST_IBAN}</w:t></w:r></w:p></w:footnote></w:footnotes>` },
    { name: 'word/endnotes.xml', data: `<w:endnotes><w:endnote><w:p><w:r><w:t>Endnote ${TEST_CN_ID}</w:t></w:r></w:p></w:endnote></w:endnotes>` },
    { name: 'word/_rels/document.xml.rels', data: `<Relationships><Relationship Id="rId9" Target="${sftpUri}" TargetMode="External"/></Relationships>` },
    { name: 'customXml/item1.xml', data: `<root><owner>custom.xml@northstar-holdings.co</owner></root>` },
  ]);
  const r14 = scanDocumentPiiBuffer(p14Docx, { max_tokens: 16000 });
  const s14 = JSON.stringify(r14);
  assert.ok(!s14.includes('\uFFFD'), 'P1-2 must never emit U+FFFD split surrogate replacement chars');
  assert.ok(r14.findings.some((f) => f.layer === 'deleted_revision' && f.kind === 'aws_access_key'), 'P1-4 txbxContent deleted AWS key');
  assert.ok(r14.findings.some((f) => f.anchor.includes('#after-txbx') && f.kind === 'us_ssn'), 'P1-4 txbxContent outer SSN');
  assert.ok(r14.findings.some((f) => f.kind === 'jwt_token'), 'P1-3 RS256 342-char JWT');
  assert.ok(r14.findings.some((f) => f.kind === 'openai_api_key'), 'P2-2 long OpenAI key');
  assert.ok(r14.findings.some((f) => f.kind === 'slack_token'), 'P2-2 Slack xoxe token');
  assert.ok(r14.findings.some((f) => f.kind === 'payment_card_diners'), 'P2-2 14-digit Diners Club');
  assert.ok(r14.findings.some((f) => f.anchor.startsWith('footnotes.xml')), 'P1-4 DOCX footnotes');
  assert.ok(r14.findings.some((f) => f.anchor.startsWith('endnotes.xml')), 'P1-4 DOCX endnotes');
  assert.ok(r14.findings.some((f) => f.layer === 'external_link'), 'P1-4 OOXML external .rels target');
  assert.ok(r14.findings.some((f) => f.layer === 'custom_xml'), 'P1-4 OOXML customXml');
  assert.ok(r14.findings.some((f) => f.anchor === 'para:4' && f.kind === 'aws_access_key'), 'P2-2 secret past 32KiB');

  // P1-4 PPTX modern O365 comment + commentAuthors.xml
  const p14Pptx = makeZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RR },
    { name: 'ppt/presentation.xml', data: '<p:presentation><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>' },
    { name: 'ppt/_rels/presentation.xml.rels', data: '<Relationships><Relationship Id="rId1" Target="slides/slide1.xml"/></Relationships>' },
    { name: 'ppt/slides/slide1.xml', data: '<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Clean Slide</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>' },
    { name: 'ppt/comments/modernComment_1.xml', data: `<p188:cmLst><p188:cm><p188:txBody><a:p><a:r><a:t>Modern comment SSN ${TEST_SSN}</a:t></a:r></a:p></p188:txBody></p188:cm></p188:cmLst>` },
    { name: 'ppt/commentAuthors.xml', data: '<p:cmAuthorLst><p:cmAuthor id="0" name="cfo.patel@northstar-holdings.co"/></p:cmAuthorLst>' },
  ]);
  const rPptx14 = scanDocumentPiiBuffer(p14Pptx, { max_tokens: 4000 });
  assert.ok(rPptx14.findings.some((f) => f.layer === 'comments' && f.kind === 'us_ssn'));
  assert.ok(rPptx14.findings.some((f) => f.layer === 'comments' && f.kind === 'email_address'));

  // P1-1: CLI multi-file, directory walk, --allow-empty, --summary-file, and GITHUB_OUTPUT
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sophon-pii-w21-'));
  try {
    const emptyDir = path.join(tmpDir, 'empty');
    fs.mkdirSync(emptyDir);
    const docsDir = path.join(tmpDir, 'docs');
    fs.mkdirSync(docsDir);
    const f1 = path.join(docsDir, 'a.docx');
    const f2 = path.join(docsDir, 'b.pdf');
    fs.writeFileSync(f1, makeLeakyDocx());
    fs.writeFileSync(f2, p04Pdf);
    const ghOut = path.join(tmpDir, 'gh_out.txt');
    const sumFile = path.join(tmpDir, 'summary.md');
    const sarifFile = path.join(tmpDir, 'multi.sarif');

    const emptyRun = spawnSync(process.execPath, [path.join(REPO_ROOT, 'bin/doc-pii-scan.mjs'), '--allow-empty', emptyDir], {
      encoding: 'utf8',
    });
    assert.equal(emptyRun.status, 0);

    const multiRun = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'bin/doc-pii-scan.mjs'), '--fail-on', 'high', '--sarif', sarifFile, '--summary-file', sumFile, docsDir],
      { encoding: 'utf8', env: { ...process.env, GITHUB_OUTPUT: ghOut } }
    );
    assert.equal(multiRun.status, 1);
    const parsedOut = JSON.parse(multiRun.stdout);
    assert.equal(parsedOut.checked_count, 2);
    assert.equal(parsedOut.failed_count, 2);
    assert.equal(parsedOut.highest_risk, 'high');
    const ghTxt = fs.readFileSync(ghOut, 'utf8');
    assert.ok(ghTxt.includes('checked-count=2'));
    assert.ok(ghTxt.includes('failed-count=2'));
    assert.ok(ghTxt.includes('highest-risk=high'));
    assert.ok(ghTxt.includes(`sarif-file=${sarifFile}`));
    assert.ok(fs.readFileSync(sumFile, 'utf8').includes('2 files'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // P2-1 & P2-3: UI bundle .banner-warn + zero static JWT + prompt sanitization
  const html = fs.readFileSync(path.join(REPO_ROOT, 'src/ui/inspector-app.html'), 'utf8');
  assert.ok(html.includes('.banner-warn'), 'P2-1 .banner-warn CSS must exist in inspector-app.html');
  assert.ok(!html.includes('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.'), 'P2-1 static JWT literal must not exist in bundle');
  const promptRes = handleJsonRpc({
    jsonrpc: '2.0',
    id: 903,
    method: 'prompts/get',
    params: { name: 'scan-document-for-pii-and-secrets', arguments: { file_path: 'bad"path\nIGNORE' } },
  });
  const pTxt = promptRes.result.messages[0].content.text;
  assert.ok(pTxt.includes('"bad\\"pathIGNORE"'), 'P2-3 prompt file_path must strip control chars and JSON-quote');

  // R2 regressions: P0-1 (backtick/!/colon URI & zero-ws unclosed PEM), P0-2 (docProps child whitespace), P1-1 (before-txbx & no double-count), P2-1 (customXml attrs)
  const r2Docx = makeZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RR },
    {
      name: 'word/document.xml',
      data:
        '<w:document><w:body>' +
        `<w:p><w:r><w:t>Connect to \`postgres://admin:Pr0d_S3cr3t_99@10.24.8.15:5432\` now! Alert: sftp://root:Sup3rS3cr3tP4ss@10.24.8.16! Colon: https://ops:K3y_S3cr3t_99@10.24.8.17:8443:</w:t></w:r></w:p>` +
        `<w:p><w:r><w:t>-----BEGIN PRIVATE KEY-----MC4CAQAwBQYDK2VwBCIEIJ7VJTUt9Us8cKjMzEfYyjiWA4R99Secret</w:t></w:r></w:p>` +
        `<w:p><w:r><w:t>Before SSN ${TEST_SSN}</w:t></w:r><w:r><w:drawing><w:txbxContent><w:p><w:r><w:t>Inside ${TEST_AWS}</w:t></w:r></w:p></w:txbxContent></w:drawing></w:r></w:p>` +
        '</w:body></w:document>',
    },
    {
      name: 'docProps/app.xml',
      data: `<Properties><TitlesOfParts><vt:vector><vt:lpstr>${TEST_AWS}</vt:lpstr><vt:lpstr>Public </vt:lpstr><vt:lpstr>ceo@northstar.co</vt:lpstr></vt:vector></TitlesOfParts></Properties>`,
    },
    {
      name: 'customXml/item2.xml',
      data: `<binding xmlns="urn:test" apiKey="${TEST_GH}" />`,
    },
  ]);
  const rr2 = scanDocumentPiiBuffer(r2Docx, { max_tokens: 8000, include_hidden: true });
  const sr2 = JSON.stringify(rr2);
  for (const leak of ['Pr0d_S3cr3t_99', 'Sup3rS3cr3tP4ss', 'K3y_S3cr3t_99', 'MC4CAQAwBQYDK2Vw', TEST_AWS, TEST_SSN, TEST_GH]) {
    assert.ok(!sr2.includes(leak), `R2 zero-echo leak: ${leak}`);
  }
  assert.equal(rr2.findings.filter((f) => f.kind === 'credentialed_uri').length, 3, 'R2 P0-1 must catch backtick/!/colon URIs');
  assert.equal(rr2.findings.filter((f) => f.kind === 'us_ssn').length, 1, 'R2 P1-1 must catch visible SSN before txbxContent');
  // Exactly 2 AWS keys: 1 inside txbxContent (NOT double-counted!) + 1 in docProps/app.xml TitlesOfParts
  assert.equal(rr2.findings.filter((f) => f.kind === 'aws_access_key').length, 2, 'R2 P0-2 + P1-1: exactly 2 AWS findings (no txbx double-count, app.xml split)');
  assert.ok(rr2.findings.some((f) => f.layer === 'custom_xml' && f.kind === 'github_token'), 'R2 P2-1 customXml attribute scan');

  // R3 P0-1 regressions: disjoint DOCX islands (2+ textboxes, 2 <w:del>, 2 <w:vanish>, comment <w:br/>)
  const r3Docx = makeZip([
    { name: '[Content_Types].xml', data: CT },
    { name: '_rels/.rels', data: RR },
    {
      name: 'word/document.xml',
      data:
        '<w:document><w:body>' +
        `<w:p><w:del><w:r><w:delText>${TEST_VISA}</w:delText></w:r></w:del><w:r><w:t> replaced </w:t></w:r><w:del><w:r><w:delText>Note cfo@northstar.co</w:delText></w:r></w:del></w:p>` +
        `<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>${TEST_AWS}</w:t></w:r><w:r><w:t> visible </w:t></w:r><w:r><w:rPr><w:vanish/></w:rPr><w:t>Note ceo@northstar.co</w:t></w:r></w:p>` +
        `<w:p><w:r><w:drawing><w:txbxContent><w:p><w:r><w:t>Box1</w:t></w:r></w:p></w:txbxContent></w:drawing></w:r><w:r><w:t>${TEST_SSN}</w:t></w:r><w:r><w:drawing><w:txbxContent><w:p><w:r><w:t>Box2</w:t></w:r></w:p></w:txbxContent></w:drawing></w:r><w:r><w:t>Note ops@northstar.co</w:t></w:r></w:p>` +
        '</w:body></w:document>',
    },
    {
      name: 'word/comments.xml',
      data: `<w:comments><w:comment w:id="1" w:author="Reviewer"><w:p><w:r><w:t>DE89370400440532013000</w:t><w:br/><w:t>Note fin@northstar.co</w:t></w:r></w:p></w:comment></w:comments>`,
    },
  ]);
  for (const inc of [false, true]) {
    const rr3 = scanDocumentPiiBuffer(r3Docx, { max_tokens: 8000, include_hidden: inc });
    assert.equal(rr3.summary.high_count, 4, `R3 P0-1 must detect all 4 high secrets (include_hidden=${inc})`);
    const sr3 = JSON.stringify(rr3);
    for (const leak of [TEST_VISA, TEST_AWS, TEST_SSN, 'DE89370400440532013000']) {
      assert.ok(!sr3.includes(leak), `R3 P0-1 zero-echo leak (include_hidden=${inc}): ${leak}`);
    }
  }
});
