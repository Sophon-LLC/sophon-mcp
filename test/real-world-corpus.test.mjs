import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { auditPdfBuffer } from '../src/pdf-audit.mjs';
import { auditOoxmlBuffer } from '../src/ooxml-audit.mjs';
import { sanitizeOoxmlBuffer } from '../src/ooxml-sanitize.mjs';
import { extractOoxmlContext } from '../src/ooxml-context.mjs';
import { verifyOoxmlBuffer } from '../src/ooxml-verify.mjs';
import { traceOoxmlBuffer } from '../src/ooxml-trace.mjs';
import { auditDocumentRevisionsBuffer } from '../src/doc-redline.mjs';
import { prepareDocumentForLlmBuffer } from '../src/doc-prepare.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const FIX_DIR = path.join(REPO_ROOT, 'test/fixtures/real-world');

function findBin(names) {
  for (const name of names) {
    const r = spawnSync('which', [name], { encoding: 'utf8' });
    if (r.status === 0 && r.stdout.trim()) return r.stdout.trim();
  }
  return null;
}

const QPDF_BIN = findBin(['qpdf']);
const PDFTOTEXT_BIN = findBin(['pdftotext']);
const SOFFICE_BIN = findBin(['soffice', 'libreoffice']);

test('Real-world Google Chrome headless PDF catches real Skia CMap fake black-box redaction & passes qpdf/pdftotext cross-check', () => {
  const pdfPath = path.join(FIX_DIR, 'chrome-headless-redacted.pdf');
  const buf = fs.readFileSync(pdfPath);

  const audit = auditPdfBuffer(buf, { canary: 'CANARY-CHROME-9942-SECRET' });
  assert.equal(audit.valid_pdf_header, true);
  assert.equal(audit.risk_level, 'high', `Expected HIGH risk on Chrome fake-redacted PDF: ${JSON.stringify(audit.findings)}`);
  assert.equal(audit.signals.possible_overlay_redaction_risk, true, 'Must detect real Chrome CSS black box covering live Skia text');
  assert.equal(audit.signals.canary_found_in_bytes, true, 'Must decode real Chrome /ToUnicode CMap canary');
  assert.ok(audit.signals.cmap_fonts_decoded >= 1, 'Must decode real Chrome Skia /ToUnicode CMap fonts');

  // Verify Python stdlib parity on the exact same Chrome PDF
  const pyOut = JSON.parse(
    execFileSync(
      'python3',
      ['-c', 'import json,sys; from sophon_pdf_audit.core import audit_pdf_file; print(json.dumps(audit_pdf_file(sys.argv[1], canary="CANARY-CHROME-9942-SECRET")))', pdfPath],
      { cwd: path.join(REPO_ROOT, 'python'), encoding: 'utf8' }
    )
  );
  assert.equal(pyOut.risk_level, 'high');
  assert.equal(pyOut.signals.canary_found_in_bytes, true);
  assert.equal(pyOut.signals.possible_overlay_redaction_risk, true);

  if (QPDF_BIN) {
    const qr = spawnSync(QPDF_BIN, ['--check', pdfPath], { encoding: 'utf8' });
    assert.equal(qr.status, 0, `qpdf --check failed: ${qr.stderr}`);
  }
  if (PDFTOTEXT_BIN) {
    const txt = execFileSync(PDFTOTEXT_BIN, [pdfPath, '-'], { encoding: 'utf8' });
    assert.ok(txt.includes('CANARY-CHROME-9942-SECRET'), 'pdftotext confirms secret text remains extractable underneath Chrome black box');
  }
});

test('Real-world LibreOffice Writer PDF passes clean-vs-metadata audit, prepareDocumentForLlm, and qpdf/pdftotext checks', () => {
  const pdfPath = path.join(FIX_DIR, 'libreoffice-writer.pdf');
  const buf = fs.readFileSync(pdfPath);

  const audit = auditPdfBuffer(buf);
  assert.equal(audit.valid_pdf_header, true);
  assert.notEqual(audit.risk_level, 'high', `Clean LibreOffice Writer PDF must not false-positive HIGH: ${JSON.stringify(audit.findings)}`);
  assert.equal(audit.signals.possible_overlay_redaction_risk, false);

  const prep = prepareDocumentForLlmBuffer(buf, { fileName: 'libreoffice-writer.pdf', policy: 'rag_ingest' });
  assert.equal(prep.allowed_for_llm, true);
  assert.ok(prep.safe_markdown.includes('Acme Corp Q4 Public Summary'), 'Real LibreOffice Writer PDF text must decode cleanly for LLM ingestion');

  if (QPDF_BIN) {
    const qr = spawnSync(QPDF_BIN, ['--check', pdfPath], { encoding: 'utf8' });
    assert.equal(qr.status, 0, `qpdf --check failed: ${qr.stderr}`);
  }
  if (PDFTOTEXT_BIN) {
    const txt = execFileSync(PDFTOTEXT_BIN, [pdfPath, '-'], { encoding: 'utf8' });
    assert.ok(txt.includes('Revenue reached $12.5M'));
  }
});

test('Real-world LibreOffice DOCX, XLSX, and PPTX corpus: audit, context, redline, verify, sanitize + LibreOffice headless round-trip verification', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sophon-real-corpus-'));
  try {
    // 1. Clean LibreOffice Writer DOCX -> zero high/medium false positives
    const cleanDocx = fs.readFileSync(path.join(FIX_DIR, 'libreoffice-clean.docx'));
    const cleanAudit = auditOoxmlBuffer(cleanDocx);
    assert.equal(cleanAudit.valid_ooxml_package, true);
    assert.notEqual(cleanAudit.risk_level, 'high', `Clean LibreOffice DOCX must not false-positive HIGH: ${JSON.stringify(cleanAudit.findings)}`);

    // 2. Leaky LibreOffice Writer DOCX (<w:del>, <w:vanish>, creator metadata)
    const leakyDocx = fs.readFileSync(path.join(FIX_DIR, 'libreoffice-leaky-contract.docx'));
    const redline = auditDocumentRevisionsBuffer(leakyDocx, { policy: 'signoff_gate' });
    assert.ok(redline.summary.tracked_changes_count >= 1, 'Must detect tracked deletion inside real LibreOffice Writer DOCX');

    const sanDocx = sanitizeOoxmlBuffer(leakyDocx, { preset: 'external_share', redline_mode: 'accept_all' });
    assert.equal(sanDocx.ok, true);
    assert.equal(sanDocx.before_vs_after.verified_clean, true);
    const postDocx = auditOoxmlBuffer(sanDocx.sanitized_buffer, { canary: 'SECRET_FLOOR_PRICE_40M_DELETED' });
    assert.equal(postDocx.risk_level, 'clean');
    assert.equal(postDocx.signals.canary_found_in_ooxml, false);
    const postDocxVanish = auditOoxmlBuffer(sanDocx.sanitized_buffer, { canary: 'SECRET_VANISHED_CLAUSE_7712' });
    assert.equal(postDocxVanish.signals.canary_found_in_ooxml, false);

    // 3. Real LibreOffice Calc XLSX (real SUM formula + veryHidden sheet)
    const modelXlsx = fs.readFileSync(path.join(FIX_DIR, 'libreoffice-financial-model.xlsx'));
    const modelVerify = verifyOoxmlBuffer(modelXlsx);
    assert.equal(modelVerify.valid_ooxml_package, true);
    const modelCtx = extractOoxmlContext(modelXlsx, { level: 'L1' });
    assert.equal(modelCtx.valid_ooxml_package, true);
    assert.ok(!JSON.stringify(modelCtx).includes('SECRET_VERYHIDDEN_MARGIN_88'), 'L1 context must never leak veryHidden tab content');

    const sanXlsx = sanitizeOoxmlBuffer(modelXlsx, { preset: 'external_share' });
    assert.equal(sanXlsx.ok, true);
    assert.equal(sanXlsx.before_vs_after.verified_clean, true);
    const postXlsx = auditOoxmlBuffer(sanXlsx.sanitized_buffer, { canary: 'SECRET_VERYHIDDEN_MARGIN_88' });
    assert.equal(postXlsx.risk_level, 'clean');
    assert.equal(postXlsx.signals.canary_found_in_ooxml, false);

    // 4. Real LibreOffice Impress PPTX (real slideMasters + speaker notes)
    const deckPptx = fs.readFileSync(path.join(FIX_DIR, 'libreoffice-board-deck.pptx'));
    const deckBefore = auditOoxmlBuffer(deckPptx, { canary: 'PRIVATE_SPEAKER_NOTE_DO_NOT_SHARE_8811' });
    assert.equal(deckBefore.signals.canary_found_in_ooxml, true);
    const sanPptx = sanitizeOoxmlBuffer(deckPptx, { preset: 'external_share' });
    assert.equal(sanPptx.ok, true);
    assert.equal(sanPptx.before_vs_after.verified_clean, true);
    const postPptx = auditOoxmlBuffer(sanPptx.sanitized_buffer, { canary: 'PRIVATE_SPEAKER_NOTE_DO_NOT_SHARE_8811' });
    assert.equal(postPptx.risk_level, 'clean');
    assert.equal(postPptx.signals.canary_found_in_ooxml, false);

    // 5. Cross-engine LibreOffice round-trip: re-open ALL 3 sanitized files in real LibreOffice -> PDF + verify visible text via pdftotext!
    if (SOFFICE_BIN && PDFTOTEXT_BIN) {
      const cases = [
        { name: 'sanitized.docx', buf: sanDocx.sanitized_buffer, keep: 'Acme Corp Q4 Public Summary', purge: 'SECRET_FLOOR_PRICE_40M_DELETED' },
        { name: 'sanitized.xlsx', buf: sanXlsx.sanitized_buffer, keep: 'North America', purge: 'SECRET_VERYHIDDEN_MARGIN_88' },
        { name: 'sanitized.pptx', buf: sanPptx.sanitized_buffer, keep: 'Q4 Board Overview', purge: 'PRIVATE_SPEAKER_NOTE_DO_NOT_SHARE_8811' },
      ];
      for (const c of cases) {
        const inFile = path.join(tmpDir, c.name);
        fs.writeFileSync(inFile, c.buf);
        const conv = spawnSync(SOFFICE_BIN, ['--headless', '--convert-to', 'pdf', '--outdir', tmpDir, inFile], {
          encoding: 'utf8',
          timeout: 30000,
        });
        assert.equal(conv.status, 0, `LibreOffice failed to open sanitized ${c.name}: ${conv.stderr}`);
        const pdfFile = path.join(tmpDir, c.name.replace(/\.[^.]+$/, '.pdf'));
        assert.ok(fs.existsSync(pdfFile), `LibreOffice did not produce PDF for ${c.name}`);
        const text = execFileSync(PDFTOTEXT_BIN, [pdfFile, '-'], { encoding: 'utf8' });
        assert.ok(text.includes(c.keep), `Sanitized ${c.name} lost visible business text "${c.keep}" in LibreOffice render`);
        assert.ok(!text.includes(c.purge), `Sanitized ${c.name} still leaked "${c.purge}" in LibreOffice render`);
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Real-world LibreOffice Calc circular-formula workbook and Writer tracked-changes + comments contract', () => {
  // 1. Real LibreOffice Calc XLSX with circular formula cycle (B4 <-> B5) and clean downstream chain (B1 -> B2, B3)
  const cycleXlsx = fs.readFileSync(path.join(FIX_DIR, 'libreoffice-formula-cycle.xlsx'));
  const ver = verifyOoxmlBuffer(cycleXlsx);
  assert.equal(ver.valid_ooxml_package, true);
  assert.equal(ver.status, 'fail');
  assert.ok(
    ver.checks.some((c) => c.rule_id === 'SOPHON-VERIFY-002' && /Model!B4.*Model!B5/.test(c.message)),
    'Must detect real LibreOffice Calc circular formula cycle SOPHON-VERIFY-002'
  );
  assert.ok(
    ver.checks.some((c) => c.rule_id === 'SOPHON-VERIFY-001'),
    'Must detect real LibreOffice Calc cached formula error SOPHON-VERIFY-001'
  );

  const trace = traceOoxmlBuffer(cycleXlsx, { target: 'Model!B1', direction: 'both' });
  assert.equal(trace.valid_ooxml_package, true);
  assert.equal(trace.summary.downstream_count, 2);

  // 2. Real LibreOffice Writer DOCX with tracked deletion/insertion, commercial shift, polarity flip & review comment
  const redlineDocx = fs.readFileSync(path.join(FIX_DIR, 'libreoffice-tracked-comments.docx'));
  const rev = auditDocumentRevisionsBuffer(redlineDocx, { policy: 'signoff_gate' });
  assert.equal(rev.verdict, 'REVIEW_BLOCKERS_DETECTED');
  assert.equal(rev.manual_review_required, true);
  assert.ok(rev.summary.tracked_changes_count >= 1);
  assert.equal(rev.summary.unresolved_comments_count, 1);
  assert.ok(rev.summary.material_numeric_shifts_count >= 1, 'Must flag real $500,000 -> $50,000 / 30d -> 90d shift');
  assert.ok(rev.summary.obligation_polarity_flips_count >= 1, 'Must flag real shall -> shall not polarity flip');
  assert.ok(rev.findings.some((f) => f.rule_id === 'SOPHON-REDLINE-004' && f.severity === 'critical'));
  assert.ok(rev.comments.some((c) => c.author === 'Legal Reviewer' && /CFO sign-off/.test(c.text)));
});
