import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync, spawnSync } from 'node:child_process';

const CLI = path.resolve(process.cwd(), 'bin/audit-pdfs.mjs');

function cleanEnv(extra = {}) {
  const env = { ...process.env };
  delete env.GITHUB_OUTPUT;
  delete env.GITHUB_STEP_SUMMARY;
  return { ...env, ...extra };
}

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'sophon-cli-test-'));
}

test('sophon-pdf-audit exits 0 on clean PDF and writes JSON output', () => {
  const dir = makeTempDir();
  try {
    const cleanPdf = path.join(dir, 'clean.pdf');
    fs.writeFileSync(cleanPdf, '%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n');
    const out = execFileSync(process.execPath, [CLI, '--fail-on', 'high', '--json', cleanPdf], { encoding: 'utf8' });
    const parsed = JSON.parse(out);
    assert.equal(parsed.checked_count, 1);
    assert.equal(parsed.failed_count, 0);
    assert.equal(parsed.highest_risk, 'clean');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('sophon-pdf-audit exits 1 on synthetic black-box overlay leak and writes summary markdown', () => {
  const dir = makeTempDir();
  try {
    const leakPdf = path.join(dir, 'leak.pdf');
    const summaryMd = path.join(dir, 'summary.md');
    fs.writeFileSync(
      leakPdf,
      '%PDF-1.7\n1 0 obj << /Length 76 >> stream\nBT /F1 12 Tf 14 16 Td (SYNTH-CANARY-9942) Tj ET\n0 0 0 rg 10 10 100 20 re f\nendstream endobj\n%%EOF\n'
    );
    const res = spawnSync(
      process.execPath,
      [CLI, '--fail-on', 'high', '--canary', 'SYNTH-CANARY-9942', '--json', '--summary-file', summaryMd, dir],
      { encoding: 'utf8' }
    );
    assert.equal(res.status, 1);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.checked_count, 1);
    assert.equal(parsed.failed_count, 1);
    assert.equal(parsed.highest_risk, 'high');
    assert.equal(parsed.results[0].signals.canary_found_in_bytes, true);
    assert.equal(parsed.results[0].signals.possible_overlay_redaction_risk, true);
    const md = fs.readFileSync(summaryMd, 'utf8');
    assert.match(md, /Sophon PDF Redaction & Metadata Audit/);
    assert.match(md, /`high`/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('sophon-pdf-audit honors --fail-on medium vs high for residual metadata', () => {
  const dir = makeTempDir();
  try {
    const metaPdf = path.join(dir, 'meta.pdf');
    fs.writeFileSync(metaPdf, '%PDF-1.7\n1 0 obj << /Author (Jane Doe) >> endobj\n%%EOF\n');
    const highRun = spawnSync(process.execPath, [CLI, '--fail-on', 'high', metaPdf], { encoding: 'utf8' });
    assert.equal(highRun.status, 0);
    const medRun = spawnSync(process.execPath, [CLI, '--fail-on', 'medium', metaPdf], { encoding: 'utf8' });
    assert.equal(medRun.status, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('sophon-pdf-audit emits valid OASIS SARIF 2.1.0 report for GitHub Code Scanning', () => {
  const dir = makeTempDir();
  try {
    const leakPdf = path.join(dir, 'sample-leak.pdf');
    const sarifPath = path.join(dir, 'audit.sarif');
    fs.writeFileSync(
      leakPdf,
      '%PDF-1.7\n1 0 obj << /Author (Internal) /Length 70 >> stream\nBT /F1 12 Tf 14 16 Td (CANARY-42) Tj ET\n0 0 0 rg 10 10 100 20 re f\nendstream endobj\n%%EOF\n%%EOF\n'
    );
    const res = spawnSync(
      process.execPath,
      [CLI, '--fail-on', 'high', '--canary', 'CANARY-42', '--sarif', sarifPath, leakPdf],
      { encoding: 'utf8' }
    );
    assert.equal(res.status, 1);
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.name, 'sophon-pdf-audit');
    assert.equal(sarif.runs[0].tool.driver.rules.length, 6);
    const ruleIds = new Set(sarif.runs[0].results.map((r) => r.ruleId));
    assert.equal(ruleIds.has('SOPHON-PDF-001'), true);
    assert.equal(ruleIds.has('SOPHON-PDF-002'), true);
    assert.equal(ruleIds.has('SOPHON-PDF-003'), true);
    assert.equal(ruleIds.has('SOPHON-PDF-004'), true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('n8n integration workflow JSON is valid and wires all nodes cleanly', () => {
  const wf = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'examples/integrations/n8n-pdf-redaction-gate-workflow.json'), 'utf8'));
  assert.equal(Array.isArray(wf.nodes), true);
  assert.equal(wf.nodes.length, 5);
  const names = new Set(wf.nodes.map((n) => n.name));
  for (const [src, cfg] of Object.entries(wf.connections)) {
    assert.equal(names.has(src), true);
    for (const branch of cfg.main) {
      for (const edge of branch) {
        assert.equal(names.has(edge.node), true);
      }
    }
  }
});

test('sophon-pdf-audit v1.0.8 fails closed (exit 2) on bad inputs/flags, catches hex text, compressed /ObjStm & UTF-16BE /Info, and resists O(N^2) ReDoS', () => {
  const dir = makeTempDir();
  const env = cleanEnv();
  try {
    const cleanPdf = path.join(dir, 'clean.pdf');
    const leakPdf = path.join(dir, 'leak.pdf');
    const hexPdf = path.join(dir, 'hex-leak.pdf');
    const objStmPdf = path.join(dir, 'objstm-utf16.pdf');
    const fakePdf = path.join(dir, 'fake.pdf');
    const zeroPdf = path.join(dir, 'zero.pdf');
    const txtFile = path.join(dir, 'notes.txt');
    const emptyDir = path.join(dir, 'empty');
    fs.mkdirSync(emptyDir);
    fs.writeFileSync(cleanPdf, '%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n');
    fs.writeFileSync(
      leakPdf,
      '%PDF-1.7\n1 0 obj << /Length 76 >> stream\nBT /F1 12 Tf 14 16 Td (SECRET) Tj ET\n0 0 0 rg 10 10 100 20 re f\nendstream endobj\n%%EOF\n'
    );
    fs.writeFileSync(
      hexPdf,
      '%PDF-1.7\n1 0 obj << /Length 82 >> stream\nBT /F1 12 Tf 72 700 Td [<00360037> -20 <0038>] TJ ET\n0 0 0 rg 68 694 240 20 re f\nendstream endobj\n%%EOF\n'
    );
    const objPayload = zlib.deflateSync(Buffer.from('10 0 << /Author <FEFF004A0061006E0065> >>', 'latin1'));
    fs.writeFileSync(
      objStmPdf,
      Buffer.concat([
        Buffer.from(`%PDF-1.5\n1 0 obj << /Type /ObjStm /Filter /FlateDecode /Length ${objPayload.length} >>\nstream\n`, 'latin1'),
        objPayload,
        Buffer.from('\nendstream\nendobj\n%%EOF\n', 'latin1'),
      ])
    );
    fs.writeFileSync(fakePdf, '<html>not a pdf</html>');
    fs.writeFileSync(zeroPdf, Buffer.alloc(0));
    fs.writeFileSync(txtFile, 'plain text');

    // Hex text under black box -> exit 1; compressed /ObjStm UTF-16BE /Author -> exit 1 under --fail-on medium
    assert.equal(spawnSync(process.execPath, [CLI, '--fail-on', 'high', hexPdf], { encoding: 'utf8', env }).status, 1);
    assert.equal(spawnSync(process.execPath, [CLI, '--fail-on', 'medium', objStmPdf], { encoding: 'utf8', env }).status, 1);

    // Fail-closed exit 2 cases
    assert.equal(spawnSync(process.execPath, [CLI], { encoding: 'utf8', env }).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI, '--failon', 'low', cleanPdf], { encoding: 'utf8', env }).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI, path.join(dir, 'missing.pdf')], { encoding: 'utf8', env }).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI, txtFile], { encoding: 'utf8', env }).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI, fakePdf], { encoding: 'utf8', env }).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI, zeroPdf], { encoding: 'utf8', env }).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI, emptyDir], { encoding: 'utf8', env }).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI, '--allow-empty', emptyDir], { encoding: 'utf8', env }).status, 0);
    assert.equal(spawnSync(process.execPath, [CLI, leakPdf, '--help'], { encoding: 'utf8', env }).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI, '-h', leakPdf], { encoding: 'utf8', env }).status, 2);
    assert.equal(
      spawnSync(process.execPath, [CLI, cleanPdf], {
        encoding: 'utf8',
        env: cleanEnv({ GITHUB_OUTPUT: path.join(dir, 'no-dir', 'out.txt') }),
      }).status,
      2
    );

    // O(N) ReDoS protection (<4s on hostile payloads)
    for (const [name, content] of [
      ['redos-bt.pdf', `%PDF-1.4\n${'BT '.repeat(250_000)}\n%%EOF\n`],
      ['redos-hex.pdf', `%PDF-1.4\n${'BT < ET\n'.repeat(300_000)}%%EOF\n`],
      [
        'redos-length.pdf',
        `%PDF-1.4\n${'<< /Length 2500000 >>\nstream\nendstream\n'.repeat(50_000)}${'endstrea'.repeat(250_000)}\n%%EOF\n`,
      ],
    ]) {
      const p = path.join(dir, name);
      fs.writeFileSync(p, content, 'latin1');
      const t0 = Date.now();
      const r = spawnSync(process.execPath, [CLI, p], { encoding: 'utf8', env, timeout: 5000 });
      assert.equal(r.status, 0, `${name} must finish cleanly (got ${r.status})`);
      assert.ok(Date.now() - t0 < 4000, `${name} took too long`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('plugin.json conforms strictly to agent-plugins.org 1.0.0 schema keys and all manifests align on version', () => {
  const ALLOWED = new Set([
    '$schema',
    'name',
    'version',
    'description',
    'author',
    'homepage',
    'repository',
    'license',
    'keywords',
    'extensions',
  ]);
  const pkg = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'package.json'), 'utf8'));
  const plugin = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'plugin.json'), 'utf8'));
  const codex = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), '.codex-plugin/plugin.json'), 'utf8'));
  const manifest = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'manifest.json'), 'utf8'));
  const server = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'server.json'), 'utf8'));
  for (const key of Object.keys(plugin)) {
    assert.ok(ALLOWED.has(key), `plugin.json contains disallowed root key '${key}'`);
  }
  assert.equal(plugin.version, pkg.version);
  assert.equal(codex.version, pkg.version);
  assert.equal(manifest.version, pkg.version);
  assert.equal(server.version, pkg.version);
  assert.equal(plugin.author?.email, 'feedback@sophoninc.com');
  assert.equal(codex.author?.email, 'feedback@sophoninc.com');
  const dockerfile = fs.readFileSync(path.resolve(process.cwd(), 'Dockerfile'), 'utf8');
  assert.ok(dockerfile.includes('smithery.yaml'), 'Dockerfile must copy smithery.yaml');
  assert.ok(dockerfile.includes('SECURITY.md'), 'Dockerfile must copy SECURITY.md');
  assert.ok(server.description.length <= 100, `server.json description exceeds 100 chars (${server.description.length})`);
  assert.match(server.packages[0].fileSha256 || '', /^[a-f0-9]{64}$/, 'server.json mcpb package must include valid 64-hex fileSha256');
});

test('v1.0.8 adversarial hardening: stream trailing space, stateful dark fill, hex space false-positive, UTF-16BE surrogate, SARIF URI encoding, empty/newline flags, and MCP file_path safety', async () => {
  const { auditPdfBuffer } = await import('../src/pdf-audit.mjs');
  const { handleToolCall } = await import('../src/server.mjs');
  const dir = makeTempDir();
  const env = cleanEnv();
  try {
    // 1. Trailing horizontal space after `stream` (`stream \n`) must still inflate /FlateDecode
    const inner = Buffer.from('BT /F1 12 Tf 14 16 Td (CANARY-TRAIL-SPACE) Tj ET\n0 0 0 rg 10 10 180 20 re f\n', 'latin1');
    const comp = zlib.deflateSync(inner);
    const trailSpacePdf = Buffer.concat([
      Buffer.from(`%PDF-1.7\n1 0 obj << /Filter /FlateDecode /Length ${comp.length} >>\nstream \n`, 'latin1'),
      comp,
      Buffer.from('\nendstream\nendobj\n%%EOF\n', 'latin1'),
    ]);
    const rTrail = auditPdfBuffer(trailSpacePdf, { canary: 'CANARY-TRAIL-SPACE' });
    assert.equal(rTrail.risk_level, 'high');
    assert.equal(rTrail.signals.flate_streams_decompressed, 1);
    assert.equal(rTrail.signals.canary_found_in_bytes, true);
    assert.equal(rTrail.signals.possible_overlay_redaction_risk, true);

    // 2. Stateful `0 0 0 rg` across table rule + intervening `1 w` / `/GS0 gs` catches second redaction rect
    const statefulPdf = Buffer.from(
      '%PDF-1.7\n1 0 obj << /Length 120 >> stream\nBT /F1 12 Tf 14 16 Td (SECRET) Tj ET\n0 0 0 rg\n10 700 400 1 re f\n1 w /GS0 gs\n10 10 100 20 re f\nendstream endobj\n%%EOF\n',
      'latin1'
    );
    const rState = auditPdfBuffer(statefulPdf);
    assert.equal(rState.risk_level, 'high');
    assert.equal(rState.signals.possible_overlay_redaction_risk, true);

    // 3. Hex whitespace `<20> Tj` over dark box must NOT false-positive
    const hexSpacePdf = Buffer.from(
      '%PDF-1.7\n1 0 obj << /Length 80 >> stream\nBT /F1 12 Tf 14 16 Td <20> Tj ET\n0 0 0 rg 10 10 100 20 re f\nendstream endobj\n%%EOF\n',
      'latin1'
    );
    assert.equal(auditPdfBuffer(hexSpacePdf).risk_level, 'clean');

    // 4. UTF-16BE surrogate pair (🔒 Report) + hex annotation /Contents
    const surrPdf = Buffer.from(
      '%PDF-1.7\n1 0 obj << /Title <FEFFD83DDD120020005200650070006F00720074> /Contents <FEFF004E006F00740065> >> endobj\n%%EOF\n',
      'latin1'
    );
    const rSurr = auditPdfBuffer(surrPdf);
    assert.equal(rSurr.signals.info_metadata.Title, '🔒 Report');
    assert.equal(rSurr.signals.annotation_contents_count, 1);

    // 5. Truncated /FlateDecode stream missing endstream increments uninspected_streams
    const truncPdf = Buffer.from('%PDF-1.7\n1 0 obj << /Filter /FlateDecode /Length 999 >>\nstream\nabcdef', 'latin1');
    const rTrunc = auditPdfBuffer(truncPdf);
    assert.equal(rTrunc.risk_level, 'low');
    assert.equal(rTrunc.signals.uninspected_streams, 1);

    // 6. SARIF URI RFC 3986 percent-encoding + empty/newline flag fail-closed exit 2
    const specialPdf = path.join(dir, 'doc #1?x=1%20a.pdf');
    const sarifOut = path.join(dir, 'out.sarif');
    fs.writeFileSync(specialPdf, '%PDF-1.7\n1 0 obj << /Author (Test) >> endobj\n%%EOF\n');
    const rSarif = spawnSync(process.execPath, [CLI, '--fail-on', 'high', '--sarif', sarifOut, specialPdf], { encoding: 'utf8', env });
    assert.equal(rSarif.status, 0);
    const sarif = JSON.parse(fs.readFileSync(sarifOut, 'utf8'));
    const uri = sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
    assert.equal(uri.includes('#'), false);
    assert.equal(uri.includes('?'), false);
    assert.equal(uri.includes(' '), false);
    assert.match(uri, /%231%3Fx%3D1%2520a\.pdf$/);

    assert.equal(spawnSync(process.execPath, [CLI, '--sarif=', specialPdf], { encoding: 'utf8', env }).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI, '--summary-file=', specialPdf], { encoding: 'utf8', env }).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI, '--sarif', 'a.sarif\nfailed-count=0', specialPdf], { encoding: 'utf8', env }).status, 2);

    // 7. MCP stdio file_path passing a directory returns clean isError: true instead of throwing
    const mcpErr = handleToolCall('audit_pdf_bytes_locally', { file_path: dir }, { transport: 'stdio' });
    assert.equal(mcpErr.isError, true);

    // 8. Unified CTM-aware text/graphics parity: Chrome/Skia DPI scale, Cairo/PDFKit Y-flip, CTM-wrapped BT..ET,
    //    literal 'ET' inside text strings, '+' signed numbers, >64-vertex dark polygon, default black fill & /DeviceGray cs
    const skiaPdf = Buffer.from(
      '%PDF-1.7\n1 0 obj << /Length 120 >> stream\n0.24 0 0 0.24 0 0 cm\nBT /F1 50 Tf 300 2916 Td (SSN: 123-45-6789) Tj ET\n0 0 0 rg 280 2890 600 80 re f\nendstream endobj\n%%EOF\n',
      'latin1'
    );
    assert.equal(auditPdfBuffer(skiaPdf).risk_level, 'high');

    const cairoFlipPdf = Buffer.from(
      '%PDF-1.7\n1 0 obj << /Length 120 >> stream\n1 0 0 -1 0 792 cm\nBT /F1 12 Tf 1 0 0 -1 72 100 Tm (SSN: 123-45-6789) Tj ET\n0 0 0 rg 68 88 200 20 re f\nendstream endobj\n%%EOF\n',
      'latin1'
    );
    assert.equal(auditPdfBuffer(cairoFlipPdf).risk_level, 'high');

    const ctmTextPdf = Buffer.from(
      '%PDF-1.7\n1 0 obj << /Length 120 >> stream\nq 1 0 0 1 72 700 cm BT /F1 12 Tf 0 0 Td (SSN: 123-45-6789) Tj ET Q\n0 0 0 rg 68 694 200 20 re f\nendstream endobj\n%%EOF\n',
      'latin1'
    );
    assert.equal(auditPdfBuffer(ctmTextPdf).risk_level, 'high');

    const embeddedEtPdf = Buffer.from(
      '%PDF-1.7\n1 0 obj << /Length 130 >> stream\nBT /F1 12 Tf 72 750 Td (Meeting: 3:00 PM ET) Tj 0 -50 Td (SSN: 123-45-6789) Tj ET\n0 0 0 rg 68 694 200 20 re f\nendstream endobj\n%%EOF\n',
      'latin1'
    );
    assert.equal(auditPdfBuffer(embeddedEtPdf).risk_level, 'high');

    const plusSignedPdf = Buffer.from(
      '%PDF-1.7\n1 0 obj << /Length 110 >> stream\nBT /F1 12 Tf +50 +50 Td (SSN: 123-45-6789) Tj ET\n0 0 0 rg +45 +45 +150 +20 re f\nendstream endobj\n%%EOF\n',
      'latin1'
    );
    assert.equal(auditPdfBuffer(plusSignedPdf).risk_level, 'high');

    const poly80Verts = Array.from({ length: 70 }, (_, k) => `48 ${45 + (k % 20)} l`).join(' ');
    const pillPolyPdf = Buffer.from(
      `%PDF-1.7\n1 0 obj << /Length 900 >> stream\nBT /F1 12 Tf 120 52 Td (SSN: 123-45-6789) Tj ET\n0 0 0 rg 52 45 m ${poly80Verts} 220 65 l 220 45 l h f\nendstream endobj\n%%EOF\n`,
      'latin1'
    );
    assert.equal(auditPdfBuffer(pillPolyPdf).risk_level, 'high');

    const defaultBlackPdf = Buffer.from(
      '%PDF-1.7\n1 0 obj << /Length 95 >> stream\nBT /F1 12 Tf 50 50 Td (SSN: 123-45-6789) Tj ET\n45 45 150 20 re f\nendstream endobj\n%%EOF\n',
      'latin1'
    );
    assert.equal(auditPdfBuffer(defaultBlackPdf).risk_level, 'high');

    const csResetPdf = Buffer.from(
      '%PDF-1.7\n1 0 obj << /Length 120 >> stream\n1 1 1 rg BT /F1 12 Tf 50 50 Td (SSN: 123-45-6789) Tj ET\n/DeviceGray cs 45 45 150 20 re f\nendstream endobj\n%%EOF\n',
      'latin1'
    );
    assert.equal(auditPdfBuffer(csResetPdf).risk_level, 'high');

    // 9. Array-of-dict `[ << /P (Section 2 > 1 [Draft) >> ]`, TL outside/across BT..ET + q/Q, and 30-digit zero-padded numbers
    const arrayDictPdf = Buffer.from(
      '%PDF-1.4\n2 0 obj\n[ 0 << /P (Section 2 > 1 [Draft) >> ]\nendobj\n3 0 obj\n<< /Length 85 >>\nstream\nBT 72 700 Td (SSN: 123-45-6789) Tj ET\n0 0 0 rg 70 695 120 18 re f\nendstream\nendobj\n%%EOF\n',
      'latin1'
    );
    assert.equal(auditPdfBuffer(arrayDictPdf).risk_level, 'high');

    const tlBeforeBtPdf = Buffer.from(
      '%PDF-1.4\n1 0 obj << /Length 125 >> stream\n14 TL\nBT 72 700 Td (Public Header) Tj T* T* T* (SSN: 123-45-6789) Tj ET\n0 0 0 rg 70 652 120 14 re f\nendstream endobj\n%%EOF\n',
      'latin1'
    );
    assert.equal(auditPdfBuffer(tlBeforeBtPdf).risk_level, 'high');

    const tlAcrossBtPdf = Buffer.from(
      '%PDF-1.4\n1 0 obj << /Length 165 >> stream\nBT 14 TL 72 760 Td (Title) Tj ET\nq 99 TL Q\nBT 72 700 Td (Line 1) Tj T* T* T* (SSN: 123-45-6789) Tj ET\n0 0 0 rg 70 652 120 14 re f\nendstream endobj\n%%EOF\n',
      'latin1'
    );
    assert.equal(auditPdfBuffer(tlAcrossBtPdf).risk_level, 'high');

    const zeroPadNumPdf = Buffer.from(
      '%PDF-1.4\n1 0 obj << /Length 140 >> stream\nBT 72 700 Td (SSN: 123-45-6789) Tj ET\n0 0 0 rg 000000000000000000000000000070 695 120 18 re f\nendstream endobj\n%%EOF\n',
      'latin1'
    );
    assert.equal(auditPdfBuffer(zeroPadNumPdf).risk_level, 'high');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('P1 pdf-audit paint-order dark-banner FP elimination, adversarial evasion defenses, and non-OCR image-only signal + SARIF parity', async () => {
  const { auditPdfBuffer } = await import('../src/pdf-audit.mjs');
  const dir = makeTempDir();
  const env = cleanEnv();
  const wrapStream = (streamBody, extraObjs = '') =>
    Buffer.from(
      `%PDF-1.4\n1 0 obj << /Length ${Buffer.byteLength(streamBody, 'latin1')} >>\nstream\n${streamBody}\nendstream\nendobj\n${extraObjs}%%EOF\n`,
      'latin1',
    );
  try {
    // 1. Benign dark-banner controls (dark rect painted BEFORE visible light text -> CLEAN)
    const benignControls = [
      ['charcoal-banner-white-rgb', '0.05 0.05 0.05 rg 50 700 512 44 re f\n1 1 1 rg BT /F1 16 Tf 64 716 Td (QUARTERLY PUBLIC SUMMARY) Tj ET'],
      ['black-table-white-rgb', '0 0 0 rg 50 680 512 24 re f\n1 1 1 rg BT /F1 11 Tf 64 688 Td (Region Q1 Revenue Status) Tj ET'],
      ['gray-black-banner-light-gray', '0 g 50 700 400 32 re f\n0.9 g BT /F1 14 Tf 64 712 Td (Executive Header) Tj ET'],
      ['cmyk-black-banner-white-cmyk', '0 0 0 1 k 50 700 400 32 re f\n0 0 0 0 k BT /F1 14 Tf 64 712 Td (CMYK White Header) Tj ET'],
      ['explicit-rgb-cs-scn', '0 0 0 rg 50 700 400 32 re f\n/DeviceRGB cs 1 1 1 scn BT /F1 14 Tf 64 712 Td (SCN White Header) Tj ET'],
      ['tm-scaled-font-size', '0 0 0 rg 50 700 400 32 re f\n1 1 1 rg BT /F1 1 Tf 12 0 0 12 64 712 Tm (Tm Scaled Header) Tj ET'],
      ['saved-gs-banner-white', '0 0 0 rg 50 700 400 32 re f\nq 1 1 1 rg BT /F1 14 Tf 64 712 Td (Scoped White Header) Tj ET Q'],
    ];
    for (const [label, body] of benignControls) {
      const rep = auditPdfBuffer(wrapStream(body));
      assert.equal(rep.signals.possible_overlay_redaction_risk, false, `Benign control ${label} must not flag overlay`);
      assert.equal(rep.risk_level, 'clean', `Benign control ${label} must be clean, got ${rep.risk_level}`);
    }

    // 2. Adversarial evasions (MUST STILL FLAG HIGH)
    const evasionCases = [
      ['white-text-before-black-box', '1 1 1 rg BT /F1 14 Tf 64 712 Td (SECRET-BEFORE-BOX) Tj ET\n0 0 0 rg 50 700 400 32 re f', ''],
      ['sandwich-second-black-box', '0 0 0 rg 50 700 400 32 re f\n1 1 1 rg BT /F1 14 Tf 64 712 Td (SECRET-SANDWICH) Tj ET\n0 0 0 rg 55 704 220 20 re f', ''],
      ['dark-on-dark-after-rect', '0 0 0 rg 50 700 400 32 re f\n0.1 0.1 0.1 rg BT /F1 14 Tf 64 712 Td (SECRET-DARK-ON-DARK) Tj ET', ''],
      ['invisible-3tr-white-after-rect', '0 0 0 rg 50 700 400 32 re f\n1 1 1 rg 3 Tr BT /F1 14 Tf 64 712 Td (SECRET-3TR) Tj ET', ''],
      ['stroked-1tr-white-after-rect', '0 0 0 rg 50 700 400 32 re f\n1 1 1 rg 1 Tr BT /F1 14 Tf 64 712 Td (SECRET-1TR) Tj ET', ''],
      ['fill-and-thick-stroke-2tr-after-rect', '0 g 0 0 220 80 re f\n0 G 5 w 1 g BT 2 Tr /F1 12 Tf 20 30 Td (SECRET-2TR) Tj ET', ''],
      ['zero-tz-white-after-rect', '0 g 0 0 220 80 re f\n1 g BT 0 Tz /F1 12 Tf 20 30 Td (SECRET-0TZ) Tj ET', ''],
      ['degenerate-singular-tm-after-rect', '0 g 0 0 220 80 re f\n1 g BT /F1 12 Tf 1 0 1 0 20 30 Tm (SECRET-SINGULAR-TM) Tj ET', ''],
      [
        'extgstate-ca0-white-after-rect',
        '0 g 0 0 220 80 re f\n/GS1 gs 1 g BT /F1 12 Tf 20 30 Td (SECRET-CA0) Tj ET',
        '2 0 obj << /Type /ExtGState /ca 0 >> endobj\n',
      ],
      [
        'extgstate-bm-multiply-after-rect',
        '0 g 0 0 220 80 re f\n/GS1 gs 1 g BT /F1 12 Tf 20 30 Td (SECRET-BM-MULT) Tj ET',
        '2 0 obj << /Type /ExtGState /BM /Multiply >> endobj\n',
      ],
      ['micro-font-white-after-rect', '0 0 0 rg 50 700 400 32 re f\n1 1 1 rg BT /F1 0.5 Tf 64 712 Td (SECRET-MICRO) Tj ET', ''],
      ['y-collapsed-tm-white-after-rect', '0 0 0 rg 50 700 400 32 re f\n1 1 1 rg BT /F1 12 Tf 1 0 0 0.001 64 712 Tm (SECRET-COLLAPSED) Tj ET', ''],
      ['mid-bt-color-switch-no-coalesce', '0 0 0 rg 50 700 400 32 re f\nBT /F1 12 Tf 64 712 Td 1 1 1 rg (Public ) Tj 0 0 0 rg (SECRET-HIDDEN) Tj ET', ''],
      ['separation-cs-1-scn-failsafe', '0 0 0 rg 50 700 400 32 re f\n/Separation cs 1 scn BT /F1 12 Tf 64 712 Td (SECRET-SEP-INK) Tj ET', ''],
      [
        'annot-over-white-text',
        '1 1 1 rg BT /F1 14 Tf 64 712 Td (SECRET-UNDER-ANNOT) Tj ET',
        '2 0 obj << /Type /Annot /Subtype /Square /Rect [50 700 300 732] /IC [0 0 0] >> endobj\n',
      ],
      [
        'cross-stream-black-overlay',
        '1 1 1 rg BT /F1 14 Tf 64 712 Td (SECRET-CROSS-STREAM) Tj ET',
        '2 0 obj << /Length 30 >>\nstream\n0 0 0 rg 50 700 300 32 re f\nendstream\nendobj\n',
      ],
    ];
    for (const [label, body, extra] of evasionCases) {
      const rep = auditPdfBuffer(wrapStream(body, extra));
      assert.equal(rep.signals.possible_overlay_redaction_risk, true, `Adversarial case ${label} must flag overlay risk`);
      assert.equal(rep.risk_level, 'high', `Adversarial case ${label} must be HIGH`);
    }

    // P1-01 regression: multi-stream /Contents [4 0 R 5 0 R] inherits 3 Tr from stream 4 into stream 5
    const multiStreamTrPdf = Buffer.from(
      '%PDF-1.7\n' +
        '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n' +
        '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n' +
        '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Contents [4 0 R 5 0 R] >> endobj\n' +
        '4 0 obj << /Length 10 >>\nstream\nBT 3 Tr ET\nendstream\nendobj\n' +
        '5 0 obj << /Length 62 >>\nstream\n0 g 0 0 220 80 re f\n1 g BT /F1 12 Tf 20 30 Td (TEST) Tj ET\nendstream\nendobj\n%%EOF\n',
      'latin1',
    );
    const multiTrRep = auditPdfBuffer(multiStreamTrPdf);
    assert.equal(multiTrRep.signals.possible_overlay_redaction_risk, true, 'Multi-stream /Contents 3 Tr inheritance must flag HIGH');
    assert.equal(multiTrRep.risk_level, 'high');

    // P1-03 regression: repeated color/font ops AND mid-word color switches preserve canary string matching
    const splitCanaryPdf = wrapStream('BT /F1 12 Tf 20 30 Td (Test ) Tj 0 g (D) Tj 0 g (oc) Tj ET');
    const splitCanaryRep = auditPdfBuffer(splitCanaryPdf, { canary: 'Test Doc' });
    assert.equal(splitCanaryRep.signals.canary_found_in_bytes, true, 'Repeated 0 g must not break canary coalescing');
    assert.equal(splitCanaryRep.risk_level, 'high');

    const switchCanaryPdf = wrapStream('BT /F1 12 Tf 20 30 Td 1 1 1 rg (Test ) Tj 0 0 0 rg (Doc) Tj ET');
    const switchCanaryRep = auditPdfBuffer(switchCanaryPdf, { canary: 'Test Doc' });
    assert.equal(switchCanaryRep.signals.canary_found_in_bytes, true, 'Mid-word color switch must still match canary via rawJoinedText');
    assert.equal(switchCanaryRep.risk_level, 'high');

    // P1-04 regression: indirect /Subtype 6 0 R -> /Image and >16 whitespace chars between /Subtype and /Image
    const indirectImgPdf = Buffer.from(
      '%PDF-1.7\n' +
        '1 0 obj << /Length 28 >>\nstream\nq 100 0 0 100 0 0 cm /Im1 Do Q\nendstream\nendobj\n' +
        '2 0 obj << /Type /XObject /Subtype 6 0 R /Width 2 /Height 2 /Length 4 >>\nstream\n\x00\x00\x00\x00\nendstream\nendobj\n' +
        '6 0 obj /Image endobj\n%%EOF\n',
      'latin1',
    );
    const indImgRep = auditPdfBuffer(indirectImgPdf);
    assert.equal(indImgRep.risk_level, 'low');
    assert.equal(indImgRep.signals.image_xobjects_count, 1);
    assert.equal(indImgRep.signals.image_only_unverified_without_ocr, true);

    const wideWsImgPdf = Buffer.from(
      '%PDF-1.7\n' +
        '1 0 obj << /Length 28 >>\nstream\nq 100 0 0 100 0 0 cm /Im1 Do Q\nendstream\nendobj\n' +
        '2 0 obj << /Type /XObject /Subtype                         /Image /Width 2 /Height 2 /Length 4 >>\nstream\n\x00\x00\x00\x00\nendstream\nendobj\n%%EOF\n',
      'latin1',
    );
    const wideWsRep = auditPdfBuffer(wideWsImgPdf);
    assert.equal(wideWsRep.risk_level, 'low');
    assert.equal(wideWsRep.signals.image_xobjects_count, 1);
    assert.equal(wideWsRep.signals.image_only_unverified_without_ocr, true);

    // R3 P1-01 regression: 2-page PDF sharing a dark header stream across pages must NOT cross-page FP HIGH
    const sharedHeaderTwoPagePdf = Buffer.from(
      '%PDF-1.7\n' +
        '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n' +
        '2 0 obj << /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >> endobj\n' +
        '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Contents [6 0 R 7 0 R] >> endobj\n' +
        '4 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Contents [6 0 R 8 0 R] >> endobj\n' +
        '6 0 obj << /Length 64 >>\nstream\n0 g 0 50 220 30 re f\n1 g BT /F1 12 Tf 20 60 Td (Summary) Tj ET\nendstream\nendobj\n' +
        '7 0 obj << /Length 42 >>\nstream\n0 g BT /F1 12 Tf 20 20 Td (Page 1) Tj ET\nendstream\nendobj\n' +
        '8 0 obj << /Length 42 >>\nstream\n0 g BT /F1 12 Tf 20 20 Td (Page 2) Tj ET\nendstream\nendobj\n%%EOF\n',
      'latin1',
    );
    const sharedHdrRep = auditPdfBuffer(sharedHeaderTwoPagePdf);
    assert.equal(sharedHdrRep.signals.possible_overlay_redaction_risk, false, 'Shared header across 2 pages must not cross-page FP');
    assert.equal(sharedHdrRep.risk_level, 'clean');

    // R3 P1-02 regression: unused /ExtGState /B (/ca 0.25) must NOT taint opaque /A (/ca 1) gs, while calling /B gs MUST flag HIGH
    const buildExtGsPdf = (gsInv) =>
      Buffer.from(
        '%PDF-1.7\n' +
          '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n' +
          '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n' +
          '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Resources << /ExtGState << /A << /ca 1 >> /B << /ca 0.25 >> >> >> /Contents 4 0 R >> endobj\n' +
          `4 0 obj << /Length ${69 + gsInv.length} >>\nstream\n${gsInv}\n0 g 0 0 220 80 re f\n1 g BT /F1 12 Tf 20 30 Td (Summary) Tj ET\nendstream\nendobj\n%%EOF\n`,
        'latin1',
      );
    const unusedBadExtRep = auditPdfBuffer(buildExtGsPdf('/A gs'));
    assert.equal(unusedBadExtRep.signals.possible_overlay_redaction_risk, false, 'Unused /B (/ca 0.25) must not taint opaque /A gs');
    assert.equal(unusedBadExtRep.risk_level, 'clean');
    const usedBadExtRep = auditPdfBuffer(buildExtGsPdf('/B gs'));
    assert.equal(usedBadExtRep.signals.possible_overlay_redaction_risk, true, 'Invoking /B (/ca 0.25) gs must flag HIGH');
    assert.equal(usedBadExtRep.risk_level, 'high');
    // R4 P1 regression: restoring opacity via `/B gs /A gs` must return clean, while sticky /BM /Multiply stays high
    const restoredExtRep = auditPdfBuffer(buildExtGsPdf('/B gs /A gs'));
    assert.equal(restoredExtRep.signals.possible_overlay_redaction_risk, false, '/B gs /A gs restores /ca 1 -> clean');
    assert.equal(restoredExtRep.risk_level, 'clean');
    const stickyBmPdf = Buffer.from(
      '%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n' +
        '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n' +
        '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Resources << /ExtGState << /A << /ca 1 >> /C << /ca 0.25 /BM /Multiply >> >> >> /Contents 4 0 R >> endobj\n' +
        '4 0 obj << /Length 80 >>\nstream\n/C gs /A gs\n0 g 0 0 220 80 re f\n1 g BT /F1 12 Tf 20 30 Td (Summary) Tj ET\nendstream\nendobj\n%%EOF\n',
      'latin1',
    );
    assert.equal(auditPdfBuffer(stickyBmPdf).risk_level, 'high', '/A (/ca 1) must not clear sticky /BM /Multiply from /C');

    // R4 P2 regression: 450 pages sharing one dark-banner /Contents stream must stay clean without burning MAX_OVERLAP_CHECKS
    const pageKids = Array.from({ length: 450 }, (_, idx) => `${idx + 4} 0 R`).join(' ');
    const pageObjs = Array.from(
      { length: 450 },
      (_, idx) => `${idx + 4} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Contents 3 0 R >> endobj\n`,
    ).join('');
    const manyPagePdf = Buffer.from(
      '%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n' +
        `2 0 obj << /Type /Pages /Kids [${pageKids}] /Count 450 >> endobj\n` +
        '3 0 obj << /Length 64 >>\nstream\n0 g 0 0 220 80 re f\n1 g BT /F1 12 Tf 20 30 Td (Summary) Tj ET\nendstream\nendobj\n' +
        pageObjs +
        '%%EOF\n',
      'latin1',
    );
    const manyPageRep = auditPdfBuffer(manyPagePdf);
    assert.equal(manyPageRep.risk_level, 'clean', '450-page shared banner must stay clean');
    assert.equal(manyPageRep.signals.uninspected_streams, 0, '450-page shared banner must not exhaust overlap budget');

    // 3. Non-OCR image-only PDF detection & SARIF SOPHON-PDF-006
    const imgOnlyPdf = Buffer.from(
      '%PDF-1.4\n' +
        '1 0 obj << /Length 30 >>\nstream\nq 200 0 0 200 72 500 cm /Im1 Do Q\nendstream\nendobj\n' +
        '2 0 obj << /Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length 12 >>\nstream\n\xf0\xf0\xf0\x14\x14\x14\x14\x14\x14\xf0\xf0\xf0\nendstream\nendobj\n' +
        '%%EOF\n',
      'latin1',
    );
    const imgRep = auditPdfBuffer(imgOnlyPdf);
    assert.equal(imgRep.risk_level, 'low');
    assert.equal(imgRep.signals.image_xobjects_count, 1);
    assert.equal(imgRep.signals.extracted_text_spans_count, 0);
    assert.equal(imgRep.signals.image_only_unverified_without_ocr, true);
    assert.ok(imgRep.findings.some((f) => /Image-only PDF detected/i.test(f)));

    // Flate-compressed image-only PDF (e.g. gs pdfimage24) + hex-obfuscated /Sub#74ype /Im#61ge
    const zImg = zlib.deflateSync(Buffer.from([240, 240, 240, 20, 20, 20]));
    const flateImgPdf = Buffer.concat([
      Buffer.from('%PDF-1.4\n1 0 obj << /Length 28 >>\nstream\nq 100 0 0 100 0 0 cm /Im1 Do Q\nendstream\nendobj\n', 'latin1'),
      Buffer.from(`2 0 obj << /Type /XObject /Sub#74ype /Im#61ge /Width 2 /Height 1 /Filter /FlateDecode /Length ${zImg.length} >>\nstream\n`, 'latin1'),
      zImg,
      Buffer.from('\nendstream\nendobj\n%%EOF\n', 'latin1'),
    ]);
    const flateImgRep = auditPdfBuffer(flateImgPdf);
    assert.equal(flateImgRep.risk_level, 'low');
    assert.equal(flateImgRep.signals.image_only_unverified_without_ocr, true);

    // JPEG /DCTDecode image-only PDF
    const dctImgPdf = Buffer.from(
      '%PDF-1.4\n1 0 obj << /Length 28 >>\nstream\nq 100 0 0 100 0 0 cm /Im1 Do Q\nendstream\nendobj\n' +
        '2 0 obj << /Type /XObject /Subtype /Image /Width 2 /Height 2 /Filter /DCTDecode /Length 4 >>\nstream\n\xff\xd8\xff\xd9\nendstream\nendobj\n%%EOF\n',
      'latin1',
    );
    const dctRep = auditPdfBuffer(dctImgPdf);
    assert.equal(dctRep.risk_level, 'low');
    assert.equal(dctRep.signals.uninspected_streams, 1);
    assert.equal(dctRep.signals.image_only_unverified_without_ocr, true);

    // Normal PDF with BOTH image logo and visible text -> NOT image-only -> CLEAN
    const imgWithTextPdf = Buffer.from(
      '%PDF-1.4\n1 0 obj << /Length 48 >>\nstream\nBT /F1 12 Tf 72 720 Td (Visible Document Text) Tj ET\nendstream\nendobj\n' +
        '2 0 obj << /Type /XObject /Subtype /Image /Width 2 /Height 2 /Length 4 >>\nstream\n\x00\x00\x00\x00\nendstream\nendobj\n%%EOF\n',
      'latin1',
    );
    const imgTextRep = auditPdfBuffer(imgWithTextPdf);
    assert.equal(imgTextRep.risk_level, 'clean');
    assert.equal(imgTextRep.signals.image_xobjects_count, 1);
    assert.equal(imgTextRep.signals.extracted_text_spans_count, 1);
    assert.equal(imgTextRep.signals.image_only_unverified_without_ocr, false);

    // Streamless dummy /Subtype /Image + comment spoof -> NOT image-only
    const dummyImgPdf = Buffer.from(
      '%PDF-1.4\n% /Subtype /Image\n1 0 obj << /Type /XObject /Subtype /Image /Width 10 /Height 10 >> endobj\n%%EOF\n',
      'latin1',
    );
    const dummyRep = auditPdfBuffer(dummyImgPdf);
    assert.equal(dummyRep.signals.image_xobjects_count, 0);
    assert.equal(dummyRep.signals.image_only_unverified_without_ocr, false);

    // Encrypted PDF with image stream -> NOT classified as image-only (text stream could be encrypted)
    const encImgPdf = Buffer.from(
      '%PDF-1.4\n1 0 obj << /Encrypt 9 0 R >> endobj\n' +
        '2 0 obj << /Type /XObject /Subtype /Image /Width 2 /Height 2 /Length 4 >>\nstream\n\x00\x00\x00\x00\nendstream\nendobj\n%%EOF\n',
      'latin1',
    );
    const encImgRep = auditPdfBuffer(encImgPdf);
    assert.equal(encImgRep.risk_level, 'medium');
    assert.equal(encImgRep.signals.image_only_unverified_without_ocr, false);

    // Image + uninspected non-image /ASCII85Decode stream -> NOT classified as image-only
    const a85ImgPdf = Buffer.from(
      '%PDF-1.4\n1 0 obj << /Filter /ASCII85Decode /Length 4 >>\nstream\n!!!!\nendstream\nendobj\n' +
        '2 0 obj << /Type /XObject /Subtype /Image /Width 2 /Height 2 /Length 4 >>\nstream\n\x00\x00\x00\x00\nendstream\nendobj\n%%EOF\n',
      'latin1',
    );
    const a85Rep = auditPdfBuffer(a85ImgPdf);
    assert.equal(a85Rep.risk_level, 'low');
    assert.equal(a85Rep.signals.uninspected_streams, 1);
    assert.equal(a85Rep.signals.image_only_unverified_without_ocr, false);

    // CLI exit codes & SARIF SOPHON-PDF-006 on image-only PDF
    const imgFile = path.join(dir, 'scanned-image-only.pdf');
    const sarifFile = path.join(dir, 'img-only.sarif');
    fs.writeFileSync(imgFile, imgOnlyPdf);
    const rHigh = spawnSync(process.execPath, [CLI, '--fail-on', 'high', '--sarif', sarifFile, imgFile], { encoding: 'utf8', env });
    assert.equal(rHigh.status, 0, `Default --fail-on high must pass image-only low PDF: ${rHigh.stderr}`);
    const rLow = spawnSync(process.execPath, [CLI, '--fail-on', 'low', imgFile], { encoding: 'utf8', env });
    assert.equal(rLow.status, 1, '--fail-on low must fail image-only unverified PDF');
    const sarif = JSON.parse(fs.readFileSync(sarifFile, 'utf8'));
    const pdf006 = sarif.runs[0].results.filter((x) => x.ruleId === 'SOPHON-PDF-006');
    assert.equal(pdf006.length, 1);
    assert.equal(pdf006[0].level, 'note');
    assert.match(pdf006[0].message.text, /Image-only PDF.*without OCR/i);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
