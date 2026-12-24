import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';

const CLI = path.resolve(process.cwd(), 'bin/audit-pdfs.mjs');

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
