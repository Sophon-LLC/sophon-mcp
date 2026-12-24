#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { auditPdfBuffer } from '../src/pdf-audit.mjs';

const SEVERITY_RANK = { clean: 0, low: 1, medium: 2, high: 3 };
const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', 'dist', 'build', '.next']);

function parseArgs(argv) {
  const opts = {
    failOn: 'high',
    canary: '',
    json: false,
    summaryFile: '',
    targets: [],
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--fail-on' && argv[i + 1]) {
      opts.failOn = argv[++i].toLowerCase();
    } else if (a.startsWith('--fail-on=')) {
      opts.failOn = a.slice('--fail-on='.length).toLowerCase();
    } else if (a === '--canary' && argv[i + 1]) {
      opts.canary = argv[++i];
    } else if (a.startsWith('--canary=')) {
      opts.canary = a.slice('--canary='.length);
    } else if (a === '--summary-file' && argv[i + 1]) {
      opts.summaryFile = argv[++i];
    } else if (a.startsWith('--summary-file=')) {
      opts.summaryFile = a.slice('--summary-file='.length);
    } else if (a === '--json') {
      opts.json = true;
    } else if (a === '-h' || a === '--help') {
      console.log(
        'Usage: sophon-pdf-audit [--fail-on high|medium|low|none] [--canary TEXT] [--json] [--summary-file PATH] <file-or-dir...>'
      );
      process.exit(0);
    } else if (!a.startsWith('-')) {
      opts.targets.push(a);
    }
  }
  if (!['none', 'low', 'medium', 'high'].includes(opts.failOn)) {
    console.error(`Invalid --fail-on level: ${opts.failOn} (expected high, medium, low, or none)`);
    process.exit(2);
  }
  if (opts.targets.length === 0) {
    opts.targets.push('.');
  }
  return opts;
}

function collectPdfs(targetPath, out) {
  if (!fs.existsSync(targetPath)) return;
  const st = fs.statSync(targetPath);
  if (st.isFile()) {
    if (targetPath.toLowerCase().endsWith('.pdf')) {
      out.push(targetPath);
    }
    return;
  }
  if (!st.isDirectory()) return;
  for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      collectPdfs(path.join(targetPath, entry.name), out);
    } else if (entry.isFile() && entry.name.toLowerCase().endsWith('.pdf')) {
      out.push(path.join(targetPath, entry.name));
    }
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const pdfFiles = [];
  for (const t of opts.targets) {
    collectPdfs(t, pdfFiles);
  }
  const uniqueFiles = [...new Set(pdfFiles)].sort();
  const threshold = opts.failOn === 'none' ? 99 : SEVERITY_RANK[opts.failOn];

  const results = [];
  let highestRank = 0;
  let failedCount = 0;

  for (const file of uniqueFiles) {
    const buf = fs.readFileSync(file);
    const audit = auditPdfBuffer(buf, opts.canary ? { canary: opts.canary } : {});
    const rank = SEVERITY_RANK[audit.risk_level] ?? 0;
    if (rank > highestRank) highestRank = rank;
    const failed = rank >= threshold;
    if (failed) failedCount += 1;
    results.push({ file, failed, ...audit });
  }

  const highestRisk = Object.keys(SEVERITY_RANK).find((k) => SEVERITY_RANK[k] === highestRank) || 'clean';
  const payload = {
    checked_count: results.length,
    failed_count: failedCount,
    fail_on: opts.failOn,
    highest_risk: highestRisk,
    results,
  };

  if (opts.summaryFile) {
    const lines = [
      '### Sophon PDF Redaction & Metadata Audit',
      '',
      `- **PDFs audited:** ${results.length}`,
      `- **Highest risk level:** \`${highestRisk}\` (gate: \`${opts.failOn}\`)`,
      `- **Files exceeding gate:** ${failedCount}`,
      '',
    ];
    if (results.length > 0) {
      lines.push('| File | Risk | Findings |');
      lines.push('| :--- | :---: | :--- |');
      for (const r of results) {
        const summary = r.findings.length > 0 ? r.findings[0].replace(/\|/g, '\\|') : 'No static issues detected';
        lines.push(`| \`${r.file}\` | \`${r.risk_level}\` | ${summary} |`);
      }
      lines.push('');
    }
    lines.push('_Read-only offline static audit (`@sophon-llc/sophon-mcp`). Does not perform OCR or modify files._');
    fs.appendFileSync(opts.summaryFile, lines.join('\n') + '\n', 'utf8');
  }

  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(
      process.env.GITHUB_OUTPUT,
      `checked-count=${results.length}\nfailed-count=${failedCount}\nhighest-risk=${highestRisk}\n`,
      'utf8'
    );
  }

  if (opts.json) {
    console.log(JSON.stringify(payload, null, 2));
  } else if (results.length === 0) {
    console.log('sophon-pdf-audit: 0 PDF files found.');
  } else {
    for (const r of results) {
      const icon = r.failed ? 'FAIL' : 'OK  ';
      console.log(`[${icon}] ${r.risk_level.toUpperCase().padEnd(6)} ${r.file} (${r.findings.length} finding(s))`);
      for (const f of r.findings) {
        console.log(`       - ${f}`);
      }
    }
    console.log(`Summary: checked=${results.length} failed=${failedCount} highest_risk=${highestRisk} gate=${opts.failOn}`);
  }

  process.exit(failedCount > 0 ? 1 : 0);
}

main();
