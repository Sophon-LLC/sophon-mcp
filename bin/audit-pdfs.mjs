#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { auditPdfBuffer } from '../src/pdf-audit.mjs';

const SEVERITY_RANK = { clean: 0, low: 1, medium: 2, high: 3 };
const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', 'dist', 'build', '.next']);

const SARIF_RULES = [
  {
    id: 'SOPHON-PDF-001',
    name: 'PossibleOverlayRedactionLeak',
    shortDescription: { text: 'Possible visual black-box overlay over live PDF text' },
    fullDescription: {
      text: 'Positioned PDF text spans geometrically overlap a dark filled rectangle (grayscale/RGB/CMYK, ignoring <4pt table rules) or dark redaction annotation, indicating an insecure visual overlay leaving underlying text recoverable.',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-PDF-002',
    name: 'CanaryStringFoundInPdfBytes',
    shortDescription: { text: 'Sensitive canary string still present in PDF byte streams' },
    fullDescription: {
      text: 'The configured canary text was found in raw or FlateDecode-decompressed PDF streams despite intended redaction.',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-PDF-003',
    name: 'ResidualPdfMetadata',
    shortDescription: { text: 'Residual DocInfo or XMP metadata present in PDF' },
    fullDescription: {
      text: 'The PDF retains /Info dictionary keys (such as /Author, /Creator, /Producer) or embedded XMP metadata packets that may leak internal identities or tooling.',
    },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-PDF-004',
    name: 'IncrementalSaveHistory',
    shortDescription: { text: 'Multiple %%EOF markers indicate incremental save history' },
    fullDescription: {
      text: 'Incremental updates can retain prior pre-redaction revisions of objects inside the same PDF file.',
    },
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'SOPHON-PDF-005',
    name: 'InteractiveAnnotationsOrForms',
    shortDescription: { text: 'Unflattened annotations, AcroForm fields, or optional content layers' },
    fullDescription: {
      text: 'Annotations, form fields, or optional content groups may preserve hidden review notes or unflattened values.',
    },
    defaultConfiguration: { level: 'note' },
  },
  {
    id: 'SOPHON-PDF-006',
    name: 'StaticAuditCoverageCaveat',
    shortDescription: { text: 'Encrypted or non-FlateDecode PDF content could not be statically decoded' },
    fullDescription: {
      text: 'Static byte-level auditing cannot inspect encrypted payloads, non-FlateDecode filters, or rasterized image text without OCR.',
    },
    defaultConfiguration: { level: 'note' },
  },
];

function buildSarifLog(results) {
  const sarifResults = [];
  for (const r of results) {
    const uri = path.relative(process.cwd(), path.resolve(r.file)).split(path.sep).join('/') || path.basename(r.file);
    const sig = r.signals || {};
    const emit = (ruleId, level, text) => {
      sarifResults.push({
        ruleId,
        level,
        message: { text },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri },
            },
          },
        ],
      });
    };
    if (sig.canary_found_in_bytes) {
      emit('SOPHON-PDF-002', 'error', `Canary string detected in PDF bytes for ${uri}.`);
    }
    if (sig.possible_overlay_redaction_risk) {
      emit(
        'SOPHON-PDF-001',
        'error',
        `Potential fake black-box redaction overlay detected (positioned text overlaps dark rectangle/annotation) in ${uri}.`
      );
    }
    if (Object.keys(sig.info_metadata || {}).length > 0 || sig.has_xmp_metadata) {
      const keys = Object.keys(sig.info_metadata || {});
      const detail = keys.length > 0 ? ` (${keys.join(', ')})` : '';
      emit('SOPHON-PDF-003', 'warning', `Residual DocInfo/XMP metadata${detail} present in ${uri}.`);
    }
    if (sig.incremental_updates || (sig.eof_markers || 0) > 1) {
      emit(
        'SOPHON-PDF-004',
        'warning',
        `Multiple %%EOF markers (${sig.eof_markers}) indicate incremental-save revision history in ${uri}.`
      );
    }
    if (sig.has_annotations || sig.has_acroform || sig.has_optional_content_layers || (sig.annotation_contents_count || 0) > 0) {
      const cnt = sig.annotation_contents_count || 0;
      const lvl = cnt > 0 ? 'warning' : 'note';
      const extra = cnt > 0 ? ` (${cnt} non-empty annotation /Contents string(s))` : '';
      emit('SOPHON-PDF-005', lvl, `Unflattened annotations, AcroForm fields, or optional content layers present${extra} in ${uri}.`);
    }
    if (sig.is_encrypted || (sig.uninspected_streams || 0) > 0) {
      emit(
        'SOPHON-PDF-006',
        'note',
        `Encrypted or non-FlateDecode streams limited static byte-level inspection of ${uri}.`
      );
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'sophon-pdf-audit',
            informationUri: 'https://github.com/Sophon-LLC/sophon-mcp',
            rules: SARIF_RULES,
          },
        },
        results: sarifResults,
      },
    ],
  };
}

function parseArgs(argv) {
  const opts = {
    failOn: 'high',
    canary: '',
    json: false,
    summaryFile: '',
    sarifFile: '',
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
    } else if (a === '--sarif' && argv[i + 1]) {
      opts.sarifFile = argv[++i];
    } else if (a.startsWith('--sarif=')) {
      opts.sarifFile = a.slice('--sarif='.length);
    } else if (a === '--json') {
      opts.json = true;
    } else if (a === '-h' || a === '--help') {
      console.log(
        'Usage: sophon-pdf-audit [--fail-on high|medium|low|none] [--canary TEXT] [--json] [--sarif PATH] [--summary-file PATH] <file-or-dir...>'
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

  if (opts.sarifFile) {
    const sarif = buildSarifLog(results);
    fs.writeFileSync(opts.sarifFile, JSON.stringify(sarif, null, 2) + '\n', 'utf8');
  }

  if (process.env.GITHUB_OUTPUT) {
    const outLines = [
      `checked-count=${results.length}`,
      `failed-count=${failedCount}`,
      `highest-risk=${highestRisk}`,
    ];
    if (opts.sarifFile) {
      outLines.push(`sarif-file=${opts.sarifFile}`);
    }
    fs.appendFileSync(process.env.GITHUB_OUTPUT, outLines.join('\n') + '\n', 'utf8');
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
