#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { auditPdfBuffer } from '../src/pdf-audit.mjs';
import { handleStandaloneVersionFlag } from '../src/cli-meta.mjs';

const _cliVersionExit = handleStandaloneVersionFlag(process.argv.slice(2), 'sophon-pdf-audit');
if (_cliVersionExit !== null) process.exit(_cliVersionExit);

const SEVERITY_RANK = { clean: 0, low: 1, medium: 2, high: 3 };
const MAX_PDF_BYTES = 5 * 1024 * 1024;
const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', 'dist', 'build', '.next']);

const SARIF_RULES = [
  {
    id: 'SOPHON-PDF-001',
    name: 'PossibleOverlayRedactionLeak',
    shortDescription: { text: 'Possible visual black-box overlay over live PDF text' },
    fullDescription: {
      text: 'Positioned PDF text spans (literal or hex-encoded) geometrically overlap a dark filled rectangle (grayscale/RGB/CMYK, ignoring <4pt table rules) or dark redaction annotation, indicating an insecure visual overlay leaving underlying text recoverable.',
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
      text: 'The PDF retains /Info dictionary keys (literal or hex UTF-16BE, including inside compressed /ObjStm streams) or embedded XMP metadata packets that may leak internal identities or tooling.',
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
    shortDescription: { text: 'Encrypted, non-FlateDecode, invalid, or cap-exceeded PDF content could not be fully audited' },
    fullDescription: {
      text: 'Static byte-level auditing cannot inspect encrypted payloads, non-FlateDecode filters, files exceeding static safety caps, invalid PDFs, or rasterized image text without OCR.',
    },
    defaultConfiguration: { level: 'note' },
  },
];

function displayRelPath(filePath) {
  const rel = path.relative(process.cwd(), path.resolve(filePath));
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    return path.basename(filePath);
  }
  return rel.split(path.sep).join('/');
}

const INVISIBLE_DISPLAY_RE =
  /[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f]|[\udb40][\udc00-\udc7f]/g;

function stripInvisibleForDisplay(str) {
  return String(str || '').replace(INVISIBLE_DISPLAY_RE, '');
}

function escapeMarkdownCell(str) {
  return stripInvisibleForDisplay(str)
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .replace(/`/g, '\\`')
    .replace(/\|/g, '\\|');
}

function escapeMarkdownCode(str) {
  return stripInvisibleForDisplay(str).replace(/[`|<>\[\]&]/g, '_');
}

function safeSarifUri(filePath) {
  return displayRelPath(filePath)
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
}

function buildSarifLog(results) {
  const sarifResults = [];
  for (const r of results) {
    const uri = safeSarifUri(r.file);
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
    if (
      sig.is_encrypted ||
      sig.is_invalid_or_unreadable ||
      (sig.uninspected_streams || 0) > 0 ||
      sig.image_only_unverified_without_ocr
    ) {
      const reason = sig.invalid_reason
        ? `Could not statically inspect ${uri}: ${sig.invalid_reason}`
        : sig.is_encrypted
          ? `Encrypted PDF limited static byte-level inspection of ${uri}.`
          : sig.image_only_unverified_without_ocr
            ? `Image-only PDF (${sig.image_xobjects_count || 1} image stream(s), 0 extractable text spans) cannot be verified without OCR for ${uri}.`
            : `Non-FlateDecode streams or static audit safety caps limited inspection of ${uri}.`;
      const level = sig.is_invalid_or_unreadable ? 'error' : sig.is_encrypted ? 'warning' : 'note';
      emit('SOPHON-PDF-006', level, reason);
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

function usageText() {
  return 'Usage: sophon-pdf-audit [--fail-on high|medium|low|none] [--canary TEXT] [--json] [--sarif PATH] [--summary-file PATH] [--allow-empty] <file-or-dir...>';
}

function requireFlagValue(argv, i, flagName) {
  const next = argv[i + 1];
  if (next === undefined || next.startsWith('-')) {
    console.error(`Missing value for option: ${flagName}`);
    process.exit(2);
  }
  return next;
}

function parseArgs(argv) {
  const opts = {
    failOn: 'high',
    canary: '',
    json: false,
    allowEmpty: false,
    summaryFile: '',
    sarifFile: '',
    targets: [],
  };
  let endOfOpts = false;
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (endOfOpts) {
      opts.targets.push(a);
      continue;
    }
    if (a === '--') {
      endOfOpts = true;
    } else if (a === '--fail-on') {
      opts.failOn = requireFlagValue(argv, i, '--fail-on').toLowerCase();
      i += 1;
    } else if (a.startsWith('--fail-on=')) {
      opts.failOn = a.slice('--fail-on='.length).toLowerCase();
    } else if (a === '--canary') {
      opts.canary = requireFlagValue(argv, i, '--canary');
      i += 1;
    } else if (a.startsWith('--canary=')) {
      opts.canary = a.slice('--canary='.length);
    } else if (a === '--summary-file') {
      opts.summaryFile = requireFlagValue(argv, i, '--summary-file');
      i += 1;
    } else if (a.startsWith('--summary-file=')) {
      const val = a.slice('--summary-file='.length);
      if (!val) {
        console.error('Missing value for option: --summary-file');
        process.exit(2);
      }
      opts.summaryFile = val;
    } else if (a === '--sarif') {
      opts.sarifFile = requireFlagValue(argv, i, '--sarif');
      i += 1;
    } else if (a.startsWith('--sarif=')) {
      const val = a.slice('--sarif='.length);
      if (!val) {
        console.error('Missing value for option: --sarif');
        process.exit(2);
      }
      opts.sarifFile = val;
    } else if (a === '--json') {
      opts.json = true;
    } else if (a === '--allow-empty') {
      opts.allowEmpty = true;
    } else if ((a === '-h' || a === '--help') && argv.length === 1) {
      console.log(usageText());
      process.exit(0);
    } else if (a.startsWith('-')) {
      console.error(`Unknown option: ${a}\n${usageText()}`);
      process.exit(2);
    } else {
      opts.targets.push(a);
    }
  }
  if (!['none', 'low', 'medium', 'high'].includes(opts.failOn)) {
    console.error(`Invalid --fail-on level: ${opts.failOn} (expected high, medium, low, or none)`);
    process.exit(2);
  }
  if (opts.sarifFile && /[\r\n]/.test(opts.sarifFile)) {
    console.error('Invalid --sarif path: must not contain CR/LF newline characters.');
    process.exit(2);
  }
  if (opts.summaryFile && /[\r\n]/.test(opts.summaryFile)) {
    console.error('Invalid --summary-file path: must not contain CR/LF newline characters.');
    process.exit(2);
  }
  if (opts.targets.length === 0) {
    console.error(`Missing <file-or-dir> target.\n${usageText()}`);
    process.exit(2);
  }
  return opts;
}

function collectPdfs(targetPath, out, isExplicitTarget = false) {
  let st;
  try {
    st = fs.statSync(targetPath);
  } catch (err) {
    if (isExplicitTarget) {
      console.error(`Cannot access target '${targetPath}': ${err.message}`);
      process.exit(2);
    }
    return;
  }
  if (st.isFile()) {
    if (targetPath.toLowerCase().endsWith('.pdf')) {
      out.push(targetPath);
    } else if (isExplicitTarget) {
      console.error(`Explicit target is not a .pdf file: ${targetPath}`);
      process.exit(2);
    }
    return;
  }
  if (!st.isDirectory()) {
    if (isExplicitTarget) {
      console.error(`Unsupported target type: ${targetPath}`);
      process.exit(2);
    }
    return;
  }
  let entries;
  try {
    entries = fs.readdirSync(targetPath, { withFileTypes: true });
  } catch (err) {
    console.error(`Cannot read directory '${targetPath}': ${err.message}`);
    process.exit(2);
  }
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      collectPdfs(path.join(targetPath, entry.name), out, false);
    } else if (entry.isFile() && entry.name.toLowerCase().endsWith('.pdf')) {
      out.push(path.join(targetPath, entry.name));
    }
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const pdfFiles = [];
  for (const t of opts.targets) {
    collectPdfs(t, pdfFiles, true);
  }
  const uniqueFiles = [...new Set(pdfFiles)].sort();
  if (uniqueFiles.length === 0 && !opts.allowEmpty) {
    console.error('sophon-pdf-audit: 0 PDF files found under target path(s). Pass --allow-empty to permit empty directories.');
    process.exit(2);
  }
  const threshold = opts.failOn === 'none' ? 99 : SEVERITY_RANK[opts.failOn];

  const results = [];
  let highestRank = 0;
  let failedCount = 0;
  let hadInputError = false;

  for (const file of uniqueFiles) {
    let audit;
    let invalidReason = '';
    try {
      const st = fs.statSync(file);
      if (st.size === 0) {
        invalidReason = '0-byte file (not a valid PDF)';
      } else if (st.size > MAX_PDF_BYTES) {
        invalidReason = `exceeds static audit limit of ${MAX_PDF_BYTES} bytes (${st.size} bytes)`;
      } else {
        const buf = fs.readFileSync(file);
        audit = auditPdfBuffer(buf, opts.canary ? { canary: opts.canary } : {});
        if (audit.risk_level === 'invalid') {
          invalidReason = (audit.findings && audit.findings[0]) || 'missing %PDF- header (not a valid PDF)';
        }
      }
    } catch (err) {
      invalidReason = err && err.code ? `read error (${err.code})` : (err && err.message ? err.message : String(err));
    }

    if (invalidReason) {
      hadInputError = true;
      console.error(`[ERROR] INVALID ${file}: ${invalidReason}`);
      results.push({
        file,
        failed: true,
        risk_level: 'invalid',
        findings: [invalidReason],
        signals: { is_invalid_or_unreadable: true, invalid_reason: invalidReason },
      });
      continue;
    }

    const rank = SEVERITY_RANK[audit.risk_level] ?? 0;
    if (rank > highestRank) highestRank = rank;
    const failed = rank >= threshold;
    if (failed) failedCount += 1;
    results.push({ file, failed, ...audit });
  }

  const highestRisk =
    hadInputError && highestRank === 0
      ? 'invalid'
      : Object.keys(SEVERITY_RANK).find((k) => SEVERITY_RANK[k] === highestRank) || 'clean';
  const payload = {
    checked_count: results.length,
    failed_count: failedCount,
    error_count: results.filter((r) => r.risk_level === 'invalid').length,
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
        const safeFile = escapeMarkdownCode(displayRelPath(r.file));
        const summary = r.findings.length > 0 ? escapeMarkdownCell(r.findings[0]) : 'No static issues detected';
        lines.push(`| \`${safeFile}\` | \`${escapeMarkdownCode(r.risk_level)}\` | ${summary} |`);
      }
      lines.push('');
    }
    lines.push('_Read-only offline static audit (`Sophon-LLC/sophon-mcp` · `sophon-pdf-audit`). Does not perform OCR or modify files._');
    try {
      fs.appendFileSync(opts.summaryFile, lines.join('\n') + '\n', 'utf8');
    } catch (err) {
      console.error(`Failed to write --summary-file '${opts.summaryFile}': ${err.message}`);
      process.exit(2);
    }
  }

  if (opts.sarifFile) {
    const sarif = buildSarifLog(results);
    try {
      fs.writeFileSync(opts.sarifFile, JSON.stringify(sarif, null, 2) + '\n', 'utf8');
    } catch (err) {
      console.error(`Failed to write --sarif '${opts.sarifFile}': ${err.message}`);
      process.exit(2);
    }
  }

  if (process.env.GITHUB_OUTPUT) {
    const outLines = [
      `checked-count=${results.length}`,
      `failed-count=${failedCount}`,
      `highest-risk=${highestRisk}`,
    ];
    if (opts.sarifFile) {
      outLines.push(`sarif-file=${opts.sarifFile.replace(/[\r\n]/g, '')}`);
    }
    try {
      fs.appendFileSync(process.env.GITHUB_OUTPUT, outLines.join('\n') + '\n', 'utf8');
    } catch (err) {
      console.error(`Failed to write GITHUB_OUTPUT '${process.env.GITHUB_OUTPUT}': ${err.message}`);
      process.exit(2);
    }
  }

  if (opts.json) {
    console.log(JSON.stringify(payload, null, 2));
  } else if (results.length === 0) {
    console.log('sophon-pdf-audit: 0 PDF files found (--allow-empty).');
  } else {
    for (const r of results) {
      if (r.risk_level === 'invalid') continue;
      const icon = r.failed ? 'FAIL' : 'OK  ';
      console.log(`[${icon}] ${r.risk_level.toUpperCase().padEnd(6)} ${r.file} (${r.findings.length} finding(s))`);
      for (const f of r.findings) {
        console.log(`       - ${f}`);
      }
    }
    console.log(
      `Summary: checked=${results.length} failed=${failedCount} errors=${payload.error_count} highest_risk=${highestRisk} gate=${opts.failOn}`
    );
  }

  if (hadInputError) process.exit(2);
  process.exit(failedCount > 0 ? 1 : 0);
}

main();
