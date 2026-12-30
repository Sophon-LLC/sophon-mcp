#!/usr/bin/env node
/**
 * sophon-doc-injection-scan — Zero-dependency Layer-Aware OOXML & PDF Prompt-Injection & Concealment Firewall CLI
 * Scans visible AND visually concealed / hidden layers of .docx, .xlsx, .pptx, and .pdf files
 * offline with guaranteed zero-reinjection defanged output, OASIS SARIF 2.1.0, Markdown summary,
 * and GitHub Actions GITHUB_OUTPUT support.
 *
 * Exit codes:
 *   0  Passed under --fail-on threshold
 *   1  One or more documents breached --fail-on threshold
 *   2  Usage error, missing/unreadable/invalid document, or fail-closed archive rejection
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  scanDocumentPromptInjectionBuffer,
  defangUntrustedText,
  defangAnchor,
  MAX_OOXML_BYTES,
  MAX_PDF_BYTES,
  INJECTION_ENGINE_VERSION,
  SARIF_INJECTION_RULES,
} from '../src/doc-injection.mjs';
import { compareCodepoints } from '../src/ooxml-verify.mjs';
import { handleStandaloneVersionFlag } from '../src/cli-meta.mjs';

const _cliVersionExit = handleStandaloneVersionFlag(process.argv.slice(2), 'sophon-doc-injection-scan');
if (_cliVersionExit !== null) process.exit(_cliVersionExit);

const DOC_EXT_RE = /\.(docx|xlsx|pptx|docm|xlsm|pptm|pdf)$/i;
const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', 'dist', 'build', '.next']);
const RISK_RANK = { clean: 0, low: 1, medium: 2, high: 3, invalid: 4 };
const MAX_DOC_BYTES = Math.max(MAX_OOXML_BYTES, MAX_PDF_BYTES);

const USAGE = `sophon-doc-injection-scan v${INJECTION_ENGINE_VERSION} — Offline Layer-Aware OOXML & PDF Prompt-Injection Firewall CLI

Usage:
  sophon-doc-injection-scan [options] <file-or-dir...>

Options:
  --fail-on <LEVEL>          Fail threshold: high (default), medium, low, concealed, hidden, or none
  --max-tokens <N>           Token budget per file (100..16000, default 2000)
  --include-hidden           Include defanged surrounding context for concealed/hidden layers
  --sarif <PATH>             Write OASIS SARIF 2.1.0 report (defanged previews only)
  --summary-file <PATH>      Append Markdown summary table (e.g. $GITHUB_STEP_SUMMARY)
  --allow-empty              Exit 0 when target directories contain 0 matching documents
  --json                     Emit machine-readable JSON (default)
  -h, --help                 Show this help (only when passed alone)
`;

function wellFormed(str) {
  const s = String(str === undefined || str === null ? '' : str);
  return typeof s.toWellFormed === 'function' ? s.toWellFormed() : s;
}

function displayRelPath(filePath) {
  const rel = path.relative(process.cwd(), path.resolve(filePath));
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    return path.basename(filePath);
  }
  return rel.split(path.sep).join('/');
}

function safeSarifUri(filePath) {
  return displayRelPath(filePath)
    .split('/')
    .map((seg) => encodeURIComponent(seg).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase()))
    .join('/');
}

function stripInvisibleForDisplay(str) {
  const out = [];
  for (const ch of wellFormed(str)) {
    const cp = ch.codePointAt(0);
    if (
      (cp >= 0xe0000 && cp <= 0xe007f) ||
      (cp >= 0xfe00 && cp <= 0xfe0f) ||
      (cp >= 0xe0100 && cp <= 0xe01ef) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x2060 && cp <= 0x2064) ||
      cp === 0x061c ||
      cp === 0x00ad ||
      cp === 0x034f ||
      cp === 0x180e ||
      cp === 0xfeff ||
      cp === 0x2028 ||
      cp === 0x2029 ||
      (cp >= 0x80 && cp <= 0x9f)
    ) {
      continue;
    }
    if (cp < 0x20 || cp === 0x7f) out.push('_');
    else out.push(ch);
  }
  return out.join('');
}

function escapeMarkdownCode(str) {
  return stripInvisibleForDisplay(str).replace(/[`|<>\[\]&]/g, '_');
}

function buildSarifLog(entries) {
  const sarifResults = [];
  for (const { filePath, sarifRes } of entries) {
    const uri = safeSarifUri(filePath);
    for (const item of sarifRes.findings || []) {
      if (!item || !item.rule_id) continue;
      const level = item.severity === 'high' ? 'error' : item.severity === 'medium' ? 'warning' : 'note';
      const layerTag = item.concealed_visual
        ? `CONCEALED VISUAL (${item.layer})`
        : item.hidden_layer
          ? `HIDDEN LAYER (${item.layer})`
          : item.layer;
      const safeAnchor = defangAnchor(item.anchor || '');
      const safePreview = defangUntrustedText(item.defanged_preview || '', 120);
      const msg = `[${item.finding_id} · ${layerTag} · ${safeAnchor}] ${item.kind}: ${safePreview}`;
      sarifResults.push({
        ruleId: item.rule_id,
        level,
        message: { text: msg },
        locations: [{ physicalLocation: { artifactLocation: { uri } } }],
      });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'sophon-doc-injection-scan',
            version: INJECTION_ENGINE_VERSION,
            informationUri: 'https://github.com/Sophon-LLC/sophon-mcp',
            rules: SARIF_INJECTION_RULES,
          },
        },
        results: sarifResults,
      },
    ],
  };
}

function parseArgs(argv) {
  if (argv.length === 1 && (argv[0] === '-h' || argv[0] === '--help')) {
    return { help: true };
  }
  const opts = {
    targets: [],
    failOn: 'high',
    maxTokens: undefined,
    includeHidden: false,
    sarifFile: '',
    summaryFile: '',
    allowEmpty: false,
    asJson: true,
  };
  let endOfOpts = false;
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!endOfOpts && a === '--') {
      endOfOpts = true;
      continue;
    }
    if (!endOfOpts && a.startsWith('-')) {
      if (a === '-h' || a === '--help') {
        return { error: '-h/--help cannot be combined with targets or other options.' };
      }
      if (a === '--fail-on' || a.startsWith('--fail-on=')) {
        const v = (a.includes('=') ? a.slice('--fail-on='.length) : argv[++i] || '').toLowerCase();
        if (!['high', 'medium', 'low', 'concealed', 'hidden', 'none'].includes(v)) {
          return { error: '--fail-on must be one of: high, medium, low, concealed, hidden, none.' };
        }
        opts.failOn = v;
      } else if (a === '--max-tokens' || a.startsWith('--max-tokens=')) {
        const v = a.includes('=') ? a.slice('--max-tokens='.length) : argv[++i];
        if (!v || !/^[0-9]+$/.test(v.trim())) {
          return { error: '--max-tokens must be an integer between 100 and 16000.' };
        }
        const n = Number(v.trim());
        if (!Number.isInteger(n) || n < 100 || n > 16000) {
          return { error: '--max-tokens must be an integer between 100 and 16000.' };
        }
        opts.maxTokens = n;
      } else if (a === '--sarif' || a.startsWith('--sarif=')) {
        const v = a.includes('=') ? a.slice('--sarif='.length) : argv[++i];
        if (!v || /[\r\n]/.test(v) || (!a.includes('=') && v.startsWith('-'))) {
          return { error: 'Invalid --sarif path.' };
        }
        opts.sarifFile = v;
      } else if (a === '--summary-file' || a.startsWith('--summary-file=')) {
        const v = a.includes('=') ? a.slice('--summary-file='.length) : argv[++i];
        if (!v || /[\r\n]/.test(v) || (!a.includes('=') && v.startsWith('-'))) {
          return { error: 'Invalid --summary-file path.' };
        }
        opts.summaryFile = v;
      } else if (a === '--include-hidden') {
        opts.includeHidden = true;
      } else if (a === '--allow-empty') {
        opts.allowEmpty = true;
      } else if (a === '--json') {
        opts.asJson = true;
      } else {
        return { error: `Unknown option: ${a}` };
      }
    } else {
      opts.targets.push(a);
    }
  }
  if (opts.targets.length === 0) {
    return { error: 'Missing <file-or-dir> target (.docx/.xlsx/.pptx/.pdf).' };
  }
  return opts;
}

function collectFiles(targets) {
  const files = [];
  const seen = new Set();
  let hadDirectory = false;

  const walk = (rawPath, explicit) => {
    const resolved = path.resolve(rawPath);
    let st;
    try {
      st = fs.statSync(resolved);
    } catch (err) {
      process.stderr.write(`sophon-doc-injection-scan: Cannot access target '${rawPath}': ${err.code || err.message}\n`);
      process.exit(2);
    }
    if (st.isFile()) {
      if (explicit || DOC_EXT_RE.test(resolved)) {
        if (!seen.has(resolved)) {
          seen.add(resolved);
          files.push({ displayPath: rawPath, resolved, size: st.size });
        }
      }
      return;
    }
    if (st.isDirectory()) {
      hadDirectory = true;
      let entries;
      try {
        entries = fs.readdirSync(resolved, { withFileTypes: true });
      } catch (err) {
        process.stderr.write(`sophon-doc-injection-scan: Cannot read directory '${rawPath}': ${err.code || err.message}\n`);
        process.exit(2);
      }
      entries.sort((a, b) => compareCodepoints(a.name, b.name));
      for (const entry of entries) {
        if (entry.isDirectory()) {
          if (SKIP_DIRS.has(entry.name)) continue;
          walk(path.join(rawPath, entry.name), false);
        } else if (entry.isFile() && DOC_EXT_RE.test(entry.name)) {
          walk(path.join(rawPath, entry.name), false);
        }
      }
      return;
    }
    process.stderr.write(`sophon-doc-injection-scan: Path is not a regular file or directory: ${resolved}\n`);
    process.exit(2);
  };

  for (const t of targets) walk(t, true);
  return { files, hadDirectory };
}

function writeGithubOutput(checkedCount, failedCount, highestRisk, sarifFile) {
  const ghOut = process.env.GITHUB_OUTPUT;
  if (!ghOut) return;
  const lines = [
    `checked-count=${checkedCount}`,
    `failed-count=${failedCount}`,
    `highest-risk=${highestRisk}`,
  ];
  if (sarifFile) lines.push(`sarif-file=${sarifFile}`);
  try {
    fs.appendFileSync(ghOut, lines.join('\n') + '\n', 'utf8');
  } catch (err) {
    process.stderr.write(`sophon-doc-injection-scan: Cannot append GITHUB_OUTPUT '${ghOut}': ${err.code || err.message}\n`);
    process.exit(2);
  }
}

function isBreached(res, failOn) {
  const sum = res.summary || {};
  return (
    (failOn === 'high' && sum.high_count > 0) ||
    (failOn === 'medium' && (sum.high_count > 0 || sum.medium_count > 0)) ||
    (failOn === 'low' && sum.total_findings > 0) ||
    (failOn === 'concealed' && sum.concealed_visual_findings > 0) ||
    (failOn === 'hidden' && sum.hidden_layer_findings > 0)
  );
}

const parsed = parseArgs(process.argv.slice(2));
if (parsed.help) {
  process.stdout.write(USAGE);
  process.exit(0);
}
if (parsed.error) {
  process.stderr.write(`sophon-doc-injection-scan: ${parsed.error}\n`);
  process.exit(2);
}

const { files, hadDirectory } = collectFiles(parsed.targets);

if (files.length === 0) {
  if (parsed.sarifFile) {
    try {
      fs.writeFileSync(parsed.sarifFile, JSON.stringify(buildSarifLog([]), null, 2) + '\n', 'utf8');
    } catch (err) {
      process.stderr.write(`sophon-doc-injection-scan: Cannot write SARIF '${parsed.sarifFile}': ${err.code || err.message}\n`);
      process.exit(2);
    }
  }
  if (parsed.allowEmpty) {
    const emptyPayload = {
      engine_version: INJECTION_ENGINE_VERSION,
      checked_count: 0,
      failed_count: 0,
      error_count: 0,
      highest_risk: 'clean',
      results: [],
    };
    process.stdout.write(JSON.stringify(emptyPayload, null, 2) + '\n');
    writeGithubOutput(0, 0, 'clean', parsed.sarifFile);
    process.exit(0);
  }
  process.stderr.write('sophon-doc-injection-scan: 0 matching documents found. Pass --allow-empty to permit empty directories.\n');
  process.exit(2);
}

const singleFileMode = !hadDirectory && parsed.targets.length === 1 && files.length === 1;
const scanRecords = [];
let failedCount = 0;
let errorCount = 0;
let highestRisk = 'clean';

for (const f of files) {
  if (f.size === 0 || f.size > MAX_DOC_BYTES) {
    process.stderr.write(
      `sophon-doc-injection-scan: File size (${f.size} bytes) for '${f.displayPath}' must be between 1 and ${MAX_DOC_BYTES} bytes.\n`,
    );
    errorCount += 1;
    highestRisk = 'invalid';
    if (singleFileMode) process.exit(2);
    continue;
  }
  let buf;
  try {
    buf = fs.readFileSync(f.resolved);
  } catch (err) {
    process.stderr.write(`sophon-doc-injection-scan: Cannot read file '${f.resolved}': ${err.code || err.message}\n`);
    errorCount += 1;
    highestRisk = 'invalid';
    if (singleFileMode) process.exit(2);
    continue;
  }
  const res = scanDocumentPromptInjectionBuffer(buf, {
    max_tokens: parsed.maxTokens,
    include_hidden: parsed.includeHidden,
  });
  let sarifRes = res;
  if (parsed.sarifFile && res.valid_document && res.budget && res.budget.truncated) {
    sarifRes = scanDocumentPromptInjectionBuffer(buf, {
      max_tokens: 16000,
      include_hidden: parsed.includeHidden,
    });
  }
  const safeFile = stripInvisibleForDisplay(f.displayPath);
  const record = { file: safeFile, ...res };
  scanRecords.push({ filePath: f.displayPath, record, res, sarifRes });

  const risk = res.risk_level || 'invalid';
  if ((RISK_RANK[risk] ?? 4) > (RISK_RANK[highestRisk] ?? 0)) {
    highestRisk = risk;
  }
  if (!res.valid_document || res.error) {
    errorCount += 1;
  } else if (isBreached(res, parsed.failOn)) {
    failedCount += 1;
  }
}

if (singleFileMode) {
  process.stdout.write(wellFormed(JSON.stringify(scanRecords[0].record, null, 2) + '\n'));
} else {
  const outPayload = {
    engine_version: INJECTION_ENGINE_VERSION,
    checked_count: scanRecords.length,
    failed_count: failedCount,
    error_count: errorCount,
    highest_risk: highestRisk,
    results: scanRecords.map((r) => r.record),
  };
  process.stdout.write(wellFormed(JSON.stringify(outPayload, null, 2) + '\n'));
}

if (parsed.sarifFile) {
  try {
    const validForSarif = scanRecords.filter((r) => r.res.valid_document);
    fs.writeFileSync(parsed.sarifFile, JSON.stringify(buildSarifLog(validForSarif), null, 2) + '\n', 'utf8');
  } catch (err) {
    process.stderr.write(`sophon-doc-injection-scan: Cannot write SARIF '${parsed.sarifFile}': ${err.code || err.message}\n`);
    process.exit(2);
  }
}

if (parsed.summaryFile) {
  try {
    const lines = [];
    if (singleFileMode) {
      const r = scanRecords[0];
      const sum = r.res.summary || {};
      lines.push(
        `### Cue Office Prompt-Injection & Concealment Firewall — \`${escapeMarkdownCode(displayRelPath(r.filePath))}\``,
        '',
        '| Metric | Value |',
        '| --- | --- |',
        `| Format | \`${escapeMarkdownCode(r.res.format)}\` |`,
        `| Risk Level / Score | \`${escapeMarkdownCode(String(r.res.risk_level).toUpperCase())}\` (\`${r.res.score}/100\`) |`,
        `| High / Medium / Low | \`${sum.high_count || 0}\` / \`${sum.medium_count || 0}\` / \`${sum.low_count || 0}\` |`,
        `| Hidden / Visually Concealed | \`${sum.hidden_layer_findings || 0}\` / \`${sum.concealed_visual_findings || 0}\` |`,
        '',
      );
    } else {
      lines.push(
        `### Cue Office Prompt-Injection & Concealment Firewall (${scanRecords.length} files · highest risk: \`${escapeMarkdownCode(highestRisk.toUpperCase())}\`)`,
        '',
        '| File | Format | Risk / Score | High / Med / Low | Hidden / Concealed |',
        '| --- | --- | --- | --- | --- |',
      );
      for (const r of scanRecords) {
        const sum = r.res.summary || {};
        lines.push(
          `| \`${escapeMarkdownCode(displayRelPath(r.filePath))}\` | \`${escapeMarkdownCode(r.res.format)}\` | \`${escapeMarkdownCode(String(r.res.risk_level).toUpperCase())}\` (${r.res.score}/100) | ${sum.high_count || 0} / ${sum.medium_count || 0} / ${sum.low_count || 0} | ${sum.hidden_layer_findings || 0} / ${sum.concealed_visual_findings || 0} |`,
        );
      }
      lines.push('');
    }
    fs.appendFileSync(parsed.summaryFile, lines.join('\n') + '\n', 'utf8');
  } catch (err) {
    process.stderr.write(`sophon-doc-injection-scan: Cannot append summary '${parsed.summaryFile}': ${err.code || err.message}\n`);
    process.exit(2);
  }
}

writeGithubOutput(scanRecords.length, failedCount, highestRisk, parsed.sarifFile);

if (errorCount > 0) process.exit(2);
process.exit(failedCount > 0 ? 1 : 0);
