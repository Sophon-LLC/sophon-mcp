#!/usr/bin/env node
/**
 * sophon-ooxml-verify — Zero-dependency Deterministic OOXML Quality & Formula-Graph Gate CLI
 * Verifies .xlsx (formula dependency cycles, missing <v> caches, R1C1 hardcoded-plug overrides,
 * dangling sheets, cached errors, volatile funcs), .docx (placeholders, broken bookmark links,
 * heading skips, ragged/empty tables), and .pptx (placeholders, missing titles, density overflow).
 *
 * Exit codes:
 *   0  Passed under --fail-on threshold
 *   1  One or more files breached --fail-on threshold
 *   2  Usage error, missing target, or invalid/unreadable OOXML archive
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  verifyOoxmlBuffer,
  MAX_OOXML_BYTES,
  VERIFY_ENGINE_VERSION,
  SARIF_VERIFY_RULES,
} from '../src/ooxml-verify.mjs';
import { handleStandaloneVersionFlag } from '../src/cli-meta.mjs';

const _cliVersionExit = handleStandaloneVersionFlag(process.argv.slice(2), 'sophon-ooxml-verify');
if (_cliVersionExit !== null) process.exit(_cliVersionExit);

const OOXML_EXT_RE = /\.(docx|xlsx|pptx|docm|xlsm|pptm)$/i;
const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', 'dist', 'build', '.next']);
const STATUS_RANK = { pass: 0, warning: 1, fail: 2, invalid: 3 };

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
    if (!r.valid_ooxml_package) {
      sarifResults.push({
        ruleId: 'SOPHON-VERIFY-009',
        level: 'error',
        message: { text: stripInvisibleForDisplay(`Invalid or rejected OOXML archive (${r.error || 'unreadable'}) in ${uri}.`) },
        locations: [{ physicalLocation: { artifactLocation: { uri } } }],
      });
      continue;
    }
    for (const c of r.checks || []) {
      const level = c.severity === 'error' ? 'error' : c.severity === 'warning' ? 'warning' : 'note';
      sarifResults.push({
        ruleId: c.rule_id,
        level,
        message: { text: stripInvisibleForDisplay(`[${c.anchor}] ${c.message}`) },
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
            name: 'sophon-ooxml-verify',
            version: VERIFY_ENGINE_VERSION,
            informationUri: 'https://github.com/Sophon-LLC/sophon-mcp',
            rules: SARIF_VERIFY_RULES,
          },
        },
        results: sarifResults,
      },
    ],
  };
}

function usageText() {
  return `sophon-ooxml-verify v${VERIFY_ENGINE_VERSION} — Offline OOXML Quality & Formula-Graph Gate CLI

Usage:
  sophon-ooxml-verify [options] <file-or-dir...>

Options:
  --fail-on <error|warning|none>   Fail threshold (default: error)
  --max-tokens <N>                 Token budget per file (100..16000, default: 2000)
  --max-words-per-slide <N>        PPTX density word budget (30..1000, default: 120)
  --max-bullets-per-slide <N>      PPTX density block budget (3..50, default: 8)
  --include-hidden                 Also inspect hidden sheets/slides & deleted Word runs
  --keep-invisible-unicode         Do not strip invisible Unicode chars from messages
  --json                           Emit machine-readable JSON
  --sarif <PATH>                   Write OASIS SARIF 2.1.0 report
  --summary-file <PATH>            Append Markdown summary table (e.g. $GITHUB_STEP_SUMMARY)
  --allow-empty                    Exit 0 when target directories contain 0 OOXML files
  -h, --help                       Show this help (only when passed alone)`;
}

function requireVal(argv, i, flag) {
  const next = argv[i + 1];
  if (next === undefined || next.startsWith('-')) {
    console.error(`Missing value for option: ${flag}`);
    process.exit(2);
  }
  return next;
}

function parseIntFlag(raw, flag, minVal, maxVal) {
  if (!/^\d+$/.test(String(raw))) {
    console.error(`Invalid ${flag}: must be an integer between ${minVal} and ${maxVal}.`);
    process.exit(2);
  }
  const n = Number(raw);
  if (!Number.isInteger(n) || n < minVal || n > maxVal) {
    console.error(`Invalid ${flag}: must be an integer between ${minVal} and ${maxVal}.`);
    process.exit(2);
  }
  return n;
}

function parseArgs(argv) {
  if (argv.length === 1 && (argv[0] === '-h' || argv[0] === '--help')) {
    console.log(usageText());
    process.exit(0);
  }
  const opts = {
    failOn: 'error',
    maxTokens: undefined,
    maxWordsPerSlide: undefined,
    maxBulletsPerSlide: undefined,
    includeHidden: false,
    stripInvisible: true,
    json: false,
    sarifFile: '',
    summaryFile: '',
    allowEmpty: false,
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
    } else if (a === '--fail-on' || a.startsWith('--fail-on=')) {
      const v = a.includes('=') ? a.slice('--fail-on='.length) : requireVal(argv, i++, '--fail-on');
      opts.failOn = v.toLowerCase();
    } else if (a === '--max-tokens' || a.startsWith('--max-tokens=')) {
      const v = a.includes('=') ? a.slice('--max-tokens='.length) : requireVal(argv, i++, '--max-tokens');
      opts.maxTokens = parseIntFlag(v, '--max-tokens', 100, 16000);
    } else if (a === '--max-words-per-slide' || a.startsWith('--max-words-per-slide=')) {
      const v = a.includes('=') ? a.slice('--max-words-per-slide='.length) : requireVal(argv, i++, '--max-words-per-slide');
      opts.maxWordsPerSlide = parseIntFlag(v, '--max-words-per-slide', 30, 1000);
    } else if (a === '--max-bullets-per-slide' || a.startsWith('--max-bullets-per-slide=')) {
      const v = a.includes('=') ? a.slice('--max-bullets-per-slide='.length) : requireVal(argv, i++, '--max-bullets-per-slide');
      opts.maxBulletsPerSlide = parseIntFlag(v, '--max-bullets-per-slide', 3, 50);
    } else if (a === '--sarif' || a.startsWith('--sarif=')) {
      const v = a.includes('=') ? a.slice('--sarif='.length) : requireVal(argv, i++, '--sarif');
      if (!v) {
        console.error('Invalid --sarif path: value must be non-empty.');
        process.exit(2);
      }
      opts.sarifFile = v;
    } else if (a === '--summary-file' || a.startsWith('--summary-file=')) {
      const v = a.includes('=') ? a.slice('--summary-file='.length) : requireVal(argv, i++, '--summary-file');
      if (!v) {
        console.error('Invalid --summary-file path: value must be non-empty.');
        process.exit(2);
      }
      opts.summaryFile = v;
    } else if (a === '--include-hidden') {
      opts.includeHidden = true;
    } else if (a === '--keep-invisible-unicode') {
      opts.stripInvisible = false;
    } else if (a === '--json') {
      opts.json = true;
    } else if (a === '--allow-empty') {
      opts.allowEmpty = true;
    } else if (a.startsWith('-')) {
      console.error(`Unknown option: ${a}\n${usageText()}`);
      process.exit(2);
    } else {
      opts.targets.push(a);
    }
  }
  if (!['error', 'warning', 'none'].includes(opts.failOn)) {
    console.error(`Invalid --fail-on level: ${opts.failOn} (expected error, warning, or none)`);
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

function collectFiles(targets) {
  const files = [];
  const seen = new Set();
  const walk = (p, explicit) => {
    const resolved = path.resolve(p);
    let st;
    try {
      st = fs.statSync(resolved);
    } catch (err) {
      console.error(`Cannot access target '${p}': ${err.code || err.message}`);
      process.exit(2);
    }
    if (st.isFile()) {
      if (explicit || OOXML_EXT_RE.test(resolved)) {
        if (!seen.has(resolved)) {
          seen.add(resolved);
          files.push(resolved);
        }
      }
      return;
    }
    if (st.isDirectory()) {
      let entries;
      try {
        entries = fs.readdirSync(resolved, { withFileTypes: true });
      } catch (err) {
        console.error(`Cannot read directory '${p}': ${err.code || err.message}`);
        process.exit(2);
      }
      for (const entry of entries) {
        if (entry.isDirectory()) {
          if (SKIP_DIRS.has(entry.name)) continue;
          walk(path.join(resolved, entry.name), false);
        } else if (entry.isFile() && OOXML_EXT_RE.test(entry.name)) {
          const full = path.join(resolved, entry.name);
          if (!seen.has(full)) {
            seen.add(full);
            files.push(full);
          }
        }
      }
      return;
    }
    if (explicit) {
      console.error(`Unsupported non-regular file target '${p}'.`);
      process.exit(2);
    }
  };
  for (const t of targets) walk(t, true);
  return files.sort();
}

function writeFileFailClosed(filePath, content, append = false) {
  try {
    if (append) fs.appendFileSync(filePath, content, 'utf8');
    else fs.writeFileSync(filePath, content, 'utf8');
  } catch (err) {
    console.error(`Cannot write '${filePath}': ${err.code || err.message}`);
    process.exit(2);
  }
}

function writeSummaryMarkdown(summaryPath, results, threshold, failedCount) {
  const lines = [
    `## Sophon OOXML Quality & Formula-Graph Gate (\`v${VERIFY_ENGINE_VERSION}\`)`,
    '',
    `- **Files checked:** ${results.length} · **Threshold:** \`${threshold}\` · **Failed:** ${failedCount}`,
    '',
    '| File | Format | Status | Score | Errors | Warnings | Top Check |',
    '| :--- | :--- | :--- | ---: | ---: | ---: | :--- |',
  ];
  for (const r of results) {
    const name = escapeMarkdownCode(displayRelPath(r.file));
    const fmt = escapeMarkdownCode(r.format || 'unknown');
    const st = escapeMarkdownCode(String(r.status || 'invalid').toUpperCase());
    const errs = r.summary ? r.summary.error_count : 1;
    const warns = r.summary ? r.summary.warning_count : 0;
    const top = r.error
      ? escapeMarkdownCell(r.error)
      : r.checks && r.checks[0]
        ? escapeMarkdownCell(`[${r.checks[0].rule_id} · ${r.checks[0].anchor}] ${r.checks[0].message}`)
        : 'All quality checks passed';
    lines.push(`| \`${name}\` | \`${fmt}\` | \`${st}\` | ${r.score ?? 0} | ${errs} | ${warns} | ${top} |`);
  }
  lines.push('');
  writeFileFailClosed(summaryPath, lines.join('\n') + '\n', true);
}

const opts = parseArgs(process.argv.slice(2));
const files = collectFiles(opts.targets);

if (files.length === 0) {
  if (opts.allowEmpty) {
    if (opts.sarifFile) {
      writeFileFailClosed(opts.sarifFile, JSON.stringify(buildSarifLog([]), null, 2) + '\n', false);
    }
    if (process.env.GITHUB_OUTPUT) {
      writeFileFailClosed(
        process.env.GITHUB_OUTPUT,
        `checked-count=0\nfailed-count=0\nhighest-risk=pass\n${opts.sarifFile ? `sarif-file=${opts.sarifFile}\n` : ''}`,
        true
      );
    }
    if (opts.json) {
      console.log(JSON.stringify({ checked_count: 0, failed_count: 0, results: [] }, null, 2));
    } else {
      console.log('sophon-ooxml-verify: 0 OOXML files found (--allow-empty).');
    }
    process.exit(0);
  }
  console.error('sophon-ooxml-verify: 0 OOXML files matched (pass --allow-empty to permit empty directories).');
  process.exit(2);
}

const results = [];
let failedCount = 0;
let invalidCount = 0;
let highestStatus = 'pass';

for (const file of files) {
  let report;
  try {
    const st = fs.statSync(file);
    if (st.size === 0 || st.size > MAX_OOXML_BYTES) {
      report = {
        engine_version: VERIFY_ENGINE_VERSION,
        valid_ooxml_package: false,
        format: 'unknown',
        bytes: st.size,
        passed: false,
        status: 'invalid',
        score: 0,
        error: `File size (${st.size} bytes) must be between 1 byte and ${MAX_OOXML_BYTES} bytes.`,
      };
    } else {
      const buf = fs.readFileSync(file);
      report = verifyOoxmlBuffer(buf, {
        max_tokens: opts.maxTokens,
        max_words_per_slide: opts.maxWordsPerSlide,
        max_bullets_per_slide: opts.maxBulletsPerSlide,
        include_hidden: opts.includeHidden,
        strip_invisible_unicode: opts.stripInvisible,
      });
    }
  } catch (err) {
    report = {
      engine_version: VERIFY_ENGINE_VERSION,
      valid_ooxml_package: false,
      format: 'unknown',
      bytes: 0,
      passed: false,
      status: 'invalid',
      score: 0,
      error: `Cannot read file: ${err.code || err.message}`,
    };
  }
  const withFile = { file: displayRelPath(file), ...report };
  results.push(withFile);

  const curStatus = report.status || 'invalid';
  if ((STATUS_RANK[curStatus] ?? 3) > (STATUS_RANK[highestStatus] ?? 0)) {
    highestStatus = curStatus;
  }
  if (!report.valid_ooxml_package) {
    invalidCount += 1;
    failedCount += 1;
  } else if (opts.failOn === 'error' && report.summary.error_count > 0) {
    failedCount += 1;
  } else if (opts.failOn === 'warning' && (report.summary.error_count > 0 || report.summary.warning_count > 0)) {
    failedCount += 1;
  }
}

if (opts.sarifFile) {
  writeFileFailClosed(opts.sarifFile, JSON.stringify(buildSarifLog(results), null, 2) + '\n', false);
}
if (opts.summaryFile) {
  writeSummaryMarkdown(opts.summaryFile, results, opts.failOn, failedCount);
}
if (process.env.GITHUB_OUTPUT) {
  writeFileFailClosed(
    process.env.GITHUB_OUTPUT,
    `checked-count=${results.length}\nfailed-count=${failedCount}\nhighest-risk=${highestStatus}\n${opts.sarifFile ? `sarif-file=${opts.sarifFile}\n` : ''}`,
    true
  );
}

if (opts.json) {
  console.log(JSON.stringify({ checked_count: results.length, failed_count: failedCount, highest_status: highestStatus, results }, null, 2));
} else {
  for (const r of results) {
    const errs = r.summary ? r.summary.error_count : 1;
    const warns = r.summary ? r.summary.warning_count : 0;
    console.log(`[${String(r.status).toUpperCase()}] ${r.file} (${r.format}, score=${r.score}/100, errors=${errs}, warnings=${warns})`);
    if (r.error) console.log(`  - ERROR: ${r.error}`);
    for (const c of (r.checks || []).slice(0, 10)) {
      console.log(`  - [${c.severity.toUpperCase()} · ${c.rule_id} · ${c.anchor}] ${c.message}`);
    }
  }
}

if (invalidCount > 0) process.exit(2);
if (failedCount > 0) process.exit(1);
process.exit(0);
