#!/usr/bin/env node
/**
 * sophon-ooxml-reconcile — Zero-dependency Cross-Document OOXML Numeric, Chart & KPI Reconciler CLI
 * Reconciles numeric KPIs, currency figures, percentages, tables, and embedded OOXML charts
 * between a source-of-truth document (.xlsx/.docx/.pptx) and a target deliverable (.pptx/.docx/.xlsx).
 *
 * Exit codes:
 *   0  Passed under --fail-on threshold
 *   1  One or more mismatches / ungrounded claims breached --fail-on threshold
 *   2  Usage error, missing/unreadable/invalid OOXML file, or fail-closed archive rejection
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  reconcileOoxmlBuffers,
  MAX_OOXML_BYTES,
  RECONCILE_ENGINE_VERSION,
  SARIF_RECONCILE_RULES,
} from '../src/ooxml-reconcile.mjs';
import { handleStandaloneVersionFlag } from '../src/cli-meta.mjs';

const _cliVersionExit = handleStandaloneVersionFlag(process.argv.slice(2), 'sophon-ooxml-reconcile');
if (_cliVersionExit !== null) process.exit(_cliVersionExit);

const USAGE = `sophon-ooxml-reconcile v${RECONCILE_ENGINE_VERSION} — Offline Cross-Document OOXML Numeric & Chart Reconciler CLI

Usage:
  sophon-ooxml-reconcile <source.xlsx|docx|pptx> <target.pptx|docx|xlsx> [options]

Options:
  --tolerance-pct <N>        Rounding/scale tolerance percentage (0..25, default 0.5)
  --fail-on <LEVEL>          Fail threshold: mismatch (default), ungrounded, or none
  --max-tokens <N>           Token budget cap (100..16000, default 2000)
  --include-hidden           Include hidden sheets/slides, speaker notes & deleted Word runs
  --keep-invisible-unicode   Do not strip hidden Unicode Tag / Bidi / zero-width chars
  --sarif <PATH>             Write OASIS SARIF 2.1.0 report
  --summary-file <PATH>      Append Markdown summary table (e.g. $GITHUB_STEP_SUMMARY)
  --json                     Emit machine-readable JSON (default)
  -h, --help                 Show this help (only when passed alone)
`;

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

const INVISIBLE_DISPLAY_RE =
  /[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f]|[\udb40][\udc00-\udc7f]/g;

function stripInvisibleForDisplay(str) {
  return String(str || '').replace(INVISIBLE_DISPLAY_RE, '');
}

function escapeMarkdownCode(str) {
  return stripInvisibleForDisplay(str).replace(/[`|<>\[\]&]/g, '_');
}

function buildSarifLog(targetFile, sourceFile, res) {
  const uri = safeSarifUri(targetFile);
  const srcName = displayRelPath(sourceFile);
  const sarifResults = [];
  for (const item of res.reconciliations || []) {
    if (!item || !item.rule_id) continue;
    const level = item.rule_id === 'SOPHON-RECONCILE-002' ? 'warning' : 'error';
    const tgtAnchor = String(item.target_anchor || '');
    const tgtRaw = String(item.target_raw || '');
    const tgtLabel = String(item.target_label || '');
    const srcAnchor = String(item.source_anchor || '');
    const lblPart = tgtLabel ? ` (${tgtLabel})` : '';
    let msg;
    if (item.status === 'mismatch') {
      const srcValStr = item.source_value !== undefined && item.source_value !== null ? String(item.source_value) : 'unknown';
      const deltaStr = item.delta_pct !== undefined && item.delta_pct !== null ? `${item.delta_pct}%` : 'unknown';
      msg = `[${tgtAnchor}] "${tgtRaw}"${lblPart} contradicts ${srcName} [${srcAnchor}] value=${srcValStr} (delta=${deltaStr}).`;
    } else if (item.status === 'stale_source_error') {
      const stStr = String(item.source_status || 'error');
      const rawStr = String(item.source_raw || '');
      msg = `[${tgtAnchor}] "${tgtRaw}"${lblPart} maps to errored/uncached source cell ${srcName} [${srcAnchor}] (${stStr}${rawStr ? `: ${rawStr}` : ''}).`;
    } else {
      msg = `[${tgtAnchor}] Ungrounded numeric claim "${tgtRaw}"${lblPart} not found in ${srcName}.`;
    }
    sarifResults.push({
      ruleId: item.rule_id,
      level,
      message: { text: stripInvisibleForDisplay(msg) },
      locations: [{ physicalLocation: { artifactLocation: { uri } } }],
    });
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'sophon-ooxml-reconcile',
            version: RECONCILE_ENGINE_VERSION,
            informationUri: 'https://github.com/Sophon-LLC/sophon-mcp',
            rules: SARIF_RECONCILE_RULES,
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
    files: [],
    tolerancePct: undefined,
    failOn: 'mismatch',
    maxTokens: undefined,
    includeHidden: false,
    stripInvisible: true,
    sarifFile: '',
    summaryFile: '',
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
      if (a === '--tolerance-pct' || a.startsWith('--tolerance-pct=')) {
        const v = a.includes('=') ? a.slice('--tolerance-pct='.length) : argv[++i];
        if (!v || !/^[0-9]+(?:\.[0-9]+)?$/.test(v.trim())) {
          return { error: '--tolerance-pct must be a number between 0 and 25.' };
        }
        const n = Number(v.trim());
        if (!Number.isFinite(n) || n < 0 || n > 25) {
          return { error: '--tolerance-pct must be a number between 0 and 25.' };
        }
        opts.tolerancePct = n;
      } else if (a === '--fail-on' || a.startsWith('--fail-on=')) {
        const v = (a.includes('=') ? a.slice('--fail-on='.length) : argv[++i] || '').toLowerCase();
        if (!['mismatch', 'ungrounded', 'none'].includes(v)) {
          return { error: '--fail-on must be one of: mismatch, ungrounded, none.' };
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
      } else if (a === '--keep-invisible-unicode') {
        opts.stripInvisible = false;
      } else if (a === '--json') {
        opts.asJson = true;
      } else {
        return { error: `Unknown option: ${a}` };
      }
    } else {
      opts.files.push(a);
    }
  }
  if (opts.files.length !== 2) {
    return { error: `Expected exactly 2 OOXML file paths (<source> <target>), got ${opts.files.length}.` };
  }
  return opts;
}

function readOoxmlFile(filePath, label) {
  const resolved = path.resolve(filePath);
  let st;
  try {
    st = fs.statSync(resolved);
  } catch (err) {
    process.stderr.write(`sophon-ooxml-reconcile: Cannot access ${label} file '${resolved}': ${err.code || err.message}\n`);
    process.exit(2);
  }
  if (!st.isFile()) {
    process.stderr.write(`sophon-ooxml-reconcile: ${label} path is not a regular file: ${resolved}\n`);
    process.exit(2);
  }
  if (st.size === 0 || st.size > MAX_OOXML_BYTES) {
    process.stderr.write(`sophon-ooxml-reconcile: ${label} file size (${st.size} bytes) must be between 1 byte and ${MAX_OOXML_BYTES} bytes.\n`);
    process.exit(2);
  }
  try {
    return fs.readFileSync(resolved);
  } catch (err) {
    process.stderr.write(`sophon-ooxml-reconcile: Cannot read ${label} file '${resolved}': ${err.code || err.message}\n`);
    process.exit(2);
  }
}

const parsed = parseArgs(process.argv.slice(2));
if (parsed.help) {
  process.stdout.write(USAGE);
  process.exit(0);
}
if (parsed.error) {
  process.stderr.write(`sophon-ooxml-reconcile: ${parsed.error}\n`);
  process.exit(2);
}

const [sourcePath, targetPath] = parsed.files;
const sourceBuf = readOoxmlFile(sourcePath, 'source');
const targetBuf = readOoxmlFile(targetPath, 'target');

const res = reconcileOoxmlBuffers(sourceBuf, targetBuf, {
  tolerance_pct: parsed.tolerancePct,
  max_tokens: parsed.maxTokens,
  include_hidden: parsed.includeHidden,
  strip_invisible_unicode: parsed.stripInvisible,
});

const safeSrc = typeof sourcePath.toWellFormed === 'function' ? sourcePath.toWellFormed() : sourcePath;
const safeTgt = typeof targetPath.toWellFormed === 'function' ? targetPath.toWellFormed() : targetPath;
const outStr = JSON.stringify({ source_file: safeSrc, target_file: safeTgt, ...res }, null, 2) + '\n';
process.stdout.write(typeof outStr.toWellFormed === 'function' ? outStr.toWellFormed() : outStr);

if (!res.valid_ooxml_pair || res.error) {
  process.exit(2);
}

if (parsed.sarifFile) {
  try {
    const sarifSourceRes =
      res.budget && res.budget.truncated
        ? reconcileOoxmlBuffers(sourceBuf, targetBuf, {
            tolerance_pct: parsed.tolerancePct,
            max_tokens: 16000,
            include_hidden: parsed.includeHidden,
            strip_invisible_unicode: parsed.stripInvisible,
          })
        : res;
    const sarifPayload = JSON.stringify(buildSarifLog(targetPath, sourcePath, sarifSourceRes), null, 2) + '\n';
    fs.writeFileSync(parsed.sarifFile, sarifPayload, 'utf8');
  } catch (err) {
    process.stderr.write(`sophon-ooxml-reconcile: Cannot write SARIF '${parsed.sarifFile}': ${err.code || err.message}\n`);
    process.exit(2);
  }
}

if (parsed.summaryFile) {
  const s = res.summary || {};
  const lines = [
    `## Sophon Cross-Document OOXML Reconciler (\`v${RECONCILE_ENGINE_VERSION}\`)`,
    '',
    `- **Source:** \`${escapeMarkdownCode(displayRelPath(sourcePath))}\` (\`${res.source_format}\`) · **Target:** \`${escapeMarkdownCode(displayRelPath(targetPath))}\` (\`${res.target_format}\`)`,
    `- **Status:** \`${String(res.status).toUpperCase()}\` · **Score:** ${res.score}/100 · **Matched:** ${s.matched_count || 0} (+${s.matched_by_value_count || 0} value-only) · **Mismatches:** ${s.mismatch_count || 0} · **Stale Source Errors:** ${s.stale_source_error_count || 0} · **Ungrounded:** ${s.ungrounded_count || 0}`,
    '',
  ];
  try {
    fs.appendFileSync(parsed.summaryFile, lines.join('\n') + '\n', 'utf8');
  } catch (err) {
    process.stderr.write(`sophon-ooxml-reconcile: Cannot write summary '${parsed.summaryFile}': ${err.code || err.message}\n`);
    process.exit(2);
  }
}

const s = res.summary || {};
const hasMismatchOrError = (s.mismatch_count || 0) > 0 || (s.stale_source_error_count || 0) > 0;
const hasUngrounded = (s.ungrounded_count || 0) > 0;

if (process.env.GITHUB_OUTPUT) {
  const failedCount = parsed.failOn === 'mismatch'
    ? (hasMismatchOrError ? 1 : 0)
    : parsed.failOn === 'ungrounded'
      ? (hasMismatchOrError || hasUngrounded ? 1 : 0)
      : 0;
  try {
    fs.appendFileSync(
      process.env.GITHUB_OUTPUT,
      `checked-count=1\nfailed-count=${failedCount}\nhighest-risk=${res.status}\n${parsed.sarifFile ? `sarif-file=${parsed.sarifFile}\n` : ''}`,
      'utf8'
    );
  } catch (err) {
    process.stderr.write(`sophon-ooxml-reconcile: Cannot write GITHUB_OUTPUT: ${err.code || err.message}\n`);
    process.exit(2);
  }
}

if (parsed.failOn === 'mismatch' && hasMismatchOrError) process.exit(1);
if (parsed.failOn === 'ungrounded' && (hasMismatchOrError || hasUngrounded)) process.exit(1);
process.exit(0);
