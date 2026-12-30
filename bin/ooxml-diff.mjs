#!/usr/bin/env node
/**
 * sophon-ooxml-diff — Zero-dependency L3 Structural & Semantic OOXML Diff & PR Gate CLI
 * Compare two versions of a .docx, .xlsx, or .pptx file offline with security delta,
 * formula-override detection, OASIS SARIF 2.1.0 output, untrusted-data envelope, and strict token budgeting.
 *
 * Exit codes:
 *   0  Valid diff completed (within --fail-on gate)
 *   1  Diff exceeded configured --fail-on gate (regression|security|any)
 *   2  Invalid/unreadable file, format mismatch, or CLI usage error
 */

import fs from 'node:fs';
import path from 'node:path';
import { diffOoxmlBuffers, MAX_OOXML_BYTES, DIFF_ENGINE_VERSION } from '../src/ooxml-diff.mjs';
import { handleStandaloneVersionFlag } from '../src/cli-meta.mjs';

const _cliVersionExit = handleStandaloneVersionFlag(process.argv.slice(2), 'sophon-ooxml-diff');
if (_cliVersionExit !== null) process.exit(_cliVersionExit);

const VALID_FAIL_ON = new Set(['none', 'regression', 'security', 'any']);

const SARIF_RULES = [
  {
    id: 'SOPHON-DIFF-001',
    name: 'FormulaHardcodedOverride',
    shortDescription: { text: 'Silent Excel formula overwritten by hardcoded static value' },
    fullDescription: {
      text: 'A worksheet cell that previously held an Excel formula was replaced by a static literal value in the revised workbook.',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-DIFF-002',
    name: 'IntroducedFormulaError',
    shortDescription: { text: 'New Excel formula error (#REF!, #DIV/0!, #VALUE!, #NAME?, #N/A, #NUM!, #NULL!) introduced' },
    fullDescription: {
      text: 'The revised workbook introduces one or more cached Excel formula error values that were not present in the baseline version.',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-DIFF-003',
    name: 'SecurityDeltaEscalation',
    shortDescription: { text: 'Revision introduces new OOXML security or outbound-leak risks' },
    fullDescription: {
      text: 'Compared to the baseline document, the revised file escalates security risk level or adds new macros, external beacons, DDE/web formulas, hidden layers, tracked deletions, comments, speaker notes, or invisible Unicode stealth.',
    },
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'SOPHON-DIFF-004',
    name: 'SemanticDocumentChange',
    shortDescription: { text: 'Material L3 structural or semantic change detected between revisions' },
    fullDescription: {
      text: 'One or more semantic content, table, worksheet, slide, or review changes were detected between the baseline and revised OOXML files.',
    },
    defaultConfiguration: { level: 'note' },
  },
];

const INVISIBLE_DISPLAY_RE =
  /[\x00-\x1f\x7f-\x9f\u00ad\u034f\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f]|[\udb40][\udc00-\udc7f\udd00-\uddef]/g;

function stripInvisibleForDisplay(str) {
  return String(str || '').toWellFormed().replace(INVISIBLE_DISPLAY_RE, '');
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
    .map((seg) =>
      encodeURIComponent(seg).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase())
    )
    .join('/');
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

function safeAnchorLabel(change) {
  const raw = (change && (change.anchor || change.ref)) || '';
  const cleaned = stripInvisibleForDisplay(raw)
    .replace(/[`|<>\[\]&()]/g, '_')
    .replace(/\s+/g, ' ')
    .trim();
  return Array.from(cleaned).slice(0, 64).join('');
}

function evaluateDiffGate(res, failOn) {
  const summary = res.summary || {};
  const sec = res.security_delta || {};
  const newRisks = Array.isArray(sec.new_risks) ? sec.new_risks : [];
  const overrides = Number(summary.formula_hardcoded_overrides || 0);
  const errorsIntroduced = Number(summary.formula_errors_introduced || 0);
  const totalChanges = Number(summary.total_changes || 0);
  const securityEscalated = Boolean(sec.risk_escalated || newRisks.length > 0);
  const hasRegression = overrides > 0 || errorsIntroduced > 0 || securityEscalated;
  const hasChanges = Boolean(res.has_changes || totalChanges > 0 || hasRegression);

  let highestRisk = 'clean';
  if (overrides > 0 || errorsIntroduced > 0 || (securityEscalated && (Boolean(sec.risk_escalated) || sec.risk_after === 'high'))) {
    highestRisk = 'regression';
  } else if (securityEscalated) {
    highestRisk = 'security';
  } else if (hasChanges) {
    highestRisk = 'changed';
  }

  let failed = false;
  if (failOn === 'regression') failed = hasRegression;
  else if (failOn === 'security') failed = securityEscalated;
  else if (failOn === 'any') failed = hasChanges;

  return {
    failed,
    highestRisk,
    hasRegression,
    securityEscalated,
    hasChanges,
    overrides,
    errorsIntroduced,
    totalChanges,
    newRisks,
  };
}

function buildSarifLog(afterFile, res, gate) {
  const uri = safeSarifUri(afterFile);
  const changes = Array.isArray(res.changes) ? res.changes : [];
  const sec = res.security_delta || {};
  const sarifResults = [];
  const emit = (ruleId, level, text) => {
    sarifResults.push({
      ruleId,
      level,
      message: { text: stripInvisibleForDisplay(text) },
      locations: [{ physicalLocation: { artifactLocation: { uri } } }],
    });
  };

  if (gate.overrides > 0) {
    const refs = changes
      .filter((c) => c && c.kind === 'formula_hardcoded_override')
      .map(safeAnchorLabel)
      .filter(Boolean)
      .slice(0, 5);
    const detail = refs.length > 0 ? ` (${refs.join(', ')})` : '';
    emit(
      'SOPHON-DIFF-001',
      'error',
      `${gate.overrides} silent Excel formula-to-hardcoded override(s) detected${detail} in ${uri}.`
    );
  }

  if (gate.errorsIntroduced > 0) {
    const refs = changes
      .filter((c) => c && c.introduced_error === true)
      .map(safeAnchorLabel)
      .filter(Boolean)
      .slice(0, 5);
    const detail = refs.length > 0 ? ` (${refs.join(', ')})` : '';
    emit(
      'SOPHON-DIFF-002',
      'error',
      `${gate.errorsIntroduced} new Excel formula error(s) introduced${detail} in ${uri}.`
    );
  }

  if (gate.securityEscalated) {
    const level = sec.risk_escalated || sec.risk_after === 'high' ? 'error' : 'warning';
    const riskList = gate.newRisks.slice(0, 8).map((r) => stripInvisibleForDisplay(r)).join(', ');
    const detail = riskList ? ` [${riskList}]` : '';
    emit(
      'SOPHON-DIFF-003',
      level,
      `Security delta escalated (${sec.risk_before || 'unknown'} -> ${sec.risk_after || 'unknown'})${detail} in ${uri}.`
    );
  }

  if (gate.totalChanges > 0) {
    emit(
      'SOPHON-DIFF-004',
      'note',
      `${gate.totalChanges} L3 semantic/structural change(s) detected in ${res.format || 'ooxml'} revision ${uri}.`
    );
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'sophon-ooxml-diff',
            informationUri: 'https://github.com/Sophon-LLC/sophon-mcp',
            rules: SARIF_RULES,
          },
        },
        results: sarifResults,
      },
    ],
  };
}

const USAGE = `sophon-ooxml-diff v${DIFF_ENGINE_VERSION} — Offline L3 Structural OOXML (.docx/.xlsx/.pptx) Diff & PR Gate CLI

Usage:
  sophon-ooxml-diff <before.docx|xlsx|pptx> <after.docx|xlsx|pptx> [options]

Options:
  --fail-on <none|regression|security|any>  PR gate threshold (default: none)
  --sarif <PATH>                            Write OASIS SARIF 2.1.0 report (SOPHON-DIFF-001..004)
  --summary-file <PATH>                     Append Markdown summary table to PATH
  --max-tokens <N>                          Token budget cap (100..16000, default 2000)
  --include-hidden                          Include tracked deletions, vanished text, hidden sheets/slides & notes
  --keep-invisible-unicode                  Do not strip hidden Unicode Tag / Bidi / zero-width chars from text
  --json                                    Emit machine-readable JSON (default)
  -h, --help                                Show this help (only when passed alone)
`;

function parseArgs(argv) {
  if (argv.length === 1 && (argv[0] === '-h' || argv[0] === '--help')) {
    return { help: true };
  }
  const opts = {
    files: [],
    failOn: 'none',
    sarifFile: '',
    summaryFile: '',
    maxTokens: undefined,
    includeHidden: false,
    stripInvisible: true,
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
        const rawVal = a.includes('=') ? a.slice('--fail-on='.length) : argv[++i];
        const norm = String(rawVal || '').toLowerCase();
        if (!VALID_FAIL_ON.has(norm)) {
          return { error: `Invalid --fail-on level: ${rawVal || '(missing)'} (expected none, regression, security, or any).` };
        }
        opts.failOn = norm;
      } else if (a === '--sarif' || a.startsWith('--sarif=')) {
        const rawVal = a.includes('=') ? a.slice('--sarif='.length) : argv[++i];
        if (!rawVal || /[\r\n\x00]/.test(rawVal) || (!a.includes('=') && rawVal.startsWith('-'))) {
          return { error: 'Invalid --sarif path: must be non-empty and must not contain CR/LF or NUL characters.' };
        }
        opts.sarifFile = rawVal;
      } else if (a === '--summary-file' || a.startsWith('--summary-file=')) {
        const rawVal = a.includes('=') ? a.slice('--summary-file='.length) : argv[++i];
        if (!rawVal || /[\r\n\x00]/.test(rawVal) || (!a.includes('=') && rawVal.startsWith('-'))) {
          return { error: 'Invalid --summary-file path: must be non-empty and must not contain CR/LF or NUL characters.' };
        }
        opts.summaryFile = rawVal;
      } else if (a === '--max-tokens' || a.startsWith('--max-tokens=')) {
        const rawVal = a.includes('=') ? a.slice('--max-tokens='.length) : argv[++i];
        if (!rawVal || !/^\d+$/.test(rawVal)) {
          return { error: '--max-tokens must be an integer between 100 and 16000.' };
        }
        const val = Number(rawVal);
        if (!Number.isInteger(val) || val < 100 || val > 16000) {
          return { error: '--max-tokens must be an integer between 100 and 16000.' };
        }
        opts.maxTokens = val;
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
    return { error: `Expected exactly 2 OOXML file paths (<before> <after>), got ${opts.files.length}.` };
  }
  return opts;
}

function readBoundedFile(targetPath, label) {
  if (!targetPath || /\x00/.test(targetPath)) {
    return { error: `Invalid ${label} path: embedded NUL character.` };
  }
  const resolved = path.resolve(targetPath);
  let st;
  try {
    st = fs.statSync(resolved);
  } catch (err) {
    return { error: `Cannot access ${label} file '${resolved}': ${err.code || err.message}` };
  }
  if (!st.isFile()) {
    return { error: `${label} path is not a regular file: ${resolved}` };
  }
  if (st.size === 0 || st.size > MAX_OOXML_BYTES) {
    return { error: `${label} file size (${st.size} bytes) must be between 1 byte and ${MAX_OOXML_BYTES} bytes.` };
  }
  try {
    return { buffer: fs.readFileSync(resolved) };
  } catch (err) {
    return { error: `Cannot read ${label} file '${resolved}': ${err.code || err.message}` };
  }
}

const parsed = parseArgs(process.argv.slice(2));
if (parsed.help) {
  process.stdout.write(USAGE);
  process.exit(0);
}
if (parsed.error) {
  process.stderr.write(`sophon-ooxml-diff: ${parsed.error}\n`);
  process.exit(2);
}

const beforeRead = readBoundedFile(parsed.files[0], 'before');
if (beforeRead.error) {
  process.stderr.write(`sophon-ooxml-diff: ${beforeRead.error}\n`);
  process.exit(2);
}
const afterRead = readBoundedFile(parsed.files[1], 'after');
if (afterRead.error) {
  process.stderr.write(`sophon-ooxml-diff: ${afterRead.error}\n`);
  process.exit(2);
}

const res = diffOoxmlBuffers(beforeRead.buffer, afterRead.buffer, {
  max_tokens: parsed.maxTokens,
  include_hidden: parsed.includeHidden,
  strip_invisible_unicode: parsed.stripInvisible,
});

process.stdout.write(JSON.stringify({ before_file: parsed.files[0], after_file: parsed.files[1], ...res }, null, 2) + '\n');
if (!res.valid_ooxml_pair || res.error) {
  process.exit(2);
}

const gate = evaluateDiffGate(res, parsed.failOn);

if (parsed.summaryFile) {
  const sec = res.security_delta || {};
  const lines = [
    '### Sophon L3 Semantic OOXML Diff Gate',
    '',
    `- **Format:** \`${escapeMarkdownCode(res.format || 'unknown')}\``,
    `- **Status:** \`${gate.failed ? 'FAIL' : 'PASS'}\` (gate: \`${escapeMarkdownCode(parsed.failOn)}\`, highest risk: \`${gate.highestRisk}\`)`,
    `- **Formula Overrides:** ${gate.overrides} · **Formula Errors Introduced:** ${gate.errorsIntroduced} · **Security Delta:** \`${escapeMarkdownCode(sec.risk_before || 'unknown')}\` → \`${escapeMarkdownCode(sec.risk_after || 'unknown')}\` · **Total Changes:** ${gate.totalChanges}`,
    '',
    '| Baseline | Revised | New Security Risks |',
    '| :--- | :--- | :--- |',
    `| \`${escapeMarkdownCode(displayRelPath(parsed.files[0]))}\` | \`${escapeMarkdownCode(displayRelPath(parsed.files[1]))}\` | ${gate.newRisks.length > 0 ? escapeMarkdownCell(gate.newRisks.join(', ')) : 'None'} |`,
    '',
  ];
  try {
    fs.appendFileSync(parsed.summaryFile, lines.join('\n') + '\n', 'utf8');
  } catch (err) {
    process.stderr.write(`sophon-ooxml-diff: Failed to write --summary-file '${parsed.summaryFile}': ${err.message}\n`);
    process.exit(2);
  }
}

if (parsed.sarifFile) {
  try {
    fs.writeFileSync(parsed.sarifFile, JSON.stringify(buildSarifLog(parsed.files[1], res, gate), null, 2) + '\n', 'utf8');
  } catch (err) {
    process.stderr.write(`sophon-ooxml-diff: Failed to write --sarif '${parsed.sarifFile}': ${err.message}\n`);
    process.exit(2);
  }
}

if (process.env.GITHUB_OUTPUT) {
  const outLines = [
    'checked-count=1',
    `failed-count=${gate.failed ? 1 : 0}`,
    `highest-risk=${gate.highestRisk}`,
  ];
  if (parsed.sarifFile) outLines.push(`sarif-file=${parsed.sarifFile}`);
  try {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, outLines.join('\n') + '\n', 'utf8');
  } catch (err) {
    process.stderr.write(`sophon-ooxml-diff: Failed to write GITHUB_OUTPUT '${process.env.GITHUB_OUTPUT}': ${err.message}\n`);
    process.exit(2);
  }
}

process.exit(gate.failed ? 1 : 0);
