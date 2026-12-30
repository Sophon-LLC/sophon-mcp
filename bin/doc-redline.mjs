#!/usr/bin/env node
/**
 * sophon-doc-redline — Zero-dependency Deterministic Document Redline, Track-Changes & Review-Comment Audit CLI
 *
 * Exit codes:
 *   0  Passed under --fail-on threshold
 *   1  One or more documents breached --fail-on threshold
 *   2  Usage error, missing/unreadable/invalid document, or fail-closed archive rejection
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  auditDocumentRevisionsBuffer,
  buildFailClosedRedlineResult,
  defangRedlineAnchor,
  REDLINE_ENGINE_VERSION,
  VALID_REDLINE_POLICIES,
  SARIF_REDLINE_RULES,
  MAX_OOXML_BYTES,
  MAX_PDF_BYTES,
} from '../src/doc-redline.mjs';
import { defangUntrustedText } from '../src/doc-injection.mjs';
import { compareCodepoints } from '../src/ooxml-verify.mjs';
import { handleStandaloneVersionFlag } from '../src/cli-meta.mjs';

const _cliVersionExit = handleStandaloneVersionFlag(process.argv.slice(2), 'sophon-doc-redline');
if (_cliVersionExit !== null) process.exit(_cliVersionExit);

const DOC_EXT_RE = /\.(docx|xlsx|pptx|docm|xlsm|pptm|pdf)$/i;
const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', 'dist', 'build', '.next']);
const MAX_DOC_BYTES = Math.max(MAX_OOXML_BYTES, MAX_PDF_BYTES);

const USAGE = `sophon-doc-redline v${REDLINE_ENGINE_VERSION} — Offline Document Redline, Track-Changes & Review-Comment Audit CLI

Usage:
  sophon-doc-redline [options] <file-or-dir...>

Options:
  --policy <PROFILE>           review_audit (default) or signoff_gate
  --fail-on <LEVEL>            block (default), review, or none
  --max-preview-tokens <N>     Accept-all vs reject-all preview token budget (128..8000, default 1200)
  --no-previews                Omit changed-paragraph accept_all/reject_all previews
  --no-resolved-comments       Omit resolved comments from comments[] output
  --markdown-out <PATH>        Write fenced markdown_digest (single-file mode) to PATH
  --sarif <PATH>               Write OASIS SARIF 2.1.0 report (Zero-Echo & Zero-Reinjection)
  --summary-file <PATH>        Append Markdown audit table (e.g. $GITHUB_STEP_SUMMARY)
  --allow-empty                Exit 0 when target directories contain 0 matching documents
  --json                       Emit machine-readable JSON (default)
  -h, --help                   Show this help (only when passed alone)
`;

function wellFormed(str) {
  const s = String(str === undefined || str === null ? '' : str);
  return typeof s.toWellFormed === 'function' ? s.toWellFormed() : s;
}

function displayRelPath(filePath) {
  const rel = path.relative(process.cwd(), path.resolve(filePath));
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) return path.basename(filePath);
  return rel.split(path.sep).join('/');
}

function safeSarifUri(filePath) {
  return displayRelPath(filePath)
    .split('/')
    .map((seg) => encodeURIComponent(seg).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase()))
    .join('/');
}

function escapeMarkdownCode(str) {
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
    if (cp < 0x20 || cp === 0x7f || /[`|<>\[\]&]/.test(ch)) out.push('_');
    else out.push(ch);
  }
  return out.join('');
}

function collectFiles(targets) {
  const out = [];
  const seen = new Set();
  const walkDir = (dirAbs) => {
    const entries = fs.readdirSync(dirAbs, { withFileTypes: true }).sort((a, b) => compareCodepoints(a.name, b.name));
    for (const ent of entries) {
      if (ent.isSymbolicLink()) continue;
      const full = path.join(dirAbs, ent.name);
      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        walkDir(full);
      } else if (ent.isFile() && DOC_EXT_RE.test(ent.name) && !seen.has(full)) {
        seen.add(full);
        out.push(full);
      }
    }
  };
  for (const t of targets) {
    const abs = path.resolve(t);
    let st;
    try {
      st = fs.statSync(abs);
    } catch (err) {
      throw new Error(`Cannot access '${t}': ${err.message}`);
    }
    if (st.isDirectory()) {
      walkDir(abs);
    } else if (st.isFile()) {
      if (!DOC_EXT_RE.test(abs)) {
        throw new Error(`Unsupported explicit file extension: '${t}' (expected .docx/.xlsx/.pptx/.pdf)`);
      }
      if (!seen.has(abs)) {
        seen.add(abs);
        out.push(abs);
      }
    } else {
      throw new Error(`Unsupported target type: '${t}'`);
    }
  }
  return out;
}

function parseArgs(argv) {
  if (argv.length === 1 && (argv[0] === '-h' || argv[0] === '--help')) {
    return { helpOnly: true };
  }
  const opts = {
    policy: 'review_audit',
    failOn: 'block',
    maxPreviewTokens: 1200,
    includePreviews: true,
    includeResolvedComments: true,
    markdownOut: '',
    sarifPath: '',
    summaryFile: '',
    allowEmpty: false,
    json: true,
    targets: [],
  };

  let positionalOnly = false;
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (!positionalOnly && tok === '--') {
      positionalOnly = true;
      continue;
    }
    if (!positionalOnly && (tok === '-h' || tok === '--help')) {
      throw new Error('-h/--help cannot be combined with other options or targets.');
    }
    if (!positionalOnly && tok.startsWith('-')) {
      const eqIdx = tok.indexOf('=');
      const flag = eqIdx === -1 ? tok : tok.slice(0, eqIdx);
      const eqVal = eqIdx === -1 ? null : tok.slice(eqIdx + 1);
      const takeVal = () => (eqVal !== null ? eqVal : argv[++i]);

      const validateOutputPath = (flagName, val) => {
        if (!val) throw new Error(`Missing path for ${flagName}`);
        if (val.startsWith('-')) throw new Error(`Invalid path for ${flagName} (looks like a flag): '${val}'`);
        if (/[\r\n\0]/.test(val)) throw new Error(`${flagName} must not contain newline or NUL characters.`);
        return val;
      };

      if (flag === '--policy') {
        const v = takeVal();
        if (!v || !VALID_REDLINE_POLICIES.includes(v)) {
          throw new Error(`Invalid --policy '${v || ''}'. Expected: ${VALID_REDLINE_POLICIES.join(', ')}`);
        }
        opts.policy = v;
      } else if (flag === '--fail-on') {
        const v = takeVal();
        if (!['block', 'review', 'none'].includes(v || '')) {
          throw new Error(`Invalid --fail-on '${v || ''}'. Expected: block, review, none`);
        }
        opts.failOn = v;
      } else if (flag === '--max-preview-tokens') {
        const v = takeVal();
        if (!v || !/^\d+$/.test(v)) throw new Error(`Invalid --max-preview-tokens '${v || ''}'`);
        opts.maxPreviewTokens = Number(v);
      } else if (flag === '--no-previews' && eqVal === null) {
        opts.includePreviews = false;
      } else if (flag === '--no-resolved-comments' && eqVal === null) {
        opts.includeResolvedComments = false;
      } else if (flag === '--markdown-out') {
        opts.markdownOut = validateOutputPath('--markdown-out', takeVal());
      } else if (flag === '--sarif') {
        opts.sarifPath = validateOutputPath('--sarif', takeVal());
      } else if (flag === '--summary-file') {
        opts.summaryFile = validateOutputPath('--summary-file', takeVal());
      } else if (flag === '--allow-empty' && eqVal === null) {
        opts.allowEmpty = true;
      } else if (flag === '--json' && eqVal === null) {
        opts.json = true;
      } else {
        throw new Error(`Unknown option: ${tok}`);
      }
    } else {
      opts.targets.push(tok);
    }
  }
  if (opts.targets.length === 0) {
    throw new Error('At least one file or directory target is required.');
  }
  return opts;
}

function buildSarifReport(fileResults) {
  const sarifResults = [];
  for (const r of fileResults) {
    const uri = safeSarifUri(r.absFile);
    for (const f of r.report.findings || []) {
      const level = f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'medium' ? 'warning' : 'note';
      sarifResults.push({
        ruleId: f.rule_id,
        level,
        message: { text: defangUntrustedText(f.message, 280) },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri },
            },
            logicalLocations: [{ name: defangRedlineAnchor(f.anchor), kind: 'document-anchor' }],
          },
        ],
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
            name: 'sophon-doc-redline',
            version: REDLINE_ENGINE_VERSION,
            informationUri: 'https://cueoffice.ai/docs/cli',
            rules: SARIF_REDLINE_RULES,
          },
        },
        results: sarifResults,
      },
    ],
  };
}

function formatSummaryMarkdown(fileResults, policy) {
  const lines = [
    `### Sophon Document Redline & Review-Comment Audit (\`policy=${policy}\`)`,
    '',
    '| Document | Verdict | Score | Tracked Changes | Open Comments | Value Shifts | Polarity Flips | Security Hits |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |',
  ];
  for (const r of fileResults) {
    const s = r.report.summary || {};
    lines.push(
      `| \`${escapeMarkdownCode(displayRelPath(r.file))}\` | **${r.report.verdict}** | ${r.report.review_hygiene_score}/100 | ${s.tracked_changes_count || 0} | ${s.unresolved_comments_count || 0} | ${s.material_numeric_shifts_count || 0} | ${s.obligation_polarity_flips_count || 0} | ${s.sensitive_or_injection_hits_count || 0} |`
    );
  }
  lines.push('');
  return lines.join('\n');
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`sophon-doc-redline: ${err.message}\n`);
    return 2;
  }
  if (opts.helpOnly) {
    process.stdout.write(USAGE);
    return 0;
  }

  let files;
  try {
    files = collectFiles(opts.targets);
  } catch (err) {
    process.stderr.write(`sophon-doc-redline: ${err.message}\n`);
    return 2;
  }

  if (files.length === 0) {
    if (opts.allowEmpty) {
      try {
        if (opts.sarifPath) {
          const emptySarif = buildSarifReport([]);
          fs.mkdirSync(path.dirname(path.resolve(opts.sarifPath)), { recursive: true });
          fs.writeFileSync(opts.sarifPath, JSON.stringify(emptySarif, null, 2) + '\n', 'utf8');
        }
        if (opts.summaryFile) {
          fs.mkdirSync(path.dirname(path.resolve(opts.summaryFile)), { recursive: true });
          fs.appendFileSync(opts.summaryFile, formatSummaryMarkdown([], opts.policy), 'utf8');
        }
        if (process.env.GITHUB_OUTPUT) {
          let ghLines = 'checked-count=0\nfailed-count=0\nhighest-risk=NO_DOCUMENTS_CHECKED\n';
          if (opts.sarifPath) ghLines += `sarif-file=${opts.sarifPath}\n`;
          fs.appendFileSync(process.env.GITHUB_OUTPUT, ghLines, 'utf8');
        }
      } catch (err) {
        process.stderr.write(`sophon-doc-redline: failed to write output file: ${err.message}\n`);
        return 2;
      }
      process.stdout.write(
        JSON.stringify(
          {
            engine_version: REDLINE_ENGINE_VERSION,
            status: 'NO_DOCUMENTS_CHECKED',
            checked_count: 0,
            failed_count: 0,
            results: [],
          },
          null,
          2
        ) + '\n'
      );
      return 0;
    }
    process.stderr.write('sophon-doc-redline: 0 matching documents found. Pass --allow-empty to permit empty directories.\n');
    return 2;
  }

  if (opts.markdownOut && files.length !== 1) {
    process.stderr.write('sophon-doc-redline: --markdown-out requires exactly 1 target document.\n');
    return 2;
  }

  const readRegularFileBounded = (filePath) => {
    const flags =
      fs.constants.O_RDONLY |
      (fs.constants.O_NOFOLLOW || 0) |
      (fs.constants.O_NONBLOCK || 0);
    let fd;
    try {
      fd = fs.openSync(filePath, flags);
    } catch (err) {
      return { error: err.message };
    }
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile()) {
        return { error: 'Target is not a regular file (symlink/FIFO/device rejected).' };
      }
      if (st.size > MAX_DOC_BYTES) {
        return { oversize: true, size: st.size };
      }
      const chunks = [];
      let total = 0;
      const tmp = Buffer.allocUnsafe(65536);
      while (true) {
        const n = fs.readSync(fd, tmp, 0, tmp.length, null);
        if (n === 0) break;
        total += n;
        if (total > MAX_DOC_BYTES) {
          return { oversize: true, size: total };
        }
        chunks.push(Buffer.from(tmp.subarray(0, n)));
      }
      return { buffer: Buffer.concat(chunks, total) };
    } catch (err) {
      return { error: err.message };
    } finally {
      fs.closeSync(fd);
    }
  };

  const fileResults = [];
  let failedCount = 0;
  let errorCount = 0;

  for (const filePath of files) {
    const readRes = readRegularFileBounded(filePath);
    if (readRes.error) {
      errorCount += 1;
      process.stderr.write(`[ERROR] ${displayRelPath(filePath)}: ${readRes.error}\n`);
      continue;
    }
    if (readRes.oversize) {
      errorCount += 1;
      const fc = buildFailClosedRedlineResult({
        format: filePath.toLowerCase().endsWith('.pdf') ? 'pdf' : 'ooxml',
        bytes: readRes.size,
        etag: '',
        policy: opts.policy,
        reason: `File exceeds ${MAX_DOC_BYTES}-byte offline audit cap; fail-closed.`,
      });
      const breachedOversize = opts.failOn !== 'none';
      if (breachedOversize) failedCount += 1;
      fileResults.push({ file: displayRelPath(filePath), absFile: filePath, breached: breachedOversize, report: fc });
      process.stderr.write(`[ERROR] ${displayRelPath(filePath)}: exceeds ${MAX_DOC_BYTES}-byte limit\n`);
      continue;
    }
    const buf = readRes.buffer;

    const report = auditDocumentRevisionsBuffer(buf, {
      policy: opts.policy,
      include_previews: opts.includePreviews,
      max_preview_tokens: opts.maxPreviewTokens,
      include_resolved_comments: opts.includeResolvedComments,
      include_markdown_digest: true,
    });

    if (!report.valid_document) {
      errorCount += 1;
    }
    let breached = false;
    if (opts.failOn === 'block') {
      breached = report.verdict === 'REVIEW_BLOCKERS_DETECTED';
    } else if (opts.failOn === 'review') {
      breached = report.verdict === 'REVIEW_BLOCKERS_DETECTED' || report.verdict === 'REVIEW_REQUIRED';
    }
    if (breached) failedCount += 1;

    fileResults.push({
      file: displayRelPath(filePath),
      absFile: filePath,
      breached,
      report,
    });
  }

  try {
    if (opts.sarifPath) {
      const sarif = buildSarifReport(fileResults);
      fs.mkdirSync(path.dirname(path.resolve(opts.sarifPath)), { recursive: true });
      fs.writeFileSync(opts.sarifPath, JSON.stringify(sarif, null, 2) + '\n', 'utf8');
    }

    if (opts.summaryFile) {
      fs.mkdirSync(path.dirname(path.resolve(opts.summaryFile)), { recursive: true });
      fs.appendFileSync(opts.summaryFile, formatSummaryMarkdown(fileResults, opts.policy), 'utf8');
    }

    if (opts.markdownOut && fileResults.length === 1 && fileResults[0].report.markdown_digest) {
      fs.mkdirSync(path.dirname(path.resolve(opts.markdownOut)), { recursive: true });
      fs.writeFileSync(opts.markdownOut, fileResults[0].report.markdown_digest + '\n', 'utf8');
    }

    if (process.env.GITHUB_OUTPUT) {
      let highestRisk = errorCount > 0 ? 'blockers_detected' : 'clean';
      for (const r of fileResults) {
        if (r.report.status === 'blockers_detected') {
          highestRisk = 'blockers_detected';
          break;
        }
        if (r.report.status === 'review_required' && highestRisk !== 'blockers_detected') {
          highestRisk = 'review_required';
        }
      }
      let ghLines = `checked-count=${fileResults.length}\nfailed-count=${failedCount}\nhighest-risk=${highestRisk}\n`;
      if (opts.sarifPath) ghLines += `sarif-file=${opts.sarifPath}\n`;
      fs.appendFileSync(process.env.GITHUB_OUTPUT, ghLines, 'utf8');
    }
  } catch (err) {
    process.stderr.write(`sophon-doc-redline: failed to write output file: ${err.message}\n`);
    return 2;
  }

  const publicResults = fileResults.map(({ file, breached, report }) => ({ file, breached, report }));
  const output =
    publicResults.length === 1
      ? { file: publicResults[0].file, breached: publicResults[0].breached, ...publicResults[0].report }
      : {
          engine_version: REDLINE_ENGINE_VERSION,
          policy: opts.policy,
          fail_on: opts.failOn,
          checked_count: publicResults.length,
          failed_count: failedCount,
          error_count: errorCount,
          results: publicResults,
        };

  process.stdout.write(JSON.stringify(output, null, 2) + '\n');

  if (errorCount > 0) return 2;
  return failedCount > 0 ? 1 : 0;
}

process.exitCode = main();
