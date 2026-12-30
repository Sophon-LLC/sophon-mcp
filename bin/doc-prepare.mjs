#!/usr/bin/env node
/**
 * sophon-doc-prepare — Zero-dependency Safe LLM Document Ingestion & Unified Pre-Flight Gate CLI
 *
 * Exit codes:
 *   0  Passed under --fail-on threshold
 *   1  One or more documents breached --fail-on threshold
 *   2  Usage error, missing/unreadable/invalid document, or fail-closed archive rejection
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  prepareDocumentForLlmBuffer,
  PREPARE_ENGINE_VERSION,
  VALID_POLICIES,
  SARIF_PREPARE_RULES,
  MAX_OOXML_BYTES,
  MAX_PDF_BYTES,
} from '../src/doc-prepare.mjs';
import { defangAnchor, defangUntrustedText } from '../src/doc-injection.mjs';
import { compareCodepoints } from '../src/ooxml-verify.mjs';
import { handleStandaloneVersionFlag } from '../src/cli-meta.mjs';

const _cliVersionExit = handleStandaloneVersionFlag(process.argv.slice(2), 'sophon-doc-prepare');
if (_cliVersionExit !== null) process.exit(_cliVersionExit);

const DOC_EXT_RE = /\.(docx|xlsx|pptx|docm|xlsm|pptm|pdf)$/i;
const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', 'dist', 'build', '.next']);
const MAX_DOC_BYTES = Math.max(MAX_OOXML_BYTES, MAX_PDF_BYTES);

const USAGE = `sophon-doc-prepare v${PREPARE_ENGINE_VERSION} — Offline Safe LLM Document Ingestion & Unified Pre-Flight Gate CLI

Usage:
  sophon-doc-prepare [options] <file-or-dir...>

Options:
  --policy <PROFILE>         rag_ingest (default), strict_zero_trust, or external_share_gate
  --fail-on <LEVEL>          block (default), sanitized, or none
  --max-tokens <N>           Safe output token budget per file (256..16000, default 4000)
  --no-mask-pii              Disable inline PII/secret masking (fails safe if high/medium PII exists)
  --no-strip-injections      Disable inline visible injection stripping (fails safe if high/medium injections exist)
  --preserve-ocr             Preserve benign injection-free PDF 3 Tr OCR layers on scanned PDFs
  --markdown-out <PATH>      Write fenced safe_markdown (single-file mode, non-blocked) to PATH
  --markdown-only            Print fenced safe_markdown directly to stdout (single-file mode, non-blocked)
  --sarif <PATH>             Write OASIS SARIF 2.1.0 report (Zero-Echo & Zero-Reinjection)
  --summary-file <PATH>      Append Markdown gate table (e.g. $GITHUB_STEP_SUMMARY)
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
      st = fs.statSync(abs); // Follow explicit CLI targets (never silently skip explicit symlinks)
    } catch (err) {
      throw new Error(`Cannot access '${t}': ${err.message}`);
    }
    if (st.isFile()) {
      if (!seen.has(abs)) {
        seen.add(abs);
        out.push(abs);
      }
    } else if (st.isDirectory()) {
      walkDir(abs);
    } else {
      throw new Error(`Unsupported target type '${t}'`);
    }
  }
  return out;
}

function buildSarif(entries) {
  const results = [];
  for (const { filePath, res } of entries) {
    const uri = safeSarifUri(filePath);
    if (res.verdict === 'BLOCK_RECOMMENDED') {
      const reasons = (res.block_reasons || []).map((r) => defangUntrustedText(r, 140)).join('; ');
      results.push({
        ruleId: 'SOPHON-GATE-001',
        level: 'error',
        message: { text: `[${res.policy} · BLOCK_RECOMMENDED · score ${res.trust_score}/100] ${reasons || 'Blocked by pre-flight gate'}` },
        locations: [{ physicalLocation: { artifactLocation: { uri } } }],
      });
    }
    for (const item of res.redaction_ledger || []) {
      const level = item.severity === 'high' ? 'error' : item.severity === 'medium' ? 'warning' : 'note';
      results.push({
        ruleId: item.rule_id,
        level,
        message: {
          text: `[${item.id} · ${item.action} · ${item.layer} · ${defangAnchor(item.anchor)}] ${item.kind} -> ${item.placeholder}`,
        },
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
            name: 'sophon-doc-prepare',
            informationUri: 'https://cueoffice.ai/docs/cli',
            version: PREPARE_ENGINE_VERSION,
            rules: SARIF_PREPARE_RULES,
          },
        },
        results,
      },
    ],
  };
}

function writeGithubOutput(checkedCount, failedCount, highestRisk, sarifPath) {
  if (!process.env.GITHUB_OUTPUT) return true;
  try {
    const ghLines = [
      `checked-count=${checkedCount}`,
      `failed-count=${failedCount}`,
      `highest-risk=${highestRisk}`,
    ];
    if (sarifPath) ghLines.push(`sarif-file=${sarifPath}`);
    fs.appendFileSync(process.env.GITHUB_OUTPUT, ghLines.join('\n') + '\n', 'utf8');
    return true;
  } catch (err) {
    process.stderr.write(`sophon-doc-prepare: Cannot append GITHUB_OUTPUT: ${err.message}\n`);
    return false;
  }
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 1 && (args[0] === '-h' || args[0] === '--help')) {
    process.stdout.write(USAGE);
    process.exit(0);
  }
  if (args.length === 0) {
    process.stderr.write(USAGE);
    process.exit(2);
  }

  let policy = 'rag_ingest';
  let failOn = 'block';
  let maxTokens = 4000;
  let maskPii = true;
  let stripInjections = true;
  let preserveOcr = false;
  let markdownOut = '';
  let markdownOnly = false;
  let sarifPath = '';
  let summaryFile = '';
  let allowEmpty = false;
  const targets = [];

  let endOfOpts = false;
  let idx = 0;
  const readOptionVal = (flag, inlineVal) => {
    if (inlineVal !== undefined) return inlineVal;
    if (idx + 1 >= args.length) {
      process.stderr.write(`sophon-doc-prepare: Missing value for ${flag}\n`);
      process.exit(2);
    }
    idx += 1;
    return args[idx];
  };
  const readPathOptionVal = (flag, inlineVal) => {
    const val = readOptionVal(flag, inlineVal);
    if (!val || val.startsWith('-') || /[\r\n]/.test(val)) {
      process.stderr.write(`sophon-doc-prepare: Invalid path value for ${flag}\n`);
      process.exit(2);
    }
    return val;
  };

  for (idx = 0; idx < args.length; idx += 1) {
    const raw = args[idx];
    if (endOfOpts) {
      targets.push(raw);
      continue;
    }
    if (raw === '--') {
      endOfOpts = true;
      continue;
    }
    const eqIdx = raw.startsWith('--') ? raw.indexOf('=') : -1;
    const a = eqIdx !== -1 ? raw.slice(0, eqIdx) : raw;
    const inlineVal = eqIdx !== -1 ? raw.slice(eqIdx + 1) : undefined;

    if (a === '--policy') {
      policy = readOptionVal(a, inlineVal);
      if (!VALID_POLICIES.includes(policy)) {
        process.stderr.write(`sophon-doc-prepare: Invalid --policy '${policy}'\n`);
        process.exit(2);
      }
    } else if (a === '--fail-on') {
      failOn = readOptionVal(a, inlineVal);
      if (!['block', 'sanitized', 'none'].includes(failOn)) {
        process.stderr.write(`sophon-doc-prepare: Invalid --fail-on '${failOn}'\n`);
        process.exit(2);
      }
    } else if (a === '--max-tokens') {
      const tokStr = readOptionVal(a, inlineVal);
      if (!/^\d+$/.test(tokStr)) {
        process.stderr.write(`sophon-doc-prepare: Invalid --max-tokens '${tokStr}' (expected integer 256..16000)\n`);
        process.exit(2);
      }
      const n = Number(tokStr);
      if (!Number.isInteger(n) || n < 256 || n > 16000) {
        process.stderr.write(`sophon-doc-prepare: Out-of-range --max-tokens '${tokStr}' (expected 256..16000)\n`);
        process.exit(2);
      }
      maxTokens = n;
    } else if (a === '--no-mask-pii') {
      if (inlineVal !== undefined) { process.stderr.write(`sophon-doc-prepare: Option ${a} does not accept a value\n`); process.exit(2); }
      maskPii = false;
    } else if (a === '--no-strip-injections') {
      if (inlineVal !== undefined) { process.stderr.write(`sophon-doc-prepare: Option ${a} does not accept a value\n`); process.exit(2); }
      stripInjections = false;
    } else if (a === '--preserve-ocr') {
      if (inlineVal !== undefined) { process.stderr.write(`sophon-doc-prepare: Option ${a} does not accept a value\n`); process.exit(2); }
      preserveOcr = true;
    } else if (a === '--markdown-out') {
      markdownOut = readPathOptionVal(a, inlineVal);
    } else if (a === '--markdown-only') {
      if (inlineVal !== undefined) { process.stderr.write(`sophon-doc-prepare: Option ${a} does not accept a value\n`); process.exit(2); }
      markdownOnly = true;
    } else if (a === '--sarif') {
      sarifPath = readPathOptionVal(a, inlineVal);
    } else if (a === '--summary-file') {
      summaryFile = readPathOptionVal(a, inlineVal);
    } else if (a === '--allow-empty') {
      if (inlineVal !== undefined) { process.stderr.write(`sophon-doc-prepare: Option ${a} does not accept a value\n`); process.exit(2); }
      allowEmpty = true;
    } else if (a === '--json') {
      if (inlineVal !== undefined) { process.stderr.write(`sophon-doc-prepare: Option ${a} does not accept a value\n`); process.exit(2); }
      markdownOnly = false;
    } else if (raw.startsWith('-')) {
      process.stderr.write(`sophon-doc-prepare: Unknown option '${raw}'\n`);
      process.exit(2);
    } else {
      targets.push(raw);
    }
  }

  if (targets.length === 0) {
    process.stderr.write('sophon-doc-prepare: No target file or directory provided.\n');
    process.exit(2);
  }

  let files;
  try {
    files = collectFiles(targets);
  } catch (err) {
    process.stderr.write(`sophon-doc-prepare: ${err.message}\n`);
    process.exit(2);
  }

  if (files.length === 0) {
    if (allowEmpty) {
      if (sarifPath) {
        try {
          fs.writeFileSync(sarifPath, JSON.stringify(buildSarif([]), null, 2) + '\n', 'utf8');
        } catch (err) {
          process.stderr.write(`sophon-doc-prepare: Cannot write SARIF '${sarifPath}': ${err.message}\n`);
          process.exit(2);
        }
      }
      if (!writeGithubOutput(0, 0, 'allow', sarifPath)) process.exit(2);
      process.stdout.write(JSON.stringify({ engine_version: PREPARE_ENGINE_VERSION, files_scanned: 0, results: [] }, null, 2) + '\n');
      process.exit(0);
    }
    process.stderr.write('sophon-doc-prepare: No matching Office/PDF documents found.\n');
    process.exit(2);
  }

  if ((markdownOut || markdownOnly) && files.length > 1) {
    process.stderr.write('sophon-doc-prepare: --markdown-out and --markdown-only require a single target file.\n');
    process.exit(2);
  }

  const entries = [];
  let errorCount = 0;
  let failedCount = 0;

  for (const fp of files) {
    let buf;
    try {
      const st = fs.statSync(fp);
      if (st.size > MAX_DOC_BYTES) {
        process.stderr.write(`sophon-doc-prepare: File exceeds ${MAX_DOC_BYTES} byte limit: ${displayRelPath(fp)}\n`);
        errorCount += 1;
        continue;
      }
      buf = fs.readFileSync(fp);
    } catch (err) {
      process.stderr.write(`sophon-doc-prepare: Cannot read '${displayRelPath(fp)}': ${err.message}\n`);
      errorCount += 1;
      continue;
    }

    const res = prepareDocumentForLlmBuffer(buf, {
      policy,
      max_tokens: maxTokens,
      mask_pii: maskPii,
      strip_injections: stripInjections,
      include_safe_markdown: true,
      preserve_ocr_layer: preserveOcr,
    });
    if (!res.valid_document) errorCount += 1;
    const breached =
      (failOn === 'block' && res.verdict === 'BLOCK_RECOMMENDED') ||
      (failOn === 'sanitized' && res.verdict !== 'ALLOW');
    if (breached) failedCount += 1;
    entries.push({ filePath: fp, res });
  }

  if (markdownOut && entries.length === 1) {
    const r0 = entries[0].res;
    if (r0.valid_document && r0.verdict !== 'BLOCK_RECOMMENDED' && r0.safe_markdown) {
      try {
        fs.writeFileSync(markdownOut, r0.safe_markdown + '\n', 'utf8');
      } catch (err) {
        process.stderr.write(`sophon-doc-prepare: Cannot write markdown '${markdownOut}': ${err.message}\n`);
        process.exit(2);
      }
    }
  }
  if (sarifPath) {
    try {
      fs.writeFileSync(sarifPath, JSON.stringify(buildSarif(entries), null, 2) + '\n', 'utf8');
    } catch (err) {
      process.stderr.write(`sophon-doc-prepare: Cannot write SARIF '${sarifPath}': ${err.message}\n`);
      process.exit(2);
    }
  }
  if (summaryFile) {
    try {
      const lines = [
        `### Cue Office Safe LLM Document Gate (${entries.length} file${entries.length === 1 ? '' : 's'} · policy \`${policy}\`)`,
        '',
        '| File | Format | Verdict | Trust Score | Hidden/Concealed Dropped | Injections Stripped | PII Masked |',
        '| --- | --- | --- | --- | --- | --- | --- |',
      ];
      for (const { filePath, res } of entries) {
        const q = res.quarantined_summary;
        const safePath = escapeMarkdownCode(displayRelPath(filePath));
        lines.push(
          `| \`${safePath}\` | \`${escapeMarkdownCode(res.format)}\` | \`${escapeMarkdownCode(res.verdict)}\` | ${res.trust_score}/100 | ${q.hidden_layers_dropped} / ${q.concealed_visual_dropped} | ${q.injections_neutralized} | ${q.pii_tokens_masked} |`,
        );
      }
      lines.push('');
      fs.appendFileSync(summaryFile, lines.join('\n') + '\n', 'utf8');
    } catch (err) {
      process.stderr.write(`sophon-doc-prepare: Cannot append summary '${summaryFile}': ${err.message}\n`);
      process.exit(2);
    }
  }

  let highestRisk = errorCount > 0 ? 'block' : 'allow';
  for (const { res } of entries) {
    if (res.verdict === 'BLOCK_RECOMMENDED') {
      highestRisk = 'block';
      break;
    }
    if (res.verdict === 'ALLOW_WITH_SANITIZATION' && highestRisk !== 'block') {
      highestRisk = 'sanitized';
    }
  }
  if (!writeGithubOutput(entries.length, failedCount, highestRisk, sarifPath)) {
    process.exit(2);
  }

  if (markdownOnly && entries.length === 1) {
    if (entries[0].res.valid_document && entries[0].res.verdict !== 'BLOCK_RECOMMENDED') {
      process.stdout.write(entries[0].res.safe_markdown + '\n');
    }
  } else if (entries.length === 1) {
    process.stdout.write(JSON.stringify(entries[0].res, null, 2) + '\n');
  } else {
    process.stdout.write(
      JSON.stringify(
        {
          engine_version: PREPARE_ENGINE_VERSION,
          policy,
          files_scanned: entries.length,
          failed_count: failedCount,
          results: entries.map(({ filePath, res }) => ({ file: displayRelPath(filePath), ...res })),
        },
        null,
        2,
      ) + '\n',
    );
  }

  if (errorCount > 0) process.exit(2);
  process.exit(failedCount > 0 ? 1 : 0);
}

main();
