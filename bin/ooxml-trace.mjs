#!/usr/bin/env node
/**
 * sophon-ooxml-trace — Zero-dependency Deterministic OOXML Lineage & Impact Tracer CLI
 * Traces XLSX formula precedents/dependents & defined names, DOCX defined terms & cross-references,
 * and PPTX slide-jump links, brand typography & WCAG accessibility offline.
 *
 * Exit codes:
 *   0  Valid lineage trace emitted
 *   2  Usage error, missing/unreadable/invalid OOXML file, or blocked hidden/unknown target
 */

import fs from 'node:fs';
import path from 'node:path';
import { traceOoxmlBuffer, MAX_OOXML_BYTES, TRACE_ENGINE_VERSION } from '../src/ooxml-trace.mjs';
import { handleStandaloneVersionFlag } from '../src/cli-meta.mjs';

const _cliVersionExit = handleStandaloneVersionFlag(process.argv.slice(2), 'sophon-ooxml-trace');
if (_cliVersionExit !== null) process.exit(_cliVersionExit);

const USAGE = `sophon-ooxml-trace v${TRACE_ENGINE_VERSION} — Offline OOXML (.xlsx/.docx/.pptx) Lineage & Impact Tracer CLI

Usage:
  sophon-ooxml-trace <file.xlsx|docx|pptx> [options]

Options:
  --target <TARGET>          Optional trace target (XLSX: "Summary!B5" or "TaxRate"; DOCX: "Effective Date" or "bookmark:sec1"; PPTX: "slide:2")
  --direction <DIR>          XLSX trace direction: both (default), precedents, or dependents
  --max-depth <N>            XLSX BFS hop depth (1..6, default 3)
  --max-tokens <N>           Token budget cap (100..16000, default 2000)
  --include-hidden           Include hidden sheets/slides, hidden defined names & deleted Word runs
  --keep-invisible-unicode   Do not strip hidden Unicode Tag / Bidi / zero-width chars
  --json                     Emit machine-readable JSON (default)
  -h, --help                 Show this help (only when passed alone)
`;

function parseIntOpt(rawVal, flag, lo, hi) {
  if (!rawVal || !/^\d+$/.test(rawVal)) {
    return { error: `${flag} must be an integer between ${lo} and ${hi}.` };
  }
  const n = Number(rawVal);
  if (!Number.isInteger(n) || n < lo || n > hi) {
    return { error: `${flag} must be an integer between ${lo} and ${hi}.` };
  }
  return { value: n };
}

function parseArgs(argv) {
  if (argv.length === 1 && (argv[0] === '-h' || argv[0] === '--help')) {
    return { help: true };
  }
  const opts = {
    files: [],
    target: '',
    direction: 'both',
    maxDepth: undefined,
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
      if (a === '--target' || a.startsWith('--target=')) {
        const v = a.includes('=') ? a.slice('--target='.length) : argv[++i];
        if (!v || !v.trim() || (!a.includes('=') && v.startsWith('-'))) {
          return { error: 'Missing value for --target.' };
        }
        opts.target = v.trim();
      } else if (a === '--direction' || a.startsWith('--direction=')) {
        const v = (a.includes('=') ? a.slice('--direction='.length) : argv[++i] || '').toLowerCase();
        if (!['both', 'precedents', 'dependents'].includes(v)) {
          return { error: '--direction must be one of: both, precedents, dependents.' };
        }
        opts.direction = v;
      } else if (a === '--max-depth' || a.startsWith('--max-depth=')) {
        const v = a.includes('=') ? a.slice('--max-depth='.length) : argv[++i];
        const parsed = parseIntOpt(v, '--max-depth', 1, 6);
        if (parsed.error) return parsed;
        opts.maxDepth = parsed.value;
      } else if (a === '--max-tokens' || a.startsWith('--max-tokens=')) {
        const v = a.includes('=') ? a.slice('--max-tokens='.length) : argv[++i];
        const parsed = parseIntOpt(v, '--max-tokens', 100, 16000);
        if (parsed.error) return parsed;
        opts.maxTokens = parsed.value;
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
  if (opts.files.length !== 1) {
    return { error: `Expected exactly 1 OOXML file path, got ${opts.files.length}.` };
  }
  return opts;
}

const parsed = parseArgs(process.argv.slice(2));
if (parsed.help) {
  process.stdout.write(USAGE);
  process.exit(0);
}
if (parsed.error) {
  process.stderr.write(`sophon-ooxml-trace: ${parsed.error}\n`);
  process.exit(2);
}

const resolved = path.resolve(parsed.files[0]);
let st;
try {
  st = fs.statSync(resolved);
} catch (err) {
  process.stderr.write(`sophon-ooxml-trace: Cannot access file '${resolved}': ${err.code || err.message}\n`);
  process.exit(2);
}
if (!st.isFile()) {
  process.stderr.write(`sophon-ooxml-trace: Path is not a regular file: ${resolved}\n`);
  process.exit(2);
}
if (st.size === 0 || st.size > MAX_OOXML_BYTES) {
  process.stderr.write(`sophon-ooxml-trace: File size (${st.size} bytes) must be between 1 byte and ${MAX_OOXML_BYTES} bytes.\n`);
  process.exit(2);
}

let buf;
try {
  buf = fs.readFileSync(resolved);
} catch (err) {
  process.stderr.write(`sophon-ooxml-trace: Cannot read file '${resolved}': ${err.code || err.message}\n`);
  process.exit(2);
}

const res = traceOoxmlBuffer(buf, {
  target: parsed.target || undefined,
  direction: parsed.direction,
  max_depth: parsed.maxDepth,
  max_tokens: parsed.maxTokens,
  include_hidden: parsed.includeHidden,
  strip_invisible_unicode: parsed.stripInvisible,
});

const safeFile = typeof parsed.files[0].toWellFormed === 'function' ? parsed.files[0].toWellFormed() : parsed.files[0];
const outStr = JSON.stringify({ file: safeFile, ...res }, null, 2) + '\n';
process.stdout.write(typeof outStr.toWellFormed === 'function' ? outStr.toWellFormed() : outStr);
if (!res.valid_ooxml_package || res.error) {
  process.exit(2);
}
process.exit(0);
