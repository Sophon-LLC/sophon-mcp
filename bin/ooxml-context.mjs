#!/usr/bin/env node
/**
 * sophon-ooxml-context — Zero-dependency Progressive OOXML Context CLI (L0 / L1 / L2)
 * Extract token-budgeted Manifest, Structural Outline, or Targeted Anchor Slices from
 * .docx, .xlsx, and .pptx files offline with inline security preflight & Unicode sanitization.
 *
 * Exit codes:
 *   0  Success
 *   2  Invalid/unreadable file, unsupported anchor, or CLI usage error
 */

import fs from 'node:fs';
import path from 'node:path';
import { extractOoxmlContext, MAX_OOXML_BYTES, CONTEXT_ENGINE_VERSION } from '../src/ooxml-context.mjs';
import { handleStandaloneVersionFlag } from '../src/cli-meta.mjs';

const _cliVersionExit = handleStandaloneVersionFlag(process.argv.slice(2), 'sophon-ooxml-context');
if (_cliVersionExit !== null) process.exit(_cliVersionExit);

const USAGE = `sophon-ooxml-context v${CONTEXT_ENGINE_VERSION} — Offline Progressive OOXML (.docx/.xlsx/.pptx) Context CLI

Usage:
  sophon-ooxml-context <file.docx|xlsx|pptx> [options]

Options:
  --level L0|L1|L2           Context depth (default: L0)
                               L0 = Token-budgeted Manifest + security preflight
                               L1 = Structural Outline / Sheet Schema / Slide Outline
                               L2 = Targeted Anchor Slice
  --anchor <anchor>          L2 target (DOCX: sec:0, tbl:0, para:0-20, comments, all;
                               XLSX: sheet:Name, sheet:0!A1:F30, sheet:0!1-25;
                               PPTX: slide:1, slide:1-3, notes:1, notes:all, all)
  --max-tokens <N>           Token budget cap (100..16000)
  --include-hidden           Include tracked deletions, vanished text, hidden sheets/slides & notes
  --keep-invisible-unicode   Do not strip hidden Unicode Tag / Bidi / zero-width chars from text
  --json                     Emit machine-readable JSON (default)
  -h, --help                 Show this help (only when passed alone)
`;

function parseArgs(argv) {
  if (argv.length === 1 && (argv[0] === '-h' || argv[0] === '--help')) {
    return { help: true };
  }
  const opts = {
    file: '',
    level: 'L0',
    anchor: undefined,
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
      if (a === '--level' || a.startsWith('--level=')) {
        const val = a.includes('=') ? a.slice('--level='.length) : argv[++i];
        if (!val || !/^(?:L0|L1|L2)$/i.test(val)) return { error: '--level must be L0, L1, or L2.' };
        opts.level = val.toUpperCase();
      } else if (a === '--anchor' || a.startsWith('--anchor=')) {
        const val = a.includes('=') ? a.slice('--anchor='.length) : argv[++i];
        if (!val) return { error: '--anchor requires a value.' };
        opts.anchor = val;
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
      if (opts.file) return { error: `Expected a single OOXML file path, got extra argument: ${a}` };
      opts.file = a;
    }
  }
  if (!opts.file) return { error: 'Missing required target file (.docx, .xlsx, or .pptx).' };
  return opts;
}

const parsed = parseArgs(process.argv.slice(2));
if (parsed.help) {
  process.stdout.write(USAGE);
  process.exit(0);
}
if (parsed.error) {
  process.stderr.write(`sophon-ooxml-context: ${parsed.error}\n`);
  process.exit(2);
}

const resolved = path.resolve(parsed.file);
let buf;
try {
  const st = fs.statSync(resolved);
  if (!st.isFile()) {
    process.stderr.write(`sophon-ooxml-context: Not a regular file: ${resolved}\n`);
    process.exit(2);
  }
  if (st.size === 0 || st.size > MAX_OOXML_BYTES) {
    process.stderr.write(
      `sophon-ooxml-context: File size (${st.size} bytes) must be between 1 byte and ${MAX_OOXML_BYTES} bytes.\n`
    );
    process.exit(2);
  }
  buf = fs.readFileSync(resolved);
} catch (err) {
  process.stderr.write(`sophon-ooxml-context: Cannot read '${resolved}': ${err.code || err.message}\n`);
  process.exit(2);
}

const res = extractOoxmlContext(buf, {
  level: parsed.level,
  anchor: parsed.anchor,
  max_tokens: parsed.maxTokens,
  include_hidden: parsed.includeHidden,
  strip_invisible_unicode: parsed.stripInvisible,
});

process.stdout.write(JSON.stringify({ file: parsed.file, ...res }, null, 2) + '\n');
if (!res.valid_ooxml_package || res.error) {
  process.exit(2);
}
process.exit(0);
