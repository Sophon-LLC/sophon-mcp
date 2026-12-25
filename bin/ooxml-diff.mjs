#!/usr/bin/env node
/**
 * sophon-ooxml-diff — Zero-dependency L3 Structural & Semantic OOXML Diff CLI
 * Compare two versions of a .docx, .xlsx, or .pptx file offline with security delta,
 * formula-override detection, untrusted-data envelope, and strict token budgeting.
 *
 * Exit codes:
 *   0  Valid diff completed
 *   2  Invalid/unreadable file, format mismatch, or CLI usage error
 */

import fs from 'node:fs';
import path from 'node:path';
import { diffOoxmlBuffers, MAX_OOXML_BYTES, DIFF_ENGINE_VERSION } from '../src/ooxml-diff.mjs';

const USAGE = `sophon-ooxml-diff v${DIFF_ENGINE_VERSION} — Offline L3 Structural OOXML (.docx/.xlsx/.pptx) Diff CLI

Usage:
  sophon-ooxml-diff <before.docx|xlsx|pptx> <after.docx|xlsx|pptx> [options]

Options:
  --max-tokens <N>           Token budget cap (100..16000, default 2000)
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
    files: [],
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
      if (a === '--max-tokens' || a.startsWith('--max-tokens=')) {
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
process.exit(0);
