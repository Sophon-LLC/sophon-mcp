#!/usr/bin/env node
/**
 * sophon-ooxml-sanitize — Zero-dependency Copy-Only OOXML (.docx / .xlsx / .pptx) Safe Sanitizer CLI
 *
 * Strictly non-destructive: NEVER modifies the source file in place. Writes only to a new --out path
 * (or runs in --dry-run mode) with atomic O_EXCL write, symlink rejection, optional --if-match SHA-256
 * concurrency lock, and built-in Before-vs-After security verification.
 *
 * Exit codes:
 *   0  Sanitized (or dry-run succeeded) and verified clean
 *   1  Sanitized copy still contains remaining security/hygiene findings (when --fail-on-remaining is set)
 *   2  Usage error, ETag mismatch, unsafe/encrypted archive, or I/O error
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  sanitizeOoxmlBuffer,
  SANITIZE_ENGINE_VERSION,
  VALID_SANITIZE_PRESETS,
  VALID_REDLINE_MODES,
} from '../src/ooxml-sanitize.mjs';
import { MAX_OOXML_BYTES } from '../src/ooxml-audit.mjs';
import { handleStandaloneVersionFlag } from '../src/cli-meta.mjs';

const _cliVersionExit = handleStandaloneVersionFlag(process.argv.slice(2), 'sophon-ooxml-sanitize');
if (_cliVersionExit !== null) process.exit(_cliVersionExit);

const USAGE = `sophon-ooxml-sanitize v${SANITIZE_ENGINE_VERSION} — Copy-Only Deterministic OOXML (.docx/.xlsx/.pptx) Safe Sanitizer

Usage:
  sophon-ooxml-sanitize <input.docx|xlsx|pptx> --out <clean.docx|xlsx|pptx> [options]
  sophon-ooxml-sanitize <input.docx|xlsx|pptx> --dry-run [options]

Options:
  --out <PATH>                 Destination path for sanitized copy (required unless --dry-run; never overwrites input)
  --dry-run                    Compute full sanitization delta & before/after audit without writing a file
  --preset <NAME>              external_share (default), rag_clean, or strict_clean
  --redline-mode <MODE>        accept_all (default), reject_all, or keep
  --if-match <SHA256>          Require input file SHA-256 to match (fail closed with exit 2 on mismatch)
  --keep-comments              Preserve internal comments
  --keep-hidden-layers         Preserve vanished Word text, hidden/veryHidden sheets, and hidden slides
  --keep-speaker-notes         Preserve PowerPoint speaker notes
  --keep-metadata              Preserve docProps metadata & customXml
  --keep-embeddings            Preserve embedded files under embeddings/
  --strip-external-hyperlinks  Also remove external hyperlinks (default true in strict_clean)
  --force                      Allow replacing an existing distinct --out file (still refuses overwriting input)
  --fail-on-remaining          Exit 1 if post-sanitization audit still reports any residual findings
  --json                       Emit machine-readable JSON (default)
  -h, --help                   Show this help
`;

function readBoundedFileNoFollow(filePath) {
  const abs = path.resolve(filePath);
  const stL = fs.lstatSync(abs);
  if (stL.isSymbolicLink()) throw new Error(`Refusing symlink input path: ${filePath}`);
  if (!stL.isFile()) throw new Error(`Input is not a regular file: ${filePath}`);
  if (stL.size > MAX_OOXML_BYTES) throw new Error(`Input exceeds ${MAX_OOXML_BYTES} byte limit (${stL.size} bytes).`);
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(abs, flags);
  try {
    const stF = fs.fstatSync(fd);
    if (!stF.isFile() || stF.size > MAX_OOXML_BYTES) {
      throw new Error(`Input failed bounded file check (${stF.size} bytes).`);
    }
    const buf = Buffer.allocUnsafe(stF.size);
    let offset = 0;
    while (offset < stF.size) {
      const n = fs.readSync(fd, buf, offset, stF.size - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    return { abs, dev: stF.dev, ino: stF.ino, buf: buf.subarray(0, offset) };
  } finally {
    fs.closeSync(fd);
  }
}

function writeAtomicSafe(inputMeta, outPath, data, force) {
  if (!outPath || !String(outPath).trim()) {
    throw new Error('Refusing empty or whitespace --out path.');
  }
  const outAbs = path.resolve(outPath);
  const inReal = fs.realpathSync(inputMeta.abs);
  const parentDir = path.dirname(outAbs);
  if (!fs.existsSync(parentDir)) {
    throw new Error(`Output directory does not exist: ${parentDir}`);
  }
  const parentReal = fs.realpathSync(parentDir);
  const resolvedOut = path.join(parentReal, path.basename(outAbs));
  if (resolvedOut === inReal) {
    throw new Error('Refusing in-place overwrite: --out must be a distinct path from the source document.');
  }
  let exists = false;
  try {
    const lst = fs.lstatSync(resolvedOut);
    if (lst.isSymbolicLink()) throw new Error(`Refusing symlink output target: ${outPath}`);
    if (!lst.isFile()) throw new Error(`Output path exists and is not a regular file: ${outPath}`);
    if (lst.dev === inputMeta.dev && lst.ino === inputMeta.ino) {
      throw new Error('Refusing in-place overwrite (same inode / case-insensitive alias / hardlink as source document).');
    }
    try {
      if (fs.realpathSync(resolvedOut) === inReal) {
        throw new Error('Refusing in-place overwrite: --out resolves to the source document.');
      }
    } catch (e) {
      if (e && /Refusing in-place/i.test(String(e.message || e))) throw e;
    }
    exists = true;
  } catch (err) {
    if (err && err.code !== 'ENOENT') throw err;
  }
  if (exists && !force) {
    throw new Error(`Output file already exists (pass --force to replace distinct copy): ${outPath}`);
  }
  const tmpName = `.sophon-sanitize-${process.pid}-${crypto.randomBytes(6).toString('hex')}.tmp`;
  const tmpPath = path.join(parentReal, tmpName);
  const flags = fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(tmpPath, flags, 0o600);
  try {
    fs.writeSync(fd, data, 0, data.length, 0);
    fs.fsyncSync(fd);
  } catch (err) {
    try { fs.closeSync(fd); } catch {}
    try { fs.unlinkSync(tmpPath); } catch {}
    throw err;
  }
  fs.closeSync(fd);
  fs.renameSync(tmpPath, resolvedOut);
  return resolvedOut;
}

function parseArgs(argv) {
  if (argv.length === 1 && (argv[0] === '-h' || argv[0] === '--help')) {
    return { help: true };
  }
  const opts = {
    input: null,
    out: null,
    dry_run: false,
    preset: 'external_share',
    redline_mode: undefined,
    if_match_sha256: null,
    force: false,
    fail_on_remaining: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '-h' || a === '--help') throw new Error('-h/--help cannot be combined with targets or other options.');
    if (a === '--json') continue;
    if (a === '--dry-run') { opts.dry_run = true; continue; }
    if (a === '--force') { opts.force = true; continue; }
    if (a === '--fail-on-remaining') { opts.fail_on_remaining = true; continue; }
    if (a === '--keep-comments') { opts.strip_comments = false; continue; }
    if (a === '--keep-hidden-layers') { opts.strip_hidden_layers = false; continue; }
    if (a === '--keep-speaker-notes') { opts.strip_speaker_notes = false; continue; }
    if (a === '--keep-metadata') { opts.strip_metadata = false; continue; }
    if (a === '--keep-embeddings') { opts.strip_embeddings = false; continue; }
    if (a === '--strip-external-hyperlinks') { opts.strip_external_hyperlinks = true; continue; }
    if (a === '--out') {
      if (i + 1 >= argv.length) throw new Error('Missing value for --out');
      opts.out = argv[++i];
      continue;
    }
    if (a === '--preset') {
      if (i + 1 >= argv.length) throw new Error('Missing value for --preset');
      opts.preset = argv[++i];
      continue;
    }
    if (a === '--redline-mode') {
      if (i + 1 >= argv.length) throw new Error('Missing value for --redline-mode');
      opts.redline_mode = argv[++i];
      continue;
    }
    if (a === '--if-match') {
      if (i + 1 >= argv.length) throw new Error('Missing value for --if-match');
      opts.if_match_sha256 = argv[++i];
      continue;
    }
    if (a.startsWith('-')) throw new Error(`Unknown option: ${a}`);
    if (opts.input !== null) throw new Error(`Expected exactly one input file (unexpected extra argument '${a}').`);
    opts.input = a;
  }
  if (!opts.input) throw new Error('Missing input OOXML file (.docx, .xlsx, or .pptx).');
  if (!opts.dry_run && !opts.out) throw new Error('Missing --out <PATH> (or pass --dry-run for preview mode).');
  if (!VALID_SANITIZE_PRESETS.includes(String(opts.preset).toLowerCase())) {
    throw new Error(`Invalid --preset "${opts.preset}". Supported: ${VALID_SANITIZE_PRESETS.join(', ')}`);
  }
  if (opts.redline_mode !== undefined && !VALID_REDLINE_MODES.includes(String(opts.redline_mode).toLowerCase())) {
    throw new Error(`Invalid --redline-mode "${opts.redline_mode}". Supported: ${VALID_REDLINE_MODES.join(', ')}`);
  }
  return opts;
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(2);
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    process.exit(0);
  }

  let fileData;
  try {
    fileData = readBoundedFileNoFollow(opts.input);
  } catch (err) {
    process.stdout.write(JSON.stringify({ ok: false, error_code: 'IO_ERROR', error: err.message }, null, 2) + '\n');
    process.exit(2);
  }

  const res = sanitizeOoxmlBuffer(fileData.buf, opts);
  if (!res.ok) {
    const { sanitized_buffer: _sb, ...pub } = res;
    process.stdout.write(JSON.stringify(pub, null, 2) + '\n');
    process.exit(2);
  }

  let writtenPath = null;
  if (!opts.dry_run && res.sanitized_buffer) {
    try {
      writtenPath = writeAtomicSafe(fileData, opts.out, res.sanitized_buffer, opts.force);
    } catch (err) {
      process.stdout.write(JSON.stringify({ ok: false, error_code: 'WRITE_ERROR', error: err.message }, null, 2) + '\n');
      process.exit(2);
    }
  }

  const { sanitized_buffer: _drop, ...report } = res;
  report.input_file = path.basename(opts.input);
  if (writtenPath) report.output_file = path.basename(writtenPath);
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');

  if (opts.fail_on_remaining && report.before_vs_after && !report.before_vs_after.verified_clean) {
    process.exit(1);
  }
  process.exit(0);
}

main();
