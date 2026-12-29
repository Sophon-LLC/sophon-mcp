#!/usr/bin/env node
/**
 * Reproducible zero-runtime-dependency bundler for the Cue Office Inspector SEP-1865 MCP App UI.
 *
 * Bundles `src/ui/inspector-app.mjs` + pure zero-dependency `src/ui/sep1865-client.mjs`
 * via esbuild in a disposable temp directory (zero third-party runtime libraries, zero Zod v4
 * dead code, zero `Function` constructor probes), enforces `< 140 KiB` HTML size ceiling +
 * `0 innerHTML` / `0 eval` / `0 Function` / valid `vm.Script`, and writes or `--check`s both
 * `src/ui/inspector-app.html` and `src/ui/inspector-app-html.mjs` byte-for-byte identically.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const UI_SRC = path.join(ROOT, 'src/ui/inspector-app.mjs');
const UI_CSS = path.join(ROOT, 'src/ui/inspector-app.css');
const UI_HTML = path.join(ROOT, 'src/ui/inspector-app.html');
const UI_HTML_MJS = path.join(ROOT, 'src/ui/inspector-app-html.mjs');
const PKG_JSON = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const CHECK_ONLY = process.argv.includes('--check');
const MAX_HTML_BYTES = 140 * 1024;

const existingHtml = fs.readFileSync(UI_HTML, 'utf8');
const styleOpen = '<style>';
const styleOpenIdx = existingHtml.indexOf(styleOpen);
const styleCloseIdx = existingHtml.indexOf('</style>');
const scriptOpen = '<script>\n';
const scriptOpenIdx = existingHtml.indexOf(scriptOpen);
const scriptCloseIdx = existingHtml.lastIndexOf('\n</script>');
if (
  styleOpenIdx === -1 ||
  styleCloseIdx === -1 ||
  styleCloseIdx <= styleOpenIdx ||
  scriptOpenIdx === -1 ||
  scriptCloseIdx === -1 ||
  scriptCloseIdx <= scriptOpenIdx
) {
  throw new Error('Could not locate <style>...</style> and <script>...</script> template bounds in src/ui/inspector-app.html');
}
const htmlBeforeStyle = existingHtml.slice(0, styleOpenIdx + styleOpen.length);
const htmlBetweenStyleAndScript = existingHtml.slice(styleCloseIdx, scriptOpenIdx + scriptOpen.length);
const htmlSuffix = existingHtml.slice(scriptCloseIdx);

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sophon-ui-build-'));
try {
  fs.writeFileSync(path.join(tmpDir, 'package.json'), JSON.stringify({ name: 'ui-build', private: true }) + '\n');
  execFileSync('npm', ['install', '--no-audit', '--no-fund', '--silent', 'esbuild@0.28.2'], {
    cwd: tmpDir,
    stdio: 'inherit',
  });
  const outCssPath = path.join(tmpDir, 'bundle.css');
  const outJsPath = path.join(tmpDir, 'bundle.js');
  const esbuildBin = path.join(tmpDir, 'node_modules/.bin/esbuild');
  execFileSync(
    esbuildBin,
    [
      UI_CSS,
      '--minify',
      `--outfile=${outCssPath}`,
    ],
    {
      cwd: ROOT,
      stdio: 'inherit',
    }
  );
  execFileSync(
    esbuildBin,
    [
      UI_SRC,
      '--bundle',
      '--format=iife',
      '--minify',
      '--target=es2022',
      `--outfile=${outJsPath}`,
    ],
    {
      cwd: ROOT,
      stdio: 'inherit',
    }
  );

  let css = fs.readFileSync(outCssPath, 'utf8').trim();
  css = css.replace(/<\/style/gi, '<\\/style');
  let js = fs.readFileSync(outJsPath, 'utf8').trim();
  js = js.replace(/<\/script/gi, '<\\/script');

  // Mandatory static safety gates
  if (/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b/.test(js)) {
    throw new Error('UI bundle static check FAILED: unsafe HTML sink detected.');
  }
  if (/\beval\s*\(/.test(js)) {
    throw new Error('UI bundle static check FAILED: eval() detected.');
  }
  if (/(?<!\.)\bFunction\b(?!\.prototype\b)/.test(js)) {
    throw new Error('UI bundle static check FAILED: residual Function constructor reference detected.');
  }
  if (!js.includes(PKG_JSON.version)) {
    throw new Error(`UI bundle static check FAILED: expected APP_VERSION ${PKG_JSON.version} in bundle.`);
  }
  const sarifSrc = fs.readFileSync(path.join(ROOT, 'src/ui/sarif-export.mjs'), 'utf8');
  if (!sarifSrc.includes(`SARIF_UI_VERSION = '${PKG_JSON.version}'`)) {
    throw new Error(`UI bundle static check FAILED: SARIF_UI_VERSION in src/ui/sarif-export.mjs must equal ${PKG_JSON.version}.`);
  }
  new vm.Script(js, { filename: 'inspector-app.bundle.js' });

  const fullHtml = `${htmlBeforeStyle}${css}${htmlBetweenStyleAndScript}${js}${htmlSuffix}`;
  const htmlBytes = Buffer.byteLength(fullHtml, 'utf8');
  if (htmlBytes > MAX_HTML_BYTES) {
    throw new Error(`UI bundle size gate FAILED: ${htmlBytes} bytes exceeds ${MAX_HTML_BYTES} byte diet ceiling.`);
  }
  const mjsContent =
    `export const INSPECTOR_APP_URI = "ui://cue-office/inspector.html";\n` +
    `export const INSPECTOR_APP_MIME = "text/html;profile=mcp-app";\n` +
    `export const INSPECTOR_APP_HTML = ${JSON.stringify(fullHtml)};\n`;

  if (CHECK_ONLY) {
    const curHtml = fs.readFileSync(UI_HTML, 'utf8');
    const curMjs = fs.readFileSync(UI_HTML_MJS, 'utf8');
    if (curHtml !== fullHtml || curMjs !== mjsContent) {
      throw new Error('UI bundle check FAILED: inspector-app.html / inspector-app-html.mjs out of sync with src/ui/*.mjs (run npm run build:ui).');
    }
    console.log(`Checked Cue Office Inspector UI v${PKG_JSON.version}: ${htmlBytes} bytes (0 drift, 0 innerHTML, 0 eval, 0 Function, vm.Script OK)`);
  } else {
    fs.writeFileSync(UI_HTML, fullHtml, 'utf8');
    fs.writeFileSync(UI_HTML_MJS, mjsContent, 'utf8');
    console.log(
      `Built Cue Office Inspector UI v${PKG_JSON.version}: ${htmlBytes} bytes (0 innerHTML, 0 eval, 0 Function, vm.Script OK)`
    );
  }
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
