#!/usr/bin/env node
/**
 * Reproducible zero-runtime-dependency bundler for the Cue Office Inspector SEP-1865 MCP App UI.
 *
 * Bundles `src/ui/inspector-app.mjs` with `@modelcontextprotocol/ext-apps` via esbuild in a
 * disposable temp directory (so `package.json` stays 100% zero-dependency), neutralizes Zod v4's
 * optional `Function` JIT probe for strict CSP (`script-src 'unsafe-inline'` without `'unsafe-eval'`),
 * validates `0 innerHTML` / `0 eval` / `0 Function` / valid `vm.Script`, and writes both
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
const UI_HTML = path.join(ROOT, 'src/ui/inspector-app.html');
const UI_HTML_MJS = path.join(ROOT, 'src/ui/inspector-app-html.mjs');
const PKG_JSON = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));

const existingHtml = fs.readFileSync(UI_HTML, 'utf8');
const scriptOpen = '<script>\n';
const scriptOpenIdx = existingHtml.indexOf(scriptOpen);
const scriptCloseIdx = existingHtml.lastIndexOf('\n</script>');
if (scriptOpenIdx === -1 || scriptCloseIdx === -1 || scriptCloseIdx <= scriptOpenIdx) {
  throw new Error('Could not locate <script>...</script> template bounds in src/ui/inspector-app.html');
}
const htmlPrefix = existingHtml.slice(0, scriptOpenIdx + scriptOpen.length);
const htmlSuffix = existingHtml.slice(scriptCloseIdx);

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sophon-ui-build-'));
try {
  fs.writeFileSync(path.join(tmpDir, 'package.json'), JSON.stringify({ name: 'ui-build', private: true }) + '\n');
  execFileSync('npm', ['install', '--no-audit', '--no-fund', '--silent', '@modelcontextprotocol/ext-apps', 'esbuild'], {
    cwd: tmpDir,
    stdio: 'inherit',
  });
  const outJsPath = path.join(tmpDir, 'bundle.js');
  const esbuildBin = path.join(tmpDir, 'node_modules/.bin/esbuild');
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
      env: { ...process.env, NODE_PATH: path.join(tmpDir, 'node_modules') },
      stdio: 'inherit',
    }
  );

  let js = fs.readFileSync(outJsPath, 'utf8').trim();
  // Neutralize Zod v4's optional Function-constructor JIT probe so strict CSP (no unsafe-eval) never triggers
  js = js.replace(/try\{let ([A-Za-z0-9_$]+)=Function;return new \1\(""\),!0\}catch\{return!1\}/g, 'return!1');
  js = js.replace(/let ([A-Za-z0-9_$]+)=Function,/g, 'let $1=null,');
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
  // Verify syntactically valid JS via Node vm.Script
  new vm.Script(js, { filename: 'inspector-app.bundle.js' });

  const fullHtml = `${htmlPrefix}${js}${htmlSuffix}`;
  fs.writeFileSync(UI_HTML, fullHtml, 'utf8');
  const mjsContent =
    `export const INSPECTOR_APP_URI = "ui://cue-office/inspector.html";\n` +
    `export const INSPECTOR_APP_MIME = "text/html;profile=mcp-app";\n` +
    `export const INSPECTOR_APP_HTML = ${JSON.stringify(fullHtml)};\n`;
  fs.writeFileSync(UI_HTML_MJS, mjsContent, 'utf8');

  console.log(
    `Built Cue Office Inspector UI v${PKG_JSON.version}: ${Buffer.byteLength(fullHtml, 'utf8')} bytes (0 innerHTML, 0 eval, 0 Function, vm.Script OK)`
  );
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
