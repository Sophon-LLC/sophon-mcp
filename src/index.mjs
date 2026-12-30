#!/usr/bin/env node
import http from 'node:http';
import readline from 'node:readline';
import {
  handleJsonRpcPayload,
  PROTOCOL_VERSION,
  PROMPTS,
  RESOURCES,
  SERVER_INFO,
  SUPPORTED_PROTOCOL_VERSIONS,
  TOOLS,
  TOOLSET_SUMMARY,
  resolveToolset,
  resolveToolsetFromSearchParams,
} from './server.mjs';
import { INSPECTOR_APP_MIME, INSPECTOR_APP_URI } from './ui/inspector-app-html.mjs';
import { handleStandaloneVersionFlag } from './cli-meta.mjs';

const args = process.argv.slice(2);
const versionExit = handleStandaloneVersionFlag(args, 'sophon-mcp');
if (versionExit !== null) process.exit(versionExit);
if (args.length === 1 && (args[0] === '-h' || args[0] === '--help')) {
  process.stdout.write(
    `sophon-mcp ${SERVER_INFO.version} — Zero-dependency MIT MCP Server (stdio + Streamable HTTP)\n\n` +
      'Usage:\n' +
      '  sophon-mcp [--toolset full|core|security]           Run over stdio (default)\n' +
      '  sophon-mcp --http [--port 3333] [--toolset ...]     Run loopback Streamable HTTP server\n' +
      '  sophon-mcp -V, --version                            Print version and exit\n' +
      '  sophon-mcp -h, --help                               Show this help\n'
  );
  process.exit(0);
}
for (const tok of args) {
  if (tok === '--') break;
  if (tok === '-h' || tok === '--help') {
    process.stderr.write('sophon-mcp: -h/--help cannot be combined with other options.\n');
    process.exit(2);
  }
}
const useHttp = args.includes('--http');
const portIdx = args.indexOf('--port');
const port = portIdx !== -1 && args[portIdx + 1] ? Number(args[portIdx + 1]) : Number(process.env.PORT || 3333);
const host = process.env.HOST || '127.0.0.1';

let cliToolsetSpecified = false;
let cliToolsetRaw = '';
for (let ai = 0; ai < args.length; ai += 1) {
  if (args[ai] === '--toolset') {
    cliToolsetSpecified = true;
    const nextArg = args[ai + 1];
    if (nextArg === undefined || nextArg.startsWith('--')) {
      process.stderr.write('sophon-mcp: Missing value for --toolset. Supported toolsets: full, core, security.\n');
      process.exit(2);
    }
    cliToolsetRaw = nextArg;
    ai += 1;
  } else if (args[ai].startsWith('--toolset=')) {
    cliToolsetSpecified = true;
    cliToolsetRaw = args[ai].slice('--toolset='.length);
  }
}
if (cliToolsetSpecified && String(cliToolsetRaw).trim() === '') {
  process.stderr.write('sophon-mcp: Invalid empty value for --toolset. Supported toolsets: full, core, security.\n');
  process.exit(2);
}
const defaultToolsetRes = resolveToolset(
  cliToolsetSpecified ? cliToolsetRaw : (process.env.SOPHON_MCP_TOOLSET || ''),
  'full',
);
if (!defaultToolsetRes.ok) {
  process.stderr.write(`sophon-mcp: ${defaultToolsetRes.error}\n`);
  process.exit(2);
}
const defaultToolset = defaultToolsetRes.toolset;
const MAX_BODY = 10 * 1024 * 1024;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

function parseHostHeaderHostname(rawHost) {
  const s = String(rawHost || '').trim().toLowerCase();
  if (!s || /[\s/@\\]/.test(s)) return null;
  if (s.startsWith('[')) {
    const m = /^(\[[^\]]+\])(?::(\d{1,5}))?$/.exec(s);
    return m ? m[1] : null;
  }
  const parts = s.split(':');
  if (parts.length > 2) return null;
  if (parts.length === 2 && !/^\d{1,5}$/.test(parts[1])) return null;
  return parts[0] || null;
}

function isAllowedHostHeader(rawHost, boundHost) {
  const hn = parseHostHeaderHostname(rawHost);
  if (!hn) return false;
  if (LOOPBACK_HOSTS.has(hn)) return true;
  const normBound = String(boundHost || '').trim().toLowerCase();
  if (normBound && normBound !== '0.0.0.0' && normBound !== '::') {
    const bracketBound = normBound.includes(':') && !normBound.startsWith('[') ? `[${normBound}]` : normBound;
    if (hn === normBound || hn === bracketBound) return true;
  }
  return false;
}

function validateOriginHeader(rawOrigin, boundHost) {
  if (!rawOrigin) return { allowed: true, echoOrigin: '' };
  const originStr = String(rawOrigin).trim();
  const explicitAllowed = String(process.env.SOPHON_MCP_ALLOWED_ORIGINS || '')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);
  if (explicitAllowed.includes(originStr)) {
    return { allowed: true, echoOrigin: originStr };
  }
  try {
    const u = new URL(originStr);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return { allowed: false, echoOrigin: '' };
    }
    const hn = u.hostname.toLowerCase();
    if (LOOPBACK_HOSTS.has(hn)) {
      return { allowed: true, echoOrigin: originStr };
    }
    const normBound = String(boundHost || '').trim().toLowerCase();
    if (normBound && normBound !== '0.0.0.0' && normBound !== '::') {
      const bracketBound = normBound.includes(':') && !normBound.startsWith('[') ? `[${normBound}]` : normBound;
      if (hn === normBound || hn === bracketBound) {
        return { allowed: true, echoOrigin: originStr };
      }
    }
  } catch {
    return { allowed: false, echoOrigin: '' };
  }
  return { allowed: false, echoOrigin: '' };
}

function formatBoundOrigin(boundHost, boundPort) {
  const h = boundHost.includes(':') && !boundHost.startsWith('[') ? `[${boundHost}]` : boundHost;
  return `http://${h}:${boundPort}`;
}

if (useHttp) {
  const server = http.createServer((req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');

    if (!isAllowedHostHeader(req.headers.host, host)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Forbidden Host header (DNS rebinding protection).' }));
      return;
    }

    const originCheck = validateOriginHeader(req.headers.origin, host);
    if (!originCheck.allowed) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Forbidden Origin header.' }));
      return;
    }

    if (originCheck.echoOrigin) {
      res.setHeader('Access-Control-Allow-Origin', originCheck.echoOrigin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, HEAD, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version');
      res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id, Mcp-Protocol-Version');
    }

    const rawUrl = typeof req.url === 'string' && req.url.length > 0 ? req.url : '/';
    const rawPathPart = rawUrl.split('?', 1)[0];
    if (!rawUrl.startsWith('/') || rawUrl.startsWith('//') || /[\x00-\x1f\x7f\\]/.test(rawPathPart)) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Bad Request: invalid request URL.' }));
      return;
    }
    let parsedUrl;
    try {
      parsedUrl = new URL(rawUrl, 'http://127.0.0.1');
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Bad Request: malformed request URL.' }));
      return;
    }
    const urlPath = parsedUrl.pathname;
    const reqToolsetRes = resolveToolsetFromSearchParams(parsedUrl.searchParams, defaultToolset);

function isJsonMediaType(rawContentType) {
  const mime = String(rawContentType || '').split(';', 1)[0].trim().toLowerCase();
  return /^application\/(?:json|json-rpc|[a-z0-9.+-]+\+json)$/.test(mime);
}

    if (req.method === 'OPTIONS') {
      if (originCheck.echoOrigin) {
        res.setHeader('Access-Control-Max-Age', '600');
      }
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === 'HEAD' && urlPath === '/health') {
      if (!reqToolsetRes.ok) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end();
      return;
    }

    if (req.method === 'GET' && urlPath === '/health') {
      if (!reqToolsetRes.ok) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: reqToolsetRes.error }));
        return;
      }
      const origin = formatBoundOrigin(host, port);
      const endpointSuffix = reqToolsetRes.toolset === 'full' ? '' : `?toolset=${reqToolsetRes.toolset}`;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'ok',
          protocolVersion: PROTOCOL_VERSION,
          server: SERVER_INFO,
          mcpEndpoint: `${origin}/mcp${endpointSuffix}`,
          toolset: reqToolsetRes.toolset,
          toolsets: TOOLSET_SUMMARY,
          tools: reqToolsetRes.tools.map((t) => t.name),
          resources: RESOURCES.map((r) => r.uri),
          prompts: PROMPTS.map((p) => p.name),
        })
      );
      return;
    }

    if (req.method === 'GET' && urlPath === '/.well-known/mcp/server-card.json') {
      if (!reqToolsetRes.ok) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: reqToolsetRes.error }));
        return;
      }
      const origin = formatBoundOrigin(host, port);
      const endpointSuffix = reqToolsetRes.toolset === 'full' ? '' : `?toolset=${reqToolsetRes.toolset}`;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          version: '1.0',
          protocolVersion: PROTOCOL_VERSION,
          name: 'io.github.Sophon-LLC/sophon-mcp',
          title: 'Sophon MCP',
          serverInfo: {
            name: 'io.github.Sophon-LLC/sophon-mcp',
            title: 'Sophon MCP',
            version: SERVER_INFO.version,
            description:
              'Zero-dependency MIT MCP server for Copy-Only Deterministic OOXML Sanitization (sanitize_ooxml_for_sharing), offline Document Redline/Comment Auditing (audit_document_revisions_and_comments), Safe LLM Document Ingestion (prepare_document_for_llm), Prompt-Injection Firewalling, PII/Secret Scanning, PDF redaction/metadata auditing (with ISO 32000-1 /ToUnicode CMap decoding), OOXML (.docx/.xlsx/.pptx) security auditing, L0-L2 progressive context, L3 semantic diffing, deterministic OOXML quality & formula-graph verification, lineage tracing, cross-document numeric reconciliation, invisible Unicode scanning, SEP-1865 MCP App UI, and 17 voice-agent benchmarks.',
            documentationUrl: 'https://cueoffice.ai/docs/mcp',
          },
          transport: { type: 'streamable-http', endpoint: `${origin}/mcp${endpointSuffix}` },
          toolset: reqToolsetRes.toolset,
          toolsets: TOOLSET_SUMMARY,
          capabilities: {
            tools: { listChanged: false },
            resources: { subscribe: false, listChanged: false },
            prompts: { listChanged: false },
          },
          tools: reqToolsetRes.tools,
          resources: RESOURCES,
          prompts: PROMPTS,
          mcpApps: {
            protocol: 'sep-1865',
            resourceUri: INSPECTOR_APP_URI,
            mimeType: INSPECTOR_APP_MIME,
          },
          repository: 'https://github.com/Sophon-LLC/sophon-mcp',
        })
      );
      return;
    }

    if (urlPath === '/mcp' && req.method !== 'POST') {
      res.writeHead(405, {
        'Content-Type': 'application/json',
        Allow: 'POST, OPTIONS',
        'Accept-Post': 'application/json',
      });
      res.end(
        JSON.stringify({
          error: 'Method Not Allowed',
          hint: 'Use POST /mcp with JSON-RPC 2.0 (Streamable HTTP) or GET /.well-known/mcp/server-card.json for discovery.',
        })
      );
      return;
    }

    if (req.method === 'POST' && urlPath === '/mcp') {
      const protoHdr = String(req.headers['mcp-protocol-version'] || '').trim();
      if (protoHdr && !SUPPORTED_PROTOCOL_VERSIONS.includes(protoHdr)) {
        res.writeHead(400, {
          'Content-Type': 'application/json',
          'MCP-Protocol-Version': PROTOCOL_VERSION,
        });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: {
              code: -32600,
              message: `Unsupported MCP-Protocol-Version header "${protoHdr.slice(0, 32)}". Supported: ${SUPPORTED_PROTOCOL_VERSIONS.join(', ')}`,
            },
          })
        );
        return;
      }
      const reqProto = protoHdr || PROTOCOL_VERSION;
      if (!reqToolsetRes.ok) {
        res.writeHead(400, { 'Content-Type': 'application/json', 'MCP-Protocol-Version': reqProto });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32600, message: reqToolsetRes.error },
          })
        );
        return;
      }
      if (!isJsonMediaType(req.headers['content-type'])) {
        res.writeHead(415, {
          'Content-Type': 'application/json',
          'Accept-Post': 'application/json',
          'MCP-Protocol-Version': reqProto,
          Connection: 'close',
        });
        res.once('finish', () => req.destroy());
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: {
              code: -32600,
              message: 'Unsupported Media Type: POST /mcp requires Content-Type: application/json.',
            },
          })
        );
        return;
      }
      const declared = Number(req.headers['content-length'] || 0);
      if (Number.isFinite(declared) && declared > MAX_BODY) {
        res.writeHead(413, { 'Content-Type': 'application/json', 'MCP-Protocol-Version': reqProto });
        res.end(JSON.stringify({ error: 'Payload too large' }));
        req.destroy();
        return;
      }

      const chunks = [];
      let total = 0;
      let aborted = false;
      req.on('data', (chunk) => {
        if (aborted) return;
        total += chunk.length;
        if (total > MAX_BODY) {
          aborted = true;
          res.writeHead(413, { 'Content-Type': 'application/json', 'MCP-Protocol-Version': reqProto });
          res.end(JSON.stringify({ error: 'Payload too large' }));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        if (aborted) return;
        let parsed;
        try {
          parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        } catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json', 'MCP-Protocol-Version': reqProto });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: null,
              error: { code: -32700, message: `Parse error: ${err.message}` },
            })
          );
          return;
        }
        try {
          const { status, body } = handleJsonRpcPayload(parsed, {
            transport: 'http',
            protocolVersion: protoHdr || undefined,
            toolset: reqToolsetRes.toolset,
          });
          const negotiatedProto =
            body &&
            !Array.isArray(body) &&
            body.result &&
            typeof body.result.protocolVersion === 'string' &&
            SUPPORTED_PROTOCOL_VERSIONS.includes(body.result.protocolVersion)
              ? body.result.protocolVersion
              : protoHdr || (Array.isArray(parsed) || Array.isArray(body) ? '2025-03-26' : PROTOCOL_VERSION);
          if (body === null) {
            res.writeHead(status, { 'MCP-Protocol-Version': negotiatedProto });
            res.end();
            return;
          }
          res.writeHead(status, {
            'Content-Type': 'application/json',
            'MCP-Protocol-Version': negotiatedProto,
          });
          res.end(JSON.stringify(body));
        } catch (_err) {
          res.writeHead(500, { 'Content-Type': 'application/json', 'MCP-Protocol-Version': reqProto });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: null,
              error: { code: -32603, message: 'Internal error' },
            })
          );
        }
      });
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found. Use POST /mcp or GET /health.' }));
  });

  server.listen(port, host, () => {
    process.stderr.write(`sophon-mcp Streamable HTTP listening on ${formatBoundOrigin(host, port)}/mcp\n`);
  });
} else {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: `Parse error: ${err.message}` },
        }) + '\n'
      );
      return;
    }
    try {
      const { body } = handleJsonRpcPayload(parsed, { transport: 'stdio', toolset: defaultToolset });
      if (body !== null) {
        process.stdout.write(JSON.stringify(body) + '\n');
      }
    } catch (_err) {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32603, message: 'Internal error' },
        }) + '\n'
      );
    }
  });
}
