#!/usr/bin/env node
import http from 'node:http';
import readline from 'node:readline';
import { handleJsonRpc, PROTOCOL_VERSION, PROMPTS, RESOURCES, SERVER_INFO, TOOLS } from './server.mjs';

const args = process.argv.slice(2);
const useHttp = args.includes('--http');
const portIdx = args.indexOf('--port');
const port = portIdx !== -1 && args[portIdx + 1] ? Number(args[portIdx + 1]) : Number(process.env.PORT || 3333);
const host = process.env.HOST || '127.0.0.1';

if (useHttp) {
  const server = http.createServer((req, res) => {
    const urlPath = (req.url || '/').split('?')[0];
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === 'GET' && urlPath === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'ok',
          protocolVersion: PROTOCOL_VERSION,
          server: SERVER_INFO,
          tools: TOOLS.map((t) => t.name),
          resources: RESOURCES.map((r) => r.uri),
          prompts: PROMPTS.map((p) => p.name),
        })
      );
      return;
    }

    if (req.method === 'GET' && urlPath === '/.well-known/mcp/server-card.json') {
      const origin = `http://${req.headers.host || `${host}:${port}`}`;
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
              'Zero-dependency MIT MCP server for local PDF redaction/metadata auditing, OOXML (.docx/.xlsx/.pptx) security & outbound leak auditing, invisible Unicode prompt-injection scanning, and 17 voice-agent benchmarks.',
            documentationUrl: 'https://cueoffice.ai/docs/mcp',
          },
          transport: { type: 'streamable-http', endpoint: `${origin}/mcp` },
          capabilities: {
            tools: { listChanged: false },
            resources: { subscribe: false, listChanged: false },
            prompts: { listChanged: false },
          },
          tools: TOOLS,
          resources: RESOURCES,
          prompts: PROMPTS,
          repository: 'https://github.com/Sophon-LLC/sophon-mcp',
        })
      );
      return;
    }

    if (req.method === 'POST' && urlPath === '/mcp') {
      const chunks = [];
      let total = 0;
      const MAX_BODY = 8 * 1024 * 1024;
      req.on('data', (chunk) => {
        total += chunk.length;
        if (total <= MAX_BODY) chunks.push(chunk);
      });
      req.on('end', () => {
        if (total > MAX_BODY) {
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Payload too large' }));
          return;
        }
        try {
          const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          const reply = handleJsonRpc(parsed, { transport: 'http' });
          if (reply === null) {
            res.writeHead(202);
            res.end();
            return;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(reply));
        } catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32700, message: `Parse error: ${err.message}` },
          }));
        }
      });
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found. Use POST /mcp or GET /health.' }));
  });

  server.listen(port, host, () => {
    process.stderr.write(`sophon-mcp Streamable HTTP listening on http://${host}:${port}/mcp\n`);
  });
} else {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const parsed = JSON.parse(trimmed);
      const reply = handleJsonRpc(parsed, { transport: 'stdio' });
      if (reply !== null) {
        process.stdout.write(JSON.stringify(reply) + '\n');
      }
    } catch (err) {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: `Parse error: ${err.message}` },
        }) + '\n'
      );
    }
  });
}
