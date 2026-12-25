import test from 'node:test';
import assert from 'node:assert/strict';
import worker from './src/index.mjs';

const FAKE_REDACTION_PDF = [
  '%PDF-1.4\n',
  '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
  '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
  '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n',
  '4 0 obj\n<< /Length 96 >>\nstream\n',
  'BT /F1 12 Tf 72 720 Td (Confidential: WORKER-CANARY-4242) Tj ET\n',
  '0 0 0 rg 68 714 290 18 re f\n',
  'endstream\nendobj\n',
  '%%EOF\n',
].join('');

test('GET /health and /.well-known/mcp.json return stateless discovery metadata', async () => {
  const healthRes = await worker.fetch(new Request('https://mcp.example.com/health'));
  assert.equal(healthRes.status, 200);
  const health = await healthRes.json();
  assert.equal(health.ok, true);
  assert.equal(health.stateless, true);
  assert.equal(health.tools.length, 4);

  const wellKnownRes = await worker.fetch(new Request('https://mcp.example.com/.well-known/mcp.json'));
  assert.equal(wellKnownRes.status, 200);
  const wk = await wellKnownRes.json();
  assert.equal(wk.name, 'io.github.Sophon-LLC/sophon-mcp');
  assert.equal(wk.version, '1.0.10');
  assert.equal(wk.endpoint, 'https://mcp.example.com/mcp');
  assert.equal(wk.serverCard, 'https://mcp.example.com/.well-known/mcp/server-card.json');

  const cardRes = await worker.fetch(new Request('https://mcp.example.com/.well-known/mcp/server-card.json'));
  assert.equal(cardRes.status, 200);
  const card = await cardRes.json();
  assert.equal(card.version, '1.0');
  assert.equal(card.protocolVersion, '2025-03-26');
  assert.equal(card.serverInfo.version, '1.0.10');
  assert.equal(card.transport.type, 'streamable-http');
  assert.equal(card.transport.endpoint, 'https://mcp.example.com/mcp');
  assert.equal(card.tools.length, 4);
  assert.ok(card.tools.every((t) => typeof t.title === 'string' && typeof t.inputSchema === 'object'));
});

test('OPTIONS /mcp returns CORS preflight 204', async () => {
  const res = await worker.fetch(new Request('https://mcp.example.com/mcp', { method: 'OPTIONS' }));
  assert.equal(res.status, 204);
  assert.equal(res.headers.get('access-control-allow-origin'), '*');
});

test('POST /mcp handles initialize, notifications/initialized, and tools/list', async () => {
  const initRes = await worker.fetch(
    new Request('https://mcp.example.com/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
    }),
  );
  assert.equal(initRes.status, 200);
  const initJson = await initRes.json();
  assert.equal(initJson.result.protocolVersion, '2025-03-26');
  assert.equal(initJson.result.serverInfo.name, 'sophon-mcp');

  const notifRes = await worker.fetch(
    new Request('https://mcp.example.com/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    }),
  );
  assert.equal(notifRes.status, 202);

  const listRes = await worker.fetch(
    new Request('https://mcp.example.com/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    }),
  );
  const listJson = await listRes.json();
  assert.equal(listJson.result.tools.length, 4);
});

test('POST /mcp audits base64 PDF redaction leaks and rejects file_path over HTTP', async () => {
  const b64 = Buffer.from(FAKE_REDACTION_PDF, 'latin1').toString('base64');
  const auditRes = await worker.fetch(
    new Request('https://mcp.example.com/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'audit_pdf_bytes_locally',
          arguments: { pdf_base64: b64, canary: 'WORKER-CANARY-4242' },
        },
      }),
    }),
  );
  assert.equal(auditRes.status, 200);
  const auditJson = await auditRes.json();
  assert.equal(auditJson.result.isError, undefined);
  assert.equal(auditJson.result.structuredContent.risk_level, 'high');
  assert.equal(auditJson.result.structuredContent.signals.canary_found_in_bytes, true);
  assert.equal(auditJson.result.structuredContent.signals.possible_overlay_redaction_risk, true);

  const blockedRes = await worker.fetch(
    new Request('https://mcp.example.com/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'audit_pdf_bytes_locally',
          arguments: { file_path: '/etc/passwd' },
        },
      }),
    }),
  );
  const blockedJson = await blockedRes.json();
  assert.equal(blockedJson.result.isError, true);
  assert.match(blockedJson.result.content[0].text, /disabled over remote HTTP/i);
});

test('POST /mcp searches voice-agent benchmarks and rejects oversized payloads with 413', async () => {
  const searchRes = await worker.fetch(
    new Request('https://mcp.example.com/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: { name: 'search_voice_agent_benchmarks', arguments: {} },
      }),
    }),
  );
  const searchJson = await searchRes.json();
  assert.equal(searchJson.result.structuredContent.total_catalog_benchmarks, 17);
  assert.equal(searchJson.result.structuredContent.benchmarks.length, 17);
  assert.ok(searchJson.result.structuredContent.benchmarks.some((b) => b.id === 'aicc-bench'));

  const hugeRes = await worker.fetch(
    new Request('https://mcp.example.com/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': '99999999' },
      body: '{}',
    }),
  );
  assert.equal(hugeRes.status, 413);
});
