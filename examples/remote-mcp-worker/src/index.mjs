import { Buffer } from 'node:buffer';
import { auditPdfBuffer } from '../../../src/pdf-audit.mjs';
import { BENCHMARKS, FIXTURES } from './catalog-data.mjs';

export const SERVER_INFO = {
  name: 'sophon-mcp',
  version: '1.0.10',
};

export const PROTOCOL_VERSION = '2025-03-26';
const MAX_REQUEST_BYTES = 7 * 1024 * 1024; // 7 MiB ceiling for JSON wrapping <= 5 MiB base64 PDF

export const TOOLS = [
  {
    name: 'search_voice_agent_benchmarks',
    title: 'Search Voice-Agent Benchmarks',
    description:
      'Search and filter the MIT/CC0 source-audited catalog of 17 public voice-agent, ASR, diarization, full-duplex, and spoken tool-use benchmarks (Zenodo DOI 10.5281/zenodo.25570051).',
    annotations: {
      title: 'Search Voice-Agent Benchmarks',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Optional case-insensitive keyword filter.' },
        tool_use: { type: 'string', enum: ['yes', 'partial', 'no'] },
        multi_turn: { type: 'string', enum: ['yes', 'partial', 'no'] },
        real_time: { type: 'string', enum: ['yes', 'partial', 'no'] },
        meeting_or_long_form: { type: 'string', enum: ['yes', 'partial', 'no'] },
        limit: { type: 'integer', minimum: 1, maximum: 50 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'get_voice_benchmark_by_id',
    title: 'Get Voice-Agent Benchmark Record',
    description: 'Retrieve the complete source-audited record for one voice-agent benchmark by its catalog ID.',
    annotations: {
      title: 'Get Voice-Agent Benchmark Record',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Benchmark identifier (e.g. "voiceagentbench").' },
      },
      required: ['id'],
      additionalProperties: false,
    },
  },
  {
    name: 'list_pdf_ooxml_fixtures',
    title: 'List PDF Redaction & OOXML Fidelity Fixtures',
    description:
      'List and filter the 25 deterministic open-source (MIT/CC0) benchmark fixtures covering PDF redaction text leaks, Info/XMP metadata hygiene, and local DOCX/XLSX/PPTX fidelity.',
    annotations: {
      title: 'List PDF Redaction & OOXML Fidelity Fixtures',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        format: { type: 'string', enum: ['pdf', 'docx', 'xlsx', 'pptx'] },
        expect_leak: { type: 'boolean' },
        query: { type: 'string' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'audit_pdf_bytes_locally',
    title: 'Audit PDF Redaction & Metadata (Stateless)',
    description:
      'Inspect base64-encoded PDF bytes in memory (zero persistence, max 5 MiB) for fake black-box redaction leaks, residual /Info or XMP metadata, incremental %%EOF history, unflattened AcroForm fields, encryption flags, and optional canary strings.',
    annotations: {
      title: 'Audit PDF Redaction & Metadata (Stateless)',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        pdf_base64: { type: 'string', description: 'Base64-encoded PDF bytes (max 5 MiB).' },
        canary: { type: 'string', description: 'Optional redacted text string to check for residual leaks.' },
      },
      required: ['pdf_base64'],
      additionalProperties: false,
    },
  },
];

function corsHeaders() {
  return {
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': 'content-type, accept, mcp-session-id, mcp-protocol-version',
    'cache-control': 'no-store',
  };
}

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      ...corsHeaders(),
    },
  });
}

function okTool(payload) {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
  };
}

function errTool(message) {
  return {
    isError: true,
    content: [{ type: 'text', text: message }],
  };
}

function handleToolCall(name, args = {}) {
  if (name === 'search_voice_agent_benchmarks') {
    const q = (args.query || '').trim().toLowerCase();
    const limit = Math.min(Math.max(Number(args.limit) || BENCHMARKS.length, 1), 50);
    let rows = BENCHMARKS.slice();
    for (const axis of ['tool_use', 'multi_turn', 'real_time', 'meeting_or_long_form']) {
      if (args[axis]) {
        rows = rows.filter((r) => String(r[axis] || '').toLowerCase() === String(args[axis]).toLowerCase());
      }
    }
    if (q) {
      rows = rows.filter((r) => JSON.stringify(r).toLowerCase().includes(q));
    }
    return okTool({
      total_catalog_benchmarks: BENCHMARKS.length,
      matched: rows.length,
      zenodo_doi: 'https://doi.org/10.5281/zenodo.25570051',
      explorer_url: 'https://sophon-llc.github.io/voice-agent-benchmark-landscape/',
      benchmarks: rows.slice(0, limit),
    });
  }

  if (name === 'get_voice_benchmark_by_id') {
    const id = String(args.id || '').trim().toLowerCase();
    const hit = BENCHMARKS.find((b) => String(b.id || '').toLowerCase() === id);
    if (!hit) {
      return errTool(`Benchmark id "${args.id}" not found. Available IDs: ${BENCHMARKS.map((b) => b.id).join(', ')}`);
    }
    return okTool({
      zenodo_doi: 'https://doi.org/10.5281/zenodo.25570051',
      benchmark: hit,
    });
  }

  if (name === 'list_pdf_ooxml_fixtures') {
    let rows = FIXTURES.slice();
    if (args.format) {
      rows = rows.filter((f) => String(f.format || '').toLowerCase() === String(args.format).toLowerCase());
    }
    if (typeof args.expect_leak === 'boolean') {
      rows = rows.filter((f) => Boolean(f.expected && f.expected.expect_leak) === args.expect_leak);
    }
    if (args.query) {
      const q = String(args.query).trim().toLowerCase();
      rows = rows.filter((f) => JSON.stringify(f).toLowerCase().includes(q));
    }
    return okTool({
      total_corpus_fixtures: FIXTURES.length,
      matched: rows.length,
      repository: 'https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark',
      browser_checker_url: 'https://sophon-llc.github.io/office-pdf-local-fidelity-benchmark/',
      fixtures: rows,
    });
  }

  if (name === 'audit_pdf_bytes_locally') {
    if (args.file_path) {
      return errTool('file_path is disabled over remote HTTP transport for security; pass pdf_base64 instead.');
    }
    if (!args.pdf_base64 || typeof args.pdf_base64 !== 'string') {
      return errTool('Provide pdf_base64 (base64-encoded PDF bytes, max 5 MiB).');
    }
    try {
      const buf = Buffer.from(args.pdf_base64, 'base64');
      const report = auditPdfBuffer(buf, { canary: args.canary });
      return okTool(report);
    } catch (err) {
      return errTool(String(err && err.message ? err.message : err));
    }
  }

  return errTool(`Unknown tool: ${name}`);
}

export function handleJsonRpc(msg) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
    return {
      jsonrpc: '2.0',
      id: msg && msg.id !== undefined ? msg.id : null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
    };
  }

  const { id, method, params } = msg;
  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return null;
  }

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER_INFO,
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  }

  if (method === 'tools/call') {
    const toolName = params && params.name;
    const toolArgs = (params && params.arguments) || {};
    if (!toolName || typeof toolName !== 'string') {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: 'Missing required params.name' },
      };
    }
    return { jsonrpc: '2.0', id, result: handleToolCall(toolName, toolArgs) };
  }

  return {
    jsonrpc: '2.0',
    id: id !== undefined ? id : null,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

/**
 * Stream-bounded request body reader to prevent unbounded memory buffering in edge Workers.
 */
async function readBoundedText(request, maxBytes) {
  const declared = Number(request.headers.get('content-length') || 0);
  if (declared > maxBytes) {
    return { tooLarge: true, text: '' };
  }
  if (!request.body) {
    return { tooLarge: false, text: '' };
  }
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { tooLarge: true, text: '' };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return { tooLarge: false, text: new TextDecoder().decode(merged) };
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    if (request.method === 'GET' && (pathname === '/health' || pathname === '/')) {
      return jsonResponse({
        ok: true,
        server: SERVER_INFO,
        protocolVersion: PROTOCOL_VERSION,
        transport: 'streamable-http',
        stateless: true,
        persistence: 'none',
        mcpEndpoint: `${url.origin}/mcp`,
        tools: TOOLS.map((t) => t.name),
      });
    }

    if (request.method === 'GET' && pathname === '/.well-known/mcp/server-card.json') {
      return jsonResponse({
        version: '1.0',
        protocolVersion: PROTOCOL_VERSION,
        name: 'io.github.Sophon-LLC/sophon-mcp',
        title: 'Sophon MCP (Stateless Remote Worker)',
        serverInfo: {
          name: 'io.github.Sophon-LLC/sophon-mcp',
          title: 'Sophon MCP',
          version: SERVER_INFO.version,
          description:
            'Read-only, zero-persistence MIT MCP server for offline PDF redaction & metadata auditing, OOXML fidelity fixtures, and 17 source-audited voice-agent benchmarks.',
          documentationUrl: 'https://cueoffice.ai/docs/mcp',
        },
        transport: {
          type: 'streamable-http',
          endpoint: `${url.origin}/mcp`,
        },
        capabilities: {
          tools: { listChanged: false },
        },
        tools: TOOLS.map((t) => ({
          name: t.name,
          title: t.title,
          description: t.description,
          inputSchema: t.inputSchema,
          annotations: t.annotations,
        })),
        repository: 'https://github.com/Sophon-LLC/sophon-mcp',
      });
    }

    if (request.method === 'GET' && pathname === '/.well-known/mcp.json') {
      return jsonResponse({
        schemaVersion: '2025-03-26',
        name: 'io.github.Sophon-LLC/sophon-mcp',
        title: 'Sophon PDF Redaction Audit & Voice-Agent Benchmarks MCP',
        version: SERVER_INFO.version,
        serverCard: `${url.origin}/.well-known/mcp/server-card.json`,
        endpoint: `${url.origin}/mcp`,
        transport: 'streamable-http',
        authentication: { type: 'none' },
        repository: 'https://github.com/Sophon-LLC/sophon-mcp',
        publisher: {
          name: 'Sophon LLC',
          url: 'https://sophoninc.com/',
        },
        tools: TOOLS.map((t) => ({ name: t.name, title: t.title, description: t.description })),
      });
    }

    if (request.method === 'POST' && pathname === '/mcp') {
      const { tooLarge, text } = await readBoundedText(request, MAX_REQUEST_BYTES);
      if (tooLarge) {
        return jsonResponse(
          {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32600, message: `Payload exceeds ${MAX_REQUEST_BYTES} byte limit` },
          },
          413,
        );
      }

      let payload;
      try {
        payload = JSON.parse(text);
      } catch (_err) {
        return jsonResponse(
          { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: invalid JSON' } },
          400,
        );
      }

      const response = handleJsonRpc(payload);
      if (response === null) {
        return new Response(null, { status: 202, headers: corsHeaders() });
      }
      console.log(
        JSON.stringify({
          event: 'mcp_rpc',
          method: payload && payload.method,
          tool: payload && payload.params && payload.params.name,
          isError: Boolean(response.error || (response.result && response.result.isError)),
        }),
      );
      return jsonResponse(response, 200);
    }

    return jsonResponse({ error: 'Not Found', hint: 'Use GET /health, GET /.well-known/mcp.json, or POST /mcp' }, 404);
  },
};
