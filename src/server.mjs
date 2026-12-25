import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditPdfBuffer } from './pdf-audit.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.resolve(__dirname, '../data');

export const SERVER_INFO = {
  name: 'sophon-mcp',
  version: '1.0.10',
};

export const PROTOCOL_VERSION = '2025-03-26';

function loadJsonl(filename) {
  const full = path.join(DATA_DIR, filename);
  return fs
    .readFileSync(full, 'utf8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => JSON.parse(l));
}

const BENCHMARKS = loadJsonl('benchmarks.jsonl');
const FIXTURES = loadJsonl('fixtures.jsonl');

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
        query: {
          type: 'string',
          description: 'Optional case-insensitive keyword to match benchmark name, focus, or notes.',
        },
        tool_use: {
          type: 'string',
          enum: ['yes', 'partial', 'no'],
          description: 'Optional filter for spoken tool-use evaluation support.',
        },
        multi_turn: {
          type: 'string',
          enum: ['yes', 'partial', 'no'],
          description: 'Optional filter for multi-turn spoken conversation evaluation.',
        },
        real_time: {
          type: 'string',
          enum: ['yes', 'partial', 'no'],
          description: 'Optional filter for real-time / full-duplex latency evaluation.',
        },
        meeting_or_long_form: {
          type: 'string',
          enum: ['yes', 'partial', 'no'],
          description: 'Optional filter for meeting or long-form audio evaluation.',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 50,
          description: 'Maximum results to return (default 17).',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'get_voice_benchmark_by_id',
    title: 'Get Voice-Agent Benchmark Record',
    description:
      'Retrieve the complete source-audited record, links, license, and 9-axis rubric values for one voice-agent benchmark by its catalog ID.',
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
        id: {
          type: 'string',
          description: 'Benchmark identifier from search_voice_agent_benchmarks (e.g. "voiceagentbench").',
        },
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
        format: {
          type: 'string',
          enum: ['pdf', 'docx', 'xlsx', 'pptx'],
          description: 'Optional document format filter.',
        },
        expect_leak: {
          type: 'boolean',
          description: 'Optional filter for fixtures specifically designed to test privacy/redaction leaks.',
        },
        query: {
          type: 'string',
          description: 'Optional keyword filter against fixture id, filename, or category.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'audit_pdf_bytes_locally',
    title: 'Audit PDF Redaction & Metadata Locally',
    description:
      'Inspect a PDF locally in memory (zero network upload) across raw bytes and standard /FlateDecode streams for fake black-box redaction patterns, residual /Info or XMP metadata, incremental %%EOF history, unflattened AcroForm fields, encryption flags, and optional canary strings. Does not decode encrypted, non-FlateDecode, or image-only PDFs.',
    annotations: {
      title: 'Audit PDF Redaction & Metadata Locally',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        pdf_base64: {
          type: 'string',
          description: 'Base64-encoded PDF bytes (max 5 MiB). Works over both stdio and Streamable HTTP.',
        },
        file_path: {
          type: 'string',
          description: 'Local filesystem path to a PDF file (allowed in stdio mode only; disabled over HTTP for security).',
        },
        canary: {
          type: 'string',
          description: 'Optional redacted text string to verify does not remain in raw PDF streams.',
        },
      },
      additionalProperties: false,
    },
  },
];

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

export function handleToolCall(name, args = {}, context = { transport: 'stdio' }) {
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
    let buf;
    if (args.pdf_base64) {
      buf = Buffer.from(String(args.pdf_base64), 'base64');
    } else if (args.file_path) {
      if (context.transport !== 'stdio') {
        return errTool('file_path is disabled over HTTP transport for security; pass pdf_base64 instead.');
      }
      const resolved = path.resolve(String(args.file_path));
      try {
        const st = fs.statSync(resolved);
        if (!st.isFile()) {
          return errTool(`Path is not a regular file: ${resolved}`);
        }
        if (st.size === 0) {
          return errTool(`Local file is empty (0 bytes): ${resolved}`);
        }
        if (st.size > 5 * 1024 * 1024) {
          return errTool(`Local file exceeds 5 MiB static audit limit (${st.size} bytes): ${resolved}`);
        }
        buf = fs.readFileSync(resolved);
      } catch (e) {
        return errTool(`Cannot read local file '${resolved}': ${e && e.code ? e.code : String(e.message || e)}`);
      }
    } else {
      return errTool('Provide either pdf_base64 (all transports) or file_path (stdio only).');
    }
    try {
      const report = auditPdfBuffer(buf, { canary: args.canary });
      return okTool(report);
    } catch (e) {
      return errTool(String(e.message || e));
    }
  }

  return errTool(`Unknown tool: ${name}`);
}

export function handleJsonRpc(msg, context = { transport: 'stdio' }) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
    return {
      jsonrpc: '2.0',
      id: msg && msg.id !== undefined ? msg.id : null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
    };
  }

  const { id, method, params } = msg;

  // Notifications (no id) require no response
  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return null;
  }

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: SERVER_INFO,
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: TOOLS },
    };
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
    const result = handleToolCall(toolName, toolArgs, context);
    return { jsonrpc: '2.0', id, result };
  }

  return {
    jsonrpc: '2.0',
    id: id !== undefined ? id : null,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}
