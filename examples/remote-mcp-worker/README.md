# Remote Stateless Streamable HTTP MCP Worker (Cloudflare Workers)

Deploy `Sophon-LLC/sophon-mcp` as a zero-persistence, stateless **Streamable HTTP MCP (`2025-03-26`)** server on Cloudflare Workers for remote MCP directories (Smithery, PulseMCP, Claude Remote MCP, ChatGPT Connectors).

## Security & Privacy Guarantees

- **Zero persistence**: No KV, R2, D1, or disk writes; base64 PDF bytes are inspected in transient Worker memory only (`<= 5 MiB` decoded / `<= 7 MiB` stream-bounded request body).
- **No filesystem access**: `file_path` is strictly disabled over HTTP (`isError: true`); only `pdf_base64` is accepted.
- **Zero third-party runtime dependencies**: Reuses `src/pdf-audit.mjs` directly with Cloudflare's built-in `nodejs_compat` (`node:zlib` + `node:buffer`).
- **Observability enabled**: `wrangler.jsonc` ships with structured JSON logs and traces enabled (`compatibility_date: 2026-12-24`).

## Endpoints

| Method | Path | Purpose |
| :---: | --- | --- |
| `POST` | `/mcp` | Stateless MCP JSON-RPC 2.0 endpoint (`initialize`, `tools/list`, `tools/call`, `ping`) |
| `GET` | `/health` | Readiness & tool list JSON |
| `GET` | `/.well-known/mcp/server-card.json` | SEP-1649 MCP Server Card discovery document |
| `GET` | `/.well-known/mcp.json` | Machine-readable MCP discovery manifest |
| `OPTIONS` | `/mcp` | CORS preflight |

## Local Verification & Deploy

```bash
# Run unit tests directly on Node 20/22 (zero install required)
node --test examples/remote-mcp-worker/worker.test.mjs

# Deploy to Cloudflare Workers
cd examples/remote-mcp-worker
npx wrangler deploy
```

> **Note**: For confidential corporate or legal PDFs that must never leave your machine, use the local stdio MCP server (`npx github:Sophon-LLC/sophon-mcp#v1.0.10`) or local CLI (`sophon-pdf-audit`) instead of a remote HTTP endpoint.
