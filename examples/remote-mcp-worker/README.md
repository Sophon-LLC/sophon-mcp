# Remote Stateless Streamable HTTP MCP Worker (Cloudflare Workers)

Deploy `Sophon-LLC/sophon-mcp` as a zero-persistence, stateless **Streamable HTTP MCP (`2025-06-18` / `2025-03-26`) + SEP-1865 MCP Apps** server on Cloudflare Workers for remote MCP directories (ChatGPT Apps Directory, Claude Connectors Directory, Antigravity Remote Agents, Smithery, PulseMCP).

> **Hosted Production Endpoint (Sophon LLC, zero persistence):** `https://mcp.cueoffice.ai/mcp` (recommended Core profile: `https://mcp.cueoffice.ai/mcp?toolset=core` · SEP-1649 Server Card: `https://mcp.cueoffice.ai/.well-known/mcp/server-card.json` · Security Architecture: `https://cueoffice.ai/docs/security`)

## Security & Privacy Guarantees

- **Zero persistence**: No KV, R2, D1, or disk writes; base64 PDF/OOXML bytes are inspected in transient Worker memory only (`<= 5 MiB` decoded single file, `<= 3 MiB` per diff input, `<= 10 MiB` stream-bounded request body).
- **No filesystem access**: `file_path`, `before_file_path`, and `after_file_path` are strictly disabled over HTTP (`isError: true`); only base64/text payloads are accepted.
- **Zero third-party runtime dependencies**: Reuses `src/pdf-audit.mjs` directly with Cloudflare's built-in `nodejs_compat` (`node:zlib` + `node:buffer`).
- **Observability enabled**: `wrangler.jsonc` ships with structured JSON logs and traces enabled (`compatibility_date: 2026-12-27`, sampled logs 5% / traces 1%).

## Endpoints

| Method | Path | Purpose |
| :---: | --- | --- |
| `POST` | `/mcp` | Stateless MCP JSON-RPC 2.0 endpoint (single or batch `<=20`; `202 Accepted` on notifications; `405` on non-POST methods) |
| `GET` / `HEAD` | `/` | Branded HTML status page for browsers (`Accept: text/html`, strict `default-src 'none'` CSP, zero JS); JSON readiness for API clients |
| `GET` / `HEAD` | `/health` | Readiness & tool/resource/prompt list JSON |
| `GET` / `HEAD` | `/llms.txt` | Plain-text AI-agent discovery summary (`?toolset=core`, quotas, zero-git tarball fallback, `/docs/security`) |
| `GET` / `HEAD` | `/robots.txt` | Crawler directives allowing discovery endpoints while disallowing `/mcp` |
| `GET` | `/.well-known/mcp/server-card.json` | SEP-1649 MCP Server Card discovery document (includes SEP-1865 + OpenAI Apps SDK metadata) |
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

> **Note**: For confidential corporate or legal documents that must never leave your machine, use the local stdio MCP server (`npx -y https://github.com/Sophon-LLC/sophon-mcp/archive/refs/tags/v1.14.2.tar.gz --toolset core`) or local CLIs (`sophon-ooxml-sanitize`, `sophon-doc-redline`, `sophon-doc-prepare`, `sophon-doc-injection-scan`, `sophon-doc-pii-scan`, `sophon-ooxml-reconcile`, `sophon-ooxml-trace`, `sophon-ooxml-verify`, `sophon-ooxml-diff`, `sophon-ooxml-context`, `sophon-ooxml-audit`, `sophon-pdf-audit`) instead of a remote HTTP endpoint.
