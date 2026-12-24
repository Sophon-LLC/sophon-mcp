# Security Policy

## Scope & Threat Model

`sophon-mcp` (`io.github.Sophon-LLC/sophon-mcp`) is a **strictly read-only, zero-dependency** Node.js MCP server and Agent Skill (`skills/pdf-redaction-audit/SKILL.md`):

- **Zero network egress**: PDF redaction and metadata audits run 100% locally offline using built-in Node.js modules (`node:fs`, `node:zlib`).
- **Zero file mutation**: All exposed MCP tools carry `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false` annotations.
- **No external runtime dependencies**: `package.json` ships zero third-party `dependencies` to minimize supply-chain exposure.
- **Honest parser boundaries**: Single-stage `/FlateDecode` streams are inspected with a single-pass `O(N)` lexical scanner; multi-filter streams, encrypted PDFs, and rasterized scans without a text layer are explicitly flagged rather than silently marked clean.

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes |

## Reporting a Vulnerability

Please report security issues privately to **support@sophoninc.com** with reproduction steps or a synthetic test fixture. Do not open public issues containing sensitive customer PDFs. We aim to acknowledge reports within 48 hours and publish fixes promptly.
