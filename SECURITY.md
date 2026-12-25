# Security Policy

## Scope & Threat Model

`sophon-mcp` (`io.github.Sophon-LLC/sophon-mcp`) is a **strictly read-only, zero-dependency** Node.js & pure-Python stdlib MCP server, CLI toolkit, and Agent Skill suite (`pdf-redaction-audit`, `ooxml-leak-audit`, `ooxml-progressive-context`, `ooxml-semantic-diff`, `invisible-unicode-guard`):

- **Zero network egress**: PDF redaction, OOXML security auditing, progressive L0–L2 context extraction, L3 structural/semantic OOXML diffing, and invisible Unicode scanning run 100% locally offline using built-in runtime modules (`node:fs`, `node:zlib`, `node:crypto`, Python stdlib).
- **Zero file mutation**: All 8 exposed MCP tools carry `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false` annotations.
- **Confused-deputy `file_path` hardening (stdio mode)**:
  - `file_path` is strictly disabled over HTTP and Cloudflare Workers remote transports.
  - In stdio mode, local file reads canonicalize symlinks via `fs.realpathSync`, enforce format-specific extensions on PDF/OOXML tools, reject binary NUL payloads in `scan_invisible_unicode`, block high-risk secret paths by default (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.config/gcloud`, `Keychains`, `.env*`, `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`, `/etc/shadow`, `/etc/sudoers`, `id_rsa*`, `id_ed25519*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`), and support strict workspace confinement via `SOPHON_MCP_ALLOWED_ROOTS` (delimiter-separated directory allowlist).
- **Local Streamable HTTP (`--http`) DNS-rebinding protection**: Validates `Host` and `Origin` against loopback (`127.0.0.1`, `localhost`, `[::1]`) or explicit `SOPHON_MCP_ALLOWED_ORIGINS`, removes wildcard `*` CORS on the local daemon, derives `server-card.json` endpoint from bound host/port, and destroys oversized streams immediately (`413`).
- **Fail-closed untrusted OOXML boundaries**: Archives with Zip-Slip path traversal or duplicate ZIP entry shadowing fail closed during L0–L3 extraction/diffing; hidden/veryHidden sheets, hidden slides, speaker notes, tracked deletions, vanished text, and comment bodies (in diffs) are strictly isolated when `include_hidden: false` (default).
- **No external runtime dependencies**: `package.json` and `python/pyproject.toml` ship zero third-party runtime dependencies to minimize supply-chain exposure.
- **Honest parser boundaries**: Single-stage `/FlateDecode` PDF streams and OOXML XML parts are inspected with bounded linear `O(N)` scanners; multi-filter streams, encrypted payloads, and rasterized scans without a text layer are explicitly flagged rather than silently marked clean.

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.3.x` | Yes |
| `1.2.x` | Yes |
| `<= 1.1.x` | Upgrade to `1.3.x` |

## Reporting a Vulnerability

Please report security issues privately to **support@sophoninc.com** with reproduction steps or a synthetic test fixture. Do not open public issues containing sensitive customer documents. We aim to acknowledge reports within 48 hours and publish fixes promptly.
