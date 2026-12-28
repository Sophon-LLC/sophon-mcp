FROM node:22-alpine
LABEL io.modelcontextprotocol.server.name="io.github.Sophon-LLC/sophon-mcp"
LABEL org.opencontainers.image.source="https://github.com/Sophon-LLC/sophon-mcp"
LABEL org.opencontainers.image.description="Zero-dependency read-only MIT MCP server (17 tools, 12 CLIs, 9/9 SARIF 2.1.0 gates, <140 KiB SEP-1865 MCP App): OOXML Safe Sanitizer, Redline Auditor, Safe LLM Gate, Prompt-Injection Firewall, PII Scanner, Excel Formula-Graph Gate & PDF Redaction Audit"
LABEL org.opencontainers.image.licenses="MIT"
ENV NODE_ENV=production
WORKDIR /app
COPY package.json LICENSE README.md server.json manifest.json plugin.json ./
COPY data ./data
COPY src ./src
COPY bin ./bin
USER node
EXPOSE 3333
ENTRYPOINT ["node", "src/index.mjs"]
