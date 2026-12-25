FROM node:22-alpine
LABEL io.modelcontextprotocol.server.name="io.github.Sophon-LLC/sophon-mcp"
LABEL org.opencontainers.image.source="https://github.com/Sophon-LLC/sophon-mcp"
LABEL org.opencontainers.image.description="Zero-dependency read-only MIT MCP server for local PDF redaction/metadata auditing and voice-agent benchmarks"
LABEL org.opencontainers.image.licenses="MIT"
WORKDIR /app
COPY package.json LICENSE README.md server.json ./
COPY data ./data
COPY src ./src
COPY bin ./bin
USER node
EXPOSE 3333
ENTRYPOINT ["node", "src/index.mjs"]
