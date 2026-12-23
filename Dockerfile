FROM node:22-alpine
WORKDIR /app
COPY package.json LICENSE README.md server.json ./
COPY data ./data
COPY src ./src
USER node
EXPOSE 3333
ENTRYPOINT ["node", "src/index.mjs"]
