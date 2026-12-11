FROM node:22-slim AS builder

WORKDIR /app
COPY package.json ./
RUN npm install --no-audit --no-fund
COPY . .
RUN npm run build

FROM node:22-slim AS runtime

WORKDIR /app

RUN groupadd --system pqssh && useradd --system --gid pqssh --create-home pqssh

COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund && npm cache clean --force

COPY --from=builder /app/dist ./dist
COPY server.ts tsconfig.json ./
COPY bin ./bin
COPY src/core ./src/core
COPY agent ./agent
COPY config ./config
COPY deploy ./deploy
COPY gateway ./gateway
COPY scripts ./scripts

RUN mkdir -p /app/data/keys && chown -R pqssh:pqssh /app

USER pqssh

ENV NODE_ENV=production
ENV PQSSH_CONFIG=/app/config/pqssh.example.toml

EXPOSE 3000 2222 3478/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e 'fetch("http://127.0.0.1:3000/api/health").then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))'

CMD ["node", "--no-warnings", "./node_modules/.bin/tsx", "server.ts"]
