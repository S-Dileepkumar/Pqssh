FROM node:22-slim

WORKDIR /app

# Create unprivileged service account
RUN groupadd --system pqssh && useradd --system --gid pqssh --create-home pqssh

COPY package*.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY . .
RUN npm run build && mkdir -p /app/data/keys && chown -R pqssh:pqssh /app

USER pqssh

ENV NODE_ENV=production
ENV PQSSH_CONFIG=/app/config/pqssh.example.toml

EXPOSE 3000 2222 3478/udp

CMD ["npx", "tsx", "server.ts"]
