#!/usr/bin/env node
import http from 'node:http';
import net from 'node:net';
import { WebSocketServer, WebSocket } from 'ws';

/**
 * Tiny standalone SSH-over-WebSocket Gateway for deploying behind Nginx / Caddy / Cloudflare
 * over TLS (wss://example.com/pqssh). Bridges external WSS clients to an internal pqssh daemon.
 */
const LISTEN_PORT = Number(process.env.GATEWAY_PORT ?? 8080);
const LISTEN_HOST = process.env.GATEWAY_HOST ?? '127.0.0.1';
const UPSTREAM_HOST = process.env.PQSSH_UPSTREAM_HOST ?? '127.0.0.1';
const UPSTREAM_PORT = Number(process.env.PQSSH_UPSTREAM_PORT ?? 2222);
const WS_PATH = process.env.GATEWAY_PATH ?? '/pqssh';

const server = http.createServer((req, res) => {
  if (req.url === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', service: 'pqssh-ws-gateway', wsPath: WS_PATH }));
    return;
  }
  res.writeHead(404);
  res.end('Not Found');
});

const wss = new WebSocketServer({ server, path: WS_PATH });

wss.on('connection', (ws: WebSocket, req) => {
  const peer = req.headers['x-forwarded-for'] ?? req.socket.remoteAddress ?? 'unknown';
  const tcp = net.createConnection({ host: UPSTREAM_HOST, port: UPSTREAM_PORT });
  let buffer = '';

  tcp.setEncoding('utf8');
  tcp.on('data', (chunk: string) => {
    buffer += chunk;
    let idx: number;
    while ((idx = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (line && ws.readyState === WebSocket.OPEN) {
        ws.send(line);
      }
    }
  });

  ws.on('message', (data) => {
    const msg = typeof data === 'string' ? data : data.toString('utf8');
    if (!tcp.destroyed) {
      tcp.write(msg.replace(/\n/g, '') + '\n');
    }
  });

  const closeBoth = () => {
    if (!tcp.destroyed) tcp.destroy();
    if (ws.readyState === WebSocket.OPEN) ws.close();
  };

  ws.on('close', closeBoth);
  ws.on('error', closeBoth);
  tcp.on('close', closeBoth);
  tcp.on('error', closeBoth);

  console.log(JSON.stringify({ event: 'ws_gateway_bridge', peer, upstream: `${UPSTREAM_HOST}:${UPSTREAM_PORT}` }));
});

server.listen(LISTEN_PORT, LISTEN_HOST, () => {
  console.log(`pqssh-ws-gateway listening on http://${LISTEN_HOST}:${LISTEN_PORT}${WS_PATH} -> ${UPSTREAM_HOST}:${UPSTREAM_PORT}`);
});
