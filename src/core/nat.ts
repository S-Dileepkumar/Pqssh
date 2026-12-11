import crypto from 'node:crypto';
import dgram from 'node:dgram';
import { WebSocket } from 'ws';
import { computeFingerprint, fromB64, verifySignature } from './crypto.ts';
import type { PqsshTransport, WireFrame } from './protocol.ts';
import type { PqsshStore } from './store.ts';
import type { SignatureAlgorithm } from './types.ts';

const STUN_MAGIC = Buffer.from('PQSTUN01', 'ascii');
const MSG_BINDING_REQ = 0x0001;
const MSG_BINDING_RESP = 0x0101;

export interface StunProbeResult {
  reachable: boolean;
  stunServer: string;
  observedIp: string;
  observedPort: number;
  localPort: number;
  rttMs: number;
  natType: 'direct' | 'cone-nat' | 'symmetric-or-blocked';
}

/**
 * Lightweight STUN-inspired UDP binding server returning the peer's reflexive IP:port.
 */
export class PqsshStunServer {
  private socket: dgram.Socket | null = null;
  private rateMap = new Map<string, { count: number; resetAt: number }>();
  public boundPort = 0;

  public start(port = 3478, host = '0.0.0.0'): Promise<number> {
    return new Promise((resolve, reject) => {
      const sock = dgram.createSocket('udp4');
      sock.on('error', (err) => {
        if (!this.socket) reject(err);
      });
      sock.on('message', (msg, rinfo) => {
        const now = Date.now();
        if (this.rateMap.size > 1024) this.rateMap.clear();
        const entry = this.rateMap.get(rinfo.address);
        if (!entry || entry.resetAt <= now) {
          this.rateMap.set(rinfo.address, { count: 1, resetAt: now + 1000 });
        } else {
          entry.count++;
          if (entry.count > 30) return; // Anti-amplification per-IP rate cap
        }

        if (msg.length < 22) return;
        if (!msg.subarray(0, 8).equals(STUN_MAGIC)) return;
        const msgType = msg.readUInt16BE(8);
        if (msgType !== MSG_BINDING_REQ) return;
        const txId = msg.subarray(10, 22);

        const body = JSON.stringify({
          observedIp: rinfo.address,
          observedPort: rinfo.port,
          ts: now,
        });
        const bodyBuf = Buffer.from(body, 'utf8');
        const resp = Buffer.allocUnsafe(22 + bodyBuf.length);
        STUN_MAGIC.copy(resp, 0);
        resp.writeUInt16BE(MSG_BINDING_RESP, 8);
        txId.copy(resp, 10);
        bodyBuf.copy(resp, 22);
        sock.send(resp, rinfo.port, rinfo.address);
      });
      sock.bind(port, host, () => {
        this.socket = sock;
        const addr = sock.address();
        this.boundPort = addr.port;
        resolve(this.boundPort);
      });
    });
  }

  public stop(): Promise<void> {
    return new Promise((resolve) => {
      if (!this.socket) {
        resolve();
        return;
      }
      this.socket.close(() => {
        this.socket = null;
        resolve();
      });
    });
  }
}

export function probeStunEndpoint(
  stunHost: string,
  stunPort: number,
  timeoutMs = 2000
): Promise<StunProbeResult> {
  return new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    const txId = crypto.randomBytes(12);
    const req = Buffer.allocUnsafe(22);
    STUN_MAGIC.copy(req, 0);
    req.writeUInt16BE(MSG_BINDING_REQ, 8);
    txId.copy(req, 10);

    const started = performance.now();
    let done = false;

    const finish = (res: StunProbeResult) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        sock.close();
      } catch {
        // ignore
      }
      resolve(res);
    };

    const timer = setTimeout(() => {
      finish({
        reachable: false,
        stunServer: `${stunHost}:${stunPort}`,
        observedIp: '0.0.0.0',
        observedPort: 0,
        localPort: 0,
        rttMs: timeoutMs,
        natType: 'symmetric-or-blocked',
      });
    }, timeoutMs);

    sock.on('error', () => {
      finish({
        reachable: false,
        stunServer: `${stunHost}:${stunPort}`,
        observedIp: '0.0.0.0',
        observedPort: 0,
        localPort: 0,
        rttMs: Number((performance.now() - started).toFixed(2)),
        natType: 'symmetric-or-blocked',
      });
    });

    sock.on('message', (msg) => {
      if (msg.length < 22) return;
      if (!msg.subarray(0, 8).equals(STUN_MAGIC)) return;
      if (msg.readUInt16BE(8) !== MSG_BINDING_RESP) return;
      if (!msg.subarray(10, 22).equals(txId)) return;

      const parsed = JSON.parse(msg.subarray(22).toString('utf8')) as {
        observedIp: string;
        observedPort: number;
      };
      const localAddr = sock.address();
      const natType: StunProbeResult['natType'] =
        parsed.observedPort === localAddr.port
          ? parsed.observedIp === '127.0.0.1' || parsed.observedIp === localAddr.address
            ? 'direct'
            : 'cone-nat'
          : 'cone-nat';

      finish({
        reachable: true,
        stunServer: `${stunHost}:${stunPort}`,
        observedIp: parsed.observedIp,
        observedPort: parsed.observedPort,
        localPort: localAddr.port,
        rttMs: Number((performance.now() - started).toFixed(2)),
        natType,
      });
    });

    sock.bind(0, '0.0.0.0', () => {
      sock.send(req, stunPort, stunHost);
    });
  });
}

/**
 * UDP transport supporting chunked PQC handshake frames (ML-KEM-768 + ML-DSA-65 payloads > 1500B)
 * over NAT hole-punched UDP sockets.
 */
export function createUdpTransport(
  socket: dgram.Socket,
  peerIp: string,
  peerPort: number,
  closeSocket = true
): PqsshTransport {
  const remoteAddress = `${peerIp}:${peerPort} (udp-p2p)`;
  const frameHandlers: ((frame: WireFrame) => void)[] = [];
  const closeHandlers: (() => void)[] = [];
  const errorHandlers: ((err: Error) => void)[] = [];
  const reassembly = new Map<string, { total: number; parts: Map<number, string> }>();
  let closed = false;

  const CHUNK_MAGIC = 'PQU1';
  const MAX_CHUNK_CHARS = 1000;

  const onMessage = (buf: Buffer, rinfo: dgram.RemoteInfo) => {
    if (closed) return;
    if (rinfo.address !== peerIp && !(peerIp === '127.0.0.1' && rinfo.address === '::ffff:127.0.0.1')) {
      return;
    }
    if (rinfo.port !== peerPort) {
      return;
    }
    const text = buf.toString('utf8');
    if (text === 'PQSSH_PUNCH' || text === 'PQSSH_PUNCH_ACK') {
      if (text === 'PQSSH_PUNCH') {
        socket.send(Buffer.from('PQSSH_PUNCH_ACK', 'utf8'), peerPort, peerIp);
      }
      return;
    }
    if (!text.startsWith(CHUNK_MAGIC + '|')) return;
    const parts = text.split('|');
    if (parts.length < 5) return;
    const msgId = parts[1];
    const idx = Number(parts[2]);
    const total = Number(parts[3]);
    const data = parts.slice(4).join('|');
    if (!Number.isInteger(idx) || !Number.isInteger(total) || total <= 0 || total > 256) return;

    if (reassembly.size > 64) {
      reassembly.clear();
    }
    let entry = reassembly.get(msgId);
    if (!entry) {
      entry = { total, parts: new Map() };
      reassembly.set(msgId, entry);
    }
    entry.parts.set(idx, data);
    if (entry.parts.size === entry.total) {
      reassembly.delete(msgId);
      let full = '';
      for (let i = 0; i < entry.total; i++) {
        full += entry.parts.get(i) ?? '';
      }
      try {
        const frame = JSON.parse(Buffer.from(full, 'base64').toString('utf8')) as WireFrame;
        for (const h of frameHandlers) h(frame);
      } catch {
        for (const h of errorHandlers) h(new Error('Malformed UDP PQC frame'));
      }
    }
  };

  const onError = (err: Error) => {
    if (!closed) {
      for (const h of errorHandlers) h(err);
    }
  };
  const onSocketClose = () => {
    if (!closed) {
      closed = true;
      for (const h of closeHandlers) h();
    }
  };

  socket.on('message', onMessage);
  socket.on('error', onError);
  socket.on('close', onSocketClose);

  return {
    remoteAddress,
    sendFrame(frame: WireFrame) {
      if (closed) return;
      const b64 = Buffer.from(JSON.stringify(frame), 'utf8').toString('base64');
      const total = Math.max(1, Math.ceil(b64.length / MAX_CHUNK_CHARS));
      const msgId = crypto.randomBytes(6).toString('hex');
      for (let i = 0; i < total; i++) {
        const slice = b64.slice(i * MAX_CHUNK_CHARS, (i + 1) * MAX_CHUNK_CHARS);
        const packet = Buffer.from(`${CHUNK_MAGIC}|${msgId}|${i}|${total}|${slice}`, 'utf8');
        socket.send(packet, peerPort, peerIp);
      }
    },
    onFrame(handler) {
      frameHandlers.push(handler);
    },
    onClose(handler) {
      closeHandlers.push(handler);
    },
    onError(handler) {
      errorHandlers.push(handler);
    },
    close() {
      if (!closed) {
        closed = true;
        socket.off('message', onMessage);
        socket.off('error', onError);
        socket.off('close', onSocketClose);
        if (closeSocket) {
          try {
            socket.close();
          } catch {
            // ignore
          }
        }
        for (const h of closeHandlers) h();
      }
    },
  };
}

export interface RegisteredRelayPeer {
  peerId: string;
  hostFingerprint: string;
  reflexiveAddr: string;
  connectedAt: string;
  activeChannels: number;
}

interface RelayChannel {
  channelId: string;
  peerId: string;
  initiatorWs: WebSocket;
  hostWs: WebSocket;
  createdAt: string;
  bytesRelayed: number;
}

/**
 * TURN-inspired Blind Encrypted Relay Coordinator (/pqssh-relay).
 * Allows peers behind NATs/firewalls to accept PQC-SSH connections with ZERO port forwarding
 * by opening an outbound WSS connection. The relay forwards only opaque PQC-encrypted frames.
 */
export class PqsshRelayCoordinator {
  private peers = new Map<
    string,
    {
      peerId: string;
      ws: WebSocket;
      hostFingerprint: string;
      reflexiveAddr: string;
      connectedAt: string;
    }
  >();
  private channels = new Map<string, RelayChannel>();

  constructor(
    private readonly store: PqsshStore,
    private readonly getRelayToken?: () => string | undefined
  ) {}

  private verifyAdmissionToken(provided: unknown): boolean {
    const expected = this.getRelayToken?.()?.trim();
    if (!expected) return true;
    const candidate = typeof provided === 'string' ? provided.trim() : '';
    const a = Buffer.from(candidate, 'utf8');
    const b = Buffer.from(expected, 'utf8');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  public listPeers(): RegisteredRelayPeer[] {
    const out: RegisteredRelayPeer[] = [];
    for (const p of this.peers.values()) {
      let activeChannels = 0;
      for (const ch of this.channels.values()) {
        if (ch.peerId === p.peerId) activeChannels++;
      }
      out.push({
        peerId: p.peerId,
        hostFingerprint: p.hostFingerprint,
        reflexiveAddr: p.reflexiveAddr,
        connectedAt: p.connectedAt,
        activeChannels,
      });
    }
    return out;
  }

  public getActiveChannelCount(): number {
    return this.channels.size;
  }

  public handleConnection(ws: WebSocket, remoteAddr: string): void {
    let registeredPeerId: string | null = null;
    const ownedChannels = new Set<string>();

    ws.on('message', (raw) => {
      try {
        const text = typeof raw === 'string' ? raw : raw.toString('utf8');
        if (text.length > 262144) {
          ws.close(1009, 'Relay frame too large');
          return;
        }
        const msg = JSON.parse(text) as Record<string, unknown>;
        const type = String(msg.type ?? '');

        if (type === 'RELAY_REGISTER') {
          if (!this.verifyAdmissionToken(msg.relayToken)) {
            this.store.appendAudit({
              eventType: 'auth_failure',
              severity: 'warning',
              username: String(msg.peerId ?? 'unknown'),
              peer: remoteAddr,
              details: { action: 'relay_register_denied', reason: 'invalid_relay_token' },
              logStdout: false,
            });
            ws.send(JSON.stringify({ type: 'RELAY_ERROR', error: 'Unauthorized relay registration token' }));
            ws.close(1008, 'Unauthorized');
            return;
          }

          const peerId = String(msg.peerId ?? '').trim();
          if (!/^[a-zA-Z0-9._-]{3,64}$/.test(peerId)) {
            ws.send(JSON.stringify({ type: 'RELAY_ERROR', error: 'Invalid peerId format' }));
            return;
          }

          // Verify PQC signature proof-of-possession for host identity
          const sigAlg =
            msg.sigAlg === 'slh-dsa-sha2-128s' ? 'slh-dsa-sha2-128s' : ('ml-dsa-65' as SignatureAlgorithm);
          const hostPubB64 = String(msg.hostPubKeyB64 ?? '');
          const sigB64 = String(msg.signatureB64 ?? '');
          const ts = Number(msg.timestamp ?? 0);
          const fp = String(msg.hostFingerprint ?? '');

          if (!hostPubB64 || !sigB64 || !Number.isFinite(ts) || Math.abs(Date.now() - ts) > 60_000) {
            ws.send(
              JSON.stringify({
                type: 'RELAY_ERROR',
                error: 'Relay registration requires fresh PQC signature proof',
              })
            );
            return;
          }

          const hostPub = fromB64(hostPubB64);
          const computedFp = computeFingerprint(hostPub);
          const signedMsg = Buffer.from(`pqssh-relay-register:${peerId}:${ts}`, 'utf8');
          const sigBytes = fromB64(sigB64);
          if (computedFp !== fp || !verifySignature(sigAlg, sigBytes, signedMsg, hostPub)) {
            this.store.appendAudit({
              eventType: 'auth_failure',
              severity: 'critical',
              username: peerId,
              peer: remoteAddr,
              details: { action: 'relay_register_denied', reason: 'invalid_pqc_proof', host_fingerprint: fp },
              logStdout: false,
            });
            ws.send(JSON.stringify({ type: 'RELAY_ERROR', error: 'Invalid PQC registration signature' }));
            return;
          }

          const prev = this.peers.get(peerId);
          if (prev && prev.hostFingerprint !== computedFp) {
            ws.send(
              JSON.stringify({
                type: 'RELAY_ERROR',
                error: `Peer ID '${peerId}' is already bound to a different host key fingerprint`,
              })
            );
            return;
          }
          if (prev && prev.ws !== ws && prev.ws.readyState === WebSocket.OPEN) {
            prev.ws.close(1000, 'Replaced by authenticated reconnect');
          }
          registeredPeerId = peerId;
          this.peers.set(peerId, {
            peerId,
            ws,
            hostFingerprint: computedFp,
            reflexiveAddr: remoteAddr,
            connectedAt: new Date().toISOString(),
          });
          this.store.appendAudit({
            eventType: 'nat_traversal',
            severity: 'info',
            username: peerId,
            peer: remoteAddr,
            details: { action: 'relay_peer_registered', host_fingerprint: computedFp, pqc_verified: true },
            logStdout: false,
          });
          ws.send(
            JSON.stringify({
              type: 'RELAY_REGISTERED',
              peerId,
              observedAddr: remoteAddr,
            })
          );
          return;
        }

        if (type === 'RELAY_DIAL') {
          if (!this.verifyAdmissionToken(msg.relayToken)) {
            this.store.appendAudit({
              eventType: 'auth_failure',
              severity: 'warning',
              username: String(msg.targetPeerId ?? 'unknown'),
              peer: remoteAddr,
              details: { action: 'relay_dial_denied', reason: 'invalid_relay_token' },
              logStdout: false,
            });
            ws.send(JSON.stringify({ type: 'RELAY_ERROR', error: 'Unauthorized relay admission token' }));
            return;
          }

          const targetPeerId = String(msg.targetPeerId ?? '').trim();
          const target = this.peers.get(targetPeerId);
          if (!target || target.ws.readyState !== WebSocket.OPEN) {
            ws.send(
              JSON.stringify({
                type: 'RELAY_ERROR',
                error: `Peer '${targetPeerId}' is offline or not registered on relay`,
              })
            );
            return;
          }

          const channelId = `rel_${crypto.randomBytes(6).toString('hex')}`;
          const channel: RelayChannel = {
            channelId,
            peerId: targetPeerId,
            initiatorWs: ws,
            hostWs: target.ws,
            createdAt: new Date().toISOString(),
            bytesRelayed: 0,
          };
          this.channels.set(channelId, channel);
          ownedChannels.add(channelId);

          this.store.appendAudit({
            eventType: 'relay_established',
            severity: 'info',
            username: targetPeerId,
            peer: remoteAddr,
            sessionId: channelId,
            details: {
              target_peer: targetPeerId,
              initiator: remoteAddr,
              host_reflexive: target.reflexiveAddr,
              blind_ciphertext_relay: true,
            },
            logStdout: false,
          });

          target.ws.send(
            JSON.stringify({
              type: 'RELAY_INCOMING',
              channelId,
              initiatorAddr: remoteAddr,
            })
          );
          ws.send(
            JSON.stringify({
              type: 'RELAY_CHANNEL_READY',
              channelId,
              targetPeerId,
              hostFingerprint: target.hostFingerprint,
            })
          );
          return;
        }

        if (type === 'RELAY_DATA') {
          const channelId = String(msg.channelId ?? '');
          const ch = this.channels.get(channelId);
          if (!ch) return;
          const dataStr = String(msg.frame ?? '');
          ch.bytesRelayed += dataStr.length;

          const dest = ws === ch.initiatorWs ? ch.hostWs : ws === ch.hostWs ? ch.initiatorWs : null;
          if (dest && dest.readyState === WebSocket.OPEN) {
            dest.send(
              JSON.stringify({
                type: 'RELAY_DATA',
                channelId,
                frame: dataStr,
              })
            );
          }
          return;
        }

        if (type === 'RELAY_CLOSE') {
          const channelId = String(msg.channelId ?? '');
          const ch = this.channels.get(channelId);
          if (ch && (ws === ch.initiatorWs || ws === ch.hostWs)) {
            this.closeChannel(channelId, 'Peer closed channel');
          }
        }
      } catch {
        // Ignore malformed relay control messages
      }
    });

    ws.on('close', () => {
      if (registeredPeerId && this.peers.get(registeredPeerId)?.ws === ws) {
        this.peers.delete(registeredPeerId);
      }
      for (const chId of ownedChannels) {
        this.closeChannel(chId, 'Initiator disconnected');
      }
      for (const [chId, ch] of this.channels) {
        if (ch.hostWs === ws || ch.initiatorWs === ws) {
          this.closeChannel(chId, 'Relay socket closed');
        }
      }
    });
  }

  private closeChannel(channelId: string, reason: string): void {
    const ch = this.channels.get(channelId);
    if (!ch) return;
    this.channels.delete(channelId);
    const notice = JSON.stringify({ type: 'RELAY_CHANNEL_CLOSED', channelId, reason });
    if (ch.initiatorWs.readyState === WebSocket.OPEN) ch.initiatorWs.send(notice);
    if (ch.hostWs.readyState === WebSocket.OPEN) ch.hostWs.send(notice);
    this.store.appendAudit({
      eventType: 'relay_closed',
      severity: 'info',
      username: ch.peerId,
      peer: 'relay',
      sessionId: channelId,
      details: { bytes_relayed: ch.bytesRelayed, reason },
      logStdout: false,
    });
  }
}

/**
 * Wraps a single multiplexed WebSocket relay channel into a PqsshTransport so the full
 * ML-KEM-768 + ML-DSA-65 + padded AEAD protocol runs unmodified through the blind relay.
 */
export function createRelayChannelTransport(
  ws: WebSocket,
  channelId: string,
  remoteAddress: string,
  closeWebSocket = false
): PqsshTransport {
  const frameHandlers: ((frame: WireFrame) => void)[] = [];
  const closeHandlers: (() => void)[] = [];
  const errorHandlers: ((err: Error) => void)[] = [];
  let closed = false;

  const onMessage = (raw: WebSocket.RawData) => {
    try {
      const text = typeof raw === 'string' ? raw : raw.toString('utf8');
      const msg = JSON.parse(text) as { type: string; channelId?: string; frame?: string };
      if (msg.channelId !== channelId) return;
      if (msg.type === 'RELAY_DATA' && msg.frame) {
        const inner = JSON.parse(msg.frame) as WireFrame;
        for (const h of frameHandlers) h(inner);
      } else if (msg.type === 'RELAY_CHANNEL_CLOSED') {
        closed = true;
        ws.off('message', onMessage);
        if (closeWebSocket && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
          ws.close(1000, 'Relay channel closed');
        }
        for (const h of closeHandlers) h();
      }
    } catch {
      for (const h of errorHandlers) h(new Error('Malformed relay payload'));
    }
  };

  ws.on('message', onMessage);
  ws.on('close', () => {
    if (!closed) {
      closed = true;
      for (const h of closeHandlers) h();
    }
  });
  ws.on('error', (err) => {
    for (const h of errorHandlers) h(err);
  });

  return {
    remoteAddress,
    sendFrame(frame: WireFrame) {
      if (!closed && ws.readyState === WebSocket.OPEN) {
        ws.send(
          JSON.stringify({
            type: 'RELAY_DATA',
            channelId,
            frame: JSON.stringify(frame),
          })
        );
      }
    },
    onFrame(handler) {
      frameHandlers.push(handler);
    },
    onClose(handler) {
      closeHandlers.push(handler);
    },
    onError(handler) {
      errorHandlers.push(handler);
    },
    close() {
      if (!closed) {
        closed = true;
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'RELAY_CLOSE', channelId }));
        }
        ws.off('message', onMessage);
        if (closeWebSocket && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
          ws.close(1000, 'Relay session closed');
        }
        for (const h of closeHandlers) h();
      }
    },
  };
}
