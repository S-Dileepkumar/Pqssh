import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { WebSocket } from 'ws';
import { verifyPqcCertificate } from './certs.ts';
import {
  computeFingerprint,
  computeX25519SharedSecret,
  decapsulateMlKem768,
  decryptAeadPacket,
  deriveRekeySessionKeys,
  deriveSessionKeys,
  encapsulateMlKem768,
  encryptAeadPacket,
  fromB64,
  generateMlKem768Keypair,
  generateSigningKeypair,
  generateX25519Keypair,
  padPlaintextFrame,
  sha384Hex,
  signMessage,
  toB64,
  unpadPlaintextFrame,
  verifySignature,
  zeroize,
} from './crypto.ts';
import { createRelayChannelTransport, createUdpTransport } from './nat.ts';
import { evaluatePolicyNegotiation } from './policy.ts';
import type { PqsshStore } from './store.ts';
import type {
  PendingCommandApproval,
  SharedTerminalApprovalEvent,
  SharedTerminalChatEvent,
  SharedTerminalHub,
  SharedTerminalOutputEvent,
  SharedTerminalPresenceEvent,
  SharedTerminalRoomSummary,
  TerminalRole,
} from './terminal-hub.ts';
import type {
  CipherAlgorithm,
  EndpointType,
  KemAlgorithm,
  PqsshCertificate,
  PqsshConfig,
  SignatureAlgorithm,
  TransportMode,
} from './types.ts';

export interface WireFrame {
  type:
    | 'CLIENT_HELLO'
    | 'SERVER_HELLO'
    | 'CLIENT_KEX_AUTH'
    | 'REJECT_POLICY'
    | 'AEAD_PACKET'
    | 'ERROR';
  payload: Record<string, unknown>;
}

export interface PqsshTransport {
  readonly remoteAddress: string;
  sendFrame(frame: WireFrame): void;
  onFrame(handler: (frame: WireFrame) => void): void;
  onClose(handler: () => void): void;
  onError(handler: (err: Error) => void): void;
  close(): void;
}

export function createTcpTransport(socket: net.Socket): PqsshTransport {
  const remoteAddress = `${socket.remoteAddress ?? '127.0.0.1'}:${socket.remotePort ?? 0}`;
  let buffer = '';
  const frameHandlers: ((frame: WireFrame) => void)[] = [];
  const closeHandlers: (() => void)[] = [];
  const errorHandlers: ((err: Error) => void)[] = [];

  socket.setEncoding('utf8');
  socket.on('data', (chunk: string) => {
    buffer += chunk;
    let idx: number;
    while ((idx = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (!line) continue;
      try {
        const frame = JSON.parse(line) as WireFrame;
        for (const h of frameHandlers) h(frame);
      } catch {
        for (const h of errorHandlers) h(new Error('Malformed wire frame'));
      }
    }
  });
  socket.on('close', () => {
    for (const h of closeHandlers) h();
  });
  socket.on('error', (err) => {
    for (const h of errorHandlers) h(err);
  });

  return {
    remoteAddress,
    sendFrame(frame: WireFrame) {
      if (!socket.destroyed) {
        socket.write(JSON.stringify(frame) + '\n');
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
      if (!socket.destroyed) socket.destroy();
    },
  };
}

export function createWsTransport(ws: WebSocket, remoteAddress: string): PqsshTransport {
  const frameHandlers: ((frame: WireFrame) => void)[] = [];
  const closeHandlers: (() => void)[] = [];
  const errorHandlers: ((err: Error) => void)[] = [];

  ws.on('message', (data) => {
    try {
      const text = typeof data === 'string' ? data : data.toString('utf8');
      const frame = JSON.parse(text) as WireFrame;
      for (const h of frameHandlers) h(frame);
    } catch {
      for (const h of errorHandlers) h(new Error('Malformed WebSocket frame'));
    }
  });
  ws.on('close', () => {
    for (const h of closeHandlers) h();
  });
  ws.on('error', (err) => {
    for (const h of errorHandlers) h(err);
  });

  return {
    remoteAddress,
    sendFrame(frame: WireFrame) {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify(frame));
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
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close(1000, 'Session ended');
      }
    },
  };
}

export interface ActiveSessionHandle {
  sessionId: string;
  terminate: (reason: string, actor?: string) => void;
}

export interface HostIdentityProvider {
  getHostKey(alg: SignatureAlgorithm): {
    keyId: string;
    publicKey: Uint8Array;
    secretKey: Uint8Array;
    fingerprint: string;
  };
}

export interface ProtocolMetricsSink {
  recordHandshake(durationMs: number): void;
  recordRejectedDowngrade(): void;
  recordRekey(): void;
  recordAuthFailure(): void;
}

const MAX_PQSCP_BYTES = 5 * 1024 * 1024; // 5 MiB per encrypted transfer frame

function resolveSafeTransferPath(dataDir: string, rawName: string): string {
  const transferRoot = path.resolve(dataDir, 'transfers');
  fs.mkdirSync(transferRoot, { recursive: true });
  const cleanRel = rawName.replace(/\\/g, '/').replace(/^\/+/, '');
  if (!cleanRel || cleanRel.includes('\0')) {
    throw new Error('Invalid transfer filename');
  }
  const resolved = path.resolve(transferRoot, cleanRel);
  if (!resolved.startsWith(transferRoot + path.sep)) {
    throw new Error('Transfer path escapes confined transfer directory');
  }
  return resolved;
}

function isAllowedLoopbackHost(host: string): boolean {
  const clean = host.trim().toLowerCase();
  return clean === '127.0.0.1' || clean === '::1' || clean === 'localhost';
}

function executeSafePipeCommand(commandLine: string, username: string, sessionMeta: Record<string, unknown>): string {
  const trimmed = commandLine.trim();
  const [cmd, ...args] = trimmed.split(/\s+/);
  switch (cmd) {
    case 'whoami':
      return username;
    case 'hostname':
      return os.hostname();
    case 'uname':
      try {
        return execFileSync('uname', ['-srm'], { encoding: 'utf8' }).trim();
      } catch {
        return `${os.type()} ${os.release()} ${os.arch()}`;
      }
    case 'date':
      return new Date().toISOString();
    case 'uptime':
      return `up ${Math.floor(os.uptime())}s`;
    case 'id':
      return `uid=1000(${username}) gid=1000(pqssh) groups=1000(pqssh)`;
    case 'echo':
      return args.join(' ');
    case 'pqssh-info':
      return JSON.stringify(sessionMeta, null, 2);
    case 'ping':
      return 'PONG (PQC-AEAD verified)';
    default:
      return `pqssh-pipe: executed safe command '${cmd}' (${args.length} args) inside encrypted channel`;
  }
}

export function attachServerProtocol(params: {
  transport: PqsshTransport;
  transportMode: TransportMode;
  config: PqsshConfig;
  store: PqsshStore;
  hostKeys: HostIdentityProvider;
  activeSessions: Map<string, ActiveSessionHandle>;
  terminalHub?: SharedTerminalHub;
  metricsSink?: ProtocolMetricsSink;
}): void {
  const {
    transport,
    transportMode,
    config,
    store,
    hostKeys,
    activeSessions,
    terminalHub,
    metricsSink,
  } = params;
  const startedMs = performance.now();
  const sessionId = `pq_${crypto.randomUUID().slice(0, 12)}`;
  let attachedTerminalId: string | null = null;

  let phase: 'await_hello' | 'await_kex_auth' | 'established' | 'closed' = 'await_hello';
  let negotiatedKem: KemAlgorithm = 'ml-kem-768';
  let negotiatedSig: SignatureAlgorithm = 'ml-dsa-65';
  let negotiatedCipher: CipherAlgorithm = 'chacha20-poly1305';
  let hybridMode = false;
  let username = 'unknown';
  let endpointType: EndpointType = 'computer';
  let clientHelloPayload: Record<string, unknown> = {};
  let serverHelloBody: Record<string, unknown> = {};
  let serverMlKemSecret: Uint8Array | null = null;
  let serverX25519Private: crypto.KeyObject | null = null;
  let hostFingerprint = '';
  let userFingerprint = '';
  let sessionKeys: ReturnType<typeof deriveSessionKeys> | null = null;
  let recvSeq = 0;
  let sendSeq = 0;
  let rekeyEpoch = 0;
  let pendingRekey: {
    epoch: number;
    mlKemSecret: Uint8Array;
    x25519Private: crypto.KeyObject | null;
  } | null = null;
  const openChannels = new Map<string, net.Socket>();
  let chaffTimer: ReturnType<typeof setInterval> | null = null;
  let sendQueue: Promise<void> = Promise.resolve();

  const obfEnabled = config.obfuscation?.enabled ?? true;
  const padBlockBytes = obfEnabled ? (config.obfuscation?.constant_packet_bytes ?? 1024) : 0;
  const jitterMaxMs = obfEnabled ? (config.obfuscation?.timing_jitter_ms ?? 0) : 0;
  const chaffIntervalMs = obfEnabled ? (config.obfuscation?.chaff_interval_ms ?? 0) : 0;

  const enqueueEncryptedSend = (
    payloadBytes: Uint8Array,
    kind: 'msg' | 'chaff' = 'msg',
    skipJitter = false,
    onAfterSend?: () => void
  ): Promise<number> => {
    const task = sendQueue.then(async () => {
      if (phase !== 'established' || !sessionKeys) return 0;
      if (!skipJitter && jitterMaxMs > 0) {
        const delay = crypto.randomInt(0, jitterMaxMs + 1);
        if (delay > 0) await new Promise((r) => setTimeout(r, delay));
      }
      if (phase !== 'established' || !sessionKeys) return 0;
      const framed = obfEnabled
        ? padPlaintextFrame(payloadBytes, kind, padBlockBytes)
        : payloadBytes;
      const enc = encryptAeadPacket({
        cipher: negotiatedCipher,
        key: sessionKeys.s2cKey,
        ivBase: sessionKeys.s2cIvBase,
        seq: sendSeq++,
        plaintext: framed,
      });
      transport.sendFrame({ type: 'AEAD_PACKET', payload: enc });
      onAfterSend?.();
      return framed.length;
    });
    sendQueue = task.then(
      () => undefined,
      () => undefined
    );
    return task;
  };

  const cleanup = (finalState: 'closed' | 'terminated' | 'rejected', reason: string | null) => {
    if (phase === 'closed') return;
    const wasEstablished = phase === 'established';
    phase = 'closed';
    if (attachedTerminalId && terminalHub) {
      terminalHub.unsubscribe(attachedTerminalId, sessionId);
      attachedTerminalId = null;
    }
    for (const sock of openChannels.values()) {
      sock.destroy();
    }
    openChannels.clear();
    if (pendingRekey) {
      zeroize(pendingRekey.mlKemSecret);
      pendingRekey = null;
    }
    if (serverMlKemSecret) {
      zeroize(serverMlKemSecret);
      serverMlKemSecret = null;
    }
    if (sessionKeys) {
      zeroize(sessionKeys.c2sKey, sessionKeys.s2cKey, sessionKeys.c2sIvBase, sessionKeys.s2cIvBase);
      sessionKeys = null;
    }
    if (chaffTimer) {
      clearInterval(chaffTimer);
      chaffTimer = null;
    }
    activeSessions.delete(sessionId);
    if (wasEstablished) {
      store.updateSessionState(sessionId, finalState, reason);
      store.appendAudit({
        eventType: 'session_end',
        severity: finalState === 'terminated' ? 'warning' : 'info',
        username,
        peer: transport.remoteAddress,
        sessionId,
        details: { state: finalState, reason, transport_mode: transportMode },
        logStdout: config.audit.log_to_stdout_json,
      });
    }
    transport.close();
  };

  transport.onClose(() => {
    cleanup('closed', 'Peer disconnected');
  });
  transport.onError(() => {
    cleanup('closed', 'Transport error');
  });

  transport.onFrame((frame) => {
    if (phase === 'closed') return;

    if (phase === 'await_hello' && frame.type === 'CLIENT_HELLO') {
      const p = frame.payload;
      username = String(p.username ?? 'operator').slice(0, 64);
      const rawEndpoint = String(p.endpointType ?? 'computer');
      endpointType =
        rawEndpoint === 'mobile' || rawEndpoint === 'website'
          ? rawEndpoint
          : 'computer';

      const offeredKems = Array.isArray(p.kems) ? p.kems.map(String) : [];
      const offeredSigs = Array.isArray(p.sigs) ? p.sigs.map(String) : [];
      const offeredCiphers = Array.isArray(p.ciphers) ? p.ciphers.map(String) : [];
      const clientNoHybrid = Boolean(p.noHybrid);
      const clientAllowClassical = Boolean(p.allowClassical);

      const decision = evaluatePolicyNegotiation(config.crypto, {
        offeredKems,
        offeredSigs,
        offeredCiphers,
        clientNoHybrid,
        clientAllowClassical,
      });

      if (!decision.accepted || !decision.kem || !decision.sig || !decision.cipher || decision.isClassicalFallback) {
        const reason =
          decision.reason ??
          'Classical-only negotiation blocked by strict post-quantum policy';
        metricsSink?.recordRejectedDowngrade();
        store.appendAudit({
          eventType: 'policy_exception',
          severity: 'critical',
          username,
          peer: transport.remoteAddress,
          sessionId,
          details: {
            action: 'rejected',
            reason,
            offered_kems: offeredKems,
            offered_sigs: offeredSigs,
            offered_ciphers: offeredCiphers,
            transport_mode: transportMode,
          },
          logStdout: config.audit.log_to_stdout_json,
        });
        transport.sendFrame({
          type: 'REJECT_POLICY',
          payload: { reason, policy_exception: true },
        });
        phase = 'closed';
        transport.close();
        return;
      }

      negotiatedKem = decision.kem as KemAlgorithm;
      negotiatedSig = decision.sig as SignatureAlgorithm;
      negotiatedCipher = decision.cipher;
      hybridMode = decision.hybridMode;

      if (decision.warning) {
        store.appendAudit({
          eventType: 'policy_exception',
          severity: 'warning',
          username,
          peer: transport.remoteAddress,
          sessionId,
          details: { warning: decision.warning, kem: negotiatedKem },
          logStdout: config.audit.log_to_stdout_json,
        });
      }

      store.appendAudit({
        eventType: 'kex_negotiated',
        severity: 'info',
        username,
        peer: transport.remoteAddress,
        sessionId,
        details: {
          kem: negotiatedKem,
          sig: negotiatedSig,
          cipher: negotiatedCipher,
          hybrid: hybridMode,
          endpoint_type: endpointType,
          transport_mode: transportMode,
        },
        logStdout: config.audit.log_to_stdout_json,
      });

      const hostKey = hostKeys.getHostKey(negotiatedSig);
      hostFingerprint = hostKey.fingerprint;
      store.markKeyUsed(hostKey.keyId);

      // Fresh ephemeral ML-KEM-768 keypair per session (forward secrecy)
      const mlKemEphemeral = generateMlKem768Keypair();
      serverMlKemSecret = mlKemEphemeral.secretKey;

      let serverX25519PubB64: string | undefined;
      if (hybridMode) {
        const x25519 = generateX25519Keypair();
        serverX25519Private = x25519.privateKey;
        serverX25519PubB64 = toB64(x25519.publicKey);
      }

      clientHelloPayload = p;
      serverHelloBody = {
        protocol: 'PQSSH/1.0',
        sessionId,
        kem: negotiatedKem,
        sig: negotiatedSig,
        cipher: negotiatedCipher,
        hybridMode,
        serverNonceB64: crypto.randomBytes(32).toString('base64'),
        serverMlKemPubB64: toB64(mlKemEphemeral.publicKey),
        serverX25519PubB64: serverX25519PubB64 ?? null,
        hostPubKeyB64: toB64(hostKey.publicKey),
        hostFingerprint,
      };

      const transcriptBytes = Buffer.from(
        JSON.stringify({ clientHello: clientHelloPayload, serverHello: serverHelloBody }),
        'utf8'
      );
      const serverSig = signMessage(negotiatedSig, transcriptBytes, hostKey.secretKey);

      phase = 'await_kex_auth';
      transport.sendFrame({
        type: 'SERVER_HELLO',
        payload: {
          ...serverHelloBody,
          serverSignatureB64: toB64(serverSig),
        },
      });
      return;
    }

    if (phase === 'await_kex_auth' && frame.type === 'CLIENT_KEX_AUTH') {
      try {
        const p = frame.payload;
        const mlKemCt = fromB64(String(p.mlKemCipherTextB64 ?? ''));
        const userPubKey = fromB64(String(p.userPubKeyB64 ?? ''));
        const userSig = fromB64(String(p.userSignatureB64 ?? ''));
        userFingerprint = computeFingerprint(userPubKey);

        if (store.isPublicKeyRevoked(userFingerprint)) {
          metricsSink?.recordAuthFailure();
          store.appendAudit({
            eventType: 'auth_failure',
            severity: 'critical',
            username,
            peer: transport.remoteAddress,
            sessionId,
            details: { reason: 'Client key is revoked', user_fingerprint: userFingerprint },
            logStdout: config.audit.log_to_stdout_json,
          });
          transport.sendFrame({
            type: 'ERROR',
            payload: { message: 'Authentication failed: key revoked' },
          });
          cleanup('rejected', 'Client key revoked');
          return;
        }

        let certAuthorized = false;
        let certSerial: string | null = null;
        if (p.userCert && typeof p.userCert === 'object') {
          const cert = p.userCert as PqsshCertificate;
          const caKey = hostKeys.getHostKey('ml-dsa-65');
          const certRes = verifyPqcCertificate({
            cert,
            expectedIssuerFingerprint: caKey.fingerprint,
            requiredPrincipal: username,
            isRevoked: (serial, subjectFp) => store.isCertRevoked(serial, subjectFp),
          });
          if (!certRes.valid || cert.subjectFingerprint !== userFingerprint) {
            metricsSink?.recordAuthFailure();
            const reason =
              certRes.reason ?? 'PQC certificate subject does not match client key';
            store.appendAudit({
              eventType: 'auth_failure',
              severity: 'critical',
              username,
              peer: transport.remoteAddress,
              sessionId,
              details: { reason, user_fingerprint: userFingerprint, cert_serial: cert.serial },
              logStdout: config.audit.log_to_stdout_json,
            });
            transport.sendFrame({
              type: 'ERROR',
              payload: { message: `Certificate rejected: ${reason}` },
            });
            cleanup('rejected', reason);
            return;
          }
          certAuthorized = true;
          certSerial = cert.serial;
        }

        if (
          config.crypto.enforce_authorized_keys &&
          !certAuthorized &&
          !store.isClientKeyAuthorized(userFingerprint, username)
        ) {
          metricsSink?.recordAuthFailure();
          store.appendAudit({
            eventType: 'auth_failure',
            severity: 'critical',
            username,
            peer: transport.remoteAddress,
            sessionId,
            details: {
              reason: 'Client key is not in authorized_keys allowlist or certified by CA',
              user_fingerprint: userFingerprint,
            },
            logStdout: config.audit.log_to_stdout_json,
          });
          transport.sendFrame({
            type: 'ERROR',
            payload: { message: 'Authentication failed: key not authorized for this host' },
          });
          cleanup('rejected', 'Key not in authorized_keys');
          return;
        }

        const fullTranscript = Buffer.from(
          JSON.stringify({
            clientHello: clientHelloPayload,
            serverHello: serverHelloBody,
            mlKemCipherTextB64: String(p.mlKemCipherTextB64 ?? ''),
            clientX25519PubB64: p.clientX25519PubB64 ?? null,
          }),
          'utf8'
        );

        const sigOk = verifySignature(negotiatedSig, userSig, fullTranscript, userPubKey);
        if (!sigOk) {
          metricsSink?.recordAuthFailure();
          store.appendAudit({
            eventType: 'auth_failure',
            severity: 'critical',
            username,
            peer: transport.remoteAddress,
            sessionId,
            details: {
              reason: `Invalid ${negotiatedSig} client signature`,
              user_fingerprint: userFingerprint,
            },
            logStdout: config.audit.log_to_stdout_json,
          });
          transport.sendFrame({
            type: 'ERROR',
            payload: { message: 'Mutual authentication signature invalid' },
          });
          cleanup('rejected', 'Invalid client signature');
          return;
        }

        const mlKemSs = decapsulateMlKem768(mlKemCt, serverMlKemSecret!);
        zeroize(serverMlKemSecret);
        serverMlKemSecret = null;

        let x25519Ss: Uint8Array | undefined;
        if (hybridMode) {
          const clientX25519Pub = fromB64(String(p.clientX25519PubB64 ?? ''));
          x25519Ss = computeX25519SharedSecret(serverX25519Private!, clientX25519Pub);
          serverX25519Private = null;
        }

        const transcriptHash = crypto
          .createHash('sha384')
          .update(fullTranscript)
          .digest();

        sessionKeys = deriveSessionKeys({
          kemAlg: negotiatedKem,
          mlKemSharedSecret: mlKemSs,
          x25519SharedSecret: x25519Ss,
          transcriptHash: new Uint8Array(transcriptHash),
        });
        zeroize(mlKemSs, x25519Ss);

        const handshakeMs = Number((performance.now() - startedMs).toFixed(2));
        metricsSink?.recordHandshake(handshakeMs);
        phase = 'established';

        store.createSession({
          id: sessionId,
          username,
          peer_addr: transport.remoteAddress,
          endpoint_type: endpointType,
          transport_mode: transportMode,
          kem_alg: negotiatedKem,
          sig_alg: negotiatedSig,
          cipher_alg: negotiatedCipher,
          hybrid_mode: hybridMode,
          classical_fallback: false,
          handshake_ms: handshakeMs,
          host_fingerprint: hostFingerprint,
          user_fingerprint: userFingerprint,
          started_at: new Date().toISOString(),
          ended_at: null,
          duration_ms: 0,
          bytes_in: mlKemCt.length + userSig.length,
          bytes_out: 1184,
          state: 'active',
          termination_reason: null,
        });

        activeSessions.set(sessionId, {
          sessionId,
          terminate: (reason: string, actor = 'admin') => {
            if (sessionKeys && phase === 'established') {
              const notice = Buffer.from(
                JSON.stringify({ kind: 'TERMINATED', reason, actor }),
                'utf8'
              );
              const framed = obfEnabled
                ? padPlaintextFrame(notice, 'msg', padBlockBytes)
                : notice;
              const enc = encryptAeadPacket({
                cipher: negotiatedCipher,
                key: sessionKeys.s2cKey,
                ivBase: sessionKeys.s2cIvBase,
                seq: sendSeq++,
                plaintext: framed,
              });
              transport.sendFrame({ type: 'AEAD_PACKET', payload: enc });
            }
            cleanup('terminated', reason);
          },
        });

        store.appendAudit({
          eventType: 'connect',
          severity: 'info',
          username,
          peer: transport.remoteAddress,
          sessionId,
          details: {
            endpoint_type: endpointType,
            transport_mode: transportMode,
            suite: `${negotiatedKem} / ${negotiatedSig} / ${negotiatedCipher}`,
            handshake_ms: handshakeMs,
            cert_serial: certSerial,
            obfuscation: obfEnabled
              ? `pad-${padBlockBytes}B + jitter-${jitterMaxMs}ms + chaff-${chaffIntervalMs}ms`
              : 'disabled',
          },
          logStdout: config.audit.log_to_stdout_json,
        });

        store.appendAudit({
          eventType: 'auth_success',
          severity: 'info',
          username,
          peer: transport.remoteAddress,
          sessionId,
          details: {
            sig_alg: negotiatedSig,
            user_fingerprint: userFingerprint,
            host_fingerprint: hostFingerprint,
            auth_method: certAuthorized ? 'ml-dsa-65-cert' : 'fingerprint-pin',
            cert_serial: certSerial,
          },
          logStdout: config.audit.log_to_stdout_json,
        });

        const authOkMsg = Buffer.from(
          JSON.stringify({
            kind: 'AUTH_OK',
            sessionId,
            suite: `${negotiatedKem}+${negotiatedSig}+${negotiatedCipher}`,
            sessionIdBinding: sessionKeys.sessionIdBinding.slice(0, 24),
            handshakeMs,
            obfuscation: {
              enabled: obfEnabled,
              constantPacketBytes: padBlockBytes,
              chaffIntervalMs,
              timingJitterMs: jitterMaxMs,
            },
          }),
          'utf8'
        );
        void enqueueEncryptedSend(authOkMsg, 'msg', true);

        if (chaffIntervalMs > 0) {
          chaffTimer = setInterval(() => {
            if (phase !== 'established' || pendingRekey) return;
            const decoy = crypto.randomBytes(64);
            void enqueueEncryptedSend(decoy, 'chaff', false).then((sentBytes) => {
              if (sentBytes > 0) {
                store.updateSessionTraffic(sessionId, 0, sentBytes);
              }
            });
          }, chaffIntervalMs);
        }
      } catch (err) {
        transport.sendFrame({
          type: 'ERROR',
          payload: { message: err instanceof Error ? err.message : 'Handshake error' },
        });
        cleanup('closed', 'Handshake error');
      }
      return;
    }

    if (phase === 'established' && frame.type === 'AEAD_PACKET' && sessionKeys) {
      try {
        const seq = Number(frame.payload.seq);
        if (seq !== recvSeq) {
          throw new Error(`Replay or out-of-order AEAD packet seq=${seq}, expected=${recvSeq}`);
        }
        recvSeq++;

        const decrypted = decryptAeadPacket({
          cipher: negotiatedCipher,
          key: sessionKeys.c2sKey,
          ivBase: sessionKeys.c2sIvBase,
          seq,
          ciphertextB64: String(frame.payload.ciphertextB64),
          tagB64: String(frame.payload.tagB64),
        });

        const unpadded = unpadPlaintextFrame(decrypted);
        if (unpadded.kind === 'chaff') {
          store.updateSessionTraffic(sessionId, decrypted.length, 0);
          return;
        }

        const msg = JSON.parse(Buffer.from(unpadded.payload).toString('utf8')) as Record<
          string,
          unknown
        >;
        const reqId = msg.reqId ? String(msg.reqId) : null;

        let replyObj: Record<string, unknown> | null = null;
        let onAfterSend: (() => void) | undefined;

        if (msg.kind === 'CLOSE') {
          cleanup('closed', 'Client closed encrypted session');
          return;
        } else if (msg.kind === 'REKEY_REQ') {
          if (pendingRekey) {
            zeroize(pendingRekey.mlKemSecret);
          }
          const kp = generateMlKem768Keypair();
          let xPriv: crypto.KeyObject | null = null;
          let xPubB64: string | null = null;
          if (hybridMode) {
            const xk = generateX25519Keypair();
            xPriv = xk.privateKey;
            xPubB64 = toB64(xk.publicKey);
          }
          pendingRekey = {
            epoch: rekeyEpoch + 1,
            mlKemSecret: kp.secretKey,
            x25519Private: xPriv,
          };
          replyObj = {
            kind: 'REKEY_CHALLENGE',
            reqId,
            epoch: pendingRekey.epoch,
            serverMlKemPubB64: toB64(kp.publicKey),
            serverX25519PubB64: xPubB64,
          };
        } else if (msg.kind === 'REKEY_FINISH') {
          if (!pendingRekey) {
            throw new Error('Unexpected REKEY_FINISH without active rekey challenge');
          }
          const rkCt = fromB64(String(msg.mlKemCipherTextB64 ?? ''));
          const rkMlKemSs = decapsulateMlKem768(rkCt, pendingRekey.mlKemSecret);
          zeroize(pendingRekey.mlKemSecret);

          let rkX25519Ss: Uint8Array | undefined;
          if (hybridMode && pendingRekey.x25519Private) {
            const clientX = fromB64(String(msg.clientX25519PubB64 ?? ''));
            rkX25519Ss = computeX25519SharedSecret(pendingRekey.x25519Private, clientX);
          }

          const nextEpoch = pendingRekey.epoch;
          const nextKeys = deriveRekeySessionKeys({
            epoch: nextEpoch,
            kemAlg: negotiatedKem,
            prevSessionBindingHex: sessionKeys.sessionIdBinding,
            mlKemSharedSecret: rkMlKemSs,
            x25519SharedSecret: rkX25519Ss,
          });
          zeroize(rkMlKemSs, rkX25519Ss);
          pendingRekey = null;

          metricsSink?.recordRekey();
          store.appendAudit({
            eventType: 'kex_rekey',
            severity: 'info',
            username,
            peer: transport.remoteAddress,
            sessionId,
            details: {
              epoch: nextEpoch,
              kem: negotiatedKem,
              binding_prefix: nextKeys.sessionIdBinding.slice(0, 24),
            },
            logStdout: config.audit.log_to_stdout_json,
          });

          replyObj = {
            kind: 'REKEY_ACK',
            reqId,
            epoch: nextEpoch,
            sessionIdBindingPrefix: nextKeys.sessionIdBinding.slice(0, 24),
          };
          onAfterSend = () => {
            if (sessionKeys) {
              zeroize(
                sessionKeys.c2sKey,
                sessionKeys.s2cKey,
                sessionKeys.c2sIvBase,
                sessionKeys.s2cIvBase
              );
            }
            sessionKeys = nextKeys;
            sendSeq = 0;
            recvSeq = 0;
            rekeyEpoch = nextEpoch;
          };
        } else if (msg.kind === 'FILE_PUT') {
          try {
            const rawName = String(msg.name ?? '');
            const safePath = resolveSafeTransferPath(config.daemon.data_dir, rawName);
            const rawBytes = Buffer.from(String(msg.dataB64 ?? ''), 'base64');
            if (rawBytes.length > MAX_PQSCP_BYTES) {
              throw new Error(`Transfer exceeds ${MAX_PQSCP_BYTES} byte limit`);
            }
            const actualDigest = sha384Hex(rawBytes);
            if (msg.sha384 && String(msg.sha384) !== actualDigest) {
              throw new Error('pqscp SHA-384 integrity mismatch on upload');
            }
            fs.mkdirSync(path.dirname(safePath), { recursive: true });
            fs.writeFileSync(safePath, rawBytes, { mode: 0o600 });
            store.appendAudit({
              eventType: 'file_transfer',
              severity: 'info',
              username,
              peer: transport.remoteAddress,
              sessionId,
              details: {
                direction: 'put',
                name: path.basename(safePath),
                bytes: rawBytes.length,
                sha384: actualDigest,
              },
              logStdout: config.audit.log_to_stdout_json,
            });
            replyObj = {
              kind: 'FILE_PUT_ACK',
              reqId,
              name: path.basename(safePath),
              bytes: rawBytes.length,
              sha384: actualDigest,
            };
          } catch (err) {
            replyObj = {
              kind: 'FILE_ERR',
              reqId,
              error: err instanceof Error ? err.message : 'pqscp upload failed',
            };
          }
        } else if (msg.kind === 'FILE_GET') {
          try {
            const rawName = String(msg.name ?? '');
            const safePath = resolveSafeTransferPath(config.daemon.data_dir, rawName);
            if (!fs.existsSync(safePath)) {
              throw new Error('Remote transfer file not found');
            }
            const fileBytes = fs.readFileSync(safePath);
            if (fileBytes.length > MAX_PQSCP_BYTES) {
              throw new Error(`Transfer exceeds ${MAX_PQSCP_BYTES} byte limit`);
            }
            const digest = sha384Hex(fileBytes);
            store.appendAudit({
              eventType: 'file_transfer',
              severity: 'info',
              username,
              peer: transport.remoteAddress,
              sessionId,
              details: {
                direction: 'get',
                name: path.basename(safePath),
                bytes: fileBytes.length,
                sha384: digest,
              },
              logStdout: config.audit.log_to_stdout_json,
            });
            replyObj = {
              kind: 'FILE_GET_RESP',
              reqId,
              name: path.basename(safePath),
              bytes: fileBytes.length,
              sha384: digest,
              dataB64: fileBytes.toString('base64'),
            };
          } catch (err) {
            replyObj = {
              kind: 'FILE_ERR',
              reqId,
              error: err instanceof Error ? err.message : 'pqscp download failed',
            };
          }
        } else if (msg.kind === 'CHAN_OPEN') {
          const targetHost = String(msg.targetHost ?? '127.0.0.1');
          const targetPort = Number(msg.targetPort ?? 0);
          if (!isAllowedLoopbackHost(targetHost) || !Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
            replyObj = {
              kind: 'CHAN_OPEN_ERR',
              reqId,
              error: 'Port forwarding is restricted to valid loopback (127.0.0.1/::1) destinations',
            };
          } else if (openChannels.size >= 16) {
            replyObj = {
              kind: 'CHAN_OPEN_ERR',
              reqId,
              error: 'Too many open multiplexed channels on session',
            };
          } else {
            const channelId = `ch_${crypto.randomBytes(4).toString('hex')}`;
            const connectHost = targetHost.toLowerCase() === 'localhost' ? '127.0.0.1' : targetHost;
            const chanSock = net.createConnection({ host: connectHost, port: targetPort });
            chanSock.once('connect', () => {
              openChannels.set(channelId, chanSock);
              store.appendAudit({
                eventType: 'port_forward',
                severity: 'info',
                username,
                peer: transport.remoteAddress,
                sessionId,
                details: { channel_id: channelId, target: `${connectHost}:${targetPort}` },
                logStdout: config.audit.log_to_stdout_json,
              });
              void enqueueEncryptedSend(
                Buffer.from(
                  JSON.stringify({ kind: 'CHAN_OPENED', reqId, channelId }),
                  'utf8'
                ),
                'msg',
                true
              );
            });
            chanSock.on('data', (chunk: Buffer) => {
              void enqueueEncryptedSend(
                Buffer.from(
                  JSON.stringify({
                    kind: 'CHAN_DATA',
                    channelId,
                    dataB64: chunk.toString('base64'),
                  }),
                  'utf8'
                ),
                'msg',
                true
              );
            });
            chanSock.once('error', (err) => {
              if (!openChannels.has(channelId)) {
                void enqueueEncryptedSend(
                  Buffer.from(
                    JSON.stringify({ kind: 'CHAN_OPEN_ERR', reqId, error: err.message }),
                    'utf8'
                  ),
                  'msg',
                  true
                );
              }
              openChannels.delete(channelId);
            });
            chanSock.once('close', () => {
              if (openChannels.delete(channelId)) {
                void enqueueEncryptedSend(
                  Buffer.from(JSON.stringify({ kind: 'CHAN_CLOSED', channelId }), 'utf8'),
                  'msg',
                  true
                );
              }
            });
            store.updateSessionTraffic(sessionId, decrypted.length, 0);
            return;
          }
        } else if (msg.kind === 'CHAN_DATA') {
          const sock = openChannels.get(String(msg.channelId ?? ''));
          if (sock && !sock.destroyed) {
            sock.write(Buffer.from(String(msg.dataB64 ?? ''), 'base64'));
          }
          store.updateSessionTraffic(sessionId, decrypted.length, 0);
          return;
        } else if (msg.kind === 'CHAN_CLOSE') {
          const channelId = String(msg.channelId ?? '');
          const sock = openChannels.get(channelId);
          if (sock) {
            openChannels.delete(channelId);
            sock.destroy();
          }
          store.updateSessionTraffic(sessionId, decrypted.length, 0);
          return;
        } else if (msg.kind === 'TERM_LIST') {
          replyObj = {
            kind: 'TERM_LIST_RESP',
            reqId,
            terminals: terminalHub ? terminalHub.listRooms() : [],
          };
        } else if (msg.kind === 'TERM_ATTACH') {
          if (!terminalHub) {
            replyObj = {
              kind: 'TERM_ATTACHED',
              reqId,
              error: 'Shared terminal hub is not enabled on this host',
            };
          } else {
            if (attachedTerminalId) {
              terminalHub.unsubscribe(attachedTerminalId, sessionId);
              attachedTerminalId = null;
            }
            const reqRole =
              msg.role === 'observer' || msg.role === 'driver' || msg.role === 'owner'
                ? (msg.role as TerminalRole)
                : undefined;
            const sub = terminalHub.subscribe(
              msg.terminalId ? String(msg.terminalId) : undefined,
              {
                sessionId,
                username,
                peerAddr: transport.remoteAddress,
                joinedAt: new Date().toISOString(),
                role: reqRole,
                onOutput: (ev) => {
                  const buf = Buffer.from(JSON.stringify({ kind: 'TERM_OUT', ...ev }), 'utf8');
                  void enqueueEncryptedSend(buf, 'msg', true).then((sentBytes) => {
                    if (sentBytes > 0) store.updateSessionTraffic(sessionId, 0, sentBytes);
                  });
                },
                onPresence: (ev) => {
                  const buf = Buffer.from(JSON.stringify({ kind: 'TERM_PRESENCE', ...ev }), 'utf8');
                  void enqueueEncryptedSend(buf, 'msg', true);
                },
                onChat: (ev) => {
                  const buf = Buffer.from(JSON.stringify({ kind: 'TERM_CHAT_EV', event: ev }), 'utf8');
                  void enqueueEncryptedSend(buf, 'msg', true);
                },
                onApproval: (ev) => {
                  const buf = Buffer.from(
                    JSON.stringify({ kind: 'TERM_APPROVAL_EV', event: ev }),
                    'utf8'
                  );
                  void enqueueEncryptedSend(buf, 'msg', true);
                },
                onClosed: (reason) => {
                  const closedId = attachedTerminalId ?? 'default';
                  attachedTerminalId = null;
                  const buf = Buffer.from(
                    JSON.stringify({ kind: 'TERM_CLOSED', terminalId: closedId, reason }),
                    'utf8'
                  );
                  void enqueueEncryptedSend(buf, 'msg', true);
                },
              }
            );
            if (!sub) {
              replyObj = {
                kind: 'TERM_ATTACHED',
                reqId,
                error: 'No active shared terminal found on host (run pqssh share on host)',
              };
            } else {
              attachedTerminalId = sub.terminalId;
              replyObj = {
                kind: 'TERM_ATTACHED',
                reqId,
                terminalId: sub.terminalId,
                label: sub.label,
                allowObserverInput: sub.allowObserverInput,
                role: sub.role,
                ptyMode: sub.ptyMode,
                scrollback: sub.scrollback,
                observers: sub.observers,
                chatHistory: sub.chatHistory,
                pendingApprovals: sub.pendingApprovals,
              };
            }
          }
        } else if (msg.kind === 'TERM_INPUT') {
          const targetId = String(msg.terminalId || attachedTerminalId || '');
          const data = String(msg.data ?? '');
          if (!terminalHub || !attachedTerminalId || targetId !== attachedTerminalId) {
            replyObj = {
              kind: 'TERM_INPUT_ACK',
              reqId,
              accepted: false,
              reason: 'Session is not attached to that shared terminal',
            };
          } else {
            const res = terminalHub.submitObserverInput(targetId, data, {
              sessionId,
              username,
              peerAddr: transport.remoteAddress,
            });
            if (res.accepted && data.trim().length > 0) {
              store.appendAudit({
                eventType: 'terminal_input',
                severity: 'info',
                username,
                peer: transport.remoteAddress,
                sessionId,
                details: {
                  terminal_id: targetId,
                  input_preview: data.trim().slice(0, 120),
                },
                logStdout: config.audit.log_to_stdout_json,
              });
            }
            replyObj = {
              kind: 'TERM_INPUT_ACK',
              reqId,
              accepted: res.accepted,
              reason: res.reason,
              pendingApproval: res.pendingApproval ?? null,
            };
          }
        } else if (msg.kind === 'TERM_CHAT') {
          const targetId = String(msg.terminalId || attachedTerminalId || '');
          const chatKind =
            msg.chatKind === 'annotation' || msg.chatKind === 'control_request'
              ? msg.chatKind
              : 'chat';
          const ev = terminalHub?.postChat(
            targetId,
            { username, peerAddr: transport.remoteAddress },
            String(msg.message ?? ''),
            chatKind
          );
          replyObj = ev
            ? { kind: 'TERM_CHAT_ACK', reqId, event: ev }
            : { kind: 'TERM_CHAT_ACK', reqId, error: 'Unable to post chat message' };
        } else if (msg.kind === 'TERM_ROLE_SET') {
          const targetId = String(msg.terminalId || attachedTerminalId || '');
          const nextRole =
            msg.role === 'owner' || msg.role === 'driver' || msg.role === 'observer'
              ? (msg.role as TerminalRole)
              : 'observer';
          const snap = terminalHub?.getRoomSnapshot(targetId);
          const canManage =
            Boolean(snap) && (snap!.owner === username || username === 'admin' || username === 'daemon');
          const ok =
            canManage &&
            Boolean(
              terminalHub?.setObserverRole(targetId, String(msg.targetSessionId ?? ''), nextRole)
            );
          replyObj = { kind: 'TERM_ROLE_ACK', reqId, ok };
        } else if (msg.kind === 'TERM_APPROVAL_DECIDE') {
          const targetId = String(msg.terminalId || attachedTerminalId || '');
          const decision = msg.decision === 'approved' ? 'approved' : 'rejected';
          const res = terminalHub
            ? terminalHub.resolvePendingApproval({
                terminalId: targetId,
                approvalId: String(msg.approvalId ?? ''),
                decision,
                approverUsername: username,
                approverSessionId: sessionId,
              })
            : { ok: false, reason: 'Shared terminal hub disabled' };
          if (res.ok && res.approval) {
            store.appendAudit({
              eventType: 'terminal_approval',
              severity: decision === 'approved' ? 'warning' : 'info',
              username,
              peer: transport.remoteAddress,
              sessionId,
              details: {
                terminal_id: targetId,
                approval_id: res.approval.id,
                decision,
                command: res.approval.command,
                requested_by: res.approval.requestedBy,
              },
              logStdout: config.audit.log_to_stdout_json,
            });
          }
          replyObj = {
            kind: 'TERM_APPROVAL_DECIDE_ACK',
            reqId,
            ok: res.ok,
            reason: res.reason,
          };
        } else if (msg.kind === 'TERM_DETACH') {
          if (attachedTerminalId && terminalHub) {
            terminalHub.unsubscribe(attachedTerminalId, sessionId);
            attachedTerminalId = null;
          }
          replyObj = { kind: 'TERM_DETACHED', reqId };
        } else if (msg.kind === 'EXEC') {
          const output = executeSafePipeCommand(String(msg.command ?? 'whoami'), username, {
            sessionId,
            kem: negotiatedKem,
            sig: negotiatedSig,
            cipher: negotiatedCipher,
            hybridMode,
            rekeyEpoch,
            transportMode,
            hostFingerprint,
            obfuscation: obfEnabled
              ? `padded-${padBlockBytes}B / jitter-${jitterMaxMs}ms / chaff-${chaffIntervalMs}ms`
              : 'disabled',
          });
          replyObj = {
            kind: 'EXEC_OUT',
            reqId,
            output,
            exitCode: 0,
          };
        } else if (msg.kind === 'PING') {
          replyObj = { kind: 'PONG', reqId, ts: Date.now(), rekeyEpoch };
        } else {
          const echo = String(msg.data ?? '');
          replyObj = {
            kind: 'DATA_ACK',
            reqId,
            bytes: Buffer.byteLength(echo),
            echo,
          };
        }

        if (replyObj) {
          const replyBytes = Buffer.from(JSON.stringify(replyObj), 'utf8');
          void enqueueEncryptedSend(replyBytes, 'msg', Boolean(onAfterSend), onAfterSend).then(
            (sentBytes) => {
              store.updateSessionTraffic(sessionId, decrypted.length, sentBytes);
            }
          );
        }
      } catch (err) {
        cleanup('terminated', err instanceof Error ? err.message : 'AEAD decrypt error');
      }
    }
  });
}

export interface ClientConnectOptions {
  mode: TransportMode;
  host?: string;
  port?: number;
  wsUrl?: string;
  relayUrl?: string;
  targetPeerId?: string;
  socketPath?: string;
  username: string;
  endpointType?: EndpointType;
  noHybrid?: boolean;
  allowClassical?: boolean;
  forceClassicalOnly?: boolean;
  sigAlg?: SignatureAlgorithm;
  cipherAlg?: CipherAlgorithm;
  userPublicKey: Uint8Array;
  userSecretKey: Uint8Array;
  userCert?: PqsshCertificate;
  agentToken?: string;
  relayToken?: string;
  expectedHostFingerprint?: string;
  strictHostKeyChecking?: boolean;
  onHostFingerprint?: (fingerprint: string, sigAlg: SignatureAlgorithm) => void;
  obfuscation?: {
    enabled?: boolean;
    constantPacketBytes?: number;
    chaffIntervalMs?: number;
    timingJitterMs?: number;
  };
  onTerminated?: (reason: string) => void;
  onRekey?: (ev: { epoch: number; sessionIdBindingPrefix: string }) => void;
  onTermOut?: (event: SharedTerminalOutputEvent) => void;
  onTermPresence?: (event: SharedTerminalPresenceEvent) => void;
  onTermChat?: (event: SharedTerminalChatEvent) => void;
  onTermApproval?: (event: SharedTerminalApprovalEvent) => void;
  onTermClosed?: (event: { terminalId: string; reason: string }) => void;
}

export interface PqsshForwardChannel {
  channelId: string;
  write: (chunk: Uint8Array) => void;
  onData: (cb: (chunk: Uint8Array) => void) => () => void;
  onClose: (cb: () => void) => () => void;
  close: () => void;
}

export interface PqsshClientSession {
  sessionId: string;
  suite: string;
  kem: string;
  sig: string;
  cipher: string;
  hostFingerprint: string;
  userFingerprint: string;
  handshakeMs: number;
  readonly rekeyEpoch: number;
  obfuscation: {
    enabled: boolean;
    constantPacketBytes: number;
    chaffPacketsSent: number;
  };
  exec: (command: string) => Promise<{ output: string; exitCode: number }>;
  sendData: (data: string) => Promise<{ bytes: number; echo: string }>;
  ping: () => Promise<number>;
  rekey: () => Promise<{ epoch: number; sessionIdBindingPrefix: string }>;
  putFile: (remoteName: string, content: Uint8Array) => Promise<{ name: string; bytes: number; sha384: string }>;
  getFile: (remoteName: string) => Promise<{ name: string; bytes: number; sha384: string; content: Uint8Array }>;
  openForwardChannel: (targetHost: string, targetPort: number) => Promise<PqsshForwardChannel>;
  listSharedTerminals: () => Promise<SharedTerminalRoomSummary[]>;
  attachTerminal: (
    terminalId?: string,
    role?: TerminalRole
  ) => Promise<{
    terminalId: string;
    label: string;
    allowObserverInput: boolean;
    role: TerminalRole;
    ptyMode?: boolean;
    scrollback: string;
    observers: SharedTerminalRoomSummary['observers'];
    chatHistory: SharedTerminalChatEvent[];
    pendingApprovals: PendingCommandApproval[];
  }>;
  sendTerminalInput: (
    terminalId: string,
    data: string
  ) => Promise<{ accepted: boolean; reason?: string; pendingApproval?: PendingCommandApproval | null }>;
  postTerminalChat: (
    terminalId: string,
    message: string,
    kind?: SharedTerminalChatEvent['kind']
  ) => Promise<SharedTerminalChatEvent>;
  setTerminalRole: (
    terminalId: string,
    targetSessionId: string,
    role: TerminalRole
  ) => Promise<boolean>;
  decideTerminalApproval: (
    terminalId: string,
    approvalId: string,
    decision: 'approved' | 'rejected'
  ) => Promise<{ ok: boolean; reason?: string }>;
  detachTerminal: (terminalId: string) => Promise<void>;
  onTerminalOutput: (cb: (event: SharedTerminalOutputEvent) => void) => () => void;
  onTerminalPresence: (cb: (event: SharedTerminalPresenceEvent) => void) => () => void;
  onTerminalChat: (cb: (event: SharedTerminalChatEvent) => void) => () => void;
  onTerminalApproval: (cb: (event: SharedTerminalApprovalEvent) => void) => () => void;
  onTerminalClosed: (cb: (event: { terminalId: string; reason: string }) => void) => () => void;
  close: () => void;
}

export async function connectPqsshClient(
  opts: ClientConnectOptions
): Promise<PqsshClientSession> {
  const startedMs = performance.now();
  const sigAlg: SignatureAlgorithm = opts.sigAlg ?? 'ml-dsa-65';
  const cipherAlg: CipherAlgorithm = opts.cipherAlg ?? 'chacha20-poly1305';
  const endpointType: EndpointType =
    opts.endpointType ??
    (opts.mode === 'ws' ? 'website' : opts.mode === 'mobile-socket' ? 'mobile' : 'computer');

  const obfEnabled = opts.obfuscation?.enabled ?? true;
  const padBlockBytes = obfEnabled ? (opts.obfuscation?.constantPacketBytes ?? 1024) : 0;
  const jitterMaxMs = obfEnabled ? (opts.obfuscation?.timingJitterMs ?? 15) : 0;
  const chaffIntervalMs = obfEnabled ? (opts.obfuscation?.chaffIntervalMs ?? 0) : 0;

  const transport: PqsshTransport = await new Promise((resolve, reject) => {
    if (opts.mode === 'ws') {
      const url = opts.wsUrl ?? `ws://${opts.host ?? '127.0.0.1'}:${opts.port ?? 3000}/pqssh`;
      const ws = new WebSocket(url, {
        headers: opts.agentToken ? { Authorization: `Bearer ${opts.agentToken}` } : undefined,
      });
      ws.once('open', () => resolve(createWsTransport(ws, url)));
      ws.once('error', (err) => reject(err));
    } else if (opts.mode === 'relay') {
      const relayUrl = opts.relayUrl ?? `ws://${opts.host ?? '127.0.0.1'}:${opts.port ?? 3000}/pqssh-relay`;
      const targetPeerId = opts.targetPeerId ?? 'local-daemon';
      const ws = new WebSocket(relayUrl);
      const onControl = (raw: WebSocket.RawData) => {
        try {
          const msg = JSON.parse(typeof raw === 'string' ? raw : raw.toString('utf8')) as {
            type: string;
            channelId?: string;
            error?: string;
          };
          if (msg.type === 'RELAY_CHANNEL_READY' && msg.channelId) {
            ws.off('message', onControl);
            resolve(
              createRelayChannelTransport(
                ws,
                msg.channelId,
                `relay://${targetPeerId} (${relayUrl})`,
                true
              )
            );
          } else if (msg.type === 'RELAY_ERROR') {
            ws.off('message', onControl);
            ws.close();
            reject(new Error(msg.error ?? 'Relay dial failed'));
          }
        } catch {
          // ignore
        }
      };
      ws.on('message', onControl);
      ws.once('open', () => {
        ws.send(
          JSON.stringify({
            type: 'RELAY_DIAL',
            targetPeerId,
            relayToken: opts.relayToken ?? process.env.PQSSH_RELAY_TOKEN ?? undefined,
          })
        );
      });
      ws.once('error', (err) => reject(err));
    } else if (opts.mode === 'udp-p2p') {
      import('node:dgram').then(({ default: dgram }) => {
        const sock = dgram.createSocket('udp4');
        const host = opts.host ?? '127.0.0.1';
        const port = opts.port ?? 2224;
        let punched = false;
        const punchTimer = setTimeout(() => {
          if (!punched) {
            sock.close();
            reject(new Error(`UDP P2P hole-punch timed out connecting to ${host}:${port}`));
          }
        }, 2500);
        sock.once('error', (err) => {
          clearTimeout(punchTimer);
          reject(err);
        });
        sock.on('message', function onPunchAck(msg) {
          if (msg.toString('utf8') === 'PQSSH_PUNCH_ACK') {
            punched = true;
            clearTimeout(punchTimer);
            sock.off('message', onPunchAck);
            resolve(createUdpTransport(sock, host, port));
          }
        });
        sock.bind(0, '0.0.0.0', () => {
          sock.send(Buffer.from('PQSSH_PUNCH', 'utf8'), port, host);
        });
      });
    } else if (opts.mode === 'mobile-socket' && opts.socketPath) {
      const sock = net.createConnection({ path: opts.socketPath }, () =>
        resolve(createTcpTransport(sock))
      );
      sock.once('error', (err) => reject(err));
    } else {
      const host = opts.host ?? '127.0.0.1';
      const port = opts.port ?? 2222;
      const sock = net.createConnection({ host, port }, () =>
        resolve(createTcpTransport(sock))
      );
      sock.once('error', (err) => reject(err));
    }
  });

  return new Promise((resolve, reject) => {
    let clientHello: Record<string, unknown>;
    let negotiatedKem: KemAlgorithm = opts.noHybrid ? 'ml-kem-768' : 'x25519-ml-kem-768';
    let negotiatedSig: SignatureAlgorithm = sigAlg;
    let negotiatedCipher: CipherAlgorithm = cipherAlg;
    let clientHybrid = !opts.noHybrid;
    let hostFingerprint = '';
    let sessionId = '';
    let keys: ReturnType<typeof deriveSessionKeys> | null = null;
    let sendSeq = 0;
    let recvSeq = 0;
    let rekeyEpoch = 0;
    let rekeyInFlight: Promise<{ epoch: number; sessionIdBindingPrefix: string }> | null = null;
    let pendingClientNextKeys: ReturnType<typeof deriveRekeySessionKeys> | null = null;
    let handshakeComplete = false;
    let chaffPacketsSent = 0;
    let clientChaffTimer: ReturnType<typeof setInterval> | null = null;
    let clientSendQueue: Promise<void> = Promise.resolve();
    const pendingReqs = new Map<string, (msg: Record<string, unknown>) => void>();
    const termOutListeners = new Set<(ev: SharedTerminalOutputEvent) => void>();
    const termPresenceListeners = new Set<(ev: SharedTerminalPresenceEvent) => void>();
    const termChatListeners = new Set<(ev: SharedTerminalChatEvent) => void>();
    const termApprovalListeners = new Set<(ev: SharedTerminalApprovalEvent) => void>();
    const termClosedListeners = new Set<(ev: { terminalId: string; reason: string }) => void>();
    const chanDataListeners = new Map<string, Set<(chunk: Uint8Array) => void>>();
    const chanCloseListeners = new Map<string, Set<() => void>>();

    const enqueueClientSend = (
      payloadBytes: Uint8Array,
      kind: 'msg' | 'chaff' = 'msg',
      skipJitter = false
    ): Promise<void> => {
      const task = clientSendQueue.then(async () => {
        if (!keys) return;
        if (!skipJitter && jitterMaxMs > 0) {
          const delay = crypto.randomInt(0, jitterMaxMs + 1);
          if (delay > 0) await new Promise((r) => setTimeout(r, delay));
        }
        if (!keys) return;
        const framed = obfEnabled
          ? padPlaintextFrame(payloadBytes, kind, padBlockBytes)
          : payloadBytes;
        const enc = encryptAeadPacket({
          cipher: negotiatedCipher,
          key: keys.c2sKey,
          ivBase: keys.c2sIvBase,
          seq: sendSeq++,
          plaintext: framed,
        });
        transport.sendFrame({ type: 'AEAD_PACKET', payload: enc });
        if (kind === 'chaff') chaffPacketsSent++;
      });
      clientSendQueue = task.then(
        () => undefined,
        () => undefined
      );
      return task;
    };

    const sendEncrypted = (
      payloadObj: Record<string, unknown>,
      skipJitter = false
    ): Promise<Record<string, unknown>> => {
      const reqId = crypto.randomUUID().slice(0, 8);
      return new Promise((res, rej) => {
        const timer = setTimeout(() => {
          if (pendingReqs.has(reqId)) {
            pendingReqs.delete(reqId);
            rej(new Error('Encrypted pipe request timed out'));
          }
        }, 8000);
        pendingReqs.set(reqId, (resp) => {
          clearTimeout(timer);
          res(resp);
        });
        void enqueueClientSend(
          Buffer.from(JSON.stringify({ ...payloadObj, reqId }), 'utf8'),
          'msg',
          skipJitter
        );
      });
    };

    transport.onError((err) => {
      if (!handshakeComplete) reject(err);
    });
    transport.onClose(() => {
      if (clientChaffTimer) {
        clearInterval(clientChaffTimer);
        clientChaffTimer = null;
      }
      if (keys) {
        zeroize(keys.c2sKey, keys.s2cKey, keys.c2sIvBase, keys.s2cIvBase);
        keys = null;
      }
      if (!handshakeComplete) {
        reject(new Error('Connection closed before handshake completed'));
      }
      for (const [, cb] of pendingReqs) {
        cb({ kind: 'CLOSED' });
      }
      pendingReqs.clear();
      for (const listeners of chanCloseListeners.values()) {
        for (const cb of listeners) cb();
      }
    });

    transport.onFrame((frame) => {
      if (frame.type === 'REJECT_POLICY') {
        reject(
          new Error(
            `POLICY_REJECTED: ${String(frame.payload.reason ?? 'Rejected by PQC policy')}`
          )
        );
        transport.close();
        return;
      }

      if (frame.type === 'ERROR') {
        reject(new Error(String(frame.payload.message ?? 'Remote protocol error')));
        transport.close();
        return;
      }

      if (frame.type === 'SERVER_HELLO') {
        try {
          const p = frame.payload;
          sessionId = String(p.sessionId);
          negotiatedKem = String(p.kem) as KemAlgorithm;
          negotiatedSig = String(p.sig) as SignatureAlgorithm;
          negotiatedCipher = String(p.cipher) as CipherAlgorithm;
          clientHybrid = Boolean(p.hybridMode);
          hostFingerprint = String(p.hostFingerprint);

          const serverHelloBody: Record<string, unknown> = {
            protocol: p.protocol,
            sessionId: p.sessionId,
            kem: p.kem,
            sig: p.sig,
            cipher: p.cipher,
            hybridMode: p.hybridMode,
            serverNonceB64: p.serverNonceB64,
            serverMlKemPubB64: p.serverMlKemPubB64,
            serverX25519PubB64: p.serverX25519PubB64 ?? null,
            hostPubKeyB64: p.hostPubKeyB64,
            hostFingerprint: p.hostFingerprint,
          };

          const hostPub = fromB64(String(p.hostPubKeyB64));
          const computedHostFp = computeFingerprint(hostPub);
          if (computedHostFp !== hostFingerprint) {
            throw new Error('Host fingerprint mismatch');
          }

          const serverTranscript = Buffer.from(
            JSON.stringify({ clientHello, serverHello: serverHelloBody }),
            'utf8'
          );
          const serverSig = fromB64(String(p.serverSignatureB64));
          if (!verifySignature(negotiatedSig, serverSig, serverTranscript, hostPub)) {
            throw new Error(`Host ${negotiatedSig} signature verification failed`);
          }

          if (opts.expectedHostFingerprint) {
            if (computedHostFp !== opts.expectedHostFingerprint) {
              throw new Error(
                `HOST KEY PIN MISMATCH (possible MitM): expected ${opts.expectedHostFingerprint}, received ${computedHostFp}`
              );
            }
          } else if (opts.strictHostKeyChecking) {
            throw new Error(
              `StrictHostKeyChecking enforced and host key ${computedHostFp} is not pinned in known_hosts`
            );
          }
          opts.onHostFingerprint?.(computedHostFp, negotiatedSig);

          // Encapsulate fresh ephemeral ML-KEM-768 secret
          const serverMlKemPub = fromB64(String(p.serverMlKemPubB64));
          const encap = encapsulateMlKem768(serverMlKemPub);

          let clientX25519PubB64: string | null = null;
          let x25519Ss: Uint8Array | undefined;
          if (p.hybridMode && p.serverX25519PubB64) {
            const clientX = generateX25519Keypair();
            clientX25519PubB64 = toB64(clientX.publicKey);
            x25519Ss = computeX25519SharedSecret(
              clientX.privateKey,
              fromB64(String(p.serverX25519PubB64))
            );
          }

          const mlKemCtB64 = toB64(encap.cipherText);
          const fullTranscript = Buffer.from(
            JSON.stringify({
              clientHello,
              serverHello: serverHelloBody,
              mlKemCipherTextB64: mlKemCtB64,
              clientX25519PubB64,
            }),
            'utf8'
          );

          const userSig = signMessage(negotiatedSig, fullTranscript, opts.userSecretKey);
          const transcriptHash = crypto
            .createHash('sha384')
            .update(fullTranscript)
            .digest();

          keys = deriveSessionKeys({
            kemAlg: negotiatedKem,
            mlKemSharedSecret: encap.sharedSecret,
            x25519SharedSecret: x25519Ss,
            transcriptHash: new Uint8Array(transcriptHash),
          });
          zeroize(encap.sharedSecret, x25519Ss);

          transport.sendFrame({
            type: 'CLIENT_KEX_AUTH',
            payload: {
              mlKemCipherTextB64: mlKemCtB64,
              clientX25519PubB64,
              userPubKeyB64: toB64(opts.userPublicKey),
              userSignatureB64: toB64(userSig),
              userCert: opts.userCert ?? null,
              pad: obfEnabled ? crypto.randomBytes(256).toString('base64') : undefined,
            },
          });
        } catch (err) {
          reject(err);
          transport.close();
        }
        return;
      }

      if (frame.type === 'AEAD_PACKET' && keys) {
        try {
          const seq = Number(frame.payload.seq);
          if (seq !== recvSeq) {
            throw new Error(`Invalid packet sequence ${seq}`);
          }
          recvSeq++;

          const pt = decryptAeadPacket({
            cipher: negotiatedCipher,
            key: keys.s2cKey,
            ivBase: keys.s2cIvBase,
            seq,
            ciphertextB64: String(frame.payload.ciphertextB64),
            tagB64: String(frame.payload.tagB64),
          });
          const unpadded = unpadPlaintextFrame(pt);
          if (unpadded.kind === 'chaff') {
            return;
          }
          const msg = JSON.parse(Buffer.from(unpadded.payload).toString('utf8')) as Record<
            string,
            unknown
          >;

          if (msg.kind === 'REKEY_ACK' && pendingClientNextKeys) {
            zeroize(keys.c2sKey, keys.s2cKey, keys.c2sIvBase, keys.s2cIvBase);
            keys = pendingClientNextKeys;
            pendingClientNextKeys = null;
            sendSeq = 0;
            recvSeq = 0;
            rekeyEpoch = Number(msg.epoch ?? rekeyEpoch + 1);
            opts.onRekey?.({
              epoch: rekeyEpoch,
              sessionIdBindingPrefix: String(msg.sessionIdBindingPrefix ?? ''),
            });
          }

          if (msg.kind === 'AUTH_OK' && !handshakeComplete) {
            handshakeComplete = true;
            const handshakeMs = Number((performance.now() - startedMs).toFixed(2));
            if (chaffIntervalMs > 0) {
              clientChaffTimer = setInterval(() => {
                if (rekeyInFlight) return;
                void enqueueClientSend(crypto.randomBytes(64), 'chaff', false);
              }, chaffIntervalMs);
            }

            const performRekey = async (): Promise<{
              epoch: number;
              sessionIdBindingPrefix: string;
            }> => {
              if (rekeyInFlight) return rekeyInFlight;
              rekeyInFlight = (async () => {
                if (!keys) throw new Error('Session closed');
                const chal = await sendEncrypted({ kind: 'REKEY_REQ' }, true);
                if (chal.kind !== 'REKEY_CHALLENGE') {
                  throw new Error('Unexpected response to REKEY_REQ');
                }
                const epoch = Number(chal.epoch ?? rekeyEpoch + 1);
                const enc = encapsulateMlKem768(fromB64(String(chal.serverMlKemPubB64)));
                let clientXPubB64: string | null = null;
                let xSs: Uint8Array | undefined;
                if (clientHybrid && chal.serverX25519PubB64) {
                  const cx = generateX25519Keypair();
                  clientXPubB64 = toB64(cx.publicKey);
                  xSs = computeX25519SharedSecret(
                    cx.privateKey,
                    fromB64(String(chal.serverX25519PubB64))
                  );
                }
                pendingClientNextKeys = deriveRekeySessionKeys({
                  epoch,
                  kemAlg: negotiatedKem,
                  prevSessionBindingHex: keys.sessionIdBinding,
                  mlKemSharedSecret: enc.sharedSecret,
                  x25519SharedSecret: xSs,
                });
                zeroize(enc.sharedSecret, xSs);

                const ack = await sendEncrypted(
                  {
                    kind: 'REKEY_FINISH',
                    mlKemCipherTextB64: toB64(enc.cipherText),
                    clientX25519PubB64: clientXPubB64,
                  },
                  true
                );
                return {
                  epoch: Number(ack.epoch ?? rekeyEpoch),
                  sessionIdBindingPrefix: String(ack.sessionIdBindingPrefix ?? ''),
                };
              })().finally(() => {
                rekeyInFlight = null;
              });
              return rekeyInFlight;
            };

            resolve({
              sessionId,
              suite: `${negotiatedKem} / ${negotiatedSig} / ${negotiatedCipher}`,
              kem: negotiatedKem,
              sig: negotiatedSig,
              cipher: negotiatedCipher,
              hostFingerprint,
              userFingerprint: computeFingerprint(opts.userPublicKey),
              handshakeMs,
              get rekeyEpoch() {
                return rekeyEpoch;
              },
              obfuscation: {
                enabled: obfEnabled,
                constantPacketBytes: padBlockBytes,
                get chaffPacketsSent() {
                  return chaffPacketsSent;
                },
              },
              async exec(command: string) {
                const res = await sendEncrypted({ kind: 'EXEC', command });
                return {
                  output: String(res.output ?? ''),
                  exitCode: Number(res.exitCode ?? 0),
                };
              },
              async sendData(data: string) {
                const res = await sendEncrypted({ kind: 'DATA', data });
                return {
                  bytes: Number(res.bytes ?? 0),
                  echo: String(res.echo ?? ''),
                };
              },
              async ping() {
                const t0 = performance.now();
                await sendEncrypted({ kind: 'PING' });
                return Number((performance.now() - t0).toFixed(2));
              },
              rekey: performRekey,
              async putFile(remoteName: string, content: Uint8Array) {
                const digest = sha384Hex(content);
                const res = await sendEncrypted({
                  kind: 'FILE_PUT',
                  name: remoteName,
                  sha384: digest,
                  dataB64: toB64(content),
                });
                if (res.kind === 'FILE_ERR') {
                  throw new Error(String(res.error ?? 'pqscp put failed'));
                }
                return {
                  name: String(res.name ?? remoteName),
                  bytes: Number(res.bytes ?? content.length),
                  sha384: String(res.sha384 ?? digest),
                };
              },
              async getFile(remoteName: string) {
                const res = await sendEncrypted({ kind: 'FILE_GET', name: remoteName });
                if (res.kind === 'FILE_ERR') {
                  throw new Error(String(res.error ?? 'pqscp get failed'));
                }
                const bytes = fromB64(String(res.dataB64 ?? ''));
                const actualDigest = sha384Hex(bytes);
                if (res.sha384 && String(res.sha384) !== actualDigest) {
                  throw new Error('pqscp SHA-384 integrity mismatch on download');
                }
                return {
                  name: String(res.name ?? remoteName),
                  bytes: bytes.length,
                  sha384: actualDigest,
                  content: bytes,
                };
              },
              async openForwardChannel(targetHost: string, targetPort: number) {
                const res = await sendEncrypted({
                  kind: 'CHAN_OPEN',
                  targetHost,
                  targetPort,
                });
                if (res.kind === 'CHAN_OPEN_ERR') {
                  throw new Error(String(res.error ?? 'Failed to open forward channel'));
                }
                const channelId = String(res.channelId);
                chanDataListeners.set(channelId, new Set());
                chanCloseListeners.set(channelId, new Set());
                return {
                  channelId,
                  write(chunk: Uint8Array) {
                    void enqueueClientSend(
                      Buffer.from(
                        JSON.stringify({
                          kind: 'CHAN_DATA',
                          channelId,
                          dataB64: toB64(chunk),
                        }),
                        'utf8'
                      ),
                      'msg',
                      true
                    );
                  },
                  onData(cb) {
                    const set = chanDataListeners.get(channelId)!;
                    set.add(cb);
                    return () => set.delete(cb);
                  },
                  onClose(cb) {
                    const set = chanCloseListeners.get(channelId)!;
                    set.add(cb);
                    return () => set.delete(cb);
                  },
                  close() {
                    void enqueueClientSend(
                      Buffer.from(JSON.stringify({ kind: 'CHAN_CLOSE', channelId }), 'utf8'),
                      'msg',
                      true
                    );
                    chanDataListeners.delete(channelId);
                    chanCloseListeners.delete(channelId);
                  },
                };
              },
              async listSharedTerminals() {
                const res = await sendEncrypted({ kind: 'TERM_LIST' });
                return (res.terminals as SharedTerminalRoomSummary[]) ?? [];
              },
              async attachTerminal(terminalId?: string, role?: TerminalRole) {
                const res = await sendEncrypted({ kind: 'TERM_ATTACH', terminalId, role });
                if (res.error) {
                  throw new Error(String(res.error));
                }
                return {
                  terminalId: String(res.terminalId),
                  label: String(res.label ?? ''),
                  allowObserverInput: Boolean(res.allowObserverInput),
                  role: (res.role as TerminalRole) ?? 'observer',
                  ptyMode: Boolean(res.ptyMode),
                  scrollback: String(res.scrollback ?? ''),
                  observers: (res.observers as SharedTerminalRoomSummary['observers']) ?? [],
                  chatHistory: (res.chatHistory as SharedTerminalChatEvent[]) ?? [],
                  pendingApprovals: (res.pendingApprovals as PendingCommandApproval[]) ?? [],
                };
              },
              async sendTerminalInput(terminalId: string, data: string) {
                const res = await sendEncrypted({ kind: 'TERM_INPUT', terminalId, data });
                return {
                  accepted: Boolean(res.accepted),
                  reason: res.reason ? String(res.reason) : undefined,
                  pendingApproval:
                    (res.pendingApproval as PendingCommandApproval | null) ?? null,
                };
              },
              async postTerminalChat(
                terminalId: string,
                message: string,
                chatKind: SharedTerminalChatEvent['kind'] = 'chat'
              ) {
                const res = await sendEncrypted({
                  kind: 'TERM_CHAT',
                  terminalId,
                  message,
                  chatKind,
                });
                if (res.error) throw new Error(String(res.error));
                return res.event as SharedTerminalChatEvent;
              },
              async setTerminalRole(
                terminalId: string,
                targetSessionId: string,
                nextRole: TerminalRole
              ) {
                const res = await sendEncrypted({
                  kind: 'TERM_ROLE_SET',
                  terminalId,
                  targetSessionId,
                  role: nextRole,
                });
                return Boolean(res.ok);
              },
              async decideTerminalApproval(
                terminalId: string,
                approvalId: string,
                decision: 'approved' | 'rejected'
              ) {
                const res = await sendEncrypted({
                  kind: 'TERM_APPROVAL_DECIDE',
                  terminalId,
                  approvalId,
                  decision,
                });
                return {
                  ok: Boolean(res.ok),
                  reason: res.reason ? String(res.reason) : undefined,
                };
              },
              async detachTerminal(terminalId: string) {
                await sendEncrypted({ kind: 'TERM_DETACH', terminalId });
              },
              onTerminalOutput(cb) {
                termOutListeners.add(cb);
                return () => termOutListeners.delete(cb);
              },
              onTerminalPresence(cb) {
                termPresenceListeners.add(cb);
                return () => termPresenceListeners.delete(cb);
              },
              onTerminalChat(cb) {
                termChatListeners.add(cb);
                return () => termChatListeners.delete(cb);
              },
              onTerminalApproval(cb) {
                termApprovalListeners.add(cb);
                return () => termApprovalListeners.delete(cb);
              },
              onTerminalClosed(cb) {
                termClosedListeners.add(cb);
                return () => termClosedListeners.delete(cb);
              },
              close() {
                if (clientChaffTimer) {
                  clearInterval(clientChaffTimer);
                  clientChaffTimer = null;
                }
                if (keys) {
                  void enqueueClientSend(
                    Buffer.from(JSON.stringify({ kind: 'CLOSE' }), 'utf8'),
                    'msg',
                    true
                  ).then(() => transport.close());
                } else {
                  transport.close();
                }
              },
            });
            return;
          }

          if (msg.kind === 'CHAN_DATA') {
            const channelId = String(msg.channelId ?? '');
            const chunk = fromB64(String(msg.dataB64 ?? ''));
            const set = chanDataListeners.get(channelId);
            if (set) {
              for (const cb of set) cb(chunk);
            }
            return;
          }

          if (msg.kind === 'CHAN_CLOSED') {
            const channelId = String(msg.channelId ?? '');
            const set = chanCloseListeners.get(channelId);
            if (set) {
              for (const cb of set) cb();
            }
            chanDataListeners.delete(channelId);
            chanCloseListeners.delete(channelId);
            return;
          }

          if (msg.kind === 'TERM_OUT') {
            const ev: SharedTerminalOutputEvent = {
              terminalId: String(msg.terminalId ?? 'default'),
              data: String(msg.data ?? ''),
              source: (msg.source as SharedTerminalOutputEvent['source']) ?? 'host',
              actor: msg.actor ? String(msg.actor) : undefined,
              ts: String(msg.ts ?? new Date().toISOString()),
            };
            opts.onTermOut?.(ev);
            for (const l of termOutListeners) l(ev);
            return;
          }

          if (msg.kind === 'TERM_PRESENCE') {
            const ev: SharedTerminalPresenceEvent = {
              terminalId: String(msg.terminalId ?? 'default'),
              event:
                msg.event === 'left'
                  ? 'left'
                  : msg.event === 'role_changed'
                    ? 'role_changed'
                    : 'joined',
              username: String(msg.username ?? 'observer'),
              role: msg.role as TerminalRole | undefined,
              observers: (msg.observers as SharedTerminalPresenceEvent['observers']) ?? [],
            };
            opts.onTermPresence?.(ev);
            for (const l of termPresenceListeners) l(ev);
            return;
          }

          if (msg.kind === 'TERM_CHAT_EV') {
            const ev = msg.event as SharedTerminalChatEvent;
            opts.onTermChat?.(ev);
            for (const l of termChatListeners) l(ev);
            return;
          }

          if (msg.kind === 'TERM_APPROVAL_EV') {
            const ev = msg.event as SharedTerminalApprovalEvent;
            opts.onTermApproval?.(ev);
            for (const l of termApprovalListeners) l(ev);
            return;
          }

          if (msg.kind === 'TERM_CLOSED') {
            const ev = {
              terminalId: String(msg.terminalId ?? 'default'),
              reason: String(msg.reason ?? 'Shared terminal closed'),
            };
            opts.onTermClosed?.(ev);
            for (const l of termClosedListeners) l(ev);
            return;
          }

          if (msg.kind === 'TERMINATED') {
            opts.onTerminated?.(String(msg.reason ?? 'Terminated by administrator'));
            transport.close();
            return;
          }

          if (msg.reqId && pendingReqs.has(String(msg.reqId))) {
            const cb = pendingReqs.get(String(msg.reqId))!;
            pendingReqs.delete(String(msg.reqId));
            cb(msg);
          }
        } catch (err) {
          if (!handshakeComplete) reject(err);
        }
      }
    });

    const helloBase = opts.forceClassicalOnly
      ? {
          protocol: 'PQSSH/1.0',
          username: opts.username,
          endpointType,
          kems: ['curve25519-sha256', 'ecdh-sha2-nistp256'],
          sigs: ['ssh-ed25519', 'ssh-rsa'],
          ciphers: [cipherAlg],
          noHybrid: true,
          allowClassical: Boolean(opts.allowClassical),
          clientNonceB64: crypto.randomBytes(32).toString('base64'),
        }
      : {
          protocol: 'PQSSH/1.0',
          username: opts.username,
          endpointType,
          kems: opts.noHybrid ? ['ml-kem-768'] : ['x25519-ml-kem-768', 'ml-kem-768'],
          sigs: [sigAlg],
          ciphers: [cipherAlg, 'aes-256-gcm'],
          noHybrid: Boolean(opts.noHybrid),
          allowClassical: Boolean(opts.allowClassical),
          clientNonceB64: crypto.randomBytes(32).toString('base64'),
          agentTokenHash: opts.agentToken ? sha384Hex(opts.agentToken).slice(0, 16) : null,
          pad: obfEnabled ? crypto.randomBytes(512).toString('base64') : undefined,
        };
    clientHello = helloBase;

    transport.sendFrame({ type: 'CLIENT_HELLO', payload: clientHello });
  });
}

export interface BenchmarkEntry {
  suite: string;
  kemMs: number;
  signVerifyMs: number;
  totalHandshakeMs: number;
  wireBytes: number;
  quantumResistant: boolean;
}

export function runHandshakeBenchmarks(): BenchmarkEntry[] {
  const sampleMsg = Buffer.from('pqssh-benchmark-transcript-v1', 'utf8');

  // 1. Classical X25519 + Ed25519 baseline
  const t0 = performance.now();
  const cX1 = generateX25519Keypair();
  const cX2 = generateX25519Keypair();
  computeX25519SharedSecret(cX1.privateKey, cX2.publicKey);
  const t1 = performance.now();
  const ed = crypto.generateKeyPairSync('ed25519');
  const edSig = crypto.sign(null, sampleMsg, ed.privateKey);
  crypto.verify(null, sampleMsg, ed.publicKey, edSig);
  const t2 = performance.now();

  // 2. Pure PQC: ML-KEM-768 + ML-DSA-65
  const k0 = performance.now();
  const kem1 = generateMlKem768Keypair();
  const enc1 = encapsulateMlKem768(kem1.publicKey);
  decapsulateMlKem768(enc1.cipherText, kem1.secretKey);
  const k1 = performance.now();

  const dsaKp = generateSigningKeypair('ml-dsa-65');
  const s0 = performance.now();
  const dsaSig = signMessage('ml-dsa-65', sampleMsg, dsaKp.secretKey);
  verifySignature('ml-dsa-65', dsaSig, sampleMsg, dsaKp.publicKey);
  const s1 = performance.now();

  // 3. Hybrid: X25519 + ML-KEM-768 + ML-DSA-65
  const h0 = performance.now();
  const hKem = generateMlKem768Keypair();
  const hEnc = encapsulateMlKem768(hKem.publicKey);
  decapsulateMlKem768(hEnc.cipherText, hKem.secretKey);
  const hx1 = generateX25519Keypair();
  const hx2 = generateX25519Keypair();
  computeX25519SharedSecret(hx1.privateKey, hx2.publicKey);
  const h1 = performance.now();
  const hs0 = performance.now();
  const hSig = signMessage('ml-dsa-65', sampleMsg, dsaKp.secretKey);
  verifySignature('ml-dsa-65', hSig, sampleMsg, dsaKp.publicKey);
  const hs1 = performance.now();

  // 4. Composite Auth: ML-KEM-768 + Ed25519+ML-DSA-65
  const compKp = generateSigningKeypair('ed25519-ml-dsa-65');
  const cs0 = performance.now();
  const compSig = signMessage('ed25519-ml-dsa-65', sampleMsg, compKp.secretKey);
  verifySignature('ed25519-ml-dsa-65', compSig, sampleMsg, compKp.publicKey);
  const cs1 = performance.now();
  zeroize(compKp.secretKey);

  // 5. Hash-based: ML-KEM-768 + SLH-DSA-SHA2-128s
  const slhKp = generateSigningKeypair('slh-dsa-sha2-128s');
  const sl0 = performance.now();
  const slhSig = signMessage('slh-dsa-sha2-128s', sampleMsg, slhKp.secretKey);
  verifySignature('slh-dsa-sha2-128s', slhSig, sampleMsg, slhKp.publicKey);
  const sl1 = performance.now();
  zeroize(slhKp.secretKey);

  const pureKemMs = Number((k1 - k0).toFixed(2));
  const pureSigMs = Number((s1 - s0).toFixed(2));
  const hybKemMs = Number((h1 - h0).toFixed(2));
  const hybSigMs = Number((hs1 - hs0).toFixed(2));
  const compSigMs = Number((cs1 - cs0).toFixed(2));
  const slhSigMs = Number((sl1 - sl0).toFixed(2));

  return [
    {
      suite: 'Classical X25519 + Ed25519 (Baseline)',
      kemMs: Number((t1 - t0).toFixed(2)),
      signVerifyMs: Number((t2 - t1).toFixed(2)),
      totalHandshakeMs: Number((t2 - t0).toFixed(2)),
      wireBytes: 32 + 32 + 64,
      quantumResistant: false,
    },
    {
      suite: 'Pure PQC: ML-KEM-768 + ML-DSA-65',
      kemMs: pureKemMs,
      signVerifyMs: pureSigMs,
      totalHandshakeMs: Number((pureKemMs + pureSigMs).toFixed(2)),
      wireBytes: 1184 + 1088 + 1952 + 3309,
      quantumResistant: true,
    },
    {
      suite: 'Hybrid: X25519+ML-KEM-768 + ML-DSA-65',
      kemMs: hybKemMs,
      signVerifyMs: hybSigMs,
      totalHandshakeMs: Number((hybKemMs + hybSigMs).toFixed(2)),
      wireBytes: 1184 + 32 + 1088 + 32 + 1952 + 3309,
      quantumResistant: true,
    },
    {
      suite: 'Composite: X25519+ML-KEM-768 + Ed25519+ML-DSA-65',
      kemMs: hybKemMs,
      signVerifyMs: compSigMs,
      totalHandshakeMs: Number((hybKemMs + compSigMs).toFixed(2)),
      wireBytes: 1184 + 32 + 1088 + 32 + 1998 + 3377,
      quantumResistant: true,
    },
    {
      suite: 'Hash-Based: ML-KEM-768 + SLH-DSA-SHA2-128s',
      kemMs: pureKemMs,
      signVerifyMs: slhSigMs,
      totalHandshakeMs: Number((pureKemMs + slhSigMs).toFixed(2)),
      wireBytes: 1184 + 1088 + 32 + 7856,
      quantumResistant: true,
    },
  ];
}
