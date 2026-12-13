import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import net from 'node:net';
import os from 'node:os';
import { WebSocketServer, WebSocket } from 'ws';
import { issuePqcCertificate } from './certs.ts';
import {
  computeFingerprint,
  decryptPrivateKeyAtRest,
  encryptPrivateKeyAtRest,
  fromB64,
  generateSigningKeypair,
  runCryptoSelfTests,
  sha384Hex,
  signMessage,
  toB64,
  zeroize,
  type SelfTestReport,
} from './crypto.ts';
import {
  createRelayChannelTransport,
  createUdpTransport,
  PqsshRelayCoordinator,
  PqsshStunServer,
} from './nat.ts';
import { loadConfig, resolveConfigPath, saveConfig } from './policy.ts';
import {
  attachServerProtocol,
  createTcpTransport,
  createWsTransport,
  type ActiveSessionHandle,
  type HostIdentityProvider,
  type ProtocolMetricsSink,
} from './protocol.ts';
import { LocalShellManager } from './local-shell.ts';
import { PqsshStore } from './store.ts';
import { SharedTerminalHub } from './terminal-hub.ts';
import type { PqsshCertificate, PqsshConfig, SignatureAlgorithm } from './types.ts';

export class PqsshDaemon implements HostIdentityProvider, ProtocolMetricsSink {
  public config: PqsshConfig;
  public readonly configPath: string;
  public readonly store: PqsshStore;
  public readonly activeSessions = new Map<string, ActiveSessionHandle>();

  private tcpServer: net.Server | null = null;
  private udpSocket: dgram.Socket | null = null;
  private sshWsServer: WebSocketServer | null = null;
  private relayWsServer: WebSocketServer | null = null;
  private monitorWsServer: WebSocketServer | null = null;
  private relayClientSockets = new Set<WebSocket>();
  public readonly stunServer = new PqsshStunServer();
  public readonly relayCoordinator: PqsshRelayCoordinator;
  public readonly terminalHub = new SharedTerminalHub();
  public readonly localShells = new LocalShellManager(this.terminalHub);
  public udpPort = 0;
  public lastSelfTest: SelfTestReport | null = null;
  public readonly metrics = {
    handshakesTotal: 0,
    handshakeDurationMsSum: 0,
    rejectedDowngradesTotal: 0,
    rekeysTotal: 0,
    authFailuresTotal: 0,
  };
  private hostKeysCache = new Map<
    SignatureAlgorithm,
    { keyId: string; publicKey: Uint8Array; secretKey: Uint8Array; fingerprint: string }
  >();
  private runtimePassphrase: string;

  constructor(configPath = resolveConfigPath()) {
    this.configPath = configPath;
    this.config = loadConfig(configPath);
    this.store = new PqsshStore(
      this.config.audit.sqlite_path,
      this.config.daemon.key_dir
    );
    this.relayCoordinator = new PqsshRelayCoordinator(this.store, () =>
      this.config.nat.require_relay_auth ? process.env.PQSSH_RELAY_TOKEN : undefined
    );
    this.runtimePassphrase =
      process.env.PQSSH_HOST_KEY_PASSPHRASE ||
      crypto.randomBytes(32).toString('base64url');
  }

  public recordHandshake(durationMs: number): void {
    this.metrics.handshakesTotal++;
    this.metrics.handshakeDurationMsSum += durationMs;
  }

  public recordRejectedDowngrade(): void {
    this.metrics.rejectedDowngradesTotal++;
  }

  public recordRekey(): void {
    this.metrics.rekeysTotal++;
  }

  public recordAuthFailure(): void {
    this.metrics.authFailuresTotal++;
  }

  public async initHostKeys(): Promise<void> {
    // Power-on Known-Answer Self-Tests (fail closed if any primitive fails)
    this.lastSelfTest = runCryptoSelfTests();
    if (!this.lastSelfTest.passed) {
      const failed = this.lastSelfTest.checks.filter((c) => !c.passed).map((c) => c.name);
      throw new Error(`Power-on PQC self-test failed closed: ${failed.join(', ')}`);
    }

    const algs: SignatureAlgorithm[] = ['ml-dsa-65', 'ed25519-ml-dsa-65', 'slh-dsa-sha2-128s'];
    for (const alg of algs) {
      const existing = this.store.getActiveHostKey(alg);
      if (existing && process.env.PQSSH_HOST_KEY_PASSPHRASE) {
        try {
          const sk = await decryptPrivateKeyAtRest(
            existing.envelope,
            process.env.PQSSH_HOST_KEY_PASSPHRASE
          );
          this.hostKeysCache.set(alg, {
            keyId: existing.record.id,
            publicKey: fromB64(existing.envelope.publicKeyB64),
            secretKey: sk,
            fingerprint: existing.record.fingerprint,
          });
          continue;
        } catch {
          this.store.markKeyStatus(existing.record.id, 'rotated');
        }
      } else if (existing && !process.env.PQSSH_HOST_KEY_PASSPHRASE) {
        this.store.markKeyStatus(existing.record.id, 'rotated');
      }

      const kp = generateSigningKeypair(alg);
      const envelope = await encryptPrivateKeyAtRest({
        algorithm: alg,
        publicKey: kp.publicKey,
        secretKey: kp.secretKey,
        passphrase: this.runtimePassphrase,
      });
      const keyId = `host_${alg.replace(/[^a-z0-9]/g, '')}_${crypto.randomBytes(4).toString('hex')}`;
      const record = this.store.saveManagedKey({
        id: keyId,
        label: `daemon-host-${alg}`,
        owner: 'daemon',
        purpose: 'host',
        envelope,
      });
      this.hostKeysCache.set(alg, {
        keyId: record.id,
        publicKey: kp.publicKey,
        secretKey: kp.secretKey,
        fingerprint: record.fingerprint,
      });
      this.store.appendAudit({
        eventType: 'key_generated',
        severity: 'info',
        username: 'daemon',
        peer: 'localhost',
        details: {
          key_id: record.id,
          algorithm: alg,
          purpose: 'host',
          fingerprint: record.fingerprint,
        },
        logStdout: this.config.audit.log_to_stdout_json,
      });
    }
  }

  public getHostKey(alg: SignatureAlgorithm) {
    const entry = this.hostKeysCache.get(alg);
    if (!entry) {
      throw new Error(`Host key not initialized for ${alg}`);
    }
    return entry;
  }

  public issueShortLivedCert(params: {
    principals: string[];
    subjectPublicKey: Uint8Array;
    subjectAlgorithm: SignatureAlgorithm;
    ttlHours?: number;
    issuedBy: string;
  }): PqsshCertificate {
    const caKey = this.getHostKey('ml-dsa-65');
    const cert = issuePqcCertificate({
      principals: params.principals,
      subjectPublicKey: params.subjectPublicKey,
      subjectAlgorithm: params.subjectAlgorithm,
      caPublicKey: caKey.publicKey,
      caSecretKey: caKey.secretKey,
      ttlHours: params.ttlHours ?? 8,
    });
    this.store.savePqcCertificate(cert, params.issuedBy);
    this.store.appendAudit({
      eventType: 'cert_issued',
      severity: 'info',
      username: params.issuedBy,
      peer: 'ca',
      details: {
        serial: cert.serial,
        principals: cert.principals,
        subject_fingerprint: cert.subjectFingerprint,
        valid_before: cert.validBefore,
      },
      logStdout: this.config.audit.log_to_stdout_json,
    });
    return cert;
  }

  public revokeShortLivedCert(serial: string, actor: string): boolean {
    const ok = this.store.revokePqcCertificate(serial);
    if (ok) {
      this.store.appendAudit({
        eventType: 'cert_revoked',
        severity: 'warning',
        username: actor,
        peer: 'ca',
        details: { serial },
        logStdout: this.config.audit.log_to_stdout_json,
      });
    }
    return ok;
  }

  public exportSignedTerminalRecording(terminalId: string) {
    const exported = this.terminalHub.exportAsciicast(terminalId);
    if (!exported) return null;
    const hostKey = this.getHostKey('ml-dsa-65');
    const digestSha384 = sha384Hex(exported.asciicastJsonl);
    const sig = signMessage('ml-dsa-65', Buffer.from(digestSha384, 'utf8'), hostKey.secretKey);
    return {
      ...exported,
      digestSha384,
      sigAlgorithm: 'ml-dsa-65' as const,
      signerFingerprint: hostKey.fingerprint,
      signerPubKeyB64: toB64(hostKey.publicKey),
      signatureB64: toB64(sig),
    };
  }

  public async generateManagedKey(params: {
    label: string;
    owner: string;
    algorithm: 'ml-kem-768' | SignatureAlgorithm;
    purpose: 'host' | 'user' | 'kem';
    passphrase: string;
  }) {
    let publicKey: Uint8Array;
    let secretKey: Uint8Array;

    if (params.algorithm === 'ml-kem-768') {
      const { generateMlKem768Keypair } = await import('./crypto.ts');
      const kp = generateMlKem768Keypair();
      publicKey = kp.publicKey;
      secretKey = kp.secretKey;
    } else {
      const kp = generateSigningKeypair(params.algorithm);
      publicKey = kp.publicKey;
      secretKey = kp.secretKey;
    }

    const envelope = await encryptPrivateKeyAtRest({
      algorithm: params.algorithm,
      publicKey,
      secretKey,
      passphrase: params.passphrase,
    });
    const keyId = `${params.purpose}_${crypto.randomBytes(5).toString('hex')}`;
    const record = this.store.saveManagedKey({
      id: keyId,
      label: params.label,
      owner: params.owner,
      purpose: params.purpose,
      envelope,
    });

    if (params.purpose === 'host' && params.algorithm !== 'ml-kem-768') {
      this.hostKeysCache.set(params.algorithm, {
        keyId: record.id,
        publicKey,
        secretKey,
        fingerprint: record.fingerprint,
      });
    } else {
      zeroize(secretKey);
    }

    this.store.appendAudit({
      eventType: 'key_generated',
      severity: 'info',
      username: params.owner,
      peer: 'localhost',
      details: {
        key_id: record.id,
        label: params.label,
        algorithm: params.algorithm,
        purpose: params.purpose,
        fingerprint: record.fingerprint,
      },
      logStdout: this.config.audit.log_to_stdout_json,
    });

    return { record, publicKeyB64: toB64(publicKey), fingerprint: computeFingerprint(publicKey) };
  }

  public async rotateManagedKey(id: string, actor: string, passphrase: string) {
    const existing = this.store.getManagedKey(id);
    if (!existing) throw new Error('Key not found');
    this.store.markKeyStatus(id, 'rotated');
    const created = await this.generateManagedKey({
      label: existing.label,
      owner: existing.owner,
      algorithm: existing.algorithm,
      purpose: existing.purpose,
      passphrase,
    });
    this.store.appendAudit({
      eventType: 'key_rotated',
      severity: 'info',
      username: actor,
      peer: 'dashboard',
      details: {
        old_key_id: id,
        new_key_id: created.record.id,
        algorithm: existing.algorithm,
        new_fingerprint: created.fingerprint,
      },
      logStdout: this.config.audit.log_to_stdout_json,
    });
    return created.record;
  }

  public revokeManagedKey(id: string, actor: string) {
    const existing = this.store.getManagedKey(id);
    if (!existing) throw new Error('Key not found');
    this.store.markKeyStatus(id, 'revoked');
    this.store.appendAudit({
      eventType: 'key_revoked',
      severity: 'warning',
      username: actor,
      peer: 'dashboard',
      details: {
        key_id: id,
        algorithm: existing.algorithm,
        fingerprint: existing.fingerprint,
      },
      logStdout: this.config.audit.log_to_stdout_json,
    });
    return this.store.getManagedKey(id)!;
  }

  public updatePolicyConfig(nextConfig: PqsshConfig, actor: string): PqsshConfig {
    const saved = saveConfig(nextConfig, this.configPath);
    this.config = saved;
    this.store.appendAudit({
      eventType: 'config_change',
      severity: saved.crypto.allow_classical_fallback ? 'warning' : 'info',
      username: actor,
      peer: 'dashboard',
      details: {
        primary_kem: saved.crypto.primary_kem,
        allow_hybrid: saved.crypto.allow_hybrid,
        require_pqc: saved.crypto.require_pqc,
        allow_classical_fallback: saved.crypto.allow_classical_fallback,
        primary_signature: saved.crypto.primary_signature,
      },
      logStdout: saved.audit.log_to_stdout_json,
    });
    return saved;
  }

  public terminateSession(sessionId: string, actor: string): boolean {
    const handle = this.activeSessions.get(sessionId);
    this.store.appendAudit({
      eventType: 'session_kill',
      severity: 'warning',
      username: actor,
      peer: 'dashboard',
      sessionId,
      details: { terminated_by: actor, live_socket: Boolean(handle) },
      logStdout: this.config.audit.log_to_stdout_json,
    });

    if (handle) {
      handle.terminate(`Terminated by administrator (${actor})`, actor);
      return true;
    }
    const existing = this.store.getSession(sessionId);
    if (existing && existing.state === 'active') {
      this.store.updateSessionState(sessionId, 'terminated', `Terminated by ${actor}`);
      return true;
    }
    return false;
  }

  public startTcpListener(port = this.config.daemon.ssh_port, host = this.config.daemon.listen_host): Promise<number> {
    return new Promise((resolve, reject) => {
      const server = net.createServer((socket) => {
        attachServerProtocol({
          transport: createTcpTransport(socket),
          transportMode: 'tcp',
          config: this.config,
          store: this.store,
          hostKeys: this,
          activeSessions: this.activeSessions,
          terminalHub: this.terminalHub,
          metricsSink: this,
        });
      });
      server.on('error', (err) => {
        // If default port is busy, let caller handle or bind ephemeral if requested
        reject(err);
      });
      server.listen(port, host, () => {
        this.tcpServer = server;
        const addr = server.address();
        const boundPort = typeof addr === 'object' && addr ? addr.port : port;
        resolve(boundPort);
      });
    });
  }

  public startStunListener(port = this.config.nat.stun_port, host = '0.0.0.0'): Promise<number> {
    return this.stunServer.start(port, host);
  }

  public startUdpP2pListener(port = 0, host = '0.0.0.0'): Promise<number> {
    return new Promise((resolve, reject) => {
      const sock = dgram.createSocket('udp4');
      const attachedPeers = new Set<string>();
      sock.on('error', (err) => {
        if (!this.udpSocket) reject(err);
      });
      sock.on('message', (msg, rinfo) => {
        const key = `${rinfo.address}:${rinfo.port}`;
        if (msg.toString('utf8') === 'PQSSH_PUNCH') {
          sock.send(Buffer.from('PQSSH_PUNCH_ACK', 'utf8'), rinfo.port, rinfo.address);
          if (!attachedPeers.has(key)) {
            attachedPeers.add(key);
            const transport = createUdpTransport(sock, rinfo.address, rinfo.port, false);
            transport.onClose(() => {
              attachedPeers.delete(key);
            });
            attachServerProtocol({
              transport,
              transportMode: 'udp-p2p',
              config: this.config,
              store: this.store,
              hostKeys: this,
              activeSessions: this.activeSessions,
              terminalHub: this.terminalHub,
              metricsSink: this,
            });
          }
        }
      });
      sock.bind(port, host, () => {
        this.udpSocket = sock;
        const addr = sock.address();
        this.udpPort = addr.port;
        resolve(this.udpPort);
      });
    });
  }

  /**
   * Registers this daemon outbound with a TURN-inspired blind relay (/pqssh-relay)
   * so remote clients can establish end-to-end PQC-SSH without any inbound port forwarding.
   */
  public registerWithRelay(
    relayUrl: string,
    peerId: string,
    relayToken?: string
  ): Promise<void> {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(relayUrl);
      this.relayClientSockets.add(ws);
      const sigAlg = this.config.crypto.primary_signature;
      const hostKey = this.getHostKey(sigAlg);
      let settled = false;

      ws.on('open', () => {
        const timestamp = Date.now();
        const msgToSign = Buffer.from(`pqssh-relay-register:${peerId}:${timestamp}`, 'utf8');
        const sig = signMessage(sigAlg, msgToSign, hostKey.secretKey);
        ws.send(
          JSON.stringify({
            type: 'RELAY_REGISTER',
            peerId,
            sigAlg,
            hostFingerprint: hostKey.fingerprint,
            hostPubKeyB64: toB64(hostKey.publicKey),
            timestamp,
            signatureB64: toB64(sig),
            relayToken: relayToken ?? process.env.PQSSH_RELAY_TOKEN ?? undefined,
          })
        );
      });

      ws.on('message', (raw) => {
        try {
          const msg = JSON.parse(typeof raw === 'string' ? raw : raw.toString('utf8')) as {
            type: string;
            channelId?: string;
            initiatorAddr?: string;
            error?: string;
          };
          if (msg.type === 'RELAY_REGISTERED' && !settled) {
            settled = true;
            resolve();
          } else if (msg.type === 'RELAY_ERROR' && !settled) {
            settled = true;
            reject(new Error(msg.error ?? 'Relay registration failed'));
          } else if (msg.type === 'RELAY_INCOMING' && msg.channelId) {
            const transport = createRelayChannelTransport(
              ws,
              msg.channelId,
              `${msg.initiatorAddr ?? 'nat-peer'} (relay:${peerId})`
            );
            attachServerProtocol({
              transport,
              transportMode: 'relay',
              config: this.config,
              store: this.store,
              hostKeys: this,
              activeSessions: this.activeSessions,
              terminalHub: this.terminalHub,
              metricsSink: this,
            });
          }
        } catch {
          // ignore
        }
      });

      ws.on('error', (err) => {
        if (!settled) {
          settled = true;
          reject(err);
        }
      });
      ws.on('close', () => {
        this.relayClientSockets.delete(ws);
      });
    });
  }

  public attachWebSocketServers(httpServer: import('node:http').Server): void {
    this.sshWsServer = new WebSocketServer({ noServer: true });
    this.relayWsServer = new WebSocketServer({ noServer: true });
    this.monitorWsServer = new WebSocketServer({ noServer: true });

    this.sshWsServer.on('connection', (ws, req) => {
      const remote = req.socket.remoteAddress ?? 'ws-client';
      attachServerProtocol({
        transport: createWsTransport(ws, `${remote} (wss)`),
        transportMode: 'ws',
        config: this.config,
        store: this.store,
        hostKeys: this,
        activeSessions: this.activeSessions,
        terminalHub: this.terminalHub,
        metricsSink: this,
      });
    });

    this.relayWsServer.on('connection', (ws, req) => {
      const remote = String(req.headers['x-forwarded-for'] ?? req.socket.remoteAddress ?? 'relay-peer');
      this.relayCoordinator.handleConnection(ws, remote);
    });

    this.store.onSessionsChanged((sessions) => {
      this.broadcastMonitor({ type: 'sessions:update', sessions });
    });

    this.store.onAudit((entry) => {
      this.broadcastMonitor({ type: 'audit:new', entry });
    });

    this.terminalHub.onRoomsChanged((terminals) => {
      this.broadcastMonitor({ type: 'terminal:rooms', terminals });
    });

    this.terminalHub.onOutput((event) => {
      this.broadcastMonitor({ type: 'terminal:out', event });
    });

    this.terminalHub.onChat((event) => {
      this.broadcastMonitor({ type: 'terminal:chat', event });
    });

    this.terminalHub.onApproval((event) => {
      this.broadcastMonitor({ type: 'terminal:approval', event });
    });

    this.monitorWsServer.on('connection', (ws, req) => {
      const authedUser = (req as { _pqsshUser?: { username: string; role: string } })._pqsshUser;
      ws.send(
        JSON.stringify({
          type: 'init',
          sessions: this.store.listSessions(100),
          audit: this.store.queryAuditLogs({ limit: 50 }),
          terminals: this.terminalHub.listRooms(),
        })
      );

      ws.on('message', (raw) => {
        try {
          const msg = JSON.parse(typeof raw === 'string' ? raw : raw.toString('utf8')) as {
            type?: string;
            terminalId?: string;
            data?: string;
            cols?: number;
            rows?: number;
          };
          if (!authedUser) return;
          if (msg.type === 'terminal:input' && typeof msg.terminalId === 'string' && typeof msg.data === 'string') {
            const res = this.terminalHub.submitObserverInput(msg.terminalId, msg.data, {
              sessionId: `dash_${authedUser.username}`,
              username: authedUser.username,
              peerAddr: 'dashboard',
            });
            if (!res.accepted) {
              ws.send(
                JSON.stringify({
                  type: 'terminal:input_rejected',
                  terminalId: msg.terminalId,
                  reason: res.reason,
                  pendingApproval: res.pendingApproval ?? null,
                })
              );
            }
          } else if (
            msg.type === 'terminal:resize' &&
            typeof msg.terminalId === 'string' &&
            typeof msg.cols === 'number' &&
            typeof msg.rows === 'number'
          ) {
            this.terminalHub.resizeRoom(msg.terminalId, msg.cols, msg.rows);
          }
        } catch {
          // ignore malformed client messages
        }
      });
    });

    httpServer.on('upgrade', (request, socket, head) => {
      const urlPath = (request.url ?? '').split('?')[0];
      if (urlPath === this.config.gateway.ws_path || urlPath === '/pqssh') {
        this.sshWsServer!.handleUpgrade(request, socket, head, (ws) => {
          this.sshWsServer!.emit('connection', ws, request);
        });
      } else if (urlPath === this.config.nat.relay_path || urlPath === '/pqssh-relay') {
        this.relayWsServer!.handleUpgrade(request, socket, head, (ws) => {
          this.relayWsServer!.emit('connection', ws, request);
        });
      } else if (urlPath === '/ws/monitor') {
        const cookieHeader = request.headers.cookie ?? '';
        const tokenFromCookie = cookieHeader
          .split(';')
          .map((c) => c.trim())
          .find((c) => c.startsWith('pqssh_session='))
          ?.split('=')[1];
        const queryToken = new URL(
          request.url ?? '/ws/monitor',
          'http://localhost'
        ).searchParams.get('token');
        let decodedCookieToken = '';
        if (tokenFromCookie) {
          try {
            decodedCookieToken = decodeURIComponent(tokenFromCookie);
          } catch {
            decodedCookieToken = tokenFromCookie;
          }
        }
        const token = queryToken || decodedCookieToken || '';
        const authed = this.store.validateDashboardSession(token);
        if (!authed) {
          socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
          socket.destroy();
          return;
        }
        (request as { _pqsshUser?: { username: string; role: string } })._pqsshUser = authed;
        this.monitorWsServer!.handleUpgrade(request, socket, head, (ws) => {
          this.monitorWsServer!.emit('connection', ws, request);
        });
      }
      // Do NOT destroy other upgrade paths (e.g. Vite HMR if enabled)
    });
  }

  public async shutdown(): Promise<void> {
    this.localShells.closeAll();
    for (const [id, handle] of this.activeSessions) {
      handle.terminate('Daemon graceful shutdown', 'daemon');
      this.activeSessions.delete(id);
    }
    for (const ws of this.relayClientSockets) {
      try {
        ws.close();
      } catch {
        // ignore
      }
    }
    this.relayClientSockets.clear();
    await this.stunServer.stop();
    if (this.udpSocket) {
      await new Promise<void>((resolve) => {
        try {
          this.udpSocket!.close(() => resolve());
        } catch {
          resolve();
        }
      });
      this.udpSocket = null;
    }
    await new Promise<void>((resolve) => {
      if (this.tcpServer) {
        this.tcpServer.close(() => resolve());
      } else {
        resolve();
      }
    });
    for (const wss of [this.sshWsServer, this.relayWsServer, this.monitorWsServer]) {
      if (!wss) continue;
      for (const client of wss.clients) {
        try {
          client.terminate();
        } catch {
          // ignore
        }
      }
      wss.close();
    }
  }

  public broadcastMonitor(payload: unknown): void {
    if (!this.monitorWsServer) return;
    const raw = JSON.stringify(payload);
    for (const client of this.monitorWsServer.clients) {
      if (client.readyState === WebSocket.OPEN) {
        client.send(raw);
      }
    }
  }

  public enableSafeSharedConsole(roomId = 'daemon-console'): void {
    this.terminalHub.createRoom({
      id: roomId,
      label: `${os.hostname()} shared daemon console`,
      owner: 'daemon',
      allowObserverInput: true,
      onInput: (data, actor) => {
        const lines = data.split(/\r?\n/);
        for (const rawLine of lines) {
          const trimmed = rawLine.trim();
          if (!trimmed) continue;
          const [cmd, ...args] = trimmed.split(/\s+/);
          let out = '';
          switch (cmd) {
            case 'help':
              out = 'Commands: whoami, hostname, uname, date, uptime, sessions, ping, echo <text>, pqssh-info';
              break;
            case 'whoami':
              out = actor.username;
              break;
            case 'hostname':
              out = os.hostname();
              break;
            case 'uname':
              try {
                out = execFileSync('uname', ['-srm'], { encoding: 'utf8' }).trim();
              } catch {
                out = `${os.type()} ${os.release()} ${os.arch()}`;
              }
              break;
            case 'date':
              out = new Date().toISOString();
              break;
            case 'uptime':
              out = `up ${Math.floor(os.uptime())}s`;
              break;
            case 'sessions': {
              const active = this.store.listSessions(20).filter((s) => s.state === 'active');
              out = active.length
                ? active.map((s) => `${s.id} ${s.username}@${s.peer_addr} [${s.transport_mode}]`).join('\n')
                : 'No active PQC sessions';
              break;
            }
            case 'ping':
              out = 'PONG (PQC shared terminal verified)';
              break;
            case 'echo':
              out = args.join(' ');
              break;
            case 'pqssh-info':
              out = JSON.stringify({
                hostFingerprint: this.getHostKey(this.config.crypto.primary_signature).fingerprint,
                primaryKem: this.config.crypto.primary_kem,
                primarySig: this.config.crypto.primary_signature,
                relayPeers: this.relayCoordinator.listPeers().length,
              });
              break;
            default:
              out = `pqssh-console: executed '${cmd}' (${args.length} args) from observer ${actor.username}`;
          }
          this.terminalHub.emitOutput(
            roomId,
            `\n[${actor.username}@observer]$ ${trimmed}\n${out}\n`,
            'observer',
            actor.username
          );
        }
      },
    });
    this.terminalHub.emitOutput(
      roomId,
      `[host] Shared PQC terminal '${roomId}' ready (${this.getHostKey(this.config.crypto.primary_signature).fingerprint})\n`,
      'system'
    );
  }
}
