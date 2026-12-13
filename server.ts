import 'dotenv/config';
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { promisify } from 'node:util';
import compression from 'compression';
import express, { type NextFunction, type Request, type Response } from 'express';
import { verifyPqcCertificate } from './src/core/certs.ts';
import {
  buildTotpUri,
  fromB64,
  generateSigningKeypair,
  generateTotpSecret,
  hashPasswordArgon2id,
  runCryptoSelfTests,
  sha384Hex,
  signMessage,
  toB64,
  verifyPasswordArgon2id,
  verifyTotpCode,
} from './src/core/crypto.ts';
import { PqsshDaemon } from './src/core/daemon.ts';
import { probeStunEndpoint } from './src/core/nat.ts';
import {
  connectPqsshClient,
  runHandshakeBenchmarks,
  type PqsshClientSession,
} from './src/core/protocol.ts';
import type {
  EndpointType,
  PqsshCertificate,
  PqsshConfig,
  SignatureAlgorithm,
} from './src/core/types.ts';

const PORT = Number(process.env.PORT || process.env.PQSSH_DASHBOARD_PORT || 3000) || 3000;
const COOKIE_NAME = 'pqssh_session';
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_FAILURES_PER_KEY = 5;
const MAX_LOGIN_FAILURES_PER_IP = 20;

interface AuthenticatedRequest extends Request {
  user?: { username: string; role: string };
  sessionToken?: string;
}

function csvEscape(val: unknown): string {
  let s = String(val ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  return `"${s.replace(/"/g, '""')}"`;
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function validateMutatingOrigin(req: Request): boolean {
  if (req.headers['x-requested-with'] === 'pqssh-ui') return true;
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    const originHost = new URL(origin).host;
    const expectedHost = String(req.headers['x-forwarded-host'] || req.headers.host || '');
    return originHost === expectedHost;
  } catch {
    return false;
  }
}

function setSessionCookie(req: Request, res: Response, token: string): void {
  const isCrossSite = req.headers['sec-fetch-site'] === 'cross-site';
  const isHttps =
    req.secure || req.headers['x-forwarded-proto'] === 'https';

  const parts = [
    `${COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${12 * 3600}`,
  ];
  if (isHttps) {
    parts.push('Secure');
    parts.push('SameSite=None');
    parts.push('Partitioned');
  } else if (isCrossSite) {
    parts.push('SameSite=None');
  } else {
    parts.push('SameSite=Strict');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(req: Request, res: Response): void {
  const isCrossSite = req.headers['sec-fetch-site'] === 'cross-site';
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const parts = [`${COOKIE_NAME}=`, 'Path=/', 'HttpOnly', 'Max-Age=0'];
  if (isHttps) {
    parts.push('Secure');
    parts.push('SameSite=None; Partitioned');
  } else {
    parts.push(isCrossSite ? 'SameSite=None' : 'SameSite=Strict');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

const execFileAsync = promisify(execFile);

async function startServer() {
  const app = express();
  app.set('trust proxy', true);
  app.use(compression({ threshold: 1024 }));
  app.use(express.json({ limit: '1mb' }));
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self' ws: wss:;"
    );
    next();
  });

  const daemon = new PqsshDaemon();
  await daemon.initHostKeys();
  daemon.enableSafeSharedConsole('daemon-console');

  const liveClientPipes = new Map<string, PqsshClientSession>();

  try {
    const boundPort = await daemon.startTcpListener(
      daemon.config.daemon.ssh_port,
      daemon.config.daemon.listen_host
    );
    console.log(
      JSON.stringify({
        service: 'pqssh',
        event: 'tcp_listener_started',
        host: daemon.config.daemon.listen_host,
        port: boundPort,
      })
    );
  } catch (err) {
    console.warn(
      JSON.stringify({
        service: 'pqssh',
        event: 'tcp_listener_fallback',
        reason: err instanceof Error ? err.message : String(err),
      })
    );
  }

  try {
    const stunPort = await daemon.startStunListener(daemon.config.nat.stun_port, '0.0.0.0');
    const udpPort = await daemon.startUdpP2pListener(0, '0.0.0.0');
    console.log(
      JSON.stringify({
        service: 'pqssh',
        event: 'nat_listeners_started',
        stunPort,
        udpP2pPort: udpPort,
      })
    );
  } catch (err) {
    console.warn(
      JSON.stringify({
        service: 'pqssh',
        event: 'nat_listeners_fallback',
        reason: err instanceof Error ? err.message : String(err),
      })
    );
  }

  // ---- Auth Middleware ----
  const requireAuth = (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    const authHeader = req.headers.authorization;
    let token = '';
    let viaCookie = false;

    if (authHeader && authHeader.startsWith('Bearer ')) {
      token = authHeader.slice(7).trim();
    } else {
      const cookies = parseCookies(req.headers.cookie);
      if (cookies[COOKIE_NAME]) {
        token = cookies[COOKIE_NAME];
        viaCookie = true;
      }
    }

    if (!token) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    if (
      viaCookie &&
      ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) &&
      !validateMutatingOrigin(req)
    ) {
      res.status(403).json({ error: 'Cross-site request validation failed' });
      return;
    }

    const session = daemon.store.validateDashboardSession(token);
    if (!session) {
      res.status(401).json({ error: 'Session expired or invalid' });
      return;
    }

    req.user = session;
    req.sessionToken = token;
    next();
  };

  // ---- Health & Auth Routes ----
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'pqssh',
      sshPort: daemon.config.daemon.ssh_port,
      wsPath: daemon.config.gateway.ws_path,
      activeSessions: daemon.activeSessions.size,
    });
  });

  const LINUX_BUNDLE_PATHS = [
    'bin',
    'src/core',
    'agent',
    'config',
    'deploy',
    'docs',
    'gateway',
    'scripts',
    'package.json',
    'tsconfig.json',
    'requirement.sh',
    'install.sh',
    'uninstall.sh',
    'README.md',
    'SECURITY.md',
    'THREAT-MODEL.md',
    'ARCHITECTURE.md',
    'LICENSE',
  ];

  const signDownloadBytes = (buf: Buffer) => {
    const hostKey = daemon.getHostKey('ml-dsa-65');
    const sha384 = sha384Hex(buf);
    const sig = signMessage('ml-dsa-65', Buffer.from(sha384, 'utf8'), hostKey.secretKey);
    return {
      sha384,
      sizeBytes: buf.length,
      sigAlgorithm: 'ml-dsa-65' as const,
      signerFingerprint: hostKey.fingerprint,
      signerPubKeyB64: toB64(hostKey.publicKey),
      signatureB64: toB64(sig),
    };
  };

  let cachedBundle:
    | {
        tarBuf: Buffer;
        tarSig: ReturnType<typeof signDownloadBytes>;
        expiresAt: number;
      }
    | null = null;
  let inflightBundle: Promise<{
    tarBuf: Buffer;
    tarSig: ReturnType<typeof signDownloadBytes>;
  }> | null = null;

  const getInstallerScriptContent = async (req: Request): Promise<string> => {
    const scriptPath = path.resolve('scripts/install-linux.sh');
    const rawHost = String(req.headers['x-forwarded-host'] || req.headers.host || '')
      .split(',')[0]
      .trim();
    const safeHost = /^[a-zA-Z0-9.:-]+$/.test(rawHost) ? rawHost : '';
    const proto =
      req.secure || req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
    const baseUrl = safeHost ? `${proto}://${safeHost}` : '';
    const raw = await fs.promises.readFile(scriptPath, 'utf8');
    return raw.replace('__PQSSH_BASE_URL__', baseUrl);
  };

  const getLinuxBundle = async (): Promise<{
    tarBuf: Buffer;
    tarSig: ReturnType<typeof signDownloadBytes>;
  }> => {
    const now = Date.now();
    if (cachedBundle && cachedBundle.expiresAt > now) {
      return { tarBuf: cachedBundle.tarBuf, tarSig: cachedBundle.tarSig };
    }
    if (!inflightBundle) {
      inflightBundle = (async () => {
        const candidateFiles = LINUX_BUNDLE_PATHS.filter((rel) =>
          fs.existsSync(path.resolve(rel))
        );
        const { stdout } = await execFileAsync('tar', ['-czf', '-', ...candidateFiles], {
          cwd: process.cwd(),
          encoding: 'buffer',
          maxBuffer: 25 * 1024 * 1024,
        });
        const tarBuf = Buffer.isBuffer(stdout) ? stdout : Buffer.from(stdout);
        const tarSig = signDownloadBytes(tarBuf);
        cachedBundle = { tarBuf, tarSig, expiresAt: Date.now() + 60_000 };
        return { tarBuf, tarSig };
      })().finally(() => {
        inflightBundle = null;
      });
    }
    return inflightBundle;
  };

  // ---- Prometheus Metrics (L-4) ----
  app.get('/metrics', (_req, res) => {
    const auditRes = daemon.store.verifyAuditChain();
    const lines = [
      '# HELP pqssh_handshakes_total Total completed post-quantum handshakes',
      '# TYPE pqssh_handshakes_total counter',
      `pqssh_handshakes_total ${daemon.metrics.handshakesTotal}`,
      '# HELP pqssh_handshake_duration_ms_sum Cumulative PQC handshake latency in ms',
      '# TYPE pqssh_handshake_duration_ms_sum counter',
      `pqssh_handshake_duration_ms_sum ${daemon.metrics.handshakeDurationMsSum.toFixed(2)}`,
      '# HELP pqssh_rejected_downgrades_total Rejected classical-only or policy-violating peers',
      '# TYPE pqssh_rejected_downgrades_total counter',
      `pqssh_rejected_downgrades_total ${daemon.metrics.rejectedDowngradesTotal}`,
      '# HELP pqssh_rekeys_total In-session ML-KEM-768 ratchets completed',
      '# TYPE pqssh_rekeys_total counter',
      `pqssh_rekeys_total ${daemon.metrics.rekeysTotal}`,
      '# HELP pqssh_auth_failures_total Failed client signature or certificate checks',
      '# TYPE pqssh_auth_failures_total counter',
      `pqssh_auth_failures_total ${daemon.metrics.authFailuresTotal}`,
      '# HELP pqssh_active_sessions Currently open PQC encrypted sessions',
      '# TYPE pqssh_active_sessions gauge',
      `pqssh_active_sessions ${daemon.activeSessions.size}`,
      '# HELP pqssh_audit_rows_total Rows in SHA-384 hash-chained audit ledger',
      '# TYPE pqssh_audit_rows_total gauge',
      `pqssh_audit_rows_total ${auditRes.totalRows}`,
      '# HELP pqssh_selftest_passed Power-on PQC KAT suite status (1=pass,0=fail)',
      '# TYPE pqssh_selftest_passed gauge',
      `pqssh_selftest_passed ${daemon.lastSelfTest?.passed ? 1 : 0}`,
      '# HELP pqssh_process_uptime_seconds Daemon process uptime in seconds',
      '# TYPE pqssh_process_uptime_seconds gauge',
      `pqssh_process_uptime_seconds ${Math.floor(process.uptime())}`,
    ];
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(lines.join('\n') + '\n');
  });

  // ---- Linux Installer & Signed Distribution Downloads ----
  app.get('/downloads/manifest.json', async (req, res) => {
    try {
      const hostKey = daemon.getHostKey('ml-dsa-65');
      const [installText, bundle, agentBuf] = await Promise.all([
        getInstallerScriptContent(req),
        getLinuxBundle(),
        fs.promises.readFile(path.resolve('agent/pqssh_mobile_agent.py')),
      ]);
      const installBuf = Buffer.from(installText, 'utf8');
      res.json({
        generatedAt: new Date().toISOString(),
        sigAlgorithm: 'ml-dsa-65',
        signerFingerprint: hostKey.fingerprint,
        signerPubKeyB64: toB64(hostKey.publicKey),
        artifacts: {
          'pqssh-install.sh': signDownloadBytes(installBuf),
          'pqssh-linux.tar.gz': bundle.tarSig,
          'pqssh-mobile-agent.py': signDownloadBytes(agentBuf),
        },
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to sign release manifest',
      });
    }
  });

  app.get('/downloads/:artifact.sig', async (req, res) => {
    try {
      const artifact = String(req.params.artifact);
      if (artifact === 'pqssh-install.sh' && fs.existsSync(path.resolve('scripts/install-linux.sh'))) {
        const buf = Buffer.from(await getInstallerScriptContent(req), 'utf8');
        res.json({ artifact, ...signDownloadBytes(buf) });
        return;
      }
      if (artifact === 'pqssh-linux.tar.gz') {
        const bundle = await getLinuxBundle();
        res.json({ artifact, ...bundle.tarSig });
        return;
      }
      if (
        artifact === 'pqssh-mobile-agent.py' &&
        fs.existsSync(path.resolve('agent/pqssh_mobile_agent.py'))
      ) {
        const buf = await fs.promises.readFile(path.resolve('agent/pqssh_mobile_agent.py'));
        res.json({ artifact, ...signDownloadBytes(buf) });
        return;
      }
      res.status(404).json({ error: 'Unknown downloadable artifact' });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to sign artifact',
      });
    }
  });

  app.get('/downloads/pqssh-install.sh', async (req, res) => {
    const scriptPath = path.resolve('scripts/install-linux.sh');
    if (!fs.existsSync(scriptPath)) {
      res.status(404).send('Installer script not found');
      return;
    }
    const scriptContent = await getInstallerScriptContent(req);
    res.setHeader('Content-Type', 'text/x-shellscript; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="pqssh-install.sh"');
    res.send(scriptContent);
  });

  app.get('/downloads/pqssh-linux.tar.gz', async (_req, res) => {
    try {
      const { tarBuf } = await getLinuxBundle();
      res.setHeader('Content-Type', 'application/gzip');
      res.setHeader('Content-Disposition', 'attachment; filename="pqssh-linux.tar.gz"');
      res.send(tarBuf);
    } catch {
      res.status(500).json({ error: 'Failed to package Linux distribution archive' });
    }
  });

  app.get('/downloads/pqssh-mobile-agent.py', (_req, res) => {
    const agentPath = path.resolve('agent/pqssh_mobile_agent.py');
    if (!fs.existsSync(agentPath)) {
      res.status(404).send('Mobile agent script not found');
      return;
    }
    res.setHeader('Content-Type', 'text/x-python; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="pqssh-mobile-agent.py"');
    res.sendFile(agentPath);
  });

  app.get('/api/auth/status', (req, res) => {
    const envAdminPass = process.env.PQSSH_ADMIN_PASSWORD?.trim();
    const initialized = daemon.store.hasAnyAdmin() || Boolean(envAdminPass);

    const authHeader = req.headers.authorization;
    const cookies = parseCookies(req.headers.cookie);
    const token = authHeader?.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : cookies[COOKIE_NAME] || '';
    const session = token ? daemon.store.validateDashboardSession(token) : null;
    const dbUser = session ? daemon.store.getUserByUsername(session.username) : null;

    res.json({
      initialized,
      authenticated: Boolean(session),
      user: session
        ? {
            username: session.username,
            role: session.role,
            totpEnabled: Boolean(dbUser?.totp_enabled),
          }
        : null,
    });
  });

  app.post('/api/auth/setup', async (req, res) => {
    if (daemon.store.hasAnyAdmin() || process.env.PQSSH_ADMIN_PASSWORD?.trim()) {
      res.status(409).json({ error: 'Admin account is already initialized' });
      return;
    }

    const username = String(req.body?.username ?? '').trim();
    const password = String(req.body?.password ?? '');
    if (!/^[a-zA-Z0-9_-]{3,32}$/.test(username)) {
      res.status(400).json({ error: 'Username must be 3-32 alphanumeric characters' });
      return;
    }
    if (password.length < 10) {
      res.status(400).json({ error: 'Password must be at least 10 characters' });
      return;
    }

    const hash = await hashPasswordArgon2id(password);
    daemon.store.createAdminUser(username, hash);
    const token = daemon.store.createDashboardSession(username, 'admin');
    setSessionCookie(req, res, token);

    daemon.store.appendAudit({
      eventType: 'dashboard_login',
      severity: 'info',
      username,
      peer: req.ip ?? 'localhost',
      details: { action: 'initial_admin_setup', auth_kdf: 'argon2id' },
      logStdout: daemon.config.audit.log_to_stdout_json,
    });

    res.json({
      token,
      user: { username, role: 'admin', totpEnabled: false },
    });
  });

  const loginRateBuckets = new Map<string, { failures: number; resetAt: number }>();

  const checkRateBucket = (key: string, max: number): number | null => {
    const now = Date.now();
    if (loginRateBuckets.size > 4096) loginRateBuckets.clear();
    const rec = loginRateBuckets.get(key);
    if (!rec || rec.resetAt <= now) return null;
    if (rec.failures >= max) {
      return Math.max(1, Math.ceil((rec.resetAt - now) / 1000));
    }
    return null;
  };

  const recordLoginFailure = (key: string) => {
    const now = Date.now();
    const rec = loginRateBuckets.get(key);
    if (!rec || rec.resetAt <= now) {
      loginRateBuckets.set(key, { failures: 1, resetAt: now + LOGIN_WINDOW_MS });
    } else {
      rec.failures++;
    }
  };

  app.post('/api/auth/login', async (req, res) => {
    const username = String(req.body?.username ?? '').trim();
    const password = String(req.body?.password ?? '');
    const totpCode = String(req.body?.totpCode ?? '').trim();
    const clientIp = req.ip ?? 'localhost';
    const userBucketKey = `${clientIp}::${username.toLowerCase()}`;
    const ipBucketKey = `ip::${clientIp}`;

    const retrySecs =
      checkRateBucket(userBucketKey, MAX_LOGIN_FAILURES_PER_KEY) ??
      checkRateBucket(ipBucketKey, MAX_LOGIN_FAILURES_PER_IP);
    if (retrySecs !== null) {
      daemon.store.appendAudit({
        eventType: 'dashboard_login_failed',
        severity: 'warning',
        username: username || 'unknown',
        peer: clientIp,
        details: { reason: 'rate_limited', retry_after_s: retrySecs },
        logStdout: daemon.config.audit.log_to_stdout_json,
      });
      res.setHeader('Retry-After', String(retrySecs));
      res.status(429).json({
        error: `Too many failed sign-in attempts. Try again in ${Math.ceil(retrySecs / 60)} minute(s).`,
      });
      return;
    }

    const envAdminPass = process.env.PQSSH_ADMIN_PASSWORD?.trim();
    const envAdminUser = process.env.PQSSH_ADMIN_USER?.trim() || 'admin';

    let valid = false;
    let role = 'admin';
    let totpEnabled = false;

    if (envAdminPass && username === envAdminUser) {
      const a = Buffer.from(password, 'utf8');
      const b = Buffer.from(envAdminPass, 'utf8');
      valid = a.length === b.length && crypto.timingSafeEqual(a, b);
      if (valid) {
        const dbUser = daemon.store.getUserByUsername(username);
        totpEnabled = Boolean(dbUser?.totp_enabled);
        if (totpEnabled) {
          if (!totpCode) {
            res.status(401).json({ error: 'TOTP code required', totpRequired: true });
            return;
          }
          if (!dbUser?.totp_secret || !verifyTotpCode(dbUser.totp_secret, totpCode)) {
            recordLoginFailure(userBucketKey);
            recordLoginFailure(ipBucketKey);
            daemon.store.appendAudit({
              eventType: 'dashboard_login_failed',
              severity: 'warning',
              username,
              peer: clientIp,
              details: { reason: 'invalid_totp' },
              logStdout: daemon.config.audit.log_to_stdout_json,
            });
            res.status(401).json({ error: 'Invalid 2FA verification code', totpRequired: true });
            return;
          }
        }
      }
    } else {
      const user = daemon.store.getUserByUsername(username);
      if (user) {
        valid = await verifyPasswordArgon2id(password, user.password_hash);
        role = user.role;
        totpEnabled = Boolean(user.totp_enabled);
        if (valid && totpEnabled) {
          if (!totpCode) {
            res.status(401).json({ error: 'TOTP code required', totpRequired: true });
            return;
          }
          if (!user.totp_secret || !verifyTotpCode(user.totp_secret, totpCode)) {
            recordLoginFailure(userBucketKey);
            recordLoginFailure(ipBucketKey);
            daemon.store.appendAudit({
              eventType: 'dashboard_login_failed',
              severity: 'warning',
              username,
              peer: clientIp,
              details: { reason: 'invalid_totp' },
              logStdout: daemon.config.audit.log_to_stdout_json,
            });
            res.status(401).json({ error: 'Invalid 2FA verification code', totpRequired: true });
            return;
          }
        }
      }
    }

    if (!valid) {
      recordLoginFailure(userBucketKey);
      recordLoginFailure(ipBucketKey);
      daemon.store.appendAudit({
        eventType: 'dashboard_login_failed',
        severity: 'warning',
        username: username || 'unknown',
        peer: clientIp,
        details: { reason: 'invalid_credentials' },
        logStdout: daemon.config.audit.log_to_stdout_json,
      });
      res.status(401).json({ error: 'Invalid username or password' });
      return;
    }

    loginRateBuckets.delete(userBucketKey);

    const token = daemon.store.createDashboardSession(username, role);
    setSessionCookie(req, res, token);

    daemon.store.appendAudit({
      eventType: 'dashboard_login',
      severity: 'info',
      username,
      peer: clientIp,
      details: { totp_verified: totpEnabled },
      logStdout: daemon.config.audit.log_to_stdout_json,
    });

    res.json({
      token,
      user: { username, role, totpEnabled },
    });
  });

  app.post('/api/auth/logout', requireAuth, (req: AuthenticatedRequest, res) => {
    if (req.sessionToken) {
      daemon.store.revokeDashboardSession(req.sessionToken);
    }
    clearSessionCookie(req, res);
    res.json({ ok: true });
  });

  app.post('/api/auth/totp/enroll', requireAuth, async (req: AuthenticatedRequest, res) => {
    const username = req.user!.username;
    let user = daemon.store.getUserByUsername(username);
    if (!user) {
      const envAdminPass = process.env.PQSSH_ADMIN_PASSWORD?.trim();
      const envAdminUser = process.env.PQSSH_ADMIN_USER?.trim() || 'admin';
      if (envAdminPass && username === envAdminUser) {
        const hash = await hashPasswordArgon2id(envAdminPass);
        daemon.store.createAdminUser(username, hash);
        user = daemon.store.getUserByUsername(username);
      }
    }
    if (!user) {
      res.status(400).json({ error: 'TOTP enrollment requires a persistent database user' });
      return;
    }
    const secret = generateTotpSecret();
    daemon.store.updateUserTotp(username, secret, false);
    res.json({
      secret,
      otpauthUri: buildTotpUri(username, secret),
    });
  });

  app.post('/api/auth/totp/confirm', requireAuth, (req: AuthenticatedRequest, res) => {
    const username = req.user!.username;
    const code = String(req.body?.code ?? '').trim();
    const user = daemon.store.getUserByUsername(username);
    if (!user?.totp_secret) {
      res.status(400).json({ error: 'No pending TOTP enrollment found' });
      return;
    }
    if (!verifyTotpCode(user.totp_secret, code)) {
      res.status(400).json({ error: 'Invalid TOTP verification code' });
      return;
    }
    daemon.store.updateUserTotp(username, user.totp_secret, true);
    daemon.store.appendAudit({
      eventType: 'config_change',
      severity: 'info',
      username,
      peer: req.ip ?? 'localhost',
      details: { action: 'totp_2fa_enabled' },
      logStdout: daemon.config.audit.log_to_stdout_json,
    });
    res.json({ totpEnabled: true });
  });

  app.post('/api/auth/totp/disable', requireAuth, (req: AuthenticatedRequest, res) => {
    const username = req.user!.username;
    daemon.store.updateUserTotp(username, null, false);
    daemon.store.appendAudit({
      eventType: 'config_change',
      severity: 'warning',
      username,
      peer: req.ip ?? 'localhost',
      details: { action: 'totp_2fa_disabled' },
      logStdout: daemon.config.audit.log_to_stdout_json,
    });
    res.json({ totpEnabled: false });
  });

  // ---- Sessions ----
  app.get('/api/sessions', requireAuth, (_req, res) => {
    const sessions = daemon.store.listSessions(150);
    res.json({
      sessions,
      activeCount: sessions.filter((s) => s.state === 'active').length,
      totalBytesIn: sessions.reduce((acc, s) => acc + s.bytes_in, 0),
      totalBytesOut: sessions.reduce((acc, s) => acc + s.bytes_out, 0),
    });
  });

  app.post('/api/sessions/:id/terminate', requireAuth, (req: AuthenticatedRequest, res) => {
    const id = String(req.params.id);
    const ok = daemon.terminateSession(id, req.user!.username);
    if (!ok) {
      res.status(404).json({ error: 'Active session not found' });
      return;
    }
    res.json({ terminated: true, sessionId: id });
  });

  // ---- Audit Logs & Hash-Chain Verification ----
  app.get('/api/audit', requireAuth, (req, res) => {
    const logs = daemon.store.queryAuditLogs({
      user: typeof req.query.user === 'string' ? req.query.user : undefined,
      peer: typeof req.query.peer === 'string' ? req.query.peer : undefined,
      eventType: typeof req.query.eventType === 'string' ? req.query.eventType : undefined,
      fromDate: typeof req.query.fromDate === 'string' ? req.query.fromDate : undefined,
      toDate: typeof req.query.toDate === 'string' ? req.query.toDate : undefined,
      search: typeof req.query.search === 'string' ? req.query.search : undefined,
      limit: req.query.limit ? Number(req.query.limit) : 250,
    });
    res.json({ logs });
  });

  app.get('/api/audit/verify', requireAuth, (_req, res) => {
    res.json(daemon.store.verifyAuditChain());
  });

  app.get('/api/audit/export', requireAuth, (req, res) => {
    const format = req.query.format === 'csv' ? 'csv' : 'json';
    const logs = daemon.store.queryAuditLogs({
      user: typeof req.query.user === 'string' ? req.query.user : undefined,
      peer: typeof req.query.peer === 'string' ? req.query.peer : undefined,
      eventType: typeof req.query.eventType === 'string' ? req.query.eventType : undefined,
      search: typeof req.query.search === 'string' ? req.query.search : undefined,
      limit: 2000,
    });

    if (format === 'csv') {
      const header = 'seq,timestamp,event_type,severity,username,peer,session_id,details_json,prev_hash,row_hash\n';
      const rows = logs
        .map((r) =>
          [
            r.seq,
            csvEscape(r.timestamp),
            csvEscape(r.event_type),
            csvEscape(r.severity),
            csvEscape(r.username),
            csvEscape(r.peer),
            csvEscape(r.session_id ?? ''),
            csvEscape(r.details_json),
            csvEscape(r.prev_hash),
            csvEscape(r.row_hash),
          ].join(',')
        )
        .join('\n');
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="pqssh-audit.csv"');
      res.send(header + rows);
      return;
    }

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="pqssh-audit.json"');
    res.send(JSON.stringify(logs, null, 2));
  });

  // ---- Keys Management ----
  app.get('/api/keys', requireAuth, (_req, res) => {
    res.json({ keys: daemon.store.listManagedKeys() });
  });

  app.post('/api/keys/generate', requireAuth, async (req: AuthenticatedRequest, res) => {
    const label = String(req.body?.label ?? '').trim();
    const algorithm = String(req.body?.algorithm ?? 'ml-dsa-65');
    const purpose = String(req.body?.purpose ?? (algorithm === 'ml-kem-768' ? 'kem' : 'user'));
    const passphrase = String(req.body?.passphrase ?? '');

    if (!label || label.length > 64) {
      res.status(400).json({ error: 'Key label is required (1-64 chars)' });
      return;
    }
    if (!['ml-kem-768', 'ml-dsa-65', 'ed25519-ml-dsa-65', 'slh-dsa-sha2-128s'].includes(algorithm)) {
      res.status(400).json({ error: 'Unsupported key algorithm' });
      return;
    }
    if (!['host', 'user', 'kem'].includes(purpose)) {
      res.status(400).json({ error: 'Invalid key purpose' });
      return;
    }
    if (passphrase.length < 8) {
      res.status(400).json({ error: 'Key encryption passphrase must be at least 8 characters' });
      return;
    }

    const created = await daemon.generateManagedKey({
      label,
      owner: req.user!.username,
      algorithm: algorithm as 'ml-kem-768' | SignatureAlgorithm,
      purpose: purpose as 'host' | 'user' | 'kem',
      passphrase,
    });
    res.json({ key: created.record });
  });

  app.post('/api/keys/:id/rotate', requireAuth, async (req: AuthenticatedRequest, res) => {
    const passphrase = String(req.body?.passphrase ?? '');
    if (passphrase.length < 8) {
      res.status(400).json({ error: 'New key passphrase must be at least 8 characters' });
      return;
    }
    try {
      const next = await daemon.rotateManagedKey(
        String(req.params.id),
        req.user!.username,
        passphrase
      );
      res.json({ key: next });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Key rotation failed' });
    }
  });

  app.post('/api/keys/:id/revoke', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const key = daemon.revokeManagedKey(String(req.params.id), req.user!.username);
      res.json({ key });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Key revocation failed' });
    }
  });

  // ---- Short-Lived PQC Certificates (CA) ----
  app.get('/api/certs', requireAuth, (_req, res) => {
    res.json({
      certs: daemon.store.listPqcCertificates(),
      caFingerprint: daemon.getHostKey('ml-dsa-65').fingerprint,
    });
  });

  app.post('/api/certs/issue', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const rawPrincipals = Array.isArray(req.body?.principals)
        ? req.body.principals.map(String)
        : String(req.body?.principals ?? req.user!.username)
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean);
      const ttlHours = req.body?.ttlHours !== undefined ? Number(req.body.ttlHours) : 8;
      const keyId = typeof req.body?.keyId === 'string' ? req.body.keyId.trim() : '';

      let subjectPublicKey: Uint8Array;
      let subjectAlgorithm: SignatureAlgorithm =
        req.body?.subjectAlgorithm === 'slh-dsa-sha2-128s'
          ? 'slh-dsa-sha2-128s'
          : req.body?.subjectAlgorithm === 'ed25519-ml-dsa-65'
            ? 'ed25519-ml-dsa-65'
            : 'ml-dsa-65';

      if (keyId) {
        const managed = daemon.store.getManagedKey(keyId);
        if (!managed || managed.algorithm === 'ml-kem-768') {
          res.status(400).json({ error: 'Select a valid active signing key from vault' });
          return;
        }
        subjectPublicKey = fromB64(managed.public_key_b64);
        subjectAlgorithm = managed.algorithm;
      } else if (typeof req.body?.subjectPublicKeyB64 === 'string' && req.body.subjectPublicKeyB64.trim()) {
        subjectPublicKey = fromB64(req.body.subjectPublicKeyB64.trim());
      } else {
        const kp = generateSigningKeypair(subjectAlgorithm);
        subjectPublicKey = kp.publicKey;
      }

      const cert = daemon.issueShortLivedCert({
        principals: rawPrincipals,
        subjectPublicKey,
        subjectAlgorithm,
        ttlHours,
        issuedBy: req.user!.username,
      });
      res.json({
        cert,
        record: daemon.store.getPqcCertificate(cert.serial),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Certificate issuance failed' });
    }
  });

  app.post('/api/certs/:serial/revoke', requireAuth, (req: AuthenticatedRequest, res) => {
    const ok = daemon.revokeShortLivedCert(String(req.params.serial), req.user!.username);
    if (!ok) {
      res.status(404).json({ error: 'Certificate serial not found' });
      return;
    }
    res.json({ revoked: true, serial: String(req.params.serial) });
  });

  app.post('/api/certs/verify', requireAuth, (req, res) => {
    const cert = req.body?.cert as PqsshCertificate | undefined;
    const principal = typeof req.body?.principal === 'string' ? req.body.principal : undefined;
    if (!cert) {
      res.status(400).json({ error: 'Certificate payload required' });
      return;
    }
    const result = verifyPqcCertificate({
      cert,
      expectedIssuerFingerprint: daemon.getHostKey('ml-dsa-65').fingerprint,
      requiredPrincipal: principal,
      isRevoked: (serial, fp) => daemon.store.isCertRevoked(serial, fp),
    });
    res.json(result);
  });

  // ---- Access Control: Authorized Client Keys & Pinned Known Hosts ----
  app.get('/api/access/authorized-keys', requireAuth, (_req, res) => {
    res.json({
      authorizedKeys: daemon.store.listAuthorizedKeys(),
      enforced: daemon.config.crypto.enforce_authorized_keys,
    });
  });

  app.post('/api/access/authorized-keys', requireAuth, (req: AuthenticatedRequest, res) => {
    const fingerprint = String(req.body?.fingerprint ?? '').trim();
    const label = String(req.body?.label ?? '').trim();
    const username = String(req.body?.username ?? '*').trim() || '*';
    const algorithm: SignatureAlgorithm =
      req.body?.algorithm === 'slh-dsa-sha2-128s'
        ? 'slh-dsa-sha2-128s'
        : req.body?.algorithm === 'ed25519-ml-dsa-65'
          ? 'ed25519-ml-dsa-65'
          : 'ml-dsa-65';

    if (!/^SHA384:[A-Za-z0-9_-]{40,80}$/.test(fingerprint)) {
      res.status(400).json({ error: 'Invalid SHA384 fingerprint format' });
      return;
    }
    if (!label || label.length > 64) {
      res.status(400).json({ error: 'Label is required (1-64 chars)' });
      return;
    }
    if (username !== '*' && !/^[a-zA-Z0-9._-]{1,32}$/.test(username)) {
      res.status(400).json({ error: 'Username must be * or 1-32 valid identifier characters' });
      return;
    }

    const record = daemon.store.addAuthorizedKey({
      fingerprint,
      label,
      username,
      algorithm,
      addedBy: req.user!.username,
    });
    daemon.store.appendAudit({
      eventType: 'config_change',
      severity: 'info',
      username: req.user!.username,
      peer: 'dashboard',
      details: { action: 'authorized_key_added', fingerprint, target_user: username, label },
      logStdout: daemon.config.audit.log_to_stdout_json,
    });
    res.json({ key: record });
  });

  app.delete('/api/access/authorized-keys/:fingerprint', requireAuth, (req: AuthenticatedRequest, res) => {
    const fp = decodeURIComponent(String(req.params.fingerprint));
    const removed = daemon.store.removeAuthorizedKey(fp);
    if (!removed) {
      res.status(404).json({ error: 'Authorized key not found' });
      return;
    }
    daemon.store.appendAudit({
      eventType: 'config_change',
      severity: 'warning',
      username: req.user!.username,
      peer: 'dashboard',
      details: { action: 'authorized_key_removed', fingerprint: fp },
      logStdout: daemon.config.audit.log_to_stdout_json,
    });
    res.json({ removed: true });
  });

  app.get('/api/access/known-hosts', requireAuth, (_req, res) => {
    res.json({ knownHosts: daemon.store.listKnownHosts() });
  });

  app.post('/api/access/known-hosts', requireAuth, (req: AuthenticatedRequest, res) => {
    const hostTarget = String(req.body?.hostTarget ?? '').trim();
    const hostFingerprint = String(req.body?.hostFingerprint ?? '').trim();
    const algorithm: SignatureAlgorithm =
      req.body?.algorithm === 'slh-dsa-sha2-128s'
        ? 'slh-dsa-sha2-128s'
        : req.body?.algorithm === 'ed25519-ml-dsa-65'
          ? 'ed25519-ml-dsa-65'
          : 'ml-dsa-65';

    if (!hostTarget || hostTarget.length > 128) {
      res.status(400).json({ error: 'Host target is required (1-128 chars)' });
      return;
    }
    if (!/^SHA384:[A-Za-z0-9_-]{40,80}$/.test(hostFingerprint)) {
      res.status(400).json({ error: 'Invalid SHA384 host fingerprint format' });
      return;
    }
    const host = daemon.store.pinKnownHost({ hostTarget, hostFingerprint, algorithm });
    daemon.store.appendAudit({
      eventType: 'config_change',
      severity: 'info',
      username: req.user!.username,
      peer: 'dashboard',
      details: { action: 'known_host_pinned', host_target: hostTarget, host_fingerprint: hostFingerprint },
      logStdout: daemon.config.audit.log_to_stdout_json,
    });
    res.json({ host });
  });

  app.delete('/api/access/known-hosts/:target', requireAuth, (req: AuthenticatedRequest, res) => {
    const target = decodeURIComponent(String(req.params.target));
    const removed = daemon.store.removeKnownHost(target);
    if (!removed) {
      res.status(404).json({ error: 'Pinned host not found' });
      return;
    }
    daemon.store.appendAudit({
      eventType: 'config_change',
      severity: 'warning',
      username: req.user!.username,
      peer: 'dashboard',
      details: { action: 'known_host_removed', host_target: target },
      logStdout: daemon.config.audit.log_to_stdout_json,
    });
    res.json({ removed: true });
  });

  // ---- Policy & Benchmarks ----
  app.get('/api/policy', requireAuth, (_req, res) => {
    res.json({ config: daemon.config, configPath: daemon.configPath });
  });

  app.put('/api/policy', requireAuth, (req: AuthenticatedRequest, res) => {
    const incoming = req.body?.config as Partial<PqsshConfig> | undefined;
    if (!incoming?.crypto) {
      res.status(400).json({ error: 'Invalid policy payload' });
      return;
    }
    const merged: PqsshConfig = {
      ...daemon.config,
      daemon: {
        ...daemon.config.daemon,
        dashboard_bind: String(
          incoming.daemon?.dashboard_bind ?? daemon.config.daemon.dashboard_bind
        ),
        ssh_port: Number(incoming.daemon?.ssh_port ?? daemon.config.daemon.ssh_port),
      },
      crypto: {
        ...daemon.config.crypto,
        primary_kem:
          incoming.crypto.primary_kem === 'x25519-ml-kem-768'
            ? 'x25519-ml-kem-768'
            : 'ml-kem-768',
        allow_hybrid: Boolean(incoming.crypto.allow_hybrid),
        require_pqc: Boolean(incoming.crypto.require_pqc),
        allow_classical_fallback: Boolean(incoming.crypto.allow_classical_fallback),
        primary_signature:
          incoming.crypto.primary_signature === 'slh-dsa-sha2-128s'
            ? 'slh-dsa-sha2-128s'
            : incoming.crypto.primary_signature === 'ed25519-ml-dsa-65'
              ? 'ed25519-ml-dsa-65'
              : 'ml-dsa-65',
        allowed_signatures: Array.isArray(incoming.crypto.allowed_signatures)
          ? incoming.crypto.allowed_signatures.filter(
              (s): s is SignatureAlgorithm =>
                s === 'ml-dsa-65' || s === 'ed25519-ml-dsa-65' || s === 'slh-dsa-sha2-128s'
            )
          : daemon.config.crypto.allowed_signatures,
        allowed_ciphers: Array.isArray(incoming.crypto.allowed_ciphers)
          ? incoming.crypto.allowed_ciphers.filter(
              (c): c is 'chacha20-poly1305' | 'aes-256-gcm' =>
                c === 'chacha20-poly1305' || c === 'aes-256-gcm'
            )
          : daemon.config.crypto.allowed_ciphers,
        kdf: 'hkdf-sha-384',
        enforce_authorized_keys: Boolean(
          incoming.crypto.enforce_authorized_keys ??
            daemon.config.crypto.enforce_authorized_keys
        ),
        rekey_after_packets: Math.max(
          10,
          Math.min(
            1_000_000,
            Number(
              incoming.crypto.rekey_after_packets ??
                daemon.config.crypto.rekey_after_packets ??
                500
            )
          )
        ),
        rekey_after_minutes: Math.max(
          1,
          Math.min(
            1440,
            Number(
              incoming.crypto.rekey_after_minutes ??
                daemon.config.crypto.rekey_after_minutes ??
                30
            )
          )
        ),
      },
      audit: {
        ...daemon.config.audit,
        retention_days: Math.max(
          7,
          Number(incoming.audit?.retention_days ?? daemon.config.audit.retention_days)
        ),
        hash_chaining: Boolean(
          incoming.audit?.hash_chaining ?? daemon.config.audit.hash_chaining
        ),
      },
      obfuscation: {
        enabled: Boolean(
          incoming.obfuscation?.enabled ?? daemon.config.obfuscation.enabled
        ),
        constant_packet_bytes: Math.max(
          128,
          Math.min(
            16384,
            Number(
              incoming.obfuscation?.constant_packet_bytes ??
                daemon.config.obfuscation.constant_packet_bytes
            )
          )
        ),
        chaff_interval_ms: Math.max(
          0,
          Math.min(
            60000,
            Number(
              incoming.obfuscation?.chaff_interval_ms ??
                daemon.config.obfuscation.chaff_interval_ms
            )
          )
        ),
        timing_jitter_ms: Math.max(
          0,
          Math.min(
            500,
            Number(
              incoming.obfuscation?.timing_jitter_ms ??
                daemon.config.obfuscation.timing_jitter_ms
            )
          )
        ),
        pad_handshake: Boolean(
          incoming.obfuscation?.pad_handshake ??
            daemon.config.obfuscation.pad_handshake
        ),
      },
      nat: {
        ...daemon.config.nat,
        enable_relay: Boolean(
          incoming.nat?.enable_relay ?? daemon.config.nat.enable_relay
        ),
        enable_udp_punch: Boolean(
          incoming.nat?.enable_udp_punch ?? daemon.config.nat.enable_udp_punch
        ),
        require_relay_auth: Boolean(
          incoming.nat?.require_relay_auth ?? daemon.config.nat.require_relay_auth
        ),
      },
    };

    if (merged.crypto.allowed_signatures.length === 0) {
      res.status(400).json({ error: 'At least one PQC signature algorithm must be allowed' });
      return;
    }
    if (merged.crypto.allowed_ciphers.length === 0) {
      res.status(400).json({ error: 'At least one >=256-bit AEAD cipher must be allowed' });
      return;
    }

    const saved = daemon.updatePolicyConfig(merged, req.user!.username);
    res.json({ config: saved });
  });

  let cachedBenchmarks: ReturnType<typeof runHandshakeBenchmarks> | null = null;
  app.get('/api/benchmarks', requireAuth, (req, res) => {
    const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
    if (!cachedBenchmarks || forceRefresh) {
      cachedBenchmarks = runHandshakeBenchmarks();
      res.json({ benchmarks: cachedBenchmarks, cached: false });
      return;
    }
    res.json({ benchmarks: cachedBenchmarks, cached: true });
  });

  app.get('/api/compliance', requireAuth, (_req, res) => {
    const auditChain = daemon.store.verifyAuditChain();
    const cfg = daemon.config;
    const controls = [
      {
        id: 'CNSA-2.0-KEM',
        name: 'ML-KEM-768 / Hybrid Key Exchange',
        standard: 'FIPS 203',
        compliant:
          cfg.crypto.require_pqc && !cfg.crypto.allow_classical_fallback,
        detail: cfg.crypto.allow_classical_fallback
          ? 'Non-compliant: allow_classical_fallback is enabled'
          : `${cfg.crypto.primary_kem} fail-closed`,
      },
      {
        id: 'CNSA-2.0-SIG',
        name: 'Post-Quantum Mutual Authentication',
        standard: 'FIPS 204 / 205',
        compliant: cfg.crypto.allowed_signatures.length > 0,
        detail: `Primary ${cfg.crypto.primary_signature} (${cfg.crypto.allowed_signatures.join(', ')})`,
      },
      {
        id: 'AEAD-256',
        name: '256-bit Symmetric Authenticated Encryption',
        standard: 'CNSA 2.0',
        compliant: cfg.crypto.allowed_ciphers.every(
          (c) => c === 'chacha20-poly1305' || c === 'aes-256-gcm'
        ),
        detail: cfg.crypto.allowed_ciphers.join(', '),
      },
      {
        id: 'REKEY-POLICY',
        name: 'Periodic Ephemeral Session Rekeying',
        standard: 'NIST SP 800-56C',
        compliant: cfg.crypto.rekey_after_packets > 0 && cfg.crypto.rekey_after_minutes > 0,
        detail: `Every ${cfg.crypto.rekey_after_packets} packets or ${cfg.crypto.rekey_after_minutes} min`,
      },
      {
        id: 'KAT-SELFTEST',
        name: 'Power-On Known-Answer Crypto Self-Tests',
        standard: 'FIPS 140-3 IG',
        compliant: Boolean(daemon.lastSelfTest?.passed),
        detail: daemon.lastSelfTest
          ? `${daemon.lastSelfTest.checks.filter((c) => c.passed).length}/${daemon.lastSelfTest.checks.length} KATs passed`
          : 'Not run',
      },
      {
        id: 'AUDIT-CHAIN',
        name: 'SHA-384 Hash-Chained Audit Ledger',
        standard: 'NIST AU-9',
        compliant: cfg.audit.hash_chaining && auditChain.valid,
        detail: auditChain.valid
          ? `${auditChain.totalRows} rows integrity verified`
          : `Chain broken at seq ${auditChain.brokenAtSeq}`,
      },
    ];
    res.json({
      compliantCount: controls.filter((c) => c.compliant).length,
      totalControls: controls.length,
      controls,
      selfTest: daemon.lastSelfTest,
      metrics: daemon.metrics,
    });
  });

  app.post('/api/diagnostics/selftest', requireAuth, (req: AuthenticatedRequest, res) => {
    const report = runCryptoSelfTests();
    daemon.lastSelfTest = report;
    daemon.store.appendAudit({
      eventType: 'config_change',
      severity: report.passed ? 'info' : 'critical',
      username: req.user!.username,
      peer: 'dashboard',
      details: { action: 'kat_selftest_run', passed: report.passed, duration_ms: report.durationMs },
      logStdout: daemon.config.audit.log_to_stdout_json,
    });
    res.json({ report });
  });

  // ---- NAT Traversal (STUN / UDP P2P / Blind Relay) ----
  app.get('/api/nat/status', requireAuth, (req, res) => {
    const observedIp = String(
      req.headers['x-forwarded-for']?.toString().split(',')[0].trim() ||
        req.socket.remoteAddress ||
        '127.0.0.1'
    );
    res.json({
      stunPort: daemon.stunServer.boundPort,
      udpP2pPort: daemon.udpPort,
      relayPath: daemon.config.nat.relay_path,
      activeRelayChannels: daemon.relayCoordinator.getActiveChannelCount(),
      registeredPeers: daemon.relayCoordinator.listPeers(),
      observedHttpPeer: observedIp,
      obfuscation: daemon.config.obfuscation,
      relayAuthRequired: daemon.config.nat.require_relay_auth,
      relayTokenConfigured: Boolean(process.env.PQSSH_RELAY_TOKEN?.trim()),
    });
  });

  app.post('/api/nat/probe', requireAuth, async (req, res) => {
    const stunPort = daemon.stunServer.boundPort || daemon.config.nat.stun_port;
    const probe = await probeStunEndpoint('127.0.0.1', stunPort, 2000);
    daemon.store.appendAudit({
      eventType: 'nat_traversal',
      severity: 'info',
      username: (req as AuthenticatedRequest).user!.username,
      peer: `${probe.observedIp}:${probe.observedPort}`,
      details: {
        action: 'stun_probe',
        nat_type: probe.natType,
        rtt_ms: probe.rttMs,
        reachable: probe.reachable,
      },
      logStdout: false,
    });
    res.json({ probe });
  });

  // ---- Live PQC Encrypted Pipe Console API ----
  app.post('/api/pipe/connect', requireAuth, async (req: AuthenticatedRequest, res) => {
    const rawMode = String(req.body?.mode ?? 'ws');
    const mode =
      rawMode === 'tcp'
        ? 'tcp'
        : rawMode === 'relay'
          ? 'relay'
          : rawMode === 'udp-p2p'
            ? 'udp-p2p'
            : 'ws';
    const endpointType: EndpointType =
      req.body?.endpointType === 'mobile' || req.body?.endpointType === 'website'
        ? req.body.endpointType
        : mode === 'ws'
          ? 'website'
          : 'computer';
    const noHybrid = Boolean(req.body?.noHybrid);
    const sigAlg: SignatureAlgorithm =
      req.body?.sigAlg === 'slh-dsa-sha2-128s'
        ? 'slh-dsa-sha2-128s'
        : req.body?.sigAlg === 'ed25519-ml-dsa-65'
          ? 'ed25519-ml-dsa-65'
          : 'ml-dsa-65';
    const cipherAlg =
      req.body?.cipherAlg === 'aes-256-gcm' ? 'aes-256-gcm' : 'chacha20-poly1305';
    const targetUsername = String(req.body?.username || req.user!.username).slice(0, 32);
    const targetPeerId = String(req.body?.targetPeerId ?? 'local-daemon').trim();
    if (mode === 'relay') {
      if (!daemon.config.nat.enable_relay) {
        res.status(403).json({ error: 'Blind WebSocket relay is disabled by daemon policy' });
        return;
      }
      if (!/^[a-zA-Z0-9._-]{3,64}$/.test(targetPeerId)) {
        res.status(400).json({ error: 'Invalid targetPeerId format (3-64 alphanumeric/._- chars)' });
        return;
      }
    }
    if (mode === 'udp-p2p' && !daemon.config.nat.enable_udp_punch) {
      res.status(403).json({ error: 'UDP P2P hole-punching is disabled by daemon policy' });
      return;
    }

    let customWsUrl: string | undefined;
    if (typeof req.body?.wsUrl === 'string' && req.body.wsUrl.trim()) {
      try {
        const parsed = new URL(req.body.wsUrl.trim());
        if (!['ws:', 'wss:'].includes(parsed.protocol)) {
          res.status(400).json({ error: 'WebSocket gateway URL must use ws:// or wss://' });
          return;
        }
        customWsUrl = parsed.toString();
      } catch {
        res.status(400).json({ error: 'Invalid WebSocket URL' });
        return;
      }
    }

    const obfOverride = req.body?.obfuscation as
      | {
          enabled?: boolean;
          constantPacketBytes?: number;
          chaffIntervalMs?: number;
          timingJitterMs?: number;
        }
      | undefined;

    const clampedPadBytes = Math.max(
      128,
      Math.min(
        16384,
        Number(obfOverride?.constantPacketBytes ?? daemon.config.obfuscation.constant_packet_bytes)
      )
    );
    const clampedChaffMs = Math.max(
      0,
      Math.min(
        60000,
        Number(obfOverride?.chaffIntervalMs ?? daemon.config.obfuscation.chaff_interval_ms)
      )
    );
    const clampedJitterMs = Math.max(
      0,
      Math.min(
        500,
        Number(obfOverride?.timingJitterMs ?? daemon.config.obfuscation.timing_jitter_ms)
      )
    );

    const expectedHostFingerprint =
      typeof req.body?.expectedHostFingerprint === 'string' && req.body.expectedHostFingerprint.trim()
        ? req.body.expectedHostFingerprint.trim()
        : undefined;

    let tcpHost = '127.0.0.1';
    let tcpPort = daemon.config.daemon.ssh_port;
    if (mode === 'tcp') {
      if (typeof req.body?.host === 'string' && req.body.host.trim()) {
        const candidateHost = req.body.host.trim();
        const lowerHost = candidateHost.toLowerCase();
        if (
          !/^[a-zA-Z0-9._:-]{1,253}$/.test(candidateHost) ||
          lowerHost.startsWith('169.254.') ||
          lowerHost.includes('metadata')
        ) {
          res.status(400).json({ error: 'Invalid or blocked target host address' });
          return;
        }
        tcpHost = candidateHost;
      }
      if (req.body?.port !== undefined && req.body?.port !== '') {
        const parsedPort = Number(req.body.port);
        if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
          res.status(400).json({ error: 'TCP port must be an integer between 1 and 65535' });
          return;
        }
        tcpPort = parsedPort;
      }
    }

    try {
      const kp = generateSigningKeypair(sigAlg);
      const clientSession = await connectPqsshClient({
        mode,
        host: tcpHost,
        port:
          mode === 'ws'
            ? PORT
            : mode === 'udp-p2p'
              ? daemon.udpPort
              : tcpPort,
        wsUrl: customWsUrl ?? (mode === 'ws' ? `ws://127.0.0.1:${PORT}/pqssh` : undefined),
        relayUrl:
          mode === 'relay'
            ? customWsUrl ?? `ws://127.0.0.1:${PORT}${daemon.config.nat.relay_path}`
            : undefined,
        targetPeerId: mode === 'relay' ? targetPeerId : undefined,
        relayToken: process.env.PQSSH_RELAY_TOKEN?.trim() || undefined,
        expectedHostFingerprint,
        username: targetUsername,
        endpointType,
        noHybrid,
        sigAlg,
        cipherAlg,
        userPublicKey: kp.publicKey,
        userSecretKey: kp.secretKey,
        obfuscation: {
          enabled: obfOverride?.enabled ?? daemon.config.obfuscation.enabled,
          constantPacketBytes: Number.isFinite(clampedPadBytes)
            ? clampedPadBytes
            : daemon.config.obfuscation.constant_packet_bytes,
          chaffIntervalMs: Number.isFinite(clampedChaffMs)
            ? clampedChaffMs
            : daemon.config.obfuscation.chaff_interval_ms,
          timingJitterMs: Number.isFinite(clampedJitterMs)
            ? clampedJitterMs
            : daemon.config.obfuscation.timing_jitter_ms,
        },
        onTerminated: () => {
          liveClientPipes.delete(clientSession.sessionId);
        },
      });
      liveClientPipes.set(clientSession.sessionId, clientSession);
      res.json({
        sessionId: clientSession.sessionId,
        suite: clientSession.suite,
        kem: clientSession.kem,
        sig: clientSession.sig,
        cipher: clientSession.cipher,
        hostFingerprint: clientSession.hostFingerprint,
        userFingerprint: clientSession.userFingerprint,
        handshakeMs: clientSession.handshakeMs,
        obfuscation: {
          enabled: clientSession.obfuscation.enabled,
          constantPacketBytes: clientSession.obfuscation.constantPacketBytes,
        },
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to open PQC pipe',
      });
    }
  });

  app.post('/api/pipe/:id/exec', requireAuth, async (req, res) => {
    const id = String(req.params.id);
    const pipe = liveClientPipes.get(id);
    if (!pipe) {
      res.status(409).json({
        error: 'Pipe is closed or was terminated by administrator',
      });
      return;
    }
    const command = String(req.body?.command ?? 'pqssh-info').slice(0, 256);
    try {
      const result = await pipe.exec(command);
      res.json(result);
    } catch (err) {
      liveClientPipes.delete(id);
      res.status(409).json({
        error: err instanceof Error ? err.message : 'Pipe closed',
      });
    }
  });

  app.post('/api/pipe/:id/rekey', requireAuth, async (req, res) => {
    const id = String(req.params.id);
    const pipe = liveClientPipes.get(id);
    if (!pipe) {
      res.status(409).json({ error: 'Pipe is closed or was terminated by administrator' });
      return;
    }
    try {
      const result = await pipe.rekey();
      res.json(result);
    } catch (err) {
      res.status(409).json({ error: err instanceof Error ? err.message : 'Rekey failed' });
    }
  });

  app.post('/api/pipe/:id/close', requireAuth, (req, res) => {
    const id = String(req.params.id);
    const pipe = liveClientPipes.get(id);
    if (pipe) {
      pipe.close();
      liveClientPipes.delete(id);
    }
    res.json({ closed: true });
  });

  app.post('/api/pipe/test-classical', requireAuth, async (req: AuthenticatedRequest, res) => {
    const kp = generateSigningKeypair('ml-dsa-65');
    try {
      await connectPqsshClient({
        mode: 'ws',
        wsUrl: `ws://127.0.0.1:${PORT}/pqssh`,
        username: req.user!.username,
        endpointType: 'computer',
        forceClassicalOnly: true,
        userPublicKey: kp.publicKey,
        userSecretKey: kp.secretKey,
      });
      res.json({ rejected: false });
    } catch (err) {
      res.json({
        rejected: true,
        reason: err instanceof Error ? err.message : 'Policy rejected classical peer',
      });
    }
  });

  // ---- Shared Terminal & Local/WSL Shell Endpoints ----
  app.get('/api/terminals/local/shells', requireAuth, (_req, res) => {
    res.json(daemon.localShells.listCapabilities());
  });

  app.post('/api/terminals/local', requireAuth, (req: AuthenticatedRequest, res) => {
    const shellId =
      typeof req.body?.shellId === 'string' && req.body.shellId.trim()
        ? req.body.shellId.trim()
        : undefined;
    const cwd =
      typeof req.body?.cwd === 'string' && req.body.cwd.trim()
        ? req.body.cwd.trim()
        : undefined;
    const cols = Number(req.body?.cols) || 100;
    const rows = Number(req.body?.rows) || 30;
    const allowObserverInput =
      typeof req.body?.allowObserverInput === 'boolean'
        ? req.body.allowObserverInput
        : true;

    try {
      const { summary, shellInfo } = daemon.localShells.openLocalTerminal({
        owner: req.user!.username,
        shellId,
        cwd,
        cols,
        rows,
        allowObserverInput,
      });
      const hostKey = daemon.getHostKey(daemon.config.crypto.primary_signature);
      daemon.store.appendAudit({
        eventType: 'terminal_shared',
        severity: 'info',
        username: req.user!.username,
        peer: 'dashboard-local',
        details: {
          terminal_id: shellInfo.terminalId,
          shell_id: shellInfo.shellId,
          is_wsl: shellInfo.isWsl,
          cwd: shellInfo.cwd,
          pid: shellInfo.pid,
        },
        logStdout: daemon.config.audit.log_to_stdout_json,
      });
      res.json({
        terminalId: shellInfo.terminalId,
        label: shellInfo.shellLabel,
        shellId: shellInfo.shellId,
        shellLabel: shellInfo.shellLabel,
        pid: shellInfo.pid,
        cwd: shellInfo.cwd,
        isWsl: shellInfo.isWsl,
        ptyMode: true,
        allowObserverInput: summary.allowObserverInput,
        hostFingerprint: hostKey.fingerprint,
        suite: `${shellInfo.isWsl ? 'WSL Interactive PTY' : 'Local System PTY'} (${daemon.config.crypto.primary_signature})`,
        scrollback: '',
        observers: summary.observers,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to open local shell',
      });
    }
  });

  app.post('/api/terminals/local/:id/resize', requireAuth, (req, res) => {
    const id = String(req.params.id);
    const cols = Number(req.body?.cols) || 80;
    const rows = Number(req.body?.rows) || 24;
    const ok = daemon.localShells.resizeLocalTerminal(id, cols, rows);
    res.json({ ok });
  });

  app.delete('/api/terminals/local/:id', requireAuth, (req, res) => {
    const id = String(req.params.id);
    const closed = daemon.localShells.closeLocalTerminal(id);
    res.json({ closed });
  });

  app.get('/api/terminals', requireAuth, (_req, res) => {
    res.json({ terminals: daemon.terminalHub.listRooms() });
  });

  app.get('/api/terminals/:id', requireAuth, (req, res) => {
    const snap = daemon.terminalHub.getRoomSnapshot(String(req.params.id));
    if (!snap) {
      res.status(404).json({ error: 'Shared terminal room not found' });
      return;
    }
    res.json({ terminal: snap });
  });

  app.post('/api/terminals/:id/input', requireAuth, (req: AuthenticatedRequest, res) => {
    const id = String(req.params.id);
    const data = String(req.body?.data ?? '').slice(0, 4096);
    const result = daemon.terminalHub.submitObserverInput(id, data, {
      sessionId: `dash_${req.user!.username}`,
      username: req.user!.username,
      peerAddr: 'dashboard',
    });
    if (!result.accepted) {
      res.status(400).json({
        error: result.reason || 'Input rejected',
        pendingApproval: result.pendingApproval ?? null,
      });
      return;
    }
    res.json({ accepted: true });
  });

  app.post('/api/terminals/:id/chat', requireAuth, (req: AuthenticatedRequest, res) => {
    const id = String(req.params.id);
    const message = String(req.body?.message ?? '').slice(0, 1000);
    const kind =
      req.body?.kind === 'annotation' || req.body?.kind === 'control_request'
        ? req.body.kind
        : 'chat';
    const ev = daemon.terminalHub.postChat(
      id,
      { username: req.user!.username, peerAddr: 'dashboard' },
      message,
      kind
    );
    if (!ev) {
      res.status(400).json({ error: 'Shared terminal not found or empty message' });
      return;
    }
    res.json({ event: ev });
  });

  app.post('/api/terminals/:id/role', requireAuth, (req, res) => {
    const id = String(req.params.id);
    const targetSessionId = String(req.body?.targetSessionId ?? '');
    const role =
      req.body?.role === 'owner' || req.body?.role === 'driver' || req.body?.role === 'observer'
        ? req.body.role
        : 'observer';
    const ok = daemon.terminalHub.setObserverRole(id, targetSessionId, role);
    if (!ok) {
      res.status(404).json({ error: 'Observer session not found in terminal room' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/terminals/:id/approvals/:approvalId', requireAuth, (req: AuthenticatedRequest, res) => {
    const id = String(req.params.id);
    const approvalId = String(req.params.approvalId);
    const decision = req.body?.decision === 'approved' ? 'approved' : 'rejected';
    const result = daemon.terminalHub.resolvePendingApproval({
      terminalId: id,
      approvalId,
      decision,
      approverUsername: req.user!.username,
      approverSessionId: `dash_${req.user!.username}`,
    });
    if (!result.ok) {
      res.status(400).json({ error: result.reason || 'Approval failed' });
      return;
    }
    if (result.approval) {
      daemon.store.appendAudit({
        eventType: 'terminal_approval',
        severity: decision === 'approved' ? 'warning' : 'info',
        username: req.user!.username,
        peer: 'dashboard',
        details: {
          terminal_id: id,
          approval_id: result.approval.id,
          decision,
          command: result.approval.command,
          requested_by: result.approval.requestedBy,
        },
        logStdout: daemon.config.audit.log_to_stdout_json,
      });
    }
    res.json(result);
  });

  app.get('/api/terminals/:id/recording', requireAuth, (req, res) => {
    const signed = daemon.exportSignedTerminalRecording(String(req.params.id));
    if (!signed) {
      res.status(404).json({ error: 'Shared terminal recording not found' });
      return;
    }
    if (req.query.raw === '1') {
      res.setHeader('Content-Type', 'application/x-asciicast; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${signed.filename}"`);
      res.setHeader('X-PQSSH-Digest-SHA384', signed.digestSha384);
      res.setHeader('X-PQSSH-Sig-MLDSA65', signed.signatureB64);
      res.send(signed.asciicastJsonl);
      return;
    }
    res.json(signed);
  });

  app.post('/api/pipe/:id/observe', requireAuth, async (req, res) => {
    const id = String(req.params.id);
    const pipe = liveClientPipes.get(id);
    if (!pipe) {
      res.status(409).json({ error: 'Pipe is closed or was terminated by administrator' });
      return;
    }
    const terminalId =
      typeof req.body?.terminalId === 'string' && req.body.terminalId.trim()
        ? req.body.terminalId.trim()
        : undefined;
    const requestedRole = req.body?.readOnly === true ? 'observer' : undefined;
    try {
      const attached = await pipe.attachTerminal(terminalId, requestedRole);
      pipe.onTerminalOutput((ev) => {
        daemon.broadcastMonitor({ type: 'pipe:term_out', pipeSessionId: id, event: ev });
      });
      pipe.onTerminalPresence((ev) => {
        daemon.broadcastMonitor({ type: 'pipe:term_presence', pipeSessionId: id, event: ev });
      });
      pipe.onTerminalChat((ev) => {
        daemon.broadcastMonitor({ type: 'pipe:term_chat', pipeSessionId: id, event: ev });
      });
      pipe.onTerminalApproval((ev) => {
        daemon.broadcastMonitor({ type: 'pipe:term_approval', pipeSessionId: id, event: ev });
      });
      pipe.onTerminalClosed((ev) => {
        daemon.broadcastMonitor({ type: 'pipe:term_closed', pipeSessionId: id, event: ev });
      });
      res.json({ attached });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to attach observer terminal',
      });
    }
  });

  app.post('/api/pipe/:id/observe-input', requireAuth, async (req, res) => {
    const id = String(req.params.id);
    const pipe = liveClientPipes.get(id);
    if (!pipe) {
      res.status(409).json({ error: 'Pipe is closed or was terminated by administrator' });
      return;
    }
    const terminalId = String(req.body?.terminalId ?? 'default');
    const data = String(req.body?.data ?? '').slice(0, 4096);
    try {
      const ack = await pipe.sendTerminalInput(terminalId, data);
      if (!ack.accepted) {
        res.status(400).json({
          error: ack.reason || 'Command rejected by host',
          pendingApproval: ack.pendingApproval ?? null,
        });
        return;
      }
      res.json(ack);
    } catch (err) {
      res.status(409).json({
        error: err instanceof Error ? err.message : 'Failed to send observer command',
      });
    }
  });

  app.post('/api/pipe/:id/chat', requireAuth, async (req, res) => {
    const id = String(req.params.id);
    const pipe = liveClientPipes.get(id);
    if (!pipe) {
      res.status(409).json({ error: 'Pipe is closed or was terminated by administrator' });
      return;
    }
    const terminalId = String(req.body?.terminalId ?? 'default');
    const message = String(req.body?.message ?? '').slice(0, 1000);
    const kind =
      req.body?.kind === 'annotation' || req.body?.kind === 'control_request'
        ? req.body.kind
        : 'chat';
    try {
      const event = await pipe.postTerminalChat(terminalId, message, kind);
      res.json({ event });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to send chat' });
    }
  });

  app.post('/api/pipe/:id/approvals/:approvalId', requireAuth, async (req, res) => {
    const id = String(req.params.id);
    const pipe = liveClientPipes.get(id);
    if (!pipe) {
      res.status(409).json({ error: 'Pipe is closed or was terminated by administrator' });
      return;
    }
    const terminalId = String(req.body?.terminalId ?? 'default');
    const decision = req.body?.decision === 'approved' ? 'approved' : 'rejected';
    try {
      const result = await pipe.decideTerminalApproval(
        terminalId,
        String(req.params.approvalId),
        decision
      );
      if (!result.ok) {
        res.status(400).json({ error: result.reason || 'Approval decision failed' });
        return;
      }
      res.json(result);
    } catch (err) {
      res.status(409).json({
        error: err instanceof Error ? err.message : 'Failed to resolve four-eyes approval',
      });
    }
  });

  // ---- Vite Dev or Static Build ----
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve('dist');
    app.use(
      express.static(distDir, {
        setHeaders: (res, filePath) => {
          if (filePath.includes(`${path.sep}assets${path.sep}`)) {
            res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
          } else if (filePath.endsWith('index.html')) {
            res.setHeader('Cache-Control', 'no-cache');
          }
        },
      })
    );
    app.get('*', (req, res) => {
      if (req.path.startsWith('/assets/') || req.path.startsWith('/api/')) {
        res.status(404).end();
        return;
      }
      res.setHeader('Cache-Control', 'no-cache');
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const httpServer = http.createServer(app);
  daemon.attachWebSocketServers(httpServer);

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(
      JSON.stringify({
        service: 'pqssh',
        event: 'dashboard_ready',
        url: `http://localhost:${PORT}`,
        wsGatewayPath: daemon.config.gateway.ws_path,
        relayPath: daemon.config.nat.relay_path,
      })
    );
    if (daemon.config.nat.enable_relay) {
      daemon
        .registerWithRelay(
          `ws://127.0.0.1:${PORT}${daemon.config.nat.relay_path}`,
          'local-daemon'
        )
        .catch(() => {
          // Non-fatal if relay registration fails during shutdown
        });
    }
  });

  const gracefulShutdown = async () => {
    for (const [, pipe] of liveClientPipes) {
      pipe.close();
    }
    await daemon.shutdown();
    httpServer.close(() => process.exit(0));
  };
  process.on('SIGINT', gracefulShutdown);
  process.on('SIGTERM', gracefulShutdown);
}

startServer().catch((err) => {
  console.error('Fatal server error:', err);
  process.exit(1);
});
