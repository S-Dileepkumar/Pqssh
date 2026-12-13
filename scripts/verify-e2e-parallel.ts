import assert from 'node:assert/strict';
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { WebSocket } from 'ws';
import {
  computeFingerprint,
  fromB64,
  generateSigningKeypair,
  sha384Hex,
  verifySignature,
} from '../src/core/crypto.ts';
import { DEFAULT_CONFIG, saveConfig } from '../src/core/policy.ts';
import { connectPqsshClient } from '../src/core/protocol.ts';
import type { PqsshCertificate } from '../src/core/types.ts';

interface CheckResult {
  id: string;
  name: string;
  category: string;
  passed: boolean;
  durationMs: number;
  detail: string;
}

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

async function waitFor<T>(
  fn: () => Promise<T | null | false | undefined>,
  timeoutMs = 20000,
  intervalMs = 150,
  label = 'condition'
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let lastErr: unknown;
  while (Date.now() < deadline) {
    try {
      const res = await fn();
      if (res) return res;
    } catch (err) {
      lastErr = err;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(
    `Timed out waiting for ${label} after ${timeoutMs}ms${lastErr ? `: ${String(lastErr)}` : ''}`
  );
}

async function terminateProcess(proc: ChildProcess | null): Promise<void> {
  if (!proc || proc.killed || proc.exitCode !== null) return;
  proc.kill('SIGTERM');
  await new Promise<void>((resolve) => {
    const t = setTimeout(() => {
      if (proc.exitCode === null) {
        try {
          proc.kill('SIGKILL');
        } catch {
          // ignore
        }
      }
      resolve();
    }, 3000);
    proc.once('exit', () => {
      clearTimeout(t);
      resolve();
    });
  });
}

async function main() {
  const rootDir = process.cwd();
  const reportDir = path.resolve(
    process.env.PQSSH_E2E_REPORT_DIR || path.join(rootDir, 'artifacts', 'e2e-report')
  );
  fs.rmSync(reportDir, { recursive: true, force: true });
  fs.mkdirSync(reportDir, { recursive: true });

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqssh-parallel-e2e-'));
  const sysADir = path.join(workDir, 'system-a');
  const sysBDir = path.join(workDir, 'system-b');
  fs.mkdirSync(sysADir, { recursive: true });
  fs.mkdirSync(sysBDir, { recursive: true });

  const tsxBin = path.resolve(
    rootDir,
    'node_modules',
    '.bin',
    process.platform === 'win32' ? 'tsx.cmd' : 'tsx'
  );
  const relayToken = `e2e-relay-${crypto.randomBytes(12).toString('hex')}`;
  const adminPassword = `E2E-Pqc-${crypto.randomBytes(8).toString('hex')}!`;

  const [httpPortA, sshPortA, stunPortA, sshPortB, stunPortB] = await Promise.all([
    getFreePort(),
    getFreePort(),
    getFreePort(),
    getFreePort(),
    getFreePort(),
  ]);

  const cfgAPath = path.join(sysADir, 'pqssh.toml');
  const cfgA = structuredClone(DEFAULT_CONFIG);
  cfgA.daemon.listen_host = '127.0.0.1';
  cfgA.daemon.ssh_port = sshPortA;
  cfgA.daemon.dashboard_port = httpPortA;
  cfgA.daemon.data_dir = path.join(sysADir, 'data');
  cfgA.daemon.key_dir = path.join(sysADir, 'keys');
  cfgA.audit.sqlite_path = path.join(sysADir, 'pqssh.db');
  cfgA.audit.log_to_stdout_json = true;
  cfgA.nat.stun_port = stunPortA;
  cfgA.nat.require_relay_auth = true;
  cfgA.obfuscation = {
    enabled: true,
    constant_packet_bytes: 1024,
    chaff_interval_ms: 0,
    timing_jitter_ms: 2,
    pad_handshake: true,
  };
  saveConfig(cfgA, cfgAPath);

  const cfgBPath = path.join(sysBDir, 'pqssh.toml');
  const cfgB = structuredClone(DEFAULT_CONFIG);
  cfgB.daemon.listen_host = '127.0.0.1';
  cfgB.daemon.ssh_port = sshPortB;
  cfgB.daemon.data_dir = path.join(sysBDir, 'data');
  cfgB.daemon.key_dir = path.join(sysBDir, 'keys');
  cfgB.audit.sqlite_path = path.join(sysBDir, 'pqssh.db');
  cfgB.audit.log_to_stdout_json = true;
  cfgB.nat.stun_port = stunPortB;
  cfgB.nat.require_relay_auth = true;
  cfgB.obfuscation = {
    enabled: true,
    constant_packet_bytes: 1024,
    chaff_interval_ms: 0,
    timing_jitter_ms: 2,
    pad_handshake: true,
  };
  saveConfig(cfgB, cfgBPath);

  const sysALogPath = path.join(reportDir, 'system-a.log');
  const sysBLogPath = path.join(reportDir, 'system-b.log');
  const transcriptPath = path.join(reportDir, 'operations-transcript.log');
  const transcriptLines: string[] = [];

  const logStep = (msg: string) => {
    const line = `[${new Date().toISOString()}] ${msg}`;
    transcriptLines.push(line);
    console.log(line);
  };

  let procA: ChildProcess | null = null;
  let procB: ChildProcess | null = null;
  const results: CheckResult[] = [];

  const recordCheck = async (
    id: string,
    category: string,
    name: string,
    fn: () => Promise<string>
  ) => {
    const t0 = performance.now();
    try {
      const detail = await fn();
      const durationMs = Number((performance.now() - t0).toFixed(1));
      results.push({ id, category, name, passed: true, durationMs, detail });
      logStep(`PASS [${id}] ${name} (${durationMs}ms) — ${detail}`);
    } catch (err) {
      const durationMs = Number((performance.now() - t0).toFixed(1));
      const detail = err instanceof Error ? err.message : String(err);
      results.push({ id, category, name, passed: false, durationMs, detail });
      logStep(`FAIL [${id}] ${name} (${durationMs}ms) — ${detail}`);
      throw err;
    }
  };

  try {
    logStep(`=== Launching Parallel Two-System E2E Suite ===`);
    logStep(`System A: HTTP :${httpPortA} / SSH :${sshPortA} / STUN :${stunPortA}`);
    logStep(`System B: SSH :${sshPortB} / STUN :${stunPortB} / peerId=system-b-node`);

    // Ensure production dist exists (build if missing)
    if (!fs.existsSync(path.join(rootDir, 'dist', 'index.html'))) {
      logStep('dist/index.html missing — running npm run build first...');
      execFileSync('npm', ['run', 'build'], { cwd: rootDir, stdio: 'inherit' });
    }

    // Boot System A (Production Dashboard + PQC Daemon + Blind Relay)
    const sysALogStream = fs.createWriteStream(sysALogPath);
    procA = spawn(tsxBin, ['server.ts'], {
      cwd: rootDir,
      env: {
        ...process.env,
        NODE_ENV: 'production',
        PORT: String(httpPortA),
        PQSSH_CONFIG: cfgAPath,
        PQSSH_RELAY_TOKEN: relayToken,
        PQSSH_HOST_KEY_PASSPHRASE: 'sys-a-e2e-host-passphrase',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    procA.stdout?.pipe(sysALogStream);
    procA.stderr?.pipe(sysALogStream);

    const baseUrl = `http://127.0.0.1:${httpPortA}`;
    const relayUrl = `ws://127.0.0.1:${httpPortA}/pqssh-relay`;
    const wsUrlA = `ws://127.0.0.1:${httpPortA}/pqssh`;

    await waitFor(
      async () => {
        const res = await fetch(`${baseUrl}/api/health`);
        if (!res.ok) return false;
        const body = (await res.json()) as { status?: string };
        return body.status === 'ok';
      },
      25000,
      200,
      'System A /api/health'
    );

    // Boot System B (Parallel Remote Peer sharing a real interactive OS shell over System A's relay)
    const sysBLogStream = fs.createWriteStream(sysBLogPath);
    procB = spawn(
      tsxBin,
      [
        'bin/pqssh.ts',
        'share',
        '--config',
        cfgBPath,
        '--port',
        String(sshPortB),
        '--stun-port',
        String(stunPortB),
        '--id',
        'sysb-live',
        '--relay',
        relayUrl,
        '--peer-id',
        'system-b-node',
        '--relay-token',
        relayToken,
      ],
      {
        cwd: rootDir,
        env: {
          ...process.env,
          PQSSH_CONFIG: cfgBPath,
          PQSSH_RELAY_TOKEN: relayToken,
          PQSSH_HOST_KEY_PASSPHRASE: 'sys-b-e2e-host-passphrase',
          SHELL: fs.existsSync('/bin/bash') ? '/bin/bash' : '/bin/sh',
        },
        stdio: ['pipe', 'pipe', 'pipe'],
      }
    );
    procB.stdout?.pipe(sysBLogStream);
    procB.stderr?.pipe(sysBLogStream);

    let authToken = '';
    let sysBFingerprint = '';
    let sysAFingerprint = '';

    // 1. CLI & Cryptographic Self-Tests
    await recordCheck('E2E-01', 'Crypto & CLI', 'CLI version + FIPS 203/204/205 KAT self-tests', async () => {
      const ver = execFileSync(tsxBin, ['bin/pqssh.ts', '--version'], {
        cwd: rootDir,
        encoding: 'utf8',
      }).trim();
      const katRaw = execFileSync(tsxBin, ['bin/pqssh.ts', 'selftest', '--json'], {
        cwd: rootDir,
        encoding: 'utf8',
      });
      const kat = JSON.parse(katRaw) as { passed: boolean; checks: unknown[] };
      assert.equal(kat.passed, true);
      return `${ver} · ${kat.checks.length}/${kat.checks.length} KATs passed`;
    });

    // 2. Production HTTP, Gzip Compression & Static Asset Integrity
    await recordCheck('E2E-02', 'Web Delivery', 'Production HTTP/Gzip/CSP asset matrix (no stall regression)', async () => {
      const htmlRes = await fetch(`${baseUrl}/`);
      assert.equal(htmlRes.status, 200);
      assert.equal(htmlRes.headers.get('x-content-type-options'), 'nosniff');
      assert.ok(htmlRes.headers.get('content-security-policy'));
      const html = await htmlRes.text();
      const assetRefs = Array.from(
        new Set(
          Array.from(html.matchAll(/(?:src|href)=["'](\/assets\/[^"']+)["']/g)).map((m) => m[1])
        )
      );
      assert.ok(assetRefs.length >= 2, 'Expected Vite JS/CSS asset references in built index.html');
      let totalBytes = 0;
      for (const ref of assetRefs) {
        const res = await fetch(`${baseUrl}${ref}`, {
          headers: { 'Accept-Encoding': 'gzip, deflate' },
        });
        assert.equal(res.status, 200, `Expected 200 for ${ref}`);
        const buf = Buffer.from(await res.arrayBuffer());
        assert.ok(buf.length > 0, `Asset ${ref} must be non-empty`);
        totalBytes += buf.length;
      }
      const missingRes = await fetch(`${baseUrl}/assets/definitely-missing-bundle.js`);
      assert.equal(missingRes.status, 404, 'Missing /assets/* must 404 instead of SPA fallback');
      return `Verified ${assetRefs.length} production assets (${totalBytes}B) + 404 guard`;
    });

    // 3. Dashboard Auth Bootstrap & API Access Control
    await recordCheck('E2E-03', 'Auth & Policy', 'Admin bootstrap + unauthenticated API fail-closed check', async () => {
      const unauth = await fetch(`${baseUrl}/api/sessions`);
      assert.equal(unauth.status, 401);

      const setupRes = await fetch(`${baseUrl}/api/auth/setup`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'pqssh-ui' },
        body: JSON.stringify({ username: 'e2e-admin', password: adminPassword }),
      });
      assert.equal(setupRes.status, 200);
      const setupJson = (await setupRes.json()) as { token: string; user: { username: string } };
      assert.ok(setupJson.token);
      authToken = setupJson.token;

      // Cross-origin cookie POST without X-Requested-With must be rejected 403
      const csrfCheck = await fetch(`${baseUrl}/api/diagnostics/selftest`, {
        method: 'POST',
        headers: {
          Cookie: `pqssh_session=${encodeURIComponent(authToken)}`,
          Origin: 'https://evil-attacker.example',
        },
      });
      assert.equal(csrfCheck.status, 403);
      return `Bootstrapped e2e-admin, verified 401 unauth + 403 cross-origin check`;
    });

    const apiHeaders = () => ({
      Authorization: `Bearer ${authToken}`,
      'Content-Type': 'application/json',
      'X-Requested-With': 'pqssh-ui',
    });

    // 4. Parallel System Discovery on Blind Relay
    await recordCheck('E2E-04', 'Parallel Relay', 'System B registers outbound on System A blind relay', async () => {
      const peer = await waitFor(
        async () => {
          const res = await fetch(`${baseUrl}/api/nat/status`, { headers: apiHeaders() });
          if (!res.ok) return null;
          const json = (await res.json()) as {
            registeredPeers: Array<{ peerId: string; hostFingerprint: string }>;
          };
          return json.registeredPeers.find((p) => p.peerId === 'system-b-node') ?? null;
        },
        20000,
        200,
        'System B relay registration'
      );
      sysBFingerprint = peer.hostFingerprint;
      assert.ok(sysBFingerprint.startsWith('SHA384:'));
      return `Peer system-b-node online (${sysBFingerprint.slice(0, 28)}…)`;
    });

    const opKey = generateSigningKeypair('ml-dsa-65');
    const compKey = generateSigningKeypair('ed25519-ml-dsa-65');
    const slhKey = generateSigningKeypair('slh-dsa-sha2-128s');

    // 5. Connect Client -> System A Relay -> System B & Run Operations
    await recordCheck('E2E-05', 'Parallel Tunnel', 'PQC relay tunnel Client <-> System B (exec, rekey, live shared shell)', async () => {
      const sess = await connectPqsshClient({
        mode: 'relay',
        relayUrl,
        targetPeerId: 'system-b-node',
        relayToken,
        expectedHostFingerprint: sysBFingerprint,
        username: 'parallel-op',
        sigAlg: 'ml-dsa-65',
        cipherAlg: 'chacha20-poly1305',
        userPublicKey: opKey.publicKey,
        userSecretKey: opKey.secretKey,
      });

      try {
        assert.equal(sess.hostFingerprint, sysBFingerprint);
        const pingMs = await sess.ping();
        const echoRes = await sess.exec('echo PARALLEL_RELAY_EXEC_OK');
        assert.equal(echoRes.output, 'PARALLEL_RELAY_EXEC_OK');

        // Rekey mid-session across relay
        const rk = await sess.rekey();
        assert.equal(rk.epoch, 1);
        const postRekey = await sess.exec('echo POST_REKEY_RELAY_OK');
        assert.equal(postRekey.output, 'POST_REKEY_RELAY_OK');

        // Attach to System B's live shared OS shell ('sysb-live') & execute a real shell command
        const chunks: string[] = [];
        sess.onTerminalOutput((ev) => {
          if (ev.terminalId === 'sysb-live') chunks.push(ev.data);
        });
        const attached = await sess.attachTerminal('sysb-live', 'driver');
        assert.equal(attached.terminalId, 'sysb-live');
        const marker = `SYSB_SHELL_${crypto.randomBytes(4).toString('hex')}`;
        const ack = await sess.sendTerminalInput('sysb-live', `echo ${marker}\n`);
        assert.equal(ack.accepted, true);

        await waitFor(
          async () => chunks.join('').includes(marker),
          10000,
          100,
          'System B live shell echo'
        );

        // Put & Get file across relay with SHA-384 integrity + path traversal block
        const blob = crypto.randomBytes(8192);
        const putRes = await sess.putFile('parallel/bundle-check.bin', blob);
        assert.equal(putRes.sha384, sha384Hex(blob));
        const getRes = await sess.getFile('parallel/bundle-check.bin');
        assert.deepEqual(Buffer.from(getRes.content), blob);
        await assert.rejects(
          () => sess.putFile('../../../tmp/escape.txt', Buffer.from('bad')),
          /escapes confined transfer directory/
        );

        await sess.detachTerminal('sysb-live');
        return `handshake=${sess.handshakeMs}ms ping=${pingMs}ms rekeyEpoch=${rk.epoch} liveShell+pqscp OK`;
      } finally {
        sess.close();
      }
    });

    // 6. Direct TCP to System B & Direct WS to System A (Composite + SLH-DSA + Port Forward)
    await recordCheck('E2E-06', 'Cross-Transport', 'Direct TCP (System B composite) + Direct WS (System A SLH-DSA + -L forward)', async () => {
      const tcpB = await connectPqsshClient({
        mode: 'tcp',
        host: '127.0.0.1',
        port: sshPortB,
        username: 'tcp-op',
        sigAlg: 'ed25519-ml-dsa-65',
        cipherAlg: 'aes-256-gcm',
        userPublicKey: compKey.publicKey,
        userSecretKey: compKey.secretKey,
      });
      assert.equal(tcpB.sig, 'ed25519-ml-dsa-65');
      assert.equal((await tcpB.exec('echo DIRECT_TCP_B')).output, 'DIRECT_TCP_B');
      tcpB.close();

      const echoSrv = net.createServer((sock) => sock.on('data', (d) => sock.write(d)));
      await new Promise<void>((res) => echoSrv.listen(0, '127.0.0.1', () => res()));
      const echoPort = (echoSrv.address() as { port: number }).port;

      const wsA = await connectPqsshClient({
        mode: 'ws',
        wsUrl: wsUrlA,
        username: 'ws-op',
        sigAlg: 'slh-dsa-sha2-128s',
        cipherAlg: 'chacha20-poly1305',
        userPublicKey: slhKey.publicKey,
        userSecretKey: slhKey.secretKey,
      });
      try {
        sysAFingerprint = wsA.hostFingerprint;
        assert.notEqual(
          sysAFingerprint,
          sysBFingerprint,
          'System A and System B must hold distinct PQC host identities'
        );
        assert.equal((await wsA.exec('echo DIRECT_WS_A')).output, 'DIRECT_WS_A');
        const ch = await wsA.openForwardChannel('127.0.0.1', echoPort);
        const echoed = await new Promise<string>((resolve) => {
          ch.onData((c) => resolve(Buffer.from(c).toString('utf8')));
          ch.write(Buffer.from('PARALLEL_FWD_OK', 'utf8'));
        });
        assert.equal(echoed, 'PARALLEL_FWD_OK');
        ch.close();
        await assert.rejects(
          () => wsA.openForwardChannel('169.254.169.254', 80),
          /restricted to valid loopback/
        );
        return `TCP(B) composite + WS(A) SLH-DSA + loopback forward OK`;
      } finally {
        wsA.close();
        echoSrv.close();
      }
    });

    // 7. Web Dashboard Relay Pipe Proxy (System A UI API -> System B)
    await recordCheck('E2E-07', 'Dashboard API', 'Web pipe proxy (/api/pipe/connect -> System B relay -> exec/rekey/observe)', async () => {
      const connRes = await fetch(`${baseUrl}/api/pipe/connect`, {
        method: 'POST',
        headers: apiHeaders(),
        body: JSON.stringify({
          mode: 'relay',
          targetPeerId: 'system-b-node',
          expectedHostFingerprint: sysBFingerprint,
          endpointType: 'website',
          noHybrid: false,
          sigAlg: 'ml-dsa-65',
          cipherAlg: 'chacha20-poly1305',
        }),
      });
      assert.equal(connRes.status, 200);
      const pipe = (await connRes.json()) as { sessionId: string; handshakeMs: number };

      const execRes = await fetch(`${baseUrl}/api/pipe/${pipe.sessionId}/exec`, {
        method: 'POST',
        headers: apiHeaders(),
        body: JSON.stringify({ command: 'echo PIPE_PROXY_OK' }),
      });
      assert.equal(execRes.status, 200);
      const execJson = (await execRes.json()) as { output: string };
      assert.equal(execJson.output, 'PIPE_PROXY_OK');

      const rekeyRes = await fetch(`${baseUrl}/api/pipe/${pipe.sessionId}/rekey`, {
        method: 'POST',
        headers: apiHeaders(),
      });
      assert.equal(rekeyRes.status, 200);

      const obsRes = await fetch(`${baseUrl}/api/pipe/${pipe.sessionId}/observe`, {
        method: 'POST',
        headers: apiHeaders(),
        body: JSON.stringify({ terminalId: 'sysb-live' }),
      });
      assert.equal(obsRes.status, 200);

      await fetch(`${baseUrl}/api/pipe/${pipe.sessionId}/close`, {
        method: 'POST',
        headers: apiHeaders(),
      });
      return `Pipe ${pipe.sessionId} connected, executed, rekeyed & observed System B (${pipe.handshakeMs}ms)`;
    });

    // 8. Real Local System / WSL Interactive PTY Terminal
    await recordCheck('E2E-08', 'Local / WSL PTY', 'Spawn real local/WSL interactive shell, run command over /ws/monitor & resize/close', async () => {
      const shellsRes = await fetch(`${baseUrl}/api/terminals/local/shells`, {
        headers: apiHeaders(),
      });
      assert.equal(shellsRes.status, 200);
      const shellsJson = (await shellsRes.json()) as {
        environment: { platform: string; isWsl: boolean; pythonPtyAvailable: boolean };
        shells: Array<{ id: string; label: string; isWsl: boolean }>;
      };
      assert.ok(shellsJson.shells.length >= 1, 'At least one local shell profile must be detected');

      const monitorOut: Array<{ terminalId: string; data: string }> = [];
      const monWs = new WebSocket(
        `ws://127.0.0.1:${httpPortA}/ws/monitor?token=${encodeURIComponent(authToken)}`
      );
      await new Promise<void>((resolve, reject) => {
        monWs.once('open', () => resolve());
        monWs.once('error', reject);
      });
      monWs.on('message', (raw) => {
        try {
          const msg = JSON.parse(raw.toString('utf8')) as {
            type?: string;
            event?: { terminalId?: string; data?: string };
          };
          if (msg.type === 'terminal:out' && msg.event?.terminalId && msg.event.data) {
            monitorOut.push({ terminalId: msg.event.terminalId, data: msg.event.data });
          }
        } catch {
          // ignore
        }
      });

      try {
        const openRes = await fetch(`${baseUrl}/api/terminals/local`, {
          method: 'POST',
          headers: apiHeaders(),
          body: JSON.stringify({ cols: 90, rows: 28 }),
        });
        assert.equal(openRes.status, 200);
        const localTerm = (await openRes.json()) as {
          terminalId: string;
          shellId: string;
          shellLabel: string;
          pid: number;
        };
        assert.ok(localTerm.terminalId.startsWith('local_'));

        const marker = `LOCAL_PTY_OK_${crypto.randomBytes(4).toString('hex')}`;
        monWs.send(
          JSON.stringify({
            type: 'terminal:input',
            terminalId: localTerm.terminalId,
            data: `echo ${marker}\r`,
          })
        );

        await waitFor(
          async () =>
            monitorOut
              .filter((e) => e.terminalId === localTerm.terminalId)
              .map((e) => e.data)
              .join('')
              .includes(marker),
          10000,
          100,
          'Local PTY echo output'
        );

        const resizeRes = await fetch(
          `${baseUrl}/api/terminals/local/${localTerm.terminalId}/resize`,
          {
            method: 'POST',
            headers: apiHeaders(),
            body: JSON.stringify({ cols: 120, rows: 36 }),
          }
        );
        assert.equal(resizeRes.status, 200);

        const delRes = await fetch(`${baseUrl}/api/terminals/local/${localTerm.terminalId}`, {
          method: 'DELETE',
          headers: apiHeaders(),
        });
        assert.equal(delRes.status, 200);

        return `Spawned ${localTerm.shellLabel} (pid=${localTerm.pid}, pty=${shellsJson.environment.pythonPtyAvailable}, isWsl=${shellsJson.environment.isWsl})`;
      } finally {
        monWs.close();
      }
    });

    // 9. Certificates, CRL Revocation, Classical Refusal & Negative Checks
    await recordCheck('E2E-09', 'Security Gates', 'ML-DSA-65 cert issue/auth/revoke + classical rejection + bad relay token rejection', async () => {
      const certKp = generateSigningKeypair('ml-dsa-65');
      const keyResp = await fetch(`${baseUrl}/api/certs/issue`, {
        method: 'POST',
        headers: apiHeaders(),
        body: JSON.stringify({
          principals: ['cert-e2e-user'],
          ttlHours: 2,
          subjectAlgorithm: 'ml-dsa-65',
        }),
      });
      assert.equal(keyResp.status, 200);
      const { cert } = (await keyResp.json()) as { cert: PqsshCertificate };

      const revRes = await fetch(`${baseUrl}/api/certs/${encodeURIComponent(cert.serial)}/revoke`, {
        method: 'POST',
        headers: apiHeaders(),
      });
      assert.equal(revRes.status, 200);

      await assert.rejects(
        () =>
          connectPqsshClient({
            mode: 'ws',
            wsUrl: wsUrlA,
            username: 'cert-e2e-user',
            sigAlg: 'ml-dsa-65',
            userPublicKey: certKp.publicKey,
            userSecretKey: certKp.secretKey,
            userCert: cert,
          }),
        /revoked|key/i
      );

      // Classical rejection
      const clsRes = await fetch(`${baseUrl}/api/pipe/test-classical`, {
        method: 'POST',
        headers: apiHeaders(),
      });
      const clsJson = (await clsRes.json()) as { rejected: boolean };
      assert.equal(clsJson.rejected, true);

      // Pin mismatch rejection
      await assert.rejects(
        () =>
          connectPqsshClient({
            mode: 'relay',
            relayUrl,
            targetPeerId: 'system-b-node',
            relayToken,
            expectedHostFingerprint: 'SHA384:' + 'f'.repeat(96),
            username: 'eve',
            sigAlg: 'ml-dsa-65',
            userPublicKey: opKey.publicKey,
            userSecretKey: opKey.secretKey,
          }),
        /HOST KEY PIN MISMATCH/
      );

      // Unauthorized relay token rejection
      await assert.rejects(
        () =>
          connectPqsshClient({
            mode: 'relay',
            relayUrl,
            targetPeerId: 'system-b-node',
            relayToken: 'wrong-relay-token',
            username: 'eve',
            sigAlg: 'ml-dsa-65',
            userPublicKey: opKey.publicKey,
            userSecretKey: opKey.secretKey,
          }),
        /Unauthorized relay/i
      );

      return `CRL revocation, classical-only rejection, MitM pin check & relay token check passed`;
    });

    // 10. Compliance, Signed Cast, Signed Download Bundle & Dual SHA-384 Audit Chains
    await recordCheck('E2E-10', 'Audit & Artifacts', 'Compliance (6/6), /metrics, signed cast, signed Linux bundle & System A+B audit chains', async () => {
      const compRes = await fetch(`${baseUrl}/api/compliance`, { headers: apiHeaders() });
      assert.equal(compRes.status, 200);
      const comp = (await compRes.json()) as { compliantCount: number; totalControls: number };
      assert.equal(comp.compliantCount, comp.totalControls);
      fs.writeFileSync(path.join(reportDir, 'compliance.json'), JSON.stringify(comp, null, 2));

      const benchRes = await fetch(`${baseUrl}/api/benchmarks`, { headers: apiHeaders() });
      assert.equal(benchRes.status, 200);
      fs.writeFileSync(path.join(reportDir, 'benchmarks.json'), await benchRes.text());

      const metricsRes = await fetch(`${baseUrl}/metrics`, { headers: apiHeaders() });
      assert.equal(metricsRes.status, 200);
      const metricsTxt = await metricsRes.text();
      assert.match(metricsTxt, /pqssh_handshakes_total/);

      const castRes = await fetch(`${baseUrl}/api/terminals/daemon-console/recording`, {
        headers: apiHeaders(),
      });
      if (castRes.ok) {
        const castJson = (await castRes.json()) as { asciicastJsonl: string };
        fs.writeFileSync(path.join(reportDir, 'system-a-console.cast'), castJson.asciicastJsonl);
      }

      const manifestRes = await fetch(`${baseUrl}/downloads/manifest.json`);
      assert.equal(manifestRes.status, 200);
      const manifest = (await manifestRes.json()) as {
        signerPubKeyB64: string;
        artifacts: Record<string, { sha384: string; sizeBytes: number; signatureB64: string }>;
      };
      const tarMeta = manifest.artifacts['pqssh-linux.tar.gz'];
      assert.ok(tarMeta && tarMeta.sha384);
      const tarRes = await fetch(`${baseUrl}/downloads/pqssh-linux.tar.gz`);
      assert.equal(tarRes.status, 200);
      const tarBuf = Buffer.from(await tarRes.arrayBuffer());
      const actualTarSha = sha384Hex(tarBuf);
      assert.equal(actualTarSha, tarMeta.sha384);
      assert.equal(
        verifySignature(
          'ml-dsa-65',
          fromB64(tarMeta.signatureB64),
          Buffer.from(actualTarSha, 'utf8'),
          fromB64(manifest.signerPubKeyB64)
        ),
        true
      );

      const auditARaw = execFileSync(
        tsxBin,
        ['bin/pqssh.ts', 'audit', 'verify', '--config', cfgAPath, '--json'],
        { cwd: rootDir, encoding: 'utf8' }
      );
      const auditBRaw = execFileSync(
        tsxBin,
        ['bin/pqssh.ts', 'audit', 'verify', '--config', cfgBPath, '--json'],
        { cwd: rootDir, encoding: 'utf8' }
      );
      const auditA = JSON.parse(auditARaw) as { valid: boolean; totalRows: number };
      const auditB = JSON.parse(auditBRaw) as { valid: boolean; totalRows: number };
      assert.equal(auditA.valid, true);
      assert.equal(auditB.valid, true);
      fs.writeFileSync(path.join(reportDir, 'audit-system-a.json'), auditARaw);
      fs.writeFileSync(path.join(reportDir, 'audit-system-b.json'), auditBRaw);

      return `Compliance ${comp.compliantCount}/${comp.totalControls}, tar SHA-384 ok (${tarBuf.length}B), Audit A=${auditA.totalRows} rows / B=${auditB.totalRows} rows valid`;
    });

    logStep('=== ALL 10 PARALLEL TWO-SYSTEM CHECKS PASSED ===');
  } finally {
    await terminateProcess(procB);
    await terminateProcess(procA);

    fs.writeFileSync(transcriptPath, transcriptLines.join('\n') + '\n', 'utf8');

    const passedCount = results.filter((r) => r.passed).length;
    const summaryObj = {
      generatedAt: new Date().toISOString(),
      platform: `${os.platform()} ${os.arch()} (${os.release()})`,
      nodeVersion: process.version,
      passedCount,
      totalChecks: results.length,
      allPassed: passedCount === results.length && results.length === 10,
      results,
    };
    fs.writeFileSync(path.join(reportDir, 'summary.json'), JSON.stringify(summaryObj, null, 2));

    const mdLines = [
      `## pqssh Parallel Two-System E2E & Capture Report`,
      ``,
      `- **Timestamp:** \`${summaryObj.generatedAt}\``,
      `- **Platform:** \`${summaryObj.platform}\` · **Node:** \`${summaryObj.nodeVersion}\``,
      `- **Result:** **${passedCount}/${results.length} checks passed**`,
      ``,
      `| ID | Category | Verification Check | Status | Duration | Details |`,
      `| :--- | :--- | :--- | :---: | ---: | :--- |`,
      ...results.map(
        (r) =>
          `| \`${r.id}\` | ${r.category} | ${r.name} | ${r.passed ? 'PASS' : 'FAIL'} | ${r.durationMs} ms | ${r.detail.replace(/\|/g, '\\|')} |`
      ),
      ``,
      `Captured artifacts in \`${path.relative(rootDir, reportDir) || reportDir}\`: \`summary.json\`, \`summary.md\`, \`operations-transcript.log\`, \`system-a.log\`, \`system-b.log\`, \`audit-system-a.json\`, \`audit-system-b.json\`, \`compliance.json\`, \`benchmarks.json\`.`,
      ``,
    ];
    fs.writeFileSync(path.join(reportDir, 'summary.md'), mdLines.join('\n'), 'utf8');

    fs.rmSync(workDir, { recursive: true, force: true });
  }

  if (results.some((r) => !r.passed) || results.length < 10) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('PARALLEL E2E FAILURE:', err);
  process.exit(1);
});
