import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { WebSocket } from 'ws';
import { verifyPqcCertificate } from '../src/core/certs.ts';
import {
  computeFingerprint,
  computeX25519SharedSecret,
  decapsulateMlKem768,
  decryptPrivateKeyAtRest,
  deriveSessionKeys,
  encapsulateMlKem768,
  encryptPrivateKeyAtRest,
  fromB64,
  generateMlKem768Keypair,
  generateSigningKeypair,
  generateX25519Keypair,
  padPlaintextFrame,
  runCryptoSelfTests,
  sha384Hex,
  signMessage,
  unpadPlaintextFrame,
  verifySignature,
} from '../src/core/crypto.ts';
import { PqsshDaemon } from '../src/core/daemon.ts';
import { probeStunEndpoint } from '../src/core/nat.ts';
import { DEFAULT_CONFIG, evaluatePolicyNegotiation, saveConfig } from '../src/core/policy.ts';
import { connectPqsshClient } from '../src/core/protocol.ts';
import { redactSecrets } from '../src/core/terminal-hub.ts';

async function runTests() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqssh-test-'));
  console.log('Running pqssh test suite in', tmpDir);

  // 1. Unit Test: Pure ML-KEM-768 & Hybrid X25519+ML-KEM-768 Combiner + HKDF-SHA-384
  {
    const mlKem = generateMlKem768Keypair();
    const enc = encapsulateMlKem768(mlKem.publicKey);
    const dec = decapsulateMlKem768(enc.cipherText, mlKem.secretKey);
    assert.deepEqual(Buffer.from(enc.sharedSecret), Buffer.from(dec), 'ML-KEM-768 shared secret must match');

    const aX = generateX25519Keypair();
    const bX = generateX25519Keypair();
    const ssA = computeX25519SharedSecret(aX.privateKey, bX.publicKey);
    const ssB = computeX25519SharedSecret(bX.privateKey, aX.publicKey);
    assert.deepEqual(Buffer.from(ssA), Buffer.from(ssB), 'X25519 shared secret must match');

    const transcriptHash = crypto.createHash('sha384').update('test-transcript').digest();
    const keysClient = deriveSessionKeys({
      kemAlg: 'x25519-ml-kem-768',
      mlKemSharedSecret: enc.sharedSecret,
      x25519SharedSecret: ssA,
      transcriptHash: new Uint8Array(transcriptHash),
    });
    const keysServer = deriveSessionKeys({
      kemAlg: 'x25519-ml-kem-768',
      mlKemSharedSecret: dec,
      x25519SharedSecret: ssB,
      transcriptHash: new Uint8Array(transcriptHash),
    });
    assert.equal(keysClient.sessionIdBinding, keysServer.sessionIdBinding, 'Hybrid HKDF-SHA-384 combiner must match');
    assert.equal(keysClient.c2sKey.length, 32, 'AEAD key must be 256-bit');
    console.log('PASS [1/9]: ML-KEM-768 + X25519 hybrid combiner & HKDF-SHA-384');
  }

  // 2. Unit Test: Argon2id + AES-256-GCM key storage at rest + ML-DSA-65 / SLH-DSA signatures
  {
    const dsa = generateSigningKeypair('ml-dsa-65');
    const envelope = await encryptPrivateKeyAtRest({
      algorithm: 'ml-dsa-65',
      publicKey: dsa.publicKey,
      secretKey: dsa.secretKey,
      passphrase: 'unit-test-strong-passphrase',
    });
    const recovered = await decryptPrivateKeyAtRest(envelope, 'unit-test-strong-passphrase');
    assert.deepEqual(Buffer.from(recovered), Buffer.from(dsa.secretKey), 'Argon2id wrapped secret key must decrypt identically');

    const msg = Buffer.from('pqssh-auth-challenge', 'utf8');
    const sig = signMessage('ml-dsa-65', msg, recovered);
    assert.equal(verifySignature('ml-dsa-65', sig, msg, dsa.publicKey), true, 'ML-DSA-65 signature must verify');
    console.log('PASS [2/9]: Argon2id + AES-256-GCM at-rest key wrapping & ML-DSA-65 signing');
  }

  // 3. Unit Test: Policy Engine (no-hybrid, classical-only rejection)
  {
    const pureRes = evaluatePolicyNegotiation(DEFAULT_CONFIG.crypto, {
      offeredKems: ['x25519-ml-kem-768', 'ml-kem-768'],
      offeredSigs: ['ml-dsa-65'],
      offeredCiphers: ['chacha20-poly1305'],
      clientNoHybrid: true,
    });
    assert.equal(pureRes.accepted, true);
    assert.equal(pureRes.kem, 'ml-kem-768');
    assert.equal(pureRes.hybridMode, false);

    const classicalRejected = evaluatePolicyNegotiation(DEFAULT_CONFIG.crypto, {
      offeredKems: ['curve25519-sha256'],
      offeredSigs: ['ssh-ed25519'],
      offeredCiphers: ['aes-256-gcm'],
      clientAllowClassical: true,
    });
    assert.equal(classicalRejected.accepted, false, 'Classical-only handshake must be rejected by default');
    assert.equal(classicalRejected.policyException, true);
    console.log('PASS [3/9]: Policy engine enforces pure PQC (--no-hybrid) and blocks classical-only offers');
  }

  // 4. Unit Test: Constant-cell AEAD packet padding & chaff framing
  {
    const pt = Buffer.from('{"kind":"EXEC","command":"whoami"}', 'utf8');
    const p1 = padPlaintextFrame(pt, 'msg', 1024);
    const p2 = padPlaintextFrame(pt, 'msg', 1024);
    assert.equal(p1.length, 1024, 'Padded frame must quantize to exact 1024-byte cell');
    assert.equal(p2.length, 1024);
    assert.notDeepEqual(Buffer.from(p1), Buffer.from(p2), 'CSPRNG padding bytes must differ per packet');

    const u1 = unpadPlaintextFrame(p1);
    assert.equal(u1.kind, 'msg');
    assert.deepEqual(Buffer.from(u1.payload), pt);

    const chaff = padPlaintextFrame(crypto.randomBytes(64), 'chaff', 1024);
    assert.equal(chaff.length, 1024);
    const uChaff = unpadPlaintextFrame(chaff);
    assert.equal(uChaff.kind, 'chaff');
    console.log('PASS [4/9]: Constant-size AEAD packet padding, CSPRNG variance & chaff framing');
  }

  // 5-9. Integration Tests: TCP, WS, STUN, UDP-P2P, Blind Relay, Policy Exception & Hash Chain
  const cfgPath = path.join(tmpDir, 'pqssh.toml');
  const cfg = structuredClone(DEFAULT_CONFIG);
  cfg.daemon.data_dir = tmpDir;
  cfg.daemon.key_dir = path.join(tmpDir, 'keys');
  cfg.audit.sqlite_path = path.join(tmpDir, 'pqssh.db');
  cfg.audit.log_to_stdout_json = false;
  cfg.obfuscation = {
    enabled: true,
    constant_packet_bytes: 1024,
    chaff_interval_ms: 150,
    timing_jitter_ms: 5,
    pad_handshake: true,
  };
  saveConfig(cfg, cfgPath);

  const daemon = new PqsshDaemon(cfgPath);
  await daemon.initHostKeys();
  const tcpPort = await daemon.startTcpListener(0, '127.0.0.1');
  const stunPort = await daemon.startStunListener(0, '127.0.0.1');
  const udpP2pPort = await daemon.startUdpP2pListener(0, '127.0.0.1');

  const httpServer = http.createServer();
  daemon.attachWebSocketServers(httpServer);
  await new Promise<void>((res) => httpServer.listen(0, '127.0.0.1', () => res()));
  const wsPort = (httpServer.address() as { port: number }).port;

  try {
    // 5a. Pure ML-KEM-768 + ML-DSA-65 over TCP loopback
    const userDsa = generateSigningKeypair('ml-dsa-65');
    const tcpSession = await connectPqsshClient({
      mode: 'tcp',
      host: '127.0.0.1',
      port: tcpPort,
      username: 'alice',
      noHybrid: true,
      sigAlg: 'ml-dsa-65',
      userPublicKey: userDsa.publicKey,
      userSecretKey: userDsa.secretKey,
    });
    assert.equal(tcpSession.kem, 'ml-kem-768');
    assert.equal(tcpSession.sig, 'ml-dsa-65');
    const execOut = await tcpSession.exec('echo pqc-verified');
    assert.equal(execOut.output, 'pqc-verified');
    tcpSession.close();

    // 5b. Hybrid X25519 + ML-KEM-768 + SLH-DSA-SHA2-128s over WebSocket gateway (/pqssh)
    const userSlh = generateSigningKeypair('slh-dsa-sha2-128s');
    let terminatedByAdmin = false;
    const wsSession = await connectPqsshClient({
      mode: 'ws',
      wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
      username: 'bob',
      noHybrid: false,
      sigAlg: 'slh-dsa-sha2-128s',
      cipherAlg: 'aes-256-gcm',
      userPublicKey: userSlh.publicKey,
      userSecretKey: userSlh.secretKey,
      onTerminated: () => {
        terminatedByAdmin = true;
      },
    });
    assert.equal(wsSession.sig, 'slh-dsa-sha2-128s');
    assert.equal(wsSession.cipher, 'aes-256-gcm');

    const killed = daemon.terminateSession(wsSession.sessionId, 'admin');
    assert.equal(killed, true);
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(terminatedByAdmin, true, 'Remote client must receive termination notice');
    console.log('PASS [5/9]: Loopback TCP (ML-KEM-768 + ML-DSA-65) & WebSocket (SLH-DSA + live kill)');

    // 6. STUN NAT Probe + UDP P2P Hole-Punched PQC Tunnel
    const stunRes = await probeStunEndpoint('127.0.0.1', stunPort, 2000);
    assert.equal(stunRes.reachable, true, 'STUN UDP server must respond to binding probe');
    assert.ok(stunRes.observedPort > 0);

    const udpSession = await connectPqsshClient({
      mode: 'udp-p2p',
      host: '127.0.0.1',
      port: udpP2pPort,
      username: 'nat-peer',
      noHybrid: true,
      sigAlg: 'ml-dsa-65',
      userPublicKey: userDsa.publicKey,
      userSecretKey: userDsa.secretKey,
      obfuscation: { enabled: true, constantPacketBytes: 1024, chaffIntervalMs: 0, timingJitterMs: 5 },
    });
    const udpPing = await udpSession.exec('ping');
    assert.equal(udpPing.output, 'PONG (PQC-AEAD verified)');
    udpSession.close();
    await new Promise((r) => setTimeout(r, 50));

    // Verify daemon UDP P2P listener survived the first client closing
    const udpSession2 = await connectPqsshClient({
      mode: 'udp-p2p',
      host: '127.0.0.1',
      port: udpP2pPort,
      username: 'nat-peer-2',
      noHybrid: true,
      sigAlg: 'ml-dsa-65',
      userPublicKey: userDsa.publicKey,
      userSecretKey: userDsa.secretKey,
      obfuscation: { enabled: true, constantPacketBytes: 1024, chaffIntervalMs: 0, timingJitterMs: 5 },
    });
    const udpOut2 = await udpSession2.exec('whoami');
    assert.equal(udpOut2.output, 'nat-peer-2');
    udpSession2.close();
    console.log('PASS [6/9]: STUN NAT binding probe & chunked UDP P2P hole-punched PQC-SSH sessions');

    // 7. Blind Ciphertext WebSocket Relay (/pqssh-relay) + Cover Chaff Injection
    await daemon.registerWithRelay(`ws://127.0.0.1:${wsPort}/pqssh-relay`, 'nat-host-node');
    const relayPeers = daemon.relayCoordinator.listPeers();
    assert.ok(relayPeers.some((p) => p.peerId === 'nat-host-node'));

    const relaySession = await connectPqsshClient({
      mode: 'relay',
      relayUrl: `ws://127.0.0.1:${wsPort}/pqssh-relay`,
      targetPeerId: 'nat-host-node',
      username: 'relay-op',
      noHybrid: false,
      sigAlg: 'ml-dsa-65',
      userPublicKey: userDsa.publicKey,
      userSecretKey: userDsa.secretKey,
      obfuscation: {
        enabled: true,
        constantPacketBytes: 1024,
        chaffIntervalMs: 80,
        timingJitterMs: 5,
      },
    });
    assert.equal(relaySession.obfuscation.enabled, true);
    await new Promise((r) => setTimeout(r, 220));
    assert.ok(relaySession.obfuscation.chaffPacketsSent >= 1, 'Client must transmit AEAD cover chaff frames');
    const relayExec = await relaySession.exec('echo through-blind-relay');
    assert.equal(relayExec.output, 'through-blind-relay');
    relaySession.close();
    console.log('PASS [7/9]: Blind ciphertext relay (/pqssh-relay) & AEAD cover-traffic chaff injection');

    // 8. Classical-only refusal creates policy_exception audit event
    await assert.rejects(
      () =>
        connectPqsshClient({
          mode: 'ws',
          wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
          username: 'eve',
          forceClassicalOnly: true,
          userPublicKey: userDsa.publicKey,
          userSecretKey: userDsa.secretKey,
        }),
      /POLICY_REJECTED/
    );
    const exceptions = daemon.store.queryAuditLogs({ eventType: 'policy_exception' });
    assert.ok(exceptions.length >= 1, 'policy_exception audit row must be recorded');
    console.log('PASS [8/9]: Classical-only connection refused & logged as policy_exception');

    // 9. Audit SHA-384 Hash Chain verification & Tamper Detection
    const validCheck = daemon.store.verifyAuditChain();
    assert.equal(validCheck.valid, true);
    assert.ok(validCheck.totalRows >= 6);

    daemon.store.db.prepare("UPDATE audit_logs SET peer = 'tampered-host' WHERE seq = 2").run();
    const tamperedCheck = daemon.store.verifyAuditChain();
    assert.equal(tamperedCheck.valid, false);
    assert.equal(tamperedCheck.brokenAtSeq, 2);
    console.log('PASS [9/12]: Audit SHA-384 hash chain verifies intact and detects row tampering');

    // 10. Authorized client key allowlisting (enforce_authorized_keys)
    daemon.config.crypto.enforce_authorized_keys = true;
    const unlistedUser = generateSigningKeypair('ml-dsa-65');
    await assert.rejects(
      () =>
        connectPqsshClient({
          mode: 'ws',
          wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
          username: 'carol',
          noHybrid: true,
          sigAlg: 'ml-dsa-65',
          userPublicKey: unlistedUser.publicKey,
          userSecretKey: unlistedUser.secretKey,
        }),
      /key not authorized/
    );

    const carolFp = computeFingerprint(unlistedUser.publicKey);
    daemon.store.addAuthorizedKey({
      fingerprint: carolFp,
      label: 'carol-laptop',
      username: 'carol',
      algorithm: 'ml-dsa-65',
      addedBy: 'test-suite',
    });
    const carolSession = await connectPqsshClient({
      mode: 'ws',
      wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
      username: 'carol',
      noHybrid: true,
      sigAlg: 'ml-dsa-65',
      userPublicKey: unlistedUser.publicKey,
      userSecretKey: unlistedUser.secretKey,
    });
    assert.equal(carolSession.userFingerprint, carolFp);
    carolSession.close();
    daemon.config.crypto.enforce_authorized_keys = false;
    console.log('PASS [10/12]: Authorized client key allowlisting blocks unlisted keys & permits pinned keys');

    // 11. Client host fingerprint pinning rejects MitM mismatch before ML-KEM
    const daemonHostFp = computeFingerprint(daemon.getHostKey('ml-dsa-65').publicKey);
    await assert.rejects(
      () =>
        connectPqsshClient({
          mode: 'ws',
          wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
          username: 'alice',
          noHybrid: true,
          sigAlg: 'ml-dsa-65',
          expectedHostFingerprint: 'SHA384:' + '0'.repeat(96),
          userPublicKey: userDsa.publicKey,
          userSecretKey: userDsa.secretKey,
        }),
      /HOST KEY PIN MISMATCH/
    );
    const pinnedSession = await connectPqsshClient({
      mode: 'ws',
      wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
      username: 'alice',
      noHybrid: true,
      sigAlg: 'ml-dsa-65',
      expectedHostFingerprint: daemonHostFp,
      userPublicKey: userDsa.publicKey,
      userSecretKey: userDsa.secretKey,
    });
    assert.equal(pinnedSession.hostFingerprint, daemonHostFp);
    pinnedSession.close();
    console.log('PASS [11/12]: Client host fingerprint pinning blocks mismatched keys');

    // 12. Blind relay rejects forged PQC registration signatures and enforces PQSSH_RELAY_TOKEN
    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(`ws://127.0.0.1:${wsPort}/pqssh-relay`);
      ws.once('error', reject);
      ws.once('open', () => {
        ws.send(
          JSON.stringify({
            type: 'RELAY_REGISTER',
            peerId: 'forged-peer',
            sigAlg: 'ml-dsa-65',
            hostPubKeyB64: Buffer.from(userDsa.publicKey).toString('base64'),
            hostFingerprint: computeFingerprint(userDsa.publicKey),
            timestamp: Date.now(),
            signatureB64: Buffer.from('bad-signature').toString('base64'),
          })
        );
      });
      ws.once('message', (raw) => {
        const msg = JSON.parse(raw.toString('utf8')) as { type: string; error?: string };
        try {
          assert.equal(msg.type, 'RELAY_ERROR');
          assert.match(msg.error || '', /Invalid PQC registration signature/);
          ws.close();
          resolve();
        } catch (err) {
          ws.close();
          reject(err);
        }
      });
    });

    process.env.PQSSH_RELAY_TOKEN = 'test-relay-secret-token';
    try {
      await assert.rejects(
        () =>
          daemon.registerWithRelay(
            `ws://127.0.0.1:${wsPort}/pqssh-relay`,
            'token-rejected-peer',
            'wrong-token'
          ),
        /Unauthorized relay registration token/
      );
      await daemon.registerWithRelay(
        `ws://127.0.0.1:${wsPort}/pqssh-relay`,
        'token-accepted-peer',
        'test-relay-secret-token'
      );
      assert.ok(daemon.relayCoordinator.listPeers().some((p) => p.peerId === 'token-accepted-peer'));
    } finally {
      delete process.env.PQSSH_RELAY_TOKEN;
    }
    console.log('PASS [12/12]: Blind relay enforces PQC registration signatures & PQSSH_RELAY_TOKEN');

    // 13. Shared Live Terminal: mirror Running Terminal to Linux 2 + Mobile observers & allow shared commands
    const receivedInputs: string[] = [];
    daemon.terminalHub.createRoom({
      id: 'linux1-shell',
      label: 'linux-1 bash',
      owner: 'linux1',
      allowObserverInput: true,
      onInput: (data, actor) => {
        receivedInputs.push(`${actor.username}:${data.trim()}`);
        daemon.terminalHub.emitOutput(
          'linux1-shell',
          `[${actor.username}]$ ${data.trim()}\nLINUX1_OUTPUT:${data.trim()}\n`,
          'observer',
          actor.username
        );
      },
    });
    daemon.terminalHub.emitOutput('linux1-shell', 'Welcome to Linux 1 Running Terminal\n', 'host');

    const observerLinux2 = await connectPqsshClient({
      mode: 'ws',
      wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
      username: 'linux2-pc',
      noHybrid: true,
      sigAlg: 'ml-dsa-65',
      userPublicKey: userDsa.publicKey,
      userSecretKey: userDsa.secretKey,
    });
    const observerMobile = await connectPqsshClient({
      mode: 'relay',
      relayUrl: `ws://127.0.0.1:${wsPort}/pqssh-relay`,
      targetPeerId: 'nat-host-node',
      username: 'mobile-phone',
      endpointType: 'mobile',
      noHybrid: true,
      sigAlg: 'ml-dsa-65',
      userPublicKey: userDsa.publicKey,
      userSecretKey: userDsa.secretKey,
    });

    const linux2Chunks: string[] = [];
    const mobileChunks: string[] = [];
    observerLinux2.onTerminalOutput((ev) => linux2Chunks.push(ev.data));
    observerMobile.onTerminalOutput((ev) => mobileChunks.push(ev.data));

    const attach2 = await observerLinux2.attachTerminal('linux1-shell');
    const attachMob = await observerMobile.attachTerminal('linux1-shell');
    assert.match(attach2.scrollback, /Welcome to Linux 1/);
    assert.match(attachMob.scrollback, /Welcome to Linux 1/);
    assert.equal(attachMob.observers.length, 2);

    const ack = await observerLinux2.sendTerminalInput('linux1-shell', 'uname -a\n');
    assert.equal(ack.accepted, true);
    await new Promise((r) => setTimeout(r, 150));

    assert.deepEqual(receivedInputs, ['linux2-pc:uname -a']);
    assert.ok(linux2Chunks.join('').includes('LINUX1_OUTPUT:uname -a'));
    assert.ok(mobileChunks.join('').includes('LINUX1_OUTPUT:uname -a'));

    const termAudit = daemon.store.queryAuditLogs({ eventType: 'terminal_input' });
    assert.ok(termAudit.length >= 1, 'Observer command must be logged in SHA-384 audit chain');

    // Verify read-only room blocks observer input
    daemon.terminalHub.createRoom({
      id: 'linux1-ro',
      label: 'read-only host',
      owner: 'linux1',
      allowObserverInput: false,
      onInput: () => {
        throw new Error('Must not invoke onInput for read-only room');
      },
    });
    await observerLinux2.attachTerminal('linux1-ro');
    const roAck = await observerLinux2.sendTerminalInput('linux1-ro', 'whoami\n');
    assert.equal(roAck.accepted, false);

    observerLinux2.close();
    observerMobile.close();
    daemon.terminalHub.closeRoom('linux1-shell');
    daemon.terminalHub.closeRoom('linux1-ro');
    console.log('PASS [13/20]: Multi-device PQC terminal observer mirrors live output & shares observer commands');

    // 14. Power-on KAT Self-Tests & Composite Ed25519 + ML-DSA-65 Dual Signatures
    const katReport = runCryptoSelfTests();
    assert.equal(katReport.passed, true, 'All NIST FIPS 203/204/205 & AEAD KATs must pass');
    assert.ok(katReport.checks.length >= 8);

    const compUser = generateSigningKeypair('ed25519-ml-dsa-65');
    const compMsg = Buffer.from('composite-dual-auth-check', 'utf8');
    const compSig = signMessage('ed25519-ml-dsa-65', compMsg, compUser.secretKey);
    assert.equal(verifySignature('ed25519-ml-dsa-65', compSig, compMsg, compUser.publicKey), true);
    const badEdSig = new Uint8Array(compSig);
    badEdSig[12] ^= 0xff;
    assert.equal(
      verifySignature('ed25519-ml-dsa-65', badEdSig, compMsg, compUser.publicKey),
      false,
      'Composite verify must fail closed if Ed25519 component is corrupted'
    );

    const compSession = await connectPqsshClient({
      mode: 'ws',
      wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
      username: 'composite-op',
      noHybrid: false,
      sigAlg: 'ed25519-ml-dsa-65',
      userPublicKey: compUser.publicKey,
      userSecretKey: compUser.secretKey,
    });
    assert.equal(compSession.sig, 'ed25519-ml-dsa-65');
    assert.equal((await compSession.exec('echo composite-ok')).output, 'composite-ok');
    compSession.close();
    console.log('PASS [14/20]: Power-on KAT self-tests & composite Ed25519+ML-DSA-65 dual authentication');

    // 15. Downgrade-Proof Negotiation Transcript Binding (C-6)
    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(`ws://127.0.0.1:${wsPort}/pqssh`);
      const origHello = {
        protocol: 'PQSSH/1.0',
        username: 'downgrade-check',
        endpointType: 'computer',
        kems: ['ml-kem-768'],
        sigs: ['ml-dsa-65'],
        ciphers: ['chacha20-poly1305'],
        noHybrid: true,
        allowClassical: false,
        clientNonceB64: crypto.randomBytes(32).toString('base64'),
      };
      ws.once('error', reject);
      ws.once('open', () => {
        ws.send(JSON.stringify({ type: 'CLIENT_HELLO', payload: origHello }));
      });
      ws.once('message', (raw) => {
        try {
          const frame = JSON.parse(raw.toString('utf8')) as {
            type: string;
            payload: Record<string, unknown>;
          };
          assert.equal(frame.type, 'SERVER_HELLO');
          const { serverSignatureB64, ...serverHelloBody } = frame.payload;
          const sigBytes = fromB64(String(serverSignatureB64));
          const hostPub = fromB64(String(serverHelloBody.hostPubKeyB64));
          const validTranscript = Buffer.from(
            JSON.stringify({ clientHello: origHello, serverHello: serverHelloBody }),
            'utf8'
          );
          const tamperedTranscript = Buffer.from(
            JSON.stringify({
              clientHello: { ...origHello, kems: ['curve25519-sha256'] },
              serverHello: serverHelloBody,
            }),
            'utf8'
          );
          assert.equal(verifySignature('ml-dsa-65', sigBytes, validTranscript, hostPub), true);
          assert.equal(
            verifySignature('ml-dsa-65', sigBytes, tamperedTranscript, hostPub),
            false,
            'Mutating CLIENT_HELLO algorithm offers must break host signature'
          );
          ws.close();
          resolve();
        } catch (err) {
          ws.close();
          reject(err);
        }
      });
    });
    console.log('PASS [15/20]: Transcript-bound negotiation detects algorithm stripping/downgrade');

    // 16. In-Session PQC Rekeying / Ratcheting (C-8)
    const rekeySession = await connectPqsshClient({
      mode: 'ws',
      wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
      username: 'rekey-op',
      noHybrid: false,
      sigAlg: 'ml-dsa-65',
      userPublicKey: userDsa.publicKey,
      userSecretKey: userDsa.secretKey,
    });
    assert.equal((await rekeySession.exec('echo before-rekey')).output, 'before-rekey');
    const rk1 = await rekeySession.rekey();
    assert.equal(rk1.epoch, 1);
    assert.equal((await rekeySession.exec('echo after-rekey')).output, 'after-rekey');
    const rk2 = await rekeySession.rekey();
    assert.equal(rk2.epoch, 2);
    assert.equal((await rekeySession.ping()) >= 0, true);
    rekeySession.close();
    assert.ok(daemon.metrics.rekeysTotal >= 2, 'Prometheus rekeysTotal metric must increment');
    console.log('PASS [16/20]: In-session ephemeral ML-KEM-768 rekey ratcheting & epoch seq reset');

    // 17. Short-Lived ML-DSA-65 CA Certificates & Revocation (K-3 / K-7)
    daemon.config.crypto.enforce_authorized_keys = true;
    try {
      const certUser = generateSigningKeypair('ml-dsa-65');
      const shortCert = daemon.issueShortLivedCert({
        principals: ['cert-op'],
        subjectPublicKey: certUser.publicKey,
        subjectAlgorithm: 'ml-dsa-65',
        ttlHours: 8,
        issuedBy: 'test-ca',
      });

      const certCheckBadPrincipal = verifyPqcCertificate({
        cert: shortCert,
        requiredPrincipal: 'wrong-user',
      });
      assert.equal(certCheckBadPrincipal.valid, false);
      const certCheckExpired = verifyPqcCertificate({
        cert: shortCert,
        requiredPrincipal: 'cert-op',
        nowMs: Date.parse(shortCert.validBefore) + 60_000,
      });
      assert.equal(certCheckExpired.valid, false);

      const certSession = await connectPqsshClient({
        mode: 'ws',
        wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
        username: 'cert-op',
        noHybrid: true,
        sigAlg: 'ml-dsa-65',
        userPublicKey: certUser.publicKey,
        userSecretKey: certUser.secretKey,
        userCert: shortCert,
      });
      assert.equal((await certSession.exec('whoami')).output, 'cert-op');
      certSession.close();

      assert.equal(daemon.revokeShortLivedCert(shortCert.serial, 'admin'), true);
      await assert.rejects(
        () =>
          connectPqsshClient({
            mode: 'ws',
            wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
            username: 'cert-op',
            noHybrid: true,
            sigAlg: 'ml-dsa-65',
            userPublicKey: certUser.publicKey,
            userSecretKey: certUser.secretKey,
            userCert: shortCert,
          }),
        /revoked/i
      );
    } finally {
      daemon.config.crypto.enforce_authorized_keys = false;
    }
    console.log('PASS [17/20]: Short-lived ML-DSA-65 CA certificates & instant CRL revocation');

    // 18. Encrypted pqscp File Transfer & Path Traversal Confinement (N-5)
    const scpSession = await connectPqsshClient({
      mode: 'ws',
      wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
      username: 'scp-op',
      noHybrid: true,
      sigAlg: 'ml-dsa-65',
      userPublicKey: userDsa.publicKey,
      userSecretKey: userDsa.secretKey,
    });
    const payloadBuf = crypto.randomBytes(4096);
    const putAck = await scpSession.putFile('nested/artifact.bin', payloadBuf);
    assert.equal(putAck.bytes, 4096);
    assert.equal(putAck.sha384, sha384Hex(payloadBuf));
    const gotFile = await scpSession.getFile('nested/artifact.bin');
    assert.deepEqual(Buffer.from(gotFile.content), payloadBuf);
    await assert.rejects(
      () => scpSession.putFile('../../etc/passwd', Buffer.from('x')),
      /escapes confined transfer directory/
    );
    scpSession.close();
    console.log('PASS [18/20]: pqscp SHA-384 encrypted file transfer & path confinement');

    // 19. Shared Terminal Secret Redaction, Roles, Four-Eyes Approval, Chat & Signed Recording
    assert.equal(
      redactSecrets('Authorization: Bearer secret-jwt-token-xyz123456 password=hunter2'),
      'Authorization: Bearer [REDACTED:TOKEN] password=[REDACTED:SECRET]'
    );
    const collabInputs: string[] = [];
    daemon.terminalHub.createRoom({
      id: 'collab-room',
      label: 'collab-bash',
      owner: 'host-admin',
      allowObserverInput: true,
      fourEyesApproval: true,
      redactSecrets: true,
      onInput: (data, actor) => {
        collabInputs.push(`${actor.username}:${data.trim()}`);
        daemon.terminalHub.emitOutput('collab-room', `EXECUTED:${data.trim()}\n`, 'observer', actor.username);
      },
    });
    const opA = await connectPqsshClient({
      mode: 'ws',
      wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
      username: 'op-a',
      noHybrid: true,
      sigAlg: 'ml-dsa-65',
      userPublicKey: userDsa.publicKey,
      userSecretKey: userDsa.secretKey,
    });
    const opB = await connectPqsshClient({
      mode: 'ws',
      wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
      username: 'op-b',
      noHybrid: true,
      sigAlg: 'ml-dsa-65',
      userPublicKey: userDsa.publicKey,
      userSecretKey: userDsa.secretKey,
    });
    const opAChats: string[] = [];
    opA.onTerminalChat((ev) => opAChats.push(`${ev.actor}:${ev.message}`));
    await opA.attachTerminal('collab-room', 'driver');
    await opB.attachTerminal('collab-room', 'driver');

    await opB.postTerminalChat('collab-room', 'checking token=topsecret999', 'chat');
    await new Promise((r) => setTimeout(r, 80));
    assert.ok(opAChats.some((c) => c.includes('[REDACTED:SECRET]')));

    daemon.terminalHub.setObserverRole('collab-room', opB.sessionId, 'observer');
    const blockedRole = await opB.sendTerminalInput('collab-room', 'ls\n');
    assert.equal(blockedRole.accepted, false);

    daemon.terminalHub.setObserverRole('collab-room', opB.sessionId, 'driver');
    const heldCmd = await opB.sendTerminalInput('collab-room', 'rm -rf /tmp/scratch\n');
    assert.equal(heldCmd.accepted, false);
    assert.ok(heldCmd.pendingApproval?.id, 'Dangerous command must trigger four-eyes hold');

    const selfApprove = await opB.decideTerminalApproval(
      'collab-room',
      heldCmd.pendingApproval!.id,
      'approved'
    );
    assert.equal(selfApprove.ok, false, 'Requester must not self-approve own four-eyes command');

    const peerApprove = await opA.decideTerminalApproval(
      'collab-room',
      heldCmd.pendingApproval!.id,
      'approved'
    );
    assert.equal(peerApprove.ok, true);
    assert.deepEqual(collabInputs, ['op-b:rm -rf /tmp/scratch']);

    const signedCast = daemon.exportSignedTerminalRecording('collab-room');
    assert.ok(signedCast && signedCast.frameCount >= 2);
    assert.equal(
      verifySignature(
        'ml-dsa-65',
        fromB64(signedCast.signatureB64),
        Buffer.from(signedCast.digestSha384, 'utf8'),
        fromB64(signedCast.signerPubKeyB64)
      ),
      true,
      'Signed asciicast v2 recording ML-DSA-65 signature must verify'
    );
    opA.close();
    opB.close();
    daemon.terminalHub.closeRoom('collab-room');
    console.log('PASS [19/20]: Secret redaction, roles, four-eyes approval, chat & ML-DSA-65 signed .cast');

    // 20. Multiplexed Loopback Port Forwarding (-L) & SSRF Confinement (N-3 / N-4)
    const echoServer = net.createServer((sock) => {
      sock.on('data', (chunk) => sock.write(chunk));
    });
    await new Promise<void>((res) => echoServer.listen(0, '127.0.0.1', () => res()));
    const echoPort = (echoServer.address() as { port: number }).port;

    const fwdSession = await connectPqsshClient({
      mode: 'ws',
      wsUrl: `ws://127.0.0.1:${wsPort}/pqssh`,
      username: 'fwd-op',
      noHybrid: true,
      sigAlg: 'ml-dsa-65',
      userPublicKey: userDsa.publicKey,
      userSecretKey: userDsa.secretKey,
    });
    try {
      await assert.rejects(
        () => fwdSession.openForwardChannel('169.254.169.254', 80),
        /restricted to valid loopback/
      );
      const ch = await fwdSession.openForwardChannel('127.0.0.1', echoPort);
      const echoed = await new Promise<string>((resolve) => {
        ch.onData((chunk) => resolve(Buffer.from(chunk).toString('utf8')));
        ch.write(Buffer.from('pqssh-loopback-tunnel-ok', 'utf8'));
      });
      assert.equal(echoed, 'pqssh-loopback-tunnel-ok');
      ch.close();
    } finally {
      fwdSession.close();
      echoServer.close();
    }
    console.log('PASS [20/20]: Multiplexed loopback TCP forwarding & SSRF host confinement');
  } finally {
    await daemon.shutdown();
    httpServer.closeAllConnections?.();
    httpServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('TEST FAILURE:', err);
  process.exit(1);
});
