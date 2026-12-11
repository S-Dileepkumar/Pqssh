#!/usr/bin/env node
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { issuePqcCertificate, verifyPqcCertificate } from '../src/core/certs.ts';
import {
  computeFingerprint,
  decryptPrivateKeyAtRest,
  encryptPrivateKeyAtRest,
  fromB64,
  generateMlKem768Keypair,
  generateSigningKeypair,
  runCryptoSelfTests,
  toB64,
} from '../src/core/crypto.ts';
import { PqsshDaemon } from '../src/core/daemon.ts';
import { probeStunEndpoint } from '../src/core/nat.ts';
import { loadConfig, resolveConfigPath, saveConfig } from '../src/core/policy.ts';
import {
  attachServerProtocol,
  connectPqsshClient,
  createTcpTransport,
  runHandshakeBenchmarks,
} from '../src/core/protocol.ts';
import { PqsshStore } from '../src/core/store.ts';
import type {
  EncryptedKeyEnvelope,
  PqsshCertificate,
  SignatureAlgorithm,
} from '../src/core/types.ts';

function parseArgs(argv: string[]) {
  const flags: Record<string, string | boolean> = {};
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(arg);
    }
  }
  return { flags, positional };
}

async function promptPassphrase(promptText: string): Promise<string> {
  if (process.env.PQSSH_PASSPHRASE) return process.env.PQSSH_PASSPHRASE;
  const rl = readline.createInterface({ input, output });
  try {
    const val = await rl.question(promptText);
    return val;
  } finally {
    rl.close();
  }
}

async function main() {
  const [, , subcommand, ...rest] = process.argv;
  if (subcommand === '--version' || subcommand === '-v' || subcommand === 'version') {
    let ver = '1.0.0';
    try {
      const pkg = JSON.parse(
        fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')
      ) as { version?: string };
      if (pkg.version) ver = pkg.version;
    } catch {
      // fallback
    }
    console.log(`pqssh v${ver} (Node ${process.version}, FIPS 203 ML-KEM-768 / FIPS 204 ML-DSA-65 / FIPS 205 SLH-DSA)`);
    process.exit(0);
  }

  const { flags, positional } = parseArgs(rest);
  const configPath =
    typeof flags.config === 'string' ? path.resolve(flags.config) : resolveConfigPath();
  const config = loadConfig(configPath);
  const store = new PqsshStore(config.audit.sqlite_path, config.daemon.key_dir);

  if (!subcommand || subcommand === '--help' || subcommand === 'help' || subcommand === '-h') {
    console.log(`pqssh — Quantum-Safe Remote Access & Live Terminal Sharing
(ML-KEM-768 · ML-DSA-65 / SLH-DSA · ChaCha20-Poly1305 / AES-256-GCM)

Quickstart (Linux-1 Host <-> Linux-2 / Mobile Observer):
  1. Share a running Linux terminal behind any firewall/NAT:
     pqssh share --relay wss://<dashboard-host>/pqssh-relay --peer-id linux-1

  2. Watch & type commands from another Linux PC or Mobile Termux:
     pqssh observe user@linux-1 --mode relay --relay-url wss://<dashboard-host>/pqssh-relay --peer-id linux-1
     (Add --read-only to watch without sending commands)

  3. Run a command or copy files directly over TCP or WebSocket:
     pqssh connect user@192.168.1.50 --exec "uname -a"
     pqssh scp user@192.168.1.50 put ./backup.tar.gz /tmp/backup.tar.gz

Common Commands:
  Remote Shell & Terminal Sharing
    share    [--id main] [--relay wss://.../pqssh-relay] [--peer-id <name>] [--read-only]
    observe  <user>@<host> [--terminal main] [--mode tcp|ws|mobile|relay|udp-p2p] [--read-only]
    connect  <user>@<host> [--mode tcp|ws|mobile|relay|udp-p2p] [--port 2222] [--exec "<cmd>"]
    scp      <user>@<host> <put|get> <src> <dst> [--mode tcp|ws|relay|udp-p2p]

  Keys, Certificates & Trusted Devices
    keygen   [--type all|ml-dsa-65|ed25519-ml-dsa-65|slh-dsa-sha2-128s|ml-kem-768] [--label <name>]
    cert     [list | issue --principals <alice,bob> --ttl 8 --out cert.json | verify <cert.json> | revoke <serial>]
    keys     [list | allow <fingerprint> [--user <name|*>] | deny <fingerprint>]
    hosts    [list | pin <target> <fingerprint> | remove <target>]

  Daemon, Diagnostics & Security
    serve    [--port 2222] [--relay wss://.../pqssh-relay] [--peer-id <name>] [--stun-port 3478]
    agent    [--socket /tmp/pqssh-agent.sock] [--token <secret>]
    nat      probe [--stun-host 127.0.0.1] [--stun-port 3478]
    status   | config [show | set <section.key> <value>]
    audit    verify [--json]
    selftest [--json] | benchmark
    --version

Tip: Run "pqssh selftest" first to verify post-quantum cryptography on this device.
`);
    process.exit(0);
  }

  if (subcommand === 'selftest') {
    const report = runCryptoSelfTests();
    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`PQC Crypto KAT Self-Test Suite: ${report.passed ? 'PASS' : 'FAIL'} (${report.durationMs} ms)`);
      for (const chk of report.checks) {
        console.log(`  [${chk.passed ? 'PASS' : 'FAIL'}] ${chk.name} (${chk.standard}) — ${chk.detail}`);
      }
    }
    if (!report.passed) process.exit(1);
    return;
  }

  if (subcommand === 'cert') {
    const action = positional[0] ?? 'list';
    if (action === 'list') {
      const certs = store.listPqcCertificates();
      console.log(`Issued PQC certificates (${certs.length}):`);
      for (const c of certs) {
        console.log(
          `  ${c.serial}  status=${c.status}  principals=${c.principals_json}  alg=${c.subject_algorithm}  expires=${c.valid_before}`
        );
      }
      return;
    }
    if (action === 'issue') {
      const principals = String(flags.principals ?? process.env.USER ?? 'operator')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const ttlHours = flags.ttl ? Number(flags.ttl) : 8;
      const daemon = new PqsshDaemon(configPath);
      await daemon.initHostKeys();
      const caKey = daemon.getHostKey('ml-dsa-65');

      let subjectPub: Uint8Array;
      let subjectAlg: SignatureAlgorithm = (
        typeof flags.sig === 'string' ? flags.sig : 'ml-dsa-65'
      ) as SignatureAlgorithm;

      if (typeof flags['key-id'] === 'string') {
        const rec = store.getManagedKey(flags['key-id']);
        if (!rec || rec.algorithm === 'ml-kem-768') {
          console.error('Signing key ID not found in vault');
          process.exit(1);
        }
        subjectPub = fromB64(rec.public_key_b64);
        subjectAlg = rec.algorithm;
      } else {
        const kp = generateSigningKeypair(subjectAlg);
        subjectPub = kp.publicKey;
      }

      const cert = issuePqcCertificate({
        principals,
        subjectPublicKey: subjectPub,
        subjectAlgorithm: subjectAlg,
        caPublicKey: caKey.publicKey,
        caSecretKey: caKey.secretKey,
        ttlHours,
      });
      store.savePqcCertificate(cert, process.env.USER ?? 'cli');
      if (typeof flags.out === 'string') {
        fs.writeFileSync(path.resolve(flags.out), JSON.stringify(cert, null, 2), { mode: 0o600 });
        console.log(`Wrote ML-DSA-65 certificate ${cert.serial} to ${flags.out}`);
      } else {
        console.log(JSON.stringify(cert, null, 2));
      }
      return;
    }
    if (action === 'verify') {
      if (!positional[1]) {
        console.error('Usage: pqssh cert verify <path/to/cert.json> [--principal <username>]');
        process.exit(1);
      }
      const cert = JSON.parse(fs.readFileSync(path.resolve(positional[1]), 'utf8')) as PqsshCertificate;
      const res = verifyPqcCertificate({
        cert,
        requiredPrincipal: typeof flags.principal === 'string' ? flags.principal : undefined,
        isRevoked: (serial, fp) => store.isCertRevoked(serial, fp),
      });
      console.log(JSON.stringify(res, null, 2));
      if (!res.valid) process.exit(1);
      return;
    }
    if (action === 'revoke') {
      if (!positional[1]) {
        console.error('Usage: pqssh cert revoke <serial>  (run "pqssh cert list" to see serials)');
        process.exit(1);
      }
      const ok = store.revokePqcCertificate(positional[1]);
      console.log(ok ? `Revoked certificate ${positional[1]}` : 'Certificate serial not found');
      return;
    }
    console.error(`Unknown cert action '${action}'. Try: pqssh cert list | issue | verify | revoke`);
    process.exit(1);
  }

  if (subcommand === 'keygen') {
    const typeFlag = String(flags.type ?? flags.alg ?? 'all');
    const owner = String(flags.owner ?? process.env.USER ?? 'operator');
    const label = String(flags.label ?? `${owner}-pqc`);
    const passphrase =
      typeof flags.passphrase === 'string'
        ? flags.passphrase
        : await promptPassphrase('Enter passphrase to encrypt private key (Argon2id + AES-256-GCM): ');

    const targets: ('ml-kem-768' | SignatureAlgorithm)[] =
      typeFlag === 'all'
        ? ['ml-kem-768', 'ml-dsa-65', 'ed25519-ml-dsa-65', 'slh-dsa-sha2-128s']
        : [typeFlag as 'ml-kem-768' | SignatureAlgorithm];

    for (const alg of targets) {
      let publicKey: Uint8Array;
      let secretKey: Uint8Array;
      if (alg === 'ml-kem-768') {
        const kp = generateMlKem768Keypair();
        publicKey = kp.publicKey;
        secretKey = kp.secretKey;
      } else {
        const kp = generateSigningKeypair(alg);
        publicKey = kp.publicKey;
        secretKey = kp.secretKey;
      }

      const envelope = await encryptPrivateKeyAtRest({
        algorithm: alg,
        publicKey,
        secretKey,
        passphrase,
      });
      const purpose = alg === 'ml-kem-768' ? 'kem' : 'user';
      const id = `cli_${alg.replace(/[^a-z0-9]/g, '')}_${crypto.randomBytes(4).toString('hex')}`;
      const record = store.saveManagedKey({
        id,
        label: `${label}-${alg}`,
        owner,
        purpose,
        envelope,
      });
      store.appendAudit({
        eventType: 'key_generated',
        severity: 'info',
        username: owner,
        peer: 'cli',
        details: { key_id: record.id, algorithm: alg, fingerprint: record.fingerprint },
        logStdout: false,
      });
      console.log(`Generated ${alg} (${purpose}) key:`);
      console.log(`  ID:          ${record.id}`);
      console.log(`  Fingerprint: ${record.fingerprint}`);
      console.log(`  Storage:     Argon2id + AES-256-GCM encrypted at ${config.daemon.key_dir}/${record.id}.pqkey.json`);
    }
    return;
  }

  if (subcommand === 'connect' || subcommand === 'observe' || subcommand === 'scp') {
    const target = positional[0] ?? 'operator@127.0.0.1';
    const [username, hostPart] = target.includes('@')
      ? target.split('@', 2)
      : [process.env.USER ?? 'operator', target];
    const modeFlag = String(flags.mode ?? 'tcp');
    const transportMode =
      modeFlag === 'ws'
        ? 'ws'
        : modeFlag === 'mobile'
          ? 'mobile-socket'
          : modeFlag === 'relay'
            ? 'relay'
            : modeFlag === 'udp-p2p'
              ? 'udp-p2p'
              : 'tcp';
    const sigAlg = String(flags.sig ?? config.crypto.primary_signature) as SignatureAlgorithm;
    const noHybrid = Boolean(flags['no-hybrid']);
    const allowClassical = Boolean(flags['allow-classical']);
    const forceClassicalOnly = Boolean(flags['simulate-classical-peer']);

    if (allowClassical) {
      const rl = readline.createInterface({ input, output });
      const ans = await rl.question(
        'WARNING: --allow-classical weakens quantum resistance. Confirm policy exception? (yes/no): '
      );
      rl.close();
      if (ans.trim().toLowerCase() !== 'yes') {
        console.error('Aborted by user.');
        process.exit(1);
      }
      store.appendAudit({
        eventType: 'policy_exception',
        severity: 'warning',
        username,
        peer: hostPart,
        details: { action: 'interactive_override_requested', flag: '--allow-classical' },
        logStdout: config.audit.log_to_stdout_json,
      });
    }

    // Load or generate ephemeral user signing key for CLI auth
    let userPub: Uint8Array;
    let userSec: Uint8Array;
    const existing = store.getActiveUserKey(username, sigAlg);
    if (existing && typeof flags.passphrase === 'string') {
      userPub = fromB64(existing.envelope.publicKeyB64);
      userSec = await decryptPrivateKeyAtRest(existing.envelope, flags.passphrase);
    } else if (typeof flags.key === 'string') {
      const env = JSON.parse(fs.readFileSync(path.resolve(flags.key), 'utf8')) as EncryptedKeyEnvelope;
      const pw = await promptPassphrase('Passphrase for user signing key: ');
      userPub = fromB64(env.publicKeyB64);
      userSec = await decryptPrivateKeyAtRest(env, pw);
    } else {
      const kp = generateSigningKeypair(sigAlg);
      userPub = kp.publicKey;
      userSec = kp.secretKey;
    }

    const peerOverride =
      typeof flags['peer-id'] === 'string'
        ? flags['peer-id']
        : typeof flags.peer === 'string'
          ? flags.peer
          : undefined;
    const hostPinTarget =
      transportMode === 'relay'
        ? `relay://${String(peerOverride ?? hostPart)}`
        : transportMode === 'ws'
          ? String(flags.url ?? `ws://${hostPart}:${flags.port ? Number(flags.port) : 3000}/pqssh`)
          : `${hostPart}:${flags.port ? Number(flags.port) : config.daemon.ssh_port}`;
    const pinnedHost = store.getKnownHost(hostPinTarget);
    const expectedHostFingerprint =
      typeof flags['host-fingerprint'] === 'string'
        ? flags['host-fingerprint']
        : pinnedHost?.host_fingerprint;

    let userCert: PqsshCertificate | undefined;
    if (typeof flags.cert === 'string') {
      userCert = JSON.parse(fs.readFileSync(path.resolve(flags.cert), 'utf8')) as PqsshCertificate;
    }

    const session = await connectPqsshClient({
      mode: transportMode,
      host: hostPart,
      port: flags.port ? Number(flags.port) : config.daemon.ssh_port,
      wsUrl: typeof flags.url === 'string' ? flags.url : undefined,
      relayUrl: typeof flags['relay-url'] === 'string' ? flags['relay-url'] : undefined,
      targetPeerId: peerOverride,
      relayToken: typeof flags['relay-token'] === 'string' ? flags['relay-token'] : undefined,
      expectedHostFingerprint,
      strictHostKeyChecking: Boolean(flags['strict-host-key']),
      onHostFingerprint: (fp, negotiatedAlg) => {
        if (!pinnedHost && !flags['strict-host-key']) {
          store.pinKnownHost({
            hostTarget: hostPinTarget,
            hostFingerprint: fp,
            algorithm: negotiatedAlg,
          });
        }
      },
      socketPath: typeof flags.socket === 'string' ? flags.socket : undefined,
      username,
      noHybrid,
      allowClassical,
      forceClassicalOnly,
      sigAlg,
      userPublicKey: userPub,
      userSecretKey: userSec,
      userCert,
      agentToken: typeof flags.token === 'string' ? flags.token : undefined,
      obfuscation: {
        enabled: !Boolean(flags['no-obfuscation']),
        constantPacketBytes: flags['pad-bytes']
          ? Number(flags['pad-bytes'])
          : config.obfuscation.constant_packet_bytes,
        chaffIntervalMs: flags['chaff-ms']
          ? Number(flags['chaff-ms'])
          : config.obfuscation.chaff_interval_ms,
        timingJitterMs: flags['jitter-ms']
          ? Number(flags['jitter-ms'])
          : config.obfuscation.timing_jitter_ms,
      },
      onTerminated: (reason) => {
        console.error(`\n[pqssh] Session terminated by remote: ${reason}`);
        process.exit(2);
      },
    });

    console.log(`Connected via PQSSH/1.0 (${transportMode})`);
    console.log(`  Session ID:       ${session.sessionId}`);
    console.log(`  Negotiated Suite: ${session.suite}`);
    console.log(`  Host Fingerprint: ${session.hostFingerprint}`);
    console.log(`  User Fingerprint: ${session.userFingerprint}`);
    console.log(`  Handshake Time:   ${session.handshakeMs} ms`);
    console.log(
      `  Traffic Obfuscation: ${
        session.obfuscation.enabled
          ? `Constant ${session.obfuscation.constantPacketBytes}B padding + jitter + chaff`
          : 'disabled'
      }`
    );

    if (subcommand === 'scp') {
      const direction = positional[1];
      const src = positional[2];
      const dst = positional[3];
      if (!direction || !src || !dst || !['put', 'get'].includes(direction)) {
        console.error('Usage: pqssh scp <user>@<host> <put|get> <src> <dst>');
        process.exit(1);
      }
      if (direction === 'put') {
        const bytes = fs.readFileSync(path.resolve(src));
        const res = await session.putFile(dst, bytes);
        console.log(`Uploaded ${res.name} (${res.bytes} bytes, SHA-384 ${res.sha384})`);
      } else {
        const res = await session.getFile(src);
        fs.writeFileSync(path.resolve(dst), res.content, { mode: 0o600 });
        console.log(`Downloaded ${res.name} -> ${dst} (${res.bytes} bytes, SHA-384 ${res.sha384})`);
      }
      session.close();
      return;
    }

    if (subcommand === 'observe') {
      const requestedTerm = typeof flags.terminal === 'string' ? flags.terminal : undefined;
      const attached = await session.attachTerminal(
        requestedTerm,
        flags['read-only'] ? 'observer' : undefined
      );
      const canSendCommands =
        attached.allowObserverInput && !Boolean(flags['read-only']) && attached.role !== 'observer';

      console.log(`Attached to Shared Terminal '${attached.terminalId}' (${attached.label}) [${attached.role}]`);
      console.log(
        `  Shared Input:     ${
          canSendCommands
            ? 'ENABLED (type commands here; /chat <msg> for chat; .exit to quit)'
            : 'READ-ONLY'
        }`
      );
      console.log(`  Observers Online: ${attached.observers.length}`);
      console.log('--- Live PQC Terminal Stream ---');
      if (attached.scrollback) {
        process.stdout.write(attached.scrollback);
      }

      session.onTerminalOutput((ev) => {
        if (ev.terminalId === attached.terminalId) {
          process.stdout.write(ev.data);
        }
      });
      session.onTerminalPresence((ev) => {
        if (ev.terminalId === attached.terminalId) {
          process.stderr.write(
            `\n[pqssh-observe] ${ev.username} ${ev.event} (${ev.observers.length} observer(s) online)\n`
          );
        }
      });
      session.onTerminalChat((ev) => {
        if (ev.terminalId === attached.terminalId) {
          process.stderr.write(`\n[chat:${ev.actor}] ${ev.message}\n`);
        }
      });
      session.onTerminalApproval((ev) => {
        if (ev.terminalId === attached.terminalId) {
          process.stderr.write(
            `\n[4-eyes:${ev.approval.status}] ${ev.approval.id} (${ev.approval.matchedRule}): ${ev.approval.command}\n`
          );
        }
      });
      session.onTerminalClosed((ev) => {
        if (ev.terminalId === attached.terminalId) {
          console.error(`\n[pqssh-observe] ${ev.reason}`);
          session.close();
          process.exit(0);
        }
      });

      if (canSendCommands) {
        const rl = readline.createInterface({ input, output });
        rl.on('line', async (line) => {
          if (line.trim() === '.exit') {
            await session.detachTerminal(attached.terminalId).catch(() => undefined);
            rl.close();
            session.close();
            process.exit(0);
          }
          if (line.startsWith('/chat ')) {
            await session.postTerminalChat(attached.terminalId, line.slice(6)).catch(() => undefined);
            return;
          }
          try {
            const ack = await session.sendTerminalInput(attached.terminalId, `${line}\n`);
            if (!ack.accepted && ack.reason) {
              console.error(`[pqssh-observe] Input rejected: ${ack.reason}`);
            }
          } catch (err) {
            console.error(
              `[pqssh-observe] Failed to send command: ${err instanceof Error ? err.message : String(err)}`
            );
          }
        });
        rl.on('close', () => {
          void session.detachTerminal(attached.terminalId).catch(() => undefined);
          session.close();
          process.exit(0);
        });
      } else {
        await new Promise(() => {
          // Keep process alive receiving encrypted stream until closed or SIGINT
        });
      }
      return;
    }

    if (typeof flags.exec === 'string') {
      const res = await session.exec(flags.exec);
      console.log(res.output);
      session.close();
      return;
    }

    const rl = readline.createInterface({ input, output });
    console.log('Interactive PQC-encrypted pipe open. Type commands or "exit" to close.');
    while (true) {
      const line = await rl.question('pqssh> ');
      if (line.trim() === 'exit' || line.trim() === 'quit') break;
      if (!line.trim()) continue;
      const res = await session.exec(line);
      console.log(res.output);
    }
    rl.close();
    session.close();
    return;
  }

  if (subcommand === 'share') {
    const daemon = new PqsshDaemon(configPath);
    await daemon.initHostKeys();
    const sshPort = flags.port ? Number(flags.port) : daemon.config.daemon.ssh_port;
    const bound = await daemon.startTcpListener(sshPort, daemon.config.daemon.listen_host);
    const stunPort = flags['stun-port']
      ? Number(flags['stun-port'])
      : daemon.config.nat.stun_port;
    await daemon.startStunListener(stunPort, '0.0.0.0').catch(() => 0);
    await daemon.startUdpP2pListener(0, '0.0.0.0').catch(() => 0);

    const roomId = typeof flags.id === 'string' ? flags.id : 'main';
    const allowObserverInput = !Boolean(flags['read-only']);
    const hostDsa = daemon.getHostKey('ml-dsa-65');
    const peerId = String(flags['peer-id'] ?? flags.peer ?? os.hostname());

    if (typeof flags.relay === 'string') {
      const relayToken = typeof flags['relay-token'] === 'string' ? flags['relay-token'] : undefined;
      await daemon.registerWithRelay(flags.relay, peerId, relayToken);
    }

    const defaultShell = process.env.SHELL && fs.existsSync(process.env.SHELL) ? process.env.SHELL : '/bin/sh';
    let usePty = false;
    if (process.stdin.isTTY || flags.pty) {
      try {
        execFileSync('python3', ['--version'], { stdio: 'ignore' });
        usePty = true;
      } catch {
        usePty = false;
      }
    }

    const child = usePty
      ? spawn('python3', ['-c', 'import pty,sys; pty.spawn(sys.argv[1:])', defaultShell], {
          shell: false,
          env: { ...process.env, TERM: process.env.TERM || 'xterm-256color' },
          stdio: ['pipe', 'pipe', 'pipe'],
        })
      : spawn(defaultShell, [], {
          shell: false,
          env: process.env,
          stdio: ['pipe', 'pipe', 'pipe'],
        });

    daemon.terminalHub.createRoom({
      id: roomId,
      label: `${os.hostname()} (${path.basename(defaultShell)})`,
      owner: process.env.USER ?? 'host',
      allowObserverInput,
      onInput: (data, actor) => {
        if (child.killed || !child.stdin.writable) return;
        const preview = data.replace(/[\r\n]+$/, '');
        if (!usePty && preview.trim()) {
          const note = `\n[${actor.username}@observer]$ ${preview}\n`;
          process.stdout.write(note);
          daemon.terminalHub.emitOutput(roomId, note, 'observer', actor.username);
        }
        child.stdin.write(data);
      },
    });

    daemon.store.appendAudit({
      eventType: 'terminal_shared',
      severity: 'info',
      username: process.env.USER ?? 'host',
      peer: typeof flags.relay === 'string' ? `relay:${peerId}` : `tcp:${bound}`,
      details: {
        terminal_id: roomId,
        allow_observer_input: allowObserverInput,
        host_fingerprint: hostDsa.fingerprint,
      },
      logStdout: daemon.config.audit.log_to_stdout_json,
    });

    console.log(`=== pqssh Shared Running Terminal ('${roomId}') ===`);
    console.log(`  Local Listener:   ${daemon.config.daemon.listen_host}:${bound}`);
    console.log(`  Host Fingerprint: ${hostDsa.fingerprint}`);
    console.log(`  Observer Input:   ${allowObserverInput ? 'ENABLED (observers can share commands)' : 'READ-ONLY'}`);
    if (typeof flags.relay === 'string') {
      console.log(`  Relay Peer:       ${flags.relay} (peer-id: ${peerId})`);
      console.log(`  Observe Command:  pqssh observe ${process.env.USER ?? 'user'}@${peerId} --mode relay --relay-url ${flags.relay} --peer-id ${peerId} --terminal ${roomId}`);
    } else {
      console.log(`  Observe Command:  pqssh observe ${process.env.USER ?? 'user'}@<host-ip> --port ${bound} --terminal ${roomId}`);
    }
    console.log('--- Live Shell Active ---');

    const forwardOut = (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      process.stdout.write(text);
      daemon.terminalHub.emitOutput(roomId, text, 'host');
    };
    child.stdout.on('data', forwardOut);
    child.stderr.on('data', forwardOut);

    if (usePty && process.stdin.isTTY) {
      process.stdin.setRawMode(true);
    }
    process.stdin.resume();
    process.stdin.on('data', (chunk: Buffer) => {
      if (child.stdin.writable) {
        child.stdin.write(chunk);
      }
    });

    const shutdownShare = async (reason: string) => {
      if (usePty && process.stdin.isTTY) {
        try {
          process.stdin.setRawMode(false);
        } catch {
          // ignore
        }
      }
      daemon.terminalHub.closeRoom(roomId, reason);
      if (!child.killed) child.kill('SIGTERM');
      await daemon.shutdown();
      process.exit(0);
    };

    child.on('exit', (code) => {
      void shutdownShare(`Host shell exited (code ${code ?? 0})`);
    });
    process.on('SIGINT', () => void shutdownShare('Host interrupted shared terminal'));
    process.on('SIGTERM', () => void shutdownShare('Host terminated shared terminal'));
    return;
  }

  if (subcommand === 'serve') {
    const daemon = new PqsshDaemon(configPath);
    await daemon.initHostKeys();
    const sshPort = flags.port ? Number(flags.port) : daemon.config.daemon.ssh_port;
    const bound = await daemon.startTcpListener(sshPort, daemon.config.daemon.listen_host);
    const stunPort = flags['stun-port']
      ? Number(flags['stun-port'])
      : daemon.config.nat.stun_port;
    const boundStun = await daemon.startStunListener(stunPort, '0.0.0.0').catch(() => 0);
    const udpP2pPort = await daemon.startUdpP2pListener(0, '0.0.0.0').catch(() => 0);
    const hostDsa = daemon.getHostKey('ml-dsa-65');
    console.log(`pqssh daemon listening on ${daemon.config.daemon.listen_host}:${bound}`);
    console.log(`  STUN UDP Responder: ${boundStun || 'disabled'} | UDP P2P Port: ${udpP2pPort || 'disabled'}`);
    console.log(`  Host ML-DSA-65 Fingerprint: ${hostDsa.fingerprint}`);

    if (typeof flags.relay === 'string') {
      const peerId = String(flags['peer-id'] ?? flags.peer ?? os.hostname());
      const relayToken = typeof flags['relay-token'] === 'string' ? flags['relay-token'] : undefined;
      await daemon.registerWithRelay(flags.relay, peerId, relayToken);
      console.log(`  Registered outbound on blind relay ${flags.relay} as peer '${peerId}' (PQC-signed, zero port-forwarding)`);
    }

    process.on('SIGINT', async () => {
      await daemon.shutdown();
      process.exit(0);
    });
    process.on('SIGTERM', async () => {
      await daemon.shutdown();
      process.exit(0);
    });
    return;
  }

  if (subcommand === 'keys') {
    const action = positional[0] ?? 'list';
    if (action === 'list') {
      const rows = store.listAuthorizedKeys();
      console.log(`Authorized client keys (${rows.length}):`);
      for (const k of rows) {
        console.log(`  ${k.fingerprint}  user=${k.username}  alg=${k.algorithm}  label=${k.label}`);
      }
      return;
    }
    if (action === 'allow') {
      if (!positional[1]) {
        console.error('Usage: pqssh keys allow <SHA384:fingerprint> [--user <name|*>] [--label <label>]');
        process.exit(1);
      }
      const fp = positional[1];
      const user = String(flags.user ?? '*');
      const label = String(flags.label ?? 'cli-authorized');
      const alg = (flags.alg === 'slh-dsa-sha2-128s' ? 'slh-dsa-sha2-128s' : 'ml-dsa-65') as SignatureAlgorithm;
      const rec = store.addAuthorizedKey({ fingerprint: fp, label, username: user, algorithm: alg, addedBy: 'cli' });
      console.log(`Authorized client key ${rec.fingerprint} for user=${rec.username}`);
      return;
    }
    if (action === 'deny') {
      if (!positional[1]) {
        console.error('Usage: pqssh keys deny <SHA384:fingerprint>');
        process.exit(1);
      }
      const ok = store.removeAuthorizedKey(positional[1]);
      console.log(ok ? `Removed ${positional[1]} from authorized_keys` : 'Fingerprint not found');
      return;
    }
    console.error(`Unknown keys action '${action}'. Try: pqssh keys list | allow | deny`);
    process.exit(1);
  }

  if (subcommand === 'hosts') {
    const action = positional[0] ?? 'list';
    if (action === 'list') {
      const rows = store.listKnownHosts();
      console.log(`Pinned known hosts (${rows.length}):`);
      for (const h of rows) {
        console.log(`  ${h.host_target}  ->  ${h.host_fingerprint} (${h.algorithm})`);
      }
      return;
    }
    if (action === 'pin') {
      if (!positional[1] || !positional[2]) {
        console.error('Usage: pqssh hosts pin <host:port or relay://peer> <SHA384:fingerprint>');
        process.exit(1);
      }
      const alg = (flags.alg === 'slh-dsa-sha2-128s' ? 'slh-dsa-sha2-128s' : 'ml-dsa-65') as SignatureAlgorithm;
      const rec = store.pinKnownHost({ hostTarget: positional[1], hostFingerprint: positional[2], algorithm: alg });
      console.log(`Pinned ${rec.host_target} -> ${rec.host_fingerprint}`);
      return;
    }
    if (action === 'remove') {
      if (!positional[1]) {
        console.error('Usage: pqssh hosts remove <host_target>');
        process.exit(1);
      }
      const ok = store.removeKnownHost(positional[1]);
      console.log(ok ? `Removed ${positional[1]} from known_hosts` : 'Host target not found');
      return;
    }
    console.error(`Unknown hosts action '${action}'. Try: pqssh hosts list | pin | remove`);
    process.exit(1);
  }

  if (subcommand === 'nat' && positional[0] === 'probe') {
    const stunHost = String(flags['stun-host'] ?? config.nat.stun_host);
    const stunPort = flags['stun-port'] ? Number(flags['stun-port']) : config.nat.stun_port;
    const result = await probeStunEndpoint(stunHost, stunPort);
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (subcommand === 'status') {
    const sessions = store.listSessions(50);
    const active = sessions.filter((s) => s.state === 'active');
    if (active.length === 0) {
      console.log('No active pqssh sessions.');
    } else {
      console.log(`Active sessions (${active.length}):`);
      for (const s of active) {
        console.log(
          `  ${s.id}  ${s.username}@${s.peer_addr}  [${s.endpoint_type}/${s.transport_mode}]  ${s.kem_alg}+${s.sig_alg}+${s.cipher_alg}  in=${s.bytes_in}B out=${s.bytes_out}B`
        );
      }
    }
    return;
  }

  if (subcommand === 'config') {
    const action = positional[0] ?? 'show';
    if (action === 'show') {
      console.log(`Config file: ${configPath}`);
      console.log(JSON.stringify(config, null, 2));
      return;
    }
    if (action === 'set' && positional[1] && positional[2] !== undefined) {
      const [section, key] = positional[1].split('.');
      const rawVal = positional[2];
      const parsedVal =
        rawVal === 'true' ? true : rawVal === 'false' ? false : Number.isNaN(Number(rawVal)) ? rawVal : Number(rawVal);
      const next = structuredClone(config) as unknown as Record<string, Record<string, unknown>>;
      if (!next[section]) {
        console.error(`Unknown config section: ${section}`);
        process.exit(1);
      }
      next[section][key] = parsedVal;
      saveConfig(next as unknown as typeof config, configPath);
      store.appendAudit({
        eventType: 'config_change',
        severity: 'info',
        username: process.env.USER ?? 'cli',
        peer: 'cli',
        details: { key: positional[1], value: parsedVal },
        logStdout: false,
      });
      console.log(`Updated ${positional[1]} = ${String(parsedVal)}`);
      return;
    }
  }

  if (subcommand === 'agent') {
    const socketPath = String(flags.socket ?? config.mobile_agent.socket_path);
    const agentToken = String(
      flags.token ?? process.env.PQSSH_AGENT_TOKEN ?? crypto.randomBytes(24).toString('base64url')
    );
    if (fs.existsSync(socketPath)) {
      fs.unlinkSync(socketPath);
    }
    const daemon = new PqsshDaemon(configPath);
    await daemon.initHostKeys();
    const server = net.createServer((sock) => {
      attachServerProtocol({
        transport: createTcpTransport(sock),
        transportMode: 'mobile-socket',
        config: daemon.config,
        store: daemon.store,
        hostKeys: daemon,
        activeSessions: daemon.activeSessions,
      });
    });
    server.listen(socketPath, () => {
      fs.chmodSync(socketPath, 0o600);
      console.log(`pqssh mobile agent listening on UNIX socket ${socketPath}`);
      console.log(`  Auth Token (share out-of-band): ${agentToken}`);
    });
    return;
  }

  if (subcommand === 'audit' && positional[0] === 'verify') {
    const res = store.verifyAuditChain();
    if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.valid) {
      console.log(`Audit hash chain VALID (${res.totalRows} rows verified with SHA-384).`);
    } else {
      console.error(
        `Audit hash chain TAMPERED at seq=${res.brokenAtSeq}! Expected ${res.expectedHash}, got ${res.actualHash}`
      );
      process.exit(1);
    }
    return;
  }

  if (subcommand === 'benchmark') {
    const results = runHandshakeBenchmarks();
    console.table(results);
    return;
  }

  console.error(`Unknown subcommand: ${subcommand}`);
  console.error('Run "pqssh --help" to see quickstart guides and all commands.');
  process.exit(1);
}

main().catch((err) => {
  console.error(`[pqssh] Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
