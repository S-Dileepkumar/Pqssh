import fs from 'node:fs';
import path from 'node:path';
import { parse as parseToml, stringify as stringifyToml } from 'smol-toml';
import type {
  CipherAlgorithm,
  KemAlgorithm,
  PqsshConfig,
  SignatureAlgorithm,
} from './types.ts';

export const DEFAULT_CONFIG: PqsshConfig = {
  daemon: {
    listen_host: '0.0.0.0',
    ssh_port: 2222,
    dashboard_bind: '127.0.0.1',
    dashboard_port: 8443,
    tls_cert_path: './data/certs/dashboard.crt',
    tls_key_path: './data/certs/dashboard.key',
    data_dir: './data',
    key_dir: './data/keys',
  },
  crypto: {
    primary_kem: 'ml-kem-768',
    allow_hybrid: true,
    require_pqc: true,
    allow_classical_fallback: false,
    primary_signature: 'ml-dsa-65',
    allowed_signatures: ['ml-dsa-65', 'ed25519-ml-dsa-65', 'slh-dsa-sha2-128s'],
    allowed_ciphers: ['chacha20-poly1305', 'aes-256-gcm'],
    kdf: 'hkdf-sha-384',
    enforce_authorized_keys: false,
    rekey_after_packets: 500,
    rekey_after_minutes: 30,
  },
  audit: {
    sqlite_path: './data/pqssh.db',
    hash_chaining: true,
    retention_days: 365,
    log_to_stdout_json: true,
  },
  gateway: {
    ws_path: '/pqssh',
    max_frame_bytes: 65536,
    heartbeat_interval_ms: 15000,
  },
  mobile_agent: {
    socket_path: '/tmp/pqssh-agent.sock',
    tcp_port: 2223,
    require_token_auth: true,
  },
  obfuscation: {
    enabled: true,
    constant_packet_bytes: 1024,
    chaff_interval_ms: 4000,
    timing_jitter_ms: 25,
    pad_handshake: true,
  },
  nat: {
    stun_port: 3478,
    stun_host: '127.0.0.1',
    relay_path: '/pqssh-relay',
    enable_relay: true,
    enable_udp_punch: true,
    punch_timeout_ms: 2500,
    require_relay_auth: true,
  },
};

export function resolveConfigPath(): string {
  if (process.env.PQSSH_CONFIG) {
    return path.resolve(process.env.PQSSH_CONFIG);
  }
  const etcPath = '/etc/pqssh/pqssh.toml';
  if (fs.existsSync(etcPath)) {
    return etcPath;
  }
  return path.resolve('data/pqssh.toml');
}

export function loadConfig(configPath = resolveConfigPath()): PqsshConfig {
  if (!fs.existsSync(configPath)) {
    const dir = path.dirname(configPath);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(configPath, stringifyToml(DEFAULT_CONFIG), 'utf8');
    return structuredClone(DEFAULT_CONFIG);
  }

  const raw = fs.readFileSync(configPath, 'utf8');
  const parsed = parseToml(raw) as Partial<PqsshConfig>;
  return {
    daemon: { ...DEFAULT_CONFIG.daemon, ...(parsed.daemon ?? {}) },
    crypto: { ...DEFAULT_CONFIG.crypto, ...(parsed.crypto ?? {}) },
    audit: { ...DEFAULT_CONFIG.audit, ...(parsed.audit ?? {}) },
    gateway: { ...DEFAULT_CONFIG.gateway, ...(parsed.gateway ?? {}) },
    mobile_agent: {
      ...DEFAULT_CONFIG.mobile_agent,
      ...(parsed.mobile_agent ?? {}),
    },
    obfuscation: {
      ...DEFAULT_CONFIG.obfuscation,
      ...(parsed.obfuscation ?? {}),
    },
    nat: {
      ...DEFAULT_CONFIG.nat,
      ...(parsed.nat ?? {}),
    },
  };
}

export function saveConfig(
  nextConfig: PqsshConfig,
  configPath = resolveConfigPath()
): PqsshConfig {
  const dir = path.dirname(configPath);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(configPath, stringifyToml(nextConfig), 'utf8');
  return nextConfig;
}

export interface PolicyNegotiationInput {
  offeredKems: string[];
  offeredSigs: string[];
  offeredCiphers: string[];
  clientNoHybrid?: boolean;
  clientAllowClassical?: boolean;
}

export interface PolicyNegotiationResult {
  accepted: boolean;
  reason?: string;
  kem?: KemAlgorithm | 'classical-x25519';
  sig?: SignatureAlgorithm | 'classical-ed25519';
  cipher?: CipherAlgorithm;
  hybridMode: boolean;
  isClassicalFallback: boolean;
  policyException: boolean;
  warning?: string;
}

const PQC_KEMS: KemAlgorithm[] = ['ml-kem-768', 'x25519-ml-kem-768'];
const CLASSICAL_KEMS = ['curve25519-sha256', 'ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256'];
const PQC_SIGS: SignatureAlgorithm[] = ['ml-dsa-65', 'ed25519-ml-dsa-65', 'slh-dsa-sha2-128s'];
const ALLOWED_CIPHERS: CipherAlgorithm[] = ['chacha20-poly1305', 'aes-256-gcm'];

export function evaluatePolicyNegotiation(
  policy: PqsshConfig['crypto'],
  input: PolicyNegotiationInput
): PolicyNegotiationResult {
  // 1. Check cipher suite (>= 256-bit AEAD only)
  const cipher = input.offeredCiphers.find(
    (c): c is CipherAlgorithm =>
      ALLOWED_CIPHERS.includes(c as CipherAlgorithm) &&
      policy.allowed_ciphers.includes(c as CipherAlgorithm)
  );
  if (!cipher) {
    return {
      accepted: false,
      reason: 'No mutually supported >=256-bit AEAD cipher (chacha20-poly1305 or aes-256-gcm required)',
      hybridMode: false,
      isClassicalFallback: false,
      policyException: true,
    };
  }

  // 2. Check if peer offers any PQC KEM
  const peerPqcKems = input.offeredKems.filter((k): k is KemAlgorithm =>
    PQC_KEMS.includes(k as KemAlgorithm)
  );
  const peerPqcSigs = input.offeredSigs.filter(
    (s): s is SignatureAlgorithm =>
      PQC_SIGS.includes(s as SignatureAlgorithm) &&
      policy.allowed_signatures.includes(s as SignatureAlgorithm)
  );

  // Classical-only peer detection
  if (peerPqcKems.length === 0 || peerPqcSigs.length === 0) {
    const offeredClassical =
      input.offeredKems.some((k) => CLASSICAL_KEMS.includes(k) || k === 'classical-x25519') ||
      input.offeredSigs.some((s) => s === 'ssh-ed25519' || s === 'ssh-rsa' || s === 'classical-ed25519');

    if (
      policy.allow_classical_fallback &&
      input.clientAllowClassical &&
      !policy.require_pqc
    ) {
      return {
        accepted: true,
        kem: 'classical-x25519',
        sig: 'classical-ed25519',
        cipher,
        hybridMode: false,
        isClassicalFallback: true,
        policyException: true,
        warning:
          'POLICY EXCEPTION: Negotiated classical-only fallback (no post-quantum KEM/signature).',
      };
    }

    return {
      accepted: false,
      reason: offeredClassical
        ? 'Classical-only connection rejected: peer lacks required ML-KEM-768 and ML-DSA-65/SLH-DSA support'
        : 'Peer did not advertise a compliant PQC KEM or signature algorithm',
      hybridMode: false,
      isClassicalFallback: true,
      policyException: true,
    };
  }

  // 3. Select KEM (respect --no-hybrid or policy.allow_hybrid)
  let selectedKem: KemAlgorithm | undefined;
  if (input.clientNoHybrid || !policy.allow_hybrid) {
    if (peerPqcKems.includes('ml-kem-768')) {
      selectedKem = 'ml-kem-768';
    } else {
      return {
        accepted: false,
        reason: 'Pure PQC mode (--no-hybrid) enforced, but peer did not offer ml-kem-768',
        hybridMode: false,
        isClassicalFallback: false,
        policyException: true,
      };
    }
  } else {
    if (peerPqcKems.includes(policy.primary_kem)) {
      selectedKem = policy.primary_kem;
    } else if (peerPqcKems.includes('x25519-ml-kem-768')) {
      selectedKem = 'x25519-ml-kem-768';
    } else {
      selectedKem = 'ml-kem-768';
    }
  }

  // 4. Select Signature
  const selectedSig: SignatureAlgorithm = peerPqcSigs.includes(policy.primary_signature)
    ? policy.primary_signature
    : peerPqcSigs[0];

  const isWeakerThanPrimary =
    selectedKem !== policy.primary_kem && policy.primary_kem === 'x25519-ml-kem-768';

  return {
    accepted: true,
    kem: selectedKem,
    sig: selectedSig,
    cipher,
    hybridMode: selectedKem === 'x25519-ml-kem-768',
    isClassicalFallback: false,
    policyException: false,
    warning: isWeakerThanPrimary
      ? `Negotiated ${selectedKem} instead of configured primary ${policy.primary_kem}`
      : undefined,
  };
}
