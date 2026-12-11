export type KemAlgorithm = 'ml-kem-768' | 'x25519-ml-kem-768';
export type SignatureAlgorithm = 'ml-dsa-65' | 'slh-dsa-sha2-128s' | 'ed25519-ml-dsa-65';
export type CipherAlgorithm = 'chacha20-poly1305' | 'aes-256-gcm';
export type EndpointType = 'computer' | 'mobile' | 'website';
export type TransportMode = 'tcp' | 'ws' | 'mobile-socket' | 'udp-p2p' | 'relay';
export type SessionState = 'active' | 'closed' | 'terminated' | 'rejected';

export type AuditEventType =
  | 'connect'
  | 'auth_success'
  | 'auth_failure'
  | 'kex_negotiated'
  | 'kex_rekey'
  | 'policy_exception'
  | 'session_end'
  | 'dashboard_login'
  | 'dashboard_login_failed'
  | 'config_change'
  | 'session_kill'
  | 'key_generated'
  | 'key_rotated'
  | 'key_revoked'
  | 'cert_issued'
  | 'cert_revoked'
  | 'nat_traversal'
  | 'relay_established'
  | 'relay_closed'
  | 'terminal_shared'
  | 'terminal_input'
  | 'terminal_approval'
  | 'file_transfer'
  | 'port_forward';

export type AuditSeverity = 'info' | 'warning' | 'critical';

export interface PqsshConfig {
  daemon: {
    listen_host: string;
    ssh_port: number;
    dashboard_bind: string;
    dashboard_port: number;
    tls_cert_path: string;
    tls_key_path: string;
    data_dir: string;
    key_dir: string;
  };
  crypto: {
    primary_kem: KemAlgorithm;
    allow_hybrid: boolean;
    require_pqc: boolean;
    allow_classical_fallback: boolean;
    primary_signature: SignatureAlgorithm;
    allowed_signatures: SignatureAlgorithm[];
    allowed_ciphers: CipherAlgorithm[];
    kdf: 'hkdf-sha-384';
    enforce_authorized_keys: boolean;
    rekey_after_packets: number;
    rekey_after_minutes: number;
  };
  audit: {
    sqlite_path: string;
    hash_chaining: boolean;
    retention_days: number;
    log_to_stdout_json: boolean;
  };
  gateway: {
    ws_path: string;
    max_frame_bytes: number;
    heartbeat_interval_ms: number;
  };
  mobile_agent: {
    socket_path: string;
    tcp_port: number;
    require_token_auth: boolean;
  };
  obfuscation: {
    enabled: boolean;
    constant_packet_bytes: number;
    chaff_interval_ms: number;
    timing_jitter_ms: number;
    pad_handshake: boolean;
  };
  nat: {
    stun_port: number;
    stun_host: string;
    relay_path: string;
    enable_relay: boolean;
    enable_udp_punch: boolean;
    punch_timeout_ms: number;
    require_relay_auth: boolean;
  };
}

export interface AuthorizedKeyRecord {
  fingerprint: string;
  label: string;
  username: string;
  algorithm: SignatureAlgorithm;
  added_by: string;
  created_at: string;
}

export interface KnownHostRecord {
  host_target: string;
  host_fingerprint: string;
  algorithm: SignatureAlgorithm;
  pinned_at: string;
}

export interface PqsshCertificate {
  version: 1;
  serial: string;
  principals: string[];
  subjectPublicKeyB64: string;
  subjectFingerprint: string;
  subjectAlgorithm: SignatureAlgorithm;
  issuerFingerprint: string;
  issuerPubKeyB64: string;
  issuerAlgorithm: 'ml-dsa-65';
  validAfter: string;
  validBefore: string;
  extensions: {
    permitPty: boolean;
    permitPortForwarding: boolean;
    permitFileTransfer: boolean;
  };
  caSignatureB64: string;
}

export interface PqcCertificateRecord {
  serial: string;
  principals_json: string;
  subject_fingerprint: string;
  subject_algorithm: SignatureAlgorithm;
  issuer_fingerprint: string;
  valid_after: string;
  valid_before: string;
  status: 'active' | 'revoked';
  revoked_at: string | null;
  issued_by: string;
  cert_json: string;
  created_at: string;
}

export interface EncryptedKeyEnvelope {
  version: 1;
  algorithm: 'ml-kem-768' | SignatureAlgorithm;
  kdf: 'argon2id';
  kdfParams: {
    memorySize: number;
    iterations: number;
    parallelism: number;
    saltB64: string;
  };
  cipher: 'aes-256-gcm';
  ivB64: string;
  authTagB64: string;
  ciphertextB64: string;
  publicKeyB64: string;
  fingerprint: string;
  createdAt: string;
}

export interface ManagedKeyRecord {
  id: string;
  label: string;
  owner: string;
  algorithm: 'ml-kem-768' | SignatureAlgorithm;
  purpose: 'host' | 'user' | 'kem';
  fingerprint: string;
  public_key_b64: string;
  status: 'active' | 'rotated' | 'revoked';
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}

export interface SessionRecord {
  id: string;
  username: string;
  peer_addr: string;
  endpoint_type: EndpointType;
  transport_mode: TransportMode;
  kem_alg: string;
  sig_alg: string;
  cipher_alg: string;
  hybrid_mode: boolean;
  classical_fallback: boolean;
  handshake_ms: number;
  host_fingerprint: string;
  user_fingerprint: string;
  started_at: string;
  ended_at: string | null;
  duration_ms: number;
  bytes_in: number;
  bytes_out: number;
  state: SessionState;
  termination_reason: string | null;
}

export interface AuditLogRecord {
  id: number;
  seq: number;
  timestamp: string;
  event_type: AuditEventType;
  severity: AuditSeverity;
  username: string;
  peer: string;
  session_id: string | null;
  details_json: string;
  prev_hash: string;
  row_hash: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  totalRows: number;
  brokenAtSeq?: number;
  expectedHash?: string;
  actualHash?: string;
}
