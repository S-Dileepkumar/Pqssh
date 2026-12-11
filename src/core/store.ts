import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { sha384Hex } from './crypto.ts';
import type {
  AuditEventType,
  AuditLogRecord,
  AuditSeverity,
  AuditVerifyResult,
  AuthorizedKeyRecord,
  EncryptedKeyEnvelope,
  KnownHostRecord,
  ManagedKeyRecord,
  PqcCertificateRecord,
  PqsshCertificate,
  SessionRecord,
  SessionState,
  SignatureAlgorithm,
} from './types.ts';

const GENESIS_HASH = '0'.repeat(96); // 384-bit SHA-384 genesis anchor

export function computeAuditRowHash(row: {
  seq: number;
  timestamp: string;
  event_type: string;
  severity: string;
  username: string;
  peer: string;
  session_id: string | null;
  details_json: string;
  prev_hash: string;
}): string {
  const payload = [
    String(row.seq),
    row.timestamp,
    row.event_type,
    row.severity,
    row.username,
    row.peer,
    row.session_id ?? '',
    row.details_json,
    row.prev_hash,
  ].join('|');
  return sha384Hex(payload);
}

export class PqsshStore {
  public readonly db: DatabaseSync;
  public readonly keyDir: string;
  private auditListeners: Set<(entry: AuditLogRecord) => void> = new Set();
  private sessionListeners: Set<(sessions: SessionRecord[]) => void> = new Set();

  constructor(sqlitePath: string, keyDir: string) {
    const dbDir = path.dirname(path.resolve(sqlitePath));
    fs.mkdirSync(dbDir, { recursive: true });
    this.keyDir = path.resolve(keyDir);
    fs.mkdirSync(this.keyDir, { recursive: true, mode: 0o700 });

    this.db = new DatabaseSync(path.resolve(sqlitePath));
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = NORMAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.migrate();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        totp_secret TEXT,
        totp_enabled INTEGER NOT NULL DEFAULT 0,
        role TEXT NOT NULL DEFAULT 'admin',
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS dashboard_sessions (
        token_hash TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        role TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        peer_addr TEXT NOT NULL,
        endpoint_type TEXT NOT NULL,
        transport_mode TEXT NOT NULL,
        kem_alg TEXT NOT NULL,
        sig_alg TEXT NOT NULL,
        cipher_alg TEXT NOT NULL,
        hybrid_mode INTEGER NOT NULL,
        classical_fallback INTEGER NOT NULL DEFAULT 0,
        handshake_ms REAL NOT NULL,
        host_fingerprint TEXT NOT NULL,
        user_fingerprint TEXT NOT NULL,
        started_at TEXT NOT NULL,
        ended_at TEXT,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        bytes_in INTEGER NOT NULL DEFAULT 0,
        bytes_out INTEGER NOT NULL DEFAULT 0,
        state TEXT NOT NULL,
        termination_reason TEXT
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        seq INTEGER NOT NULL UNIQUE,
        timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        username TEXT NOT NULL,
        peer TEXT NOT NULL,
        session_id TEXT,
        details_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        row_hash TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS managed_keys (
        id TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        owner TEXT NOT NULL,
        algorithm TEXT NOT NULL,
        purpose TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        public_key_b64 TEXT NOT NULL,
        envelope_path TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        last_used_at TEXT,
        revoked_at TEXT
      );

      CREATE TABLE IF NOT EXISTS authorized_keys (
        fingerprint TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        username TEXT NOT NULL,
        algorithm TEXT NOT NULL,
        added_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS known_hosts (
        host_target TEXT PRIMARY KEY,
        host_fingerprint TEXT NOT NULL,
        algorithm TEXT NOT NULL,
        pinned_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS pqc_certs (
        serial TEXT PRIMARY KEY,
        principals_json TEXT NOT NULL,
        subject_fingerprint TEXT NOT NULL,
        subject_algorithm TEXT NOT NULL,
        issuer_fingerprint TEXT NOT NULL,
        valid_after TEXT NOT NULL,
        valid_before TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'active',
        revoked_at TEXT,
        issued_by TEXT NOT NULL,
        cert_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_logs(event_type);
      CREATE INDEX IF NOT EXISTS idx_sessions_state ON sessions(state);
    `);
  }

  public onAudit(listener: (entry: AuditLogRecord) => void): () => void {
    this.auditListeners.add(listener);
    return () => this.auditListeners.delete(listener);
  }

  public onSessionsChanged(listener: (sessions: SessionRecord[]) => void): () => void {
    this.sessionListeners.add(listener);
    return () => this.sessionListeners.delete(listener);
  }

  private emitSessionsChanged(): void {
    const all = this.listSessions(100);
    for (const cb of this.sessionListeners) {
      cb(all);
    }
  }

  // ---- Users & Auth ----
  public hasAnyAdmin(): boolean {
    const row = this.db.prepare('SELECT COUNT(*) as cnt FROM users').get() as { cnt: number };
    return row.cnt > 0;
  }

  public createAdminUser(username: string, passwordHash: string): void {
    const stmt = this.db.prepare(
      'INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)'
    );
    stmt.run(username, passwordHash, 'admin', new Date().toISOString());
  }

  public getUserByUsername(username: string): {
    id: number;
    username: string;
    password_hash: string;
    totp_secret: string | null;
    totp_enabled: number;
    role: string;
    created_at: string;
  } | null {
    const row = this.db
      .prepare('SELECT * FROM users WHERE username = ?')
      .get(username) as
      | {
          id: number;
          username: string;
          password_hash: string;
          totp_secret: string | null;
          totp_enabled: number;
          role: string;
          created_at: string;
        }
      | undefined;
    return row ?? null;
  }

  public updateUserTotp(username: string, secret: string | null, enabled: boolean): void {
    this.db
      .prepare('UPDATE users SET totp_secret = ?, totp_enabled = ? WHERE username = ?')
      .run(secret, enabled ? 1 : 0, username);
  }

  public createDashboardSession(username: string, role: string, ttlHours = 12): string {
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = sha384Hex(rawToken);
    const now = new Date();
    const expires = new Date(now.getTime() + ttlHours * 3600 * 1000);
    this.db
      .prepare(
        'INSERT INTO dashboard_sessions (token_hash, username, role, created_at, expires_at) VALUES (?, ?, ?, ?, ?)'
      )
      .run(tokenHash, username, role, now.toISOString(), expires.toISOString());
    return rawToken;
  }

  public validateDashboardSession(
    rawToken: string
  ): { username: string; role: string } | null {
    if (!rawToken) return null;
    const tokenHash = sha384Hex(rawToken);
    const row = this.db
      .prepare(
        'SELECT username, role, expires_at FROM dashboard_sessions WHERE token_hash = ?'
      )
      .get(tokenHash) as
      | { username: string; role: string; expires_at: string }
      | undefined;
    if (!row) return null;
    if (new Date(row.expires_at).getTime() <= Date.now()) {
      this.db
        .prepare('DELETE FROM dashboard_sessions WHERE token_hash = ?')
        .run(tokenHash);
      return null;
    }
    return { username: row.username, role: row.role };
  }

  public revokeDashboardSession(rawToken: string): void {
    if (!rawToken) return;
    const tokenHash = sha384Hex(rawToken);
    this.db
      .prepare('DELETE FROM dashboard_sessions WHERE token_hash = ?')
      .run(tokenHash);
  }

  // ---- Audit Logs (Append-only + SHA-384 Hash Chain) ----
  public appendAudit(params: {
    eventType: AuditEventType;
    severity?: AuditSeverity;
    username: string;
    peer: string;
    sessionId?: string | null;
    details: Record<string, unknown>;
    logStdout?: boolean;
  }): AuditLogRecord {
    const last = this.db
      .prepare('SELECT seq, row_hash FROM audit_logs ORDER BY seq DESC LIMIT 1')
      .get() as { seq: number; row_hash: string } | undefined;

    const seq = last ? last.seq + 1 : 1;
    const prevHash = last ? last.row_hash : GENESIS_HASH;
    const timestamp = new Date().toISOString();
    const severity = params.severity ?? 'info';
    const detailsJson = JSON.stringify(params.details);
    const sessionId = params.sessionId ?? null;

    const rowHash = computeAuditRowHash({
      seq,
      timestamp,
      event_type: params.eventType,
      severity,
      username: params.username,
      peer: params.peer,
      session_id: sessionId,
      details_json: detailsJson,
      prev_hash: prevHash,
    });

    const res = this.db
      .prepare(
        `INSERT INTO audit_logs
         (seq, timestamp, event_type, severity, username, peer, session_id, details_json, prev_hash, row_hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        seq,
        timestamp,
        params.eventType,
        severity,
        params.username,
        params.peer,
        sessionId,
        detailsJson,
        prevHash,
        rowHash
      );

    const record: AuditLogRecord = {
      id: Number(res.lastInsertRowid),
      seq,
      timestamp,
      event_type: params.eventType,
      severity,
      username: params.username,
      peer: params.peer,
      session_id: sessionId,
      details_json: detailsJson,
      prev_hash: prevHash,
      row_hash: rowHash,
    };

    if (params.logStdout !== false) {
      console.log(
        JSON.stringify({
          service: 'pqssh',
          journal: 'audit',
          seq: record.seq,
          ts: record.timestamp,
          event: record.event_type,
          severity: record.severity,
          user: record.username,
          peer: record.peer,
          session_id: record.session_id,
          row_hash: record.row_hash,
          details: params.details,
        })
      );
    }

    for (const cb of this.auditListeners) {
      cb(record);
    }

    return record;
  }

  public queryAuditLogs(filters: {
    user?: string;
    peer?: string;
    eventType?: string;
    fromDate?: string;
    toDate?: string;
    search?: string;
    limit?: number;
  }): AuditLogRecord[] {
    const clauses: string[] = [];
    const args: (string | number)[] = [];

    if (filters.user) {
      clauses.push('username LIKE ?');
      args.push(`%${filters.user}%`);
    }
    if (filters.peer) {
      clauses.push('peer LIKE ?');
      args.push(`%${filters.peer}%`);
    }
    if (filters.eventType && filters.eventType !== 'all') {
      clauses.push('event_type = ?');
      args.push(filters.eventType);
    }
    if (filters.fromDate) {
      clauses.push('timestamp >= ?');
      args.push(filters.fromDate);
    }
    if (filters.toDate) {
      clauses.push('timestamp <= ?');
      args.push(filters.toDate);
    }
    if (filters.search) {
      clauses.push('(username LIKE ? OR peer LIKE ? OR details_json LIKE ? OR event_type LIKE ?)');
      const q = `%${filters.search}%`;
      args.push(q, q, q, q);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(filters.limit ?? 200, 1), 2000);
    args.push(limit);

    return this.db
      .prepare(`SELECT * FROM audit_logs ${whereSql} ORDER BY seq DESC LIMIT ?`)
      .all(...args) as unknown as AuditLogRecord[];
  }

  public verifyAuditChain(): AuditVerifyResult {
    const rows = this.db
      .prepare('SELECT * FROM audit_logs ORDER BY seq ASC')
      .all() as unknown as AuditLogRecord[];

    let expectedPrev = GENESIS_HASH;
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return {
          valid: false,
          totalRows: rows.length,
          brokenAtSeq: row.seq,
          expectedHash: expectedPrev,
          actualHash: row.prev_hash,
        };
      }
      const recomputed = computeAuditRowHash({
        seq: row.seq,
        timestamp: row.timestamp,
        event_type: row.event_type,
        severity: row.severity,
        username: row.username,
        peer: row.peer,
        session_id: row.session_id,
        details_json: row.details_json,
        prev_hash: row.prev_hash,
      });
      if (recomputed !== row.row_hash) {
        return {
          valid: false,
          totalRows: rows.length,
          brokenAtSeq: row.seq,
          expectedHash: recomputed,
          actualHash: row.row_hash,
        };
      }
      expectedPrev = row.row_hash;
    }

    return { valid: true, totalRows: rows.length };
  }

  // ---- Sessions ----
  public createSession(session: SessionRecord): void {
    this.db
      .prepare(
        `INSERT INTO sessions (
          id, username, peer_addr, endpoint_type, transport_mode,
          kem_alg, sig_alg, cipher_alg, hybrid_mode, classical_fallback,
          handshake_ms, host_fingerprint, user_fingerprint, started_at,
          ended_at, duration_ms, bytes_in, bytes_out, state, termination_reason
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        session.id,
        session.username,
        session.peer_addr,
        session.endpoint_type,
        session.transport_mode,
        session.kem_alg,
        session.sig_alg,
        session.cipher_alg,
        session.hybrid_mode ? 1 : 0,
        session.classical_fallback ? 1 : 0,
        session.handshake_ms,
        session.host_fingerprint,
        session.user_fingerprint,
        session.started_at,
        session.ended_at,
        session.duration_ms,
        session.bytes_in,
        session.bytes_out,
        session.state,
        session.termination_reason
      );
    this.emitSessionsChanged();
  }

  public updateSessionTraffic(
    id: string,
    bytesInDelta: number,
    bytesOutDelta: number
  ): void {
    const existing = this.getSession(id);
    if (!existing) return;
    const durationMs = Math.max(
      0,
      Date.now() - new Date(existing.started_at).getTime()
    );
    this.db
      .prepare(
        'UPDATE sessions SET bytes_in = bytes_in + ?, bytes_out = bytes_out + ?, duration_ms = ? WHERE id = ?'
      )
      .run(bytesInDelta, bytesOutDelta, durationMs, id);
    this.emitSessionsChanged();
  }

  public updateSessionState(
    id: string,
    state: SessionState,
    reason: string | null = null
  ): void {
    const existing = this.getSession(id);
    if (!existing) return;
    const endedAt =
      state === 'active' ? null : new Date().toISOString();
    const durationMs = endedAt
      ? Math.max(0, new Date(endedAt).getTime() - new Date(existing.started_at).getTime())
      : existing.duration_ms;

    this.db
      .prepare(
        'UPDATE sessions SET state = ?, ended_at = ?, duration_ms = ?, termination_reason = ? WHERE id = ?'
      )
      .run(state, endedAt, durationMs, reason, id);
    this.emitSessionsChanged();
  }

  public getSession(id: string): SessionRecord | null {
    const row = this.db
      .prepare('SELECT * FROM sessions WHERE id = ?')
      .get(id) as Record<string, unknown> | undefined;
    return row ? this.mapSessionRow(row) : null;
  }

  public listSessions(limit = 100): SessionRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM sessions ORDER BY started_at DESC LIMIT ?')
      .all(limit) as Record<string, unknown>[];
    return rows.map((r) => this.mapSessionRow(r));
  }

  private mapSessionRow(row: Record<string, unknown>): SessionRecord {
    const state = row.state as SessionState;
    const startedAt = String(row.started_at);
    const liveDuration =
      state === 'active'
        ? Math.max(0, Date.now() - new Date(startedAt).getTime())
        : Number(row.duration_ms ?? 0);

    return {
      id: String(row.id),
      username: String(row.username),
      peer_addr: String(row.peer_addr),
      endpoint_type: row.endpoint_type as SessionRecord['endpoint_type'],
      transport_mode: row.transport_mode as SessionRecord['transport_mode'],
      kem_alg: String(row.kem_alg),
      sig_alg: String(row.sig_alg),
      cipher_alg: String(row.cipher_alg),
      hybrid_mode: Boolean(row.hybrid_mode),
      classical_fallback: Boolean(row.classical_fallback),
      handshake_ms: Number(row.handshake_ms),
      host_fingerprint: String(row.host_fingerprint),
      user_fingerprint: String(row.user_fingerprint),
      started_at: startedAt,
      ended_at: row.ended_at ? String(row.ended_at) : null,
      duration_ms: liveDuration,
      bytes_in: Number(row.bytes_in ?? 0),
      bytes_out: Number(row.bytes_out ?? 0),
      state,
      termination_reason: row.termination_reason
        ? String(row.termination_reason)
        : null,
    };
  }

  // ---- Managed Keys ----
  public saveManagedKey(params: {
    id: string;
    label: string;
    owner: string;
    purpose: 'host' | 'user' | 'kem';
    envelope: EncryptedKeyEnvelope;
  }): ManagedKeyRecord {
    const safeId = params.id.replace(/[^a-zA-Z0-9_-]/g, '');
    const envelopePath = path.resolve(this.keyDir, `${safeId}.pqkey.json`);
    if (!envelopePath.startsWith(this.keyDir + path.sep)) {
      throw new Error('Invalid key path');
    }
    fs.writeFileSync(envelopePath, JSON.stringify(params.envelope, null, 2), {
      mode: 0o600,
    });

    this.db
      .prepare(
        `INSERT INTO managed_keys (
          id, label, owner, algorithm, purpose, fingerprint,
          public_key_b64, envelope_path, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)`
      )
      .run(
        safeId,
        params.label,
        params.owner,
        params.envelope.algorithm,
        params.purpose,
        params.envelope.fingerprint,
        params.envelope.publicKeyB64,
        envelopePath,
        params.envelope.createdAt
      );

    return this.getManagedKey(safeId)!;
  }

  public getManagedKey(id: string): ManagedKeyRecord | null {
    const row = this.db
      .prepare(
        'SELECT id, label, owner, algorithm, purpose, fingerprint, public_key_b64, status, created_at, last_used_at, revoked_at FROM managed_keys WHERE id = ?'
      )
      .get(id) as ManagedKeyRecord | undefined;
    return row ?? null;
  }

  public getKeyEnvelope(id: string): EncryptedKeyEnvelope | null {
    const row = this.db
      .prepare('SELECT envelope_path FROM managed_keys WHERE id = ?')
      .get(id) as { envelope_path: string } | undefined;
    if (!row) return null;
    const resolved = path.resolve(row.envelope_path);
    if (!resolved.startsWith(this.keyDir + path.sep)) {
      throw new Error('Key envelope path escapes key directory');
    }
    if (!fs.existsSync(resolved)) return null;
    return JSON.parse(fs.readFileSync(resolved, 'utf8')) as EncryptedKeyEnvelope;
  }

  public listManagedKeys(): ManagedKeyRecord[] {
    return this.db
      .prepare(
        'SELECT id, label, owner, algorithm, purpose, fingerprint, public_key_b64, status, created_at, last_used_at, revoked_at FROM managed_keys ORDER BY created_at DESC'
      )
      .all() as unknown as ManagedKeyRecord[];
  }

  public getActiveHostKey(algorithm: SignatureAlgorithm): {
    record: ManagedKeyRecord;
    envelope: EncryptedKeyEnvelope;
  } | null {
    const row = this.db
      .prepare(
        "SELECT id FROM managed_keys WHERE purpose = 'host' AND algorithm = ? AND status = 'active' ORDER BY created_at DESC LIMIT 1"
      )
      .get(algorithm) as { id: string } | undefined;
    if (!row) return null;
    const record = this.getManagedKey(row.id);
    const envelope = this.getKeyEnvelope(row.id);
    if (!record || !envelope) return null;
    return { record, envelope };
  }

  public getActiveUserKey(
    owner: string,
    algorithm: SignatureAlgorithm
  ): { record: ManagedKeyRecord; envelope: EncryptedKeyEnvelope } | null {
    const row = this.db
      .prepare(
        "SELECT id FROM managed_keys WHERE purpose = 'user' AND owner = ? AND algorithm = ? AND status = 'active' ORDER BY created_at DESC LIMIT 1"
      )
      .get(owner, algorithm) as { id: string } | undefined;
    if (!row) return null;
    const record = this.getManagedKey(row.id);
    const envelope = this.getKeyEnvelope(row.id);
    if (!record || !envelope) return null;
    return { record, envelope };
  }

  public markKeyUsed(id: string): void {
    this.db
      .prepare('UPDATE managed_keys SET last_used_at = ? WHERE id = ?')
      .run(new Date().toISOString(), id);
  }

  public markKeyStatus(id: string, status: 'rotated' | 'revoked'): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        'UPDATE managed_keys SET status = ?, revoked_at = ? WHERE id = ?'
      )
      .run(status, status === 'revoked' ? now : null, id);
  }

  public isPublicKeyRevoked(fingerprint: string): boolean {
    const row = this.db
      .prepare(
        "SELECT status FROM managed_keys WHERE fingerprint = ? ORDER BY created_at DESC LIMIT 1"
      )
      .get(fingerprint) as { status: string } | undefined;
    return row?.status === 'revoked';
  }

  // ---- Short-Lived PQC Certificates & Revocation ----
  public savePqcCertificate(cert: PqsshCertificate, issuedBy: string): PqcCertificateRecord {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO pqc_certs (
          serial, principals_json, subject_fingerprint, subject_algorithm,
          issuer_fingerprint, valid_after, valid_before, status, revoked_at,
          issued_by, cert_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', NULL, ?, ?, ?)`
      )
      .run(
        cert.serial,
        JSON.stringify(cert.principals),
        cert.subjectFingerprint,
        cert.subjectAlgorithm,
        cert.issuerFingerprint,
        cert.validAfter,
        cert.validBefore,
        issuedBy,
        JSON.stringify(cert),
        now
      );
    return this.getPqcCertificate(cert.serial)!;
  }

  public getPqcCertificate(serial: string): PqcCertificateRecord | null {
    const row = this.db
      .prepare('SELECT * FROM pqc_certs WHERE serial = ?')
      .get(serial) as PqcCertificateRecord | undefined;
    return row ?? null;
  }

  public listPqcCertificates(): PqcCertificateRecord[] {
    return this.db
      .prepare('SELECT * FROM pqc_certs ORDER BY created_at DESC')
      .all() as unknown as PqcCertificateRecord[];
  }

  public revokePqcCertificate(serial: string): boolean {
    const res = this.db
      .prepare("UPDATE pqc_certs SET status = 'revoked', revoked_at = ? WHERE serial = ?")
      .run(new Date().toISOString(), serial);
    return res.changes > 0;
  }

  public isCertRevoked(serial: string, subjectFingerprint: string): boolean {
    if (this.isPublicKeyRevoked(subjectFingerprint)) return true;
    const row = this.db
      .prepare('SELECT status FROM pqc_certs WHERE serial = ? LIMIT 1')
      .get(serial) as { status: string } | undefined;
    return row?.status === 'revoked';
  }

  // ---- Authorized Client Keys & Pinned Known Hosts ----
  public addAuthorizedKey(params: {
    fingerprint: string;
    label: string;
    username: string;
    algorithm: SignatureAlgorithm;
    addedBy: string;
  }): AuthorizedKeyRecord {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO authorized_keys (fingerprint, label, username, algorithm, added_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(fingerprint) DO UPDATE SET
           label = excluded.label,
           username = excluded.username,
           algorithm = excluded.algorithm,
           added_by = excluded.added_by`
      )
      .run(
        params.fingerprint,
        params.label,
        params.username || '*',
        params.algorithm,
        params.addedBy,
        now
      );
    return this.db
      .prepare('SELECT * FROM authorized_keys WHERE fingerprint = ?')
      .get(params.fingerprint) as unknown as AuthorizedKeyRecord;
  }

  public removeAuthorizedKey(fingerprint: string): boolean {
    const res = this.db
      .prepare('DELETE FROM authorized_keys WHERE fingerprint = ?')
      .run(fingerprint);
    return res.changes > 0;
  }

  public listAuthorizedKeys(): AuthorizedKeyRecord[] {
    return this.db
      .prepare('SELECT * FROM authorized_keys ORDER BY created_at DESC')
      .all() as unknown as AuthorizedKeyRecord[];
  }

  public isClientKeyAuthorized(fingerprint: string, username: string): boolean {
    const row = this.db
      .prepare(
        "SELECT fingerprint, username FROM authorized_keys WHERE fingerprint = ? AND (username = '*' OR username = ?) LIMIT 1"
      )
      .get(fingerprint, username) as { fingerprint: string; username: string } | undefined;
    return Boolean(row);
  }

  public pinKnownHost(params: {
    hostTarget: string;
    hostFingerprint: string;
    algorithm: SignatureAlgorithm;
  }): KnownHostRecord {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO known_hosts (host_target, host_fingerprint, algorithm, pinned_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(host_target) DO UPDATE SET
           host_fingerprint = excluded.host_fingerprint,
           algorithm = excluded.algorithm,
           pinned_at = excluded.pinned_at`
      )
      .run(params.hostTarget, params.hostFingerprint, params.algorithm, now);
    return this.getKnownHost(params.hostTarget)!;
  }

  public getKnownHost(hostTarget: string): KnownHostRecord | null {
    const row = this.db
      .prepare('SELECT * FROM known_hosts WHERE host_target = ?')
      .get(hostTarget) as KnownHostRecord | undefined;
    return row ?? null;
  }

  public listKnownHosts(): KnownHostRecord[] {
    return this.db
      .prepare('SELECT * FROM known_hosts ORDER BY pinned_at DESC')
      .all() as unknown as KnownHostRecord[];
  }

  public removeKnownHost(hostTarget: string): boolean {
    const res = this.db
      .prepare('DELETE FROM known_hosts WHERE host_target = ?')
      .run(hostTarget);
    return res.changes > 0;
  }
}
