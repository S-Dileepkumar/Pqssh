import type {
  AuditLogRecord,
  AuditVerifyResult,
  AuthorizedKeyRecord,
  KnownHostRecord,
  ManagedKeyRecord,
  PqcCertificateRecord,
  PqsshCertificate,
  PqsshConfig,
  SessionRecord,
  SignatureAlgorithm,
} from '../core/types.ts';

export interface AuthStatusResponse {
  initialized: boolean;
  authenticated: boolean;
  user: {
    username: string;
    role: string;
    totpEnabled: boolean;
  } | null;
}

export interface BenchmarkEntry {
  suite: string;
  kemMs: number;
  signVerifyMs: number;
  totalHandshakeMs: number;
  wireBytes: number;
  quantumResistant: boolean;
}

export type TerminalRole = 'owner' | 'driver' | 'observer';

export interface SharedTerminalObserverSummary {
  sessionId: string;
  username: string;
  peerAddr: string;
  joinedAt: string;
  role: TerminalRole;
}

export interface SharedTerminalChatEvent {
  id: string;
  terminalId: string;
  actor: string;
  peerAddr: string;
  message: string;
  kind: 'chat' | 'annotation' | 'control_request';
  ts: string;
}

export interface PendingCommandApproval {
  id: string;
  terminalId: string;
  command: string;
  requestedBy: string;
  requestedSessionId: string;
  requestedPeer: string;
  matchedRule: string;
  createdAt: string;
  status: 'pending' | 'approved' | 'rejected';
  resolvedBy?: string;
  resolvedAt?: string;
}

export interface SelfTestCheckItem {
  name: string;
  standard: string;
  passed: boolean;
  detail: string;
}

export interface SelfTestReportResponse {
  passed: boolean;
  ranAt: string;
  durationMs: number;
  checks: SelfTestCheckItem[];
}

export interface ComplianceControlItem {
  id: string;
  name: string;
  standard: string;
  compliant: boolean;
  detail: string;
}

export interface ComplianceResponse {
  compliantCount: number;
  totalControls: number;
  controls: ComplianceControlItem[];
  selfTest: SelfTestReportResponse | null;
  metrics: {
    handshakesTotal: number;
    handshakeDurationMsSum: number;
    rejectedDowngradesTotal: number;
    rekeysTotal: number;
    authFailuresTotal: number;
  };
}

let memoryToken = '';

export function setAuthToken(token: string) {
  memoryToken = token;
}

export function getAuthToken(): string {
  return memoryToken;
}

async function apiFetch<T>(url: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set('X-Requested-With', 'pqssh-ui');
  if (memoryToken) {
    headers.set('Authorization', `Bearer ${memoryToken}`);
  }
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(url, {
    ...init,
    headers,
    credentials: 'include',
  });

  if (!res.ok) {
    const errBody = await res.json().catch(() => ({ error: res.statusText }));
    const err = new Error(errBody.error || `Request failed (${res.status})`) as Error & {
      status?: number;
      totpRequired?: boolean;
      pendingApproval?: PendingCommandApproval | null;
    };
    err.status = res.status;
    err.totpRequired = Boolean(errBody.totpRequired);
    err.pendingApproval = errBody.pendingApproval ?? null;
    throw err;
  }

  return res.json() as Promise<T>;
}

export const api = {
  authStatus: () => apiFetch<AuthStatusResponse>('/api/auth/status'),
  setupAdmin: (username: string, password: string) =>
    apiFetch<{ token: string; user: NonNullable<AuthStatusResponse['user']> }>('/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  login: (username: string, password: string, totpCode?: string) =>
    apiFetch<{ token: string; user: NonNullable<AuthStatusResponse['user']> }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password, totpCode }),
    }),
  logout: () => apiFetch<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),
  enrollTotp: () =>
    apiFetch<{ secret: string; otpauthUri: string }>('/api/auth/totp/enroll', {
      method: 'POST',
    }),
  confirmTotp: (code: string) =>
    apiFetch<{ totpEnabled: boolean }>('/api/auth/totp/confirm', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),
  disableTotp: () =>
    apiFetch<{ totpEnabled: boolean }>('/api/auth/totp/disable', {
      method: 'POST',
    }),
  getSessions: () =>
    apiFetch<{
      sessions: SessionRecord[];
      activeCount: number;
      totalBytesIn: number;
      totalBytesOut: number;
    }>('/api/sessions'),
  terminateSession: (id: string) =>
    apiFetch<{ terminated: boolean }>(`/api/sessions/${encodeURIComponent(id)}/terminate`, {
      method: 'POST',
    }),
  getAudit: (params: Record<string, string>) => {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v) qs.set(k, v);
    }
    return apiFetch<{ logs: AuditLogRecord[] }>(`/api/audit?${qs.toString()}`);
  },
  verifyAudit: () => apiFetch<AuditVerifyResult>('/api/audit/verify'),
  exportAuditBlob: async (format: 'json' | 'csv', params: Record<string, string>) => {
    const qs = new URLSearchParams({ format });
    for (const [k, v] of Object.entries(params)) {
      if (v) qs.set(k, v);
    }
    const headers = new Headers({ 'X-Requested-With': 'pqssh-ui' });
    if (memoryToken) headers.set('Authorization', `Bearer ${memoryToken}`);
    const res = await fetch(`/api/audit/export?${qs.toString()}`, {
      headers,
      credentials: 'include',
    });
    if (!res.ok) throw new Error('Export failed');
    return res.blob();
  },
  getKeys: () => apiFetch<{ keys: ManagedKeyRecord[] }>('/api/keys'),
  generateKey: (payload: {
    label: string;
    algorithm: string;
    purpose: string;
    passphrase: string;
  }) =>
    apiFetch<{ key: ManagedKeyRecord }>('/api/keys/generate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  rotateKey: (id: string, passphrase: string) =>
    apiFetch<{ key: ManagedKeyRecord }>(`/api/keys/${encodeURIComponent(id)}/rotate`, {
      method: 'POST',
      body: JSON.stringify({ passphrase }),
    }),
  revokeKey: (id: string) =>
    apiFetch<{ key: ManagedKeyRecord }>(`/api/keys/${encodeURIComponent(id)}/revoke`, {
      method: 'POST',
    }),
  getCerts: () =>
    apiFetch<{ certs: PqcCertificateRecord[]; caFingerprint: string }>('/api/certs'),
  issueCert: (payload: {
    principals: string[];
    ttlHours?: number;
    keyId?: string;
    subjectAlgorithm?: SignatureAlgorithm;
  }) =>
    apiFetch<{ cert: PqsshCertificate; record: PqcCertificateRecord }>('/api/certs/issue', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  revokeCert: (serial: string) =>
    apiFetch<{ revoked: boolean; serial: string }>(
      `/api/certs/${encodeURIComponent(serial)}/revoke`,
      { method: 'POST' }
    ),
  getAuthorizedKeys: () =>
    apiFetch<{ authorizedKeys: AuthorizedKeyRecord[]; enforced: boolean }>(
      '/api/access/authorized-keys'
    ),
  addAuthorizedKey: (payload: {
    fingerprint: string;
    label: string;
    username: string;
    algorithm: SignatureAlgorithm;
  }) =>
    apiFetch<{ key: AuthorizedKeyRecord }>('/api/access/authorized-keys', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  removeAuthorizedKey: (fingerprint: string) =>
    apiFetch<{ removed: boolean }>(
      `/api/access/authorized-keys/${encodeURIComponent(fingerprint)}`,
      { method: 'DELETE' }
    ),
  getKnownHosts: () => apiFetch<{ knownHosts: KnownHostRecord[] }>('/api/access/known-hosts'),
  pinKnownHost: (payload: {
    hostTarget: string;
    hostFingerprint: string;
    algorithm: SignatureAlgorithm;
  }) =>
    apiFetch<{ host: KnownHostRecord }>('/api/access/known-hosts', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  removeKnownHost: (target: string) =>
    apiFetch<{ removed: boolean }>(`/api/access/known-hosts/${encodeURIComponent(target)}`, {
      method: 'DELETE',
    }),
  getPolicy: () => apiFetch<{ config: PqsshConfig; configPath: string }>('/api/policy'),
  updatePolicy: (config: PqsshConfig) =>
    apiFetch<{ config: PqsshConfig }>('/api/policy', {
      method: 'PUT',
      body: JSON.stringify({ config }),
    }),
  getBenchmarks: (refresh = false) =>
    apiFetch<{ benchmarks: BenchmarkEntry[]; cached?: boolean }>(
      refresh ? '/api/benchmarks?refresh=1' : '/api/benchmarks'
    ),
  getCompliance: () => apiFetch<ComplianceResponse>('/api/compliance'),
  runSelfTest: () =>
    apiFetch<{ report: SelfTestReportResponse }>('/api/diagnostics/selftest', {
      method: 'POST',
    }),
  getNatStatus: () =>
    apiFetch<{
      stunPort: number;
      udpP2pPort: number;
      relayPath: string;
      activeRelayChannels: number;
      registeredPeers: {
        peerId: string;
        hostFingerprint: string;
        reflexiveAddr: string;
        connectedAt: string;
        activeChannels: number;
      }[];
      observedHttpPeer: string;
      obfuscation: PqsshConfig['obfuscation'];
      relayAuthRequired: boolean;
      relayTokenConfigured: boolean;
    }>('/api/nat/status'),
  probeNat: () =>
    apiFetch<{
      probe: {
        reachable: boolean;
        stunServer: string;
        observedIp: string;
        observedPort: number;
        localPort: number;
        rttMs: number;
        natType: string;
      };
    }>('/api/nat/probe', { method: 'POST' }),
  connectPipe: (payload: {
    mode: 'ws' | 'tcp' | 'relay' | 'udp-p2p';
    host?: string;
    port?: number;
    wsUrl?: string;
    targetPeerId?: string;
    expectedHostFingerprint?: string;
    endpointType: 'computer' | 'mobile' | 'website';
    noHybrid: boolean;
    sigAlg: SignatureAlgorithm;
    cipherAlg: 'chacha20-poly1305' | 'aes-256-gcm';
    username?: string;
    obfuscation?: {
      enabled: boolean;
      constantPacketBytes: number;
      chaffIntervalMs: number;
      timingJitterMs: number;
    };
  }) =>
    apiFetch<{
      sessionId: string;
      suite: string;
      kem: string;
      sig: string;
      cipher: string;
      hostFingerprint: string;
      userFingerprint: string;
      handshakeMs: number;
      obfuscation: {
        enabled: boolean;
        constantPacketBytes: number;
      };
    }>('/api/pipe/connect', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  execPipe: (sessionId: string, command: string) =>
    apiFetch<{ output: string; exitCode: number }>(
      `/api/pipe/${encodeURIComponent(sessionId)}/exec`,
      {
        method: 'POST',
        body: JSON.stringify({ command }),
      }
    ),
  rekeyPipe: (sessionId: string) =>
    apiFetch<{ epoch: number; sessionIdBindingPrefix: string }>(
      `/api/pipe/${encodeURIComponent(sessionId)}/rekey`,
      { method: 'POST' }
    ),
  closePipe: (sessionId: string) =>
    apiFetch<{ closed: boolean }>(`/api/pipe/${encodeURIComponent(sessionId)}/close`, {
      method: 'POST',
    }),
  testClassicalRejection: () =>
    apiFetch<{ rejected: boolean; reason?: string }>('/api/pipe/test-classical', {
      method: 'POST',
    }),
  getTerminals: () =>
    apiFetch<{
      terminals: {
        id: string;
        label: string;
        owner: string;
        allowObserverInput: boolean;
        fourEyesApproval: boolean;
        redactSecrets: boolean;
        ptyMode?: boolean;
        shellLabel?: string;
        createdAt: string;
        observerCount: number;
        observers: SharedTerminalObserverSummary[];
        pendingApprovals: PendingCommandApproval[];
        scrollbackBytes: number;
        recordedFrames: number;
      }[];
    }>('/api/terminals'),
  getTerminalSnapshot: (id: string) =>
    apiFetch<{
      terminal: {
        id: string;
        label: string;
        owner: string;
        allowObserverInput: boolean;
        fourEyesApproval: boolean;
        redactSecrets: boolean;
        ptyMode?: boolean;
        shellLabel?: string;
        scrollback: string;
        observers: SharedTerminalObserverSummary[];
        chatHistory: SharedTerminalChatEvent[];
        pendingApprovals: PendingCommandApproval[];
      };
    }>(`/api/terminals/${encodeURIComponent(id)}`),
  sendTerminalInput: (id: string, data: string) =>
    apiFetch<{ accepted: boolean }>(`/api/terminals/${encodeURIComponent(id)}/input`, {
      method: 'POST',
      body: JSON.stringify({ data }),
    }),
  sendTerminalChat: (
    id: string,
    message: string,
    kind: SharedTerminalChatEvent['kind'] = 'chat'
  ) =>
    apiFetch<{ event: SharedTerminalChatEvent }>(
      `/api/terminals/${encodeURIComponent(id)}/chat`,
      {
        method: 'POST',
        body: JSON.stringify({ message, kind }),
      }
    ),
  decideTerminalApproval: (
    id: string,
    approvalId: string,
    decision: 'approved' | 'rejected'
  ) =>
    apiFetch<{ ok: boolean; approval?: PendingCommandApproval }>(
      `/api/terminals/${encodeURIComponent(id)}/approvals/${encodeURIComponent(approvalId)}`,
      {
        method: 'POST',
        body: JSON.stringify({ decision }),
      }
    ),
  getSignedTerminalRecording: (id: string) =>
    apiFetch<{
      filename: string;
      asciicastJsonl: string;
      frameCount: number;
      digestSha384: string;
      sigAlgorithm: 'ml-dsa-65';
      signerFingerprint: string;
      signerPubKeyB64: string;
      signatureB64: string;
    }>(`/api/terminals/${encodeURIComponent(id)}/recording`),
  observePipe: (sessionId: string, terminalId?: string, readOnly?: boolean) =>
    apiFetch<{
      attached: {
        terminalId: string;
        label: string;
        allowObserverInput: boolean;
        role: TerminalRole;
        ptyMode?: boolean;
        scrollback: string;
        observers: SharedTerminalObserverSummary[];
        chatHistory: SharedTerminalChatEvent[];
        pendingApprovals: PendingCommandApproval[];
      };
    }>(`/api/pipe/${encodeURIComponent(sessionId)}/observe`, {
      method: 'POST',
      body: JSON.stringify({ terminalId, readOnly }),
    }),
  sendPipeObserverInput: (sessionId: string, terminalId: string, data: string) =>
    apiFetch<{
      accepted: boolean;
      reason?: string;
      pendingApproval?: PendingCommandApproval | null;
    }>(`/api/pipe/${encodeURIComponent(sessionId)}/observe-input`, {
      method: 'POST',
      body: JSON.stringify({ terminalId, data }),
    }),
  sendPipeChat: (
    sessionId: string,
    terminalId: string,
    message: string,
    kind: SharedTerminalChatEvent['kind'] = 'chat'
  ) =>
    apiFetch<{ event: SharedTerminalChatEvent }>(
      `/api/pipe/${encodeURIComponent(sessionId)}/chat`,
      {
        method: 'POST',
        body: JSON.stringify({ terminalId, message, kind }),
      }
    ),
  decidePipeApproval: (
    sessionId: string,
    terminalId: string,
    approvalId: string,
    decision: 'approved' | 'rejected'
  ) =>
    apiFetch<{ ok: boolean; approval?: PendingCommandApproval }>(
      `/api/pipe/${encodeURIComponent(sessionId)}/approvals/${encodeURIComponent(approvalId)}`,
      {
        method: 'POST',
        body: JSON.stringify({ terminalId, decision }),
      }
    ),
  getLocalShells: () =>
    apiFetch<{ environment: LocalEnvironmentInfo; shells: LocalShellProfile[] }>(
      '/api/terminals/local/shells'
    ),
  openLocalTerminal: (payload?: {
    shellId?: string;
    cwd?: string;
    cols?: number;
    rows?: number;
    allowObserverInput?: boolean;
  }) =>
    apiFetch<{
      terminalId: string;
      label: string;
      shellId: string;
      shellLabel: string;
      pid: number;
      cwd: string;
      isWsl: boolean;
      ptyMode: boolean;
      allowObserverInput: boolean;
      hostFingerprint: string;
      suite: string;
      scrollback: string;
      observers: SharedTerminalObserverSummary[];
    }>('/api/terminals/local', {
      method: 'POST',
      body: JSON.stringify(payload ?? {}),
    }),
  resizeLocalTerminal: (terminalId: string, cols: number, rows: number) =>
    apiFetch<{ ok: boolean }>(`/api/terminals/local/${encodeURIComponent(terminalId)}/resize`, {
      method: 'POST',
      body: JSON.stringify({ cols, rows }),
    }),
  closeLocalTerminal: (terminalId: string) =>
    apiFetch<{ closed: boolean }>(`/api/terminals/local/${encodeURIComponent(terminalId)}`, {
      method: 'DELETE',
    }),
};

export interface LocalShellProfile {
  id: string;
  label: string;
  kind: 'wsl' | 'bash' | 'zsh' | 'sh' | 'powershell' | 'cmd';
  command: string;
  args: string[];
  description: string;
  isWsl: boolean;
  available: boolean;
}

export interface LocalEnvironmentInfo {
  platform: string;
  arch: string;
  hostname: string;
  username: string;
  isWsl: boolean;
  wslDistro: string | null;
  defaultCwd: string;
  pythonPtyAvailable: boolean;
}

