import crypto from 'node:crypto';

export type TerminalRole = 'owner' | 'driver' | 'observer';

export interface SharedTerminalObserver {
  sessionId: string;
  username: string;
  peerAddr: string;
  joinedAt: string;
  role: TerminalRole;
  onOutput: (event: SharedTerminalOutputEvent) => void;
  onPresence: (event: SharedTerminalPresenceEvent) => void;
  onChat?: (event: SharedTerminalChatEvent) => void;
  onApproval?: (event: SharedTerminalApprovalEvent) => void;
  onClosed: (reason: string) => void;
}

export interface SharedTerminalOutputEvent {
  terminalId: string;
  data: string;
  source: 'host' | 'observer' | 'system';
  actor?: string;
  ts: string;
}

export interface SharedTerminalObserverSummary {
  sessionId: string;
  username: string;
  peerAddr: string;
  joinedAt: string;
  role: TerminalRole;
}

export interface SharedTerminalPresenceEvent {
  terminalId: string;
  event: 'joined' | 'left' | 'role_changed';
  username: string;
  role?: TerminalRole;
  observers: SharedTerminalObserverSummary[];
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

export interface SharedTerminalApprovalEvent {
  terminalId: string;
  approval: PendingCommandApproval;
}

export interface SharedTerminalRoomSummary {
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
}

interface InternalRoom {
  id: string;
  label: string;
  owner: string;
  allowObserverInput: boolean;
  fourEyesApproval: boolean;
  redactSecretsEnabled: boolean;
  ptyMode: boolean;
  shellLabel?: string;
  createdAt: string;
  createdMs: number;
  scrollbackChunks: string[];
  scrollbackBytes: number;
  castFrames: [number, 'o' | 'i', string][];
  chatHistory: SharedTerminalChatEvent[];
  pendingApprovals: Map<string, PendingCommandApproval>;
  observers: Map<string, SharedTerminalObserver>;
  onInput: (
    data: string,
    actor: { sessionId: string; username: string; peerAddr: string }
  ) => void;
  onResize?: (cols: number, rows: number) => void;
  onClose?: () => void;
}

const MAX_SCROLLBACK_BYTES = 65536;
const MAX_INPUT_BYTES = 8192;
const MAX_CHAT_HISTORY = 100;
const MAX_CAST_FRAMES = 4000;

const SECRET_PATTERNS: [RegExp, string][] = [
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED:PRIVATE_KEY]'],
  [/\b(Authorization:\s*Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, '$1[REDACTED:TOKEN]'],
  [/\b(PQSSH_[A-Z0-9_]+|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|STRIPE_SECRET_KEY)\s*=\s*['"]?[^\s'"]{6,}['"]?/gi, '$1=[REDACTED:SECRET]'],
  [/\b(password|passwd|passphrase|secret|api[_-]?key|token)\s*[:=]\s*['"]?[^\s'",;]{4,}['"]?/gi, '$1=[REDACTED:SECRET]'],
  [/\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b/g, '[REDACTED:CREDENTIAL]'],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, '[REDACTED:JWT]'],
];

export function redactSecrets(input: string): string {
  let out = input;
  for (const [pattern, replacement] of SECRET_PATTERNS) {
    out = out.replace(pattern, replacement);
  }
  return out;
}

const DANGEROUS_COMMAND_RULES: [RegExp, string][] = [
  [/\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force)\b/i, 'destructive_rm_rf'],
  [/\bmkfs(\.[a-z0-9]+)?\b/i, 'filesystem_format'],
  [/\bdd\s+if=.*\bof=\/dev\//i, 'raw_block_write'],
  [/\bchmod\s+(-R\s+)?0?777\b/i, 'insecure_chmod_777'],
  [/^\s*sudo\b/i, 'privilege_escalation_sudo'],
  [/\b(shutdown|reboot|poweroff|halt)\b/i, 'system_power_control'],
  [/(curl|wget)[^|\n]*\|\s*(sh|bash|zsh)\b/i, 'remote_pipe_exec'],
  [/:\(\)\s*\{\s*:\|:\s*&\s*\};:/, 'fork_bomb'],
];

export function detectDangerousCommand(commandLine: string): string | null {
  for (const [pattern, label] of DANGEROUS_COMMAND_RULES) {
    if (pattern.test(commandLine)) return label;
  }
  return null;
}

export class SharedTerminalHub {
  private rooms = new Map<string, InternalRoom>();
  private outputListeners = new Set<(event: SharedTerminalOutputEvent) => void>();
  private roomListeners = new Set<(rooms: SharedTerminalRoomSummary[]) => void>();
  private chatListeners = new Set<(event: SharedTerminalChatEvent) => void>();
  private approvalListeners = new Set<(event: SharedTerminalApprovalEvent) => void>();

  public onOutput(cb: (event: SharedTerminalOutputEvent) => void): () => void {
    this.outputListeners.add(cb);
    return () => this.outputListeners.delete(cb);
  }

  public onRoomsChanged(cb: (rooms: SharedTerminalRoomSummary[]) => void): () => void {
    this.roomListeners.add(cb);
    return () => this.roomListeners.delete(cb);
  }

  public onChat(cb: (event: SharedTerminalChatEvent) => void): () => void {
    this.chatListeners.add(cb);
    return () => this.chatListeners.delete(cb);
  }

  public onApproval(cb: (event: SharedTerminalApprovalEvent) => void): () => void {
    this.approvalListeners.add(cb);
    return () => this.approvalListeners.delete(cb);
  }

  private notifyRooms(): void {
    const summary = this.listRooms();
    for (const cb of this.roomListeners) cb(summary);
  }

  public createRoom(params: {
    id?: string;
    label: string;
    owner: string;
    allowObserverInput: boolean;
    fourEyesApproval?: boolean;
    redactSecrets?: boolean;
    ptyMode?: boolean;
    shellLabel?: string;
    onInput: (
      data: string,
      actor: { sessionId: string; username: string; peerAddr: string }
    ) => void;
    onResize?: (cols: number, rows: number) => void;
    onClose?: () => void;
  }): SharedTerminalRoomSummary {
    const cleanId =
      (params.id || 'default').replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 64) || 'default';
    if (this.rooms.has(cleanId)) {
      this.closeRoom(cleanId, 'Replaced by new shared terminal');
    }
    const nowMs = Date.now();
    const room: InternalRoom = {
      id: cleanId,
      label: params.label.slice(0, 80),
      owner: params.owner.slice(0, 64),
      allowObserverInput: params.allowObserverInput,
      fourEyesApproval: params.fourEyesApproval ?? true,
      redactSecretsEnabled: params.redactSecrets ?? true,
      ptyMode: Boolean(params.ptyMode),
      shellLabel: params.shellLabel,
      createdAt: new Date(nowMs).toISOString(),
      createdMs: nowMs,
      scrollbackChunks: [],
      scrollbackBytes: 0,
      castFrames: [],
      chatHistory: [],
      pendingApprovals: new Map(),
      observers: new Map(),
      onInput: params.onInput,
      onResize: params.onResize,
      onClose: params.onClose,
    };
    this.rooms.set(cleanId, room);
    this.notifyRooms();
    return this.summarizeRoom(room);
  }

  public resolveRoomId(requestedId?: string): string | null {
    const clean = requestedId?.trim();
    if (clean && this.rooms.has(clean)) return clean;
    if ((!clean || clean === 'default') && this.rooms.size > 0) {
      return this.rooms.keys().next().value ?? null;
    }
    return null;
  }

  public getRoomSnapshot(terminalId?: string): {
    id: string;
    label: string;
    owner: string;
    allowObserverInput: boolean;
    fourEyesApproval: boolean;
    redactSecrets: boolean;
    ptyMode: boolean;
    shellLabel?: string;
    scrollback: string;
    observers: SharedTerminalObserverSummary[];
    chatHistory: SharedTerminalChatEvent[];
    pendingApprovals: PendingCommandApproval[];
  } | null {
    const id = this.resolveRoomId(terminalId);
    if (!id) return null;
    const room = this.rooms.get(id)!;
    return {
      id: room.id,
      label: room.label,
      owner: room.owner,
      allowObserverInput: room.allowObserverInput,
      fourEyesApproval: room.fourEyesApproval,
      redactSecrets: room.redactSecretsEnabled,
      ptyMode: room.ptyMode,
      shellLabel: room.shellLabel,
      scrollback: room.scrollbackChunks.join(''),
      observers: this.getObserverList(room),
      chatHistory: [...room.chatHistory],
      pendingApprovals: Array.from(room.pendingApprovals.values()),
    };
  }

  public listRooms(): SharedTerminalRoomSummary[] {
    return Array.from(this.rooms.values()).map((r) => this.summarizeRoom(r));
  }

  private getObserverList(room: InternalRoom): SharedTerminalObserverSummary[] {
    return Array.from(room.observers.values()).map((o) => ({
      sessionId: o.sessionId,
      username: o.username,
      peerAddr: o.peerAddr,
      joinedAt: o.joinedAt,
      role: o.role,
    }));
  }

  private summarizeRoom(room: InternalRoom): SharedTerminalRoomSummary {
    return {
      id: room.id,
      label: room.label,
      owner: room.owner,
      allowObserverInput: room.allowObserverInput,
      fourEyesApproval: room.fourEyesApproval,
      redactSecrets: room.redactSecretsEnabled,
      ptyMode: room.ptyMode,
      shellLabel: room.shellLabel,
      createdAt: room.createdAt,
      observerCount: room.observers.size,
      observers: this.getObserverList(room),
      pendingApprovals: Array.from(room.pendingApprovals.values()).filter(
        (a) => a.status === 'pending'
      ),
      scrollbackBytes: room.scrollbackBytes,
      recordedFrames: room.castFrames.length,
    };
  }

  public emitOutput(
    terminalId: string,
    rawData: string,
    source: 'host' | 'observer' | 'system' = 'host',
    actor?: string
  ): void {
    const room = this.rooms.get(terminalId);
    if (!room || !rawData) return;

    const data = room.redactSecretsEnabled ? redactSecrets(rawData) : rawData;

    room.scrollbackChunks.push(data);
    room.scrollbackBytes += data.length;
    while (room.scrollbackBytes > MAX_SCROLLBACK_BYTES && room.scrollbackChunks.length > 1) {
      const removed = room.scrollbackChunks.shift()!;
      room.scrollbackBytes -= removed.length;
    }

    const elapsedSec = Number(((Date.now() - room.createdMs) / 1000).toFixed(4));
    room.castFrames.push([elapsedSec, 'o', data]);
    if (room.castFrames.length > MAX_CAST_FRAMES) {
      room.castFrames.shift();
    }

    const ev: SharedTerminalOutputEvent = {
      terminalId,
      data,
      source,
      actor,
      ts: new Date().toISOString(),
    };
    for (const obs of room.observers.values()) {
      obs.onOutput(ev);
    }
    for (const listener of this.outputListeners) {
      listener(ev);
    }
  }

  public subscribe(
    requestedTerminalId: string | undefined,
    observer: Omit<SharedTerminalObserver, 'role'> & { role?: TerminalRole }
  ): {
    terminalId: string;
    label: string;
    allowObserverInput: boolean;
    role: TerminalRole;
    ptyMode?: boolean;
    scrollback: string;
    observers: SharedTerminalObserverSummary[];
    chatHistory: SharedTerminalChatEvent[];
    pendingApprovals: PendingCommandApproval[];
  } | null {
    const id = this.resolveRoomId(requestedTerminalId);
    if (!id) return null;
    const room = this.rooms.get(id)!;
    const assignedRole: TerminalRole =
      observer.role ?? (room.allowObserverInput ? 'driver' : 'observer');
    const fullObs: SharedTerminalObserver = { ...observer, role: assignedRole };
    room.observers.set(observer.sessionId, fullObs);

    const observers = this.getObserverList(room);
    const presenceEvent: SharedTerminalPresenceEvent = {
      terminalId: id,
      event: 'joined',
      username: observer.username,
      role: assignedRole,
      observers,
    };
    for (const existing of room.observers.values()) {
      if (existing.sessionId !== observer.sessionId) {
        existing.onPresence(presenceEvent);
      }
    }
    this.notifyRooms();

    return {
      terminalId: id,
      label: room.label,
      allowObserverInput: room.allowObserverInput,
      role: assignedRole,
      ptyMode: room.ptyMode,
      scrollback: room.scrollbackChunks.join(''),
      observers,
      chatHistory: [...room.chatHistory],
      pendingApprovals: Array.from(room.pendingApprovals.values()).filter(
        (a) => a.status === 'pending'
      ),
    };
  }

  public resizeRoom(terminalId: string, cols: number, rows: number): boolean {
    const room = this.rooms.get(terminalId);
    if (!room?.onResize) return false;
    room.onResize(cols, rows);
    return true;
  }

  public setObserverRole(
    terminalId: string,
    targetSessionId: string,
    nextRole: TerminalRole
  ): boolean {
    const room = this.rooms.get(terminalId);
    if (!room) return false;
    const obs = room.observers.get(targetSessionId);
    if (!obs) return false;
    obs.role = nextRole;

    const observers = this.getObserverList(room);
    const ev: SharedTerminalPresenceEvent = {
      terminalId,
      event: 'role_changed',
      username: obs.username,
      role: nextRole,
      observers,
    };
    for (const o of room.observers.values()) {
      o.onPresence(ev);
    }
    this.emitOutput(
      terminalId,
      `\n[control] ${obs.username} role set to ${nextRole.toUpperCase()}\n`,
      'system'
    );
    this.notifyRooms();
    return true;
  }

  public unsubscribe(terminalId: string, sessionId: string): void {
    const room = this.rooms.get(terminalId);
    if (!room) return;
    const removed = room.observers.get(sessionId);
    if (!removed) return;
    room.observers.delete(sessionId);

    const observers = this.getObserverList(room);
    const presenceEvent: SharedTerminalPresenceEvent = {
      terminalId,
      event: 'left',
      username: removed.username,
      observers,
    };
    for (const obs of room.observers.values()) {
      obs.onPresence(presenceEvent);
    }
    this.notifyRooms();
  }

  public postChat(
    terminalId: string,
    actor: { username: string; peerAddr: string },
    rawMessage: string,
    kind: SharedTerminalChatEvent['kind'] = 'chat'
  ): SharedTerminalChatEvent | null {
    const id = this.resolveRoomId(terminalId);
    if (!id) return null;
    const room = this.rooms.get(id)!;
    const cleanMsg = (room.redactSecretsEnabled ? redactSecrets(rawMessage) : rawMessage)
      .trim()
      .slice(0, 1000);
    if (!cleanMsg) return null;

    const ev: SharedTerminalChatEvent = {
      id: `msg_${crypto.randomBytes(4).toString('hex')}`,
      terminalId: id,
      actor: actor.username,
      peerAddr: actor.peerAddr,
      message: cleanMsg,
      kind,
      ts: new Date().toISOString(),
    };
    room.chatHistory.push(ev);
    if (room.chatHistory.length > MAX_CHAT_HISTORY) {
      room.chatHistory.shift();
    }
    for (const obs of room.observers.values()) {
      obs.onChat?.(ev);
    }
    for (const listener of this.chatListeners) {
      listener(ev);
    }
    return ev;
  }

  public submitObserverInput(
    terminalId: string,
    rawData: string,
    actor: { sessionId: string; username: string; peerAddr: string; bypassFourEyes?: boolean }
  ): { accepted: boolean; pendingApproval?: PendingCommandApproval; reason?: string } {
    const room = this.rooms.get(terminalId);
    if (!room) {
      return { accepted: false, reason: `Shared terminal '${terminalId}' is not active` };
    }
    if (!room.allowObserverInput) {
      return {
        accepted: false,
        reason: 'Shared terminal is locked in read-only mode by the host',
      };
    }

    const observerRec = room.observers.get(actor.sessionId);
    if (observerRec && observerRec.role === 'observer') {
      return {
        accepted: false,
        reason: 'Your role is read-only observer. Request driver control to share commands.',
      };
    }

    const sanitized = rawData.slice(0, MAX_INPUT_BYTES);
    if (!sanitized) {
      return { accepted: false, reason: 'Empty input ignored' };
    }

    if (room.fourEyesApproval && !actor.bypassFourEyes && actor.username !== room.owner) {
      const rule = detectDangerousCommand(sanitized);
      if (rule) {
        const approval: PendingCommandApproval = {
          id: `apr_${crypto.randomBytes(4).toString('hex')}`,
          terminalId,
          command: sanitized.trim(),
          requestedBy: actor.username,
          requestedSessionId: actor.sessionId,
          requestedPeer: actor.peerAddr,
          matchedRule: rule,
          createdAt: new Date().toISOString(),
          status: 'pending',
        };
        room.pendingApprovals.set(approval.id, approval);
        const ev: SharedTerminalApprovalEvent = { terminalId, approval };
        for (const obs of room.observers.values()) {
          obs.onApproval?.(ev);
        }
        for (const listener of this.approvalListeners) {
          listener(ev);
        }
        this.emitOutput(
          terminalId,
          `\n[4-eyes] Command from ${actor.username} held for second-operator approval (${rule}): "${approval.command}" [${approval.id}]\n`,
          'system'
        );
        this.notifyRooms();
        return {
          accepted: false,
          pendingApproval: approval,
          reason: `Held for four-eyes approval (${rule}; ID ${approval.id})`,
        };
      }
    }

    room.onInput(sanitized, actor);
    return { accepted: true };
  }

  public resolvePendingApproval(params: {
    terminalId: string;
    approvalId: string;
    decision: 'approved' | 'rejected';
    approverUsername: string;
    approverSessionId: string;
  }): { ok: boolean; approval?: PendingCommandApproval; reason?: string } {
    const room = this.rooms.get(params.terminalId);
    if (!room) return { ok: false, reason: 'Shared terminal room not found' };
    const approval = room.pendingApprovals.get(params.approvalId);
    if (!approval || approval.status !== 'pending') {
      return { ok: false, reason: 'Pending approval request not found' };
    }
    if (
      params.decision === 'approved' &&
      approval.requestedSessionId === params.approverSessionId &&
      approval.requestedBy === params.approverUsername
    ) {
      return {
        ok: false,
        reason: 'Four-eyes policy requires a second distinct operator to approve',
      };
    }

    approval.status = params.decision;
    approval.resolvedBy = params.approverUsername;
    approval.resolvedAt = new Date().toISOString();

    const ev: SharedTerminalApprovalEvent = { terminalId: params.terminalId, approval };
    for (const obs of room.observers.values()) {
      obs.onApproval?.(ev);
    }
    for (const listener of this.approvalListeners) {
      listener(ev);
    }

    if (params.decision === 'approved') {
      this.emitOutput(
        params.terminalId,
        `\n[4-eyes] ${params.approverUsername} APPROVED command [${approval.id}] from ${approval.requestedBy}\n`,
        'system'
      );
      room.onInput(`${approval.command}\n`, {
        sessionId: approval.requestedSessionId,
        username: approval.requestedBy,
        peerAddr: approval.requestedPeer,
      });
    } else {
      this.emitOutput(
        params.terminalId,
        `\n[4-eyes] ${params.approverUsername} REJECTED command [${approval.id}] from ${approval.requestedBy}\n`,
        'system'
      );
    }

    this.notifyRooms();
    return { ok: true, approval };
  }

  public exportAsciicast(terminalId: string): {
    filename: string;
    asciicastJsonl: string;
    frameCount: number;
  } | null {
    const id = this.resolveRoomId(terminalId);
    if (!id) return null;
    const room = this.rooms.get(id)!;
    const header = JSON.stringify({
      version: 2,
      width: 120,
      height: 36,
      timestamp: Math.floor(room.createdMs / 1000),
      title: `pqssh:${room.id} (${room.label})`,
      env: { TERM: 'xterm-256color', SHELL: 'pqssh' },
    });
    const lines = [header, ...room.castFrames.map((f) => JSON.stringify(f))];
    return {
      filename: `pqssh-${room.id}-${Math.floor(room.createdMs / 1000)}.cast`,
      asciicastJsonl: lines.join('\n') + '\n',
      frameCount: room.castFrames.length,
    };
  }

  public closeRoom(terminalId: string, reason = 'Host closed shared terminal'): void {
    const room = this.rooms.get(terminalId);
    if (!room) return;
    this.rooms.delete(terminalId);
    try {
      room.onClose?.();
    } catch {
      // ignore
    }
    for (const obs of room.observers.values()) {
      obs.onClosed(reason);
    }
    room.observers.clear();
    this.notifyRooms();
  }
}
