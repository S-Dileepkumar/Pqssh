import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import type {
  AuditLogRecord,
  KnownHostRecord,
  PqsshConfig,
  SessionRecord,
  SignatureAlgorithm,
} from '../core/types.ts';
import type { ToastMessage } from '../components/ui/index.tsx';
import {
  api,
  getAuthToken,
  setAuthToken,
  type AuthStatusResponse,
  type LocalEnvironmentInfo,
  type LocalShellProfile,
  type PendingCommandApproval,
  type SharedTerminalChatEvent,
  type SharedTerminalObserverSummary,
} from './api.ts';

export type RouteId =
  | 'terminal'
  | 'devices'
  | 'sessions'
  | 'activity'
  | 'keys'
  | 'settings';

export type ThemePreference = 'dark' | 'light' | 'system';
export type TerminalColorScheme = 'pqssh-dark' | 'pqssh-light' | 'high-contrast';
export type ConnectionPreset = 'recommended' | 'privacy' | 'fastest';
export type TransportMode = 'ws' | 'relay' | 'udp-p2p' | 'tcp';

export interface DeviceSavedMeta {
  id: string;
  name: string;
  targetPeerId: string;
  hostHint?: string;
  platform: 'linux' | 'android' | 'ios' | 'other';
  preferredPreset: ConnectionPreset;
  preferredMode: TransportMode;
  wsUrl?: string;
  expectedFingerprint?: string;
  favorite?: boolean;
  lastConnectedAt?: string;
  sigAlg?: SignatureAlgorithm;
  cipherAlg?: 'chacha20-poly1305' | 'aes-256-gcm';
  noHybrid?: boolean;
  obfuscation?: {
    enabled: boolean;
    constantPacketBytes: number;
    chaffIntervalMs: number;
    timingJitterMs: number;
  };
}

export interface DeviceViewModel extends DeviceSavedMeta {
  online: boolean;
  reflexiveAddr?: string;
  activeChannels: number;
  trusted: boolean;
  pinnedFingerprint?: string;
}

export interface TerminalPaneModel {
  paneId: string;
  deviceId: string;
  deviceName: string;
  mode: TransportMode;
  preset: ConnectionPreset;
  host?: string;
  port?: number;
  wsUrl?: string;
  targetPeerId?: string;
  expectedHostFingerprint?: string;
  sigAlg: SignatureAlgorithm;
  cipherAlg: 'chacha20-poly1305' | 'aes-256-gcm';
  noHybrid: boolean;
  obfuscation: {
    enabled: boolean;
    constantPacketBytes: number;
    chaffIntervalMs: number;
    timingJitterMs: number;
  };
  sessionId: string | null;
  suite: string;
  hostFingerprint: string;
  userFingerprint: string;
  handshakeMs: number;
  rekeyEpoch: number;
  status: 'connecting' | 'connected' | 'reconnecting' | 'disconnected' | 'error';
  errorText?: string;
  reconnectCountdown?: number;
  sharedRoomId?: string;
  sharedAttachedPipeId?: string | null;
  sharedAllowInput?: boolean;
  sharedRole?: string;
  ptyMode?: boolean;
  localShellId?: string;
  initialScrollback?: string;
  observers: SharedTerminalObserverSummary[];
  chatHistory: SharedTerminalChatEvent[];
  pendingApprovals: PendingCommandApproval[];
  notes: string;
  recordingActive: boolean;
  recordingStartedAt?: string;
}

export interface TerminalTabModel {
  id: string;
  title: string;
  splitDirection: 'none' | 'right' | 'down';
  panes: TerminalPaneModel[];
  activePaneId: string;
}

export interface QuickSnippet {
  id: string;
  label: string;
  command: string;
}

export interface UiPreferences {
  theme: ThemePreference;
  railPinned: boolean;
  fontSize: number;
  fontFamily: 'JetBrains Mono Variable' | 'ui-monospace';
  ligatures: boolean;
  termTheme: TerminalColorScheme;
  copyOnSelect: boolean;
  bellEnabled: boolean;
  onboardingDismissed: boolean;
  onboardingCompleted: {
    deviceAdded: boolean;
    terminalOpened: boolean;
    sharedOnce: boolean;
  };
  walkthroughDismissed: boolean;
  walkthroughSkipOnLogin: boolean;
  zenMode: boolean;
  sideDrawerOpen: boolean;
  sideDrawerTab: 'chat' | 'approvals' | 'notes' | 'recording';
  filesDrawerOpen: boolean;
  quickActionsOpen: boolean;
}

export interface NatStatusSnapshot {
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
}

export interface LiveMonitorEvent {
  kind: string;
  pipeSessionId?: string;
  event?: Record<string, unknown>;
  terminals?: unknown[];
  nonce: number;
}

export interface NotificationItem {
  id: string;
  kind: 'approval' | 'alert' | 'fingerprint';
  title: string;
  detail: string;
  ts: string;
  route: RouteId;
}

const PREFS_KEY = 'pqssh_ui_prefs_v2';
const DEVICES_KEY = 'pqssh_saved_devices_v2';
const SNIPPETS_KEY = 'pqssh_snippets_v2';

const DEFAULT_PREFS: UiPreferences = {
  theme: 'dark',
  railPinned: false,
  fontSize: 13,
  fontFamily: 'JetBrains Mono Variable',
  ligatures: false,
  termTheme: 'pqssh-dark',
  copyOnSelect: true,
  bellEnabled: false,
  onboardingDismissed: false,
  onboardingCompleted: {
    deviceAdded: false,
    terminalOpened: false,
    sharedOnce: false,
  },
  walkthroughDismissed: false,
  walkthroughSkipOnLogin: false,
  zenMode: false,
  sideDrawerOpen: false,
  sideDrawerTab: 'approvals',
  filesDrawerOpen: false,
  quickActionsOpen: true,
};

const DEFAULT_DEVICES: DeviceSavedMeta[] = [
  {
    id: 'local-daemon',
    name: 'This Server (local-daemon)',
    targetPeerId: 'local-daemon',
    platform: 'linux',
    preferredPreset: 'recommended',
    preferredMode: 'ws',
    favorite: true,
  },
];

const DEFAULT_SNIPPETS: QuickSnippet[] = [
  { id: 'info', label: 'Connection Info', command: 'pqssh-info' },
  { id: 'whoami', label: 'Current User', command: 'whoami' },
  { id: 'uname', label: 'System Info', command: 'uname -a' },
  { id: 'date', label: 'Server Time', command: 'date' },
  { id: 'ping', label: 'Ping Check', command: 'ping' },
];

function safeReadStorage<T>(key: string, fallback: T): T {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    return { ...fallback, ...JSON.parse(raw) };
  } catch {
    return fallback;
  }
}

function safeReadArray<T>(key: string, fallback: T[]): T[] {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : fallback;
  } catch {
    return fallback;
  }
}

function safeWriteStorage(key: string, val: unknown) {
  try {
    window.localStorage.setItem(key, JSON.stringify(val));
  } catch {
    // Ignore storage quota or private mode failures
  }
}

function parseRouteFromHash(): RouteId {
  const raw = window.location.hash.replace(/^#\/?/, '').split('?')[0].toLowerCase();
  if (
    raw === 'terminal' ||
    raw === 'devices' ||
    raw === 'sessions' ||
    raw === 'activity' ||
    raw === 'keys' ||
    raw === 'settings'
  ) {
    return raw;
  }
  return 'terminal';
}

function parseJoinFromHash(): { roomId: string; readOnly: boolean } | null {
  const hash = window.location.hash;
  const qIdx = hash.indexOf('?');
  if (qIdx === -1) return null;
  const params = new URLSearchParams(hash.slice(qIdx + 1));
  const roomId = params.get('join')?.trim();
  if (!roomId) return null;
  return { roomId, readOnly: params.get('readonly') === '1' };
}

export function resolvePresetOptions(
  preset: ConnectionPreset,
  explicitMode?: TransportMode
): {
  mode: TransportMode;
  sigAlg: SignatureAlgorithm;
  cipherAlg: 'chacha20-poly1305' | 'aes-256-gcm';
  noHybrid: boolean;
  obfuscation: {
    enabled: boolean;
    constantPacketBytes: number;
    chaffIntervalMs: number;
    timingJitterMs: number;
  };
} {
  if (preset === 'privacy') {
    return {
      mode: explicitMode ?? 'relay',
      sigAlg: 'ed25519-ml-dsa-65',
      cipherAlg: 'chacha20-poly1305',
      noHybrid: false,
      obfuscation: {
        enabled: true,
        constantPacketBytes: 2048,
        chaffIntervalMs: 2000,
        timingJitterMs: 45,
      },
    };
  }
  if (preset === 'fastest') {
    return {
      mode: explicitMode ?? 'tcp',
      sigAlg: 'ml-dsa-65',
      cipherAlg: 'aes-256-gcm',
      noHybrid: false,
      obfuscation: {
        enabled: false,
        constantPacketBytes: 512,
        chaffIntervalMs: 0,
        timingJitterMs: 0,
      },
    };
  }
  return {
    mode: explicitMode ?? 'ws',
    sigAlg: 'ml-dsa-65',
    cipherAlg: 'chacha20-poly1305',
    noHybrid: false,
    obfuscation: {
      enabled: true,
      constantPacketBytes: 1024,
      chaffIntervalMs: 4000,
      timingJitterMs: 25,
    },
  };
}

interface PqsshContextValue {
  authState: AuthStatusResponse | null;
  refreshAuth: () => Promise<void>;
  setAuthenticatedUser: (user: NonNullable<AuthStatusResponse['user']>) => void;
  logout: () => Promise<void>;

  route: RouteId;
  navigate: (next: RouteId) => void;

  prefs: UiPreferences;
  updatePrefs: (patch: Partial<UiPreferences>) => void;
  resolvedTheme: 'dark' | 'light';

  sessions: SessionRecord[];
  sessionsLoading: boolean;
  refreshSessions: () => Promise<void>;
  terminateSession: (id: string) => Promise<void>;

  natStatus: NatStatusSnapshot | null;
  refreshNatStatus: () => Promise<void>;

  knownHosts: KnownHostRecord[];
  refreshKnownHosts: () => Promise<void>;

  devices: DeviceViewModel[];
  saveDeviceMeta: (device: DeviceSavedMeta) => void;
  renameDevice: (id: string, name: string) => void;
  toggleFavoriteDevice: (id: string) => void;
  forgetDevice: (id: string) => Promise<void>;

  wsConnected: boolean;
  liveAuditEvents: AuditLogRecord[];
  lastTerminalEvent: LiveMonitorEvent | null;
  notifications: NotificationItem[];

  tabs: TerminalTabModel[];
  activeTabId: string | null;
  setActiveTabId: (id: string) => void;
  localEnv: LocalEnvironmentInfo | null;
  localShells: LocalShellProfile[];
  openLocalTerminalTab: (
    shellId?: string,
    cwd?: string,
    allowObserverInput?: boolean
  ) => Promise<string>;
  sendLocalTerminalInput: (terminalId: string, data: string) => void;
  resizeLocalTerminal: (terminalId: string, cols: number, rows: number) => void;
  openDeviceTab: (opts: {
    device: DeviceSavedMeta;
    preset?: ConnectionPreset;
    mode?: TransportMode;
    host?: string;
    port?: number;
    wsUrl?: string;
    expectedHostFingerprint?: string;
    sigAlg?: SignatureAlgorithm;
    cipherAlg?: 'chacha20-poly1305' | 'aes-256-gcm';
    noHybrid?: boolean;
    obfuscation?: DeviceSavedMeta['obfuscation'];
    joinSharedRoomId?: string;
    tabTitle?: string;
    autoShare?: boolean;
    autoShareTerminalId?: string;
    autoShareReadOnly?: boolean;
  }) => Promise<string>;
  closeTab: (tabId: string) => Promise<void>;
  renameTab: (tabId: string, title: string) => void;
  reorderTabs: (fromId: string, toId: string) => void;
  splitActiveTab: (dir: 'right' | 'down') => void;
  closeSplitPane: (tabId: string, paneId: string) => void;
  setActivePane: (tabId: string, paneId: string) => void;
  updatePane: (paneId: string, updater: (p: TerminalPaneModel) => TerminalPaneModel) => void;
  reconnectPane: (paneId: string) => Promise<void>;
  rekeyPane: (paneId: string) => Promise<void>;
  startSharingPane: (
    paneId: string,
    terminalId?: string,
    readOnly?: boolean
  ) => Promise<void>;
  stopSharingPane: (paneId: string) => void;

  snippets: QuickSnippet[];
  addSnippet: (label: string, command: string) => void;
  removeSnippet: (id: string) => void;

  toasts: ToastMessage[];
  pushToast: (tone: ToastMessage['tone'], text: string) => void;
  dismissToast: (id: string) => void;

  commandPaletteOpen: boolean;
  setCommandPaletteOpen: (open: boolean) => void;
  shortcutsOpen: boolean;
  setShortcutsOpen: (open: boolean) => void;
  connectDialogOpen: boolean;
  setConnectDialogOpen: (open: boolean) => void;
  connectPreselectDeviceId: string | null;
  openConnectDialog: (deviceId?: string) => void;
  addDeviceOpen: boolean;
  setAddDeviceOpen: (open: boolean) => void;
  healthModalOpen: boolean;
  setHealthModalOpen: (open: boolean) => void;
  qrPairingOpen: boolean;
  setQrPairingOpen: (open: boolean) => void;
  qrPairingDeviceId: string | null;
  openQrPairingModal: (deviceId?: string) => void;
  walkthroughOpen: boolean;
  setWalkthroughOpen: (open: boolean) => void;
}

const PqsshContext = createContext<PqsshContextValue | null>(null);

export function PqsshProvider({ children }: { children: React.ReactNode }) {
  const [authState, setAuthState] = useState<AuthStatusResponse | null>(null);
  const [route, setRoute] = useState<RouteId>(() => parseRouteFromHash());
  const [prefs, setPrefs] = useState<UiPreferences>(() =>
    safeReadStorage(PREFS_KEY, DEFAULT_PREFS)
  );
  const [systemDark, setSystemDark] = useState<boolean>(() =>
    typeof window !== 'undefined'
      ? window.matchMedia('(prefers-color-scheme: dark)').matches
      : true
  );

  const [sessions, setSessions] = useState<SessionRecord[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(false);
  const [natStatus, setNatStatus] = useState<NatStatusSnapshot | null>(null);
  const [knownHosts, setKnownHosts] = useState<KnownHostRecord[]>([]);
  const [savedDevices, setSavedDevices] = useState<DeviceSavedMeta[]>(() =>
    safeReadArray(DEVICES_KEY, DEFAULT_DEVICES)
  );
  const [snippets, setSnippets] = useState<QuickSnippet[]>(() =>
    safeReadArray(SNIPPETS_KEY, DEFAULT_SNIPPETS)
  );

  const [wsConnected, setWsConnected] = useState(false);
  const monitorWsRef = useRef<WebSocket | null>(null);
  const [localEnv, setLocalEnv] = useState<LocalEnvironmentInfo | null>(null);
  const [localShells, setLocalShells] = useState<LocalShellProfile[]>([]);
  const [liveAuditEvents, setLiveAuditEvents] = useState<AuditLogRecord[]>([]);
  const [lastTerminalEvent, setLastTerminalEvent] = useState<LiveMonitorEvent | null>(null);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);

  const [tabs, setTabs] = useState<TerminalTabModel[]>([]);
  const [activeTabId, setActiveTabId] = useState<string | null>(null);
  const tabsRef = useRef<TerminalTabModel[]>([]);
  tabsRef.current = tabs;
  const routeRef = useRef<RouteId>(route);
  routeRef.current = route;

  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [connectDialogOpen, setConnectDialogOpen] = useState(false);
  const [connectPreselectDeviceId, setConnectPreselectDeviceId] = useState<string | null>(null);
  const [addDeviceOpen, setAddDeviceOpen] = useState(false);
  const [healthModalOpen, setHealthModalOpen] = useState(false);
  const [qrPairingOpen, setQrPairingOpen] = useState(false);
  const [qrPairingDeviceId, setQrPairingDeviceId] = useState<string | null>(null);
  const [walkthroughOpen, setWalkthroughOpen] = useState(false);
  const initialWalkthroughCheckedRef = useRef(false);

  const pushToast = useCallback((tone: ToastMessage['tone'], text: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-3), { id, tone, text }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3800);
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  // Theme resolution & DOM attribute sync
  useEffect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const resolvedTheme: 'dark' | 'light' =
    prefs.theme === 'system' ? (systemDark ? 'dark' : 'light') : prefs.theme;

  useEffect(() => {
    document.documentElement.dataset.theme = resolvedTheme;
  }, [resolvedTheme]);

  const updatePrefs = useCallback((patch: Partial<UiPreferences>) => {
    setPrefs((prev) => {
      const next = { ...prev, ...patch };
      safeWriteStorage(PREFS_KEY, next);
      return next;
    });
  }, []);

  // Hash routing sync
  useEffect(() => {
    const onHashChange = () => setRoute(parseRouteFromHash());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const navigate = useCallback((next: RouteId) => {
    setRoute(next);
    if (window.location.hash !== `#${next}`) {
      window.location.hash = `#${next}`;
    }
  }, []);

  const refreshAuth = useCallback(async () => {
    const status = await api.authStatus();
    setAuthState(status);
    if (status.authenticated && status.user && !initialWalkthroughCheckedRef.current) {
      initialWalkthroughCheckedRef.current = true;
      const latestPrefs = safeReadStorage(PREFS_KEY, DEFAULT_PREFS);
      if (!latestPrefs.walkthroughDismissed && !latestPrefs.walkthroughSkipOnLogin) {
        setWalkthroughOpen(true);
      }
    }
  }, []);

  useEffect(() => {
    void refreshAuth();
  }, [refreshAuth]);

  const setAuthenticatedUser = useCallback(
    (user: NonNullable<AuthStatusResponse['user']>) => {
      setAuthState({ initialized: true, authenticated: true, user });
      initialWalkthroughCheckedRef.current = true;
      const latestPrefs = safeReadStorage(PREFS_KEY, DEFAULT_PREFS);
      if (!latestPrefs.walkthroughSkipOnLogin) {
        setWalkthroughOpen(true);
      }
    },
    []
  );

  const logout = useCallback(async () => {
    await api.logout();
    setAuthToken('');
    setTabs([]);
    setActiveTabId(null);
    setWalkthroughOpen(false);
    await refreshAuth();
  }, [refreshAuth]);

  const refreshSessions = useCallback(async () => {
    setSessionsLoading(true);
    try {
      const res = await api.getSessions();
      setSessions(res.sessions);
    } finally {
      setSessionsLoading(false);
    }
  }, []);

  const refreshNatStatus = useCallback(async () => {
    try {
      const res = await api.getNatStatus();
      setNatStatus(res);
    } catch {
      // ignore transient error
    }
  }, []);

  const refreshKnownHosts = useCallback(async () => {
    try {
      const res = await api.getKnownHosts();
      setKnownHosts(res.knownHosts);
    } catch {
      // ignore
    }
  }, []);

  const terminateSession = useCallback(
    async (id: string) => {
      await api.terminateSession(id);
      await refreshSessions();
      pushToast('ok', `Session ${id.slice(0, 12)} disconnected.`);
    },
    [refreshSessions, pushToast]
  );

  // Initial authenticated data + WebSocket monitor
  useEffect(() => {
    if (!authState?.authenticated) return;
    void refreshSessions();
    void refreshNatStatus();
    void refreshKnownHosts();

    api
      .getLocalShells()
      .then((res) => {
        setLocalEnv(res.environment);
        setLocalShells(res.shells);
      })
      .catch(() => undefined);

    api
      .getTerminals()
      .then((res) => {
        const pendingItems: NotificationItem[] = [];
        for (const room of res.terminals) {
          for (const apr of room.pendingApprovals ?? []) {
            if (apr.status === 'pending') {
              pendingItems.push({
                id: `apr-${apr.id}`,
                kind: 'approval',
                title: `Approval needed: ${apr.command}`,
                detail: `${apr.requestedBy} in ${room.label} (${apr.matchedRule})`,
                ts: apr.createdAt,
                route: 'terminal',
              });
            }
          }
        }
        if (pendingItems.length > 0) {
          setNotifications((prev) => {
            const ids = new Set(prev.map((n) => n.id));
            return [...pendingItems.filter((n) => !ids.has(n.id)), ...prev].slice(0, 30);
          });
        }
      })
      .catch(() => undefined);

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const token = getAuthToken();
    const wsUrl = token
      ? `${proto}//${window.location.host}/ws/monitor?token=${encodeURIComponent(token)}`
      : `${proto}//${window.location.host}/ws/monitor`;

    let closed = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;

    const connectWs = () => {
      if (closed) return;
      ws = new WebSocket(wsUrl);
      monitorWsRef.current = ws;
      ws.onopen = () => setWsConnected(true);
      ws.onclose = () => {
        if (monitorWsRef.current === ws) monitorWsRef.current = null;
        setWsConnected(false);
        if (!closed) {
          reconnectTimer = window.setTimeout(connectWs, 3000);
        }
      };
      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(String(ev.data)) as {
            type: string;
            sessions?: SessionRecord[];
            entry?: AuditLogRecord;
            pipeSessionId?: string;
            event?: Record<string, unknown>;
            terminals?: unknown[];
          };
          if (msg.type === 'init' || msg.type === 'sessions:update') {
            if (msg.sessions) setSessions(msg.sessions);
          } else if (msg.type === 'audit:new' && msg.entry) {
            setLiveAuditEvents((prev) => [msg.entry!, ...prev].slice(0, 80));
            if (
              msg.entry.severity === 'critical' ||
              msg.entry.severity === 'warning'
            ) {
              setNotifications((prev) =>
                [
                  {
                    id: `audit-${msg.entry!.seq}`,
                    kind: 'alert' as const,
                    title: `${msg.entry!.event_type} (${msg.entry!.username})`,
                    detail: `${msg.entry!.peer} · ${msg.entry!.details_json.slice(0, 80)}`,
                    ts: msg.entry!.timestamp,
                    route: 'activity' as RouteId,
                  },
                  ...prev,
                ].slice(0, 30)
              );
            }
          } else if (
            msg.type === 'terminal:out' ||
            msg.type === 'terminal:rooms' ||
            msg.type === 'terminal:chat' ||
            msg.type === 'terminal:approval' ||
            msg.type === 'pipe:term_out' ||
            msg.type === 'pipe:term_presence' ||
            msg.type === 'pipe:term_chat' ||
            msg.type === 'pipe:term_approval' ||
            msg.type === 'pipe:term_closed'
          ) {
            setLastTerminalEvent({
              kind: msg.type,
              pipeSessionId: msg.pipeSessionId,
              event: msg.event,
              terminals: msg.terminals,
              nonce: Date.now() + Math.random(),
            });
            if (
              (msg.type === 'terminal:approval' || msg.type === 'pipe:term_approval') &&
              msg.event
            ) {
              const apr = (msg.event as { approval?: PendingCommandApproval }).approval;
              if (apr) {
                const id = `apr-${apr.id}`;
                if (apr.status === 'pending') {
                  setNotifications((prev) => {
                    if (prev.some((n) => n.id === id)) return prev;
                    return [
                      {
                        id,
                        kind: 'approval' as const,
                        title: `Approval needed: ${apr.command}`,
                        detail: `Requested by ${apr.requestedBy} (${apr.matchedRule})`,
                        ts: apr.createdAt,
                        route: 'terminal' as RouteId,
                      },
                      ...prev,
                    ].slice(0, 30);
                  });
                } else {
                  setNotifications((prev) =>
                    prev.some((n) => n.id === id) ? prev.filter((n) => n.id !== id) : prev
                  );
                }
              }
            }
          }
        } catch {
          // Ignore malformed WS frame
        }
      };
    };

    connectWs();

    const ticker = window.setInterval(() => {
      if (routeRef.current !== 'sessions') return;
      setSessions((prev) => {
        if (!prev.some((s) => s.state === 'active')) return prev;
        const now = Date.now();
        return prev.map((s) =>
          s.state === 'active'
            ? { ...s, duration_ms: Math.max(0, now - new Date(s.started_at).getTime()) }
            : s
        );
      });
    }, 1000);

    const natPoller = window.setInterval(() => {
      void refreshNatStatus();
    }, 10000);

    return () => {
      closed = true;
      window.clearInterval(ticker);
      window.clearInterval(natPoller);
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      if (monitorWsRef.current === ws) monitorWsRef.current = null;
      ws?.close();
    };
  }, [authState?.authenticated, refreshSessions, refreshNatStatus, refreshKnownHosts]);

  // Device management
  const saveDeviceMeta = useCallback((device: DeviceSavedMeta) => {
    setSavedDevices((prev) => {
      const idx = prev.findIndex((d) => d.id === device.id);
      const next =
        idx >= 0
          ? prev.map((d) => (d.id === device.id ? { ...d, ...device } : d))
          : [...prev, device];
      safeWriteStorage(DEVICES_KEY, next);
      return next;
    });
  }, []);

  const renameDevice = useCallback(
    (id: string, name: string) => {
      const trimmed = name.trim();
      if (!trimmed) return;
      setSavedDevices((prev) => {
        const exists = prev.some((d) => d.id === id);
        const next = exists
          ? prev.map((d) => (d.id === id ? { ...d, name: trimmed } : d))
          : [
              ...prev,
              {
                id,
                name: trimmed,
                targetPeerId: id,
                platform: 'linux' as const,
                preferredPreset: 'recommended' as const,
                preferredMode: 'relay' as const,
              },
            ];
        safeWriteStorage(DEVICES_KEY, next);
        return next;
      });
      pushToast('ok', `Renamed device to "${trimmed}".`);
    },
    [pushToast]
  );

  const toggleFavoriteDevice = useCallback((id: string) => {
    setSavedDevices((prev) => {
      const exists = prev.some((d) => d.id === id);
      const next = exists
        ? prev.map((d) => (d.id === id ? { ...d, favorite: !d.favorite } : d))
        : [
            ...prev,
            {
              id,
              name: id,
              targetPeerId: id,
              platform: 'linux' as const,
              preferredPreset: 'recommended' as const,
              preferredMode: 'relay' as const,
              favorite: true,
            },
          ];
      safeWriteStorage(DEVICES_KEY, next);
      return next;
    });
  }, []);

  const forgetDevice = useCallback(
    async (id: string) => {
      setSavedDevices((prev) => {
        const next = prev.filter((d) => d.id !== id);
        safeWriteStorage(DEVICES_KEY, next);
        return next;
      });
      // Unpin known host if one matches
      const matchHost = knownHosts.find(
        (k) => k.host_target === id || k.host_target.endsWith(`://${id}`)
      );
      if (matchHost) {
        await api.removeKnownHost(matchHost.host_target).catch(() => undefined);
        await refreshKnownHosts();
      }
      pushToast('info', `Removed device "${id}".`);
    },
    [knownHosts, refreshKnownHosts, pushToast]
  );

  const devices = useMemo<DeviceViewModel[]>(() => {
    const map = new Map<string, DeviceViewModel>();

    for (const saved of savedDevices) {
      map.set(saved.id, {
        ...saved,
        online: saved.id === 'local-daemon',
        activeChannels: 0,
        trusted: false,
      });
    }

    for (const peer of natStatus?.registeredPeers ?? []) {
      const existing = map.get(peer.peerId);
      const pinned = knownHosts.find(
        (h) =>
          h.host_fingerprint === peer.hostFingerprint ||
          h.host_target === `relay://${peer.peerId}` ||
          h.host_target === peer.peerId
      );
      map.set(peer.peerId, {
        id: peer.peerId,
        name: existing?.name || (peer.peerId === 'local-daemon' ? 'This Server (local-daemon)' : peer.peerId),
        targetPeerId: peer.peerId,
        platform: existing?.platform || 'linux',
        preferredPreset: existing?.preferredPreset || 'recommended',
        preferredMode: existing?.preferredMode || (peer.peerId === 'local-daemon' ? 'ws' : 'relay'),
        wsUrl: existing?.wsUrl,
        expectedFingerprint: existing?.expectedFingerprint || pinned?.host_fingerprint,
        favorite: existing?.favorite ?? peer.peerId === 'local-daemon',
        lastConnectedAt: existing?.lastConnectedAt || peer.connectedAt,
        sigAlg: existing?.sigAlg,
        cipherAlg: existing?.cipherAlg,
        noHybrid: existing?.noHybrid,
        obfuscation: existing?.obfuscation,
        online: true,
        reflexiveAddr: peer.reflexiveAddr,
        activeChannels: peer.activeChannels,
        trusted: Boolean(pinned),
        pinnedFingerprint: pinned?.host_fingerprint,
      });
    }

    for (const kh of knownHosts) {
      const cleanId = kh.host_target.replace(/^relay:\/\//, '');
      if (!map.has(cleanId)) {
        map.set(cleanId, {
          id: cleanId,
          name: cleanId,
          targetPeerId: cleanId,
          platform: 'linux',
          preferredPreset: 'recommended',
          preferredMode: kh.host_target.startsWith('relay://') ? 'relay' : 'ws',
          expectedFingerprint: kh.host_fingerprint,
          online: false,
          activeChannels: 0,
          trusted: true,
          pinnedFingerprint: kh.host_fingerprint,
        });
      } else {
        const cur = map.get(cleanId)!;
        map.set(cleanId, {
          ...cur,
          trusted: true,
          pinnedFingerprint: kh.host_fingerprint,
          expectedFingerprint: cur.expectedFingerprint || kh.host_fingerprint,
        });
      }
    }

    return Array.from(map.values()).sort((a, b) => {
      if (Boolean(a.favorite) !== Boolean(b.favorite)) return a.favorite ? -1 : 1;
      if (a.online !== b.online) return a.online ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
  }, [savedDevices, natStatus, knownHosts]);

  // Terminal tab / pane management
  const updatePane = useCallback(
    (paneId: string, updater: (p: TerminalPaneModel) => TerminalPaneModel) => {
      setTabs((prev) =>
        prev.map((tab) => ({
          ...tab,
          panes: tab.panes.map((pane) => (pane.paneId === paneId ? updater(pane) : pane)),
        }))
      );
    },
    []
  );

  const connectPaneInternal = useCallback(
    async (pane: TerminalPaneModel): Promise<boolean> => {
      try {
        if (pane.ptyMode) {
          const spawned = await api.openLocalTerminal({
            shellId: pane.localShellId,
            cols: 100,
            rows: 30,
          });
          updatePane(pane.paneId, (p) => ({
            ...p,
            status: 'connected',
            errorText: undefined,
            deviceName: spawned.shellLabel,
            sharedRoomId: spawned.terminalId,
            sharedAttachedPipeId: null,
            sharedAllowInput: spawned.allowObserverInput,
            sharedRole: 'owner',
            hostFingerprint: spawned.hostFingerprint,
            suite: spawned.suite,
            initialScrollback: spawned.scrollback,
            observers: spawned.observers,
          }));
          void refreshSessions();
          return true;
        }

        if (pane.sharedRoomId && !pane.sessionId) {
          // Join an existing shared console directly
          const snap = await api.getTerminalSnapshot(pane.sharedRoomId);
          updatePane(pane.paneId, (p) => ({
            ...p,
            status: 'connected',
            errorText: undefined,
            sharedRoomId: snap.terminal.id,
            sharedAllowInput: p.sharedAllowInput ?? snap.terminal.allowObserverInput,
            ptyMode: Boolean(snap.terminal.ptyMode),
            initialScrollback: snap.terminal.scrollback,
            observers: snap.terminal.observers,
            chatHistory: snap.terminal.chatHistory ?? [],
            pendingApprovals: snap.terminal.pendingApprovals ?? [],
            suite: snap.terminal.ptyMode
              ? 'Local / WSL Interactive PTY'
              : 'ML-KEM-768 + ML-DSA-65 (Live Shared Console)',
          }));
          return true;
        }

        const res = await api.connectPipe({
          mode: pane.mode,
          host: pane.mode === 'tcp' && pane.host?.trim() ? pane.host.trim() : undefined,
          port: pane.mode === 'tcp' && pane.port ? pane.port : undefined,
          wsUrl:
            (pane.mode === 'ws' || pane.mode === 'relay') && pane.wsUrl?.trim()
              ? pane.wsUrl.trim()
              : undefined,
          targetPeerId:
            pane.mode === 'relay'
              ? pane.targetPeerId?.trim() || pane.deviceId || 'local-daemon'
              : undefined,
          expectedHostFingerprint: pane.expectedHostFingerprint?.trim() || undefined,
          endpointType: pane.mode === 'ws' ? 'website' : 'computer',
          noHybrid: pane.noHybrid,
          sigAlg: pane.sigAlg,
          cipherAlg: pane.cipherAlg,
          obfuscation: pane.obfuscation,
        });

        updatePane(pane.paneId, (p) => ({
          ...p,
          status: 'connected',
          errorText: undefined,
          reconnectCountdown: undefined,
          sessionId: res.sessionId,
          suite: res.suite,
          hostFingerprint: res.hostFingerprint,
          userFingerprint: res.userFingerprint,
          handshakeMs: res.handshakeMs,
          rekeyEpoch: 0,
        }));

        void refreshSessions();
        void refreshNatStatus();
        return true;
      } catch (err) {
        updatePane(pane.paneId, (p) => ({
          ...p,
          status: 'error',
          errorText:
            err instanceof Error
              ? err.message
              : 'Could not reach this device. Check that it is online and running pqssh.',
        }));
        return false;
      }
    },
    [updatePane, refreshSessions, refreshNatStatus]
  );

  const sendLocalTerminalInput = useCallback((terminalId: string, data: string) => {
    const ws = monitorWsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: 'terminal:input', terminalId, data }));
    } else {
      void api.sendTerminalInput(terminalId, data).catch(() => undefined);
    }
  }, []);

  const resizeLocalTerminal = useCallback((terminalId: string, cols: number, rows: number) => {
    const ws = monitorWsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: 'terminal:resize', terminalId, cols, rows }));
    } else {
      void api.resizeLocalTerminal(terminalId, cols, rows).catch(() => undefined);
    }
  }, []);

  const openLocalTerminalTab = useCallback(
    async (shellId?: string, cwd?: string, allowObserverInput = true) => {
      const profile =
        (shellId ? localShells.find((s) => s.id === shellId) : undefined) ?? localShells[0];
      const label =
        profile?.label ??
        (localEnv?.isWsl
          ? `WSL Terminal (${localEnv.wslDistro || 'Linux'})`
          : 'Local System Terminal');
      const tabId = `tab_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
      const paneId = `pane_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;

      const pane: TerminalPaneModel = {
        paneId,
        deviceId: 'local-shell',
        deviceName: label,
        mode: 'ws',
        preset: 'fastest',
        sigAlg: 'ml-dsa-65',
        cipherAlg: 'chacha20-poly1305',
        noHybrid: false,
        obfuscation: {
          enabled: false,
          constantPacketBytes: 512,
          chaffIntervalMs: 0,
          timingJitterMs: 0,
        },
        sessionId: null,
        suite: profile?.isWsl ? 'WSL Interactive PTY' : 'Local System PTY',
        hostFingerprint: '',
        userFingerprint: '',
        handshakeMs: 0,
        rekeyEpoch: 0,
        status: 'connecting',
        ptyMode: true,
        localShellId: shellId ?? profile?.id,
        sharedAllowInput: allowObserverInput,
        sharedRole: 'owner',
        observers: [],
        chatHistory: [],
        pendingApprovals: [],
        notes: '',
        recordingActive: false,
      };

      const tab: TerminalTabModel = {
        id: tabId,
        title: profile?.isWsl ? 'WSL Terminal' : 'Local Terminal',
        splitDirection: 'none',
        panes: [pane],
        activePaneId: paneId,
      };

      setTabs((prev) => [...prev, tab]);
      setActiveTabId(tabId);
      navigate('terminal');
      updatePrefs({
        onboardingCompleted: {
          ...prefs.onboardingCompleted,
          terminalOpened: true,
        },
      });

      void (async () => {
        try {
          const spawned = await api.openLocalTerminal({
            shellId: shellId ?? profile?.id,
            cwd,
            cols: 100,
            rows: 30,
            allowObserverInput,
          });
          updatePane(paneId, (p) => ({
            ...p,
            status: 'connected',
            deviceName: spawned.shellLabel,
            sharedRoomId: spawned.terminalId,
            sharedAttachedPipeId: null,
            sharedAllowInput: spawned.allowObserverInput,
            hostFingerprint: spawned.hostFingerprint,
            suite: spawned.suite,
            initialScrollback: spawned.scrollback,
            observers: spawned.observers,
          }));
        } catch (err) {
          updatePane(paneId, (p) => ({
            ...p,
            status: 'error',
            errorText: err instanceof Error ? err.message : 'Failed to start local terminal',
          }));
        }
      })();

      return tabId;
    },
    [localShells, localEnv, navigate, updatePrefs, prefs.onboardingCompleted, updatePane]
  );

  const openDeviceTab = useCallback(
    async (opts: {
      device: DeviceSavedMeta;
      preset?: ConnectionPreset;
      mode?: TransportMode;
      host?: string;
      port?: number;
      wsUrl?: string;
      expectedHostFingerprint?: string;
      sigAlg?: SignatureAlgorithm;
      cipherAlg?: 'chacha20-poly1305' | 'aes-256-gcm';
      noHybrid?: boolean;
      obfuscation?: DeviceSavedMeta['obfuscation'];
      joinSharedRoomId?: string;
      tabTitle?: string;
      autoShare?: boolean;
      autoShareTerminalId?: string;
      autoShareReadOnly?: boolean;
    }) => {
      const preset = opts.preset ?? opts.device.preferredPreset ?? 'recommended';
      const resolved = resolvePresetOptions(
        preset,
        opts.mode ?? opts.device.preferredMode
      );
      const tabId = `tab_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
      const paneId = `pane_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;

      const mode = opts.mode ?? opts.device.preferredMode ?? resolved.mode;
      const sigAlg = opts.sigAlg ?? opts.device.sigAlg ?? resolved.sigAlg;
      const cipherAlg = opts.cipherAlg ?? opts.device.cipherAlg ?? resolved.cipherAlg;
      const noHybrid = opts.noHybrid ?? opts.device.noHybrid ?? resolved.noHybrid;
      const obfuscation = opts.obfuscation ?? opts.device.obfuscation ?? resolved.obfuscation;

      saveDeviceMeta({
        ...opts.device,
        preferredPreset: preset,
        preferredMode: mode,
        wsUrl: opts.wsUrl ?? opts.device.wsUrl,
        expectedFingerprint: opts.expectedHostFingerprint ?? opts.device.expectedFingerprint,
        sigAlg,
        cipherAlg,
        noHybrid,
        obfuscation,
        lastConnectedAt: new Date().toISOString(),
      });

      const pane: TerminalPaneModel = {
        paneId,
        deviceId: opts.device.id,
        deviceName: opts.device.name,
        mode,
        preset,
        host: opts.host,
        port: opts.port,
        wsUrl: opts.wsUrl ?? opts.device.wsUrl,
        targetPeerId: opts.device.targetPeerId,
        expectedHostFingerprint:
          opts.expectedHostFingerprint ?? opts.device.expectedFingerprint,
        sigAlg,
        cipherAlg,
        noHybrid,
        obfuscation,
        sessionId: null,
        suite: '',
        hostFingerprint: '',
        userFingerprint: '',
        handshakeMs: 0,
        rekeyEpoch: 0,
        status: 'connecting',
        sharedRoomId: opts.joinSharedRoomId,
        observers: [],
        chatHistory: [],
        pendingApprovals: [],
        notes: '',
        recordingActive: false,
      };

      const tab: TerminalTabModel = {
        id: tabId,
        title: opts.tabTitle ?? opts.device.name,
        splitDirection: 'none',
        panes: [pane],
        activePaneId: paneId,
      };

      setTabs((prev) => [...prev, tab]);
      setActiveTabId(tabId);
      navigate('terminal');
      updatePrefs({
        onboardingCompleted: {
          ...prefs.onboardingCompleted,
          terminalOpened: true,
        },
      });

      void (async () => {
        const ok = await connectPaneInternal(pane);
        if (ok && opts.autoShare) {
          await startSharingPaneRef.current?.(
            paneId,
            opts.autoShareTerminalId,
            opts.autoShareReadOnly
          );
        }
      })();
      return tabId;
    },
    [saveDeviceMeta, navigate, updatePrefs, prefs.onboardingCompleted, connectPaneInternal]
  );

  const closeTab = useCallback(async (tabId: string) => {
    const target = tabsRef.current.find((t) => t.id === tabId);
    if (target) {
      for (const pane of target.panes) {
        if (pane.ptyMode && pane.sharedRoomId && !pane.sessionId) {
          await api.closeLocalTerminal(pane.sharedRoomId).catch(() => undefined);
        }
        if (pane.sessionId) {
          await api.closePipe(pane.sessionId).catch(() => undefined);
        }
      }
    }
    setTabs((prev) => {
      const remaining = prev.filter((t) => t.id !== tabId);
      setActiveTabId((curActive) => {
        if (curActive !== tabId) return curActive;
        return remaining.length > 0 ? remaining[remaining.length - 1].id : null;
      });
      return remaining;
    });
  }, []);

  const renameTab = useCallback((tabId: string, title: string) => {
    const trimmed = title.trim();
    if (!trimmed) return;
    setTabs((prev) => prev.map((t) => (t.id === tabId ? { ...t, title: trimmed } : t)));
  }, []);

  const reorderTabs = useCallback((fromId: string, toId: string) => {
    if (fromId === toId) return;
    setTabs((prev) => {
      const fromIdx = prev.findIndex((t) => t.id === fromId);
      const toIdx = prev.findIndex((t) => t.id === toId);
      if (fromIdx === -1 || toIdx === -1) return prev;
      const copy = [...prev];
      const [moved] = copy.splice(fromIdx, 1);
      copy.splice(toIdx, 0, moved);
      return copy;
    });
  }, []);

  const splitActiveTab = useCallback(
    (dir: 'right' | 'down') => {
      const tab = tabsRef.current.find((t) => t.id === activeTabId);
      if (!tab) return;
      if (tab.panes.length >= 2) {
        setTabs((prev) =>
          prev.map((t) => (t.id === tab.id ? { ...t, splitDirection: dir } : t))
        );
        return;
      }
      const source = tab.panes[0];
      const newPaneId = `pane_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
      const cloned: TerminalPaneModel = {
        ...source,
        paneId: newPaneId,
        sessionId: null,
        status: 'connecting',
        errorText: undefined,
        sharedRoomId: undefined,
        sharedAttachedPipeId: null,
        observers: [],
        chatHistory: [],
        pendingApprovals: [],
        notes: '',
        recordingActive: false,
      };
      setTabs((prev) =>
        prev.map((t) =>
          t.id === tab.id
            ? {
                ...t,
                splitDirection: dir,
                panes: [...t.panes, cloned],
                activePaneId: newPaneId,
              }
            : t
        )
      );
      void connectPaneInternal(cloned);
    },
    [activeTabId, connectPaneInternal]
  );

  const closeSplitPane = useCallback((tabId: string, paneId: string) => {
    const tab = tabsRef.current.find((t) => t.id === tabId);
    const pane = tab?.panes.find((p) => p.paneId === paneId);
    if (pane?.ptyMode && pane.sharedRoomId && !pane.sessionId) {
      void api.closeLocalTerminal(pane.sharedRoomId).catch(() => undefined);
    }
    if (pane?.sessionId) {
      void api.closePipe(pane.sessionId).catch(() => undefined);
    }
    setTabs((prev) =>
      prev.map((t) => {
        if (t.id !== tabId) return t;
        const left = t.panes.filter((p) => p.paneId !== paneId);
        if (left.length === 0) return t;
        return {
          ...t,
          splitDirection: 'none',
          panes: left,
          activePaneId: left[0].paneId,
        };
      })
    );
  }, []);

  const setActivePane = useCallback((tabId: string, paneId: string) => {
    setTabs((prev) =>
      prev.map((t) => (t.id === tabId ? { ...t, activePaneId: paneId } : t))
    );
  }, []);

  const reconnectPane = useCallback(
    async (paneId: string) => {
      const tab = tabsRef.current.find((t) => t.panes.some((p) => p.paneId === paneId));
      const pane = tab?.panes.find((p) => p.paneId === paneId);
      if (!pane) return;
      updatePane(paneId, (p) => ({
        ...p,
        status: 'connecting',
        errorText: undefined,
        sessionId: null,
      }));
      await connectPaneInternal({ ...pane, sessionId: null, status: 'connecting' });
    },
    [updatePane, connectPaneInternal]
  );

  const rekeyPane = useCallback(
    async (paneId: string) => {
      const tab = tabsRef.current.find((t) => t.panes.some((p) => p.paneId === paneId));
      const pane = tab?.panes.find((p) => p.paneId === paneId);
      if (!pane?.sessionId) return;
      try {
        const res = await api.rekeyPipe(pane.sessionId);
        updatePane(paneId, (p) => ({ ...p, rekeyEpoch: res.epoch }));
        pushToast('ok', `Session keys rotated (epoch ${res.epoch}).`);
      } catch (err) {
        pushToast('err', err instanceof Error ? err.message : 'Key rotation failed.');
      }
    },
    [updatePane, pushToast]
  );

  const startSharingPane = useCallback(
    async (paneId: string, requestedTerminalId?: string, readOnly?: boolean) => {
      const tab = tabsRef.current.find((t) => t.panes.some((p) => p.paneId === paneId));
      const pane = tab?.panes.find((p) => p.paneId === paneId);
      if (!pane) return;
      try {
        if (pane.sessionId) {
          const res = await api.observePipe(pane.sessionId, requestedTerminalId, readOnly);
          updatePane(paneId, (p) => ({
            ...p,
            sharedRoomId: res.attached.terminalId,
            sharedAttachedPipeId: pane.sessionId,
            sharedAllowInput: res.attached.allowObserverInput,
            sharedRole: res.attached.role,
            observers: res.attached.observers,
            chatHistory: res.attached.chatHistory ?? [],
            pendingApprovals: res.attached.pendingApprovals ?? [],
          }));
        } else {
          const list = await api.getTerminals();
          const room =
            (requestedTerminalId
              ? list.terminals.find((t) => t.id === requestedTerminalId)
              : undefined) ?? list.terminals[0];
          if (!room) throw new Error('No shared shell available on host.');
          const snap = await api.getTerminalSnapshot(room.id);
          updatePane(paneId, (p) => ({
            ...p,
            sharedRoomId: snap.terminal.id,
            sharedAttachedPipeId: null,
            sharedAllowInput: readOnly ? false : snap.terminal.allowObserverInput,
            sharedRole: readOnly ? 'observer' : 'driver',
            observers: snap.terminal.observers,
            chatHistory: snap.terminal.chatHistory ?? [],
            pendingApprovals: snap.terminal.pendingApprovals ?? [],
          }));
        }
        updatePrefs({
          onboardingCompleted: { ...prefs.onboardingCompleted, sharedOnce: true },
        });
        pushToast('ok', 'Live terminal sharing is active.');
      } catch (err) {
        pushToast(
          'err',
          err instanceof Error ? err.message : 'Could not start live sharing.'
        );
      }
    },
    [updatePane, updatePrefs, prefs.onboardingCompleted, pushToast]
  );

  const stopSharingPane = useCallback(
    (paneId: string) => {
      const tab = tabsRef.current.find((t) => t.panes.some((p) => p.paneId === paneId));
      const pane = tab?.panes.find((p) => p.paneId === paneId);
      if (pane?.ptyMode) {
        pushToast('info', 'Local shell stays active; close the tab when you want to exit the shell.');
        return;
      }
      updatePane(paneId, (p) => ({
        ...p,
        sharedRoomId: undefined,
        sharedAttachedPipeId: null,
        observers: [],
      }));
      pushToast('info', 'Stopped live terminal sharing view.');
    },
    [updatePane, pushToast]
  );

  const startSharingPaneRef = useRef(startSharingPane);
  startSharingPaneRef.current = startSharingPane;

  // Handle #terminal?join=<roomId> invite links cleanly after authentication
  useEffect(() => {
    if (!authState?.authenticated) return;
    const joinInfo = parseJoinFromHash();
    if (!joinInfo) return;
    window.history.replaceState(null, '', '#terminal');
    void openDeviceTab({
      device: {
        id: 'local-daemon',
        name: `Shared (${joinInfo.roomId})`,
        targetPeerId: 'local-daemon',
        platform: 'linux',
        preferredPreset: 'recommended',
        preferredMode: 'ws',
      },
      joinSharedRoomId: joinInfo.roomId,
      tabTitle: `Shared · ${joinInfo.roomId}`,
    }).then((tabId) => {
      if (joinInfo.readOnly) {
        const target = tabsRef.current.find((t) => t.id === tabId);
        if (target) {
          updatePane(target.activePaneId, (p) => ({ ...p, sharedAllowInput: false }));
        }
      }
    });
  }, [authState?.authenticated, openDeviceTab, updatePane]);

  const addSnippet = useCallback((label: string, command: string) => {
    if (!label.trim() || !command.trim()) return;
    setSnippets((prev) => {
      const next = [
        ...prev,
        { id: `snip_${Date.now()}`, label: label.trim(), command: command.trim() },
      ];
      safeWriteStorage(SNIPPETS_KEY, next);
      return next;
    });
  }, []);

  const removeSnippet = useCallback((id: string) => {
    setSnippets((prev) => {
      const next = prev.filter((s) => s.id !== id);
      safeWriteStorage(SNIPPETS_KEY, next);
      return next;
    });
  }, []);

  const openConnectDialog = useCallback((deviceId?: string) => {
    setConnectPreselectDeviceId(deviceId ?? null);
    setConnectDialogOpen(true);
  }, []);

  const openQrPairingModal = useCallback((deviceId?: string) => {
    setQrPairingDeviceId(deviceId ?? null);
    setQrPairingOpen(true);
  }, []);

  // Global keyboard shortcuts
  useEffect(() => {
    if (!authState?.authenticated) return;
    const onKeyDown = (e: KeyboardEvent) => {
      const mod = e.metaKey || e.ctrlKey;
      const target = e.target as HTMLElement | null;
      const inInput =
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT');

      if (mod && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandPaletteOpen((v) => !v);
        return;
      }
      if (mod && e.key.toLowerCase() === 't') {
        e.preventDefault();
        openConnectDialog();
        return;
      }
      if (mod && e.key.toLowerCase() === 'w' && activeTabId && route === 'terminal') {
        e.preventDefault();
        void closeTab(activeTabId);
        return;
      }
      if (mod && e.shiftKey && e.key.toLowerCase() === 'd' && activeTabId && route === 'terminal') {
        e.preventDefault();
        splitActiveTab('right');
        return;
      }
      if (mod && e.shiftKey && e.key.toLowerCase() === 's' && activeTabId && route === 'terminal') {
        e.preventDefault();
        const tab = tabsRef.current.find((t) => t.id === activeTabId);
        if (tab) {
          void startSharingPane(tab.activePaneId);
        }
        return;
      }
      if (mod && e.shiftKey && e.key.toLowerCase() === 'z' && route === 'terminal') {
        e.preventDefault();
        updatePrefs({ zenMode: !prefs.zenMode });
        return;
      }
      if (e.key === '?' && !inInput && !target?.closest('.xterm')) {
        e.preventDefault();
        setShortcutsOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    authState?.authenticated,
    activeTabId,
    route,
    prefs.zenMode,
    updatePrefs,
    openConnectDialog,
    closeTab,
    splitActiveTab,
    startSharingPane,
  ]);

  const value = useMemo<PqsshContextValue>(
    () => ({
      authState,
      refreshAuth,
      setAuthenticatedUser,
      logout,
      route,
      navigate,
      prefs,
      updatePrefs,
      resolvedTheme,
      sessions,
      sessionsLoading,
      refreshSessions,
      terminateSession,
      natStatus,
      refreshNatStatus,
      knownHosts,
      refreshKnownHosts,
      devices,
      saveDeviceMeta,
      renameDevice,
      toggleFavoriteDevice,
      forgetDevice,
      wsConnected,
      liveAuditEvents,
      lastTerminalEvent,
      notifications,
      tabs,
      activeTabId,
      setActiveTabId,
      localEnv,
      localShells,
      openLocalTerminalTab,
      sendLocalTerminalInput,
      resizeLocalTerminal,
      openDeviceTab,
      closeTab,
      renameTab,
      reorderTabs,
      splitActiveTab,
      closeSplitPane,
      setActivePane,
      updatePane,
      reconnectPane,
      rekeyPane,
      startSharingPane,
      stopSharingPane,
      snippets,
      addSnippet,
      removeSnippet,
      toasts,
      pushToast,
      dismissToast,
      commandPaletteOpen,
      setCommandPaletteOpen,
      shortcutsOpen,
      setShortcutsOpen,
      connectDialogOpen,
      setConnectDialogOpen,
      connectPreselectDeviceId,
      openConnectDialog,
      addDeviceOpen,
      setAddDeviceOpen,
      healthModalOpen,
      setHealthModalOpen,
      qrPairingOpen,
      setQrPairingOpen,
      qrPairingDeviceId,
      openQrPairingModal,
      walkthroughOpen,
      setWalkthroughOpen,
    }),
    [
      authState,
      refreshAuth,
      setAuthenticatedUser,
      logout,
      route,
      navigate,
      prefs,
      updatePrefs,
      resolvedTheme,
      sessions,
      sessionsLoading,
      refreshSessions,
      terminateSession,
      natStatus,
      refreshNatStatus,
      knownHosts,
      refreshKnownHosts,
      devices,
      saveDeviceMeta,
      renameDevice,
      toggleFavoriteDevice,
      forgetDevice,
      wsConnected,
      liveAuditEvents,
      lastTerminalEvent,
      notifications,
      tabs,
      activeTabId,
      localEnv,
      localShells,
      openLocalTerminalTab,
      sendLocalTerminalInput,
      resizeLocalTerminal,
      openDeviceTab,
      closeTab,
      renameTab,
      reorderTabs,
      splitActiveTab,
      closeSplitPane,
      setActivePane,
      updatePane,
      reconnectPane,
      rekeyPane,
      startSharingPane,
      stopSharingPane,
      snippets,
      addSnippet,
      removeSnippet,
      toasts,
      pushToast,
      dismissToast,
      commandPaletteOpen,
      shortcutsOpen,
      connectDialogOpen,
      connectPreselectDeviceId,
      openConnectDialog,
      addDeviceOpen,
      healthModalOpen,
      qrPairingOpen,
      qrPairingDeviceId,
      openQrPairingModal,
      walkthroughOpen,
    ]
  );

  return <PqsshContext.Provider value={value}>{children}</PqsshContext.Provider>;
}

export function usePqssh(): PqsshContextValue {
  const ctx = useContext(PqsshContext);
  if (!ctx) throw new Error('usePqssh must be used inside PqsshProvider');
  return ctx;
}
