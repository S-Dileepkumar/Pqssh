import React, { useEffect, useMemo, useState } from 'react';
import QRCode from 'qrcode';
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Laptop,
  Loader2,
  Radio,
  RefreshCw,
  ShieldCheck,
  Terminal,
  TerminalSquare,
  Users,
  X,
} from 'lucide-react';
import { api, type SelfTestReportResponse, type SharedTerminalObserverSummary } from '../lib/api.ts';
import { fingerprintShort } from '../lib/fingerprint.ts';
import { usePqssh, type DeviceSavedMeta, type TransportMode } from '../lib/store.tsx';
import { Button, Dialog, ErrorBanner, Input } from './ui/index.tsx';

type WalkthroughRole = 'both' | 'observer' | 'host';
type StepId = 1 | 2 | 3 | 4;

export function WalkthroughModal() {
  const {
    authState,
    walkthroughOpen,
    setWalkthroughOpen,
    prefs,
    updatePrefs,
    natStatus,
    refreshNatStatus,
    localEnv,
    localShells,
    tabs,
    setActiveTabId,
    openDeviceTab,
    openLocalTerminalTab,
    navigate,
    lastTerminalEvent,
    pushToast,
  } = usePqssh();

  const [role, setRole] = useState<WalkthroughRole>('both');
  const [step, setStep] = useState<StepId>(1);
  const [skipOnFutureLogins, setSkipOnFutureLogins] = useState<boolean>(
    prefs.walkthroughSkipOnLogin
  );

  // Step 2: Connect to another Host terminal (Observer mode)
  const [connectMode, setConnectMode] = useState<TransportMode>('relay');
  const [remotePeerId, setRemotePeerId] = useState('linux-host');
  const [remoteHostIp, setRemoteHostIp] = useState('192.168.1.50');
  const [remoteTcpPort, setRemoteTcpPort] = useState('2222');
  const [remoteWsUrl, setRemoteWsUrl] = useState('');
  const [remoteTerminalId, setRemoteTerminalId] = useState('');
  const [remoteFingerprint, setRemoteFingerprint] = useState('');
  const [connectReadOnly, setConnectReadOnly] = useState(false);
  const [connectedTabId, setConnectedTabId] = useState<string | null>(null);
  const [connectBusy, setConnectBusy] = useState(false);
  const [connectError, setConnectError] = useState('');
  const [copiedObserveCli, setCopiedObserveCli] = useState(false);

  // Step 3: Host a terminal for another Observer (Host mode)
  const [selectedShellId, setSelectedShellId] = useState<string>('default');
  const [hostAllowObserverInput, setHostAllowObserverInput] = useState(true);
  const [hostedTabId, setHostedTabId] = useState<string | null>(null);
  const [hostedRoomId, setHostedRoomId] = useState<string | null>(null);
  const [hostedObservers, setHostedObservers] = useState<SharedTerminalObserverSummary[]>([]);
  const [hostBusy, setHostBusy] = useState(false);
  const [hostError, setHostError] = useState('');
  const [inviteQrUrl, setInviteQrUrl] = useState('');
  const [copiedKey, setCopiedKey] = useState<'link' | 'obs-cli' | 'host-cli' | null>(null);

  // Step 4: Self-test check
  const [selfTestReport, setSelfTestReport] = useState<SelfTestReportResponse | null>(null);
  const [selfTestBusy, setSelfTestBusy] = useState(false);

  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000';
  const wsOrigin =
    typeof window !== 'undefined'
      ? `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}`
      : 'ws://localhost:3000';

  useEffect(() => {
    if (walkthroughOpen) {
      setStep(1);
      setConnectError('');
      setHostError('');
      setSkipOnFutureLogins(prefs.walkthroughSkipOnLogin);
      void refreshNatStatus();
    }
  }, [walkthroughOpen, prefs.walkthroughSkipOnLogin, refreshNatStatus]);

  useEffect(() => {
    if (selectedShellId === 'default' && localShells.length > 0) {
      setSelectedShellId(localShells[0].id);
    }
  }, [localShellIdInit(localShells), selectedShellId, localShells]);

  // Track connected remote host tab status live
  const connectedTab = useMemo(
    () => (connectedTabId ? tabs.find((t) => t.id === connectedTabId) ?? null : null),
    [tabs, connectedTabId]
  );
  const connectedPane = connectedTab?.panes[0] ?? null;

  // Track hosted local shell room ID once spawned
  const hostedTab = useMemo(
    () => (hostedTabId ? tabs.find((t) => t.id === hostedTabId) ?? null : null),
    [tabs, hostedTabId]
  );
  const hostedPane = hostedTab?.panes[0] ?? null;

  useEffect(() => {
    if (hostedPane?.sharedRoomId && hostedPane.sharedRoomId !== hostedRoomId) {
      setHostedRoomId(hostedPane.sharedRoomId);
    }
    if (hostedPane?.errorText) {
      setHostError(hostedPane.errorText);
    }
  }, [hostedPane?.sharedRoomId, hostedPane?.errorText, hostedRoomId]);

  // Poll live observer list for the hosted room while on Step 3
  useEffect(() => {
    if (!walkthroughOpen || step !== 3 || !hostedRoomId) return;
    let cancelled = false;
    const loadSnapshot = async () => {
      try {
        const snap = await api.getTerminalSnapshot(hostedRoomId);
        if (!cancelled) {
          setHostedObservers(snap.terminal.observers ?? []);
        }
      } catch {
        // ignore transient error
      }
    };
    void loadSnapshot();
    const timer = window.setInterval(() => void loadSnapshot(), 2500);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [walkthroughOpen, step, hostedRoomId, lastTerminalEvent?.nonce]);

  const relayAuthRequired = Boolean(natStatus?.relayAuthRequired);
  const relayTokenFlag = relayAuthRequired ? ' --relay-token "$PQSSH_RELAY_TOKEN"' : '';
  const activeHostRoomId = hostedRoomId || 'main';
  const activeHostPeerId =
    selectedShellId === '__daemon_console__'
      ? 'local-daemon'
      : natStatus?.registeredPeers[0]?.peerId || localEnv?.hostname || 'linux-host';
  const observerJoinUrl = `${origin}/#terminal?join=${encodeURIComponent(activeHostRoomId)}${
    hostAllowObserverInput ? '' : '&readonly=1'
  }`;
  const observerCliCmd = `pqssh observe ${authState?.user?.username || 'observer'}@${activeHostPeerId} --mode relay --relay-url ${wsOrigin}/pqssh-relay --peer-id ${activeHostPeerId} --terminal ${activeHostRoomId}${relayTokenFlag}${hostAllowObserverInput ? '' : ' --read-only'}`;
  const hostCliShareCmd = `pqssh share --id ${activeHostRoomId} --relay ${wsOrigin}/pqssh-relay --peer-id ${activeHostPeerId}${relayTokenFlag}${hostAllowObserverInput ? '' : ' --read-only'}`;

  useEffect(() => {
    if (!walkthroughOpen || step !== 3) return;
    QRCode.toDataURL(observerJoinUrl, {
      margin: 1,
      width: 144,
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then((url) => setInviteQrUrl(url))
      .catch(() => setInviteQrUrl(''));
  }, [walkthroughOpen, step, observerJoinUrl]);

  const observeTargetCli = useMemo(() => {
    const user = authState?.user?.username || 'operator';
    const termFlag = remoteTerminalId.trim() ? ` --terminal ${remoteTerminalId.trim()}` : '';
    const roFlag = connectReadOnly ? ' --read-only' : '';
    const fpFlag = remoteFingerprint.trim()
      ? ` --host-fingerprint ${remoteFingerprint.trim()}`
      : '';
    if (connectMode === 'tcp') {
      const host = remoteHostIp.trim() || '192.168.1.50';
      const port = Number(remoteTcpPort) || 2222;
      return `pqssh observe ${user}@${host} --port ${port}${termFlag}${fpFlag}${roFlag}`;
    }
    if (connectMode === 'ws') {
      const url = remoteWsUrl.trim() || `${wsOrigin}/pqssh`;
      return `pqssh observe ${user}@remote-host --mode ws --url ${url}${termFlag}${fpFlag}${roFlag}`;
    }
    const peer = remotePeerId.trim() || 'linux-host';
    const relay = remoteWsUrl.trim() || `${wsOrigin}/pqssh-relay`;
    return `pqssh observe ${user}@${peer} --mode relay --relay-url ${relay} --peer-id ${peer}${termFlag}${fpFlag}${relayTokenFlag}${roFlag}`;
  }, [
    authState?.user?.username,
    connectMode,
    remoteHostIp,
    remoteTcpPort,
    remoteWsUrl,
    remotePeerId,
    remoteTerminalId,
    remoteFingerprint,
    connectReadOnly,
    relayTokenFlag,
    wsOrigin,
  ]);

  const onlinePeers = useMemo(() => natStatus?.registeredPeers ?? [], [natStatus]);

  const handleCloseSkip = () => {
    updatePrefs({
      walkthroughDismissed: true,
      walkthroughSkipOnLogin: skipOnFutureLogins,
    });
    setWalkthroughOpen(false);
  };

  const handleFinish = () => {
    updatePrefs({
      walkthroughDismissed: true,
      walkthroughSkipOnLogin: skipOnFutureLogins,
    });
    setWalkthroughOpen(false);
    navigate('terminal');
  };

  const nextStepForRole = (current: StepId): StepId => {
    if (current === 1) {
      if (role === 'host') return 3;
      return 2;
    }
    if (current === 2) {
      if (role === 'observer') return 4;
      return 3;
    }
    if (current === 3) return 4;
    return 4;
  };

  const prevStepForRole = (current: StepId): StepId => {
    if (current === 4) {
      if (role === 'observer') return 2;
      return 3;
    }
    if (current === 3) {
      if (role === 'host') return 1;
      return 2;
    }
    return 1;
  };

  const handleConnectToHost = async (e: React.FormEvent) => {
    e.preventDefault();
    setConnectError('');
    setConnectBusy(true);
    try {
      const peerId =
        connectMode === 'relay'
          ? remotePeerId.trim() || 'linux-host'
          : connectMode === 'tcp'
            ? remoteHostIp.trim() || '127.0.0.1'
            : 'remote-ws-host';

      const targetDev: DeviceSavedMeta = {
        id: peerId,
        name:
          connectMode === 'tcp'
            ? `${peerId}:${Number(remoteTcpPort) || 2222}`
            : peerId,
        targetPeerId: peerId,
        platform: 'linux',
        preferredPreset: connectMode === 'tcp' ? 'fastest' : 'recommended',
        preferredMode: connectMode,
        wsUrl: remoteWsUrl.trim() || undefined,
        expectedFingerprint: remoteFingerprint.trim() || undefined,
      };

      const tabId = await openDeviceTab({
        device: targetDev,
        mode: connectMode,
        host: connectMode === 'tcp' ? remoteHostIp.trim() || '127.0.0.1' : undefined,
        port: connectMode === 'tcp' ? Number(remoteTcpPort) || 2222 : undefined,
        wsUrl: remoteWsUrl.trim() || undefined,
        expectedHostFingerprint: remoteFingerprint.trim() || undefined,
        tabTitle:
          remoteTerminalId.trim()
            ? `${targetDev.name} (${remoteTerminalId.trim()})`
            : targetDev.name,
        autoShare: true,
        autoShareTerminalId: remoteTerminalId.trim() || undefined,
        autoShareReadOnly: connectReadOnly,
      });
      setConnectedTabId(tabId);
    } catch (err) {
      setConnectError(err instanceof Error ? err.message : 'Failed to open remote terminal');
    } finally {
      setConnectBusy(false);
    }
  };

  const handleStartHosting = async () => {
    setHostError('');
    setHostBusy(true);
    try {
      if (selectedShellId === '__daemon_console__') {
        const res = await api.getTerminals();
        const daemonRoom =
          res.terminals.find((t) => t.id === 'daemon-console') ?? res.terminals[0];
        if (!daemonRoom) {
          throw new Error('Daemon console room is not active.');
        }
        const tabId = await openDeviceTab({
          device: {
            id: 'local-daemon',
            name: 'Host Shared Console',
            targetPeerId: 'local-daemon',
            platform: 'linux',
            preferredPreset: 'recommended',
            preferredMode: 'ws',
          },
          joinSharedRoomId: daemonRoom.id,
          tabTitle: `Host · ${daemonRoom.id}`,
        });
        setHostedTabId(tabId);
        setHostedRoomId(daemonRoom.id);
        setHostedObservers(daemonRoom.observers ?? []);
        updatePrefs({
          onboardingCompleted: { ...prefs.onboardingCompleted, sharedOnce: true },
        });
        pushToast('ok', `Hosting shared console "${daemonRoom.id}" for observers.`);
      } else {
        const shellToUse =
          selectedShellId === 'default' ? localShells[0]?.id : selectedShellId;
        const tabId = await openLocalTerminalTab(
          shellToUse,
          undefined,
          hostAllowObserverInput
        );
        setHostedTabId(tabId);
        updatePrefs({
          onboardingCompleted: { ...prefs.onboardingCompleted, sharedOnce: true },
        });
        pushToast('ok', 'Started hosting local terminal for observers.');
      }
    } catch (err) {
      setHostError(err instanceof Error ? err.message : 'Could not start hosting terminal');
    } finally {
      setHostBusy(false);
    }
  };

  const handleCopy = async (text: string, which: 'link' | 'obs-cli' | 'host-cli') => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(which);
      window.setTimeout(() => setCopiedKey(null), 2000);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleRunSelfTest = async () => {
    setSelfTestBusy(true);
    try {
      const res = await api.runSelfTest();
      setSelfTestReport(res.report);
      pushToast(res.report.passed ? 'ok' : 'err', 'Post-quantum KAT suite completed.');
    } catch (err) {
      pushToast('err', err instanceof Error ? err.message : 'Self-test failed.');
    } finally {
      setSelfTestBusy(false);
    }
  };

  const stepLabels: { id: StepId; label: string; enabled: boolean }[] = [
    { id: 1, label: '1. Choose Role', enabled: true },
    { id: 2, label: '2. Connect to Host', enabled: role !== 'host' },
    { id: 3, label: '3. Host for Observer', enabled: role !== 'observer' },
    { id: 4, label: '4. Verify & Ready', enabled: true },
  ];

  const activeTitle =
    step === 1
      ? 'Welcome to pqssh — Two-System Setup Walkthrough'
      : step === 2
        ? 'Connect to Another Host Terminal'
        : step === 3
          ? 'Host a Live Terminal for Another Observer'
          : 'Setup Complete & Post-Quantum Verification';

  return (
    <Dialog
      open={walkthroughOpen}
      onClose={handleCloseSkip}
      title={activeTitle}
      description="Follow these steps to connect to a remote Linux/WSL host or share your own terminal with an observer — or skip anytime."
      maxWidth="max-w-3xl"
    >
      <div className="space-y-5 text-xs">
        {/* Clean Step Navigator + Skip */}
        <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-border">
          <div className="flex flex-wrap items-center gap-1 p-1 bg-surface-muted border border-border rounded-lg">
            {stepLabels
              .filter((s) => s.enabled)
              .map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => setStep(s.id)}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                    step === s.id
                      ? 'bg-surface text-ink border border-border shadow-xs'
                      : 'text-ink-muted hover:text-ink border border-transparent'
                  }`}
                >
                  {s.label}
                </button>
              ))}
          </div>

          <button
            type="button"
            onClick={handleCloseSkip}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium text-ink-muted hover:text-ink hover:bg-surface-muted transition-colors cursor-pointer"
          >
            <span>Skip walkthrough</span>
            <X className="w-3.5 h-3.5" />
          </button>
        </div>

        {/* STEP 1: Choose Role */}
        {step === 1 && (
          <div className="space-y-4">
            <p className="text-ink-secondary leading-relaxed">
              Every machine running <strong className="text-ink">pqssh</strong> can either{' '}
              <strong className="text-ink">observe another host</strong> or{' '}
              <strong className="text-ink">host its own live shell</strong> using quantum-safe
              encryption (<span className="font-mono">ML-KEM-768 + ML-DSA-65</span>). Pick how you
              want to use this machine right now:
            </p>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <button
                type="button"
                onClick={() => setRole('observer')}
                className={`p-4 rounded-xl border text-left space-y-2 transition-colors cursor-pointer ${
                  role === 'observer'
                    ? 'border-accent bg-accent-soft text-ink'
                    : 'border-border bg-surface hover:bg-surface-muted text-ink-secondary'
                }`}
              >
                <div className="flex items-center gap-2 font-semibold text-ink">
                  <Laptop className="w-4 h-4 text-accent shrink-0" />
                  <span>Connect to a Host</span>
                </div>
                <p className="text-[11px] text-ink-muted leading-relaxed">
                  Watch or control another Linux PC, server, or WSL terminal over Relay, WebSocket,
                  or LAN TCP.
                </p>
              </button>

              <button
                type="button"
                onClick={() => setRole('host')}
                className={`p-4 rounded-xl border text-left space-y-2 transition-colors cursor-pointer ${
                  role === 'host'
                    ? 'border-accent bg-accent-soft text-ink'
                    : 'border-border bg-surface hover:bg-surface-muted text-ink-secondary'
                }`}
              >
                <div className="flex items-center gap-2 font-semibold text-ink">
                  <Radio className="w-4 h-4 text-accent shrink-0" />
                  <span>Host for Observer</span>
                </div>
                <p className="text-[11px] text-ink-muted leading-relaxed">
                  Open this system&apos;s real bash/zsh or WSL terminal and generate a join link, QR
                  code, and CLI command for an observer.
                </p>
              </button>

              <button
                type="button"
                onClick={() => setRole('both')}
                className={`p-4 rounded-xl border text-left space-y-2 transition-colors cursor-pointer ${
                  role === 'both'
                    ? 'border-accent bg-accent-soft text-ink'
                    : 'border-border bg-surface hover:bg-surface-muted text-ink-secondary'
                }`}
              >
                <div className="flex items-center gap-2 font-semibold text-ink">
                  <Users className="w-4 h-4 text-accent shrink-0" />
                  <span>Walk Through Both</span>
                </div>
                <p className="text-[11px] text-ink-muted leading-relaxed">
                  Complete guided tour: connect to a host terminal, host a shell for observers, and
                  run post-quantum self-tests.
                </p>
              </button>
            </div>

            <div className="pt-2 flex flex-wrap items-center gap-2 text-[11px] text-ink-muted">
              <span>Signed in as {authState?.user?.username}</span>
              <span aria-hidden="true">·</span>
              <span>
                Environment:{' '}
                {localEnv?.isWsl
                  ? `WSL (${localEnv.wslDistro || 'Linux'})`
                  : localEnv?.hostname || 'Linux / Local'}
              </span>
              <span aria-hidden="true">·</span>
              <span>
                {onlinePeers.length} peer{onlinePeers.length === 1 ? '' : 's'} on relay
              </span>
            </div>
          </div>
        )}

        {/* STEP 2: Connect to Another Host Terminal */}
        {step === 2 && (
          <form onSubmit={handleConnectToHost} className="space-y-4">
            {connectError && (
              <ErrorBanner
                title="Host connection failed"
                reason={connectError}
                onDismiss={() => setConnectError('')}
              />
            )}

            {/* Live Online Relay Peers Picker */}
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-ink-secondary">
                  Online hosts detected on relay (click one to pre-fill)
                </span>
                <button
                  type="button"
                  onClick={() => void refreshNatStatus()}
                  className="inline-flex items-center gap-1 text-[11px] text-accent hover:underline cursor-pointer"
                >
                  <RefreshCw className="w-3 h-3" />
                  <span>Refresh peers</span>
                </button>
              </div>

              {onlinePeers.length > 0 ? (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-32 overflow-y-auto">
                  {onlinePeers.map((peer) => {
                    const active =
                      connectMode === 'relay' && remotePeerId.trim() === peer.peerId;
                    return (
                      <button
                        key={peer.peerId}
                        type="button"
                        onClick={() => {
                          setConnectMode('relay');
                          setRemotePeerId(peer.peerId);
                          setRemoteFingerprint(peer.hostFingerprint);
                        }}
                        className={`p-2.5 rounded-lg border text-left transition-colors cursor-pointer flex items-center justify-between gap-2 ${
                          active
                            ? 'border-accent bg-accent-soft'
                            : 'border-border bg-surface hover:bg-surface-muted'
                        }`}
                      >
                        <div className="min-w-0">
                          <p className="font-medium text-ink truncate">{peer.peerId}</p>
                          <p className="text-[11px] font-mono text-ink-muted truncate">
                            {fingerprintShort(peer.hostFingerprint)}
                          </p>
                        </div>
                        <span className="inline-flex items-center gap-1 text-[11px] text-ok shrink-0">
                          <span className="w-2 h-2 rounded-full bg-ok" aria-hidden="true" />
                          <span>Online</span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              ) : (
                <p className="text-[11px] text-ink-muted">
                  No remote relay peers registered yet. Run{' '}
                  <code className="font-mono text-ink">pqssh share --relay ...</code> on the host
                  machine or enter its LAN IP below.
                </p>
              )}
            </div>

            {/* Connection Method Segmented Tabs */}
            <div className="space-y-2">
              <span className="block font-medium text-ink-secondary">Connection method</span>
              <div className="grid grid-cols-3 gap-1.5 p-1 bg-surface-muted border border-border rounded-lg">
                {(
                  [
                    { id: 'relay', label: 'Blind Relay (NAT/Firewall)' },
                    { id: 'tcp', label: 'Direct LAN TCP (:2222)' },
                    { id: 'ws', label: 'WebSocket (/pqssh)' },
                  ] as const
                ).map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => setConnectMode(m.id)}
                    className={`h-8 px-2 rounded-md text-[11px] font-medium transition-colors cursor-pointer truncate ${
                      connectMode === m.id
                        ? 'bg-surface text-ink border border-border shadow-xs'
                        : 'text-ink-muted hover:text-ink'
                    }`}
                  >
                    {m.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Dynamic Connection Inputs */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {connectMode === 'relay' && (
                <Input
                  label="Remote Host Peer ID"
                  value={remotePeerId}
                  onChange={(e) => setRemotePeerId(e.target.value)}
                  placeholder="linux-host or local-daemon"
                  hint="Short name registered by the host on the relay."
                  required
                />
              )}
              {connectMode === 'tcp' && (
                <>
                  <Input
                    label="Host IP or Hostname"
                    value={remoteHostIp}
                    onChange={(e) => setRemoteHostIp(e.target.value)}
                    placeholder="192.168.1.50"
                    hint="LAN IP or DNS name of the target Linux system."
                    required
                  />
                  <Input
                    label="PQC-SSH TCP Port"
                    type="number"
                    min={1}
                    max={65535}
                    value={remoteTcpPort}
                    onChange={(e) => setRemoteTcpPort(e.target.value)}
                    placeholder="2222"
                    hint="Default post-quantum daemon port is 2222."
                    required
                  />
                </>
              )}
              {(connectMode === 'relay' || connectMode === 'ws') && (
                <Input
                  label={
                    connectMode === 'ws'
                      ? 'Remote WebSocket URL'
                      : 'Relay URL (leave blank for this server)'
                  }
                  value={remoteWsUrl}
                  onChange={(e) => setRemoteWsUrl(e.target.value)}
                  placeholder={
                    connectMode === 'ws'
                      ? 'ws://192.168.1.50:3000/pqssh'
                      : `${wsOrigin}/pqssh-relay`
                  }
                  hint={
                    connectMode === 'relay'
                      ? 'Crosses firewalls/NAT without opening router ports.'
                      : 'Direct WebSocket tunnel endpoint on the remote host.'
                  }
                  required={connectMode === 'ws'}
                />
              )}
              <Input
                label="Shared Terminal ID (optional)"
                value={remoteTerminalId}
                onChange={(e) => setRemoteTerminalId(e.target.value)}
                placeholder="main (blank = host's active shell)"
                hint="Room name on the host (e.g. main or daemon-console)."
              />
              <Input
                label="Pin Host SHA-384 Fingerprint (optional)"
                value={remoteFingerprint}
                onChange={(e) => setRemoteFingerprint(e.target.value)}
                placeholder="SHA384:..."
                hint="Optional identity lock to prevent host key changes."
                className="font-mono"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <label className="inline-flex items-center gap-2 text-xs text-ink-secondary cursor-pointer">
                <input
                  type="checkbox"
                  checked={connectReadOnly}
                  onChange={(e) => setConnectReadOnly(e.target.checked)}
                />
                <span>Watch in read-only mode (observer cannot type)</span>
              </label>

              <Button type="submit" variant="primary" loading={connectBusy}>
                <Terminal className="w-3.5 h-3.5" />
                <span>Connect &amp; Watch Host Terminal</span>
              </Button>
            </div>

            {/* Live Connection Status inside the Walkthrough */}
            {connectedPane && (
              <div className="p-3.5 rounded-xl bg-surface-muted border border-border space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {connectedPane.status === 'connected' ? (
                      <CheckCircle2 className="w-4 h-4 text-ok shrink-0" />
                    ) : connectedPane.status === 'error' ? (
                      <X className="w-4 h-4 text-err shrink-0" />
                    ) : (
                      <Loader2 className="w-4 h-4 text-accent animate-spin shrink-0" />
                    )}
                    <span className="font-medium text-ink">
                      {connectedPane.status === 'connected'
                        ? `Connected to ${connectedPane.deviceName}`
                        : connectedPane.status === 'error'
                          ? connectedPane.errorText || 'Connection failed'
                          : 'Performing post-quantum handshake…'}
                    </span>
                  </div>

                  {connectedPane.status === 'connected' && connectedTab && (
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => {
                        setActiveTabId(connectedTab.id);
                        handleFinish();
                      }}
                    >
                      <span>Open Terminal Tab</span>
                    </Button>
                  )}
                </div>
                {connectedPane.status === 'connected' && (
                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-ink-muted font-mono">
                    <span>{connectedPane.suite || 'ML-KEM-768 + ML-DSA-65'}</span>
                    {connectedPane.sharedRoomId && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>Room: {connectedPane.sharedRoomId}</span>
                      </>
                    )}
                    {connectedPane.hostFingerprint && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>{fingerprintShort(connectedPane.hostFingerprint)}</span>
                      </>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* CLI Equivalent Reference */}
            <div className="space-y-1.5 pt-1">
              <p className="text-[11px] font-medium text-ink-muted">
                Or run this exact command from a second Linux terminal:
              </p>
              <div className="flex items-center justify-between gap-2 px-3 py-2 bg-term-bg text-term-fg rounded-lg font-mono text-[11px]">
                <span className="truncate">{observeTargetCli}</span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(observeTargetCli).catch(() => undefined);
                    setCopiedObserveCli(true);
                    window.setTimeout(() => setCopiedObserveCli(false), 1800);
                  }}
                  className="inline-flex items-center gap-1 text-slate-300 hover:text-white shrink-0 cursor-pointer"
                >
                  {copiedObserveCli ? (
                    <Check className="w-3.5 h-3.5 text-ok" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                  <span className="font-sans">{copiedObserveCli ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              {relayAuthRequired && connectMode === 'relay' && (
                <p className="text-[11px] text-warn">
                  Relay authentication is active — set <code className="font-mono">PQSSH_RELAY_TOKEN</code> from{' '}
                  <code className="font-mono">~/.config/pqssh/relay.token</code> before running on a remote machine.
                </p>
              )}
            </div>
          </form>
        )}

        {/* STEP 3: Host a Terminal for Another Observer */}
        {step === 3 && (
          <div className="space-y-4">
            {hostError && (
              <ErrorBanner
                title="Could not start host shell"
                reason={hostError}
                onDismiss={() => setHostError('')}
              />
            )}

            <p className="text-ink-secondary leading-relaxed">
              Launch a live shell on this machine and share it securely with another Linux PC,
              browser, or mobile observer over post-quantum encryption.
            </p>

            {/* Shell Selection */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {localShells.map((sh) => {
                const selected = selectedShellId === sh.id;
                return (
                  <button
                    key={sh.id}
                    type="button"
                    onClick={() => setSelectedShellId(sh.id)}
                    className={`p-3 rounded-lg border text-left transition-colors cursor-pointer flex items-center gap-2.5 ${
                      selected
                        ? 'border-accent bg-accent-soft text-ink'
                        : 'border-border bg-surface hover:bg-surface-muted text-ink-secondary'
                    }`}
                  >
                    <TerminalSquare className="w-4 h-4 text-accent shrink-0" />
                    <div className="min-w-0">
                      <p className="font-medium text-ink truncate">{sh.label}</p>
                      <p className="text-[11px] text-ink-muted truncate font-mono">
                        {sh.command}
                      </p>
                    </div>
                  </button>
                );
              })}

              <button
                type="button"
                onClick={() => setSelectedShellId('__daemon_console__')}
                className={`p-3 rounded-lg border text-left transition-colors cursor-pointer flex items-center gap-2.5 ${
                  selectedShellId === '__daemon_console__'
                    ? 'border-accent bg-accent-soft text-ink'
                    : 'border-border bg-surface hover:bg-surface-muted text-ink-secondary'
                }`}
              >
                <Radio className="w-4 h-4 text-accent shrink-0" />
                <div className="min-w-0">
                  <p className="font-medium text-ink truncate">Host Shared Console (daemon)</p>
                  <p className="text-[11px] text-ink-muted truncate font-mono">
                    daemon-console · safe audit shell
                  </p>
                </div>
              </button>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <span className="text-xs font-medium text-ink-secondary">Observer access:</span>
                <div className="inline-flex p-0.5 bg-surface-muted border border-border rounded-lg">
                  <button
                    type="button"
                    onClick={() => setHostAllowObserverInput(true)}
                    className={`px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer ${
                      hostAllowObserverInput
                        ? 'bg-surface text-ink border border-border shadow-xs'
                        : 'text-ink-muted hover:text-ink'
                    }`}
                  >
                    Can type commands
                  </button>
                  <button
                    type="button"
                    onClick={() => setHostAllowObserverInput(false)}
                    className={`px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer ${
                      !hostAllowObserverInput
                        ? 'bg-surface text-ink border border-border shadow-xs'
                        : 'text-ink-muted hover:text-ink'
                    }`}
                  >
                    Read-only watch
                  </button>
                </div>
              </div>

              <Button
                variant="primary"
                loading={hostBusy}
                onClick={() => void handleStartHosting()}
              >
                <Radio className="w-3.5 h-3.5" />
                <span>{hostedRoomId ? 'Start Another Hosted Shell' : 'Start Hosting Terminal'}</span>
              </Button>
            </div>

            {/* Live Hosting & Observer Invite Panel */}
            <div className="p-4 rounded-xl bg-surface-muted border border-border space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  {hostedRoomId ? (
                    <span className="w-2 h-2 rounded-full bg-ok shrink-0" aria-hidden="true" />
                  ) : (
                    <Terminal className="w-4 h-4 text-ink-muted shrink-0" />
                  )}
                  <span className="font-semibold text-ink">
                    {hostedRoomId
                      ? `Hosting active · Room "${hostedRoomId}"`
                      : 'Invite instructions for your observer (ready as soon as you start)'}
                  </span>
                </div>

                {hostedRoomId && (
                  <div className="flex items-center gap-2.5">
                    <span className="text-[11px] font-medium text-ink-secondary">
                      {hostedObservers.length === 0
                        ? 'Waiting for observer…'
                        : `${hostedObservers.length} observer${
                            hostedObservers.length === 1 ? '' : 's'
                          } connected`}
                    </span>
                    {hostedTab && (
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => {
                          setActiveTabId(hostedTab.id);
                          handleFinish();
                        }}
                      >
                        <span>Open Terminal Tab</span>
                      </Button>
                    )}
                  </div>
                )}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-[1fr_auto] gap-3 items-start">
                <div className="space-y-2 min-w-0">
                  <div>
                    <p className="text-[11px] font-medium text-ink-muted mb-1">
                      1. Browser invite link (send to another browser session):
                    </p>
                    <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 bg-surface border border-border rounded-lg font-mono text-[11px]">
                      <span className="truncate text-ink">{observerJoinUrl}</span>
                      <button
                        type="button"
                        onClick={() => void handleCopy(observerJoinUrl, 'link')}
                        className="inline-flex items-center gap-1 text-accent hover:underline shrink-0 cursor-pointer"
                      >
                        {copiedKey === 'link' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                        <span>{copiedKey === 'link' ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                  </div>

                  <div>
                    <p className="text-[11px] font-medium text-ink-muted mb-1">
                      2. Observer CLI command (run on second Linux PC / WSL / Termux):
                    </p>
                    <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 bg-term-bg text-term-fg rounded-lg font-mono text-[11px]">
                      <span className="truncate">{observerCliCmd}</span>
                      <button
                        type="button"
                        onClick={() => void handleCopy(observerCliCmd, 'obs-cli')}
                        className="inline-flex items-center gap-1 text-slate-300 hover:text-white shrink-0 cursor-pointer"
                      >
                        {copiedKey === 'obs-cli' ? (
                          <Check className="w-3 h-3 text-ok" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        <span className="font-sans">{copiedKey === 'obs-cli' ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                  </div>

                  <div>
                    <p className="text-[11px] font-medium text-ink-muted mb-1">
                      Or host directly from a Linux terminal via CLI:
                    </p>
                    <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 bg-surface border border-border rounded-lg font-mono text-[11px]">
                      <span className="truncate text-ink-secondary">{hostCliShareCmd}</span>
                      <button
                        type="button"
                        onClick={() => void handleCopy(hostCliShareCmd, 'host-cli')}
                        className="inline-flex items-center gap-1 text-accent hover:underline shrink-0 cursor-pointer"
                      >
                        {copiedKey === 'host-cli' ? (
                          <Check className="w-3 h-3" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        <span>{copiedKey === 'host-cli' ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                  </div>
                  {relayAuthRequired && (
                    <p className="text-[11px] text-warn">
                      Relay token protection is enabled — share <code className="font-mono">PQSSH_RELAY_TOKEN</code> from{' '}
                      <code className="font-mono">~/.config/pqssh/relay.token</code> with remote CLI observers.
                    </p>
                  )}
                </div>

                {inviteQrUrl && (
                  <div className="flex flex-col items-center gap-1 p-2 bg-white rounded-lg border border-border shrink-0 mx-auto sm:mx-0">
                    <img src={inviteQrUrl} alt="Observer invite QR code" className="w-28 h-28" />
                    <span className="text-[10px] text-slate-600 font-medium">
                      Scan to join room
                    </span>
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* STEP 4: Verify & Finish */}
        {step === 4 && (
          <div className="space-y-4">
            <div className="p-4 rounded-xl bg-surface-muted border border-border space-y-2.5">
              <div className="flex items-center gap-2 font-semibold text-ink">
                <ShieldCheck className="w-4 h-4 text-ok shrink-0" />
                <span>Post-Quantum Environment Summary</span>
              </div>
              <div className="space-y-1.5 text-ink-secondary">
                <p>
                  Key exchange &amp; signatures:{' '}
                  <span className="font-mono text-ink">ML-KEM-768 + ML-DSA-65</span> (hybrid &amp;
                  SLH-DSA ready)
                </p>
                {connectedPane?.status === 'connected' && (
                  <p className="text-ok font-medium">
                    Connected to host terminal: {connectedPane.deviceName}
                  </p>
                )}
                {hostedRoomId && (
                  <p className="text-ok font-medium">
                    Hosting live terminal room &quot;{hostedRoomId}&quot; (
                    {hostedObservers.length} observer{hostedObservers.length === 1 ? '' : 's'})
                  </p>
                )}
                {!connectedPane && !hostedRoomId && (
                  <p className="text-ink-muted">
                    You can launch any host or observer session anytime from the Terminal
                    workspace, or re-open this walkthrough from Help.
                  </p>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 p-3.5 rounded-xl border border-border bg-surface">
              <div className="space-y-0.5">
                <p className="font-medium text-ink">
                  FIPS 203 / 204 / 205 Cryptographic Self-Test
                </p>
                <p className="text-[11px] text-ink-muted">
                  {selfTestReport
                    ? `${selfTestReport.passed ? 'PASS' : 'FAIL'} · ${selfTestReport.checks.length} Known Answer Tests (${selfTestReport.durationMs} ms)`
                    : 'Verify ML-KEM-768, ML-DSA-65, SLH-DSA, and AEAD primitives in one click.'}
                </p>
              </div>
              <Button
                variant="secondary"
                size="sm"
                loading={selfTestBusy}
                onClick={() => void handleRunSelfTest()}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>Run Self-Test</span>
              </Button>
            </div>
          </div>
        )}

        {/* Footer Controls */}
        <div className="pt-4 border-t border-border flex flex-wrap items-center justify-between gap-3">
          <label className="inline-flex items-center gap-2 text-[11px] text-ink-muted cursor-pointer">
            <input
              type="checkbox"
              checked={skipOnFutureLogins}
              onChange={(e) => {
                const val = e.target.checked;
                setSkipOnFutureLogins(val);
                updatePrefs({ walkthroughSkipOnLogin: val });
              }}
            />
            <span>Don&apos;t show automatically on future logins</span>
          </label>

          <div className="flex items-center gap-2 ml-auto">
            <Button variant="ghost" size="sm" onClick={handleCloseSkip}>
              Skip
            </Button>

            {step > 1 && (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setStep(prevStepForRole(step))}
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back</span>
              </Button>
            )}

            {step < 4 ? (
              <Button
                variant="primary"
                size="sm"
                onClick={() => setStep(nextStepForRole(step))}
              >
                <span>Next</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Button>
            ) : (
              <Button variant="primary" size="sm" onClick={handleFinish}>
                <Check className="w-3.5 h-3.5" />
                <span>Open Terminal Workspace</span>
              </Button>
            )}
          </div>
        </div>
      </div>
    </Dialog>
  );
}

function localShellIdInit(shells: { id: string }[]): string {
  return shells[0]?.id ?? '';
}
