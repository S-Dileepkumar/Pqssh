import React, { useEffect, useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  Laptop,
  Play,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Smartphone,
  TerminalSquare,
} from 'lucide-react';
import type { SignatureAlgorithm } from '../../core/types.ts';
import {
  resolvePresetOptions,
  usePqssh,
  type ConnectionPreset,
  type DeviceSavedMeta,
  type TransportMode,
} from '../../lib/store.tsx';
import { Button, Dialog, Input, Select } from '../ui/index.tsx';

export function ConnectDialog() {
  const {
    connectDialogOpen,
    setConnectDialogOpen,
    connectPreselectDeviceId,
    devices,
    openDeviceTab,
    openLocalTerminalTab,
    localEnv,
    localShells,
    setAddDeviceOpen,
  } = usePqssh();

  const [query, setQuery] = useState('');
  const [selectedDeviceId, setSelectedDeviceId] = useState<string>('local-daemon');
  const [customHost, setCustomHost] = useState('');
  const [preset, setPreset] = useState<ConnectionPreset>('recommended');
  const [mode, setMode] = useState<TransportMode>('ws');
  const [showAdvanced, setShowAdvanced] = useState(false);

  const [wsUrl, setWsUrl] = useState('');
  const [expectedFp, setExpectedFp] = useState('');
  const [sigAlg, setSigAlg] = useState<SignatureAlgorithm>('ml-dsa-65');
  const [cipherAlg, setCipherAlg] = useState<'chacha20-poly1305' | 'aes-256-gcm'>(
    'chacha20-poly1305'
  );
  const [noHybrid, setNoHybrid] = useState(false);
  const [obfEnabled, setObfEnabled] = useState(true);
  const [padBytes, setPadBytes] = useState(1024);
  const [jitterMs, setJitterMs] = useState(25);
  const [chaffMs, setChaffMs] = useState(4000);

  // Sync defaults when opened
  useEffect(() => {
    if (!connectDialogOpen) return;
    const initialId = connectPreselectDeviceId || devices[0]?.id || 'local-daemon';
    setSelectedDeviceId(initialId);
    setShowAdvanced(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [connectDialogOpen, connectPreselectDeviceId]);

  useEffect(() => {
    if (!connectDialogOpen) return;
    const dev = devices.find((d) => d.id === selectedDeviceId);
    if (!dev) return;
    const p = dev.preferredPreset ?? 'recommended';
    const resolved = resolvePresetOptions(p, dev.preferredMode);
    setPreset(p);
    setMode(dev.preferredMode ?? resolved.mode);
    setWsUrl(dev.wsUrl ?? '');
    setExpectedFp(dev.expectedFingerprint ?? '');
    setSigAlg(dev.sigAlg ?? resolved.sigAlg);
    setCipherAlg(dev.cipherAlg ?? resolved.cipherAlg);
    setNoHybrid(dev.noHybrid ?? resolved.noHybrid);
    const obf = dev.obfuscation ?? resolved.obfuscation;
    setObfEnabled(obf.enabled);
    setPadBytes(obf.constantPacketBytes);
    setJitterMs(obf.timingJitterMs);
    setChaffMs(obf.chaffIntervalMs);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedDeviceId, connectDialogOpen]);

  const applyPreset = (p: ConnectionPreset) => {
    setPreset(p);
    const r = resolvePresetOptions(p);
    setMode(r.mode);
    setSigAlg(r.sigAlg);
    setCipherAlg(r.cipherAlg);
    setNoHybrid(r.noHybrid);
    setObfEnabled(r.obfuscation.enabled);
    setPadBytes(r.obfuscation.constantPacketBytes);
    setJitterMs(r.obfuscation.timingJitterMs);
    setChaffMs(r.obfuscation.chaffIntervalMs);
  };

  const filteredDevices = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return devices;
    return devices.filter(
      (d) =>
        d.name.toLowerCase().includes(q) ||
        d.targetPeerId.toLowerCase().includes(q)
    );
  }, [devices, query]);

  const handleConnect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (selectedDeviceId === '__local_shell__') {
      setConnectDialogOpen(false);
      await openLocalTerminalTab();
      return;
    }

    let targetDevice: DeviceSavedMeta;

    if (selectedDeviceId === '__custom__') {
      const peer = customHost.trim() || 'custom-peer';
      targetDevice = {
        id: peer,
        name: peer,
        targetPeerId: peer,
        platform: 'linux',
        preferredPreset: preset,
        preferredMode: mode,
      };
    } else {
      const existing = devices.find((d) => d.id === selectedDeviceId);
      targetDevice = existing ?? {
        id: 'local-daemon',
        name: 'This Server (local-daemon)',
        targetPeerId: 'local-daemon',
        platform: 'linux',
        preferredPreset: preset,
        preferredMode: mode,
      };
    }

    setConnectDialogOpen(false);
    await openDeviceTab({
      device: targetDevice,
      preset,
      mode,
      wsUrl,
      expectedHostFingerprint: expectedFp,
      sigAlg,
      cipherAlg,
      noHybrid,
      obfuscation: {
        enabled: obfEnabled,
        constantPacketBytes: padBytes,
        chaffIntervalMs: chaffMs,
        timingJitterMs: jitterMs,
      },
    });
  };

  return (
    <Dialog
      open={connectDialogOpen}
      onClose={() => setConnectDialogOpen(false)}
      title="Open a Quantum-Safe Terminal"
      description="Pick a device and choose a simple connection profile."
      maxWidth="max-w-xl"
    >
      <form onSubmit={handleConnect} className="space-y-5 text-xs">
        {/* Step 1: Pick device */}
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <label className="font-medium text-ink-secondary">1. Choose a device</label>
            <button
              type="button"
              onClick={() => {
                setConnectDialogOpen(false);
                setAddDeviceOpen(true);
              }}
              className="text-accent hover:underline cursor-pointer"
            >
              + Pair a new device
            </button>
          </div>

          {devices.length > 3 && (
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-ink-muted absolute left-3 top-2.5" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter saved or online devices…"
                className="w-full h-8 pl-8 pr-3 bg-surface border border-border-strong rounded-lg text-ink placeholder:text-ink-muted"
              />
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-44 overflow-y-auto pr-0.5">
            {filteredDevices.map((dev) => {
              const selected = selectedDeviceId === dev.id;
              return (
                <button
                  key={dev.id}
                  type="button"
                  onClick={() => setSelectedDeviceId(dev.id)}
                  className={`p-3 rounded-lg border text-left transition-colors cursor-pointer flex items-center justify-between gap-2 ${
                    selected
                      ? 'border-accent bg-accent-soft'
                      : 'border-border bg-surface hover:bg-surface-muted'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    {dev.platform === 'android' || dev.platform === 'ios' ? (
                      <Smartphone className="w-4 h-4 text-ink-muted shrink-0" />
                    ) : (
                      <Laptop className="w-4 h-4 text-ink-muted shrink-0" />
                    )}
                    <div className="min-w-0">
                      <p className="font-medium text-ink truncate">{dev.name}</p>
                      <p className="text-[11px] text-ink-muted font-mono truncate">
                        {dev.targetPeerId} · {dev.preferredMode}
                      </p>
                    </div>
                  </div>
                  <span
                    className={`w-2 h-2 rounded-full shrink-0 ${
                      dev.online ? 'bg-ok' : 'bg-ink-muted/40'
                    }`}
                    title={dev.online ? 'Online' : 'Offline or idle'}
                  />
                </button>
              );
            })}

            <button
              type="button"
              onClick={() => setSelectedDeviceId('__local_shell__')}
              className={`p-3 rounded-lg border text-left transition-colors cursor-pointer flex items-center justify-between gap-2 ${
                selectedDeviceId === '__local_shell__'
                  ? 'border-accent bg-accent-soft'
                  : 'border-border bg-surface hover:bg-surface-muted'
              }`}
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <TerminalSquare className="w-4 h-4 text-accent shrink-0" />
                <div className="min-w-0">
                  <p className="font-medium text-ink truncate">
                    {localEnv?.isWsl
                      ? `WSL Terminal (${localEnv.wslDistro || 'Linux'})`
                      : 'Local System Shell'}
                  </p>
                  <p className="text-[11px] text-ink-muted font-mono truncate">
                    {localShells[0]?.command || 'bash/sh'} · interactive PTY
                  </p>
                </div>
              </div>
              <span className="w-2 h-2 rounded-full shrink-0 bg-ok" title="Ready locally" />
            </button>

            <button
              type="button"
              onClick={() => setSelectedDeviceId('__custom__')}
              className={`p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                selectedDeviceId === '__custom__'
                  ? 'border-accent bg-accent-soft'
                  : 'border-dashed border-border-strong hover:bg-surface-muted'
              }`}
            >
              <p className="font-medium text-ink">Custom peer or host…</p>
              <p className="text-[11px] text-ink-muted mt-0.5">
                Enter any peer ID or gateway URL manually
              </p>
            </button>
          </div>

          {selectedDeviceId === '__custom__' && (
            <Input
              label="Peer ID or hostname"
              required
              value={customHost}
              onChange={(e) => setCustomHost(e.target.value)}
              placeholder="linux-2 or 192.168.1.40"
              hint="Enter a registered relay peer name, IP address, or LAN hostname."
              className="font-mono"
            />
          )}
        </div>

        {/* Step 2: Simple Preset */}
        <div className="space-y-2">
          <label className="block font-medium text-ink-secondary">
            2. Pick a connection preset
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            {(
              [
                {
                  id: 'recommended',
                  title: 'Recommended',
                  desc: 'Works everywhere · quantum-safe · 1 KB packet padding',
                },
                {
                  id: 'privacy',
                  title: 'Maximum privacy',
                  desc: 'Blind relay · dual signature · 2 KB stealth padding',
                },
                {
                  id: 'fastest',
                  title: 'Fastest on local network',
                  desc: 'Direct TCP · lowest latency · minimal overhead',
                },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => applyPreset(opt.id)}
                className={`p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                  preset === opt.id
                    ? 'border-accent bg-accent-soft'
                    : 'border-border bg-surface hover:bg-surface-muted'
                }`}
              >
                <div className="font-semibold text-ink">{opt.title}</div>
                <p className="text-[11px] text-ink-muted mt-1 leading-relaxed">{opt.desc}</p>
              </button>
            ))}
          </div>
        </div>

        {/* Collapsible Advanced Options */}
        <div className="border border-border rounded-lg bg-surface-muted/40">
          <button
            type="button"
            onClick={() => setShowAdvanced((v) => !v)}
            className="w-full px-3.5 py-2.5 flex items-center justify-between text-left text-ink-secondary hover:text-ink cursor-pointer"
          >
            <span className="inline-flex items-center gap-2 font-medium">
              <SlidersHorizontal className="w-3.5 h-3.5" />
              <span>Advanced transport &amp; security options</span>
            </span>
            {showAdvanced ? (
              <ChevronUp className="w-4 h-4 text-ink-muted" />
            ) : (
              <ChevronDown className="w-4 h-4 text-ink-muted" />
            )}
          </button>

          {showAdvanced && (
            <div className="p-3.5 pt-2 border-t border-border space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Select
                  label="Transport path"
                  value={mode}
                  onChange={(e) => setMode(e.target.value as TransportMode)}
                >
                  <option value="ws">Browser WebSocket Gateway</option>
                  <option value="relay">Blind Relay (Behind Firewall / NAT)</option>
                  <option value="udp-p2p">Direct UDP Hole-Punch</option>
                  <option value="tcp">Direct TCP (:2222)</option>
                </Select>

                <Input
                  label="Custom Gateway / Relay URL (optional)"
                  value={wsUrl}
                  onChange={(e) => setWsUrl(e.target.value)}
                  placeholder="Blank uses this server"
                  hint="Encrypted tunnel endpoint if connecting through a separate relay."
                  className="font-mono"
                />
              </div>

              <Input
                label="Pin Expected Host Fingerprint (optional)"
                value={expectedFp}
                onChange={(e) => setExpectedFp(e.target.value)}
                placeholder="SHA384:..."
                hint="Locks this connection to an exact host identity key."
                className="font-mono"
              />

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Select
                  label="Identity Signature"
                  value={sigAlg}
                  onChange={(e) => setSigAlg(e.target.value as SignatureAlgorithm)}
                >
                  <option value="ml-dsa-65">ML-DSA-65 (Fast PQC)</option>
                  <option value="ed25519-ml-dsa-65">Ed25519 + ML-DSA-65 (Composite)</option>
                  <option value="slh-dsa-sha2-128s">SLH-DSA-128s (Hash-Based)</option>
                </Select>

                <Select
                  label="Encryption Cipher"
                  value={cipherAlg}
                  onChange={(e) =>
                    setCipherAlg(e.target.value as 'chacha20-poly1305' | 'aes-256-gcm')
                  }
                >
                  <option value="chacha20-poly1305">ChaCha20-Poly1305</option>
                  <option value="aes-256-gcm">AES-256-GCM</option>
                </Select>
              </div>

              <div className="grid grid-cols-3 gap-2">
                <Select
                  label="Padding cell"
                  value={padBytes}
                  onChange={(e) => setPadBytes(Number(e.target.value))}
                  disabled={!obfEnabled}
                >
                  <option value={512}>512 B</option>
                  <option value={1024}>1024 B</option>
                  <option value={2048}>2048 B</option>
                  <option value={4096}>4096 B</option>
                </Select>
                <Input
                  label="Jitter (ms)"
                  type="number"
                  min={0}
                  max={250}
                  disabled={!obfEnabled}
                  value={jitterMs}
                  onChange={(e) => setJitterMs(Number(e.target.value))}
                  className="font-mono"
                />
                <Input
                  label="Chaff (ms)"
                  type="number"
                  min={0}
                  max={60000}
                  step={500}
                  disabled={!obfEnabled}
                  value={chaffMs}
                  onChange={(e) => setChaffMs(Number(e.target.value))}
                  className="font-mono"
                />
              </div>

              <div className="flex flex-col gap-2 pt-1">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={obfEnabled}
                    onChange={(e) => setObfEnabled(e.target.checked)}
                  />
                  <span className="text-ink-secondary">
                    Hide typing cadence &amp; packet sizes (padding + cover chaff)
                  </span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={noHybrid}
                    onChange={(e) => setNoHybrid(e.target.checked)}
                  />
                  <span className="text-ink-secondary">
                    Pure quantum-safe key exchange only (<code className="font-mono">--no-hybrid</code>)
                  </span>
                </label>
              </div>
            </div>
          )}
        </div>

        <div className="flex items-center justify-between gap-3 pt-1">
          <span className="inline-flex items-center gap-1.5 text-[11px] text-ink-muted">
            <ShieldCheck className="w-3.5 h-3.5 text-ok" />
            <span>Saves your choice per device</span>
          </span>
          <div className="flex items-center gap-2">
            <Button variant="secondary" onClick={() => setConnectDialogOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary">
              <Play className="w-3.5 h-3.5" />
              <span>Connect</span>
            </Button>
          </div>
        </div>
      </form>
    </Dialog>
  );
}
