import React, { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Laptop,
  Loader2,
  QrCode,
  Server,
  Smartphone,
  Terminal,
} from 'lucide-react';
import { api } from '../../lib/api.ts';
import { fingerprintEmojiCheck } from '../../lib/fingerprint.ts';
import { usePqssh, type DeviceSavedMeta } from '../../lib/store.tsx';
import { Button, Dialog, Input } from '../ui/index.tsx';

export function AddDeviceWizard() {
  const {
    addDeviceOpen,
    setAddDeviceOpen,
    saveDeviceMeta,
    openDeviceTab,
    openQrPairingModal,
    prefs,
    updatePrefs,
    natStatus,
    refreshNatStatus,
    pushToast,
  } = usePqssh();

  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [platform, setPlatform] = useState<DeviceSavedMeta['platform']>('linux');
  const [nickname, setNickname] = useState('Linux Workstation');
  const [peerId, setPeerId] = useState('linux-2');
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [matchedFingerprint, setMatchedFingerprint] = useState<string | null>(null);

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://localhost:3000';
  const wsOrigin =
    typeof window !== 'undefined'
      ? `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}`
      : 'ws://localhost:3000';

  const relayAuthRequired = Boolean(natStatus?.relayAuthRequired);
  const cleanPeer = peerId.trim() || 'linux-2';
  const relayTokenFlag = relayAuthRequired ? ' --relay-token "$PQSSH_RELAY_TOKEN"' : '';
  const installAndRunCmd =
    platform === 'android' || platform === 'ios'
      ? `curl -fsSL ${origin}/downloads/pqssh-mobile-agent.py -o pqssh-agent.py && python3 pqssh-agent.py`
      : `curl -fsSL ${origin}/downloads/pqssh-install.sh | bash && pqssh share --relay ${wsOrigin}/pqssh-relay --peer-id ${cleanPeer}${relayTokenFlag}`;

  useEffect(() => {
    if (!addDeviceOpen) {
      setStep(1);
      setMatchedFingerprint(null);
      return;
    }
  }, [addDeviceOpen]);

  // Generate local QR code cleanly in-browser (no external CDN)
  useEffect(() => {
    if (!addDeviceOpen || step !== 2) return;
    QRCode.toDataURL(installAndRunCmd, {
      margin: 1,
      width: 168,
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then((url) => setQrDataUrl(url))
      .catch(() => setQrDataUrl(''));
  }, [addDeviceOpen, step, installAndRunCmd]);

  // Step 3 live polling for incoming relay peer
  useEffect(() => {
    if (!addDeviceOpen || step !== 3 || matchedFingerprint) return;
    let cancelled = false;
    let timer = 0;

    const check = async () => {
      try {
        const nat = await api.getNatStatus();
        const found = nat.registeredPeers.find((p) => p.peerId === cleanPeer);
        if (found && !cancelled) {
          window.clearInterval(timer);
          setMatchedFingerprint(found.hostFingerprint);
          saveDeviceMeta({
            id: cleanPeer,
            name: nickname.trim() || cleanPeer,
            targetPeerId: cleanPeer,
            platform,
            preferredPreset: 'recommended',
            preferredMode: 'relay',
            expectedFingerprint: found.hostFingerprint,
          });
          if (!prefs.onboardingCompleted.deviceAdded) {
            updatePrefs({
              onboardingCompleted: {
                ...prefs.onboardingCompleted,
                deviceAdded: true,
              },
            });
          }
          void refreshNatStatus();
        }
      } catch {
        // ignore transient poll failure
      }
    };

    void check();
    timer = window.setInterval(() => void check(), 2500);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [
    addDeviceOpen,
    step,
    matchedFingerprint,
    cleanPeer,
    nickname,
    platform,
    saveDeviceMeta,
    updatePrefs,
    prefs.onboardingCompleted.deviceAdded,
    prefs.onboardingCompleted,
    refreshNatStatus,
  ]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(installAndRunCmd);
      setCopiedCmd(true);
      window.setTimeout(() => setCopiedCmd(false), 2000);
    } catch {
      // ignore
    }
  };

  const handleSaveWithoutWaiting = () => {
    const dev: DeviceSavedMeta = {
      id: cleanPeer,
      name: nickname.trim() || cleanPeer,
      targetPeerId: cleanPeer,
      platform,
      preferredPreset: 'recommended',
      preferredMode: 'relay',
    };
    saveDeviceMeta(dev);
    updatePrefs({
      onboardingCompleted: {
        ...prefs.onboardingCompleted,
        deviceAdded: true,
      },
    });
    pushToast('ok', `Saved "${dev.name}" to Devices.`);
    setAddDeviceOpen(false);
  };

  const handleOpenTerminal = async () => {
    const dev: DeviceSavedMeta = {
      id: cleanPeer,
      name: nickname.trim() || cleanPeer,
      targetPeerId: cleanPeer,
      platform,
      preferredPreset: 'recommended',
      preferredMode: 'relay',
      expectedFingerprint: matchedFingerprint || undefined,
    };
    setAddDeviceOpen(false);
    await openDeviceTab({ device: dev, preset: 'recommended', mode: 'relay' });
  };

  const platforms: {
    id: DeviceSavedMeta['platform'];
    label: string;
    defaultPeer: string;
    defaultName: string;
    icon: React.ReactNode;
  }[] = [
    {
      id: 'linux',
      label: 'Linux PC / Server',
      defaultPeer: 'linux-2',
      defaultName: 'Linux Workstation',
      icon: <Laptop className="w-4 h-4" />,
    },
    {
      id: 'android',
      label: 'Android (Termux)',
      defaultPeer: 'android-1',
      defaultName: 'Android Phone',
      icon: <Smartphone className="w-4 h-4" />,
    },
    {
      id: 'ios',
      label: 'iPhone / iPad (iSH)',
      defaultPeer: 'iphone-1',
      defaultName: 'iPhone Console',
      icon: <Smartphone className="w-4 h-4" />,
    },
    {
      id: 'other',
      label: 'Other / Container',
      defaultPeer: 'edge-node-1',
      defaultName: 'Edge Node',
      icon: <Server className="w-4 h-4" />,
    },
  ];

  return (
    <Dialog
      open={addDeviceOpen}
      onClose={() => setAddDeviceOpen(false)}
      title={`Add a New Device · Step ${step} of 3`}
      description="Pair a computer or phone in three quick steps without opening router ports."
      maxWidth="max-w-xl"
    >
      {step === 1 && (
        <div className="space-y-5 text-xs">
          <div className="space-y-2">
            <label className="block font-medium text-ink-secondary">
              What kind of device are you adding?
            </label>
            <div className="grid grid-cols-2 gap-2.5">
              {platforms.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => {
                    setPlatform(p.id);
                    setPeerId(p.defaultPeer);
                    setNickname(p.defaultName);
                  }}
                  className={`p-3 rounded-lg border text-left flex items-center gap-2.5 transition-colors cursor-pointer ${
                    platform === p.id
                      ? 'border-accent bg-accent-soft text-ink'
                      : 'border-border bg-surface hover:bg-surface-muted text-ink-secondary'
                  }`}
                >
                  {p.icon}
                  <span className="font-medium">{p.label}</span>
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Input
              label="Friendly device name"
              required
              value={nickname}
              onChange={(e) => setNickname(e.target.value)}
              placeholder="e.g. Home Server"
              hint="Display name shown in your device list and tabs."
            />
            <Input
              label="Device ID (peer-id)"
              required
              value={peerId}
              onChange={(e) => setPeerId(e.target.value.replace(/\s+/g, '-'))}
              placeholder="linux-2"
              hint="Short relay identifier without spaces (e.g. office-linux)."
              className="font-mono"
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setAddDeviceOpen(false)}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => setStep(2)}>
              <span>Next: Install command</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Button>
          </div>
        </div>
      )}

      {step === 2 && (
        <div className="space-y-4 text-xs">
          <p className="text-ink-secondary leading-relaxed">
            Run this command on <strong className="text-ink">{nickname || cleanPeer}</strong> to install the signed agent and connect it to your relay automatically.
          </p>

          <div className="flex flex-col sm:flex-row gap-4 items-center bg-surface-muted border border-border rounded-xl p-4">
            {qrDataUrl && (
              <div className="bg-white p-2 rounded-lg shrink-0">
                <img
                  src={qrDataUrl}
                  alt="QR code for install command"
                  className="w-32 h-32 block"
                />
              </div>
            )}
            <div className="flex-1 min-w-0 space-y-2.5 w-full">
              <div className="font-mono p-3 rounded-lg bg-term-bg text-term-fg text-[11px] break-all">
                {installAndRunCmd}
              </div>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="primary" onClick={() => void handleCopy()}>
                  {copiedCmd ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedCmd ? 'Copied command' : 'Copy command'}</span>
                </Button>
                <a
                  href="/downloads/pqssh-install.sh"
                  download="pqssh-install.sh"
                  className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-surface border border-border-strong hover:bg-surface-elevated text-ink font-medium whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>.sh Script</span>
                </a>
                <a
                  href="/downloads/pqssh-mobile-agent.py"
                  download="pqssh-mobile-agent.py"
                  className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-surface border border-border-strong hover:bg-surface-elevated text-ink font-medium whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Mobile .py</span>
                </a>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    setAddDeviceOpen(false);
                    openQrPairingModal(cleanPeer);
                  }}
                >
                  <QrCode className="w-3.5 h-3.5" />
                  <span>Advanced QR &amp; pass</span>
                </Button>
              </div>
              {relayAuthRequired && platform !== 'android' && platform !== 'ios' && (
                <p className="text-[11px] text-warn">
                  Relay auth enabled: export <code className="font-mono">PQSSH_RELAY_TOKEN</code> from{' '}
                  <code className="font-mono">~/.config/pqssh/relay.token</code> on the remote device first.
                </p>
              )}
            </div>
          </div>

          <div className="flex items-center justify-between pt-2">
            <Button variant="ghost" onClick={() => setStep(1)}>
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Back</span>
            </Button>
            <div className="flex gap-2">
              <Button variant="secondary" onClick={handleSaveWithoutWaiting}>
                Save without waiting
              </Button>
              <Button variant="primary" onClick={() => setStep(3)}>
                <span>Next: Wait for device</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Button>
            </div>
          </div>
        </div>
      )}

      {step === 3 && (
        <div className="space-y-5 text-xs">
          {!matchedFingerprint ? (
            <div className="p-6 rounded-xl bg-surface-muted border border-border text-center space-y-3">
              <Loader2 className="w-7 h-7 text-accent animate-spin mx-auto" />
              <div>
                <h3 className="text-sm font-semibold text-ink">
                  Waiting for <span className="font-mono">{cleanPeer}</span> to connect…
                </h3>
                <p className="text-ink-muted mt-1 max-w-sm mx-auto leading-relaxed">
                  Once the command finishes on your device, it registers over the blind relay and appears right here.
                </p>
              </div>
            </div>
          ) : (
            <div className="p-5 rounded-xl bg-ok-soft border border-ok/30 space-y-3">
              <div className="flex items-center gap-2 text-ok font-semibold text-sm">
                <CheckCircle2 className="w-5 h-5" />
                <span>{nickname} is online and verified!</span>
              </div>
              <div className="p-3 rounded-lg bg-surface border border-border space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-ink-muted">Host visual check</span>
                  <span className="text-base">{fingerprintEmojiCheck(matchedFingerprint)}</span>
                </div>
                <p className="font-mono text-[11px] text-ink break-all">
                  {matchedFingerprint}
                </p>
              </div>
            </div>
          )}

          <div className="flex items-center justify-between pt-1">
            <Button variant="ghost" onClick={() => setStep(2)}>
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Back</span>
            </Button>
            <div className="flex gap-2">
              <Button variant="secondary" onClick={handleSaveWithoutWaiting}>
                Save &amp; close
              </Button>
              <Button variant="primary" onClick={() => void handleOpenTerminal()}>
                <Terminal className="w-3.5 h-3.5" />
                <span>Open terminal</span>
              </Button>
            </div>
          </div>
        </div>
      )}
    </Dialog>
  );
}
