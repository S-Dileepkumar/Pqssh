import React, { useEffect, useMemo, useState } from 'react';
import QRCode from 'qrcode';
import {
  Check,
  Copy,
  Download,
  ImageDown,
  KeyRound,
  Plus,
  QrCode,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import type { PqsshCertificate } from '../../core/types.ts';
import { api } from '../../lib/api.ts';
import { fingerprintEmojiCheck, fingerprintShort } from '../../lib/fingerprint.ts';
import { usePqssh, type DeviceSavedMeta } from '../../lib/store.tsx';
import {
  Button,
  Dialog,
  ErrorBanner,
  Input,
  Select,
  StatusIndicator,
  Tabs,
} from '../ui/index.tsx';

type PairingTab = 'mobile' | 'hardware' | 'uri';
type MobileBootstrapMode = 'agent' | 'observe';
type HardwareBootstrapMode = 'share' | 'serve' | 'observe';
type UriFormat = 'uri' | 'json';

const SAFE_QR_BYTES = 1800;

function generateEphemeralToken(): string {
  const bytes = new Uint8Array(18);
  window.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function triggerFileDownload(filename: string, content: string, mime = 'application/json') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function triggerDataUrlDownload(filename: string, dataUrl: string) {
  const anchor = document.createElement('a');
  anchor.href = dataUrl;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
}

export function QrPairingModal() {
  const {
    qrPairingOpen,
    setQrPairingOpen,
    qrPairingDeviceId,
    devices,
    natStatus,
    authState,
    saveDeviceMeta,
    pushToast,
  } = usePqssh();

  const [tab, setTab] = useState<PairingTab>('mobile');
  const [selectedDeviceId, setSelectedDeviceId] = useState<string>('custom');
  const [customPeerId, setCustomPeerId] = useState<string>('mobile-1');
  const [customName, setCustomName] = useState<string>('Mobile Console');
  const [platform, setPlatform] = useState<DeviceSavedMeta['platform']>('android');

  const [mobileMode, setMobileMode] = useState<MobileBootstrapMode>('agent');
  const [hardwareMode, setHardwareMode] = useState<HardwareBootstrapMode>('share');
  const [uriFormat, setUriFormat] = useState<UriFormat>('uri');
  const [readOnly, setReadOnly] = useState(false);
  const [pinFingerprint, setPinFingerprint] = useState(true);
  const [includeAgentToken, setIncludeAgentToken] = useState(true);
  const [agentToken, setAgentToken] = useState<string>(() => generateEphemeralToken());

  const [certTtlHours, setCertTtlHours] = useState<string>('8');
  const [issuedCert, setIssuedCert] = useState<PqsshCertificate | null>(null);
  const [issuingCert, setIssuingCert] = useState(false);

  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [qrError, setQrError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  // Sync preselected device when modal opens
  useEffect(() => {
    if (!qrPairingOpen) return;
    setQrError(null);
    setCopied(false);

    if (qrPairingDeviceId) {
      const match = devices.find((d) => d.id === qrPairingDeviceId);
      if (match) {
        setSelectedDeviceId(match.id);
        setCustomPeerId(match.targetPeerId);
        setCustomName(match.name);
        setPlatform(match.platform);
        setTab(match.platform === 'android' || match.platform === 'ios' ? 'mobile' : 'hardware');
        return;
      }
      setSelectedDeviceId('custom');
      setCustomPeerId(qrPairingDeviceId);
      setCustomName(qrPairingDeviceId);
      return;
    }

    const preferred = devices.find((d) => d.id !== 'local-daemon') ?? devices[0];
    if (preferred) {
      setSelectedDeviceId(preferred.id);
      setCustomPeerId(preferred.targetPeerId);
      setCustomName(preferred.name);
      setPlatform(preferred.platform);
    } else {
      setSelectedDeviceId('custom');
      setCustomPeerId('edge-device-1');
      setCustomName('Edge Device');
      setPlatform('linux');
    }
  }, [qrPairingOpen, qrPairingDeviceId, devices]);

  const selectedDevice = useMemo(
    () => (selectedDeviceId === 'custom' ? null : devices.find((d) => d.id === selectedDeviceId) ?? null),
    [devices, selectedDeviceId]
  );

  const cleanPeer = (selectedDevice?.targetPeerId ?? customPeerId).trim().replace(/\s+/g, '-') || 'edge-node-1';
  const cleanName = (selectedDevice?.name ?? customName).trim() || cleanPeer;
  const principal = authState?.user?.username || 'operator';

  const livePeer = useMemo(
    () => natStatus?.registeredPeers.find((p) => p.peerId === cleanPeer) ?? null,
    [natStatus, cleanPeer]
  );

  const resolvedFingerprint =
    selectedDevice?.pinnedFingerprint ||
    selectedDevice?.expectedFingerprint ||
    livePeer?.hostFingerprint ||
    '';

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://localhost:3000';
  const wsOrigin =
    typeof window !== 'undefined'
      ? `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}`
      : 'ws://localhost:3000';
  const relayPath = natStatus?.relayPath || '/pqssh-relay';
  const relayUrl = `${wsOrigin}${relayPath}`;

  const fpFlag =
    pinFingerprint && resolvedFingerprint ? ` --host-fingerprint ${resolvedFingerprint}` : '';
  const certFlag = issuedCert ? ` --cert ./pqssh-${issuedCert.serial}.cert.json` : '';
  const roFlag = readOnly ? ' --read-only' : '';

  const pairingUri = useMemo(() => {
    const params = new URLSearchParams({
      relay: relayUrl,
      peer: cleanPeer,
      user: principal,
      suite: 'ml-kem-768+ml-dsa-65',
      mode: tab === 'hardware' ? hardwareMode : tab === 'mobile' ? mobileMode : 'relay',
    });
    if (readOnly) params.set('ro', '1');
    if (pinFingerprint && resolvedFingerprint) {
      params.set('fp', resolvedFingerprint);
    }
    if (issuedCert) {
      params.set('cert', issuedCert.serial);
      params.set('exp', issuedCert.validBefore);
    }
    if (tab === 'mobile' && mobileMode === 'agent' && includeAgentToken && agentToken) {
      params.set('token', agentToken);
    }
    return `pqssh://pair?${params.toString()}`;
  }, [
    relayUrl,
    cleanPeer,
    principal,
    tab,
    hardwareMode,
    mobileMode,
    readOnly,
    pinFingerprint,
    resolvedFingerprint,
    issuedCert,
    includeAgentToken,
    agentToken,
  ]);

  const activePayload = useMemo(() => {
    if (tab === 'mobile') {
      if (mobileMode === 'agent') {
        const tokenPart = includeAgentToken && agentToken ? ` --token ${agentToken}` : '';
        return `curl -fsSL ${origin}/downloads/pqssh-mobile-agent.py -o pqssh-agent.py && python3 pqssh-agent.py${tokenPart}`;
      }
      return `pqssh observe ${principal}@${cleanPeer} --mode relay --relay-url ${relayUrl} --peer-id ${cleanPeer}${fpFlag}${certFlag}${roFlag}`;
    }

    if (tab === 'hardware') {
      if (hardwareMode === 'share') {
        return `curl -fsSL ${origin}/downloads/pqssh-install.sh | bash && pqssh share --relay ${relayUrl} --peer-id ${cleanPeer}${roFlag}`;
      }
      if (hardwareMode === 'serve') {
        return `curl -fsSL ${origin}/downloads/pqssh-install.sh | bash && pqssh serve --relay ${relayUrl} --peer-id ${cleanPeer}`;
      }
      return `pqssh observe ${principal}@${cleanPeer} --mode relay --relay-url ${relayUrl} --peer-id ${cleanPeer}${fpFlag}${certFlag}${roFlag}`;
    }

    if (uriFormat === 'json') {
      return JSON.stringify({
        v: 1,
        relay: relayUrl,
        peerId: cleanPeer,
        user: principal,
        suite: 'ML-KEM-768+ML-DSA-65',
        fp: pinFingerprint && resolvedFingerprint ? resolvedFingerprint : undefined,
        ro: readOnly || undefined,
        certSerial: issuedCert?.serial,
        certExp: issuedCert?.validBefore,
      });
    }

    return pairingUri;
  }, [
    tab,
    mobileMode,
    hardwareMode,
    uriFormat,
    origin,
    includeAgentToken,
    agentToken,
    principal,
    cleanPeer,
    relayUrl,
    fpFlag,
    certFlag,
    roFlag,
    pinFingerprint,
    resolvedFingerprint,
    readOnly,
    issuedCert,
    pairingUri,
  ]);

  const payloadBytes = useMemo(() => new TextEncoder().encode(activePayload).length, [activePayload]);

  // Render QR preview locally in-browser
  useEffect(() => {
    if (!qrPairingOpen) return;
    if (payloadBytes > SAFE_QR_BYTES) {
      setQrDataUrl('');
      setQrError(
        `Payload (${payloadBytes} bytes) exceeds recommended QR scan capacity. Disable host fingerprint or switch to URI mode.`
      );
      return;
    }

    let cancelled = false;
    QRCode.toDataURL(activePayload, {
      width: 240,
      margin: 2,
      errorCorrectionLevel: payloadBytes > 650 ? 'L' : 'M',
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then((url) => {
        if (!cancelled) {
          setQrDataUrl(url);
          setQrError(null);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setQrDataUrl('');
          setQrError(err instanceof Error ? err.message : 'Unable to encode QR payload.');
        }
      });

    return () => {
      cancelled = true;
    };
  }, [qrPairingOpen, activePayload, payloadBytes]);

  const handleSelectDevice = (id: string) => {
    setSelectedDeviceId(id);
    if (id === 'custom') return;
    const match = devices.find((d) => d.id === id);
    if (match) {
      setCustomPeerId(match.targetPeerId);
      setCustomName(match.name);
      setPlatform(match.platform);
    }
  };

  const handleSaveCustomDevice = () => {
    saveDeviceMeta({
      id: cleanPeer,
      name: cleanName,
      targetPeerId: cleanPeer,
      platform: tab === 'mobile' ? (platform === 'ios' ? 'ios' : 'android') : platform,
      preferredPreset: 'recommended',
      preferredMode: 'relay',
      expectedFingerprint: resolvedFingerprint || undefined,
    });
    setSelectedDeviceId(cleanPeer);
    pushToast('ok', `Saved "${cleanName}" to Devices.`);
  };

  const handleIssueTemporaryPass = async () => {
    setIssuingCert(true);
    try {
      const ttlHours = Math.max(1, Number(certTtlHours) || 8);
      const res = await api.issueCert({
        principals: [principal],
        ttlHours,
        subjectAlgorithm: 'ml-dsa-65',
      });
      setIssuedCert(res.cert);
      pushToast('ok', `Issued temporary ML-DSA-65 pass (${res.cert.serial}).`);
    } catch (err) {
      pushToast('err', err instanceof Error ? err.message : 'Failed to issue temporary pass.');
    } finally {
      setIssuingCert(false);
    }
  };

  const handleCopyPayload = async () => {
    try {
      await navigator.clipboard.writeText(activePayload);
      setCopied(true);
      pushToast('ok', 'Copied pairing payload to clipboard.');
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      pushToast('err', 'Clipboard access was blocked by your browser.');
    }
  };

  const handleDownloadQrPng = async () => {
    try {
      const highRes = await QRCode.toDataURL(activePayload, {
        width: 512,
        margin: 2,
        errorCorrectionLevel: payloadBytes > 650 ? 'L' : 'M',
        color: { dark: '#0f172a', light: '#ffffff' },
      });
      triggerDataUrlDownload(`pqssh-pair-${cleanPeer}.png`, highRes);
      pushToast('ok', `Saved pqssh-pair-${cleanPeer}.png`);
    } catch (err) {
      pushToast('err', err instanceof Error ? err.message : 'Could not export QR image.');
    }
  };

  const handleDownloadBundle = () => {
    const bundle = {
      version: 1,
      generatedAt: new Date().toISOString(),
      target: {
        name: cleanName,
        peerId: cleanPeer,
        platform,
        principal,
      },
      transport: {
        mode: 'relay',
        relayUrl,
        httpOrigin: origin,
        readOnly,
        suite: 'ML-KEM-768 + ML-DSA-65 + ChaCha20-Poly1305',
        hostFingerprint: pinFingerprint && resolvedFingerprint ? resolvedFingerprint : null,
      },
      bootstrap: {
        activeTarget: tab,
        commandOrUri: activePayload,
        pairingUri,
        mobileAgentToken:
          tab === 'mobile' && mobileMode === 'agent' && includeAgentToken ? agentToken : undefined,
      },
      certificate: issuedCert ?? undefined,
    };
    triggerFileDownload(
      `pqssh-${cleanPeer}.pairing.json`,
      JSON.stringify(bundle, null, 2),
      'application/json'
    );
    pushToast('ok', `Downloaded pqssh-${cleanPeer}.pairing.json`);
  };

  const handleDownloadCert = () => {
    if (!issuedCert) return;
    triggerFileDownload(
      `pqssh-${issuedCert.serial}.cert.json`,
      JSON.stringify(issuedCert, null, 2),
      'application/json'
    );
    pushToast('ok', `Downloaded pqssh-${issuedCert.serial}.cert.json`);
  };

  const isCustomUnsaved = selectedDeviceId === 'custom' && !devices.some((d) => d.id === cleanPeer);

  return (
    <Dialog
      open={qrPairingOpen}
      onClose={() => setQrPairingOpen(false)}
      title="QR Device Pairing Generator"
      description="Generate scannable bootstrap codes and pairing bundles for mobile and hardware endpoints."
      maxWidth="max-w-3xl"
    >
      <div className="space-y-5 text-xs">
        {/* Top Mode Tabs + Peer Presence */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <Tabs
            value={tab}
            onChange={setTab}
            items={[
              { id: 'mobile', label: 'Mobile Bootstrap' },
              { id: 'hardware', label: 'Hardware / Edge' },
              { id: 'uri', label: 'Pairing URI' },
            ]}
          />

          <div className="flex items-center gap-3">
            <StatusIndicator
              tone={livePeer ? 'ok' : 'muted'}
              label={livePeer ? `${cleanPeer} online` : `${cleanPeer} offline / awaiting`}
            />
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
          {/* Left Configuration Column */}
          <div className="lg:col-span-7 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Select
                label="Target device"
                value={selectedDeviceId}
                onChange={(e) => handleSelectDevice(e.target.value)}
              >
                {devices.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name} ({d.targetPeerId})
                  </option>
                ))}
                <option value="custom">Custom peer ID…</option>
              </Select>

              {tab === 'mobile' && (
                <Select
                  label="Mobile action"
                  value={mobileMode}
                  onChange={(e) => setMobileMode(e.target.value as MobileBootstrapMode)}
                >
                  <option value="agent">Termux / iSH Agent Bridge</option>
                  <option value="observe">Observe / Attach Terminal</option>
                </Select>
              )}

              {tab === 'hardware' && (
                <Select
                  label="Client role"
                  value={hardwareMode}
                  onChange={(e) => setHardwareMode(e.target.value as HardwareBootstrapMode)}
                >
                  <option value="share">Share Node Terminal (pqssh share)</option>
                  <option value="serve">Headless Daemon (pqssh serve)</option>
                  <option value="observe">Attach Observer (pqssh observe)</option>
                </Select>
              )}

              {tab === 'uri' && (
                <Select
                  label="Payload format"
                  value={uriFormat}
                  onChange={(e) => setUriFormat(e.target.value as UriFormat)}
                >
                  <option value="uri">Compact pqssh://pair URI</option>
                  <option value="json">Compact JSON Config</option>
                </Select>
              )}
            </div>

            {selectedDeviceId === 'custom' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-3.5 rounded-xl bg-surface-muted border border-border">
                <Input
                  label="Friendly name"
                  value={customName}
                  onChange={(e) => setCustomName(e.target.value)}
                  placeholder="e.g. Field Raspberry Pi"
                />
                <div className="space-y-1.5">
                  <Input
                    label="Peer ID"
                    value={customPeerId}
                    onChange={(e) => setCustomPeerId(e.target.value.replace(/\s+/g, '-'))}
                    placeholder="edge-node-1"
                    className="font-mono"
                  />
                </div>
                {isCustomUnsaved && (
                  <div className="sm:col-span-2 flex items-center justify-between pt-1">
                    <span className="text-[11px] text-ink-muted">
                      Not yet in your saved device list.
                    </span>
                    <Button size="sm" variant="secondary" onClick={handleSaveCustomDevice}>
                      <Plus className="w-3.5 h-3.5" />
                      <span>Save to Devices</span>
                    </Button>
                  </div>
                )}
              </div>
            )}

            {/* Security & Access Controls */}
            <div className="p-3.5 rounded-xl bg-surface-muted border border-border space-y-3">
              <div className="flex items-center justify-between gap-3">
                <label className="flex items-center gap-2 text-ink cursor-pointer">
                  <input
                    type="checkbox"
                    checked={readOnly}
                    onChange={(e) => setReadOnly(e.target.checked)}
                    className="rounded border-border-strong"
                  />
                  <span>Read-only session (disable remote keyboard input)</span>
                </label>
              </div>

              <div className="flex items-start justify-between gap-3">
                <label className="flex items-start gap-2 text-ink cursor-pointer">
                  <input
                    type="checkbox"
                    checked={pinFingerprint}
                    onChange={(e) => setPinFingerprint(e.target.checked)}
                    disabled={!resolvedFingerprint}
                    className="rounded border-border-strong mt-0.5"
                  />
                  <span>
                    <span className="block">Pin SHA-384 host fingerprint</span>
                    {resolvedFingerprint ? (
                      <span className="text-[11px] font-mono text-ink-muted">
                        {fingerprintShort(resolvedFingerprint, 18)} ·{' '}
                        {fingerprintEmojiCheck(resolvedFingerprint)}
                      </span>
                    ) : (
                      <span className="text-[11px] text-ink-muted">
                        No fingerprint pinned yet (connect once or run agent first)
                      </span>
                    )}
                  </span>
                </label>
                {pinFingerprint && resolvedFingerprint && (
                  <ShieldCheck className="w-4 h-4 text-ok shrink-0 mt-0.5" />
                )}
              </div>

              {tab === 'mobile' && mobileMode === 'agent' && (
                <div className="flex items-center justify-between gap-2 pt-2 border-t border-border">
                  <label className="flex items-center gap-2 text-ink cursor-pointer">
                    <input
                      type="checkbox"
                      checked={includeAgentToken}
                      onChange={(e) => setIncludeAgentToken(e.target.checked)}
                      className="rounded border-border-strong"
                    />
                    <span>Include one-time agent token</span>
                  </label>
                  {includeAgentToken && (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => setAgentToken(generateEphemeralToken())}
                      title="Regenerate one-time token"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      <span>Rotate</span>
                    </Button>
                  )}
                </div>
              )}
            </div>

            {/* Optional Temporary ML-DSA-65 Pass */}
            <div className="p-3.5 rounded-xl border border-border bg-surface space-y-3">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <h3 className="text-xs font-semibold text-ink">
                    Optional Temporary Access Certificate
                  </h3>
                  <p className="text-[11px] text-ink-muted mt-0.5">
                    Issues a short-lived ML-DSA-65 pass for <span className="font-mono">{principal}</span>.
                    Saved to <code className="font-mono">.pairing.json</code> &amp; <code className="font-mono">.cert.json</code> so the QR stays compact.
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="w-28">
                  <Select
                    aria-label="Certificate validity duration"
                    value={certTtlHours}
                    onChange={(e) => setCertTtlHours(e.target.value)}
                  >
                    <option value="1">1 hour</option>
                    <option value="8">8 hours</option>
                    <option value="24">24 hours</option>
                  </Select>
                </div>
                <Button
                  size="sm"
                  variant="secondary"
                  loading={issuingCert}
                  onClick={() => void handleIssueTemporaryPass()}
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  <span>{issuedCert ? 'Reissue Temporary Pass' : 'Issue Temporary Pass'}</span>
                </Button>
                {issuedCert && (
                  <Button size="sm" variant="secondary" onClick={handleDownloadCert}>
                    <Download className="w-3.5 h-3.5" />
                    <span>Save .cert.json</span>
                  </Button>
                )}
              </div>

              {issuedCert && (
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-ok pt-1">
                  <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                  <span className="font-mono tabular-nums">
                    Serial {issuedCert.serial} · Expires{' '}
                    {new Date(issuedCert.validBefore).toLocaleString()}
                  </span>
                </div>
              )}
            </div>
          </div>

          {/* Right QR & Export Column */}
          <div className="lg:col-span-5 space-y-3">
            <div className="p-4 rounded-xl bg-surface-muted border border-border flex flex-col items-center gap-3">
              {qrError ? (
                <ErrorBanner title="QR payload too large" reason={qrError} />
              ) : qrDataUrl ? (
                <div className="bg-white p-3 rounded-lg shadow-xs">
                  <img
                    src={qrDataUrl}
                    alt={`QR pairing code for ${cleanPeer}`}
                    className="w-52 h-52 block"
                  />
                </div>
              ) : (
                <div className="w-52 h-52 rounded-lg bg-surface border border-border flex items-center justify-center text-ink-muted">
                  <QrCode className="w-8 h-8 opacity-40" />
                </div>
              )}

              <div className="w-full flex items-center justify-between text-[11px] text-ink-muted tabular-nums">
                <span>
                  {payloadBytes} bytes ·{' '}
                  {payloadBytes <= 500
                    ? 'High scan clarity'
                    : payloadBytes <= SAFE_QR_BYTES
                      ? 'Moderate density'
                      : 'Over limit'}
                </span>
                <span className="font-mono">ML-KEM-768</span>
              </div>
            </div>

            <div className="p-3 rounded-lg bg-term-bg text-term-fg font-mono text-[11px] leading-relaxed break-all max-h-32 overflow-y-auto">
              {activePayload}
            </div>

            <div className="grid grid-cols-2 gap-2">
              <Button
                variant="primary"
                size="sm"
                onClick={() => void handleCopyPayload()}
                className="w-full"
              >
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? 'Copied' : 'Copy Payload'}</span>
              </Button>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void handleDownloadQrPng()}
                disabled={Boolean(qrError) || !qrDataUrl}
                className="w-full"
              >
                <ImageDown className="w-3.5 h-3.5" />
                <span>Save QR (.png)</span>
              </Button>
            </div>

            <Button
              variant="secondary"
              size="sm"
              onClick={handleDownloadBundle}
              className="w-full"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download .pairing.json Bundle</span>
            </Button>
          </div>
        </div>
      </div>
    </Dialog>
  );
}
