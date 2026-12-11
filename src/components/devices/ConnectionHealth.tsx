import React, { useState } from 'react';
import { CheckCircle2, Globe, Radar, ShieldCheck } from 'lucide-react';
import { api } from '../../lib/api.ts';
import { usePqssh } from '../../lib/store.tsx';
import { Button, Dialog, ErrorBanner, StatusIndicator } from '../ui/index.tsx';

export function ConnectionHealth() {
  const { healthModalOpen, setHealthModalOpen, natStatus, wsConnected, refreshNatStatus } =
    usePqssh();

  const [probing, setProbing] = useState(false);
  const [probeResult, setProbeResult] = useState<{
    reachable: boolean;
    observedIp: string;
    observedPort: number;
    rttMs: number;
    natType: string;
  } | null>(null);
  const [probeError, setProbeError] = useState('');

  const handleRunProbe = async () => {
    setProbing(true);
    setProbeError('');
    try {
      const res = await api.probeNat();
      setProbeResult(res.probe);
      await refreshNatStatus();
    } catch (err) {
      setProbeError(err instanceof Error ? err.message : 'Network test could not run.');
    } finally {
      setProbing(false);
    }
  };

  return (
    <Dialog
      open={healthModalOpen}
      onClose={() => setHealthModalOpen(false)}
      title="Connection & Network Health"
      description="Check whether direct connections or the blind relay are working properly."
      maxWidth="max-w-lg"
    >
      <div className="space-y-5 text-xs">
        <div className="divide-y divide-border border border-border rounded-xl bg-surface-muted/30">
          <div className="px-4 py-3 flex items-center justify-between gap-2">
            <span className="text-ink-secondary">Live Monitor Feed</span>
            <StatusIndicator
              tone={wsConnected ? 'ok' : 'warn'}
              label={wsConnected ? 'Connected' : 'Reconnecting'}
            />
          </div>
          <div className="px-4 py-3 flex items-center justify-between gap-2">
            <span className="text-ink-secondary">Blind Relay Path</span>
            <span className="font-mono text-ink">
              {natStatus?.relayPath || '/pqssh-relay'} ·{' '}
              {natStatus?.relayAuthRequired ? 'PQC Auth Active' : 'Open'}
            </span>
          </div>
          <div className="px-4 py-3 flex items-center justify-between gap-2">
            <span className="text-ink-secondary">Registered Relay Devices</span>
            <span className="font-mono tabular-nums text-ink">
              {natStatus ? `${natStatus.registeredPeers.length} online` : 'Loading…'}
            </span>
          </div>
          <div className="px-4 py-3 flex items-center justify-between gap-2">
            <span className="text-ink-secondary">Direct UDP / STUN Listeners</span>
            <span className="font-mono tabular-nums text-ink">
              {natStatus
                ? `STUN :${natStatus.stunPort || 'off'} · P2P :${natStatus.udpP2pPort || 'off'}`
                : 'Loading…'}
            </span>
          </div>
        </div>

        {probeError && (
          <ErrorBanner
            title="Network check failed"
            reason={probeError}
            fixLabel="Retry"
            onFix={() => void handleRunProbe()}
          />
        )}

        {probeResult && (
          <div className="p-4 rounded-xl bg-ok-soft border border-ok/30 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-ok">
              <CheckCircle2 className="w-4 h-4" />
              <span>Network check completed ({probeResult.rttMs} ms)</span>
            </div>
            <p className="text-ink-secondary leading-relaxed">
              Observed external endpoint{' '}
              <code className="font-mono text-ink">
                {probeResult.observedIp}:{probeResult.observedPort}
              </code>{' '}
              ({probeResult.natType}). Even behind strict corporate firewalls or carrier-grade NAT, your quantum-safe relay route stays online automatically.
            </p>
          </div>
        )}

        <div className="p-3.5 rounded-lg bg-surface-muted border border-border flex items-start gap-2.5 text-[11px] text-ink-muted">
          <ShieldCheck className="w-4 h-4 text-accent shrink-0 mt-0.5" />
          <p className="leading-relaxed">
            The blind relay forwards encrypted post-quantum frames only—it never sees your terminal commands, keys, or session data.
          </p>
        </div>

        <div className="flex items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1.5 text-[11px] text-ink-muted">
            <Globe className="w-3.5 h-3.5" />
            <span>Peer IP: {natStatus?.observedHttpPeer || 'local'}</span>
          </span>
          <div className="flex gap-2">
            <Button variant="secondary" onClick={() => setHealthModalOpen(false)}>
              Close
            </Button>
            <Button
              variant="primary"
              onClick={() => void handleRunProbe()}
              loading={probing}
            >
              <Radar className="w-3.5 h-3.5" />
              <span>{probing ? 'Checking…' : 'Check Network / NAT'}</span>
            </Button>
          </div>
        </div>
      </div>
    </Dialog>
  );
}
