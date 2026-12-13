import React, { useState } from 'react';
import {
  Check,
  Copy,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { api } from '../../lib/api.ts';
import { fingerprintEmojiCheck, fingerprintRandomart } from '../../lib/fingerprint.ts';
import { usePqssh, type TerminalPaneModel } from '../../lib/store.tsx';
import { Button, Drawer, StatusIndicator } from '../ui/index.tsx';

export function StatusBar({
  pane,
  cols,
  rows,
}: {
  pane: TerminalPaneModel;
  cols: number;
  rows: number;
}) {
  const { rekeyPane, prefs, updatePrefs, pushToast } = usePqssh();
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [rekeying, setRekeying] = useState(false);
  const [downgradeText, setDowngradeText] = useState<string | null>(null);
  const [copiedFp, setCopiedFp] = useState(false);

  const pendingCount = pane.pendingApprovals.filter((a) => a.status === 'pending').length;

  let tone: 'ok' | 'warn' | 'err' | 'info' | 'muted' = 'muted';
  let label = 'Not connected';

  if (pendingCount > 0) {
    tone = 'warn';
    label = `Waiting for approval (${pendingCount})`;
  } else if (pane.status === 'connected') {
    tone = 'ok';
    label =
      pane.sharedRoomId && !pane.sharedAllowInput
        ? 'Quantum-safe connection · Read-only'
        : 'Quantum-safe connection · Verified';
  } else if (pane.status === 'connecting' || pane.status === 'reconnecting') {
    tone = 'warn';
    label = pane.status === 'connecting' ? 'Connecting…' : 'Reconnecting…';
  } else if (pane.status === 'error') {
    tone = 'err';
    label = 'Connection needs attention';
  }

  const handleRekey = async () => {
    setRekeying(true);
    try {
      await rekeyPane(pane.paneId);
    } finally {
      setRekeying(false);
    }
  };

  const handleVerifyDowngrade = async () => {
    try {
      const res = await api.testClassicalRejection();
      setDowngradeText(
        res.rejected
          ? `Confirmed: classical-only handshake rejected (${res.reason})`
          : 'Warning: classical fallback accepted'
      );
    } catch (err) {
      setDowngradeText(
        err instanceof Error ? err.message : 'Unable to run classical-rejection check'
      );
    }
  };

  const copyFp = async (fp: string) => {
    try {
      await navigator.clipboard.writeText(fp);
      setCopiedFp(true);
      window.setTimeout(() => setCopiedFp(false), 1800);
    } catch {
      // ignore
    }
  };

  return (
    <>
      <footer className="h-7 sm:h-8 bg-surface border-t border-border px-3 flex items-center justify-between gap-4 text-[11px] shrink-0">
        <div className="flex items-center gap-3 min-w-0">
          <span className="font-medium text-ink truncate max-w-[160px] sm:max-w-xs">
            {pane.deviceName}
          </span>
          <button
            type="button"
            onClick={() => setDetailsOpen(true)}
            className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded hover:bg-surface-muted transition-colors cursor-pointer"
            title="Inspect encryption, host fingerprint, and session metrics"
          >
            <StatusIndicator tone={tone} label={label} className="text-[11px]" />
          </button>
        </div>

        <div className="flex items-center gap-3 font-mono tabular-nums text-ink-muted shrink-0">
          {pane.handshakeMs > 0 && (
            <span className="hidden sm:inline">{pane.handshakeMs} ms</span>
          )}
          <span>
            {cols}×{rows}
          </span>
          <span className="hidden md:inline">UTF-8</span>
          <div className="hidden sm:flex items-center gap-1">
            <button
              type="button"
              onClick={() =>
                updatePrefs({ fontSize: Math.max(10, prefs.fontSize - 1) })
              }
              aria-label="Decrease terminal font size"
              className="px-1 hover:text-ink cursor-pointer"
            >
              A-
            </button>
            <span>{prefs.fontSize}px</span>
            <button
              type="button"
              onClick={() =>
                updatePrefs({ fontSize: Math.min(24, prefs.fontSize + 1) })
              }
              aria-label="Increase terminal font size"
              className="px-1 hover:text-ink cursor-pointer"
            >
              A+
            </button>
          </div>
        </div>
      </footer>

      {/* Connection Details Drawer (jargon lives cleanly one click deeper here) */}
      <Drawer
        open={detailsOpen}
        onClose={() => setDetailsOpen(false)}
        title="Connection Security Details"
        subtitle={pane.deviceName}
      >
        <div className="space-y-5 text-xs">
          <div className="p-3.5 rounded-lg bg-ok-soft border border-ok/30 flex items-start gap-2.5">
            <ShieldCheck className="w-4 h-4 text-ok shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold text-ink">Post-quantum authenticated tunnel</p>
              <p className="text-ink-secondary mt-0.5 leading-relaxed">
                Keys are exchanged with ephemeral post-quantum encapsulation, bound to the verified host identity, and protected from downgrade attacks.
              </p>
            </div>
          </div>

          <div className="divide-y divide-border border border-border rounded-lg">
            <div className="px-3.5 py-2.5 flex items-center justify-between gap-2">
              <span className="text-ink-muted">Cryptographic Suite</span>
              <span className="font-mono text-ink text-right">{pane.suite || `${pane.sigAlg} · ${pane.cipherAlg}`}</span>
            </div>
            <div className="px-3.5 py-2.5 flex items-center justify-between gap-2">
              <span className="text-ink-muted">Transport Path</span>
              <span className="font-mono text-ink">{pane.mode}</span>
            </div>
            <div className="px-3.5 py-2.5 flex items-center justify-between gap-2">
              <span className="text-ink-muted">Handshake Latency</span>
              <span className="font-mono tabular-nums text-ink">{pane.handshakeMs} ms</span>
            </div>
            <div className="px-3.5 py-2.5 flex items-center justify-between gap-2">
              <span className="text-ink-muted">Key Rotation Epoch</span>
              <span className="font-mono tabular-nums text-ink">Epoch {pane.rekeyEpoch}</span>
            </div>
            <div className="px-3.5 py-2.5 flex items-center justify-between gap-2">
              <span className="text-ink-muted">Traffic Padding</span>
              <span className="font-mono text-ink">
                {pane.obfuscation.enabled
                  ? `${pane.obfuscation.constantPacketBytes} B cells · ${pane.obfuscation.timingJitterMs} ms jitter`
                  : 'Off (low latency)'}
              </span>
            </div>
            {pane.sessionId && (
              <div className="px-3.5 py-2.5 flex items-center justify-between gap-2">
                <span className="text-ink-muted">Session ID</span>
                <span className="font-mono text-ink truncate max-w-[180px]">{pane.sessionId}</span>
              </div>
            )}
          </div>

          {pane.hostFingerprint && (
            <div className="space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="font-medium text-ink">Host Identity Verification</span>
                <button
                  type="button"
                  onClick={() => void copyFp(pane.hostFingerprint)}
                  className="inline-flex items-center gap-1 text-accent hover:underline cursor-pointer"
                >
                  {copiedFp ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  <span>{copiedFp ? 'Copied' : 'Copy SHA-384'}</span>
                </button>
              </div>
              <div className="p-3 rounded-lg bg-surface-muted border border-border space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] text-ink-muted">Visual Check</span>
                  <span className="text-base">{fingerprintEmojiCheck(pane.hostFingerprint)}</span>
                </div>
                <p className="font-mono text-[11px] text-ink break-all">
                  {pane.hostFingerprint}
                </p>
                <pre className="p-2.5 rounded bg-term-bg text-term-fg font-mono text-[11px] leading-tight w-fit mx-auto">
                  {fingerprintRandomart(pane.hostFingerprint)}
                </pre>
              </div>
            </div>
          )}

          <div className="flex flex-col gap-2 pt-2">
            {pane.sessionId && (
              <Button variant="primary" onClick={() => void handleRekey()} loading={rekeying}>
                <RefreshCw className="w-3.5 h-3.5" />
                <span>{rekeying ? 'Rotating keys…' : 'Rotate Session Keys Now'}</span>
              </Button>
            )}
            <Button
              variant="secondary"
              onClick={() => {
                void handleVerifyDowngrade();
                pushToast('info', 'Tested classical-only downgrade resistance.');
              }}
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              <span>Test Downgrade Protection</span>
            </Button>
            {downgradeText && (
              <p className="text-[11px] text-ink-secondary p-2.5 rounded-lg bg-surface-muted border border-border">
                {downgradeText}
              </p>
            )}
          </div>
        </div>
      </Drawer>
    </>
  );
}
