import React, { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import {
  Check,
  Copy,
  Hand,
  Lock,
  QrCode,
  Share2,
  StopCircle,
  UserMinus,
  Users,
} from 'lucide-react';
import { api } from '../../lib/api.ts';
import { usePqssh, type TerminalPaneModel } from '../../lib/store.tsx';
import { Button, Popover, Select } from '../ui/index.tsx';

export function SharePopover({
  open,
  onClose,
  anchorRef,
  pane,
}: {
  open: boolean;
  onClose: () => void;
  anchorRef: React.RefObject<HTMLElement | null>;
  pane: TerminalPaneModel;
}) {
  const { startSharingPane, stopSharingPane, updatePane, natStatus, pushToast } = usePqssh();

  const [readOnlyLock, setReadOnlyLock] = useState(
    pane.sharedAllowInput === undefined ? false : !pane.sharedAllowInput
  );
  const [expiry, setExpiry] = useState<'15m' | '1h' | '8h' | 'session'>('1h');
  const [copiedKey, setCopiedKey] = useState<'link' | 'cli' | null>(null);
  const [busy, setBusy] = useState(false);
  const [showQr, setShowQr] = useState(false);
  const [qrDataUrl, setQrDataUrl] = useState('');

  const isSharing = Boolean(pane.sharedRoomId);
  const roomId = pane.sharedRoomId || 'daemon-console';
  const relayAuthRequired = Boolean(natStatus?.relayAuthRequired);
  const relayTokenFlag = relayAuthRequired ? ' --relay-token "$PQSSH_RELAY_TOKEN"' : '';
  const httpOrigin =
    typeof window !== 'undefined' ? window.location.origin : 'https://localhost:3000';
  const wsOrigin =
    typeof window !== 'undefined'
      ? `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}`
      : 'ws://localhost:3000';

  const peerId = pane.targetPeerId || pane.deviceId || 'local-daemon';
  const joinLink = `${httpOrigin}/#terminal?join=${encodeURIComponent(roomId)}${
    readOnlyLock ? '&readonly=1' : ''
  }`;
  const cliCommand = `pqssh observe operator@${peerId} --mode relay --relay-url ${wsOrigin}/pqssh-relay --peer-id ${peerId} --terminal ${roomId}${relayTokenFlag}${
    readOnlyLock ? ' --read-only' : ''
  }`;

  useEffect(() => {
    if (!open || !showQr) return;
    QRCode.toDataURL(joinLink, {
      margin: 1,
      width: 140,
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then((url) => setQrDataUrl(url))
      .catch(() => setQrDataUrl(''));
  }, [open, showQr, joinLink]);

  const copyText = async (which: 'link' | 'cli', text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(which);
      window.setTimeout(() => setCopiedKey(null), 2000);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleToggleShare = async () => {
    setBusy(true);
    try {
      if (isSharing) {
        stopSharingPane(pane.paneId);
      } else {
        await startSharingPane(pane.paneId, undefined, readOnlyLock);
      }
    } finally {
      setBusy(false);
    }
  };

  const handleRequestControl = async () => {
    if (!pane.sharedRoomId) return;
    const msg =
      pane.sharedRole === 'driver' || pane.sharedRole === 'owner'
        ? 'Handing over keyboard control to observers'
        : 'Requesting keyboard control from host';
    try {
      if (pane.sharedAttachedPipeId) {
        await api.sendPipeChat(
          pane.sharedAttachedPipeId,
          pane.sharedRoomId,
          msg,
          'control_request'
        );
      } else {
        await api.sendTerminalChat(pane.sharedRoomId, msg, 'control_request');
      }
      pushToast('ok', msg);
    } catch (err) {
      pushToast('err', err instanceof Error ? err.message : 'Control request failed');
    }
  };

  // TODO: requires POST /api/terminals/:id/observers/:sessionId/kick to disconnect an individual observer server-side
  const handleKickObserver = (sessionId: string, username: string) => {
    updatePane(pane.paneId, (p) => ({
      ...p,
      observers: p.observers.filter((o) => o.sessionId !== sessionId),
    }));
    pushToast(
      'warn',
      `Removed ${username} from local list (server kick requires backend endpoint — see TODO).`
    );
  };

  return (
    <Popover
      open={open}
      onClose={onClose}
      anchorRef={anchorRef}
      align="right"
      widthClass="w-88 sm:w-96"
    >
      <div className="space-y-4 text-xs">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-ink">Share Live Terminal</h3>
            <p className="text-[11px] text-ink-muted mt-0.5">
              Stream this terminal over an encrypted quantum-safe tunnel.
            </p>
          </div>
          {isSharing ? (
            <Button
              size="sm"
              variant="danger"
              onClick={handleToggleShare}
              loading={busy}
            >
              <StopCircle className="w-3.5 h-3.5" />
              <span>Stop</span>
            </Button>
          ) : (
            <Button
              size="sm"
              variant="primary"
              onClick={handleToggleShare}
              loading={busy}
            >
              <Share2 className="w-3.5 h-3.5" />
              <span>Start sharing</span>
            </Button>
          )}
        </div>

        {/* Access controls */}
        <div className="grid grid-cols-2 gap-2.5 pt-2 border-t border-border">
          <div className="space-y-1">
            <span className="block text-[11px] font-medium text-ink-secondary">
              Observer mode
            </span>
            <button
              type="button"
              onClick={() => setReadOnlyLock((v) => !v)}
              className={`w-full h-9 px-2.5 rounded-lg border flex items-center justify-between text-xs cursor-pointer ${
                readOnlyLock
                  ? 'border-warn/40 bg-warn-soft text-warn'
                  : 'border-border-strong bg-surface text-ink'
              }`}
            >
              <span className="inline-flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5" />
                <span>{readOnlyLock ? 'Read-only' : 'Can type'}</span>
              </span>
            </button>
          </div>

          {/* TODO: requires POST /api/terminals/:id/invites to enforce invite link TTL on server */}
          <Select
            label="Link expiry"
            value={expiry}
            onChange={(e) => setExpiry(e.target.value as typeof expiry)}
          >
            <option value="15m">15 minutes</option>
            <option value="1h">1 hour</option>
            <option value="8h">8 hours</option>
            <option value="session">Until closed</option>
          </Select>
        </div>

        {/* Copy Link, CLI Command & QR Invite */}
        <div className="space-y-2.5 pt-2 border-t border-border">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-medium text-ink-secondary">Invite options</span>
            <div className="flex items-center gap-2">
              <span className="text-[10px] font-mono text-ink-muted">room: {roomId}</span>
              <button
                type="button"
                onClick={() => setShowQr((v) => !v)}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline cursor-pointer"
              >
                <QrCode className="w-3 h-3" />
                <span>{showQr ? 'Hide QR' : 'QR'}</span>
              </button>
            </div>
          </div>

          {showQr && qrDataUrl && (
            <div className="flex flex-col items-center gap-1.5 p-3 rounded-lg bg-surface-muted border border-border">
              <div className="p-1.5 bg-white rounded-md">
                <img src={qrDataUrl} alt="Terminal invite QR code" className="w-32 h-32 block" />
              </div>
              <span className="text-[10px] text-ink-muted">
                Scan on phone or tablet to open this room
              </span>
            </div>
          )}

          <div className="grid grid-cols-2 gap-2">
            <Button
              size="sm"
              variant="secondary"
              onClick={() => void copyText('link', joinLink)}
              className="w-full"
            >
              {copiedKey === 'link' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-ok" />
                  <span>Link copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy join link</span>
                </>
              )}
            </Button>

            <Button
              size="sm"
              variant="secondary"
              onClick={() => void copyText('cli', cliCommand)}
              className="w-full"
            >
              {copiedKey === 'cli' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-ok" />
                  <span>CLI copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy CLI cmd</span>
                </>
              )}
            </Button>
          </div>

          {relayAuthRequired && (
            <p className="text-[11px] text-warn">
              CLI observers need <code className="font-mono">PQSSH_RELAY_TOKEN</code> from{' '}
              <code className="font-mono">~/.config/pqssh/relay.token</code>.
            </p>
          )}
        </div>

        {/* Live Observer List & Control Handover */}
        {isSharing && (
          <div className="space-y-2 pt-2 border-t border-border">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-medium text-ink">
                <Users className="w-3.5 h-3.5 text-ink-muted" />
                <span>Observers ({pane.observers.length})</span>
              </span>
              <Button size="sm" variant="ghost" onClick={() => void handleRequestControl()}>
                <Hand className="w-3.5 h-3.5" />
                <span>
                  {pane.sharedRole === 'driver' || pane.sharedRole === 'owner'
                    ? 'Hand over keyboard'
                    : 'Request control'}
                </span>
              </Button>
            </div>

            {pane.observers.length === 0 ? (
              <p className="text-[11px] text-ink-muted py-2">
                No other observers attached yet. Share the link or CLI command above.
              </p>
            ) : (
              <div className="max-h-36 overflow-y-auto divide-y divide-border border border-border rounded-lg">
                {pane.observers.map((obs) => (
                  <div
                    key={obs.sessionId}
                    className="px-2.5 py-2 flex items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <p className="font-medium text-ink truncate">
                        {obs.username}{' '}
                        <span className="text-[10px] font-mono text-ink-muted">({obs.role})</span>
                      </p>
                      <p className="text-[10px] font-mono text-ink-muted truncate">
                        {obs.peerAddr}
                      </p>
                    </div>
                    <button
                      type="button"
                      title="Remove observer"
                      onClick={() => handleKickObserver(obs.sessionId, obs.username)}
                      className="text-ink-muted hover:text-err p-1 rounded cursor-pointer"
                    >
                      <UserMinus className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </Popover>
  );
}
