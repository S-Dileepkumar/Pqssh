import React, { useState } from 'react';
import {
  Laptop,
  Pencil,
  Play,
  QrCode,
  Share2,
  ShieldCheck,
  Smartphone,
  Star,
  Trash2,
} from 'lucide-react';
import { fingerprintEmojiCheck, fingerprintShort } from '../../lib/fingerprint.ts';
import { usePqssh, type DeviceViewModel } from '../../lib/store.tsx';
import {
  Badge,
  Button,
  ConfirmDialog,
  Dialog,
  IconButton,
  Input,
  StatusIndicator,
} from '../ui/index.tsx';

export function DeviceGrid({
  devices,
  layout,
}: {
  devices: DeviceViewModel[];
  layout: 'grid' | 'list';
}) {
  const {
    openDeviceTab,
    toggleFavoriteDevice,
    renameDevice,
    forgetDevice,
    openQrPairingModal,
  } = usePqssh();

  const [renameTarget, setRenameTarget] = useState<DeviceViewModel | null>(null);
  const [newName, setNewName] = useState('');
  const [forgetTarget, setForgetTarget] = useState<DeviceViewModel | null>(null);
  const [forgetting, setForgetting] = useState(false);

  const handleShareDevice = async (dev: DeviceViewModel) => {
    await openDeviceTab({ device: dev, autoShare: true });
  };

  const handleRenameSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!renameTarget) return;
    renameDevice(renameTarget.id, newName);
    setRenameTarget(null);
  };

  const handleConfirmForget = async () => {
    if (!forgetTarget) return;
    setForgetting(true);
    try {
      await forgetDevice(forgetTarget.id);
      setForgetTarget(null);
    } finally {
      setForgetting(false);
    }
  };

  const renderPlatformIcon = (platform: DeviceViewModel['platform']) =>
    platform === 'android' || platform === 'ios' ? (
      <Smartphone className="w-4 h-4 text-ink-muted shrink-0" />
    ) : (
      <Laptop className="w-4 h-4 text-ink-muted shrink-0" />
    );

  return (
    <>
      {layout === 'grid' ? (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {devices.map((dev) => (
            <div
              key={dev.id}
              className="bg-surface border border-border rounded-xl p-5 flex flex-col justify-between gap-4 hover:border-border-strong transition-colors"
            >
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <div className="w-9 h-9 rounded-lg bg-surface-muted border border-border flex items-center justify-center shrink-0">
                      {renderPlatformIcon(dev.platform)}
                    </div>
                    <div className="min-w-0">
                      <h3 className="text-sm font-semibold text-ink truncate">
                        {dev.name}
                      </h3>
                      <p className="text-[11px] font-mono text-ink-muted truncate">
                        {dev.targetPeerId}
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-0.5 shrink-0">
                    <IconButton
                      label="Generate QR pairing code"
                      size="sm"
                      onClick={() => openQrPairingModal(dev.id)}
                    >
                      <QrCode className="w-3.5 h-3.5" />
                    </IconButton>
                    <IconButton
                      label={dev.favorite ? 'Remove favorite' : 'Mark as favorite'}
                      size="sm"
                      onClick={() => toggleFavoriteDevice(dev.id)}
                    >
                      <Star
                        className={`w-3.5 h-3.5 ${
                          dev.favorite ? 'text-warn fill-warn' : 'text-ink-muted'
                        }`}
                      />
                    </IconButton>
                    <IconButton
                      label="Rename device"
                      size="sm"
                      onClick={() => {
                        setRenameTarget(dev);
                        setNewName(dev.name);
                      }}
                    >
                      <Pencil className="w-3.5 h-3.5" />
                    </IconButton>
                    {dev.id !== 'local-daemon' && (
                      <IconButton
                        label="Forget device"
                        size="sm"
                        onClick={() => setForgetTarget(dev)}
                      >
                        <Trash2 className="w-3.5 h-3.5 hover:text-err" />
                      </IconButton>
                    )}
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <StatusIndicator
                    tone={dev.online ? 'ok' : 'muted'}
                    label={dev.online ? 'Online' : 'Offline / Saved'}
                  />
                  <div className="flex items-center gap-1.5">
                    <Badge>{dev.preferredMode}</Badge>
                    {dev.trusted && (
                      <Badge tone="ok">
                        <ShieldCheck className="w-3 h-3" />
                        <span>Pinned</span>
                      </Badge>
                    )}
                  </div>
                </div>

                {dev.pinnedFingerprint && (
                  <div className="p-2.5 rounded-lg bg-surface-muted border border-border flex items-center justify-between gap-2 text-[11px]">
                    <span className="font-mono text-ink-secondary truncate">
                      {fingerprintShort(dev.pinnedFingerprint, 16)}
                    </span>
                    <span title="Human fingerprint check">
                      {fingerprintEmojiCheck(dev.pinnedFingerprint)}
                    </span>
                  </div>
                )}
              </div>

              <div className="flex items-center gap-2 pt-3 border-t border-border">
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => void openDeviceTab({ device: dev })}
                  className="flex-1"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>Connect</span>
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void handleShareDevice(dev)}
                >
                  <Share2 className="w-3.5 h-3.5" />
                  <span>Share</span>
                </Button>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div className="bg-surface border border-border rounded-xl overflow-hidden divide-y divide-border">
          {devices.map((dev) => (
            <div
              key={dev.id}
              className="px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-surface-muted/40 transition-colors"
            >
              <div className="flex items-center gap-3 min-w-0">
                {renderPlatformIcon(dev.platform)}
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-medium text-ink truncate">
                      {dev.name}
                    </span>
                    {dev.trusted && (
                      <Badge tone="ok">Pinned</Badge>
                    )}
                  </div>
                  <p className="text-xs font-mono text-ink-muted truncate">
                    {dev.targetPeerId} · {dev.preferredMode}
                    {dev.lastConnectedAt
                      ? ` · seen ${new Date(dev.lastConnectedAt).toLocaleString()}`
                      : ''}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <StatusIndicator
                  tone={dev.online ? 'ok' : 'muted'}
                  label={dev.online ? 'Online' : 'Saved'}
                  className="mr-2"
                />
                <Button
                  size="sm"
                  variant="primary"
                  onClick={() => void openDeviceTab({ device: dev })}
                >
                  Connect
                </Button>
                <IconButton
                  label="Generate QR pairing code"
                  size="sm"
                  onClick={() => openQrPairingModal(dev.id)}
                >
                  <QrCode className="w-3.5 h-3.5" />
                </IconButton>
                <IconButton
                  label="Rename device"
                  size="sm"
                  onClick={() => {
                    setRenameTarget(dev);
                    setNewName(dev.name);
                  }}
                >
                  <Pencil className="w-3.5 h-3.5" />
                </IconButton>
                {dev.id !== 'local-daemon' && (
                  <IconButton
                    label="Forget device"
                    size="sm"
                    onClick={() => setForgetTarget(dev)}
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </IconButton>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Rename Device Dialog */}
      <Dialog
        open={Boolean(renameTarget)}
        onClose={() => setRenameTarget(null)}
        title="Rename Device"
        maxWidth="max-w-sm"
      >
        <form onSubmit={handleRenameSubmit} className="space-y-4">
          <Input
            label="Display name"
            required
            autoFocus
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder="e.g. Lab Linux Box"
          />
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setRenameTarget(null)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary">
              Save name
            </Button>
          </div>
        </form>
      </Dialog>

      {/* Forget Device Confirm */}
      <ConfirmDialog
        open={Boolean(forgetTarget)}
        onClose={() => setForgetTarget(null)}
        onConfirm={handleConfirmForget}
        title="Forget this device?"
        message={`This removes "${forgetTarget?.name}" from your saved device list and unpins its known_hosts fingerprint if present. You can re-pair it anytime.`}
        confirmLabel="Forget Device"
        loading={forgetting}
      />
    </>
  );
}
