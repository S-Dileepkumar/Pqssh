import React, { useMemo, useState } from 'react';
import {
  Globe,
  Laptop,
  Search,
  Smartphone,
  StopCircle,
  Terminal,
} from 'lucide-react';
import type { SessionRecord } from '../core/types.ts';
import { fingerprintEmojiCheck } from '../lib/fingerprint.ts';
import { usePqssh } from '../lib/store.tsx';
import {
  Badge,
  Button,
  ConfirmDialog,
  Drawer,
  EmptyState,
  Skeleton,
  StatusIndicator,
  Tabs,
} from './ui/index.tsx';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDuration(ms: number): string {
  const secs = Math.floor(ms / 1000);
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  if (mins === 0) return `${secs}s`;
  return `${mins}m ${String(rem).padStart(2, '0')}s`;
}

export function SessionsView() {
  const {
    sessions,
    sessionsLoading,
    wsConnected,
    terminateSession,
    openDeviceTab,
    openConnectDialog,
    devices,
    pushToast,
  } = usePqssh();

  const [filterState, setFilterState] = useState<'all' | 'active' | 'closed' | 'terminated'>('all');
  const [search, setSearch] = useState('');
  const [selectedSession, setSelectedSession] = useState<SessionRecord | null>(null);
  const [confirmKillId, setConfirmKillId] = useState<string | null>(null);
  const [killing, setKilling] = useState(false);

  const filtered = useMemo(() => {
    return sessions.filter((s) => {
      if (filterState !== 'all' && s.state !== filterState) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          s.id.toLowerCase().includes(q) ||
          s.username.toLowerCase().includes(q) ||
          s.peer_addr.toLowerCase().includes(q) ||
          s.kem_alg.toLowerCase().includes(q) ||
          s.sig_alg.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [sessions, filterState, search]);

  const activeCount = sessions.filter((s) => s.state === 'active').length;
  const totalBytesIn = sessions.reduce((acc, s) => acc + s.bytes_in, 0);
  const totalBytesOut = sessions.reduce((acc, s) => acc + s.bytes_out, 0);

  const handleConfirmKill = async () => {
    if (!confirmKillId) return;
    setKilling(true);
    try {
      await terminateSession(confirmKillId);
      if (selectedSession?.id === confirmKillId) {
        setSelectedSession(null);
      }
      setConfirmKillId(null);
      pushToast('info', 'Session disconnected.');
    } catch (err) {
      pushToast('err', err instanceof Error ? err.message : 'Failed to disconnect session');
      setConfirmKillId(null);
    } finally {
      setKilling(false);
    }
  };

  const handleOpenTerminalForSession = (s: SessionRecord) => {
    const dev =
      devices.find(
        (d) =>
          d.pinnedFingerprint === s.host_fingerprint ||
          d.expectedFingerprint === s.host_fingerprint ||
          d.id === s.peer_addr
      ) ?? devices[0];
    if (dev) {
      void openDeviceTab({ device: dev });
    } else {
      openConnectDialog();
    }
  };

  const renderEndpointIcon = (type: string) =>
    type === 'website' ? (
      <Globe className="w-3.5 h-3.5 text-ink-muted shrink-0" />
    ) : type === 'mobile' ? (
      <Smartphone className="w-3.5 h-3.5 text-ink-muted shrink-0" />
    ) : (
      <Laptop className="w-3.5 h-3.5 text-ink-muted shrink-0" />
    );

  const renderStatus = (state: SessionRecord['state']) =>
    state === 'active' ? (
      <StatusIndicator tone="ok" label="Active" />
    ) : state === 'terminated' ? (
      <StatusIndicator tone="err" label="Terminated" />
    ) : (
      <StatusIndicator tone="muted" label="Closed" />
    );

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-ink">Connections &amp; Sessions</h2>
          <p className="text-xs text-ink-muted mt-0.5">
            Live and historical encrypted tunnels across browsers, desktops, and phones.
          </p>
        </div>
        <Button variant="primary" onClick={() => openConnectDialog()}>
          <Terminal className="w-3.5 h-3.5" />
          <span>New terminal</span>
        </Button>
      </div>

      {/* 4 KPI Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 bg-surface border border-border rounded-xl divide-y lg:divide-y-0 divide-x divide-border overflow-hidden">
        <div className="p-4 sm:p-5">
          <p className="text-xs text-ink-muted mb-1">Active Tunnels</p>
          <p className="text-2xl font-semibold text-ink tabular-nums font-display">
            {activeCount}
          </p>
        </div>
        <div className="p-4 sm:p-5">
          <p className="text-xs text-ink-muted mb-1">Total Sessions</p>
          <p className="text-2xl font-semibold text-ink tabular-nums font-display">
            {sessions.length}
          </p>
        </div>
        <div className="p-4 sm:p-5">
          <p className="text-xs text-ink-muted mb-1">Data Received</p>
          <p className="text-2xl font-semibold text-ink tabular-nums font-mono">
            {formatBytes(totalBytesIn)}
          </p>
        </div>
        <div className="p-4 sm:p-5">
          <p className="text-xs text-ink-muted mb-1">Data Sent</p>
          <p className="text-2xl font-semibold text-ink tabular-nums font-mono">
            {formatBytes(totalBytesOut)}
          </p>
        </div>
      </div>

      {/* Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <Tabs
          value={filterState}
          onChange={setFilterState}
          items={[
            { id: 'all', label: 'All', count: sessions.length },
            { id: 'active', label: 'Active', count: activeCount },
            {
              id: 'closed',
              label: 'Closed',
              count: sessions.filter((s) => s.state === 'closed').length,
            },
            {
              id: 'terminated',
              label: 'Terminated',
              count: sessions.filter((s) => s.state === 'terminated').length,
            },
          ]}
        />

        <div className="flex items-center gap-3">
          <StatusIndicator
            tone={wsConnected ? 'ok' : 'warn'}
            label={wsConnected ? 'Live updates' : 'Reconnecting'}
          />
          <div className="relative flex-1 sm:w-64">
            <Search className="w-3.5 h-3.5 text-ink-muted absolute left-3 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search user, peer, suite…"
              className="w-full h-9 pl-8 pr-3 text-xs bg-surface border border-border-strong rounded-lg text-ink placeholder:text-ink-muted"
            />
          </div>
        </div>
      </div>

      {/* Content */}
      {sessionsLoading && sessions.length === 0 ? (
        <div className="bg-surface border border-border rounded-xl p-5 space-y-3">
          <Skeleton className="h-10" />
          <Skeleton className="h-10" />
          <Skeleton className="h-10" />
        </div>
      ) : filtered.length === 0 ? (
        <EmptyState
          icon={<Terminal className="w-5 h-5" />}
          title="No sessions match"
          description="Open a terminal tab to create your first quantum-safe session."
          action={
            <Button variant="primary" onClick={() => openConnectDialog()}>
              Open Terminal
            </Button>
          }
        />
      ) : (
        <>
          {/* Desktop Table */}
          <div className="hidden md:block bg-surface border border-border rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-border bg-surface-muted text-ink-muted font-medium">
                    <th className="py-3 px-4">User &amp; Peer</th>
                    <th className="py-3 px-4">Route</th>
                    <th className="py-3 px-4">Encryption</th>
                    <th className="py-3 px-4 text-right">Duration</th>
                    <th className="py-3 px-4 text-right">Traffic</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {filtered.map((s) => (
                    <tr
                      key={s.id}
                      onClick={() => setSelectedSession(s)}
                      className="hover:bg-surface-muted/50 transition-colors cursor-pointer"
                    >
                      <td className="py-3 px-4">
                        <div className="font-medium text-ink">
                          {s.username}@{s.peer_addr}
                        </div>
                        <div className="font-mono text-[11px] text-ink-muted mt-0.5">
                          {s.id.slice(0, 14)} · {fingerprintEmojiCheck(s.host_fingerprint)}
                        </div>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap text-ink-secondary">
                        <div className="inline-flex items-center gap-1.5">
                          {renderEndpointIcon(s.endpoint_type)}
                          <span>
                            {s.endpoint_type} · {s.transport_mode}
                          </span>
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <div className="font-mono text-ink">
                          {s.kem_alg} · {s.sig_alg}
                        </div>
                        <div className="font-mono text-[11px] text-ink-muted mt-0.5">
                          {s.cipher_alg} · {s.handshake_ms.toFixed(1)} ms
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono text-right tabular-nums text-ink-secondary whitespace-nowrap">
                        {formatDuration(s.duration_ms)}
                      </td>
                      <td className="py-3 px-4 font-mono text-right tabular-nums text-ink-secondary whitespace-nowrap">
                        {formatBytes(s.bytes_in)} / {formatBytes(s.bytes_out)}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">{renderStatus(s.state)}</td>
                      <td
                        className="py-3 px-4 text-right whitespace-nowrap"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => handleOpenTerminalForSession(s)}
                          >
                            Open
                          </Button>
                          {s.state === 'active' && (
                            <Button
                              size="sm"
                              variant="danger"
                              onClick={() => setConfirmKillId(s.id)}
                            >
                              Disconnect
                            </Button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Mobile Card Stack */}
          <div className="md:hidden space-y-3">
            {filtered.map((s) => (
              <div
                key={s.id}
                onClick={() => setSelectedSession(s)}
                className="bg-surface border border-border rounded-xl p-4 space-y-3 text-xs cursor-pointer"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="font-semibold text-ink truncate">
                      {s.username}@{s.peer_addr}
                    </p>
                    <p className="font-mono text-[11px] text-ink-muted mt-0.5">
                      {s.transport_mode} · {formatDuration(s.duration_ms)}
                    </p>
                  </div>
                  {renderStatus(s.state)}
                </div>

                <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-ink-muted">
                  <span className="truncate">{s.kem_alg}</span>
                  <span>
                    {formatBytes(s.bytes_in)} / {formatBytes(s.bytes_out)}
                  </span>
                </div>

                <div
                  className="flex items-center gap-2 pt-2 border-t border-border"
                  onClick={(e) => e.stopPropagation()}
                >
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => handleOpenTerminalForSession(s)}
                    className="flex-1"
                  >
                    Open in terminal
                  </Button>
                  {s.state === 'active' && (
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => setConfirmKillId(s.id)}
                    >
                      Disconnect
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </>
      )}

      {/* Session Details Drawer */}
      <Drawer
        open={Boolean(selectedSession)}
        onClose={() => setSelectedSession(null)}
        title="Session Details"
        subtitle={
          selectedSession
            ? `${selectedSession.username}@${selectedSession.peer_addr}`
            : undefined
        }
      >
        {selectedSession && (
          <div className="space-y-5 text-xs">
            <div className="flex items-center justify-between">
              {renderStatus(selectedSession.state)}
              <Badge>{selectedSession.transport_mode}</Badge>
            </div>

            <div className="divide-y divide-border border border-border rounded-xl">
              <div className="px-3.5 py-2.5 flex justify-between gap-3">
                <span className="text-ink-muted">Session ID</span>
                <span className="font-mono text-ink break-all text-right">
                  {selectedSession.id}
                </span>
              </div>
              <div className="px-3.5 py-2.5 flex justify-between gap-3">
                <span className="text-ink-muted">Key Exchange</span>
                <span className="font-mono text-ink">{selectedSession.kem_alg}</span>
              </div>
              <div className="px-3.5 py-2.5 flex justify-between gap-3">
                <span className="text-ink-muted">Host Signature</span>
                <span className="font-mono text-ink">{selectedSession.sig_alg}</span>
              </div>
              <div className="px-3.5 py-2.5 flex justify-between gap-3">
                <span className="text-ink-muted">Cipher</span>
                <span className="font-mono text-ink">{selectedSession.cipher_alg}</span>
              </div>
              <div className="px-3.5 py-2.5 flex justify-between gap-3">
                <span className="text-ink-muted">Handshake Time</span>
                <span className="font-mono tabular-nums text-ink">
                  {selectedSession.handshake_ms.toFixed(1)} ms
                </span>
              </div>
              <div className="px-3.5 py-2.5 flex justify-between gap-3">
                <span className="text-ink-muted">Host Visual Check</span>
                <span>{fingerprintEmojiCheck(selectedSession.host_fingerprint)}</span>
              </div>
              <div className="px-3.5 py-2.5 space-y-1">
                <span className="text-ink-muted block">Host Fingerprint</span>
                <span className="font-mono text-[11px] text-ink break-all block">
                  {selectedSession.host_fingerprint}
                </span>
              </div>
            </div>

            <div className="flex flex-col gap-2">
              <Button
                variant="primary"
                onClick={() => handleOpenTerminalForSession(selectedSession)}
              >
                <Terminal className="w-3.5 h-3.5" />
                <span>Open Terminal Tab</span>
              </Button>
              {selectedSession.state === 'active' && (
                <Button
                  variant="danger"
                  onClick={() => setConfirmKillId(selectedSession.id)}
                >
                  <StopCircle className="w-3.5 h-3.5" />
                  <span>Disconnect Session</span>
                </Button>
              )}
            </div>
          </div>
        )}
      </Drawer>

      <ConfirmDialog
        open={Boolean(confirmKillId)}
        onClose={() => setConfirmKillId(null)}
        onConfirm={handleConfirmKill}
        title="Disconnect active session?"
        message={`This will immediately close encrypted session ${confirmKillId?.slice(0, 14)} and record the termination in your tamper-evident activity log.`}
        confirmLabel="Disconnect Session"
        loading={killing}
      />
    </div>
  );
}
