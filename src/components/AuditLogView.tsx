import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Filter,
  Search,
  ShieldCheck,
} from 'lucide-react';
import type { AuditLogRecord, AuditVerifyResult } from '../core/types.ts';
import { api } from '../lib/api.ts';
import { usePqssh } from '../lib/store.tsx';
import { Badge, Button, Drawer, EmptyState, Skeleton } from './ui/index.tsx';

const EVENT_LABELS: Record<string, string> = {
  connect: 'Connection Opened',
  auth_success: 'Access Approved',
  auth_failure: 'Access Denied',
  kex_negotiated: 'Quantum Key Exchange',
  kex_rekey: 'Session Keys Rotated',
  policy_exception: 'Security Warning / Block',
  nat_traversal: 'NAT / P2P Discovery',
  relay_established: 'Relay Tunnel Joined',
  relay_closed: 'Relay Tunnel Closed',
  session_end: 'Session Ended',
  dashboard_login: 'Dashboard Sign In',
  dashboard_login_failed: 'Failed Sign In',
  config_change: 'Settings Updated',
  session_kill: 'Session Disconnected',
  key_generated: 'Key Created',
  key_rotated: 'Key Rotated',
  key_revoked: 'Key Revoked',
  cert_issued: 'Temp Pass Issued',
  cert_revoked: 'Temp Pass Revoked',
  terminal_shared: 'Terminal Shared',
  terminal_input: 'Shared Command Sent',
  terminal_approval: '2-Person Approval',
  file_transfer: 'Encrypted File Copy',
  port_forward: 'Port Forward',
};

const EVENT_TYPES = ['all', ...Object.keys(EVENT_LABELS)];

type ChipPreset = 'all' | 'security' | 'keys' | 'terminal';

function formatDetailsJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export function AuditLogView() {
  const { liveAuditEvents, pushToast } = usePqssh();

  const [logs, setLogs] = useState<AuditLogRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [preset, setPreset] = useState<ChipPreset>('all');
  const [eventType, setEventType] = useState('all');
  const [userFilter, setUserFilter] = useState('');
  const [peerFilter, setPeerFilter] = useState('');
  const [search, setSearch] = useState('');
  const [fromDate, setFromDate] = useState('');
  const [filtersOpen, setFiltersOpen] = useState(false);

  const [verifyResult, setVerifyResult] = useState<AuditVerifyResult | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [selectedRow, setSelectedRow] = useState<AuditLogRecord | null>(null);
  const [copiedJson, setCopiedJson] = useState(false);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.getAudit({
        eventType,
        user: userFilter,
        peer: peerFilter,
        search,
        fromDate: fromDate ? new Date(fromDate).toISOString() : '',
      });
      setLogs(res.logs);
    } catch (err) {
      pushToast('err', err instanceof Error ? err.message : 'Failed to load activity log');
    } finally {
      setLoading(false);
    }
  }, [eventType, userFilter, peerFilter, search, fromDate, pushToast]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  useEffect(() => {
    if (liveAuditEvents.length === 0) return;
    if (eventType !== 'all' || userFilter || peerFilter || search || fromDate) return;
    setLogs((prev) => {
      const seen = new Set(prev.map((r) => r.seq));
      const fresh = liveAuditEvents.filter((r) => !seen.has(r.seq));
      if (fresh.length === 0) return prev;
      return [...fresh, ...prev].sort((a, b) => b.seq - a.seq).slice(0, 250);
    });
  }, [liveAuditEvents, eventType, userFilter, peerFilter, search, fromDate]);

  const applyPreset = (next: ChipPreset) => {
    setPreset(next);
    if (next === 'all') {
      setEventType('all');
    } else if (next === 'security') {
      setEventType('policy_exception');
    } else if (next === 'keys') {
      setEventType('key_generated');
    } else if (next === 'terminal') {
      setEventType('terminal_shared');
    }
  };

  const handleVerify = async () => {
    setVerifying(true);
    try {
      const res = await api.verifyAudit();
      setVerifyResult(res);
      if (res.valid) {
        pushToast('ok', `Activity hash chain verified (${res.totalRows} rows).`);
      }
    } catch (err) {
      pushToast('err', err instanceof Error ? err.message : 'Failed to verify audit log integrity');
    } finally {
      setVerifying(false);
    }
  };

  const handleExport = async (format: 'json' | 'csv') => {
    try {
      const blob = await api.exportAuditBlob(format, {
        eventType,
        user: userFilter,
        peer: peerFilter,
        search,
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `pqssh-audit.${format}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      pushToast('err', err instanceof Error ? err.message : 'Failed to export activity log');
    }
  };

  const copySelectedJson = async () => {
    if (!selectedRow) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(selectedRow, null, 2));
      setCopiedJson(true);
      window.setTimeout(() => setCopiedJson(false), 1800);
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-6">
      {/* Integrity & Export Banner */}
      <div className="bg-surface border border-border rounded-xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-sm font-semibold text-ink">
            <ShieldCheck className="w-4 h-4 text-accent" />
            <span>Tamper-Evident Activity Log</span>
          </div>
          <p className="text-xs text-ink-muted">
            Each entry links cryptographically to the previous entry with SHA-384 so silent edits or deletions are caught immediately.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="primary" onClick={() => void handleVerify()} loading={verifying}>
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>{verifying ? 'Checking…' : 'Verify Log Integrity'}</span>
          </Button>
          <Button variant="secondary" onClick={() => void handleExport('json')}>
            <Download className="w-3.5 h-3.5" />
            <span>JSON</span>
          </Button>
          <Button variant="secondary" onClick={() => void handleExport('csv')}>
            <Download className="w-3.5 h-3.5" />
            <span>CSV</span>
          </Button>
        </div>
      </div>

      {verifyResult && (
        <div
          className={`p-4 rounded-xl border text-xs flex items-center gap-2.5 ${
            verifyResult.valid
              ? 'bg-ok-soft border-ok/30 text-ink'
              : 'bg-err-soft border-err/30 text-ink'
          }`}
        >
          {verifyResult.valid ? (
            <>
              <CheckCircle2 className="w-4 h-4 text-ok shrink-0" />
              <span>
                Integrity verified across{' '}
                <strong className="font-mono tabular-nums">{verifyResult.totalRows}</strong>{' '}
                append-only rows. No edits or gaps found.
              </span>
            </>
          ) : (
            <>
              <AlertTriangle className="w-4 h-4 text-err shrink-0" />
              <span>
                Chain mismatch at entry #{verifyResult.brokenAtSeq}. Expected{' '}
                <code className="font-mono">{verifyResult.expectedHash?.slice(0, 18)}…</code>, got{' '}
                <code className="font-mono">{verifyResult.actualHash?.slice(0, 18)}…</code>.
              </span>
            </>
          )}
        </div>
      )}

      {/* Search, Saved Chips, Expandable Filters */}
      <div className="space-y-3">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                { id: 'all', label: 'All activity' },
                { id: 'security', label: 'Security warnings' },
                { id: 'keys', label: 'Key events' },
                { id: 'terminal', label: 'Shared terminals' },
              ] as const
            ).map((chip) => (
              <button
                key={chip.id}
                type="button"
                onClick={() => applyPreset(chip.id)}
                className={`h-8 px-3 rounded-lg text-xs font-medium border transition-colors cursor-pointer ${
                  preset === chip.id
                    ? 'bg-accent-soft text-accent border-accent/30'
                    : 'bg-surface text-ink-secondary border-border hover:bg-surface-muted'
                }`}
              >
                {chip.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2">
            <div className="relative flex-1 sm:w-64">
              <Search className="w-3.5 h-3.5 text-ink-muted absolute left-3 top-2.5" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search details, user, peer…"
                className="w-full h-9 pl-8 pr-3 text-xs bg-surface border border-border-strong rounded-lg text-ink placeholder:text-ink-muted"
              />
            </div>

            <Button
              size="sm"
              variant="secondary"
              onClick={() => setFiltersOpen((v) => !v)}
            >
              <Filter className="w-3.5 h-3.5" />
              <span>Filters</span>
              {filtersOpen ? (
                <ChevronUp className="w-3.5 h-3.5" />
              ) : (
                <ChevronDown className="w-3.5 h-3.5" />
              )}
            </Button>
          </div>
        </div>

        {filtersOpen && (
          <div className="p-4 rounded-xl bg-surface border border-border grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <select
              value={eventType}
              onChange={(e) => {
                setPreset('all');
                setEventType(e.target.value);
              }}
              className="h-9 px-3 bg-surface border border-border-strong rounded-lg text-ink"
            >
              {EVENT_TYPES.map((t) => (
                <option key={t} value={t}>
                  {t === 'all' ? 'All Event Types' : `${EVENT_LABELS[t] ?? t}`}
                </option>
              ))}
            </select>
            <input
              type="text"
              value={userFilter}
              onChange={(e) => setUserFilter(e.target.value)}
              placeholder="Filter username"
              className="h-9 px-3 bg-surface border border-border-strong rounded-lg text-ink"
            />
            <input
              type="text"
              value={peerFilter}
              onChange={(e) => setPeerFilter(e.target.value)}
              placeholder="Filter peer"
              className="h-9 px-3 bg-surface border border-border-strong rounded-lg text-ink"
            />
            <input
              type="date"
              value={fromDate}
              onChange={(e) => setFromDate(e.target.value)}
              aria-label="From date"
              className="h-9 px-3 bg-surface border border-border-strong rounded-lg text-ink"
            />
          </div>
        )}
      </div>

      {/* Audit Table */}
      {loading && logs.length === 0 ? (
        <div className="bg-surface border border-border rounded-xl p-5 space-y-3">
          <Skeleton className="h-9" />
          <Skeleton className="h-9" />
          <Skeleton className="h-9" />
        </div>
      ) : logs.length === 0 ? (
        <EmptyState
          icon={<ShieldCheck className="w-5 h-5" />}
          title="No activity records found"
          description="Try clearing the active filters to view all logged security events."
          action={
            <Button
              variant="secondary"
              onClick={() => {
                setPreset('all');
                setEventType('all');
                setUserFilter('');
                setPeerFilter('');
                setSearch('');
                setFromDate('');
              }}
            >
              Reset filters
            </Button>
          }
        />
      ) : (
        <div className="bg-surface border border-border rounded-xl overflow-hidden">
          <div className="max-h-[62vh] overflow-y-auto overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="sticky top-0 z-10 bg-surface-muted border-b border-border text-ink-muted font-medium">
                <tr>
                  <th className="py-2.5 px-4">Seq</th>
                  <th className="py-2.5 px-4">Time</th>
                  <th className="py-2.5 px-4">Activity</th>
                  <th className="py-2.5 px-4">Actor · Peer</th>
                  <th className="py-2.5 px-4">Details</th>
                  <th className="py-2.5 px-4 text-right">Digest</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {logs.map((r) => (
                  <tr
                    key={r.seq}
                    onClick={() => setSelectedRow(r)}
                    className="hover:bg-surface-muted/50 cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 px-4 font-mono tabular-nums text-ink-muted">
                      #{r.seq}
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-ink-secondary whitespace-nowrap">
                      {new Date(r.timestamp).toLocaleString()}
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <span
                        className={`font-medium ${
                          r.severity === 'critical'
                            ? 'text-err'
                            : r.severity === 'warning'
                              ? 'text-warn'
                              : 'text-ink'
                        }`}
                      >
                        {EVENT_LABELS[r.event_type] ?? r.event_type}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-ink-secondary whitespace-nowrap">
                      {r.username} · <span className="font-mono text-ink-muted">{r.peer}</span>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-ink-muted max-w-xs truncate">
                      {r.details_json}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-right text-ink-muted whitespace-nowrap">
                      {r.row_hash.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Hash Chain Inspector Drawer */}
      <Drawer
        open={Boolean(selectedRow)}
        onClose={() => setSelectedRow(null)}
        title={
          selectedRow
            ? `Activity #${selectedRow.seq} · ${EVENT_LABELS[selectedRow.event_type] ?? selectedRow.event_type}`
            : 'Activity Details'
        }
        subtitle={selectedRow ? new Date(selectedRow.timestamp).toLocaleString() : undefined}
        widthClass="w-full max-w-lg"
      >
        {selectedRow && (
          <div className="space-y-4 text-xs">
            <div className="flex items-center justify-between">
              <Badge
                tone={
                  selectedRow.severity === 'critical'
                    ? 'err'
                    : selectedRow.severity === 'warning'
                      ? 'warn'
                      : 'neutral'
                }
              >
                {selectedRow.severity}
              </Badge>
              <Button size="sm" variant="secondary" onClick={() => void copySelectedJson()}>
                {copiedJson ? <Check className="w-3.5 h-3.5 text-ok" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedJson ? 'Copied JSON' : 'Copy Record'}</span>
              </Button>
            </div>

            <div className="divide-y divide-border border border-border rounded-xl">
              <div className="px-3.5 py-2.5 flex justify-between gap-2">
                <span className="text-ink-muted">Event Code</span>
                <span className="font-mono text-ink">{selectedRow.event_type}</span>
              </div>
              <div className="px-3.5 py-2.5 flex justify-between gap-2">
                <span className="text-ink-muted">Actor / Peer</span>
                <span className="font-mono text-ink">
                  {selectedRow.username} @ {selectedRow.peer}
                </span>
              </div>
              <div className="px-3.5 py-2.5 space-y-1">
                <span className="text-ink-muted block">Previous Chain Hash (SHA-384)</span>
                <span className="font-mono text-[11px] text-ink-secondary break-all block">
                  {selectedRow.prev_hash}
                </span>
              </div>
              <div className="px-3.5 py-2.5 space-y-1">
                <span className="text-ink-muted block">Row Digest (SHA-384)</span>
                <span className="font-mono text-[11px] text-ink break-all block">
                  {selectedRow.row_hash}
                </span>
              </div>
            </div>

            <div className="space-y-1.5">
              <span className="font-medium text-ink">Event Payload</span>
              <pre className="p-3.5 rounded-xl bg-term-bg text-term-fg font-mono text-[11px] overflow-x-auto whitespace-pre-wrap">
                {formatDetailsJson(selectedRow.details_json)}
              </pre>
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
}
