import React, { useState } from 'react';
import {
  CheckCircle2,
  CircleDot,
  Download,
  FileEdit,
  MessageSquare,
  Send,
  ShieldAlert,
  Square,
  Video,
  X,
} from 'lucide-react';
import { api } from '../../lib/api.ts';
import { usePqssh, type TerminalPaneModel } from '../../lib/store.tsx';
import { Button, IconButton } from '../ui/index.tsx';

export function SideDrawer({ pane }: { pane: TerminalPaneModel }) {
  const { prefs, updatePrefs, updatePane, pushToast } = usePqssh();
  const [chatDraft, setChatDraft] = useState('');
  const [downloadingCast, setDownloadingCast] = useState(false);

  if (!prefs.sideDrawerOpen) return null;

  const roomId = pane.sharedRoomId || 'daemon-console';
  const pendingApprovals = pane.pendingApprovals.filter((a) => a.status === 'pending');

  const handleSendChat = async (e: React.FormEvent) => {
    e.preventDefault();
    const text = chatDraft.trim();
    if (!text) return;
    try {
      const res = pane.sharedAttachedPipeId
        ? await api.sendPipeChat(pane.sharedAttachedPipeId, roomId, text, 'chat')
        : await api.sendTerminalChat(roomId, text, 'chat');
      updatePane(pane.paneId, (p) => ({
        ...p,
        chatHistory: p.chatHistory.some((m) => m.id === res.event.id)
          ? p.chatHistory
          : [...p.chatHistory, res.event].slice(-100),
      }));
      setChatDraft('');
    } catch (err) {
      pushToast('err', err instanceof Error ? err.message : 'Could not send message');
    }
  };

  const handleDecideApproval = async (
    approvalId: string,
    decision: 'approved' | 'rejected'
  ) => {
    try {
      if (pane.sharedAttachedPipeId) {
        await api.decidePipeApproval(pane.sharedAttachedPipeId, roomId, approvalId, decision);
      } else {
        await api.decideTerminalApproval(roomId, approvalId, decision);
      }
      updatePane(pane.paneId, (p) => ({
        ...p,
        pendingApprovals: p.pendingApprovals.map((a) =>
          a.id === approvalId ? { ...a, status: decision } : a
        ),
      }));
      pushToast(
        decision === 'approved' ? 'ok' : 'info',
        decision === 'approved' ? 'Command approved and sent.' : 'Command blocked.'
      );
    } catch (err) {
      pushToast('err', err instanceof Error ? err.message : 'Approval update failed');
    }
  };

  const handleExportRecording = async () => {
    setDownloadingCast(true);
    try {
      const rec = await api.getSignedTerminalRecording(roomId);
      const blob = new Blob([rec.asciicastJsonl], { type: 'application/x-asciicast' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = rec.filename;
      a.click();
      URL.revokeObjectURL(url);
      pushToast(
        'ok',
        `Saved ${rec.filename} (${rec.frameCount} frames, ML-DSA-65 signed).`
      );
    } catch (err) {
      pushToast('err', err instanceof Error ? err.message : 'Recording export failed');
    } finally {
      setDownloadingCast(false);
    }
  };

  const drawerTabs: {
    id: typeof prefs.sideDrawerTab;
    label: string;
    icon: React.ReactNode;
    badge?: number;
  }[] = [
    { id: 'approvals', label: 'Approvals', icon: <ShieldAlert className="w-3.5 h-3.5" />, badge: pendingApprovals.length },
    { id: 'chat', label: 'Chat', icon: <MessageSquare className="w-3.5 h-3.5" /> },
    { id: 'notes', label: 'Notes', icon: <FileEdit className="w-3.5 h-3.5" /> },
    { id: 'recording', label: 'Record', icon: <Video className="w-3.5 h-3.5" /> },
  ];

  return (
    <aside
      aria-label="Session collaboration panel"
      className="fixed inset-y-0 right-0 z-40 w-full max-w-sm md:static md:w-84 lg:w-92 bg-surface border-l border-border flex flex-col shrink-0"
    >
      <div className="h-10 px-3 border-b border-border flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-1 overflow-x-auto">
          {drawerTabs.map((t) => {
            const active = prefs.sideDrawerTab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => updatePrefs({ sideDrawerTab: t.id })}
                className={`h-7 px-2 rounded-md inline-flex items-center gap-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-accent-soft text-accent'
                    : 'text-ink-muted hover:text-ink hover:bg-surface-muted'
                }`}
              >
                {t.icon}
                <span>{t.label}</span>
                {t.badge !== undefined && t.badge > 0 && (
                  <span className="px-1.5 py-0.2 rounded-full bg-warn text-black text-[10px] font-mono font-semibold tabular-nums">
                    {t.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>

        <IconButton
          label="Close collaboration drawer"
          size="sm"
          onClick={() => updatePrefs({ sideDrawerOpen: false })}
        >
          <X className="w-4 h-4" />
        </IconButton>
      </div>

      {/* Approvals Tab */}
      {prefs.sideDrawerTab === 'approvals' && (
        <div className="flex-1 overflow-y-auto p-4 space-y-3 text-xs">
          <div>
            <h3 className="font-semibold text-ink">Two-Person Safety Approvals</h3>
            <p className="text-[11px] text-ink-muted mt-0.5">
              High-risk commands like <code className="font-mono">sudo</code> or{' '}
              <code className="font-mono">rm -rf</code> pause here until a second operator approves.
            </p>
          </div>

          {pane.pendingApprovals.length === 0 ? (
            <div className="p-6 border border-border rounded-lg bg-surface-muted/40 text-center space-y-1.5">
              <CheckCircle2 className="w-5 h-5 text-ok mx-auto" />
              <p className="font-medium text-ink">No commands waiting</p>
              <p className="text-[11px] text-ink-muted">
                Held commands from any observer appear here in real time.
              </p>
            </div>
          ) : (
            <div className="space-y-2.5">
              {pane.pendingApprovals.map((apr) => (
                <div
                  key={apr.id}
                  className="p-3 rounded-lg border border-border bg-surface-muted/40 space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] text-ink-muted">
                      Requested by <strong className="text-ink">{apr.requestedBy}</strong>
                    </span>
                    <span
                      className={`text-[10px] font-mono uppercase font-semibold ${
                        apr.status === 'pending'
                          ? 'text-warn'
                          : apr.status === 'approved'
                            ? 'text-ok'
                            : 'text-err'
                      }`}
                    >
                      {apr.status}
                    </span>
                  </div>

                  <pre className="p-2 rounded bg-term-bg text-term-fg font-mono text-[11px] overflow-x-auto">
                    {apr.command}
                  </pre>

                  <p className="text-[11px] text-ink-muted">
                    Rule matched: <span className="font-mono">{apr.matchedRule}</span>
                  </p>

                  {apr.status === 'pending' && (
                    <div className="flex items-center gap-2 pt-1">
                      <Button
                        size="sm"
                        variant="primary"
                        onClick={() => void handleDecideApproval(apr.id, 'approved')}
                        className="flex-1"
                      >
                        Approve &amp; Run
                      </Button>
                      <Button
                        size="sm"
                        variant="danger"
                        onClick={() => void handleDecideApproval(apr.id, 'rejected')}
                      >
                        Block
                      </Button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Chat Tab */}
      {prefs.sideDrawerTab === 'chat' && (
        <div className="flex-1 min-h-0 flex flex-col">
          <div className="flex-1 overflow-y-auto p-4 space-y-2.5 text-xs">
            {pane.chatHistory.length === 0 ? (
              <p className="text-ink-muted text-center py-8">
                Send notes or handover requests to everyone watching this terminal.
              </p>
            ) : (
              pane.chatHistory.map((m) => (
                <div
                  key={m.id}
                  className="p-2.5 rounded-lg bg-surface-muted border border-border space-y-1"
                >
                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <span className="font-semibold text-ink">{m.actor}</span>
                    <span className="font-mono text-ink-muted">
                      {new Date(m.ts).toLocaleTimeString()}
                    </span>
                  </div>
                  <p className="text-ink-secondary break-words">{m.message}</p>
                </div>
              ))
            )}
          </div>

          <form
            onSubmit={handleSendChat}
            className="p-3 border-t border-border flex items-center gap-2"
          >
            <input
              type="text"
              value={chatDraft}
              onChange={(e) => setChatDraft(e.target.value)}
              placeholder="Write a message to observers…"
              className="flex-1 h-9 px-3 text-xs bg-surface border border-border-strong rounded-lg text-ink placeholder:text-ink-muted"
            />
            <Button type="submit" size="sm" variant="primary" aria-label="Send message">
              <Send className="w-3.5 h-3.5" />
            </Button>
          </form>
        </div>
      )}

      {/* Session Notes Tab */}
      {prefs.sideDrawerTab === 'notes' && (
        <div className="flex-1 flex flex-col p-4 space-y-2.5 text-xs">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold text-ink">Scratchpad Notes</h3>
            <span className="text-[11px] text-ink-muted">Saved for this tab</span>
          </div>
          <textarea
            value={pane.notes}
            onChange={(e) =>
              updatePane(pane.paneId, (p) => ({ ...p, notes: e.target.value }))
            }
            placeholder="Record commands tried, incident notes, or observations while debugging…"
            className="flex-1 w-full p-3 bg-surface border border-border-strong rounded-lg font-mono text-xs text-ink placeholder:text-ink-muted resize-none focus:border-accent"
          />
        </div>
      )}

      {/* Recording Tab */}
      {prefs.sideDrawerTab === 'recording' && (
        <div className="flex-1 overflow-y-auto p-4 space-y-4 text-xs">
          <div>
            <h3 className="font-semibold text-ink">Signed Session Recording</h3>
            <p className="text-[11px] text-ink-muted mt-1 leading-relaxed">
              Every shared terminal frame is redacted for secrets and signed with ML-DSA-65 so recordings are tamper-evident.
            </p>
          </div>

          <div className="p-3.5 rounded-lg border border-border bg-surface-muted/50 space-y-3">
            <div className="flex items-center justify-between">
              <span className="font-medium text-ink">Recording status</span>
              <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-ink-secondary">
                {pane.recordingActive ? (
                  <>
                    <CircleDot className="w-3.5 h-3.5 text-err animate-pulse" />
                    <span>Marking active</span>
                  </>
                ) : (
                  <span>Daemon passive capture</span>
                )}
              </span>
            </div>

            <div className="flex gap-2">
              <Button
                size="sm"
                variant={pane.recordingActive ? 'danger' : 'secondary'}
                onClick={() =>
                  updatePane(pane.paneId, (p) => ({
                    ...p,
                    recordingActive: !p.recordingActive,
                    recordingStartedAt: !p.recordingActive
                      ? new Date().toISOString()
                      : p.recordingStartedAt,
                  }))
                }
                className="flex-1"
              >
                {pane.recordingActive ? (
                  <>
                    <Square className="w-3.5 h-3.5" />
                    <span>Stop Marker</span>
                  </>
                ) : (
                  <>
                    <CircleDot className="w-3.5 h-3.5 text-err" />
                    <span>Mark Start</span>
                  </>
                )}
              </Button>
            </div>
          </div>

          <Button
            variant="primary"
            onClick={handleExportRecording}
            loading={downloadingCast}
            className="w-full"
          >
            <Download className="w-3.5 h-3.5" />
            <span>
              {downloadingCast ? 'Signing .cast…' : 'Download Signed Recording (.cast)'}
            </span>
          </Button>
        </div>
      )}
    </aside>
  );
}
