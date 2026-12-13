import React, { useCallback, useRef, useState } from 'react';
import {
  ArrowDown,
  ArrowLeft,
  ArrowRight,
  ArrowUp,
  Compass,
  Laptop,
  Maximize2,
  Minimize2,
  Plus,
  Smartphone,
  Sparkles,
  Star,
  Terminal,
  TerminalSquare,
  Trash2,
  Upload,
} from 'lucide-react';
import { usePqssh } from '../../lib/store.tsx';
import { Button, EmptyState } from '../ui/index.tsx';
import { FilesDrawer } from './FilesDrawer.tsx';
import { SideDrawer } from './SideDrawer.tsx';
import { StatusBar } from './StatusBar.tsx';
import { TabStrip } from './TabStrip.tsx';
import { sendRawToTerminalPane, sendToTerminalPane, TerminalPane } from './TerminalPane.tsx';

export function TerminalWorkspace() {
  const {
    devices,
    tabs,
    activeTabId,
    setActiveTabId,
    openDeviceTab,
    openLocalTerminalTab,
    localEnv,
    localShells,
    openConnectDialog,
    setAddDeviceOpen,
    setWalkthroughOpen,
    setActivePane,
    closeSplitPane,
    prefs,
    snippets,
    addSnippet,
    removeSnippet,
    updatePrefs,
  } = usePqssh();

  const [paneDimensions, setPaneDimensions] = useState<Record<string, { cols: number; rows: number }>>({});
  const handlePaneDimensions = useCallback((paneId: string, cols: number, rows: number) => {
    setPaneDimensions((prev) => {
      const cur = prev[paneId];
      if (cur && cur.cols === cols && cur.rows === rows) return prev;
      return { ...prev, [paneId]: { cols, rows } };
    });
  }, []);
  const [addingSnippet, setAddingSnippet] = useState(false);
  const [snipLabel, setSnipLabel] = useState('');
  const [snipCmd, setSnipCmd] = useState('');
  const [dragHoverFiles, setDragHoverFiles] = useState(false);
  const [droppedFiles, setDroppedFiles] = useState<File[]>([]);
  const [mobileSnippetsOpen, setMobileSnippetsOpen] = useState(false);
  const touchSwipeStartX = useRef<number | null>(null);

  const activeTab = tabs.find((t) => t.id === activeTabId) ?? null;
  const activePane =
    activeTab?.panes.find((p) => p.paneId === activeTab.activePaneId) ??
    activeTab?.panes[0] ??
    null;

  // Empty state: 1-click Recent & Favorite device tiles
  if (tabs.length === 0 || !activeTab) {
    return (
      <div className="flex-1 overflow-y-auto flex items-center justify-center p-6 sm:p-10 bg-canvas">
        <div className="max-w-3xl w-full space-y-6">
          <div className="text-center space-y-2">
            <div className="w-11 h-11 rounded-xl bg-accent-soft text-accent border border-accent/25 flex items-center justify-center mx-auto">
              <Terminal className="w-5 h-5" />
            </div>
            <h2 className="text-xl font-semibold text-ink tracking-tight">
              Connect to a device
            </h2>
            <p className="text-xs text-ink-muted max-w-md mx-auto leading-relaxed">
              Click any machine below to open a quantum-safe terminal immediately, or add a new Linux computer or mobile device.
            </p>
          </div>

          {devices.length === 0 ? (
            <EmptyState
              icon={<Laptop className="w-5 h-5" />}
              title="No devices paired yet"
              description="Install the signed pqssh agent on Linux or mobile to access terminals behind any firewall."
              action={
                <Button variant="primary" onClick={() => setAddDeviceOpen(true)}>
                  <Plus className="w-4 h-4" />
                  <span>Add your first device</span>
                </Button>
              }
            />
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {devices.slice(0, 6).map((dev) => (
                <button
                  key={dev.id}
                  type="button"
                  onClick={() => void openDeviceTab({ device: dev })}
                  className="p-4 rounded-xl bg-surface border border-border hover:border-accent text-left transition-colors cursor-pointer space-y-3 group"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <div className="w-8 h-8 rounded-lg bg-surface-muted border border-border flex items-center justify-center text-ink-secondary shrink-0">
                        {dev.platform === 'android' || dev.platform === 'ios' ? (
                          <Smartphone className="w-4 h-4" />
                        ) : (
                          <Laptop className="w-4 h-4" />
                        )}
                      </div>
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-ink truncate group-hover:text-accent transition-colors">
                          {dev.name}
                        </p>
                        <p className="text-[11px] font-mono text-ink-muted truncate">
                          {dev.targetPeerId}
                        </p>
                      </div>
                    </div>
                    {dev.favorite && (
                      <Star className="w-3.5 h-3.5 text-warn fill-warn shrink-0" />
                    )}
                  </div>

                  <div className="flex items-center justify-between gap-2 text-[11px] pt-2 border-t border-border">
                    <span className="inline-flex items-center gap-1.5 text-ink-secondary">
                      <span
                        className={`w-2 h-2 rounded-full ${
                          dev.online ? 'bg-ok' : 'bg-ink-muted/40'
                        }`}
                      />
                      <span>{dev.online ? 'Online' : 'Saved'}</span>
                    </span>
                    <span className="font-mono text-ink-muted">
                      {dev.preferredMode === 'ws'
                        ? 'Gateway'
                        : dev.preferredMode === 'relay'
                          ? 'Relay'
                          : dev.preferredMode}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
            <Button
              variant="primary"
              onClick={() => void openLocalTerminalTab()}
            >
              <TerminalSquare className="w-4 h-4" />
              <span>
                {localEnv?.isWsl
                  ? `Open WSL Terminal${localEnv.wslDistro ? ` (${localEnv.wslDistro})` : ''}`
                  : 'Open Local System Terminal'}
              </span>
            </Button>
            <Button variant="secondary" onClick={() => openConnectDialog()}>
              <Terminal className="w-4 h-4" />
              <span>Custom Connection…</span>
            </Button>
            <Button variant="secondary" onClick={() => setAddDeviceOpen(true)}>
              <Plus className="w-4 h-4" />
              <span>Add your first device</span>
            </Button>
            <Button variant="ghost" onClick={() => setWalkthroughOpen(true)}>
              <Compass className="w-4 h-4" />
              <span>Two-System Walkthrough</span>
            </Button>
          </div>

          {localShells.length > 1 && (
            <div className="flex flex-wrap items-center justify-center gap-1.5 pt-1 text-[11px]">
              <span className="text-ink-muted">Shells detected:</span>
              {localShells.map((sh) => (
                <button
                  key={sh.id}
                  type="button"
                  onClick={() => void openLocalTerminalTab(sh.id)}
                  className="px-2 py-1 rounded-md bg-surface border border-border hover:border-accent text-ink-secondary hover:text-ink font-mono transition-colors cursor-pointer"
                  title={sh.description}
                >
                  {sh.label}
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  const dims = activePane
    ? paneDimensions[activePane.paneId] ?? { cols: 80, rows: 24 }
    : { cols: 80, rows: 24 };

  const handleTouchStartSwipe = (e: React.TouchEvent) => {
    if (e.touches.length === 1) {
      touchSwipeStartX.current = e.touches[0].clientX;
    }
  };

  const handleTouchEndSwipe = (e: React.TouchEvent) => {
    if (touchSwipeStartX.current === null || tabs.length < 2) return;
    const dx = e.changedTouches[0].clientX - touchSwipeStartX.current;
    touchSwipeStartX.current = null;
    if (Math.abs(dx) < 85) return;
    const curIdx = tabs.findIndex((t) => t.id === activeTab.id);
    if (curIdx === -1) return;
    const nextIdx = dx < 0 ? (curIdx + 1) % tabs.length : (curIdx - 1 + tabs.length) % tabs.length;
    setActiveTabId(tabs[nextIdx].id);
  };

  return (
    <div
      className="flex-1 min-h-0 flex flex-col bg-canvas relative"
      onDragOver={(e) => {
        if (e.dataTransfer.types.includes('Files')) {
          e.preventDefault();
          setDragHoverFiles(true);
        }
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setDragHoverFiles(false);
      }}
      onDrop={(e) => {
        if (e.dataTransfer.files.length > 0) {
          e.preventDefault();
          setDragHoverFiles(false);
          setDroppedFiles(Array.from(e.dataTransfer.files));
          updatePrefs({ filesDrawerOpen: true });
        }
      }}
      onTouchStart={handleTouchStartSwipe}
      onTouchEnd={handleTouchEndSwipe}
    >
      <TabStrip />

      {/* Collapsible Quick Actions / Snippets Strip (desktop respects prefs; mobile opens on demand) */}
      {activePane && (prefs.quickActionsOpen || mobileSnippetsOpen) && (
        <div
          className={`${
            mobileSnippetsOpen ? 'flex' : 'hidden md:flex'
          } bg-surface border-b border-border px-3 py-1.5 items-center gap-1.5 overflow-x-auto text-xs shrink-0`}
        >
          <span className="text-[11px] font-medium text-ink-muted mr-1 shrink-0">
            Quick commands:
          </span>
          {snippets.map((s) => (
            <div
              key={s.id}
              className="group inline-flex items-center rounded-md bg-surface-muted border border-border hover:border-border-strong overflow-hidden shrink-0"
            >
              <button
                type="button"
                onClick={() => sendToTerminalPane(activePane.paneId, s.command, true)}
                className="px-2 py-1 text-[11px] font-mono text-ink hover:text-accent cursor-pointer whitespace-nowrap"
                title={`Run "${s.command}"`}
              >
                {s.label}
              </button>
              {!['info', 'whoami', 'uname', 'date', 'ping'].includes(s.id) && (
                <button
                  type="button"
                  onClick={() => removeSnippet(s.id)}
                  aria-label={`Remove ${s.label}`}
                  className="px-1 py-1 text-ink-muted hover:text-err opacity-0 group-hover:opacity-100 cursor-pointer"
                >
                  <Trash2 className="w-3 h-3" />
                </button>
              )}
            </div>
          ))}

          {addingSnippet ? (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                addSnippet(snipLabel, snipCmd);
                setSnipLabel('');
                setSnipCmd('');
                setAddingSnippet(false);
              }}
              className="inline-flex items-center gap-1 shrink-0"
            >
              <input
                autoFocus
                type="text"
                required
                value={snipLabel}
                onChange={(e) => setSnipLabel(e.target.value)}
                placeholder="Label"
                className="w-20 h-6 px-2 text-[11px] bg-surface border border-border-strong rounded"
              />
              <input
                type="text"
                required
                value={snipCmd}
                onChange={(e) => setSnipCmd(e.target.value)}
                placeholder="Command"
                className="w-28 h-6 px-2 text-[11px] font-mono bg-surface border border-border-strong rounded"
              />
              <button
                type="submit"
                className="h-6 px-2 text-[11px] bg-accent text-accent-fg rounded cursor-pointer"
              >
                Save
              </button>
              <button
                type="button"
                onClick={() => setAddingSnippet(false)}
                className="h-6 px-1.5 text-[11px] text-ink-muted cursor-pointer"
              >
                Cancel
              </button>
            </form>
          ) : (
            <button
              type="button"
              onClick={() => setAddingSnippet(true)}
              className="inline-flex items-center gap-1 px-2 py-1 text-[11px] text-ink-muted hover:text-ink cursor-pointer shrink-0"
            >
              <Plus className="w-3 h-3" />
              <span>Save snippet</span>
            </button>
          )}
        </div>
      )}

      {/* Main Split Area + Right Drawers */}
      <div className="flex-1 min-h-0 flex overflow-hidden relative">
        <div
          className={`flex-1 min-w-0 min-h-0 flex ${
            activeTab.splitDirection === 'down' ? 'flex-col' : 'flex-row'
          } divide-border ${
            activeTab.splitDirection === 'down' ? 'divide-y' : 'divide-x'
          }`}
        >
          {activeTab.panes.map((pane) => (
            <div key={pane.paneId} className="flex-1 min-w-0 min-h-0 flex flex-col relative">
              {activeTab.panes.length > 1 && (
                <div className="h-6 bg-surface-muted border-b border-border px-2.5 flex items-center justify-between text-[11px] shrink-0">
                  <span className="font-mono text-ink-secondary truncate">
                    {pane.deviceName}
                  </span>
                  <button
                    type="button"
                    onClick={() => closeSplitPane(activeTab.id, pane.paneId)}
                    className="text-ink-muted hover:text-ink cursor-pointer"
                  >
                    Close pane
                  </button>
                </div>
              )}
              <TerminalPane
                pane={pane}
                isActive={pane.paneId === activeTab.activePaneId}
                onFocus={() => setActivePane(activeTab.id, pane.paneId)}
                onDimensions={(cols, rows) => handlePaneDimensions(pane.paneId, cols, rows)}
              />
            </div>
          ))}
        </div>

        {activePane && <SideDrawer pane={activePane} />}
        {activePane && (
          <FilesDrawer
            pane={activePane}
            droppedFiles={droppedFiles}
            onClearDroppedFiles={() => setDroppedFiles([])}
          />
        )}

        {/* Drag-and-drop File Transfer Overlay */}
        {dragHoverFiles && (
          <div className="absolute inset-0 z-50 bg-overlay flex items-center justify-center pointer-events-none">
            <div className="bg-surface-elevated border-2 border-dashed border-accent rounded-xl px-8 py-6 text-center space-y-2 shadow-lg">
              <Upload className="w-7 h-7 text-accent mx-auto" />
              <p className="text-sm font-semibold text-ink">
                Drop files to stage quantum-safe upload
              </p>
              <p className="text-xs text-ink-muted">Transfers use pqscp with SHA-384 integrity checks</p>
            </div>
          </div>
        )}
      </div>

      {/* Mobile Extra-Keys Bar */}
      {activePane && (
        <div className="md:hidden bg-surface border-t border-border px-2 py-1.5 flex items-center gap-1.5 overflow-x-auto text-xs shrink-0">
          {[
            { label: 'Esc', seq: '\x1b' },
            { label: 'Tab', seq: '\t' },
            { label: 'Ctrl+C', seq: '\u0003' },
            { label: 'Ctrl+L', seq: '\u000c' },
            { label: '|', seq: '|' },
            { label: '~', seq: '~' },
            { label: '/', seq: '/' },
          ].map((k) => (
            <button
              key={k.label}
              type="button"
              onClick={() => sendRawToTerminalPane(activePane.paneId, k.seq)}
              className="h-9 px-2.5 rounded-lg bg-surface-muted border border-border font-mono text-[11px] text-ink shrink-0 cursor-pointer"
            >
              {k.label}
            </button>
          ))}
          <button
            type="button"
            aria-label="Up arrow"
            onClick={() => sendRawToTerminalPane(activePane.paneId, '\x1b[A')}
            className="h-9 px-2.5 rounded-lg bg-surface-muted border border-border text-ink shrink-0 cursor-pointer"
          >
            <ArrowUp className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            aria-label="Down arrow"
            onClick={() => sendRawToTerminalPane(activePane.paneId, '\x1b[B')}
            className="h-9 px-2.5 rounded-lg bg-surface-muted border border-border text-ink shrink-0 cursor-pointer"
          >
            <ArrowDown className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            aria-label="Left arrow"
            onClick={() => sendRawToTerminalPane(activePane.paneId, '\x1b[D')}
            className="h-9 px-2.5 rounded-lg bg-surface-muted border border-border text-ink shrink-0 cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            aria-label="Right arrow"
            onClick={() => sendRawToTerminalPane(activePane.paneId, '\x1b[C')}
            className="h-9 px-2.5 rounded-lg bg-surface-muted border border-border text-ink shrink-0 cursor-pointer"
          >
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            aria-label="Toggle quick commands"
            onClick={() => setMobileSnippetsOpen((v) => !v)}
            className={`h-9 px-2.5 rounded-lg border inline-flex items-center gap-1 text-[11px] font-medium shrink-0 cursor-pointer ${
              mobileSnippetsOpen
                ? 'bg-accent-soft border-accent/40 text-accent'
                : 'bg-surface-muted border-border text-ink-secondary'
            }`}
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Cmds</span>
          </button>
          <button
            type="button"
            aria-label={prefs.zenMode ? 'Exit fullscreen' : 'Fullscreen terminal'}
            onClick={() => updatePrefs({ zenMode: !prefs.zenMode })}
            className={`h-9 px-2.5 rounded-lg border inline-flex items-center gap-1 text-[11px] font-medium shrink-0 cursor-pointer ${
              prefs.zenMode
                ? 'bg-accent text-accent-fg border-transparent'
                : 'bg-surface-muted border-border text-ink-secondary'
            }`}
          >
            {prefs.zenMode ? (
              <Minimize2 className="w-3.5 h-3.5" />
            ) : (
              <Maximize2 className="w-3.5 h-3.5" />
            )}
            <span>{prefs.zenMode ? 'Exit' : 'Full'}</span>
          </button>
        </div>
      )}

      {activePane && <StatusBar pane={activePane} cols={dims.cols} rows={dims.rows} />}
    </div>
  );
}
