import React, { useRef, useState } from 'react';
import {
  Check,
  Columns2,
  FolderOpen,
  Maximize2,
  Minimize2,
  PanelRight,
  Pencil,
  Plus,
  Rows2,
  Share2,
  Sparkles,
  TerminalSquare,
  X,
} from 'lucide-react';
import { usePqssh } from '../../lib/store.tsx';
import { IconButton } from '../ui/index.tsx';
import { SharePopover } from './SharePopover.tsx';

export function TabStrip() {
  const {
    tabs,
    activeTabId,
    setActiveTabId,
    closeTab,
    renameTab,
    reorderTabs,
    splitActiveTab,
    openConnectDialog,
    openLocalTerminalTab,
    localEnv,
    prefs,
    updatePrefs,
  } = usePqssh();

  const [editingTabId, setEditingTabId] = useState<string | null>(null);
  const [editTitle, setEditTitle] = useState('');
  const [draggedTabId, setDraggedTabId] = useState<string | null>(null);
  const [shareOpen, setShareOpen] = useState(false);
  const shareBtnRef = useRef<HTMLButtonElement>(null);

  const activeTab = tabs.find((t) => t.id === activeTabId);
  const activePane = activeTab?.panes.find((p) => p.paneId === activeTab.activePaneId);
  const isSharing = Boolean(activePane?.sharedRoomId);
  const pendingCount =
    activePane?.pendingApprovals.filter((a) => a.status === 'pending').length ?? 0;

  return (
    <div className="h-10 bg-surface border-b border-border px-2 flex items-center justify-between gap-2 shrink-0 select-none">
      {/* Scrollable Tabs + New Tab button */}
      <div className="flex items-center gap-1 min-w-0 overflow-x-auto flex-1">
        {tabs.map((tab) => {
          const active = tab.id === activeTabId;
          const leadPane = tab.panes.find((p) => p.paneId === tab.activePaneId) ?? tab.panes[0];
          const dotColor =
            leadPane?.status === 'connected'
              ? 'bg-ok'
              : leadPane?.status === 'error'
                ? 'bg-err'
                : 'bg-warn';

          return (
            <div
              key={tab.id}
              draggable
              onDragStart={() => setDraggedTabId(tab.id)}
              onDragOver={(e) => e.preventDefault()}
              onDrop={() => {
                if (draggedTabId) reorderTabs(draggedTabId, tab.id);
                setDraggedTabId(null);
              }}
              onAuxClick={(e) => {
                if (e.button === 1) {
                  e.preventDefault();
                  void closeTab(tab.id);
                }
              }}
              onClick={() => setActiveTabId(tab.id)}
              onDoubleClick={() => {
                setEditingTabId(tab.id);
                setEditTitle(tab.title);
              }}
              className={`group h-7 px-2.5 rounded-md flex items-center gap-2 text-xs font-medium transition-colors cursor-pointer shrink-0 max-w-[200px] ${
                active
                  ? 'bg-surface-muted text-ink border border-border-strong'
                  : 'text-ink-muted hover:text-ink hover:bg-surface-muted/60 border border-transparent'
              }`}
            >
              <span className={`w-2 h-2 rounded-full shrink-0 ${dotColor}`} aria-hidden="true" />
              {editingTabId === tab.id ? (
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    renameTab(tab.id, editTitle);
                    setEditingTabId(null);
                  }}
                  className="flex items-center gap-1"
                >
                  <input
                    autoFocus
                    type="text"
                    value={editTitle}
                    onChange={(e) => setEditTitle(e.target.value)}
                    onBlur={() => {
                      renameTab(tab.id, editTitle);
                      setEditingTabId(null);
                    }}
                    className="w-24 bg-surface px-1 py-0.5 rounded border border-accent text-ink text-xs"
                  />
                  <Check className="w-3 h-3 text-ok shrink-0" />
                </form>
              ) : (
                <span className="truncate">{tab.title}</span>
              )}

              {leadPane?.sharedRoomId && (
                <span className="text-[10px] font-mono text-accent shrink-0">LIVE</span>
              )}

              <button
                type="button"
                aria-label={`Rename ${tab.title}`}
                onClick={(e) => {
                  e.stopPropagation();
                  setEditingTabId(tab.id);
                  setEditTitle(tab.title);
                }}
                className="opacity-0 group-hover:opacity-100 text-ink-muted hover:text-ink transition-opacity hidden sm:inline-flex"
              >
                <Pencil className="w-3 h-3" />
              </button>

              <button
                type="button"
                aria-label={`Close tab ${tab.title}`}
                onClick={(e) => {
                  e.stopPropagation();
                  void closeTab(tab.id);
                }}
                className="text-ink-muted hover:text-ink rounded p-0.5 cursor-pointer"
              >
                <X className="w-3 h-3" />
              </button>
            </div>
          );
        })}

        <IconButton
          label="New terminal connection (Ctrl+T)"
          size="sm"
          onClick={() => openConnectDialog()}
        >
          <Plus className="w-4 h-4" />
        </IconButton>

        <IconButton
          label={
            localEnv?.isWsl
              ? `Open WSL Terminal (${localEnv.wslDistro || 'Linux'})`
              : 'Open Local System Terminal'
          }
          size="sm"
          onClick={() => void openLocalTerminalTab()}
        >
          <TerminalSquare className="w-4 h-4" />
        </IconButton>
      </div>

      {/* Right Workspace Actions */}
      <div className="flex items-center gap-1 shrink-0 relative">
        {activeTab && (
          <>
            <IconButton
              label="Split right (Ctrl+Shift+D)"
              size="sm"
              className="hidden sm:inline-flex"
              onClick={() => splitActiveTab('right')}
            >
              <Columns2 className="w-3.5 h-3.5" />
            </IconButton>
            <IconButton
              label="Split down"
              size="sm"
              className="hidden sm:inline-flex"
              onClick={() => splitActiveTab('down')}
            >
              <Rows2 className="w-3.5 h-3.5" />
            </IconButton>

            <div className="relative">
              <button
                ref={shareBtnRef}
                type="button"
                onClick={() => setShareOpen((v) => !v)}
                className={`h-7 px-2.5 rounded-md inline-flex items-center gap-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  isSharing
                    ? 'bg-ok-soft text-ok border border-ok/30'
                    : 'bg-surface-muted text-ink-secondary hover:text-ink border border-border'
                }`}
              >
                <Share2 className="w-3.5 h-3.5 shrink-0" />
                <span>{isSharing ? 'Sharing' : 'Share'}</span>
              </button>

              {activePane && (
                <SharePopover
                  open={shareOpen}
                  onClose={() => setShareOpen(false)}
                  anchorRef={shareBtnRef}
                  pane={activePane}
                />
              )}
            </div>

            <IconButton
              label="Toggle quick actions strip"
              size="sm"
              active={prefs.quickActionsOpen}
              onClick={() => updatePrefs({ quickActionsOpen: !prefs.quickActionsOpen })}
            >
              <Sparkles className="w-3.5 h-3.5" />
            </IconButton>

            <IconButton
              label="Files & transfer panel"
              size="sm"
              active={prefs.filesDrawerOpen}
              onClick={() => updatePrefs({ filesDrawerOpen: !prefs.filesDrawerOpen })}
            >
              <FolderOpen className="w-3.5 h-3.5" />
            </IconButton>

            <div className="relative">
              <IconButton
                label="Collaboration drawer (Chat, Approvals, Notes, Recording)"
                size="sm"
                active={prefs.sideDrawerOpen}
                onClick={() => updatePrefs({ sideDrawerOpen: !prefs.sideDrawerOpen })}
              >
                <PanelRight className="w-3.5 h-3.5" />
              </IconButton>
              {pendingCount > 0 && (
                <span className="absolute -top-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-warn" />
              )}
            </div>
          </>
        )}

        <IconButton
          label={prefs.zenMode ? 'Exit fullscreen / zen mode' : 'Enter fullscreen / zen mode'}
          size="sm"
          active={prefs.zenMode}
          onClick={() => updatePrefs({ zenMode: !prefs.zenMode })}
        >
          {prefs.zenMode ? (
            <Minimize2 className="w-3.5 h-3.5" />
          ) : (
            <Maximize2 className="w-3.5 h-3.5" />
          )}
        </IconButton>
      </div>
    </div>
  );
}
