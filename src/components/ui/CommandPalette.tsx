import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  FileText,
  Key,
  Laptop,
  Moon,
  Plus,
  QrCode,
  Search,
  Settings,
  Share2,
  ShieldCheck,
  Sun,
  Terminal,
  TerminalSquare,
} from 'lucide-react';
import { usePqssh } from '../../lib/store.tsx';

interface CommandAction {
  id: string;
  group: string;
  label: string;
  hint?: string;
  icon: React.ReactNode;
  run: () => void;
}

export function CommandPalette() {
  const {
    commandPaletteOpen,
    setCommandPaletteOpen,
    devices,
    openDeviceTab,
    openLocalTerminalTab,
    localEnv,
    localShells,
    openConnectDialog,
    setAddDeviceOpen,
    openQrPairingModal,
    navigate,
    tabs,
    activeTabId,
    setActiveTabId,
    splitActiveTab,
    startSharingPane,
    resolvedTheme,
    updatePrefs,
    setShortcutsOpen,
    setHealthModalOpen,
    setWalkthroughOpen,
  } = usePqssh();

  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (commandPaletteOpen) {
      setQuery('');
      setSelectedIndex(0);
      window.setTimeout(() => inputRef.current?.focus(), 10);
    }
  }, [commandPaletteOpen]);

  const actions = useMemo<CommandAction[]>(() => {
    const list: CommandAction[] = [
      {
        id: 'open-local-shell',
        group: 'Terminal',
        label: localEnv?.isWsl
          ? `Open WSL Terminal (${localEnv.wslDistro || 'Linux'})`
          : 'Open Local System Terminal',
        hint: localShells[0]?.command || 'PTY shell',
        icon: <TerminalSquare className="w-4 h-4" />,
        run: () => void openLocalTerminalTab(),
      },
      {
        id: 'new-tab',
        group: 'Terminal',
        label: 'New connection / terminal tab',
        hint: 'Ctrl+T',
        icon: <Plus className="w-4 h-4" />,
        run: () => openConnectDialog(),
      },
      {
        id: 'add-device',
        group: 'Devices',
        label: 'Add new Linux or mobile device',
        icon: <Laptop className="w-4 h-4" />,
        run: () => setAddDeviceOpen(true),
      },
      {
        id: 'qr-pairing',
        group: 'Devices',
        label: 'Generate QR pairing code (mobile / hardware)',
        icon: <QrCode className="w-4 h-4" />,
        run: () => openQrPairingModal(),
      },
      {
        id: 'conn-health',
        group: 'Diagnostics',
        label: 'Check connection & network health',
        icon: <ShieldCheck className="w-4 h-4" />,
        run: () => setHealthModalOpen(true),
      },
      {
        id: 'open-walkthrough',
        group: 'Diagnostics',
        label: 'Launch Host & Observer setup walkthrough',
        icon: <Laptop className="w-4 h-4" />,
        run: () => setWalkthroughOpen(true),
      },
    ];

    const activeTab = tabs.find((t) => t.id === activeTabId);
    if (activeTab) {
      list.push({
        id: 'share-current',
        group: 'Terminal',
        label: `Share terminal "${activeTab.title}"`,
        hint: 'Ctrl+Shift+S',
        icon: <Share2 className="w-4 h-4" />,
        run: () => {
          navigate('terminal');
          void startSharingPane(activeTab.activePaneId);
        },
      });
      list.push({
        id: 'split-right',
        group: 'Terminal',
        label: 'Split active terminal side-by-side',
        hint: 'Ctrl+Shift+D',
        icon: <Terminal className="w-4 h-4" />,
        run: () => {
          navigate('terminal');
          splitActiveTab('right');
        },
      });
    }

    for (const dev of devices) {
      list.push({
        id: `connect-${dev.id}`,
        group: 'Connect to Device',
        label: `Connect to ${dev.name}`,
        hint: dev.online ? 'Online' : dev.preferredMode,
        icon: <Terminal className="w-4 h-4" />,
        run: () => void openDeviceTab({ device: dev }),
      });
    }

    for (const tab of tabs) {
      list.push({
        id: `tab-${tab.id}`,
        group: 'Open Tabs',
        label: `Switch to tab "${tab.title}"`,
        icon: <Terminal className="w-4 h-4" />,
        run: () => {
          setActiveTabId(tab.id);
          navigate('terminal');
        },
      });
    }

    list.push(
      {
        id: 'nav-terminal',
        group: 'Navigate',
        label: 'Go to Terminal Workspace',
        icon: <Terminal className="w-4 h-4" />,
        run: () => navigate('terminal'),
      },
      {
        id: 'nav-devices',
        group: 'Navigate',
        label: 'Go to Devices',
        icon: <Laptop className="w-4 h-4" />,
        run: () => navigate('devices'),
      },
      {
        id: 'nav-sessions',
        group: 'Navigate',
        label: 'Go to Sessions',
        icon: <Activity className="w-4 h-4" />,
        run: () => navigate('sessions'),
      },
      {
        id: 'nav-activity',
        group: 'Navigate',
        label: 'Go to Activity Log',
        icon: <FileText className="w-4 h-4" />,
        run: () => navigate('activity'),
      },
      {
        id: 'nav-keys',
        group: 'Navigate',
        label: 'Go to Keys & Access (rotate or issue)',
        icon: <Key className="w-4 h-4" />,
        run: () => navigate('keys'),
      },
      {
        id: 'nav-settings',
        group: 'Navigate',
        label: 'Go to Settings',
        icon: <Settings className="w-4 h-4" />,
        run: () => navigate('settings'),
      },
      {
        id: 'toggle-theme',
        group: 'Appearance',
        label: `Switch to ${resolvedTheme === 'dark' ? 'Light' : 'Dark'} theme`,
        icon: resolvedTheme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />,
        run: () => updatePrefs({ theme: resolvedTheme === 'dark' ? 'light' : 'dark' }),
      },
      {
        id: 'shortcuts',
        group: 'Help',
        label: 'Show keyboard shortcuts',
        hint: '?',
        icon: <Settings className="w-4 h-4" />,
        run: () => setShortcutsOpen(true),
      }
    );

    return list;
  }, [
    devices,
    tabs,
    activeTabId,
    resolvedTheme,
    localEnv,
    localShells,
    openLocalTerminalTab,
    openConnectDialog,
    setAddDeviceOpen,
    openQrPairingModal,
    setHealthModalOpen,
    navigate,
    startSharingPane,
    splitActiveTab,
    openDeviceTab,
    setActiveTabId,
    updatePrefs,
    setShortcutsOpen,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter(
      (a) =>
        a.label.toLowerCase().includes(q) ||
        a.group.toLowerCase().includes(q) ||
        (a.hint && a.hint.toLowerCase().includes(q))
    );
  }, [actions, query]);

  useEffect(() => {
    setSelectedIndex(0);
  }, [query]);

  if (!commandPaletteOpen) return null;

  const execute = (action: CommandAction | undefined) => {
    if (!action) return;
    setCommandPaletteOpen(false);
    action.run();
  };

  return (
    <div
      className="fixed inset-0 z-60 bg-overlay flex items-start justify-center pt-[12vh] px-4"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      onClick={(e) => {
        if (e.target === e.currentTarget) setCommandPaletteOpen(false);
      }}
    >
      <div className="w-full max-w-xl bg-surface-elevated border border-border-strong rounded-xl shadow-lg overflow-hidden">
        <div className="flex items-center gap-2.5 px-4 py-3 border-b border-border">
          <Search className="w-4 h-4 text-ink-muted shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                setCommandPaletteOpen(false);
              } else if (e.key === 'ArrowDown') {
                e.preventDefault();
                setSelectedIndex((i) => Math.min(filtered.length - 1, i + 1));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setSelectedIndex((i) => Math.max(0, i - 1));
              } else if (e.key === 'Enter') {
                e.preventDefault();
                execute(filtered[selectedIndex]);
              }
            }}
            placeholder="Connect to a device, switch views, or run an action..."
            className="flex-1 bg-transparent text-sm text-ink placeholder:text-ink-muted focus:outline-none"
          />
          <kbd className="px-1.5 py-0.5 text-[10px] font-mono text-ink-muted bg-surface-muted border border-border rounded">
            Esc
          </kbd>
        </div>

        <div className="max-h-80 overflow-y-auto py-1.5">
          {filtered.length === 0 ? (
            <p className="px-4 py-8 text-center text-xs text-ink-muted">
              No matching actions or devices.
            </p>
          ) : (
            filtered.map((item, idx) => {
              const active = idx === selectedIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setSelectedIndex(idx)}
                  onClick={() => execute(item)}
                  className={`w-full px-4 py-2.5 flex items-center justify-between gap-3 text-left text-xs transition-colors cursor-pointer ${
                    active ? 'bg-accent-soft text-ink' : 'text-ink-secondary hover:bg-surface-muted'
                  }`}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span className={active ? 'text-accent' : 'text-ink-muted'}>
                      {item.icon}
                    </span>
                    <div className="min-w-0">
                      <span className="font-medium text-ink block truncate">{item.label}</span>
                      <span className="text-[11px] text-ink-muted">{item.group}</span>
                    </div>
                  </div>
                  {item.hint && (
                    <span className="font-mono text-[11px] text-ink-muted shrink-0">
                      {item.hint}
                    </span>
                  )}
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
