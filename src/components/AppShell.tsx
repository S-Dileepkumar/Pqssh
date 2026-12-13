import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  Bell,
  Check,
  CheckCircle2,
  Circle,
  Command,
  FileText,
  HelpCircle,
  Key,
  Laptop,
  LogOut,
  Monitor,
  Moon,
  MoreHorizontal,
  Pin,
  PinOff,
  Plus,
  Search,
  Settings,
  ShieldCheck,
  Sun,
  Terminal,
  User,
  X,
} from 'lucide-react';
import { usePqssh, type RouteId, type ThemePreference } from '../lib/store.tsx';
import { Button, IconButton, Popover, StatusIndicator } from './ui/index.tsx';

const RAIL_ITEMS: {
  id: RouteId;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  { id: 'terminal', label: 'Terminal', icon: Terminal },
  { id: 'devices', label: 'Devices', icon: Laptop },
  { id: 'sessions', label: 'Sessions', icon: Activity },
  { id: 'activity', label: 'Activity', icon: FileText },
  { id: 'keys', label: 'Keys & Access', icon: Key },
  { id: 'settings', label: 'Settings', icon: Settings },
];

const ROUTE_TITLES: Record<RouteId, string> = {
  terminal: 'Terminal Workspace',
  devices: 'Devices',
  sessions: 'Sessions',
  activity: 'Activity Log',
  keys: 'Keys & Access',
  settings: 'Settings',
};

export function AppShell({ children }: { children: React.ReactNode }) {
  const {
    authState,
    logout,
    route,
    navigate,
    prefs,
    updatePrefs,
    wsConnected,
    natStatus,
    notifications,
    tabs,
    activeTabId,
    setCommandPaletteOpen,
    setShortcutsOpen,
    setAddDeviceOpen,
    setHealthModalOpen,
    openConnectDialog,
    walkthroughOpen,
    setWalkthroughOpen,
  } = usePqssh();

  const [railHovered, setRailHovered] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const [mobileMoreOpen, setMobileMoreOpen] = useState(false);

  const notifBtnRef = useRef<HTMLButtonElement>(null);
  const userBtnRef = useRef<HTMLButtonElement>(null);
  const userMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!userMenuOpen && !mobileMoreOpen) return;
    const onMouseDown = (e: MouseEvent) => {
      const t = e.target as Node;
      if (
        userMenuOpen &&
        userMenuRef.current &&
        !userMenuRef.current.contains(t) &&
        !userBtnRef.current?.contains(t)
      ) {
        setUserMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setUserMenuOpen(false);
        setMobileMoreOpen(false);
      }
    };
    document.addEventListener('mousedown', onMouseDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onMouseDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [userMenuOpen, mobileMoreOpen]);

  const expanded = prefs.railPinned || railHovered;
  const activeTab = tabs.find((t) => t.id === activeTabId);
  const pendingApprovalCount = notifications.filter((n) => n.kind === 'approval').length;

  const relayPeersCount = natStatus?.registeredPeers.length ?? 0;
  const healthTone: 'ok' | 'warn' | 'err' = !wsConnected
    ? 'warn'
    : 'ok';
  const healthLabel = !wsConnected
    ? 'Reconnecting monitor…'
    : relayPeersCount > 0
      ? `Relay ready · ${relayPeersCount} peer${relayPeersCount === 1 ? '' : 's'} online`
      : 'Relay ready · Local server';

  const allOnboardDone =
    prefs.onboardingCompleted.deviceAdded &&
    prefs.onboardingCompleted.terminalOpened &&
    prefs.onboardingCompleted.sharedOnce;

  const showOnboarding =
    !walkthroughOpen &&
    prefs.walkthroughDismissed &&
    !prefs.onboardingDismissed &&
    !allOnboardDone &&
    !prefs.zenMode &&
    !(route === 'terminal' && tabs.length > 0);

  const themeOptions: { id: ThemePreference; label: string; icon: React.ReactNode }[] = [
    { id: 'dark', label: 'Dark', icon: <Moon className="w-3.5 h-3.5" /> },
    { id: 'light', label: 'Light', icon: <Sun className="w-3.5 h-3.5" /> },
    { id: 'system', label: 'System', icon: <Monitor className="w-3.5 h-3.5" /> },
  ];

  return (
    <div className="h-screen w-full bg-canvas text-ink flex flex-col md:flex-row overflow-hidden">
      {/* Desktop Left Icon Rail (64px collapsed, 224px expanded on hover or pin) */}
      {!prefs.zenMode && (
        <aside
          onMouseEnter={() => setRailHovered(true)}
          onMouseLeave={() => setRailHovered(false)}
          className={`hidden md:flex flex-col justify-between bg-surface border-r border-border shrink-0 transition-[width] duration-150 z-30 ${
            expanded ? 'w-56' : 'w-16'
          }`}
          aria-label="Primary navigation"
        >
          <div>
            {/* Brand + Pin button */}
            <div className="h-13 px-3.5 border-b border-border flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => navigate('terminal')}
                className="flex items-center gap-2.5 min-w-0 cursor-pointer"
              >
                <div className="w-8 h-8 rounded-lg bg-accent text-accent-fg flex items-center justify-center shrink-0">
                  <ShieldCheck className="w-4 h-4" />
                </div>
                {expanded && (
                  <span className="font-display font-bold text-base tracking-tight text-ink whitespace-nowrap">
                    pqssh
                  </span>
                )}
              </button>

              {expanded && (
                <IconButton
                  label={prefs.railPinned ? 'Unpin sidebar' : 'Pin sidebar open'}
                  size="sm"
                  active={prefs.railPinned}
                  onClick={() => updatePrefs({ railPinned: !prefs.railPinned })}
                >
                  {prefs.railPinned ? (
                    <PinOff className="w-3.5 h-3.5" />
                  ) : (
                    <Pin className="w-3.5 h-3.5" />
                  )}
                </IconButton>
              )}
            </div>

            {/* Nav Items */}
            <nav className="p-2 space-y-1">
              {RAIL_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = route === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigate(item.id)}
                    title={!expanded ? item.label : undefined}
                    className={`w-full h-9 px-3 rounded-lg flex items-center gap-3 text-xs font-medium transition-colors duration-150 whitespace-nowrap cursor-pointer ${
                      active
                        ? 'bg-accent-soft text-accent'
                        : 'text-ink-secondary hover:bg-surface-muted hover:text-ink'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    {expanded && <span className="truncate">{item.label}</span>}
                  </button>
                );
              })}
            </nav>
          </div>

          {/* Bottom Rail Controls */}
          <div className="p-2 border-t border-border space-y-1 relative">
            <button
              type="button"
              onClick={() => setAddDeviceOpen(true)}
              title={!expanded ? 'Add device' : undefined}
              className="w-full h-9 px-3 rounded-lg flex items-center gap-3 text-xs font-medium text-ink-secondary hover:bg-surface-muted hover:text-ink transition-colors whitespace-nowrap cursor-pointer"
            >
              <Plus className="w-4 h-4 shrink-0" />
              {expanded && <span>Add device</span>}
            </button>

            <button
              type="button"
              onClick={() => setShortcutsOpen(true)}
              title={!expanded ? 'Keyboard shortcuts (?)' : undefined}
              className="w-full h-9 px-3 rounded-lg flex items-center gap-3 text-xs font-medium text-ink-secondary hover:bg-surface-muted hover:text-ink transition-colors whitespace-nowrap cursor-pointer"
            >
              <HelpCircle className="w-4 h-4 shrink-0" />
              {expanded && <span>Help &amp; shortcuts</span>}
            </button>

            <button
              ref={userBtnRef}
              type="button"
              onClick={() => setUserMenuOpen((v) => !v)}
              title={!expanded ? authState?.user?.username : undefined}
              className="w-full h-10 px-2.5 rounded-lg flex items-center gap-2.5 text-left hover:bg-surface-muted transition-colors cursor-pointer"
            >
              <div className="w-7 h-7 rounded-full bg-surface-muted border border-border-strong flex items-center justify-center text-ink shrink-0">
                <User className="w-3.5 h-3.5" />
              </div>
              {expanded && (
                <div className="min-w-0 flex-1">
                  <p className="text-xs font-medium text-ink truncate">
                    {authState?.user?.username}
                  </p>
                  <p className="text-[11px] text-ink-muted truncate">
                    {authState?.user?.totpEnabled ? '2FA enabled' : '2FA off'}
                  </p>
                </div>
              )}
            </button>

            {userMenuOpen && (
              <div
                ref={userMenuRef}
                className="fixed bottom-14 left-16 md:left-20 z-60 w-64 bg-surface-elevated border border-border-strong rounded-xl shadow-lg p-3.5 space-y-3"
                role="menu"
              >
                <div className="flex items-center justify-between border-b border-border pb-2.5">
                  <div className="min-w-0">
                    <p className="text-xs font-semibold text-ink truncate">
                      {authState?.user?.username}
                    </p>
                    <p className="text-[11px] text-ink-muted">
                      {authState?.user?.role} ·{' '}
                      {authState?.user?.totpEnabled ? '2FA active' : 'No 2FA'}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setUserMenuOpen(false);
                      navigate('settings');
                    }}
                    className="text-[11px] text-accent hover:underline cursor-pointer shrink-0"
                  >
                    Security
                  </button>
                </div>

                <div className="space-y-1.5">
                  <p className="text-[11px] font-medium text-ink-muted">Appearance</p>
                  <div className="grid grid-cols-3 gap-1 p-1 bg-surface-muted border border-border rounded-lg">
                    {themeOptions.map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => updatePrefs({ theme: opt.id })}
                        className={`h-7 rounded-md flex items-center justify-center gap-1 text-[11px] font-medium transition-colors cursor-pointer ${
                          prefs.theme === opt.id
                            ? 'bg-surface text-ink border border-border shadow-xs'
                            : 'text-ink-muted hover:text-ink'
                        }`}
                      >
                        {opt.icon}
                        <span>{opt.label}</span>
                      </button>
                    ))}
                  </div>
                </div>

                <div className="pt-1 border-t border-border space-y-1">
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      setUserMenuOpen(false);
                      setWalkthroughOpen(true);
                    }}
                    className="w-full justify-start"
                  >
                    <HelpCircle className="w-3.5 h-3.5" />
                    <span>Setup walkthrough</span>
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      setUserMenuOpen(false);
                      void logout();
                    }}
                    className="w-full justify-start text-err hover:text-err"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                    <span>Sign out</span>
                  </Button>
                </div>
              </div>
            )}
          </div>
        </aside>
      )}

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col overflow-hidden">
        {/* Slim Top Bar */}
        {!prefs.zenMode && (
          <header className="h-11 md:h-13 bg-surface border-b border-border px-3 sm:px-5 flex items-center justify-between gap-3 shrink-0 z-20">
            <div className="flex items-center gap-2 text-xs min-w-0">
              <span className="font-semibold text-ink-muted hidden sm:inline">pqssh</span>
              <span className="text-border-strong hidden sm:inline">/</span>
              <h1 className="font-semibold text-sm text-ink truncate">
                {ROUTE_TITLES[route]}
              </h1>
              {route === 'terminal' && activeTab && (
                <>
                  <span className="text-border-strong">/</span>
                  <span className="text-xs text-ink-secondary truncate max-w-[140px] sm:max-w-[220px]">
                    {activeTab.title}
                  </span>
                </>
              )}
            </div>

            {/* Center Command Palette Trigger */}
            <button
              type="button"
              onClick={() => setCommandPaletteOpen(true)}
              className="hidden sm:flex items-center justify-between gap-4 h-8 px-3 w-64 lg:w-80 bg-surface-muted border border-border hover:border-border-strong rounded-lg text-xs text-ink-muted transition-colors cursor-pointer"
            >
              <span className="flex items-center gap-2 truncate">
                <Search className="w-3.5 h-3.5 shrink-0" />
                <span className="truncate">Search or run command…</span>
              </span>
              <kbd className="inline-flex items-center gap-0.5 px-1.5 py-0.5 text-[10px] font-mono bg-surface border border-border rounded shrink-0">
                <Command className="w-2.5 h-2.5" />K
              </kbd>
            </button>

            <div className="flex items-center gap-2 shrink-0">
              <IconButton
                label="Search or run command"
                size="sm"
                className="sm:hidden"
                onClick={() => setCommandPaletteOpen(true)}
              >
                <Search className="w-4 h-4" />
              </IconButton>

              {/* One-line Connection Health Chip */}
              <button
                type="button"
                onClick={() => setHealthModalOpen(true)}
                className="hidden lg:inline-flex items-center gap-2 h-8 px-2.5 rounded-lg bg-surface-muted border border-border hover:border-border-strong text-xs text-ink-secondary transition-colors cursor-pointer"
              >
                <StatusIndicator tone={healthTone} label={healthLabel} />
              </button>

              {/* Notifications Bell */}
              <div className="relative">
                <IconButton
                  ref={notifBtnRef as React.RefObject<HTMLButtonElement>}
                  label="Notifications"
                  size="sm"
                  active={notifOpen}
                  onClick={() => setNotifOpen((v) => !v)}
                >
                  <Bell className="w-4 h-4" />
                  {notifications.length > 0 && (
                    <span
                      className={`absolute top-1 right-1 w-2 h-2 rounded-full ${
                        pendingApprovalCount > 0 ? 'bg-warn' : 'bg-accent'
                      }`}
                    />
                  )}
                </IconButton>

                <Popover
                  open={notifOpen}
                  onClose={() => setNotifOpen(false)}
                  anchorRef={notifBtnRef}
                  widthClass="w-80"
                >
                  <div className="space-y-3">
                    <div className="flex items-center justify-between">
                      <h3 className="text-xs font-semibold text-ink">Notifications</h3>
                      <span className="text-[11px] font-mono tabular-nums text-ink-muted">
                        {notifications.length}
                      </span>
                    </div>
                    {notifications.length === 0 ? (
                      <p className="text-xs text-ink-muted py-4 text-center">
                        No pending approvals or security alerts.
                      </p>
                    ) : (
                      <div className="max-h-64 overflow-y-auto divide-y divide-border">
                        {notifications.slice(0, 10).map((n) => (
                          <button
                            key={n.id}
                            type="button"
                            onClick={() => {
                              setNotifOpen(false);
                              navigate(n.route);
                            }}
                            className="w-full py-2.5 text-left hover:bg-surface-muted rounded px-1.5 transition-colors cursor-pointer"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="text-xs font-medium text-ink truncate">
                                {n.title}
                              </span>
                              <span className="text-[10px] font-mono text-ink-muted shrink-0">
                                {new Date(n.ts).toLocaleTimeString()}
                              </span>
                            </div>
                            <p className="text-[11px] text-ink-muted truncate mt-0.5">{n.detail}</p>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                </Popover>
              </div>

              <Button
                variant="primary"
                size="sm"
                onClick={() => openConnectDialog()}
                className="hidden sm:inline-flex"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Connect</span>
              </Button>
            </div>
          </header>
        )}

        {/* First-run 3-step onboarding checklist banner */}
        {showOnboarding && (
          <div className="bg-surface-muted border-b border-border px-4 sm:px-6 py-2.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs shrink-0">
            <div className="flex flex-wrap items-center gap-3 sm:gap-5">
              <span className="font-semibold text-ink">Getting started:</span>
              <button
                type="button"
                onClick={() => setAddDeviceOpen(true)}
                className="inline-flex items-center gap-1.5 text-ink-secondary hover:text-ink cursor-pointer"
              >
                {prefs.onboardingCompleted.deviceAdded ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-ok shrink-0" />
                ) : (
                  <Circle className="w-3.5 h-3.5 text-ink-muted shrink-0" />
                )}
                <span>1. Add a device</span>
              </button>
              <button
                type="button"
                onClick={() => openConnectDialog()}
                className="inline-flex items-center gap-1.5 text-ink-secondary hover:text-ink cursor-pointer"
              >
                {prefs.onboardingCompleted.terminalOpened ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-ok shrink-0" />
                ) : (
                  <Circle className="w-3.5 h-3.5 text-ink-muted shrink-0" />
                )}
                <span>2. Open a terminal</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  navigate('terminal');
                  if (tabs.length === 0) openConnectDialog();
                }}
                className="inline-flex items-center gap-1.5 text-ink-secondary hover:text-ink cursor-pointer"
              >
                {prefs.onboardingCompleted.sharedOnce ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-ok shrink-0" />
                ) : (
                  <Circle className="w-3.5 h-3.5 text-ink-muted shrink-0" />
                )}
                <span>3. Invite someone to watch</span>
              </button>
            </div>

            <div className="flex items-center gap-3 self-end lg:self-auto">
              <button
                type="button"
                onClick={() => setWalkthroughOpen(true)}
                className="text-[11px] font-medium text-accent hover:underline cursor-pointer"
              >
                Open walkthrough
              </button>
              <button
                type="button"
                onClick={() => updatePrefs({ onboardingDismissed: true })}
                className="inline-flex items-center gap-1 text-[11px] text-ink-muted hover:text-ink cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
                <span>Dismiss</span>
              </button>
            </div>
          </div>
        )}

        {/* Main Workspace / View Container */}
        <main
          className={`flex-1 min-h-0 overflow-hidden flex flex-col ${
            route === 'terminal' ? 'p-0' : 'overflow-y-auto p-4 sm:p-6 lg:p-8'
          }`}
        >
          {route === 'terminal' ? (
            children
          ) : (
            <div className="max-w-7xl w-full mx-auto">{children}</div>
          )}
        </main>

        {/* Mobile Bottom Navigation Bar */}
        {!prefs.zenMode && (
          <nav
            className="md:hidden h-12 bg-surface border-t border-border flex items-center justify-around px-1 shrink-0 z-20"
            aria-label="Mobile navigation"
          >
            {(['terminal', 'devices', 'sessions'] as RouteId[]).map((id) => {
              const item = RAIL_ITEMS.find((r) => r.id === id)!;
              const Icon = item.icon;
              const active = route === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => {
                    setMobileMoreOpen(false);
                    navigate(id);
                  }}
                  className={`flex flex-col items-center justify-center gap-0.5 px-3 py-1 rounded-lg text-[11px] cursor-pointer ${
                    active ? 'text-accent font-medium' : 'text-ink-muted'
                  }`}
                >
                  <Icon className="w-4 h-4" />
                  <span>{item.label}</span>
                </button>
              );
            })}
            <button
              type="button"
              onClick={() => setMobileMoreOpen((v) => !v)}
              className={`flex flex-col items-center justify-center gap-0.5 px-3 py-1 rounded-lg text-[11px] cursor-pointer ${
                mobileMoreOpen || route === 'activity' || route === 'keys' || route === 'settings'
                  ? 'text-accent font-medium'
                  : 'text-ink-muted'
              }`}
            >
              <MoreHorizontal className="w-4 h-4" />
              <span>More</span>
            </button>
          </nav>
        )}

        {/* Mobile More Bottom Sheet */}
        {mobileMoreOpen && (
          <div
            className="md:hidden fixed inset-0 z-50 bg-overlay flex items-end"
            onClick={(e) => {
              if (e.target === e.currentTarget) setMobileMoreOpen(false);
            }}
          >
            <div className="w-full bg-surface border-t border-border-strong rounded-t-2xl p-5 space-y-4">
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold text-ink">More Options</span>
                <IconButton label="Close menu" size="sm" onClick={() => setMobileMoreOpen(false)}>
                  <X className="w-4 h-4" />
                </IconButton>
              </div>
              <div className="grid grid-cols-2 gap-2">
                {(['activity', 'keys', 'settings'] as RouteId[]).map((id) => {
                  const item = RAIL_ITEMS.find((r) => r.id === id)!;
                  const Icon = item.icon;
                  return (
                    <button
                      key={id}
                      type="button"
                      onClick={() => {
                        setMobileMoreOpen(false);
                        navigate(id);
                      }}
                      className="flex items-center gap-2.5 p-3 rounded-lg bg-surface-muted border border-border text-xs font-medium text-ink"
                    >
                      <Icon className="w-4 h-4 text-ink-muted" />
                      <span>{item.label}</span>
                    </button>
                  );
                })}
                <button
                  type="button"
                  onClick={() => {
                    setMobileMoreOpen(false);
                    setAddDeviceOpen(true);
                  }}
                  className="flex items-center gap-2.5 p-3 rounded-lg bg-surface-muted border border-border text-xs font-medium text-ink"
                >
                  <Plus className="w-4 h-4 text-ink-muted" />
                  <span>Add device</span>
                </button>
              </div>

              <div className="grid grid-cols-3 gap-1.5 pt-2 border-t border-border">
                {themeOptions.map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => updatePrefs({ theme: opt.id })}
                    className={`h-8 rounded-lg flex items-center justify-center gap-1.5 text-xs ${
                      prefs.theme === opt.id
                        ? 'bg-accent text-accent-fg font-medium'
                        : 'bg-surface-muted text-ink-secondary'
                    }`}
                  >
                    {opt.icon}
                    <span>{opt.label}</span>
                  </button>
                ))}
              </div>

              <div className="flex items-center justify-between pt-2 border-t border-border text-xs">
                <span className="text-ink-muted">
                  Signed in as <strong className="text-ink">{authState?.user?.username}</strong>
                  {authState?.user?.totpEnabled && (
                    <Check className="w-3.5 h-3.5 inline text-ok ml-1" />
                  )}
                </span>
                <Button variant="danger" size="sm" onClick={() => void logout()}>
                  <LogOut className="w-3.5 h-3.5" />
                  <span>Sign out</span>
                </Button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
