import React from 'react';
import { AppShell } from './components/AppShell.tsx';
import { AuditLogView } from './components/AuditLogView.tsx';
import { AuthGate } from './components/AuthGate.tsx';
import { KeysView } from './components/KeysView.tsx';
import { SessionsView } from './components/SessionsView.tsx';
import { SettingsView } from './components/SettingsView.tsx';
import { AddDeviceWizard } from './components/devices/AddDeviceWizard.tsx';
import { ConnectionHealth } from './components/devices/ConnectionHealth.tsx';
import { DevicesView } from './components/devices/DevicesView.tsx';
import { ConnectDialog } from './components/terminal/ConnectDialog.tsx';
import { TerminalWorkspace } from './components/terminal/TerminalWorkspace.tsx';
import { CommandPalette } from './components/ui/CommandPalette.tsx';
import { ShortcutsDialog } from './components/ui/ShortcutsDialog.tsx';
import { ToastViewport } from './components/ui/index.tsx';
import { PqsshProvider, usePqssh } from './lib/store.tsx';

function PqsshAppRoot() {
  const {
    authState,
    setAuthenticatedUser,
    route,
    toasts,
    dismissToast,
  } = usePqssh();

  if (!authState) {
    return (
      <div className="min-h-screen bg-canvas flex items-center justify-center text-xs text-ink-muted">
        Connecting to pqssh daemon…
      </div>
    );
  }

  if (!authState.authenticated || !authState.user) {
    return (
      <>
        <AuthGate
          initialized={authState.initialized}
          onAuthenticated={setAuthenticatedUser}
        />
        <ToastViewport toasts={toasts} onDismiss={dismissToast} />
      </>
    );
  }

  return (
    <>
      <AppShell>
        {route === 'terminal' && <TerminalWorkspace />}
        {route === 'devices' && <DevicesView />}
        {route === 'sessions' && <SessionsView />}
        {route === 'activity' && <AuditLogView />}
        {route === 'keys' && <KeysView />}
        {route === 'settings' && <SettingsView />}
      </AppShell>

      <CommandPalette />
      <ShortcutsDialog />
      <ConnectDialog />
      <AddDeviceWizard />
      <ConnectionHealth />
      <ToastViewport toasts={toasts} onDismiss={dismissToast} />
    </>
  );
}

export default function App() {
  return (
    <PqsshProvider>
      <PqsshAppRoot />
    </PqsshProvider>
  );
}
