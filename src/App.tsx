import React, { Suspense, lazy } from 'react';
import { AuthGate } from './components/AuthGate.tsx';
import { ToastViewport } from './components/ui/index.tsx';
import { PqsshProvider, usePqssh } from './lib/store.tsx';

const AppShell = lazy(() =>
  import('./components/AppShell.tsx').then((m) => ({ default: m.AppShell }))
);
const TerminalWorkspace = lazy(() =>
  import('./components/terminal/TerminalWorkspace.tsx').then((m) => ({
    default: m.TerminalWorkspace,
  }))
);
const DevicesView = lazy(() =>
  import('./components/devices/DevicesView.tsx').then((m) => ({ default: m.DevicesView }))
);
const SessionsView = lazy(() =>
  import('./components/SessionsView.tsx').then((m) => ({ default: m.SessionsView }))
);
const AuditLogView = lazy(() =>
  import('./components/AuditLogView.tsx').then((m) => ({ default: m.AuditLogView }))
);
const KeysView = lazy(() =>
  import('./components/KeysView.tsx').then((m) => ({ default: m.KeysView }))
);
const SettingsView = lazy(() =>
  import('./components/SettingsView.tsx').then((m) => ({ default: m.SettingsView }))
);
const CommandPalette = lazy(() =>
  import('./components/ui/CommandPalette.tsx').then((m) => ({ default: m.CommandPalette }))
);
const ShortcutsDialog = lazy(() =>
  import('./components/ui/ShortcutsDialog.tsx').then((m) => ({ default: m.ShortcutsDialog }))
);
const ConnectDialog = lazy(() =>
  import('./components/terminal/ConnectDialog.tsx').then((m) => ({ default: m.ConnectDialog }))
);
const AddDeviceWizard = lazy(() =>
  import('./components/devices/AddDeviceWizard.tsx').then((m) => ({
    default: m.AddDeviceWizard,
  }))
);
const ConnectionHealth = lazy(() =>
  import('./components/devices/ConnectionHealth.tsx').then((m) => ({
    default: m.ConnectionHealth,
  }))
);
const QrPairingModal = lazy(() =>
  import('./components/devices/QrPairingModal.tsx').then((m) => ({
    default: m.QrPairingModal,
  }))
);
const WalkthroughModal = lazy(() =>
  import('./components/WalkthroughModal.tsx').then((m) => ({
    default: m.WalkthroughModal,
  }))
);

function ViewFallback() {
  return (
    <div className="flex-1 flex items-center justify-center p-8 text-xs text-ink-muted">
      Loading workspace…
    </div>
  );
}

function PqsshAppRoot() {
  const {
    authState,
    setAuthenticatedUser,
    route,
    toasts,
    dismissToast,
    commandPaletteOpen,
    shortcutsOpen,
    connectDialogOpen,
    addDeviceOpen,
    healthModalOpen,
    qrPairingOpen,
    walkthroughOpen,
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
      <Suspense fallback={<ViewFallback />}>
        <AppShell>
          <Suspense fallback={<ViewFallback />}>
            {route === 'terminal' && <TerminalWorkspace />}
            {route === 'devices' && <DevicesView />}
            {route === 'sessions' && <SessionsView />}
            {route === 'activity' && <AuditLogView />}
            {route === 'keys' && <KeysView />}
            {route === 'settings' && <SettingsView />}
          </Suspense>
        </AppShell>
      </Suspense>

      <Suspense fallback={null}>
        {commandPaletteOpen && <CommandPalette />}
        {shortcutsOpen && <ShortcutsDialog />}
        {connectDialogOpen && <ConnectDialog />}
        {addDeviceOpen && <AddDeviceWizard />}
        {healthModalOpen && <ConnectionHealth />}
        {qrPairingOpen && <QrPairingModal />}
        {walkthroughOpen && <WalkthroughModal />}
      </Suspense>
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
