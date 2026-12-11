import React from 'react';
import { Dialog } from './index.tsx';
import { usePqssh } from '../../lib/store.tsx';

const SHORTCUTS = [
  { keys: 'Ctrl / Cmd + K', desc: 'Open global command palette' },
  { keys: 'Ctrl / Cmd + T', desc: 'Open new connection tab' },
  { keys: 'Ctrl / Cmd + W', desc: 'Close active terminal tab' },
  { keys: 'Ctrl / Cmd + Shift + D', desc: 'Split active terminal side-by-side' },
  { keys: 'Ctrl / Cmd + Shift + F', desc: 'Search inside active terminal' },
  { keys: 'Ctrl / Cmd + Shift + S', desc: 'Start live sharing for active terminal' },
  { keys: '?', desc: 'Toggle this shortcuts overlay' },
];

export function ShortcutsDialog() {
  const { shortcutsOpen, setShortcutsOpen } = usePqssh();

  return (
    <Dialog
      open={shortcutsOpen}
      onClose={() => setShortcutsOpen(false)}
      title="Keyboard Shortcuts"
      description="Navigate and control terminals without leaving the keyboard."
      maxWidth="max-w-md"
    >
      <div className="divide-y divide-border text-xs">
        {SHORTCUTS.map((s) => (
          <div key={s.keys} className="py-2.5 flex items-center justify-between gap-4">
            <span className="text-ink-secondary">{s.desc}</span>
            <kbd className="px-2 py-1 font-mono text-[11px] text-ink bg-surface-muted border border-border rounded whitespace-nowrap shrink-0">
              {s.keys}
            </kbd>
          </div>
        ))}
      </div>
    </Dialog>
  );
}
