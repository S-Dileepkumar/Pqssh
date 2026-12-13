import React, { useCallback, useEffect, useRef, useState } from 'react';
import '@xterm/xterm/css/xterm.css';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { SearchAddon } from '@xterm/addon-search';
import { WebLinksAddon } from '@xterm/addon-web-links';
import { WebglAddon } from '@xterm/addon-webgl';
import {
  ArrowDown,
  ChevronDown,
  ChevronUp,
  Eraser,
  RefreshCw,
  Search,
  X,
} from 'lucide-react';
import { api, type PendingCommandApproval } from '../../lib/api.ts';
import { usePqssh, type TerminalColorScheme, type TerminalPaneModel } from '../../lib/store.tsx';
import { Button, Dialog, ErrorBanner, IconButton } from '../ui/index.tsx';

// Imperative bridge so quick-actions, extra-keys bar, and search buttons can target any pane
type PaneBridgeHandler = {
  sendText: (text: string, submit?: boolean) => void;
  sendRawSequence: (seq: string) => void;
  clear: () => void;
  toggleSearch: () => void;
};

const paneBridges = new Map<string, PaneBridgeHandler>();

export function sendToTerminalPane(paneId: string, text: string, submit = false) {
  paneBridges.get(paneId)?.sendText(text, submit);
}

export function sendRawToTerminalPane(paneId: string, seq: string) {
  paneBridges.get(paneId)?.sendRawSequence(seq);
}

export function clearTerminalPane(paneId: string) {
  paneBridges.get(paneId)?.clear();
}

export function toggleSearchTerminalPane(paneId: string) {
  paneBridges.get(paneId)?.toggleSearch();
}

function getXtermTheme(scheme: TerminalColorScheme) {
  if (scheme === 'pqssh-light') {
    return {
      background: '#f8fafc',
      foreground: '#0f172a',
      cursor: '#1d4ed8',
      cursorAccent: '#ffffff',
      selectionBackground: 'rgba(29, 78, 216, 0.22)',
      black: '#0f172a',
      red: '#dc2626',
      green: '#15803d',
      yellow: '#b45309',
      blue: '#1d4ed8',
      magenta: '#9333ea',
      cyan: '#0e7490',
      white: '#e2e8f0',
      brightBlack: '#475569',
      brightRed: '#ef4444',
      brightGreen: '#16a34a',
      brightYellow: '#d97706',
      brightBlue: '#2563eb',
      brightMagenta: '#a855f7',
      brightCyan: '#06b6d4',
      brightWhite: '#ffffff',
    };
  }
  if (scheme === 'high-contrast') {
    return {
      background: '#000000',
      foreground: '#ffffff',
      cursor: '#facc15',
      cursorAccent: '#000000',
      selectionBackground: 'rgba(250, 204, 21, 0.35)',
      black: '#000000',
      red: '#ff5555',
      green: '#50fa7b',
      yellow: '#f1fa8c',
      blue: '#60a5fa',
      magenta: '#ff79c6',
      cyan: '#8be9fd',
      white: '#ffffff',
      brightBlack: '#7f8c8d',
      brightRed: '#ff6e6e',
      brightGreen: '#69ff94',
      brightYellow: '#ffffa5',
      brightBlue: '#93c5fd',
      brightMagenta: '#ff92df',
      brightCyan: '#a4ffff',
      brightWhite: '#ffffff',
    };
  }
  return {
    background: '#070a12',
    foreground: '#e2e8f0',
    cursor: '#60a5fa',
    cursorAccent: '#070a12',
    selectionBackground: 'rgba(59, 130, 246, 0.36)',
    black: '#0f172a',
    red: '#f87171',
    green: '#4ade80',
    yellow: '#fbbf24',
    blue: '#60a5fa',
    magenta: '#c084fc',
    cyan: '#22d3ee',
    white: '#f1f5f9',
    brightBlack: '#64748b',
    brightRed: '#fca5a5',
    brightGreen: '#86efac',
    brightYellow: '#fde68a',
    brightBlue: '#93c5fd',
    brightMagenta: '#d8b4fe',
    brightCyan: '#67e8f9',
    brightWhite: '#ffffff',
  };
}

export function TerminalPane({
  pane,
  isActive,
  onFocus,
  onDimensions,
}: {
  pane: TerminalPaneModel;
  isActive: boolean;
  onFocus: () => void;
  onDimensions: (cols: number, rows: number) => void;
}) {
  const {
    prefs,
    updatePrefs,
    updatePane,
    reconnectPane,
    sendLocalTerminalInput,
    resizeLocalTerminal,
    lastTerminalEvent,
    pushToast,
  } = usePqssh();

  const hostRef = useRef<HTMLDivElement>(null);
  const termRef = useRef<XTerm | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const searchRef = useRef<SearchAddon | null>(null);

  const lineBufferRef = useRef('');
  const historyRef = useRef<string[]>([]);
  const historyIdxRef = useRef(-1);
  const busyRef = useRef(false);
  const pinchDistRef = useRef<number | null>(null);
  const lastBannerSessionRef = useRef<string | null>(null);
  const lastSharedOutKeyRef = useRef<number>(0);
  const paneRef = useRef(pane);
  paneRef.current = pane;
  const copyOnSelectRef = useRef(prefs.copyOnSelect);
  copyOnSelectRef.current = prefs.copyOnSelect;
  const onDimensionsRef = useRef(onDimensions);
  onDimensionsRef.current = onDimensions;
  const sendLocalInputRef = useRef(sendLocalTerminalInput);
  sendLocalInputRef.current = sendLocalTerminalInput;
  const resizeLocalRef = useRef(resizeLocalTerminal);
  resizeLocalRef.current = resizeLocalTerminal;
  const lastDimsRef = useRef<{ cols: number; rows: number } | null>(null);
  const reportDims = useCallback((cols: number, rows: number) => {
    if (lastDimsRef.current?.cols === cols && lastDimsRef.current?.rows === rows) return;
    lastDimsRef.current = { cols, rows };
    onDimensionsRef.current(cols, rows);
    const cur = paneRef.current;
    if (cur.ptyMode && cur.sharedRoomId) {
      resizeLocalRef.current(cur.sharedRoomId, cols, rows);
    }
  }, []);

  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [showScrollBottom, setShowScrollBottom] = useState(false);
  const [pendingPasteText, setPendingPasteText] = useState<string | null>(null);
  const [reconnectSec, setReconnectSec] = useState<number | null>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);

  const writePrompt = useCallback((term: XTerm) => {
    const cur = paneRef.current;
    const tag = cur.sharedRoomId ? `shared:${cur.sharedRoomId}` : cur.deviceName;
    term.write(`\r\n\x1b[36m${tag}\x1b[0m \x1b[34m$\x1b[0m `);
  }, []);

  const executeLine = useCallback(
    async (rawLine: string) => {
      const term = termRef.current;
      const cur = paneRef.current;
      if (!term) return;
      const cmd = rawLine.trim();
      if (!cmd) {
        writePrompt(term);
        return;
      }

      historyRef.current = [cmd, ...historyRef.current.filter((h) => h !== cmd)].slice(0, 60);
      historyIdxRef.current = -1;

      if (cmd === 'clear') {
        term.clear();
        writePrompt(term);
        return;
      }

      if (cur.sharedRoomId && !cur.sessionId) {
        // Directly joined shared room
        try {
          await api.sendTerminalInput(cur.sharedRoomId, `${cmd}\n`);
        } catch (err) {
          const typedErr = err as Error & { pendingApproval?: PendingCommandApproval | null };
          if (typedErr.pendingApproval) {
            updatePane(cur.paneId, (p) => ({
              ...p,
              pendingApprovals: [
                typedErr.pendingApproval!,
                ...p.pendingApprovals.filter((a) => a.id !== typedErr.pendingApproval!.id),
              ],
            }));
            term.writeln(`\r\n\x1b[33m[waiting for approval]\x1b[0m ${cmd}`);
          } else {
            term.writeln(
              `\r\n\x1b[31m[error]\x1b[0m ${err instanceof Error ? err.message : 'Command failed'}`
            );
          }
        }
        writePrompt(term);
        return;
      }

      if (!cur.sessionId) {
        term.writeln('\r\n\x1b[33m[offline]\x1b[0m Not connected yet. Reconnecting…');
        writePrompt(term);
        return;
      }

      busyRef.current = true;
      try {
        if (cur.sharedAttachedPipeId && cur.sharedRoomId) {
          await api.sendPipeObserverInput(cur.sharedAttachedPipeId, cur.sharedRoomId, `${cmd}\n`);
        } else {
          const res = await api.execPipe(cur.sessionId, cmd);
          const out = res.output.replace(/\r?\n/g, '\r\n');
          if (out) {
            term.writeln(`\r\n${out}`);
          }
          if (res.exitCode !== 0) {
            term.writeln(`\x1b[33m[exit ${res.exitCode}]\x1b[0m`);
          }
        }
      } catch (err) {
        const typedErr = err as Error & { pendingApproval?: PendingCommandApproval | null };
        if (typedErr.pendingApproval) {
          updatePane(cur.paneId, (p) => ({
            ...p,
            pendingApprovals: [
              typedErr.pendingApproval!,
              ...p.pendingApprovals.filter((a) => a.id !== typedErr.pendingApproval!.id),
            ],
          }));
          term.writeln(
            `\r\n\x1b[33m[approval required]\x1b[0m Held "${cmd}" for second-operator review.`
          );
        } else {
          const msg = err instanceof Error ? err.message : 'Connection lost';
          term.writeln(`\r\n\x1b[31m[disconnected]\x1b[0m ${msg}`);
          updatePane(cur.paneId, (p) => ({
            ...p,
            status: 'reconnecting',
            errorText: msg,
          }));
        }
      } finally {
        busyRef.current = false;
        writePrompt(term);
      }
    },
    [updatePane, writePrompt]
  );

  // Initialize xterm instance once per pane mount
  useEffect(() => {
    const el = hostRef.current;
    if (!el) return;

    const term = new XTerm({
      scrollback: 10000,
      cursorBlink: true,
      allowProposedApi: true,
      fontSize: prefs.fontSize,
      fontFamily:
        prefs.fontFamily === 'JetBrains Mono Variable'
          ? '"JetBrains Mono Variable", ui-monospace, monospace'
          : 'ui-monospace, SFMono-Regular, monospace',
      theme: getXtermTheme(prefs.termTheme),
      convertEol: true,
    });

    const fit = new FitAddon();
    const search = new SearchAddon();
    const links = new WebLinksAddon();
    term.loadAddon(fit);
    term.loadAddon(search);
    term.loadAddon(links);

    term.open(el);
    try {
      const webgl = new WebglAddon();
      webgl.onContextLoss(() => webgl.dispose());
      term.loadAddon(webgl);
    } catch {
      // Fall back to xterm.js v6 built-in DOM renderer when WebGL is unavailable
    }

    fit.fit();
    reportDims(term.cols, term.rows);
    termRef.current = term;
    fitRef.current = fit;
    searchRef.current = search;

    term.writeln('\x1b[90mpqssh quantum-safe web terminal ready.\x1b[0m');

    const selDispose = term.onSelectionChange(() => {
      if (!copyOnSelectRef.current) return;
      const selected = term.getSelection();
      if (selected) {
        navigator.clipboard?.writeText(selected).catch(() => undefined);
      }
    });

    const scrollDispose = term.onScroll(() => {
      const buf = term.buffer.active;
      const atBottom = buf.viewportY >= buf.baseY - 1;
      setShowScrollBottom(!atBottom);
    });

    const dataDispose = term.onData((data) => {
      const cur = paneRef.current;
      if (cur.ptyMode && cur.sharedRoomId && !cur.sharedAttachedPipeId) {
        if (data.length > 1 && (data.includes('\n') || data.includes('\r'))) {
          const lineCount = data.split(/\r\n|\r|\n/).filter(Boolean).length;
          if (lineCount > 1) {
            setPendingPasteText(data);
            return;
          }
        }
        sendLocalInputRef.current(cur.sharedRoomId, data);
        return;
      }

      if (busyRef.current) return;

      // Multi-line paste safety check
      if (data.length > 1 && (data.includes('\n') || data.includes('\r'))) {
        const lineCount = data.split(/\r\n|\r|\n/).filter(Boolean).length;
        if (lineCount > 1) {
          setPendingPasteText(data);
          return;
        }
      }

      // Special terminal escape sequences
      if (data === '\u0003') {
        // Ctrl+C
        lineBufferRef.current = '';
        term.write('^C');
        writePrompt(term);
        return;
      }
      if (data === '\u000c') {
        // Ctrl+L
        term.clear();
        writePrompt(term);
        term.write(lineBufferRef.current);
        return;
      }
      if (data === '\x1b[A') {
        // Up arrow
        if (historyRef.current.length === 0) return;
        const nextIdx = Math.min(historyRef.current.length - 1, historyIdxRef.current + 1);
        historyIdxRef.current = nextIdx;
        const nextCmd = historyRef.current[nextIdx] ?? '';
        term.write('\b \b'.repeat(lineBufferRef.current.length));
        lineBufferRef.current = nextCmd;
        term.write(nextCmd);
        return;
      }
      if (data === '\x1b[B') {
        // Down arrow
        if (historyIdxRef.current <= 0) {
          historyIdxRef.current = -1;
          term.write('\b \b'.repeat(lineBufferRef.current.length));
          lineBufferRef.current = '';
          return;
        }
        historyIdxRef.current -= 1;
        const nextCmd = historyRef.current[historyIdxRef.current] ?? '';
        term.write('\b \b'.repeat(lineBufferRef.current.length));
        lineBufferRef.current = nextCmd;
        term.write(nextCmd);
        return;
      }
      if (data === '\r' || data === '\n') {
        const line = lineBufferRef.current;
        lineBufferRef.current = '';
        void executeLine(line);
        return;
      }
      if (data === '\x7f' || data === '\b') {
        if (lineBufferRef.current.length > 0) {
          lineBufferRef.current = lineBufferRef.current.slice(0, -1);
          term.write('\b \b');
        }
        return;
      }
      if (data === '\t') {
        const prefix = lineBufferRef.current;
        const candidates = ['pqssh-info', 'whoami', 'uname -a', 'date', 'ping', 'clear'];
        const match = candidates.find((c) => c.startsWith(prefix));
        if (match && prefix) {
          const rest = match.slice(prefix.length);
          lineBufferRef.current += rest;
          term.write(rest);
        }
        return;
      }
      // Printable characters (single or single-line paste)
      const printable = data.replace(/[\r\n\x00-\x1f\x7f]/g, '');
      if (printable) {
        lineBufferRef.current += printable;
        term.write(printable);
      }
    });

    const observer = new ResizeObserver(() => {
      try {
        fit.fit();
        reportDims(term.cols, term.rows);
      } catch {
        // ignore resize errors during unmount
      }
    });
    observer.observe(el);

    paneBridges.set(pane.paneId, {
      sendText: (text, submit = false) => {
        const cur = paneRef.current;
        if (cur.ptyMode && cur.sharedRoomId && !cur.sharedAttachedPipeId) {
          sendLocalInputRef.current(cur.sharedRoomId, submit ? `${text}\r` : text);
          term.focus();
          return;
        }
        if (submit) {
          term.write(text);
          lineBufferRef.current = '';
          void executeLine(text);
        } else {
          lineBufferRef.current += text;
          term.write(text);
        }
        term.focus();
      },
      sendRawSequence: (seq) => {
        const cur = paneRef.current;
        if (cur.ptyMode && cur.sharedRoomId && !cur.sharedAttachedPipeId) {
          sendLocalInputRef.current(cur.sharedRoomId, seq);
          term.focus();
          return;
        }
        if (seq === '\u0003') {
          lineBufferRef.current = '';
          term.write('^C');
          writePrompt(term);
        } else if (seq === '\x1b[A' || seq === '\x1b[B') {
          term.writeln('');
        } else {
          lineBufferRef.current += seq;
          term.write(seq);
        }
        term.focus();
      },
      clear: () => {
        term.clear();
        if (!paneRef.current.ptyMode) writePrompt(term);
      },
      toggleSearch: () => {
        setSearchOpen((v) => !v);
        window.setTimeout(() => searchInputRef.current?.focus(), 20);
      },
    });

    return () => {
      paneBridges.delete(pane.paneId);
      observer.disconnect();
      selDispose.dispose();
      scrollDispose.dispose();
      dataDispose.dispose();
      term.dispose();
    };
    // Intentionally initialize once per paneId
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pane.paneId]);

  // Live theme / font updates
  useEffect(() => {
    const term = termRef.current;
    const fit = fitRef.current;
    if (!term || !fit) return;
    term.options.fontSize = prefs.fontSize;
    term.options.fontFamily =
      prefs.fontFamily === 'JetBrains Mono Variable'
        ? '"JetBrains Mono Variable", ui-monospace, monospace'
        : 'ui-monospace, SFMono-Regular, monospace';
    term.options.theme = getXtermTheme(prefs.termTheme);
    fit.fit();
    reportDims(term.cols, term.rows);
  }, [prefs.fontSize, prefs.fontFamily, prefs.termTheme, prefs.ligatures, reportDims]);

  // Focus when active
  useEffect(() => {
    if (isActive) {
      fitRef.current?.fit();
      termRef.current?.focus();
    }
  }, [isActive]);

  // Ctrl+Shift+F terminal search shortcut when active
  useEffect(() => {
    if (!isActive) return;
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === 'f') {
        e.preventDefault();
        setSearchOpen(true);
        window.setTimeout(() => searchInputRef.current?.focus(), 20);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [isActive]);

  // Print connection banner when session establishes
  useEffect(() => {
    const term = termRef.current;
    if (!term || pane.status !== 'connected') return;
    const bannerKey = pane.sessionId || pane.sharedRoomId || pane.paneId;
    if (lastBannerSessionRef.current === bannerKey) return;
    lastBannerSessionRef.current = bannerKey;

    if (pane.ptyMode && pane.sharedRoomId) {
      term.writeln(
        `\r\n\x1b[32m[connected]\x1b[0m Interactive local shell active: \x1b[1m${pane.deviceName}\x1b[0m`
      );
      if (lastDimsRef.current) {
        resizeLocalRef.current(
          pane.sharedRoomId,
          lastDimsRef.current.cols,
          lastDimsRef.current.rows
        );
      }
      if (pane.initialScrollback) {
        term.write(pane.initialScrollback);
      }
      return;
    }

    term.writeln(
      `\r\n\x1b[32m[connected]\x1b[0m Quantum-safe channel ready to \x1b[1m${pane.deviceName}\x1b[0m (${pane.handshakeMs} ms)`
    );
    term.writeln(`\x1b[90m[security]\x1b[0m  ${pane.suite}`);
    if (pane.hostFingerprint) {
      term.writeln(`\x1b[90m[host-id]\x1b[0m   ${pane.hostFingerprint.slice(0, 44)}…`);
    }
    if (pane.initialScrollback) {
      term.write(pane.initialScrollback.replace(/\r?\n/g, '\r\n'));
    }
    term.writeln('\x1b[90mType a command (e.g. pqssh-info, whoami, uname -a) or pick a quick action below.\x1b[0m');
    writePrompt(term);
  }, [pane.status, pane.sessionId, pane.sharedRoomId, pane.paneId, pane.deviceName, pane.handshakeMs, pane.suite, pane.hostFingerprint, pane.initialScrollback, pane.ptyMode, writePrompt]);

  // Stream live shared room output & updates into terminal
  useEffect(() => {
    if (!lastTerminalEvent || lastTerminalEvent.nonce === lastSharedOutKeyRef.current) return;
    lastSharedOutKeyRef.current = lastTerminalEvent.nonce;
    const cur = paneRef.current;
    const term = termRef.current;

    if (
      lastTerminalEvent.kind === 'terminal:out' &&
      cur.sharedRoomId &&
      !cur.sharedAttachedPipeId &&
      lastTerminalEvent.event?.terminalId === cur.sharedRoomId
    ) {
      const raw = String(lastTerminalEvent.event.data ?? '');
      term?.write(cur.ptyMode ? raw : raw.replace(/\r?\n/g, '\r\n'));
    } else if (
      lastTerminalEvent.kind === 'pipe:term_out' &&
      cur.sharedAttachedPipeId &&
      lastTerminalEvent.pipeSessionId === cur.sharedAttachedPipeId &&
      lastTerminalEvent.event
    ) {
      const chunk = String(lastTerminalEvent.event.data ?? '').replace(/\r?\n/g, '\r\n');
      term?.write(chunk);
    } else if (
      lastTerminalEvent.kind === 'terminal:chat' &&
      cur.sharedRoomId &&
      !cur.sharedAttachedPipeId &&
      lastTerminalEvent.event
    ) {
      const chatEv = lastTerminalEvent.event as unknown as TerminalPaneModel['chatHistory'][number];
      if (chatEv.terminalId === cur.sharedRoomId) {
        updatePane(cur.paneId, (p) => ({
          ...p,
          chatHistory: p.chatHistory.some((m) => m.id === chatEv.id)
            ? p.chatHistory
            : [...p.chatHistory, chatEv].slice(-100),
        }));
      }
    } else if (
      lastTerminalEvent.kind === 'pipe:term_chat' &&
      cur.sharedAttachedPipeId &&
      lastTerminalEvent.pipeSessionId === cur.sharedAttachedPipeId &&
      lastTerminalEvent.event
    ) {
      const chatEv = lastTerminalEvent.event as unknown as TerminalPaneModel['chatHistory'][number];
      updatePane(cur.paneId, (p) => ({
        ...p,
        chatHistory: p.chatHistory.some((m) => m.id === chatEv.id)
          ? p.chatHistory
          : [...p.chatHistory, chatEv].slice(-100),
      }));
    } else if (
      (lastTerminalEvent.kind === 'terminal:approval' ||
        lastTerminalEvent.kind === 'pipe:term_approval') &&
      lastTerminalEvent.event
    ) {
      const ev = lastTerminalEvent.event as {
        terminalId?: string;
        approval?: PendingCommandApproval;
      };
      if (ev.approval && cur.sharedRoomId && ev.terminalId === cur.sharedRoomId) {
        updatePane(cur.paneId, (p) => ({
          ...p,
          pendingApprovals: [
            ev.approval!,
            ...p.pendingApprovals.filter((a) => a.id !== ev.approval!.id),
          ],
        }));
      }
    } else if (
      lastTerminalEvent.kind === 'pipe:term_presence' &&
      cur.sharedAttachedPipeId &&
      lastTerminalEvent.pipeSessionId === cur.sharedAttachedPipeId &&
      lastTerminalEvent.event
    ) {
      const obs = (lastTerminalEvent.event.observers as TerminalPaneModel['observers']) ?? [];
      updatePane(cur.paneId, (p) => ({ ...p, observers: obs }));
    } else if (
      lastTerminalEvent.kind === 'pipe:term_closed' &&
      cur.sharedAttachedPipeId &&
      lastTerminalEvent.pipeSessionId === cur.sharedAttachedPipeId
    ) {
      term?.writeln(
        `\r\n\x1b[33m[shared terminal closed]\x1b[0m ${String(lastTerminalEvent.event?.reason ?? 'Host closed live terminal')}`
      );
      updatePane(cur.paneId, (p) => ({ ...p, sharedAttachedPipeId: null, sharedRoomId: undefined }));
    }
  }, [lastTerminalEvent, updatePane]);

  // Automatic reconnect countdown on drop
  useEffect(() => {
    if (pane.status !== 'reconnecting') {
      setReconnectSec(null);
      return;
    }
    setReconnectSec(5);
    const id = window.setInterval(() => {
      setReconnectSec((prev) => {
        if (prev === null) return null;
        if (prev <= 1) {
          window.clearInterval(id);
          void reconnectPane(pane.paneId);
          return null;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(id);
  }, [pane.status, pane.paneId, reconnectPane]);

  const handleConfirmPaste = () => {
    if (!pendingPasteText || !termRef.current) return;
    const cur = paneRef.current;
    const cleanText = pendingPasteText;
    setPendingPasteText(null);
    if (cur.ptyMode && cur.sharedRoomId && !cur.sharedAttachedPipeId) {
      sendLocalInputRef.current(cur.sharedRoomId, cleanText.replace(/\r?\n/g, '\r'));
      termRef.current.focus();
      return;
    }
    const lines = cleanText.split(/\r\n|\r|\n/);
    if (lines.length <= 1) {
      lineBufferRef.current += cleanText;
      termRef.current.write(cleanText);
      return;
    }
    void (async () => {
      for (const ln of lines) {
        if (!ln.trim()) continue;
        termRef.current?.write(ln);
        await executeLine(ln);
      }
      pushToast('info', `Ran ${lines.filter((l) => l.trim()).length} pasted lines.`);
    })();
  };

  return (
    <div
      onClick={onFocus}
      onTouchStart={(e) => {
        if (e.touches.length === 2) {
          const dx = e.touches[0].clientX - e.touches[1].clientX;
          const dy = e.touches[0].clientY - e.touches[1].clientY;
          pinchDistRef.current = Math.hypot(dx, dy);
        }
      }}
      onTouchMove={(e) => {
        if (e.touches.length === 2 && pinchDistRef.current !== null) {
          const dx = e.touches[0].clientX - e.touches[1].clientX;
          const dy = e.touches[0].clientY - e.touches[1].clientY;
          const dist = Math.hypot(dx, dy);
          const diff = dist - pinchDistRef.current;
          if (Math.abs(diff) > 18) {
            const delta = diff > 0 ? 1 : -1;
            pinchDistRef.current = dist;
            updatePrefs({
              fontSize: Math.max(10, Math.min(24, prefs.fontSize + delta)),
            });
          }
        }
      }}
      onTouchEnd={() => {
        pinchDistRef.current = null;
      }}
      className={`relative flex-1 min-h-0 flex flex-col bg-term-bg overflow-hidden ${
        isActive ? 'ring-1 ring-inset ring-accent/40' : ''
      }`}
    >
      {/* Inline Connection Error / Auto-Reconnect Banner */}
      {(pane.status === 'error' || pane.status === 'reconnecting') && (
        <div className="p-2.5 bg-surface border-b border-border z-10">
          <ErrorBanner
            title={
              pane.status === 'reconnecting'
                ? `Connection dropped — reconnecting in ${reconnectSec ?? 5}s`
                : `Could not connect to ${pane.deviceName}`
            }
            reason={
              pane.errorText ||
              'Verify the remote device is online and reachable via relay or local network.'
            }
            fixLabel="Reconnect now"
            onFix={() => void reconnectPane(pane.paneId)}
          />
        </div>
      )}

      {/* Search Overlay (Ctrl+Shift+F) */}
      {searchOpen && (
        <div className="absolute top-3 right-3 z-20 flex items-center gap-1.5 bg-surface-elevated border border-border-strong rounded-lg shadow-lg px-2.5 py-1.5 text-xs">
          <Search className="w-3.5 h-3.5 text-ink-muted shrink-0" />
          <input
            ref={searchInputRef}
            type="text"
            value={searchQuery}
            onChange={(e) => {
              setSearchQuery(e.target.value);
              searchRef.current?.findNext(e.target.value);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                setSearchOpen(false);
              } else if (e.key === 'Enter') {
                if (e.shiftKey) searchRef.current?.findPrevious(searchQuery);
                else searchRef.current?.findNext(searchQuery);
              }
            }}
            placeholder="Find in terminal…"
            className="w-44 bg-transparent text-ink placeholder:text-ink-muted focus:outline-none"
          />
          <IconButton
            label="Previous match"
            size="sm"
            onClick={() => searchRef.current?.findPrevious(searchQuery)}
          >
            <ChevronUp className="w-3.5 h-3.5" />
          </IconButton>
          <IconButton
            label="Next match"
            size="sm"
            onClick={() => searchRef.current?.findNext(searchQuery)}
          >
            <ChevronDown className="w-3.5 h-3.5" />
          </IconButton>
          <IconButton label="Close search" size="sm" onClick={() => setSearchOpen(false)}>
            <X className="w-3.5 h-3.5" />
          </IconButton>
        </div>
      )}

      {/* Quick Pane Controls in top-right when search closed */}
      {!searchOpen && (
        <div className="absolute top-2 right-2 z-10 flex items-center gap-1 opacity-75 hover:opacity-100 transition-opacity">
          <IconButton
            label="Search terminal (Ctrl+Shift+F)"
            size="sm"
            onClick={() => {
              setSearchOpen(true);
              window.setTimeout(() => searchInputRef.current?.focus(), 20);
            }}
            className="bg-surface/80 backdrop-blur-xs border border-border"
          >
            <Search className="w-3.5 h-3.5" />
          </IconButton>
          <IconButton
            label="Clear terminal buffer"
            size="sm"
            onClick={() => {
              termRef.current?.clear();
              if (termRef.current && !paneRef.current.ptyMode) writePrompt(termRef.current);
            }}
            className="bg-surface/80 backdrop-blur-xs border border-border"
          >
            <Eraser className="w-3.5 h-3.5" />
          </IconButton>
          <IconButton
            label="Reconnect pane"
            size="sm"
            onClick={() => void reconnectPane(pane.paneId)}
            className="bg-surface/80 backdrop-blur-xs border border-border"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </IconButton>
        </div>
      )}

      {/* xterm.js Canvas Mount */}
      <div
        ref={hostRef}
        className="flex-1 min-h-0 w-full p-2"
        aria-label={`Terminal for ${pane.deviceName}`}
      />

      {/* Scroll to Bottom Button */}
      {showScrollBottom && (
        <button
          type="button"
          onClick={() => termRef.current?.scrollToBottom()}
          className="absolute bottom-4 right-4 z-20 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-surface-elevated border border-border-strong shadow-md text-xs font-medium text-ink hover:bg-surface cursor-pointer"
        >
          <ArrowDown className="w-3.5 h-3.5" />
          <span>Scroll to bottom</span>
        </button>
      )}

      {/* Safe Multi-line Paste Confirmation */}
      <Dialog
        open={Boolean(pendingPasteText)}
        onClose={() => setPendingPasteText(null)}
        title="Paste multiple lines into terminal?"
        description="Review the commands below before executing them one by one."
        maxWidth="max-w-lg"
      >
        <div className="space-y-4">
          <pre className="p-3 bg-term-bg text-term-fg rounded-lg font-mono text-xs max-h-52 overflow-y-auto whitespace-pre-wrap">
            {pendingPasteText}
          </pre>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setPendingPasteText(null)}>
              Cancel
            </Button>
            <Button variant="primary" onClick={handleConfirmPaste}>
              Paste &amp; Run Lines
            </Button>
          </div>
        </div>
      </Dialog>
    </div>
  );
}
