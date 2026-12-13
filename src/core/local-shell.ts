import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { SharedTerminalHub, SharedTerminalRoomSummary } from './terminal-hub.ts';

export type LocalShellKind = 'wsl' | 'bash' | 'zsh' | 'sh' | 'powershell' | 'cmd';

export interface LocalShellProfile {
  id: string;
  label: string;
  kind: LocalShellKind;
  command: string;
  args: string[];
  description: string;
  isWsl: boolean;
  available: boolean;
}

export interface LocalEnvironmentInfo {
  platform: NodeJS.Platform;
  arch: string;
  hostname: string;
  username: string;
  isWsl: boolean;
  wslDistro: string | null;
  defaultCwd: string;
  pythonPtyAvailable: boolean;
}

export interface ActiveLocalShellInfo {
  terminalId: string;
  shellId: string;
  shellLabel: string;
  command: string;
  pid: number;
  cwd: string;
  isWsl: boolean;
  ptyMode: boolean;
  startedAt: string;
}

interface InternalLocalShell {
  info: ActiveLocalShellInfo;
  child: ChildProcess;
  resizeStream: NodeJS.WritableStream | null;
  closed: boolean;
}

let cachedPythonAvailable: boolean | null = null;

export function hasPython3PtySupport(): boolean {
  if (process.platform === 'win32') return false;
  if (cachedPythonAvailable !== null) return cachedPythonAvailable;
  try {
    execFileSync('python3', ['-c', 'import pty,termios,fcntl,select'], {
      stdio: 'ignore',
      timeout: 3000,
    });
    cachedPythonAvailable = true;
  } catch {
    cachedPythonAvailable = false;
  }
  return cachedPythonAvailable;
}

export function detectWslStatus(): { isWsl: boolean; wslDistro: string | null } {
  const envDistro = process.env.WSL_DISTRO_NAME?.trim() || null;
  if (envDistro || process.env.WSL_INTEROP) {
    return { isWsl: true, wslDistro: envDistro || 'WSL' };
  }
  if (process.platform === 'linux') {
    try {
      const procVer = fs.readFileSync('/proc/version', 'utf8');
      if (/microsoft|wsl/i.test(procVer)) {
        return { isWsl: true, wslDistro: 'WSL Linux' };
      }
    } catch {
      // ignore if /proc/version unavailable
    }
  }
  return { isWsl: false, wslDistro: null };
}

function commandExists(cmd: string): boolean {
  if (path.isAbsolute(cmd)) {
    return fs.existsSync(cmd);
  }
  try {
    const checker = process.platform === 'win32' ? 'where' : 'which';
    execFileSync(checker, [cmd], { stdio: 'ignore', timeout: 2000 });
    return true;
  } catch {
    return false;
  }
}

export function detectLocalEnvironment(): LocalEnvironmentInfo {
  const { isWsl, wslDistro } = detectWslStatus();
  const home = os.homedir();
  const defaultCwd = home && fs.existsSync(home) ? home : process.cwd();
  return {
    platform: process.platform,
    arch: process.arch,
    hostname: os.hostname(),
    username: process.env.USER || process.env.USERNAME || os.userInfo().username || 'operator',
    isWsl,
    wslDistro,
    defaultCwd,
    pythonPtyAvailable: hasPython3PtySupport(),
  };
}

export function detectAvailableShells(): {
  environment: LocalEnvironmentInfo;
  shells: LocalShellProfile[];
} {
  const environment = detectLocalEnvironment();
  const shells: LocalShellProfile[] = [];

  if (process.platform === 'win32') {
    const wslAvailable = commandExists('wsl.exe');
    shells.push({
      id: 'wsl',
      label: 'WSL Terminal (Default Distro)',
      kind: 'wsl',
      command: 'wsl.exe',
      args: [],
      description: 'Windows Subsystem for Linux interactive shell (wsl.exe)',
      isWsl: true,
      available: wslAvailable,
    });

    if (wslAvailable) {
      try {
        const raw = execFileSync('wsl.exe', ['-l', '-q'], {
          encoding: 'utf16le',
          timeout: 3000,
        });
        const distros = raw
          .split(/\r?\n/)
          .map((d) => d.replace(/\0/g, '').trim())
          .filter(Boolean)
          .slice(0, 6);
        for (const distro of distros) {
          shells.push({
            id: `wsl:${distro}`,
            label: `WSL · ${distro}`,
            kind: 'wsl',
            command: 'wsl.exe',
            args: ['-d', distro],
            description: `Launch interactive WSL distribution "${distro}"`,
            isWsl: true,
            available: true,
          });
        }
      } catch {
        // ignore distro enumeration errors
      }
    }

    const psCmd = commandExists('pwsh.exe') ? 'pwsh.exe' : 'powershell.exe';
    shells.push({
      id: 'powershell',
      label: 'PowerShell',
      kind: 'powershell',
      command: psCmd,
      args: ['-NoLogo'],
      description: 'Windows PowerShell local interactive shell',
      isWsl: false,
      available: commandExists(psCmd),
    });
    shells.push({
      id: 'cmd',
      label: 'Command Prompt (cmd.exe)',
      kind: 'cmd',
      command: 'cmd.exe',
      args: [],
      description: 'Windows Command Prompt',
      isWsl: false,
      available: commandExists('cmd.exe'),
    });
  } else {
    const envShell =
      process.env.SHELL && fs.existsSync(process.env.SHELL)
        ? process.env.SHELL
        : fs.existsSync('/bin/bash')
          ? '/bin/bash'
          : '/bin/sh';
    const envBase = path.basename(envShell);

    if (environment.isWsl) {
      shells.push({
        id: 'wsl',
        label: `WSL Terminal (${environment.wslDistro || 'Linux'} · ${envBase})`,
        kind: 'wsl',
        command: envShell,
        args: ['-i'],
        description: `Native interactive WSL ${environment.wslDistro || 'Linux'} shell`,
        isWsl: true,
        available: true,
      });
    } else {
      shells.push({
        id: 'default',
        label: `Local System Terminal (${envBase})`,
        kind: envBase === 'zsh' ? 'zsh' : envBase === 'bash' ? 'bash' : 'sh',
        command: envShell,
        args: envBase === 'bash' || envBase === 'zsh' ? ['-i'] : [],
        description: `Default system shell (${envShell}) on ${environment.hostname}`,
        isWsl: false,
        available: true,
      });
    }

    const candidates: Array<{
      id: string;
      label: string;
      kind: LocalShellKind;
      paths: string[];
      args: string[];
      desc: string;
    }> = [
      {
        id: 'bash',
        label: 'GNU Bash (/bin/bash)',
        kind: 'bash',
        paths: ['/bin/bash', '/usr/bin/bash'],
        args: ['-i'],
        desc: 'Interactive GNU Bash shell',
      },
      {
        id: 'zsh',
        label: 'Zsh (/bin/zsh)',
        kind: 'zsh',
        paths: ['/bin/zsh', '/usr/bin/zsh'],
        args: ['-i'],
        desc: 'Interactive Z shell',
      },
      {
        id: 'sh',
        label: 'POSIX Shell (/bin/sh)',
        kind: 'sh',
        paths: ['/bin/sh'],
        args: ['-i'],
        desc: 'Minimal POSIX-compliant shell',
      },
    ];

    for (const c of candidates) {
      const found = c.paths.find((p) => fs.existsSync(p));
      if (found && !shells.some((s) => s.id === c.id || (s.command === found && !s.isWsl))) {
        shells.push({
          id: c.id,
          label: c.label,
          kind: c.kind,
          command: found,
          args: c.args,
          description: c.desc,
          isWsl: environment.isWsl,
          available: true,
        });
      }
    }

    // If running inside WSL with Windows interop enabled, also expose wsl.exe if present
    if (environment.isWsl && commandExists('wsl.exe')) {
      shells.push({
        id: 'wsl-exe',
        label: 'WSL Bridge (wsl.exe)',
        kind: 'wsl',
        command: 'wsl.exe',
        args: [],
        description: 'Open default WSL distribution via Windows interop wsl.exe',
        isWsl: true,
        available: true,
      });
    }
  }

  return {
    environment,
    shells: shells.filter((s) => s.available),
  };
}

const PTY_BRIDGE_SCRIPT = [
  'import fcntl, os, pty, select, signal, struct, sys, termios',
  'cols = int(sys.argv[1]); rows = int(sys.argv[2]); cmd = sys.argv[3:]',
  'pid, master = pty.fork()',
  'if pid == 0:',
  '  os.execvp(cmd[0], cmd)',
  'def set_win(r, c):',
  '  try: fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", max(4, min(500, r)), max(20, min(500, c)), 0, 0))',
  '  except Exception: pass',
  'set_win(rows, cols)',
  'watch = [0, master, 3]',
  'buf3 = b""',
  'try:',
  '  while True:',
  '    rlist, _, _ = select.select(watch, [], [])',
  '    if master in rlist:',
  '      try: data = os.read(master, 8192)',
  '      except OSError: break',
  '      if not data: break',
  '      os.write(1, data)',
  '    if 0 in rlist:',
  '      data = os.read(0, 4096)',
  '      if not data: break',
  '      os.write(master, data)',
  '    if 3 in rlist:',
  '      chunk = os.read(3, 512)',
  '      if not chunk:',
  '        watch = [f for f in watch if f != 3]',
  '      else:',
  '        buf3 += chunk',
  '        while b"\\n" in buf3:',
  '          line, buf3 = buf3.split(b"\\n", 1)',
  '          parts = line.decode("utf8", "ignore").strip().split(",")',
  '          if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():',
  '            set_win(int(parts[1]), int(parts[0]))',
  'finally:',
  '  try: os.close(master)',
  '  except Exception: pass',
  '  try:',
  '    _, st = os.waitpid(pid, 0)',
  '    sys.exit(os.waitstatus_to_exitcode(st) if hasattr(os, "waitstatus_to_exitcode") else 0)',
  '  except Exception:',
  '    sys.exit(0)',
].join('\n');

export class LocalShellManager {
  private sessions = new Map<string, InternalLocalShell>();

  constructor(private readonly terminalHub: SharedTerminalHub) {}

  public listCapabilities() {
    return detectAvailableShells();
  }

  public listActive(): ActiveLocalShellInfo[] {
    return Array.from(this.sessions.values()).map((s) => s.info);
  }

  public openLocalTerminal(params: {
    owner: string;
    shellId?: string;
    cwd?: string;
    cols?: number;
    rows?: number;
    allowObserverInput?: boolean;
  }): {
    summary: SharedTerminalRoomSummary;
    shellInfo: ActiveLocalShellInfo;
  } {
    const { environment, shells } = detectAvailableShells();
    if (shells.length === 0) {
      throw new Error('No interactive local shell is available on this host');
    }

    const chosen =
      (params.shellId ? shells.find((s) => s.id === params.shellId) : undefined) ??
      shells[0];

    if (params.shellId && !shells.some((s) => s.id === params.shellId)) {
      throw new Error(`Requested shell profile '${params.shellId}' is not available`);
    }

    let resolvedCwd = environment.defaultCwd;
    if (params.cwd && params.cwd.trim()) {
      const candidate = path.resolve(params.cwd.trim());
      if (fs.existsSync(candidate) && fs.statSync(candidate).isDirectory()) {
        resolvedCwd = candidate;
      }
    }

    const cols = Math.max(20, Math.min(400, Number(params.cols) || 100));
    const rows = Math.max(5, Math.min(200, Number(params.rows) || 30));
    const terminalId = `local_${crypto.randomBytes(4).toString('hex')}`;
    const usePty = process.platform !== 'win32' && environment.pythonPtyAvailable;

    const childEnv: NodeJS.ProcessEnv = {
      ...process.env,
      TERM: 'xterm-256color',
      COLORTERM: 'truecolor',
      PQSSH_LOCAL_TERMINAL: '1',
      PQSSH_TERMINAL_ID: terminalId,
    };

    const child = usePty
      ? spawn(
          'python3',
          ['-c', PTY_BRIDGE_SCRIPT, String(cols), String(rows), chosen.command, ...chosen.args],
          {
            cwd: resolvedCwd,
            env: childEnv,
            shell: false,
            stdio: ['pipe', 'pipe', 'pipe', 'pipe'],
          }
        )
      : spawn(chosen.command, chosen.args, {
          cwd: resolvedCwd,
          env: childEnv,
          shell: false,
          stdio: ['pipe', 'pipe', 'pipe'],
        });

    const resizeStream =
      usePty && child.stdio[3] && 'write' in child.stdio[3]
        ? (child.stdio[3] as NodeJS.WritableStream)
        : null;

    const info: ActiveLocalShellInfo = {
      terminalId,
      shellId: chosen.id,
      shellLabel: chosen.label,
      command: [chosen.command, ...chosen.args].join(' '),
      pid: child.pid ?? 0,
      cwd: resolvedCwd,
      isWsl: chosen.isWsl,
      ptyMode: true,
      startedAt: new Date().toISOString(),
    };

    const session: InternalLocalShell = {
      info,
      child,
      resizeStream,
      closed: false,
    };
    this.sessions.set(terminalId, session);

    const summary = this.terminalHub.createRoom({
      id: terminalId,
      label: chosen.label,
      owner: params.owner,
      allowObserverInput: params.allowObserverInput ?? true,
      fourEyesApproval: true,
      redactSecrets: false,
      ptyMode: true,
      shellLabel: chosen.label,
      onInput: (data) => {
        if (session.closed || child.killed || !child.stdin?.writable) return;
        const payload = usePty ? data : data.replace(/\r/g, '\n');
        child.stdin.write(payload);
      },
      onResize: (nextCols, nextRows) => {
        this.resizeLocalTerminal(terminalId, nextCols, nextRows);
      },
      onClose: () => {
        this.terminateChild(session);
      },
    });

    const emitChunk = (chunk: Buffer) => {
      if (session.closed) return;
      const text = chunk.toString('utf8');
      this.terminalHub.emitOutput(terminalId, text, 'host');
    };

    child.stdout?.on('data', emitChunk);
    child.stderr?.on('data', emitChunk);

    child.on('error', (err) => {
      if (session.closed) return;
      this.terminalHub.emitOutput(
        terminalId,
        `\r\n\x1b[31m[local-shell error]\x1b[0m ${err.message}\r\n`,
        'system'
      );
    });

    child.on('exit', (code, signal) => {
      if (session.closed) return;
      session.closed = true;
      this.sessions.delete(terminalId);
      const reason = signal
        ? `Local shell terminated by signal ${signal}`
        : `Local shell exited with status ${code ?? 0}`;
      this.terminalHub.emitOutput(terminalId, `\r\n\x1b[33m[${reason}]\x1b[0m\r\n`, 'system');
      this.terminalHub.closeRoom(terminalId, reason);
    });

    // If non-PTY pipe mode (fallback), emit an initial ready hint
    if (!usePty) {
      this.terminalHub.emitOutput(
        terminalId,
        `[${chosen.label} ready in ${resolvedCwd} — type commands and press Enter]\r\n`,
        'system'
      );
    }

    return { summary, shellInfo: info };
  }

  public resizeLocalTerminal(terminalId: string, cols: number, rows: number): boolean {
    const session = this.sessions.get(terminalId);
    if (!session || session.closed || !session.resizeStream) return false;
    const safeCols = Math.max(20, Math.min(400, Math.floor(cols)));
    const safeRows = Math.max(5, Math.min(200, Math.floor(rows)));
    try {
      session.resizeStream.write(`${safeCols},${safeRows}\n`);
      return true;
    } catch {
      return false;
    }
  }

  private terminateChild(session: InternalLocalShell): void {
    if (session.closed) return;
    session.closed = true;
    this.sessions.delete(session.info.terminalId);
    try {
      session.resizeStream?.end();
    } catch {
      // ignore
    }
    try {
      session.child.stdin?.end();
    } catch {
      // ignore
    }
    if (!session.child.killed) {
      try {
        session.child.kill('SIGTERM');
      } catch {
        // ignore
      }
      setTimeout(() => {
        if (!session.child.killed && session.child.exitCode === null) {
          try {
            session.child.kill('SIGKILL');
          } catch {
            // ignore
          }
        }
      }, 600).unref();
    }
  }

  public closeLocalTerminal(terminalId: string): boolean {
    const session = this.sessions.get(terminalId);
    if (!session) {
      const existing = this.terminalHub.getRoomSnapshot(terminalId);
      if (existing) {
        this.terminalHub.closeRoom(terminalId, 'Closed by operator');
        return true;
      }
      return false;
    }
    this.terminateChild(session);
    this.terminalHub.closeRoom(terminalId, 'Closed by operator');
    return true;
  }

  public closeAll(): void {
    for (const id of Array.from(this.sessions.keys())) {
      this.closeLocalTerminal(id);
    }
  }
}
