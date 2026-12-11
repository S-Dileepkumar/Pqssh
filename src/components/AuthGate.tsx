import React, { useState } from 'react';
import {
  ArrowLeft,
  Check,
  Copy,
  Download,
  Eye,
  EyeOff,
  HelpCircle,
  KeyRound,
  Lock,
  Moon,
  ShieldCheck,
  Sun,
  Terminal,
} from 'lucide-react';
import { api, setAuthToken, type AuthStatusResponse } from '../lib/api.ts';
import { usePqssh } from '../lib/store.tsx';
import { Button, Dialog, ErrorBanner, IconButton } from './ui/index.tsx';

interface AuthGateProps {
  initialized: boolean;
  onAuthenticated: (user: NonNullable<AuthStatusResponse['user']>) => void;
}

export function AuthGate({ initialized, onAuthenticated }: AuthGateProps) {
  const { resolvedTheme, updatePrefs } = usePqssh();

  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [totpCode, setTotpCode] = useState('');
  const [totpStep, setTotpStep] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [agentHelpOpen, setAgentHelpOpen] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const origin = typeof window !== 'undefined' ? window.location.origin : '';
  const installCmd = `curl -fsSL ${origin}/downloads/pqssh-install.sh | bash`;

  const passwordLongEnough = password.length >= 10;
  const passwordsMatch = confirmPassword.length > 0 && password === confirmPassword;

  const handleCopyInstall = async () => {
    try {
      await navigator.clipboard.writeText(installCmd);
      setCopiedCmd(true);
      window.setTimeout(() => setCopiedCmd(false), 2000);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      if (!initialized) {
        if (!passwordLongEnough) {
          throw new Error('Choose a password with at least 10 characters.');
        }
        if (password !== confirmPassword) {
          throw new Error('The two passwords do not match.');
        }
        const res = await api.setupAdmin(username.trim(), password);
        setAuthToken(res.token);
        onAuthenticated(res.user);
      } else {
        const res = await api.login(
          username.trim(),
          password,
          totpStep ? totpCode.trim() : undefined
        );
        setAuthToken(res.token);
        onAuthenticated(res.user);
      }
    } catch (err) {
      const typed = err as Error & { totpRequired?: boolean };
      if (typed.totpRequired) {
        setTotpStep(true);
        setError('');
      } else {
        setError(typed.message || 'Sign in failed. Check your username and password.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-canvas text-ink flex flex-col items-center justify-center px-4 py-10 relative">
      <div className="absolute top-4 right-4">
        <IconButton
          label={resolvedTheme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          onClick={() => updatePrefs({ theme: resolvedTheme === 'dark' ? 'light' : 'dark' })}
        >
          {resolvedTheme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
        </IconButton>
      </div>

      <div className="w-full max-w-md bg-surface border border-border-strong rounded-xl p-7 shadow-md">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-10 h-10 rounded-lg bg-accent text-accent-fg flex items-center justify-center shrink-0">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <h1 className="text-lg font-semibold text-ink tracking-tight">pqssh</h1>
            <p className="text-xs text-ink-muted">
              {!initialized
                ? 'Create your administrator account to get started'
                : totpStep
                  ? 'Enter the 6-digit verification code from your authenticator app'
                  : 'Sign in to access your terminals and devices'}
            </p>
          </div>
        </div>

        {!initialized && (
          <div className="mb-5 p-3.5 rounded-lg bg-surface-muted border border-border text-xs text-ink-secondary leading-relaxed">
            This account locks your dashboard locally and protects device access with Argon2id key derivation.
          </div>
        )}

        {error && (
          <div className="mb-5">
            <ErrorBanner
              title="Authentication could not complete"
              reason={error}
              onDismiss={() => setError('')}
            />
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          {!totpStep ? (
            <>
              <div className="space-y-1.5">
                <label htmlFor="auth-user" className="block text-xs font-medium text-ink-secondary">
                  Username
                </label>
                <input
                  id="auth-user"
                  type="text"
                  required
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full h-10 px-3 text-sm bg-surface border border-border-strong rounded-lg text-ink placeholder:text-ink-muted focus:border-accent"
                  placeholder="admin"
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="auth-pass" className="block text-xs font-medium text-ink-secondary">
                  Password
                </label>
                <div className="relative">
                  <input
                    id="auth-pass"
                    type={showPassword ? 'text' : 'password'}
                    required
                    autoComplete={initialized ? 'current-password' : 'new-password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full h-10 pl-3 pr-10 text-sm bg-surface border border-border-strong rounded-lg text-ink placeholder:text-ink-muted focus:border-accent"
                    placeholder={initialized ? 'Enter your password' : 'At least 10 characters'}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-2.5 text-ink-muted hover:text-ink p-0.5 cursor-pointer"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              {!initialized && (
                <div className="space-y-3">
                  <div className="space-y-1.5">
                    <label
                      htmlFor="auth-confirm"
                      className="block text-xs font-medium text-ink-secondary"
                    >
                      Confirm Password
                    </label>
                    <div className="relative">
                      <input
                        id="auth-confirm"
                        type={showConfirmPassword ? 'text' : 'password'}
                        required
                        autoComplete="new-password"
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        className="w-full h-10 pl-3 pr-10 text-sm bg-surface border border-border-strong rounded-lg text-ink placeholder:text-ink-muted focus:border-accent"
                        placeholder="Re-enter password"
                      />
                      <button
                        type="button"
                        onClick={() => setShowConfirmPassword((v) => !v)}
                        aria-label={
                          showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'
                        }
                        className="absolute right-2.5 top-2.5 text-ink-muted hover:text-ink p-0.5 cursor-pointer"
                      >
                        {showConfirmPassword ? (
                          <EyeOff className="w-4 h-4" />
                        ) : (
                          <Eye className="w-4 h-4" />
                        )}
                      </button>
                    </div>
                  </div>

                  <div className="text-xs space-y-1">
                    <div
                      className={`flex items-center gap-1.5 ${
                        passwordLongEnough ? 'text-ok font-medium' : 'text-ink-muted'
                      }`}
                    >
                      <Check className="w-3.5 h-3.5 shrink-0" />
                      <span>At least 10 characters</span>
                    </div>
                    <div
                      className={`flex items-center gap-1.5 ${
                        passwordsMatch ? 'text-ok font-medium' : 'text-ink-muted'
                      }`}
                    >
                      <Check className="w-3.5 h-3.5 shrink-0" />
                      <span>Passwords match</span>
                    </div>
                  </div>
                </div>
              )}
            </>
          ) : (
            <div className="space-y-3">
              <div className="space-y-1.5">
                <label htmlFor="auth-totp" className="block text-xs font-medium text-ink-secondary">
                  6-Digit Authenticator Code
                </label>
                <div className="relative">
                  <KeyRound className="w-4 h-4 text-ink-muted absolute left-3 top-3" />
                  <input
                    id="auth-totp"
                    type="text"
                    inputMode="numeric"
                    pattern="[0-9]{6}"
                    autoFocus
                    required
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    className="w-full h-10 pl-9 pr-3 text-sm font-mono tabular-nums tracking-widest bg-surface border border-border-strong rounded-lg text-ink focus:border-accent"
                    placeholder="000000"
                  />
                </div>
              </div>

              <button
                type="button"
                onClick={() => {
                  setTotpStep(false);
                  setTotpCode('');
                  setError('');
                }}
                className="inline-flex items-center gap-1.5 text-xs text-ink-muted hover:text-ink cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back to username &amp; password</span>
              </button>
            </div>
          )}

          <Button
            type="submit"
            variant="primary"
            loading={submitting}
            className="w-full h-10 text-sm"
          >
            <Lock className="w-4 h-4" />
            <span>
              {submitting
                ? 'Please wait...'
                : !initialized
                  ? 'Create Admin Account'
                  : totpStep
                    ? 'Verify & Sign In'
                    : 'Sign In'}
            </span>
          </Button>
        </form>

        <div className="mt-6 pt-4 border-t border-border flex items-center justify-between gap-2 text-xs text-ink-muted">
          <button
            type="button"
            onClick={() => setAgentHelpOpen(true)}
            className="inline-flex items-center gap-1.5 text-ink-secondary hover:text-ink cursor-pointer"
          >
            <HelpCircle className="w-3.5 h-3.5" />
            <span>How do I install the agent?</span>
          </button>
          <span className="whitespace-nowrap">Quantum-safe by default</span>
        </div>
      </div>

      <Dialog
        open={agentHelpOpen}
        onClose={() => setAgentHelpOpen(false)}
        title="Install the pqssh agent on Linux or mobile"
        description="Run this signed installer on any machine you want to connect to or observe."
        maxWidth="max-w-lg"
      >
        <div className="space-y-4 text-xs">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 font-medium text-ink">
              <Terminal className="w-3.5 h-3.5 text-ink-muted" />
              <span>One-line Linux installer (verifies SHA-384 checksums)</span>
            </div>
            <div className="flex items-center justify-between gap-2 px-3 py-2.5 bg-term-bg text-term-fg rounded-lg font-mono">
              <span className="truncate">{installCmd}</span>
              <button
                type="button"
                onClick={handleCopyInstall}
                className="inline-flex items-center gap-1 text-slate-300 hover:text-white shrink-0 whitespace-nowrap cursor-pointer"
              >
                {copiedCmd ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-ok" />
                    <span className="text-ok font-sans">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span className="font-sans">Copy</span>
                  </>
                )}
              </button>
            </div>
          </div>

          <div className="space-y-2">
            <p className="font-medium text-ink">Direct downloads</p>
            <div className="flex flex-wrap gap-2">
              <a
                href="/downloads/pqssh-install.sh"
                download="pqssh-install.sh"
                className="inline-flex items-center gap-1.5 px-3 py-2 font-medium bg-surface-muted border border-border-strong hover:bg-surface-elevated rounded-lg text-ink whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Linux Installer (.sh)</span>
              </a>
              <a
                href="/downloads/pqssh-linux.tar.gz"
                download="pqssh-linux.tar.gz"
                className="inline-flex items-center gap-1.5 px-3 py-2 font-medium bg-surface-muted border border-border-strong hover:bg-surface-elevated rounded-lg text-ink whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Linux Bundle (.tar.gz)</span>
              </a>
              <a
                href="/downloads/pqssh-mobile-agent.py"
                download="pqssh-mobile-agent.py"
                className="inline-flex items-center gap-1.5 px-3 py-2 font-medium bg-surface-muted border border-border-strong hover:bg-surface-elevated rounded-lg text-ink whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Mobile Agent (.py)</span>
              </a>
              <a
                href="/downloads/manifest.json"
                download="manifest.json"
                className="inline-flex items-center gap-1.5 px-3 py-2 font-medium bg-surface-muted border border-border-strong hover:bg-surface-elevated rounded-lg text-ink whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Checksums (.json)</span>
              </a>
            </div>
          </div>
        </div>
      </Dialog>
    </div>
  );
}
