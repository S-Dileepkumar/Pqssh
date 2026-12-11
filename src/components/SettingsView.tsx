import React, { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import {
  AlertTriangle,
  KeyRound,
  Monitor,
  Moon,
  Network,
  Palette,
  Play,
  Radar,
  RotateCcw,
  Save,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import type { PqsshConfig } from '../core/types.ts';
import { api, type ComplianceResponse } from '../lib/api.ts';
import {
  usePqssh,
  type TerminalColorScheme,
  type ThemePreference,
} from '../lib/store.tsx';
import { BenchmarksPanel } from './settings/BenchmarksPanel.tsx';
import {
  Badge,
  Button,
  ErrorBanner,
  Input,
  Select,
  Skeleton,
} from './ui/index.tsx';

type SettingsSection =
  | 'appearance'
  | 'security'
  | 'twofactor'
  | 'network'
  | 'compliance';

export function SettingsView() {
  const {
    authState,
    refreshAuth,
    prefs,
    updatePrefs,
    setHealthModalOpen,
    pushToast,
  } = usePqssh();

  const [section, setSection] = useState<SettingsSection>('appearance');
  const [config, setConfig] = useState<PqsshConfig | null>(null);
  const [configPath, setConfigPath] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  const [totpSetup, setTotpSetup] = useState<{ secret: string; otpauthUri: string } | null>(null);
  const [totpQrUrl, setTotpQrUrl] = useState('');
  const [totpVerifyCode, setTotpVerifyCode] = useState('');

  const [compliance, setCompliance] = useState<ComplianceResponse | null>(null);
  const [runningSelfTest, setRunningSelfTest] = useState(false);

  const loadCompliance = async () => {
    try {
      const res = await api.getCompliance();
      setCompliance(res);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    api
      .getPolicy()
      .then((res) => {
        setConfig(res.config);
        setConfigPath(res.configPath);
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : 'Failed to load policy settings');
      });
    void loadCompliance();
  }, []);

  useEffect(() => {
    if (!totpSetup) {
      setTotpQrUrl('');
      return;
    }
    QRCode.toDataURL(totpSetup.otpauthUri, {
      margin: 1,
      width: 160,
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then((url) => setTotpQrUrl(url))
      .catch(() => setTotpQrUrl(''));
  }, [totpSetup]);

  const handleSavePolicy = async (nextConfig?: PqsshConfig) => {
    const target = nextConfig ?? config;
    if (!target) return;
    setSaving(true);
    setError('');
    try {
      const res = await api.updatePolicy(target);
      setConfig(res.config);
      await loadCompliance();
      pushToast('ok', 'Settings saved.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save settings');
    } finally {
      setSaving(false);
    }
  };

  const applyRecommendedDefaults = () => {
    if (!config) return;
    const recommended: PqsshConfig = {
      ...config,
      crypto: {
        ...config.crypto,
        primary_kem: 'x25519-ml-kem-768',
        primary_signature: 'ml-dsa-65',
        allow_hybrid: true,
        require_pqc: true,
        allow_classical_fallback: false,
      },
    };
    setConfig(recommended);
    void handleSavePolicy(recommended);
  };

  const handleRunSelfTest = async () => {
    setRunningSelfTest(true);
    setError('');
    try {
      await api.runSelfTest();
      await loadCompliance();
      pushToast('ok', 'Power-on PQC & symmetric KAT self-tests passed.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Self-test run failed');
    } finally {
      setRunningSelfTest(false);
    }
  };

  const handleStartTotp = async () => {
    setError('');
    try {
      const res = await api.enrollTotp();
      setTotpSetup(res);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Could not start 2FA enrollment';
      setError(msg);
      pushToast('err', msg);
    }
  };

  const handleConfirmTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await api.confirmTotp(totpVerifyCode);
      setTotpSetup(null);
      setTotpVerifyCode('');
      await refreshAuth();
      pushToast('ok', 'Two-factor authentication is active.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid 6-digit code');
    }
  };

  const handleDisableTotp = async () => {
    setError('');
    try {
      await api.disableTotp();
      await refreshAuth();
      pushToast('info', 'Two-factor authentication turned off.');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Could not disable 2FA';
      setError(msg);
      pushToast('err', msg);
    }
  };

  const navItems: {
    id: SettingsSection;
    label: string;
    icon: React.ReactNode;
  }[] = [
    { id: 'appearance', label: 'Appearance', icon: <Palette className="w-4 h-4" /> },
    { id: 'security', label: 'Security policy', icon: <ShieldCheck className="w-4 h-4" /> },
    { id: 'twofactor', label: 'Two-factor', icon: <KeyRound className="w-4 h-4" /> },
    { id: 'network', label: 'Network & relay', icon: <Network className="w-4 h-4" /> },
    {
      id: 'compliance',
      label: 'Compliance & self-tests',
      icon: <ShieldCheck className="w-4 h-4" />,
    },
  ];

  const classicalAllowed =
    config && (config.crypto.allow_classical_fallback || !config.crypto.require_pqc);
  const totpEnabled = Boolean(authState?.user?.totpEnabled);

  return (
    <div className="flex flex-col lg:flex-row gap-6">
      {/* Left Sub-navigation */}
      <aside className="lg:w-56 shrink-0">
        <div className="bg-surface border border-border rounded-xl p-1.5 flex lg:flex-col gap-1 overflow-x-auto">
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setSection(item.id)}
              className={`h-9 px-3 rounded-lg flex items-center gap-2.5 text-xs font-medium whitespace-nowrap transition-colors cursor-pointer ${
                section === item.id
                  ? 'bg-accent-soft text-accent'
                  : 'text-ink-secondary hover:bg-surface-muted hover:text-ink'
              }`}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 min-w-0 space-y-6">
        {error && (
          <ErrorBanner title="Settings error" reason={error} onDismiss={() => setError('')} />
        )}

        {/* 1. APPEARANCE */}
        {section === 'appearance' && (
          <div className="bg-surface border border-border rounded-xl p-6 space-y-6 text-xs">
            <div className="border-b border-border pb-4">
              <h2 className="text-base font-semibold text-ink">Appearance &amp; Terminal</h2>
              <p className="text-ink-muted mt-0.5">
                Saved automatically in your browser for this workspace.
              </p>
            </div>

            <div className="space-y-2">
              <span className="block font-medium text-ink-secondary">Workspace theme</span>
              <div className="grid grid-cols-3 gap-2 max-w-sm">
                {(
                  [
                    { id: 'dark', label: 'Dark', icon: <Moon className="w-3.5 h-3.5" /> },
                    { id: 'light', label: 'Light', icon: <Sun className="w-3.5 h-3.5" /> },
                    { id: 'system', label: 'System', icon: <Monitor className="w-3.5 h-3.5" /> },
                  ] as { id: ThemePreference; label: string; icon: React.ReactNode }[]
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => {
                      updatePrefs({ theme: opt.id });
                      pushToast('ok', `Theme set to ${opt.label}.`);
                    }}
                    className={`h-10 px-3 rounded-lg border flex items-center justify-center gap-2 font-medium cursor-pointer ${
                      prefs.theme === opt.id
                        ? 'border-accent bg-accent-soft text-accent'
                        : 'border-border-strong bg-surface hover:bg-surface-muted text-ink-secondary'
                    }`}
                  >
                    {opt.icon}
                    <span>{opt.label}</span>
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 max-w-xl">
              <Select
                label="Terminal color scheme"
                value={prefs.termTheme}
                onChange={(e) =>
                  updatePrefs({ termTheme: e.target.value as TerminalColorScheme })
                }
              >
                <option value="pqssh-dark">Obsidian Dark (Default)</option>
                <option value="pqssh-light">Paper Light</option>
                <option value="high-contrast">High Contrast (AA+)</option>
              </Select>

              <Select
                label="Terminal font family"
                value={prefs.fontFamily}
                onChange={(e) =>
                  updatePrefs({
                    fontFamily: e.target.value as typeof prefs.fontFamily,
                  })
                }
              >
                <option value="JetBrains Mono Variable">JetBrains Mono (Bundled)</option>
                <option value="ui-monospace">System Monospace</option>
              </Select>
            </div>

            <div className="max-w-sm space-y-2">
              <div className="flex items-center justify-between">
                <label htmlFor="font-size-range" className="font-medium text-ink-secondary">
                  Terminal font size
                </label>
                <span className="font-mono tabular-nums text-ink">{prefs.fontSize} px</span>
              </div>
              <input
                id="font-size-range"
                type="range"
                min={10}
                max={22}
                value={prefs.fontSize}
                onChange={(e) => updatePrefs({ fontSize: Number(e.target.value) })}
                className="w-full accent-accent"
              />
            </div>

            <div className="space-y-2.5 pt-2 border-t border-border">
              <label className="flex items-center gap-2.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={prefs.copyOnSelect}
                  onChange={(e) => updatePrefs({ copyOnSelect: e.target.checked })}
                />
                <span className="text-ink-secondary">
                  Copy text automatically when highlighting in terminal
                </span>
              </label>
              <label className="flex items-center gap-2.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={prefs.ligatures}
                  onChange={(e) => updatePrefs({ ligatures: e.target.checked })}
                />
                <span className="text-ink-secondary">Enable monospace ligatures</span>
              </label>
              <label className="flex items-center gap-2.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={prefs.bellEnabled}
                  onChange={(e) => updatePrefs({ bellEnabled: e.target.checked })}
                />
                <span className="text-ink-secondary">Enable terminal bell alerts</span>
              </label>
            </div>

            <div className="pt-2 border-t border-border flex items-center justify-between">
              <span className="text-ink-muted">Getting-started checklist</span>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => {
                  updatePrefs({ onboardingDismissed: false });
                  pushToast('info', 'Getting-started checklist restored.');
                }}
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Show checklist again</span>
              </Button>
            </div>
          </div>
        )}

        {/* 2. SECURITY POLICY */}
        {section === 'security' && (
          <div className="bg-surface border border-border rounded-xl p-6 space-y-6 text-xs">
            {!config ? (
              <div className="space-y-3">
                <Skeleton className="h-8" />
                <Skeleton className="h-8" />
              </div>
            ) : (
              <>
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-border pb-4">
                  <div>
                    <h2 className="text-base font-semibold text-ink">Security Policy</h2>
                    <p className="text-ink-muted mt-0.5">
                      Controls quantum-safe defaults saved to{' '}
                      <code className="font-mono">{configPath}</code>.
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button variant="secondary" onClick={applyRecommendedDefaults}>
                      Use Recommended Defaults
                    </Button>
                    <Button
                      variant="primary"
                      onClick={() => void handleSavePolicy()}
                      loading={saving}
                    >
                      <Save className="w-3.5 h-3.5" />
                      <span>{saving ? 'Saving…' : 'Save'}</span>
                    </Button>
                  </div>
                </div>

                {classicalAllowed && (
                  <div className="p-4 rounded-xl bg-warn-soft border border-warn/30 flex items-start gap-2.5">
                    <AlertTriangle className="w-4 h-4 text-warn shrink-0 mt-0.5" />
                    <div>
                      <p className="font-semibold text-ink">
                        Classical fallback is permitted
                      </p>
                      <p className="text-ink-secondary mt-0.5 leading-relaxed">
                        Allowing non-quantum fallback weakens protection against harvest-now-decrypt-later attacks. Click <strong>Use Recommended Defaults</strong> to lock fail-closed quantum protection.
                      </p>
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <Select
                    label="Primary Key Exchange (KEM)"
                    value={config.crypto.primary_kem}
                    onChange={(e) =>
                      setConfig({
                        ...config,
                        crypto: {
                          ...config.crypto,
                          primary_kem: e.target.value as PqsshConfig['crypto']['primary_kem'],
                        },
                      })
                    }
                  >
                    <option value="x25519-ml-kem-768">
                      Hybrid X25519 + ML-KEM-768 (Recommended)
                    </option>
                    <option value="ml-kem-768">Pure ML-KEM-768 (FIPS 203)</option>
                  </Select>

                  <Select
                    label="Primary Identity Signature"
                    value={config.crypto.primary_signature}
                    onChange={(e) =>
                      setConfig({
                        ...config,
                        crypto: {
                          ...config.crypto,
                          primary_signature: e.target
                            .value as PqsshConfig['crypto']['primary_signature'],
                        },
                      })
                    }
                  >
                    <option value="ml-dsa-65">ML-DSA-65 (FIPS 204 Lattice)</option>
                    <option value="ed25519-ml-dsa-65">
                      Ed25519 + ML-DSA-65 (Dual Composite)
                    </option>
                    <option value="slh-dsa-sha2-128s">
                      SLH-DSA-SHA2-128s (Hash-Based)
                    </option>
                  </Select>

                  <Input
                    label="Rotate session keys every (packets)"
                    type="number"
                    min={10}
                    max={1000000}
                    value={config.crypto.rekey_after_packets}
                    onChange={(e) =>
                      setConfig({
                        ...config,
                        crypto: {
                          ...config.crypto,
                          rekey_after_packets: Number(e.target.value),
                        },
                      })
                    }
                    className="font-mono"
                  />

                  <Input
                    label="Rotate session keys every (minutes)"
                    type="number"
                    min={1}
                    max={1440}
                    value={config.crypto.rekey_after_minutes}
                    onChange={(e) =>
                      setConfig({
                        ...config,
                        crypto: {
                          ...config.crypto,
                          rekey_after_minutes: Number(e.target.value),
                        },
                      })
                    }
                    className="font-mono"
                  />

                  <Input
                    label="Audit Log Retention (days)"
                    type="number"
                    min={7}
                    value={config.audit.retention_days}
                    onChange={(e) =>
                      setConfig({
                        ...config,
                        audit: { ...config.audit, retention_days: Number(e.target.value) },
                      })
                    }
                    className="font-mono"
                  />
                </div>

                <div className="space-y-3 pt-2 border-t border-border">
                  <label className="flex items-center gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={config.crypto.require_pqc}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          crypto: { ...config.crypto, require_pqc: e.target.checked },
                        })
                      }
                    />
                    <span className="font-medium text-ink">
                      Block legacy non-quantum peers (recommended fail-closed setting)
                    </span>
                  </label>

                  <label className="flex items-center gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={config.crypto.allow_hybrid}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          crypto: { ...config.crypto, allow_hybrid: e.target.checked },
                        })
                      }
                    />
                    <span className="text-ink-secondary">
                      Allow hybrid defense (X25519 + ML-KEM-768)
                    </span>
                  </label>

                  <label className="flex items-center gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={config.crypto.enforce_authorized_keys}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          crypto: {
                            ...config.crypto,
                            enforce_authorized_keys: e.target.checked,
                          },
                        })
                      }
                    />
                    <span className="text-ink-secondary">
                      Only allow keys listed in Allowed Users (strict allowlist)
                    </span>
                  </label>

                  <label className="flex items-center gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={config.crypto.allow_classical_fallback}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          crypto: {
                            ...config.crypto,
                            allow_classical_fallback: e.target.checked,
                          },
                        })
                      }
                    />
                    <span className="text-warn">
                      Allow legacy classical fallback (not recommended — logs audit exception)
                    </span>
                  </label>
                </div>
              </>
            )}
          </div>
        )}

        {/* 3. TWO-FACTOR AUTH */}
        {section === 'twofactor' && (
          <div className="bg-surface border border-border rounded-xl p-6 space-y-5 text-xs">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-border pb-4">
              <div>
                <h2 className="text-base font-semibold text-ink">
                  Two-Factor Authentication (TOTP)
                </h2>
                <p className="text-ink-muted mt-0.5">
                  Require a 6-digit code from an authenticator app on sign-in.
                </p>
              </div>
              <Badge tone={totpEnabled ? 'ok' : 'neutral'}>
                {totpEnabled ? 'Active' : 'Disabled'}
              </Badge>
            </div>

            {totpEnabled ? (
              <div className="flex items-center justify-between gap-4">
                <p className="text-ink-secondary">
                  RFC 6238 TOTP verification is protecting your operator login.
                </p>
                <Button variant="danger" onClick={() => void handleDisableTotp()}>
                  Disable 2FA
                </Button>
              </div>
            ) : !totpSetup ? (
              <div className="flex items-center justify-between gap-4">
                <p className="text-ink-secondary">
                  Works with Google Authenticator, Authy, 1Password, or any TOTP app.
                </p>
                <Button variant="primary" onClick={() => void handleStartTotp()}>
                  Enable 2FA
                </Button>
              </div>
            ) : (
              <form onSubmit={handleConfirmTotp} className="space-y-4">
                <div className="flex flex-col sm:flex-row items-center gap-5 p-4 rounded-xl bg-surface-muted border border-border">
                  {totpQrUrl && (
                    <div className="bg-white p-2 rounded-lg shrink-0">
                      <img src={totpQrUrl} alt="TOTP QR code" className="w-36 h-36" />
                    </div>
                  )}
                  <div className="space-y-2 min-w-0 flex-1">
                    <p className="font-medium text-ink">
                      Scan this QR code or enter the secret key manually:
                    </p>
                    <p className="font-mono text-ink bg-surface px-3 py-2 rounded border border-border break-all">
                      {totpSetup.secret}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-end gap-3">
                  <Input
                    label="Enter 6-digit verification code"
                    type="text"
                    inputMode="numeric"
                    pattern="[0-9]{6}"
                    required
                    value={totpVerifyCode}
                    onChange={(e) =>
                      setTotpVerifyCode(e.target.value.replace(/\D/g, '').slice(0, 6))
                    }
                    placeholder="123456"
                    className="w-40 font-mono"
                  />
                  <Button type="submit" variant="primary">
                    Verify &amp; Activate
                  </Button>
                  <Button variant="secondary" onClick={() => setTotpSetup(null)}>
                    Cancel
                  </Button>
                </div>
              </form>
            )}
          </div>
        )}

        {/* 4. NETWORK & RELAY */}
        {section === 'network' && (
          <div className="bg-surface border border-border rounded-xl p-6 space-y-6 text-xs">
            {!config ? (
              <Skeleton className="h-24" />
            ) : (
              <>
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-border pb-4">
                  <div>
                    <h2 className="text-base font-semibold text-ink">Network, Relay &amp; Privacy</h2>
                    <p className="text-ink-muted mt-0.5">
                      Configure NAT traversal and packet-padding privacy rules.
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button variant="secondary" onClick={() => setHealthModalOpen(true)}>
                      <Radar className="w-3.5 h-3.5" />
                      <span>Run Network Check</span>
                    </Button>
                    <Button
                      variant="primary"
                      onClick={() => void handleSavePolicy()}
                      loading={saving}
                    >
                      <Save className="w-3.5 h-3.5" />
                      <span>Save</span>
                    </Button>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <Input
                    label="Padding Cell Size (Bytes)"
                    type="number"
                    min={128}
                    max={16384}
                    step={128}
                    value={config.obfuscation.constant_packet_bytes}
                    onChange={(e) =>
                      setConfig({
                        ...config,
                        obfuscation: {
                          ...config.obfuscation,
                          constant_packet_bytes: Number(e.target.value),
                        },
                      })
                    }
                    className="font-mono"
                  />
                  <Input
                    label="Cover Chaff Interval (ms)"
                    type="number"
                    min={0}
                    max={60000}
                    step={500}
                    value={config.obfuscation.chaff_interval_ms}
                    onChange={(e) =>
                      setConfig({
                        ...config,
                        obfuscation: {
                          ...config.obfuscation,
                          chaff_interval_ms: Number(e.target.value),
                        },
                      })
                    }
                    className="font-mono"
                  />
                  <Input
                    label="Timing Jitter (ms)"
                    type="number"
                    min={0}
                    max={500}
                    value={config.obfuscation.timing_jitter_ms}
                    onChange={(e) =>
                      setConfig({
                        ...config,
                        obfuscation: {
                          ...config.obfuscation,
                          timing_jitter_ms: Number(e.target.value),
                        },
                      })
                    }
                    className="font-mono"
                  />
                </div>

                <div className="space-y-3 pt-2 border-t border-border">
                  <label className="flex items-center gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={config.obfuscation.enabled}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          obfuscation: {
                            ...config.obfuscation,
                            enabled: e.target.checked,
                          },
                        })
                      }
                    />
                    <span className="text-ink-secondary">
                      Hide packet sizes and typing timing with constant-size AEAD padding
                    </span>
                  </label>
                  <label className="flex items-center gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={config.nat.enable_relay}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          nat: { ...config.nat, enable_relay: e.target.checked },
                        })
                      }
                    />
                    <span className="text-ink-secondary">
                      Enable blind WebSocket relay (/pqssh-relay) for firewall traversal
                    </span>
                  </label>
                  <label className="flex items-center gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={config.nat.enable_udp_punch}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          nat: { ...config.nat, enable_udp_punch: e.target.checked },
                        })
                      }
                    />
                    <span className="text-ink-secondary">Enable STUN &amp; UDP hole-punching</span>
                  </label>
                  <label className="flex items-center gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={config.nat.require_relay_auth}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          nat: { ...config.nat, require_relay_auth: e.target.checked },
                        })
                      }
                    />
                    <span className="text-ink-secondary">
                      Require PQC proofs &amp; relay token on blind relay registration
                    </span>
                  </label>
                </div>
              </>
            )}
          </div>
        )}

        {/* 5. COMPLIANCE, SELF-TESTS & BENCHMARKS */}
        {section === 'compliance' && (
          <div className="space-y-6">
            <div className="bg-surface border border-border rounded-xl p-6 space-y-5 text-xs">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-border pb-4">
                <div>
                  <h2 className="text-base font-semibold text-ink">
                    CNSA 2.0 / NIST Posture &amp; KAT Self-Tests
                  </h2>
                  <p className="text-ink-muted mt-0.5">
                    {compliance
                      ? `${compliance.compliantCount}/${compliance.totalControls} controls passing · ${compliance.metrics.handshakesTotal} PQC handshakes · ${compliance.metrics.rejectedDowngradesTotal} downgrades blocked`
                      : 'Loading posture…'}
                  </p>
                </div>
                <Button
                  variant="primary"
                  onClick={() => void handleRunSelfTest()}
                  loading={runningSelfTest}
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>{runningSelfTest ? 'Running KATs…' : 'Run Self-Tests'}</span>
                </Button>
              </div>

              {compliance && (
                <div className="space-y-4">
                  <div className="divide-y divide-border border border-border rounded-lg">
                    {compliance.controls.map((ctrl) => (
                      <div
                        key={ctrl.id}
                        className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                      >
                        <div>
                          <span className="font-mono font-semibold text-ink">{ctrl.id}</span>
                          <span className="text-ink ml-2 font-medium">{ctrl.name}</span>
                          <span className="text-ink-muted ml-2">({ctrl.standard})</span>
                          <p className="text-ink-muted mt-0.5">{ctrl.detail}</p>
                        </div>
                        <Badge tone={ctrl.compliant ? 'ok' : 'err'}>
                          {ctrl.compliant ? 'PASS' : 'FAIL'}
                        </Badge>
                      </div>
                    ))}
                  </div>

                  {compliance.selfTest && (
                    <div className="space-y-2">
                      <p className="font-medium text-ink-secondary">
                        Power-On Known-Answer Test Matrix ({compliance.selfTest.durationMs.toFixed(1)} ms)
                      </p>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                        {compliance.selfTest.checks.map((chk) => (
                          <div
                            key={chk.name}
                            className="px-3 py-2.5 border border-border rounded-lg flex items-center justify-between gap-2 bg-surface-muted/40"
                          >
                            <div className="min-w-0">
                              <p className="font-medium text-ink truncate">{chk.name}</p>
                              <p className="text-ink-muted font-mono text-[11px] truncate">
                                {chk.standard} · {chk.detail}
                              </p>
                            </div>
                            <Badge tone={chk.passed ? 'ok' : 'err'}>
                              {chk.passed ? 'OK' : 'FAIL'}
                            </Badge>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>

            <BenchmarksPanel />
          </div>
        )}
      </div>
    </div>
  );
}
