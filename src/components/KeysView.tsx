import React, { useCallback, useEffect, useState } from 'react';
import {
  Award,
  Check,
  Copy,
  Download,
  Key,
  Plus,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  Trash2,
} from 'lucide-react';
import type {
  AuthorizedKeyRecord,
  KnownHostRecord,
  ManagedKeyRecord,
  PqcCertificateRecord,
  PqsshCertificate,
  SignatureAlgorithm,
} from '../core/types.ts';
import { api } from '../lib/api.ts';
import {
  fingerprintEmojiCheck,
  fingerprintRandomart,
  fingerprintShort,
} from '../lib/fingerprint.ts';
import { usePqssh } from '../lib/store.tsx';
import {
  Badge,
  Button,
  ConfirmDialog,
  Dialog,
  Drawer,
  EmptyState,
  ErrorBanner,
  Input,
  Select,
  Skeleton,
  Tabs,
} from './ui/index.tsx';

type KeySection = 'mine' | 'allowed' | 'hosts' | 'passes';

function parsePrincipals(raw: string): string {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.join(', ') : String(parsed ?? '');
  } catch {
    return raw;
  }
}

export function KeysView() {
  const { refreshKnownHosts, pushToast } = usePqssh();

  const [section, setSection] = useState<KeySection>('mine');
  const [keys, setKeys] = useState<ManagedKeyRecord[]>([]);
  const [authorizedKeys, setAuthorizedKeys] = useState<AuthorizedKeyRecord[]>([]);
  const [allowlistEnforced, setAllowlistEnforced] = useState(false);
  const [knownHosts, setKnownHosts] = useState<KnownHostRecord[]>([]);
  const [certs, setCerts] = useState<PqcCertificateRecord[]>([]);
  const [caFingerprint, setCaFingerprint] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  // Slide-over form drawer
  const [createDrawer, setCreateDrawer] = useState<KeySection | null>(null);

  // Create personal key state
  const [label, setLabel] = useState('');
  const [algorithm, setAlgorithm] = useState<SignatureAlgorithm | 'ml-kem-768'>('ml-dsa-65');
  const [purpose, setPurpose] = useState<'user' | 'host' | 'kem'>('user');
  const [passphrase, setPassphrase] = useState('');

  // Rotate state
  const [rotateTarget, setRotateTarget] = useState<ManagedKeyRecord | null>(null);
  const [rotatePassphrase, setRotatePassphrase] = useState('');

  // Add allowed user state
  const [authFp, setAuthFp] = useState('');
  const [authUser, setAuthUser] = useState('*');
  const [authLabel, setAuthLabel] = useState('');
  const [authAlg, setAuthAlg] = useState<SignatureAlgorithm>('ml-dsa-65');

  // Pin host state
  const [pinTarget, setPinTarget] = useState('');
  const [pinFp, setPinFp] = useState('');
  const [pinAlg, setPinAlg] = useState<SignatureAlgorithm>('ml-dsa-65');

  // Temporary pass (cert) state
  const [certPrincipals, setCertPrincipals] = useState('operator');
  const [certTtlHours, setCertTtlHours] = useState(8);
  const [certKeyId, setCertKeyId] = useState('');
  const [certAlg, setCertAlg] = useState<SignatureAlgorithm>('ml-dsa-65');
  const [lastIssuedCert, setLastIssuedCert] = useState<PqsshCertificate | null>(null);

  // Fingerprint visual inspector & copy
  const [inspectFp, setInspectFp] = useState<{ label: string; fp: string } | null>(null);
  const [copiedFp, setCopiedFp] = useState<string | null>(null);

  // Confirm dialogs for destructive actions
  const [confirmAction, setConfirmAction] = useState<{
    title: string;
    message: string;
    label: string;
    run: () => Promise<void>;
  } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [keysRes, authRes, hostsRes, certsRes] = await Promise.all([
        api.getKeys(),
        api.getAuthorizedKeys(),
        api.getKnownHosts(),
        api.getCerts(),
      ]);
      setKeys(keysRes.keys);
      setAuthorizedKeys(authRes.authorizedKeys);
      setAllowlistEnforced(authRes.enforced);
      setKnownHosts(hostsRes.knownHosts);
      setCerts(certsRes.certs);
      setCaFingerprint(certsRes.caFingerprint);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load keys and access policy');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const copyFp = async (fp: string) => {
    try {
      await navigator.clipboard.writeText(fp);
      setCopiedFp(fp);
      window.setTimeout(() => setCopiedFp(null), 1800);
    } catch {
      // ignore
    }
  };

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await api.generateKey({
        label: label.trim(),
        algorithm,
        purpose: algorithm === 'ml-kem-768' ? 'kem' : purpose,
        passphrase,
      });
      setLabel('');
      setPassphrase('');
      setCreateDrawer(null);
      await loadAll();
      pushToast('ok', 'Created new quantum-safe key.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Key generation failed');
    }
  };

  const handleRotate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rotateTarget) return;
    setError('');
    try {
      await api.rotateKey(rotateTarget.id, rotatePassphrase);
      setRotateTarget(null);
      setRotatePassphrase('');
      await loadAll();
      pushToast('ok', 'Rotated key successfully.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Key rotation failed');
    }
  };

  const handleAllowManagedKey = async (k: ManagedKeyRecord) => {
    if (k.algorithm === 'ml-kem-768') return;
    setError('');
    try {
      await api.addAuthorizedKey({
        fingerprint: k.fingerprint,
        label: k.label,
        username: '*',
        algorithm: k.algorithm,
      });
      await loadAll();
      pushToast('ok', `Added "${k.label}" to Allowed Users.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to allowlist key');
    }
  };

  const handleAddAuthorizedKey = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await api.addAuthorizedKey({
        fingerprint: authFp.trim(),
        username: authUser.trim() || '*',
        label: authLabel.trim() || 'operator-key',
        algorithm: authAlg,
      });
      setAuthFp('');
      setAuthLabel('');
      setAuthUser('*');
      setCreateDrawer(null);
      await loadAll();
      pushToast('ok', 'User fingerprint allowlisted.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add authorized key');
    }
  };

  const handlePinHost = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await api.pinKnownHost({
        hostTarget: pinTarget.trim(),
        hostFingerprint: pinFp.trim(),
        algorithm: pinAlg,
      });
      setPinTarget('');
      setPinFp('');
      setCreateDrawer(null);
      await loadAll();
      await refreshKnownHosts();
      pushToast('ok', 'Pinned server fingerprint.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to pin host');
    }
  };

  const handleIssueCert = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      const principals = certPrincipals
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean);
      const res = await api.issueCert({
        principals,
        ttlHours: certTtlHours,
        keyId: certKeyId || undefined,
        subjectAlgorithm: certAlg,
      });
      setLastIssuedCert(res.cert);
      setCreateDrawer(null);
      await loadAll();
      pushToast('ok', `Issued ${res.cert.serial} temporary pass.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Pass issuance failed');
    }
  };

  const handleDownloadCertJson = (certJson: string, serial: string) => {
    const blob = new Blob([certJson], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${serial}.cert.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const authorizedFpSet = new Set(authorizedKeys.map((a) => a.fingerprint));

  const primaryActionLabel: Record<KeySection, string> = {
    mine: 'Create key',
    allowed: 'Allow user key',
    hosts: 'Pin server',
    passes: 'Issue temporary pass',
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-ink">Keys &amp; Access Control</h2>
          <p className="text-xs text-ink-muted mt-0.5">
            Encrypted keys, allowed users, trusted server pins, and temporary 8-hour passes.
          </p>
        </div>

        <Button variant="primary" onClick={() => setCreateDrawer(section)}>
          <Plus className="w-3.5 h-3.5" />
          <span>{primaryActionLabel[section]}</span>
        </Button>
      </div>

      {/* Segmented Sub-Navigation */}
      <div className="overflow-x-auto pb-1">
        <Tabs
          value={section}
          onChange={setSection}
          items={[
            { id: 'mine', label: 'My keys', count: keys.length },
            { id: 'allowed', label: 'Allowed users', count: authorizedKeys.length },
            { id: 'hosts', label: 'Trusted servers', count: knownHosts.length },
            {
              id: 'passes',
              label: 'Temporary passes',
              count: certs.filter((c) => c.status === 'active').length,
            },
          ]}
        />
      </div>

      {error && (
        <ErrorBanner title="Action could not complete" reason={error} onDismiss={() => setError('')} />
      )}

      {loading && keys.length === 0 ? (
        <div className="bg-surface border border-border rounded-xl p-5 space-y-3">
          <Skeleton className="h-10" />
          <Skeleton className="h-10" />
        </div>
      ) : null}

      {/* SECTION 1: MY KEYS */}
      {section === 'mine' && (
        <div className="bg-surface border border-border rounded-xl overflow-hidden">
          {keys.length === 0 ? (
            <div className="p-6">
              <EmptyState
                icon={<Key className="w-5 h-5" />}
                title="No keys saved yet"
                description="Generate your first encrypted post-quantum keypair."
                action={
                  <Button variant="primary" onClick={() => setCreateDrawer('mine')}>
                    Create key
                  </Button>
                }
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-border bg-surface-muted text-ink-muted font-medium">
                    <th className="py-3 px-4">Label &amp; Owner</th>
                    <th className="py-3 px-4">Algorithm</th>
                    <th className="py-3 px-4">Fingerprint &amp; Check</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {keys.map((k) => {
                    const isUserSigningKey =
                      k.status === 'active' &&
                      k.purpose === 'user' &&
                      k.algorithm !== 'ml-kem-768';
                    const isAllowlisted = authorizedFpSet.has(k.fingerprint);
                    return (
                      <tr key={k.id} className="hover:bg-surface-muted/40">
                        <td className="py-3 px-4">
                          <div className="font-medium text-ink">{k.label}</div>
                          <div className="font-mono text-[11px] text-ink-muted">
                            {k.owner} · {new Date(k.created_at).toLocaleDateString()}
                          </div>
                        </td>
                        <td className="py-3 px-4 font-mono text-ink-secondary whitespace-nowrap">
                          {k.algorithm} · {k.purpose}
                        </td>
                        <td className="py-3 px-4 font-mono text-ink-muted">
                          <div className="flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() => setInspectFp({ label: k.label, fp: k.fingerprint })}
                              className="hover:text-ink text-left cursor-pointer"
                              title="View visual fingerprint art"
                            >
                              {fingerprintEmojiCheck(k.fingerprint)}{' '}
                              <span className="ml-1">{fingerprintShort(k.fingerprint, 14)}</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => void copyFp(k.fingerprint)}
                              className="text-ink-muted hover:text-ink cursor-pointer"
                              title="Copy fingerprint"
                            >
                              {copiedFp === k.fingerprint ? (
                                <Check className="w-3.5 h-3.5 text-ok" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <Badge
                            tone={
                              k.status === 'active'
                                ? 'ok'
                                : k.status === 'revoked'
                                  ? 'err'
                                  : 'neutral'
                            }
                          >
                            {k.status}
                          </Badge>
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          {k.status === 'active' ? (
                            <div className="inline-flex items-center gap-1.5">
                              {isUserSigningKey && !isAllowlisted && (
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  onClick={() => void handleAllowManagedKey(k)}
                                >
                                  Allow access
                                </Button>
                              )}
                              <Button
                                size="sm"
                                variant="secondary"
                                onClick={() => setRotateTarget(k)}
                              >
                                <RefreshCw className="w-3 h-3" />
                                <span>Rotate</span>
                              </Button>
                              <Button
                                size="sm"
                                variant="danger"
                                onClick={() =>
                                  setConfirmAction({
                                    title: `Revoke key "${k.label}"?`,
                                    message:
                                      'Revoking permanently marks this key untrusted so it cannot authenticate future sessions.',
                                    label: 'Revoke Key',
                                    run: async () => {
                                      await api.revokeKey(k.id);
                                      await loadAll();
                                      pushToast('info', `Revoked key "${k.label}".`);
                                    },
                                  })
                                }
                              >
                                <ShieldOff className="w-3 h-3" />
                                <span>Revoke</span>
                              </Button>
                            </div>
                          ) : (
                            <span className="text-ink-muted">—</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* SECTION 2: ALLOWED USERS */}
      {section === 'allowed' && (
        <div className="space-y-4">
          <div className="p-3.5 rounded-xl bg-surface border border-border flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
            <span className="text-ink-secondary">
              Strict allowlist mode:{' '}
              <strong className={allowlistEnforced ? 'text-ok' : 'text-ink'}>
                {allowlistEnforced
                  ? 'Active (only keys listed below can connect)'
                  : 'Off (enable strict allowlist under Settings → Security policy)'}
              </strong>
            </span>
            <span className="font-mono text-ink-muted">
              {authorizedKeys.length} user key(s)
            </span>
          </div>

          <div className="bg-surface border border-border rounded-xl overflow-hidden">
            {authorizedKeys.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  icon={<ShieldCheck className="w-5 h-5" />}
                  title="No allowed user keys yet"
                  description="Add a teammate's public fingerprint to allow them to access your machines."
                  action={
                    <Button variant="primary" onClick={() => setCreateDrawer('allowed')}>
                      Allow user key
                    </Button>
                  }
                />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-border bg-surface-muted text-ink-muted font-medium">
                      <th className="py-3 px-4">Label</th>
                      <th className="py-3 px-4">Username</th>
                      <th className="py-3 px-4">Algorithm</th>
                      <th className="py-3 px-4">Fingerprint</th>
                      <th className="py-3 px-4 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {authorizedKeys.map((a) => (
                      <tr key={a.fingerprint} className="hover:bg-surface-muted/40">
                        <td className="py-3 px-4 font-medium text-ink">{a.label}</td>
                        <td className="py-3 px-4 font-mono text-ink-secondary">{a.username}</td>
                        <td className="py-3 px-4 font-mono text-ink-secondary">{a.algorithm}</td>
                        <td className="py-3 px-4 font-mono text-ink-muted">
                          <button
                            type="button"
                            onClick={() => setInspectFp({ label: a.label, fp: a.fingerprint })}
                            className="hover:text-ink cursor-pointer"
                          >
                            {fingerprintEmojiCheck(a.fingerprint)}{' '}
                            <span className="ml-1">{fingerprintShort(a.fingerprint, 16)}</span>
                          </button>
                        </td>
                        <td className="py-3 px-4 text-right">
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() =>
                              setConfirmAction({
                                title: `Remove "${a.label}" from Allowed Users?`,
                                message:
                                  'This user key will no longer be on the authorized allowlist.',
                                label: 'Remove User Key',
                                run: async () => {
                                  await api.removeAuthorizedKey(a.fingerprint);
                                  await loadAll();
                                  pushToast('info', 'Removed allowed user key.');
                                },
                              })
                            }
                          >
                            <Trash2 className="w-3 h-3" />
                            <span>Remove</span>
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* SECTION 3: TRUSTED SERVERS */}
      {section === 'hosts' && (
        <div className="bg-surface border border-border rounded-xl overflow-hidden">
          {knownHosts.length === 0 ? (
            <div className="p-6">
              <EmptyState
                icon={<ShieldCheck className="w-5 h-5" />}
                title="No trusted server pins yet"
                description="Pin a server fingerprint here to stop impersonation attacks before key exchange."
                action={
                  <Button variant="primary" onClick={() => setCreateDrawer('hosts')}>
                    Pin server
                  </Button>
                }
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-border bg-surface-muted text-ink-muted font-medium">
                    <th className="py-3 px-4">Target</th>
                    <th className="py-3 px-4">Algorithm</th>
                    <th className="py-3 px-4">Pinned Fingerprint</th>
                    <th className="py-3 px-4">Trusted Since</th>
                    <th className="py-3 px-4 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {knownHosts.map((h) => (
                    <tr key={h.host_target} className="hover:bg-surface-muted/40">
                      <td className="py-3 px-4 font-mono font-medium text-ink">
                        {h.host_target}
                      </td>
                      <td className="py-3 px-4 font-mono text-ink-secondary">{h.algorithm}</td>
                      <td className="py-3 px-4 font-mono text-ink-muted">
                        <button
                          type="button"
                          onClick={() =>
                            setInspectFp({ label: h.host_target, fp: h.host_fingerprint })
                          }
                          className="hover:text-ink cursor-pointer"
                        >
                          {fingerprintEmojiCheck(h.host_fingerprint)}{' '}
                          <span className="ml-1">{fingerprintShort(h.host_fingerprint, 16)}</span>
                        </button>
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-ink-muted">
                        {new Date(h.pinned_at).toLocaleDateString()}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <Button
                          size="sm"
                          variant="danger"
                          onClick={() =>
                            setConfirmAction({
                              title: `Unpin "${h.host_target}"?`,
                              message:
                                'Unpinning removes the saved SHA-384 host identity check for this server.',
                              label: 'Unpin Server',
                              run: async () => {
                                await api.removeKnownHost(h.host_target);
                                await loadAll();
                                await refreshKnownHosts();
                                pushToast('info', `Unpinned ${h.host_target}.`);
                              },
                            })
                          }
                        >
                          <Trash2 className="w-3 h-3" />
                          <span>Unpin</span>
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* SECTION 4: TEMPORARY PASSES */}
      {section === 'passes' && (
        <div className="space-y-4">
          <div className="p-3.5 rounded-xl bg-surface border border-border flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
            <span className="text-ink-muted font-mono truncate">
              CA Fingerprint: {caFingerprint || 'Initializing…'}
            </span>
            {caFingerprint && (
              <Button size="sm" variant="secondary" onClick={() => void copyFp(caFingerprint)}>
                {copiedFp === caFingerprint ? (
                  <Check className="w-3.5 h-3.5 text-ok" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                <span>Copy CA ID</span>
              </Button>
            )}
          </div>

          {lastIssuedCert && (
            <div className="p-3.5 rounded-xl bg-ok-soft border border-ok/30 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
              <span className="font-mono text-ink truncate">
                Issued {lastIssuedCert.serial} for [{lastIssuedCert.principals.join(', ')}] · expires{' '}
                {new Date(lastIssuedCert.validBefore).toLocaleString()}
              </span>
              <Button
                size="sm"
                variant="secondary"
                onClick={() =>
                  handleDownloadCertJson(
                    JSON.stringify(lastIssuedCert, null, 2),
                    lastIssuedCert.serial
                  )
                }
              >
                <Download className="w-3.5 h-3.5" />
                <span>Download .cert.json</span>
              </Button>
            </div>
          )}

          <div className="bg-surface border border-border rounded-xl overflow-hidden">
            {certs.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  icon={<Award className="w-5 h-5" />}
                  title="No temporary passes issued"
                  description="Issue short-lived 8-hour post-quantum certificates instead of static authorized keys."
                  action={
                    <Button variant="primary" onClick={() => setCreateDrawer('passes')}>
                      Issue temporary pass
                    </Button>
                  }
                />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-border bg-surface-muted text-ink-muted font-medium">
                      <th className="py-3 px-4">Serial</th>
                      <th className="py-3 px-4">Principals</th>
                      <th className="py-3 px-4">Algorithm</th>
                      <th className="py-3 px-4">Expires</th>
                      <th className="py-3 px-4">Status</th>
                      <th className="py-3 px-4 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {certs.map((c) => {
                      const expired = Date.parse(c.valid_before) < Date.now();
                      return (
                        <tr key={c.serial} className="hover:bg-surface-muted/40">
                          <td className="py-3 px-4 font-mono text-ink">{c.serial}</td>
                          <td className="py-3 px-4 font-mono text-ink-secondary">
                            {parsePrincipals(c.principals_json)}
                          </td>
                          <td className="py-3 px-4 font-mono text-ink-secondary">
                            {c.subject_algorithm}
                          </td>
                          <td className="py-3 px-4 font-mono tabular-nums text-ink-muted whitespace-nowrap">
                            {new Date(c.valid_before).toLocaleString()}
                          </td>
                          <td className="py-3 px-4">
                            <Badge
                              tone={
                                c.status === 'revoked'
                                  ? 'err'
                                  : expired
                                    ? 'neutral'
                                    : 'ok'
                              }
                            >
                              {c.status === 'revoked'
                                ? 'Revoked'
                                : expired
                                  ? 'Expired'
                                  : 'Active'}
                            </Badge>
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <Button
                                size="sm"
                                variant="secondary"
                                onClick={() => handleDownloadCertJson(c.cert_json, c.serial)}
                              >
                                <Download className="w-3 h-3" />
                                <span>JSON</span>
                              </Button>
                              {c.status === 'active' && (
                                <Button
                                  size="sm"
                                  variant="danger"
                                  onClick={() =>
                                    setConfirmAction({
                                      title: `Revoke pass ${c.serial}?`,
                                      message:
                                        'Revoking adds this serial to the signed revocation list immediately.',
                                      label: 'Revoke Pass',
                                      run: async () => {
                                        await api.revokeCert(c.serial);
                                        await loadAll();
                                        pushToast('info', `Revoked pass ${c.serial}.`);
                                      },
                                    })
                                  }
                                >
                                  Revoke
                                </Button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Slide-over Creation Drawer */}
      <Drawer
        open={Boolean(createDrawer)}
        onClose={() => setCreateDrawer(null)}
        title={createDrawer ? primaryActionLabel[createDrawer] : ''}
      >
        {createDrawer === 'mine' && (
          <form onSubmit={handleGenerate} className="space-y-4 text-xs">
            <Input
              label="Key label"
              required
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="e.g. laptop-operator-key"
            />
            <Select
              label="Algorithm"
              value={algorithm}
              onChange={(e) => {
                const alg = e.target.value as typeof algorithm;
                setAlgorithm(alg);
                if (alg === 'ml-kem-768') setPurpose('kem');
                else if (purpose === 'kem') setPurpose('user');
              }}
            >
              <option value="ml-dsa-65">ML-DSA-65 (Recommended PQC)</option>
              <option value="ed25519-ml-dsa-65">Ed25519 + ML-DSA-65 (Dual composite)</option>
              <option value="slh-dsa-sha2-128s">SLH-DSA-SHA2-128s (Hash-based)</option>
              <option value="ml-kem-768">ML-KEM-768 (Key encapsulation)</option>
            </Select>
            <Input
              label="Vault passphrase (min 8 characters)"
              type="password"
              required
              minLength={8}
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="Protects private key with Argon2id + AES-256-GCM"
            />
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="secondary" onClick={() => setCreateDrawer(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary">
                Create Key
              </Button>
            </div>
          </form>
        )}

        {createDrawer === 'allowed' && (
          <form onSubmit={handleAddAuthorizedKey} className="space-y-4 text-xs">
            <Input
              label="User key fingerprint"
              required
              value={authFp}
              onChange={(e) => setAuthFp(e.target.value)}
              placeholder="SHA384:..."
              className="font-mono"
            />
            <Input
              label="Username"
              value={authUser}
              onChange={(e) => setAuthUser(e.target.value)}
              placeholder="* or alice"
              className="font-mono"
            />
            <Input
              label="Label"
              value={authLabel}
              onChange={(e) => setAuthLabel(e.target.value)}
              placeholder="e.g. alice-laptop"
            />
            <Select
              label="Algorithm"
              value={authAlg}
              onChange={(e) => setAuthAlg(e.target.value as SignatureAlgorithm)}
            >
              <option value="ml-dsa-65">ml-dsa-65</option>
              <option value="ed25519-ml-dsa-65">ed25519-ml-dsa-65</option>
              <option value="slh-dsa-sha2-128s">slh-dsa-sha2-128s</option>
            </Select>
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="secondary" onClick={() => setCreateDrawer(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary">
                Allow User Key
              </Button>
            </div>
          </form>
        )}

        {createDrawer === 'hosts' && (
          <form onSubmit={handlePinHost} className="space-y-4 text-xs">
            <Input
              label="Server target (host:port or relay://peer)"
              required
              value={pinTarget}
              onChange={(e) => setPinTarget(e.target.value)}
              placeholder="relay://linux-1"
              className="font-mono"
            />
            <Input
              label="Pinned host fingerprint"
              required
              value={pinFp}
              onChange={(e) => setPinFp(e.target.value)}
              placeholder="SHA384:..."
              className="font-mono"
            />
            <Select
              label="Algorithm"
              value={pinAlg}
              onChange={(e) => setPinAlg(e.target.value as SignatureAlgorithm)}
            >
              <option value="ml-dsa-65">ml-dsa-65</option>
              <option value="ed25519-ml-dsa-65">ed25519-ml-dsa-65</option>
              <option value="slh-dsa-sha2-128s">slh-dsa-sha2-128s</option>
            </Select>
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="secondary" onClick={() => setCreateDrawer(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary">
                Pin Server
              </Button>
            </div>
          </form>
        )}

        {createDrawer === 'passes' && (
          <form onSubmit={handleIssueCert} className="space-y-4 text-xs">
            <Input
              label="Allowed usernames / principals (comma-separated)"
              required
              value={certPrincipals}
              onChange={(e) => setCertPrincipals(e.target.value)}
              placeholder="operator,alice"
              className="font-mono"
            />
            <Select
              label="Subject key"
              value={certKeyId}
              onChange={(e) => setCertKeyId(e.target.value)}
            >
              <option value="">Generate fresh ephemeral key</option>
              {keys
                .filter((k) => k.status === 'active' && k.algorithm !== 'ml-kem-768')
                .map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.label} ({k.algorithm})
                  </option>
                ))}
            </Select>
            <Select
              label="Subject algorithm"
              disabled={Boolean(certKeyId)}
              value={certAlg}
              onChange={(e) => setCertAlg(e.target.value as SignatureAlgorithm)}
            >
              <option value="ml-dsa-65">ml-dsa-65</option>
              <option value="ed25519-ml-dsa-65">ed25519-ml-dsa-65</option>
              <option value="slh-dsa-sha2-128s">slh-dsa-sha2-128s</option>
            </Select>
            <Input
              label="Valid for (hours)"
              type="number"
              min={1}
              max={720}
              value={certTtlHours}
              onChange={(e) => setCertTtlHours(Number(e.target.value))}
              className="font-mono"
            />
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="secondary" onClick={() => setCreateDrawer(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary">
                Issue Pass
              </Button>
            </div>
          </form>
        )}
      </Drawer>

      {/* Rotate Key Dialog */}
      <Dialog
        open={Boolean(rotateTarget)}
        onClose={() => setRotateTarget(null)}
        title={`Rotate key "${rotateTarget?.label}"`}
        description="Generates a replacement keypair encrypted with Argon2id + AES-256-GCM and marks the old key rotated."
        maxWidth="max-w-md"
      >
        <form onSubmit={handleRotate} className="space-y-4 text-xs">
          <Input
            label="New vault passphrase (min 8 chars)"
            type="password"
            required
            minLength={8}
            value={rotatePassphrase}
            onChange={(e) => setRotatePassphrase(e.target.value)}
            placeholder="Enter passphrase"
          />
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setRotateTarget(null)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary">
              Confirm Rotation
            </Button>
          </div>
        </form>
      </Dialog>

      {/* Human Fingerprint Randomart Dialog */}
      <Dialog
        open={Boolean(inspectFp)}
        onClose={() => setInspectFp(null)}
        title={`Fingerprint Check · ${inspectFp?.label}`}
        description="Compare the visual emoji signature or ASCII pattern across devices."
        maxWidth="max-w-md"
      >
        {inspectFp && (
          <div className="space-y-4 text-xs">
            <div className="p-3 rounded-lg bg-surface-muted border border-border flex items-center justify-between">
              <span className="text-ink-muted">Emoji check</span>
              <span className="text-lg">{fingerprintEmojiCheck(inspectFp.fp)}</span>
            </div>
            <pre className="p-3 rounded-lg bg-term-bg text-term-fg font-mono text-xs leading-tight w-fit mx-auto">
              {fingerprintRandomart(inspectFp.fp)}
            </pre>
            <p className="font-mono text-[11px] text-ink-secondary break-all p-2.5 rounded bg-surface-muted border border-border">
              {inspectFp.fp}
            </p>
            <div className="flex justify-end">
              <Button variant="secondary" onClick={() => void copyFp(inspectFp.fp)}>
                <Copy className="w-3.5 h-3.5" />
                <span>Copy full SHA-384</span>
              </Button>
            </div>
          </div>
        )}
      </Dialog>

      <ConfirmDialog
        open={Boolean(confirmAction)}
        onClose={() => setConfirmAction(null)}
        onConfirm={async () => {
          if (!confirmAction) return;
          setConfirmBusy(true);
          try {
            await confirmAction.run();
            setConfirmAction(null);
          } catch (err) {
            setError(err instanceof Error ? err.message : 'Action failed');
            setConfirmAction(null);
          } finally {
            setConfirmBusy(false);
          }
        }}
        title={confirmAction?.title || 'Confirm action'}
        message={confirmAction?.message || ''}
        confirmLabel={confirmAction?.label || 'Confirm'}
        loading={confirmBusy}
      />
    </div>
  );
}
