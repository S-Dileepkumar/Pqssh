import React, { useEffect, useState } from 'react';
import { Gauge, Play } from 'lucide-react';
import { api, type BenchmarkEntry } from '../../lib/api.ts';
import { Badge, Button, ErrorBanner, Skeleton } from '../ui/index.tsx';

export function BenchmarksPanel() {
  const [benchmarks, setBenchmarks] = useState<BenchmarkEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState('');

  const loadBench = async (refresh = false) => {
    setRunning(true);
    setError('');
    try {
      const res = await api.getBenchmarks(refresh);
      setBenchmarks(res.benchmarks);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to run cryptographic benchmarks');
    } finally {
      setRunning(false);
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadBench(false);
  }, []);

  return (
    <div className="bg-surface border border-border rounded-xl p-6 space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-border pb-4">
        <div className="flex items-center gap-2.5">
          <Gauge className="w-4 h-4 text-accent" />
          <div>
            <h3 className="text-sm font-semibold text-ink">
              Cryptographic Handshake Benchmarks
            </h3>
            <p className="text-xs text-ink-muted mt-0.5">
              Measures real key encapsulation, digital signature verification, and handshake overhead on this server.
            </p>
          </div>
        </div>

        <Button
          size="sm"
          variant="secondary"
          onClick={() => void loadBench(true)}
          loading={running}
        >
          <Play className="w-3.5 h-3.5" />
          <span>{running ? 'Measuring…' : 'Re-run Benchmarks'}</span>
        </Button>
      </div>

      {error && (
        <ErrorBanner
          title="Benchmark measurement failed"
          reason={error}
          fixLabel="Retry"
          onFix={() => void loadBench(true)}
          onDismiss={() => setError('')}
        />
      )}

      {loading ? (
        <div className="space-y-2">
          <Skeleton className="h-9" />
          <Skeleton className="h-9" />
          <Skeleton className="h-9" />
        </div>
      ) : (
        <div className="overflow-x-auto border border-border rounded-lg">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-border bg-surface-muted text-ink-muted font-medium">
                <th className="py-2.5 px-4">Suite</th>
                <th className="py-2.5 px-4 text-right">KEM (ms)</th>
                <th className="py-2.5 px-4 text-right">Sign/Verify (ms)</th>
                <th className="py-2.5 px-4 text-right">Total Handshake</th>
                <th className="py-2.5 px-4 text-right">Wire Size</th>
                <th className="py-2.5 px-4 text-right">Quantum Safe</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border font-mono tabular-nums">
              {benchmarks.map((b) => (
                <tr key={b.suite} className="hover:bg-surface-muted/40">
                  <td className="py-2.5 px-4 font-sans font-medium text-ink">{b.suite}</td>
                  <td className="py-2.5 px-4 text-right text-ink-secondary">
                    {b.kemMs.toFixed(2)}
                  </td>
                  <td className="py-2.5 px-4 text-right text-ink-secondary">
                    {b.signVerifyMs.toFixed(2)}
                  </td>
                  <td className="py-2.5 px-4 text-right font-semibold text-ink">
                    {b.totalHandshakeMs.toFixed(2)} ms
                  </td>
                  <td className="py-2.5 px-4 text-right text-ink-secondary">
                    {b.wireBytes} B
                  </td>
                  <td className="py-2.5 px-4 text-right font-sans">
                    <Badge tone={b.quantumResistant ? 'ok' : 'warn'}>
                      {b.quantumResistant ? 'Quantum-Safe' : 'Classical'}
                    </Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
