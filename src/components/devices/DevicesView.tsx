import React, { useMemo, useState } from 'react';
import {
  Download,
  Laptop,
  LayoutGrid,
  List,
  Plus,
  QrCode,
  Radar,
  Search,
} from 'lucide-react';
import { usePqssh } from '../../lib/store.tsx';
import { Button, EmptyState, IconButton, Tabs } from '../ui/index.tsx';
import { DeviceGrid } from './DeviceGrid.tsx';

export function DevicesView() {
  const { devices, setAddDeviceOpen, setHealthModalOpen, openQrPairingModal } = usePqssh();
  const [filter, setFilter] = useState<'all' | 'online' | 'trusted'>('all');
  const [search, setSearch] = useState('');
  const [layout, setLayout] = useState<'grid' | 'list'>('grid');

  const filtered = useMemo(() => {
    return devices.filter((d) => {
      if (filter === 'online' && !d.online) return false;
      if (filter === 'trusted' && !d.trusted) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          d.name.toLowerCase().includes(q) ||
          d.targetPeerId.toLowerCase().includes(q) ||
          d.platform.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [devices, filter, search]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-ink">Paired Devices &amp; Agents</h2>
          <p className="text-xs text-ink-muted mt-0.5">
            Reach Linux desktops, servers, or phones behind any firewall with one click.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" onClick={() => setHealthModalOpen(true)}>
            <Radar className="w-3.5 h-3.5" />
            <span>Network Health</span>
          </Button>
          <Button variant="secondary" onClick={() => openQrPairingModal()}>
            <QrCode className="w-3.5 h-3.5" />
            <span>QR Pair</span>
          </Button>
          <Button variant="primary" onClick={() => setAddDeviceOpen(true)}>
            <Plus className="w-3.5 h-3.5" />
            <span>Add device</span>
          </Button>
        </div>
      </div>

      {/* Filter & Layout Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <Tabs
          value={filter}
          onChange={setFilter}
          items={[
            { id: 'all', label: 'All', count: devices.length },
            { id: 'online', label: 'Online', count: devices.filter((d) => d.online).length },
            { id: 'trusted', label: 'Trusted', count: devices.filter((d) => d.trusted).length },
          ]}
        />

        <div className="flex items-center gap-2">
          <div className="relative flex-1 sm:w-64">
            <Search className="w-3.5 h-3.5 text-ink-muted absolute left-3 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search device name or peer ID…"
              className="w-full h-9 pl-8 pr-3 text-xs bg-surface border border-border-strong rounded-lg text-ink placeholder:text-ink-muted"
            />
          </div>

          <div className="flex items-center gap-1 p-1 bg-surface-muted border border-border rounded-lg">
            <IconButton
              label="Grid view"
              size="sm"
              active={layout === 'grid'}
              onClick={() => setLayout('grid')}
            >
              <LayoutGrid className="w-3.5 h-3.5" />
            </IconButton>
            <IconButton
              label="List view"
              size="sm"
              active={layout === 'list'}
              onClick={() => setLayout('list')}
            >
              <List className="w-3.5 h-3.5" />
            </IconButton>
          </div>
        </div>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          icon={<Laptop className="w-5 h-5" />}
          title="No matching devices"
          description="Pair a new Linux machine or mobile device using the guided setup wizard."
          action={
            <Button variant="primary" onClick={() => setAddDeviceOpen(true)}>
              <Plus className="w-4 h-4" />
              <span>Add device</span>
            </Button>
          }
        />
      ) : (
        <DeviceGrid devices={filtered} layout={layout} />
      )}

      {/* Direct Downloads Card */}
      <div className="bg-surface border border-border rounded-xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 text-xs">
        <div>
          <h3 className="text-sm font-semibold text-ink">
            Manual Downloads &amp; Signed Checksums
          </h3>
          <p className="text-ink-muted mt-0.5">
            Every archive includes SHA-384 verification in <code className="font-mono">manifest.json</code>.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <a
            href="/downloads/pqssh-install.sh"
            download="pqssh-install.sh"
            className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-surface-muted border border-border-strong hover:border-accent text-ink font-medium whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Linux Installer (.sh)</span>
          </a>
          <a
            href="/downloads/pqssh-linux.tar.gz"
            download="pqssh-linux.tar.gz"
            className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-surface-muted border border-border-strong hover:border-accent text-ink font-medium whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Linux Bundle (.tar.gz)</span>
          </a>
          <a
            href="/downloads/pqssh-mobile-agent.py"
            download="pqssh-mobile-agent.py"
            className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-surface-muted border border-border-strong hover:border-accent text-ink font-medium whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Mobile Agent (.py)</span>
          </a>
          <a
            href="/downloads/manifest.json"
            download="manifest.json"
            className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-surface-muted border border-border-strong hover:border-accent text-ink font-medium whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Signed Manifest (.json)</span>
          </a>
        </div>
      </div>
    </div>
  );
}
