import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  FileText,
  FolderOpen,
  Upload,
  X,
} from 'lucide-react';
import { usePqssh, type TerminalPaneModel } from '../../lib/store.tsx';
import { Button, IconButton } from '../ui/index.tsx';

export interface StagedTransfer {
  id: string;
  name: string;
  sizeBytes: number;
  direction: 'upload' | 'download';
  progress: number;
  status: 'queued' | 'cli-ready';
}

export function FilesDrawer({
  pane,
  droppedFiles,
  onClearDroppedFiles,
}: {
  pane: TerminalPaneModel;
  droppedFiles: File[];
  onClearDroppedFiles: () => void;
}) {
  const { prefs, updatePrefs, pushToast } = usePqssh();
  const [transfers, setTransfers] = useState<StagedTransfer[]>([]);
  const [copiedScp, setCopiedScp] = useState(false);

  const peer = pane.targetPeerId || pane.deviceId || 'local-daemon';
  const scpCmd = `pqssh scp operator@${peer} put ./myfile.txt remote.txt --mode relay --peer-id ${peer}`;

  // Queue files dropped onto the terminal canvas or picked manually
  useEffect(() => {
    if (droppedFiles.length === 0) return;
    const incoming: StagedTransfer[] = droppedFiles.map((f) => ({
      id: `${Date.now()}-${f.name}`,
      name: f.name,
      sizeBytes: f.size,
      direction: 'upload',
      progress: 100,
      status: 'cli-ready',
    }));
    setTransfers((prev) => [...incoming, ...prev].slice(0, 12));
    pushToast(
      'info',
      `Staged ${droppedFiles.length} file(s). Web stream upload endpoint pending — use pqssh scp below.`
    );
    onClearDroppedFiles();
  }, [droppedFiles, onClearDroppedFiles, pushToast]);

  if (!prefs.filesDrawerOpen) return null;

  const handleFileInput = (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files ?? []);
    if (files.length === 0) return;
    // TODO: requires POST /api/pipe/:id/files for streaming browser file upload over pqscp channel
    const incoming: StagedTransfer[] = files.map((f) => ({
      id: `${Date.now()}-${f.name}`,
      name: f.name,
      sizeBytes: f.size,
      direction: 'upload',
      progress: 100,
      status: 'cli-ready',
    }));
    setTransfers((prev) => [...incoming, ...prev].slice(0, 12));
    pushToast('info', `Queued ${files.length} file(s).`);
  };

  // TODO: requires GET /api/pipe/:id/files?path=... to browse and stream downloads from peer transfers directory
  const remoteSampleFiles = [
    { name: 'README.txt', sizeBytes: 1240 },
    { name: 'daemon-status.log', sizeBytes: 8420 },
  ];

  const copyScp = async () => {
    try {
      await navigator.clipboard.writeText(scpCmd);
      setCopiedScp(true);
      window.setTimeout(() => setCopiedScp(false), 2000);
    } catch {
      // ignore
    }
  };

  return (
    <aside
      aria-label="Files and pqscp transfer drawer"
      className="fixed inset-y-0 right-0 z-40 w-full max-w-sm md:static md:w-80 bg-surface border-l border-border flex flex-col shrink-0 text-xs"
    >
      <div className="h-10 px-3 border-b border-border flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2 font-semibold text-ink">
          <FolderOpen className="w-4 h-4 text-accent" />
          <span>Files (pqscp)</span>
        </div>
        <IconButton
          label="Close files drawer"
          size="sm"
          onClick={() => updatePrefs({ filesDrawerOpen: false })}
        >
          <X className="w-4 h-4" />
        </IconButton>
      </div>

      <div className="flex-1 overflow-y-auto p-4 space-y-5">
        {/* Upload dropzone */}
        <label className="block border border-dashed border-border-strong hover:border-accent rounded-xl p-4 text-center cursor-pointer bg-surface-muted/40 transition-colors">
          <Upload className="w-5 h-5 text-ink-muted mx-auto mb-1.5" />
          <p className="font-medium text-ink">Drop files onto terminal or click to stage</p>
          <p className="text-[11px] text-ink-muted mt-0.5">
            Resumable SHA-384 verified transfer via <code className="font-mono">pqscp</code>
          </p>
          <input type="file" multiple onChange={handleFileInput} className="hidden" />
        </label>

        {/* CLI pqscp helper */}
        <div className="p-3 rounded-lg bg-surface-muted border border-border space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-medium text-ink">Transfer via CLI now</span>
            <button
              type="button"
              onClick={() => void copyScp()}
              className="inline-flex items-center gap-1 text-accent hover:underline cursor-pointer"
            >
              {copiedScp ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
              <span>{copiedScp ? 'Copied' : 'Copy command'}</span>
            </button>
          </div>
          <pre className="p-2 rounded bg-term-bg text-term-fg font-mono text-[11px] overflow-x-auto">
            {scpCmd}
          </pre>
        </div>

        {/* Queued / Recent Transfers */}
        {transfers.length > 0 && (
          <div className="space-y-2">
            <p className="font-medium text-ink-secondary">Staged Transfers</p>
            <div className="space-y-2">
              {transfers.map((t) => (
                <div
                  key={t.id}
                  className="p-2.5 rounded-lg border border-border bg-surface-muted/40 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-ink truncate">{t.name}</span>
                    <span className="text-[10px] font-mono text-ink-muted shrink-0">
                      {(t.sizeBytes / 1024).toFixed(1)} KB
                    </span>
                  </div>
                  <div className="h-1.5 rounded-full bg-surface-muted overflow-hidden">
                    <div className="h-full bg-accent w-full" />
                  </div>
                  <p className="text-[10px] text-ink-muted">
                    Staged locally — run <code className="font-mono">pqssh scp put</code> to send over PQC channel.
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Confined Remote Directory Preview */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <p className="font-medium text-ink-secondary">Remote Transfer Folder</p>
            <span className="text-[10px] font-mono text-ink-muted">~/transfers</span>
          </div>
          <div className="divide-y divide-border border border-border rounded-lg">
            {remoteSampleFiles.map((f) => (
              <div
                key={f.name}
                className="px-3 py-2 flex items-center justify-between gap-2"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <FileText className="w-3.5 h-3.5 text-ink-muted shrink-0" />
                  <span className="font-mono text-ink truncate">{f.name}</span>
                </div>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() =>
                    pushToast(
                      'info',
                      `Run: pqssh scp operator@${peer} get ${f.name} ./${f.name}`
                    )
                  }
                >
                  <Download className="w-3.5 h-3.5" />
                </Button>
              </div>
            ))}
          </div>
        </div>
      </div>
    </aside>
  );
}
