import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowUp,
  Download,
  File,
  Folder,
  FolderPlus,
  Paperclip,
  RefreshCw,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { bridge } from '../bridge';
import { useT, type Lang } from '../i18n';
import type { RemoteDirEntry, SshPanelHostSummary } from '../types';

interface Props {
  lang: Lang;
  hosts: SshPanelHostSummary[];
  initialAlias?: string;
  initialPath?: string;
  onNotify: (msg: string, kind?: 'info' | 'success' | 'error') => void;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

function joinPosix(base: string, name: string): string {
  const clean = base.replace(/\/+$/, '');
  return `${clean === '' ? '' : clean}/${name}`;
}

function parentPosix(p: string): string {
  const clean = p.replace(/\/+$/, '');
  const idx = clean.lastIndexOf('/');
  return idx <= 0 ? '/' : clean.slice(0, idx);
}

export const TransferPanel: React.FC<Props> = ({ lang, hosts, initialAlias, initialPath, onNotify }) => {
  const t = useT(lang);
  const [alias, setAlias] = useState(initialAlias || hosts[0]?.alias || '');
  const [remotePath, setRemotePath] = useState(initialPath || '/');
  const [entries, setEntries] = useState<RemoteDirEntry[]>([]);
  const [loading, setLoading] = useState(false);

  // Local path upload / download helpers
  const [localUploadPath, setLocalUploadPath] = useState('');
  const [recursiveUpload, setRecursiveUpload] = useState(false);
  const [busyTransfer, setBusyTransfer] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<RemoteDirEntry | null>(null);
  const [promptDialog, setPromptDialog] = useState<{ mode: 'mkdir' | 'save_local'; remoteFull?: string; value: string } | null>(null);
  const [dialogBusy, setDialogBusy] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (initialAlias) setAlias(initialAlias);
    else if (!alias && hosts[0]) setAlias(hosts[0].alias);
  }, [initialAlias, hosts]);

  const loadDir = async (targetAlias: string, dirPath: string) => {
    if (!targetAlias) return;
    setLoading(true);
    try {
      const res = await bridge.callTool<{ path: string; entries: RemoteDirEntry[] }>('app_sftp', {
        op: 'ls',
        alias: targetAlias,
        remote_path: dirPath,
      });
      if (!res.ok || !res.data) {
        onNotify(res.error ?? 'Failed to list directory', 'error');
        return;
      }
      setRemotePath(res.data.path);
      setEntries(res.data.entries);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (alias) void loadDir(alias, remotePath);
  }, [alias]);

  const handleBrowserUpload = async (file: File) => {
    if (!alias) return;
    setBusyTransfer(true);
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let binary = '';
      for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]!);
      const b64 = btoa(binary);
      const dst = joinPosix(remotePath, file.name);
      const res = await bridge.callTool<{ bytes: number }>('app_sftp', {
        op: 'upload_base64',
        alias,
        remote_path: dst,
        content_base64: b64,
      });
      if (!res.ok) {
        onNotify(res.error ?? 'Upload failed', 'error');
        return;
      }
      onNotify(`Uploaded ${file.name} (${formatBytes(res.data?.bytes ?? file.size)})`, 'success');
      await loadDir(alias, remotePath);
    } finally {
      setBusyTransfer(false);
    }
  };

  const handleLocalUpload = async () => {
    if (!alias || !localUploadPath.trim()) return;
    setBusyTransfer(true);
    try {
      const baseName = localUploadPath.trim().replace(/[\\/]+$/, '').split(/[\\/]/).pop() || 'upload';
      const dst = joinPosix(remotePath, baseName);
      const res = await bridge.callTool<{ bytes: number; files: number }>('app_sftp', {
        op: 'upload_local',
        alias,
        local_path: localUploadPath.trim(),
        remote_path: dst,
        recursive: recursiveUpload,
      });
      if (!res.ok || !res.data) {
        onNotify(res.error ?? 'Local upload failed', 'error');
        return;
      }
      onNotify(`Uploaded ${res.data.files} file(s), ${formatBytes(res.data.bytes)}`, 'success');
      await loadDir(alias, remotePath);
    } finally {
      setBusyTransfer(false);
    }
  };

  const handleBrowserDownload = async (name: string) => {
    if (!alias) return;
    const full = joinPosix(remotePath, name);
    setBusyTransfer(true);
    try {
      const res = await bridge.callTool<{ bytes: number; content_base64: string }>('app_sftp', {
        op: 'download_base64',
        alias,
        remote_path: full,
      });
      if (!res.ok || !res.data) {
        onNotify(res.error ?? 'Download failed', 'error');
        return;
      }
      const bin = atob(res.data.content_base64);
      const arr = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) arr[i] = bin.charCodeAt(i);
      const blob = new Blob([arr]);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = name;
      a.click();
      URL.revokeObjectURL(url);
      onNotify(`Downloaded ${name} (${formatBytes(res.data.bytes)})`, 'success');
    } finally {
      setBusyTransfer(false);
    }
  };

  const handleSaveLocal = (name: string) => {
    const full = joinPosix(remotePath, name);
    setPromptDialog({ mode: 'save_local', remoteFull: full, value: '' });
  };

  const handleMkdir = () => {
    setPromptDialog({ mode: 'mkdir', value: '' });
  };

  const submitPromptDialog = async () => {
    if (!promptDialog || !promptDialog.value.trim()) return;
    setDialogBusy(true);
    try {
      if (promptDialog.mode === 'mkdir') {
        const res = await bridge.callTool('app_sftp', {
          op: 'mkdir',
          alias,
          remote_path: joinPosix(remotePath, promptDialog.value.trim()),
        });
        if (!res.ok) {
          onNotify(res.error ?? 'mkdir failed', 'error');
          return;
        }
        setPromptDialog(null);
        await loadDir(alias, remotePath);
      } else if (promptDialog.mode === 'save_local' && promptDialog.remoteFull) {
        const res = await bridge.callTool<{ bytes: number }>('app_sftp', {
          op: 'download_local',
          alias,
          remote_path: promptDialog.remoteFull,
          local_path: promptDialog.value.trim(),
        });
        if (!res.ok || !res.data) {
          onNotify(res.error ?? 'Save failed', 'error');
          return;
        }
        onNotify(`Saved ${formatBytes(res.data.bytes)} to ${promptDialog.value.trim()}`, 'success');
        setPromptDialog(null);
      }
    } finally {
      setDialogBusy(false);
    }
  };

  const handleDelete = (entry: RemoteDirEntry) => {
    setPendingDelete(entry);
  };

  const confirmDelete = async () => {
    if (!pendingDelete) return;
    const full = joinPosix(remotePath, pendingDelete.name);
    setDialogBusy(true);
    try {
      const res = await bridge.callTool('app_sftp', {
        op: 'remove',
        alias,
        remote_path: full,
        is_dir: pendingDelete.type === 'dir',
      });
      if (!res.ok) {
        onNotify(res.error ?? 'Remove failed', 'error');
        return;
      }
      setPendingDelete(null);
      await loadDir(alias, remotePath);
    } finally {
      setDialogBusy(false);
    }
  };

  const handleAttachRef = async (name?: string) => {
    const target = name ? joinPosix(remotePath, name) : remotePath;
    const status = await bridge.attachContext(`@ssh:${alias}:${target}`, `@ssh:${alias}:${target}`);
    onNotify(status === 'attached' ? t.common.attached : t.common.copied, 'success');
  };

  return (
    <div className="panel-scroll">
      <div className="toolbar">
        <select className="select" style={{ width: 180 }} value={alias} onChange={(e) => setAlias(e.target.value)}>
          {hosts.length === 0 && <option value="">{t.common.selectHost}</option>}
          {hosts.map((h) => (
            <option key={h.alias} value={h.alias}>
              {h.alias}
            </option>
          ))}
        </select>
        <input
          className="input mono"
          style={{ flex: 1, minWidth: 160 }}
          value={remotePath}
          placeholder={t.transfer.pathPlaceholder}
          onChange={(e) => setRemotePath(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void loadDir(alias, remotePath);
          }}
        />
        <button className="btn btn-primary" disabled={!alias || loading} onClick={() => void loadDir(alias, remotePath)}>
          {t.transfer.go}
        </button>
        <button
          className="btn"
          disabled={!alias || remotePath === '/'}
          onClick={() => void loadDir(alias, parentPosix(remotePath))}
        >
          <ArrowUp size={13} /> {t.transfer.parent}
        </button>
        <button className="btn" disabled={!alias} onClick={() => void handleMkdir()}>
          <FolderPlus size={13} /> {t.transfer.mkdir}
        </button>
        <button
          className="btn"
          disabled={!alias || busyTransfer}
          onClick={() => fileInputRef.current?.click()}
        >
          <Upload size={13} /> {t.transfer.uploadBrowser}
        </button>
        <input
          ref={fileInputRef}
          type="file"
          style={{ display: 'none' }}
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) void handleBrowserUpload(f);
            e.target.value = '';
          }}
        />
        <button className="btn btn-icon" disabled={!alias} onClick={() => void loadDir(alias, remotePath)}>
          <RefreshCw size={13} />
        </button>
      </div>

      {/* Host-local path upload bar */}
      <div className="card" style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
        <input
          className="input mono"
          style={{ flex: 1, minWidth: 200 }}
          placeholder={t.transfer.localPath}
          value={localUploadPath}
          onChange={(e) => setLocalUploadPath(e.target.value)}
        />
        <label style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
          <input
            type="checkbox"
            checked={recursiveUpload}
            onChange={(e) => setRecursiveUpload(e.target.checked)}
          />
          <span>{t.transfer.recursive}</span>
        </label>
        <button
          className="btn"
          disabled={!alias || !localUploadPath.trim() || busyTransfer}
          onClick={() => void handleLocalUpload()}
        >
          <Upload size={13} /> {t.transfer.uploadLocal}
        </button>
      </div>

      {loading ? (
        <div className="empty-state">{t.common.loading}</div>
      ) : entries.length === 0 ? (
        <div className="empty-state">{t.transfer.emptyDir}</div>
      ) : (
        <table className="data-table">
          <thead>
            <tr>
              <th>{t.transfer.name}</th>
              <th style={{ width: 95 }}>{t.transfer.size}</th>
              <th style={{ width: 150 }}>{t.transfer.modified}</th>
              <th style={{ width: 170 }}>{t.transfer.actions}</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((entry) => (
              <tr key={entry.name}>
                <td>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    {entry.type === 'dir' ? <Folder size={14} color="var(--text-info)" /> : <File size={14} />}
                    {entry.type === 'dir' ? (
                      <button
                        className="mono"
                        style={{
                          border: 'none',
                          background: 'transparent',
                          color: 'var(--text-info)',
                          cursor: 'pointer',
                          padding: 0,
                          fontSize: 12,
                        }}
                        onClick={() => void loadDir(alias, joinPosix(remotePath, entry.name))}
                      >
                        {entry.name}/
                      </button>
                    ) : (
                      <span className="mono">{entry.name}</span>
                    )}
                  </div>
                </td>
                <td className="mono muted">{entry.type === 'dir' ? '-' : formatBytes(entry.size)}</td>
                <td className="muted">{entry.mtimeMs ? new Date(entry.mtimeMs).toLocaleString() : '-'}</td>
                <td>
                  <div style={{ display: 'flex', gap: 4 }}>
                    {entry.type === 'file' && (
                      <>
                        <button
                          className="btn btn-sm"
                          title={t.transfer.downloadBrowser}
                          onClick={() => void handleBrowserDownload(entry.name)}
                        >
                          <Download size={12} />
                        </button>
                        <button
                          className="btn btn-sm"
                          title={t.transfer.downloadLocal}
                          onClick={() => void handleSaveLocal(entry.name)}
                        >
                          Local
                        </button>
                      </>
                    )}
                    <button
                      className="btn btn-sm btn-icon"
                      title="@ssh"
                      onClick={() => void handleAttachRef(entry.name)}
                    >
                      <Paperclip size={12} />
                    </button>
                    <button
                      className="btn btn-sm btn-icon btn-danger"
                      onClick={() => void handleDelete(entry)}
                    >
                      <Trash2 size={12} />
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {promptDialog && (
        <div className="modal-backdrop">
          <div className="modal-card" style={{ width: 'min(440px, 100%)' }}>
            <div className="modal-header">
              <span>{promptDialog.mode === 'mkdir' ? t.transfer.mkdir : t.transfer.downloadLocal}</span>
              <button className="btn btn-sm btn-icon" onClick={() => setPromptDialog(null)}>
                <X size={14} />
              </button>
            </div>
            <div className="form-field">
              <label className="form-label mono">
                {promptDialog.mode === 'mkdir' ? remotePath : promptDialog.remoteFull}
              </label>
              <input
                className="input mono"
                autoFocus
                placeholder={promptDialog.mode === 'mkdir' ? 'new-folder' : t.transfer.localPath}
                value={promptDialog.value}
                onChange={(e) => setPromptDialog({ ...promptDialog, value: e.target.value })}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void submitPromptDialog();
                }}
              />
            </div>
            <div className="modal-footer">
              <button className="btn" disabled={dialogBusy} onClick={() => setPromptDialog(null)}>
                {t.common.cancel}
              </button>
              <button
                className="btn btn-primary"
                disabled={dialogBusy || !promptDialog.value.trim()}
                onClick={() => void submitPromptDialog()}
              >
                {t.common.confirm}
              </button>
            </div>
          </div>
        </div>
      )}

      {pendingDelete && (
        <div className="modal-backdrop">
          <div className="modal-card" style={{ width: 'min(420px, 100%)' }}>
            <div className="modal-header">
              <span>{t.common.delete}</span>
              <button className="btn btn-sm btn-icon" onClick={() => setPendingDelete(null)}>
                <X size={14} />
              </button>
            </div>
            <p style={{ margin: '4px 0 0' }}>
              {t.common.delete} <strong className="mono">{joinPosix(remotePath, pendingDelete.name)}</strong>?
            </p>
            <div className="modal-footer">
              <button className="btn" disabled={dialogBusy} onClick={() => setPendingDelete(null)}>
                {t.common.cancel}
              </button>
              <button className="btn btn-danger" disabled={dialogBusy} onClick={() => void confirmDelete()}>
                {t.common.delete}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
