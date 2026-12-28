import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Download,
  FileInput,
  FolderOpen,
  Paperclip,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Shield,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import { bridge } from '../bridge';
import { useT, type Lang } from '../i18n';
import type {
  HostKeyPolicy,
  ImportConfigResult,
  KnownHostRecord,
  SshKeySummary,
  SshPanelHostSummary,
  TestResult,
} from '../types';

interface Props {
  lang: Lang;
  hosts: SshPanelHostSummary[];
  keys: SshKeySummary[];
  initialAlias?: string;
  onRefresh: () => Promise<void>;
  onOpenTerminal: (alias: string) => void;
  onOpenSftp: (alias: string) => void;
  onNotify: (msg: string, kind?: 'info' | 'success' | 'error') => void;
}

interface HostFormState {
  mode: 'create' | 'edit';
  alias: string;
  host: string;
  port: string;
  user: string;
  authKind: 'key' | 'password' | 'agent';
  managedKeyId: string;
  keyPath: string;
  privateKey: string;
  passphrase: string;
  clearPassphrase: boolean;
  hasPrivateKey: boolean;
  hasPassphrase: boolean;
  password: string;
  agentPath: string;
  hostKeyPolicy: HostKeyPolicy;
  proxyJump: string;
  proxyCommand: string;
  forwardAgent: boolean;
  environment: string;
  tags: string;
  location: string;
  description: string;
}

const EMPTY_FORM: HostFormState = {
  mode: 'create',
  alias: '',
  host: '',
  port: '22',
  user: 'root',
  authKind: 'key',
  managedKeyId: '',
  keyPath: '~/.ssh/id_ed25519',
  privateKey: '',
  passphrase: '',
  clearPassphrase: false,
  hasPrivateKey: false,
  hasPassphrase: false,
  password: '',
  agentPath: '',
  hostKeyPolicy: 'tofu',
  proxyJump: '',
  proxyCommand: '',
  forwardAgent: false,
  environment: '',
  tags: '',
  location: '',
  description: '',
};

export const HostsPanel: React.FC<Props> = ({
  lang,
  hosts,
  keys,
  initialAlias,
  onRefresh,
  onOpenTerminal,
  onOpenSftp,
  onNotify,
}) => {
  const t = useT(lang);
  const [search, setSearch] = useState(initialAlias ?? '');
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [testing, setTesting] = useState<Record<string, boolean>>({});
  const [testResults, setTestResults] = useState<Record<string, TestResult>>({});
  const [form, setForm] = useState<HostFormState | null>(null);
  const [saving, setSaving] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);

  // Import ~/.ssh/config dialog
  const [importOpen, setImportOpen] = useState(false);
  const [importPath, setImportPath] = useState('');
  const [importResult, setImportResult] = useState<ImportConfigResult | null>(null);
  const [importing, setImporting] = useState(false);

  // Encrypted backup dialog
  const [backupOpen, setBackupOpen] = useState(false);
  const [backupPass, setBackupPass] = useState('');
  const [backupJson, setBackupJson] = useState('');
  const [backupOverwrite, setBackupOverwrite] = useState(false);

  // Known Hosts dialog
  const [knownHostsOpen, setKnownHostsOpen] = useState(false);
  const [knownHosts, setKnownHosts] = useState<KnownHostRecord[]>([]);
  const [knownHostsLoading, setKnownHostsLoading] = useState(false);
  const [removingHostPort, setRemovingHostPort] = useState<string | null>(null);

  useEffect(() => {
    if (initialAlias) setSearch(initialAlias);
  }, [initialAlias]);

  const closeBackupModal = () => {
    setBackupOpen(false);
    setBackupPass('');
    setBackupJson('');
    setBackupOverwrite(false);
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return hosts;
    return hosts.filter(
      (h) =>
        h.alias.toLowerCase().includes(q) ||
        h.host.toLowerCase().includes(q) ||
        h.user.toLowerCase().includes(q) ||
        (h.environment?.toLowerCase().includes(q) ?? false) ||
        (h.description?.toLowerCase().includes(q) ?? false) ||
        h.tags.some((tg) => tg.toLowerCase().includes(q)),
    );
  }, [hosts, search]);

  const groups = useMemo(() => {
    const map = new Map<string, SshPanelHostSummary[]>();
    for (const h of filtered) {
      const key = h.environment?.trim() || '__ungrouped__';
      const arr = map.get(key) ?? [];
      arr.push(h);
      map.set(key, arr);
    }
    return [...map.entries()].sort(([a], [b]) => {
      if (a === '__ungrouped__') return 1;
      if (b === '__ungrouped__') return -1;
      return a.localeCompare(b);
    });
  }, [filtered]);

  const openEdit = (h: SshPanelHostSummary) => {
    // CRITICAL: never prefill default keyPath when editing a host with an inline private key,
    // otherwise saving metadata would overwrite and wipe the encrypted inline private key!
    const initialKeyPath = h.keyPath ?? (h.hasPrivateKey || h.managedKeyId ? '' : '~/.ssh/id_ed25519');
    setForm({
      mode: 'edit',
      alias: h.alias,
      host: h.host,
      port: String(h.port),
      user: h.user,
      authKind: h.auth,
      managedKeyId: h.managedKeyId ?? '',
      keyPath: initialKeyPath,
      privateKey: '',
      passphrase: '',
      clearPassphrase: false,
      hasPrivateKey: h.hasPrivateKey,
      hasPassphrase: h.hasPassphrase,
      password: '',
      agentPath: h.agentPath ?? '',
      hostKeyPolicy: h.hostKeyPolicy ?? 'tofu',
      proxyJump: h.proxyJump.join(', '),
      proxyCommand: h.proxyCommand ?? '',
      forwardAgent: h.forwardAgent,
      environment: h.environment ?? '',
      tags: h.tags.join(', '),
      location: h.location ?? '',
      description: h.description ?? '',
    });
  };

  const handleSave = async () => {
    if (!form) return;
    const rawPort = form.port.trim();
    const parsedPort = rawPort === '' ? 22 : Number(rawPort);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      onNotify(t.hosts.invalidPort, 'error');
      return;
    }

    setSaving(true);
    try {
      const auth: Record<string, unknown> = { kind: form.authKind };
      if (form.authKind === 'key') {
        if (form.managedKeyId) {
          auth.managedKeyId = form.managedKeyId;
        } else {
          // Explicitly pass empty string so switching away from a managed key unbinds it
          auth.managedKeyId = '';
          if (form.privateKey.trim() !== '') {
            auth.privateKey = form.privateKey.trim();
          } else if (form.keyPath.trim() !== '') {
            auth.keyPath = form.keyPath.trim();
          }
          if (form.clearPassphrase) {
            auth.passphrase = '';
          } else if (form.passphrase !== '') {
            auth.passphrase = form.passphrase;
          }
        }
      } else if (form.authKind === 'password') {
        if (form.password !== '') auth.password = form.password;
      } else {
        auth.agentPath = form.agentPath.trim();
      }

      const payload = {
        alias: form.alias.trim(),
        host: form.host.trim(),
        port: parsedPort,
        user: form.user.trim(),
        auth,
        hostKeyPolicy: form.hostKeyPolicy,
        proxyJump: form.proxyJump
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        proxyCommand: form.proxyCommand.trim() || null,
        forwardAgent: form.forwardAgent,
        environment: form.environment.trim(),
        tags: form.tags
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        location: form.location.trim(),
        description: form.description.trim(),
      };

      const res =
        form.mode === 'create'
          ? await bridge.callTool('app_hosts', { op: 'create', payload })
          : await bridge.callTool('app_hosts', { op: 'update', alias: form.alias, payload });

      if (!res.ok) {
        onNotify(res.error ?? 'Failed to save host', 'error');
        return;
      }
      setForm(null);
      await onRefresh();
      onNotify(`${t.common.save}: ${payload.alias}`, 'success');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = (alias: string) => {
    setPendingDelete(alias);
  };

  const confirmDelete = async () => {
    if (!pendingDelete) return;
    const alias = pendingDelete;
    setDeleting(true);
    try {
      const res = await bridge.callTool('app_hosts', { op: 'delete', alias });
      if (!res.ok) {
        onNotify(res.error ?? 'Delete failed', 'error');
        return;
      }
      setPendingDelete(null);
      await onRefresh();
      onNotify(`${t.common.delete}: ${alias}`, 'success');
    } finally {
      setDeleting(false);
    }
  };

  const handleTest = async (alias: string) => {
    setTesting((prev) => ({ ...prev, [alias]: true }));
    try {
      const res = await bridge.callTool<{ alias: string; result: TestResult }>('app_hosts', { op: 'test', alias });
      if (res.ok && res.data?.result) {
        setTestResults((prev) => ({ ...prev, [alias]: res.data!.result }));
      } else {
        setTestResults((prev) => ({ ...prev, [alias]: { ok: false, error: res.error ?? 'Error' } }));
      }
    } finally {
      setTesting((prev) => ({ ...prev, [alias]: false }));
    }
  };

  const handleTestGroup = async (aliases: string[]) => {
    const flags: Record<string, boolean> = {};
    for (const a of aliases) flags[a] = true;
    setTesting((prev) => ({ ...prev, ...flags }));
    try {
      const res = await bridge.callTool<{ results: Record<string, TestResult> }>('app_hosts', {
        op: 'test_many',
        aliases,
      });
      if (res.ok && res.data?.results) {
        setTestResults((prev) => ({ ...prev, ...res.data!.results }));
      }
    } finally {
      const done: Record<string, boolean> = {};
      for (const a of aliases) done[a] = false;
      setTesting((prev) => ({ ...prev, ...done }));
    }
  };

  const handleImportConfig = async () => {
    setImporting(true);
    try {
      const res = await bridge.callTool<ImportConfigResult>('app_hosts', {
        op: 'import_ssh_config',
        config_path: importPath.trim() || undefined,
      });
      if (!res.ok || !res.data) {
        onNotify(res.error ?? 'Import failed', 'error');
        return;
      }
      setImportResult(res.data);
      await onRefresh();
      onNotify(`${t.hosts.importedCount}: ${res.data.imported.length}`, 'success');
    } finally {
      setImporting(false);
    }
  };

  const handleExportBundle = async () => {
    const res = await bridge.callTool<{ bundle: unknown }>('app_hosts', {
      op: 'export_bundle',
      passphrase: backupPass,
    });
    if (!res.ok || !res.data) {
      onNotify(res.error ?? 'Export failed', 'error');
      return;
    }
    setBackupJson(JSON.stringify(res.data.bundle, null, 2));
    onNotify(t.common.ok, 'success');
  };

  const handleImportBundle = async () => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(backupJson);
    } catch {
      onNotify('Invalid JSON', 'error');
      return;
    }
    const res = await bridge.callTool<{ importedHosts: number; importedKeys: number }>('app_hosts', {
      op: 'import_bundle',
      bundle: parsed,
      passphrase: backupPass,
      overwrite: backupOverwrite,
    });
    if (!res.ok || !res.data) {
      onNotify(res.error ?? 'Import failed', 'error');
      return;
    }
    await onRefresh();
    onNotify(`Imported ${res.data.importedHosts} host(s), ${res.data.importedKeys} key(s)`, 'success');
    closeBackupModal();
  };

  const loadKnownHosts = async () => {
    setKnownHostsLoading(true);
    try {
      const res = await bridge.callTool<{ entries: KnownHostRecord[] }>('app_hosts', { op: 'known_hosts_list' });
      if (res.ok && res.data?.entries) {
        setKnownHosts(res.data.entries);
      } else if (!res.ok) {
        onNotify(res.error ?? 'Failed to load known hosts', 'error');
      }
    } finally {
      setKnownHostsLoading(false);
    }
  };

  const openKnownHosts = () => {
    setKnownHostsOpen(true);
    void loadKnownHosts();
  };

  const handleRemoveKnownHost = async (hostPort: string) => {
    setRemovingHostPort(hostPort);
    try {
      const res = await bridge.callTool<{ removed: boolean }>('app_hosts', {
        op: 'known_hosts_remove',
        host_port: hostPort,
      });
      if (!res.ok) {
        onNotify(res.error ?? 'Failed to remove known host', 'error');
        return;
      }
      setKnownHosts((prev) => prev.filter((item) => item.hostPort !== hostPort));
      onNotify(`${t.hosts.knownHostRemoved}: ${hostPort}`, 'success');
    } finally {
      setRemovingHostPort(null);
    }
  };

  const handleAttachRef = async (h: SshPanelHostSummary) => {
    const ref = `@ssh:${h.alias} (${h.user}@${h.host}:${h.port}${h.environment ? ` [${h.environment}]` : ''})`;
    const status = await bridge.attachContext(`@ssh:${h.alias}`, ref, {
      id: `host:${h.alias}`,
      description: `${h.user}@${h.host}:${h.port}`,
    });
    if (status === 'failed') {
      onNotify(t.common.attachFailed, 'error');
    } else {
      onNotify(status === 'attached' ? t.common.attached : t.common.copied, 'success');
    }
  };

  return (
    <div className="panel-scroll">
      <div className="toolbar">
        <input
          className="input"
          style={{ maxWidth: 260 }}
          placeholder={t.common.search}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <button className="btn btn-primary" onClick={() => setForm({ ...EMPTY_FORM })}>
          <Plus size={14} /> {t.hosts.addHost}
        </button>
        <button
          className="btn"
          onClick={() => {
            setImportResult(null);
            setImportOpen(true);
          }}
        >
          <FileInput size={14} /> {t.hosts.importConfig}
        </button>
        <button className="btn" onClick={() => setBackupOpen(true)}>
          <Download size={14} /> {t.hosts.backup}
        </button>
        <button className="btn" onClick={openKnownHosts}>
          <Shield size={14} /> {t.hosts.knownHosts}
        </button>
        <button className="btn" onClick={() => void onRefresh()}>
          <RefreshCw size={13} /> {t.common.refresh}
        </button>
      </div>

      {groups.length === 0 ? (
        <div className="empty-state">{t.common.noHosts}</div>
      ) : (
        groups.map(([envKey, items]) => {
          const isCollapsed = collapsed[envKey] === true;
          const label = envKey === '__ungrouped__' ? t.hosts.ungrouped : envKey;
          return (
            <div key={envKey} className="card">
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  marginBottom: isCollapsed ? 0 : 10,
                }}
              >
                <button
                  className="btn btn-sm"
                  style={{ border: 'none', background: 'transparent', padding: '2px 4px', fontWeight: 600 }}
                  onClick={() => setCollapsed((p) => ({ ...p, [envKey]: !p[envKey] }))}
                >
                  {isCollapsed ? <ChevronRight size={14} /> : <ChevronDown size={14} />}
                  <span>{label}</span>
                  <span className="badge">{items.length}</span>
                </button>
                <button className="btn btn-sm" onClick={() => void handleTestGroup(items.map((i) => i.alias))}>
                  <Play size={12} /> {t.hosts.testGroup}
                </button>
              </div>

              {!isCollapsed && (
                <div className="host-grid">
                  {items.map((h) => {
                    const tr = testResults[h.alias];
                    const isBusy = testing[h.alias] === true;
                    return (
                      <div key={h.alias} className="host-card">
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                          <strong className="mono" style={{ fontSize: 13 }}>
                            {h.alias}
                          </strong>
                          <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                            <span
                              className={`badge ${
                                h.effectiveGrant === 'rw'
                                  ? 'badge-success'
                                  : h.effectiveGrant === 'ro'
                                    ? 'badge-warning'
                                    : 'badge-danger'
                              }`}
                            >
                              {h.effectiveGrant ?? 'ro'}
                            </span>
                            <span className="badge">{h.auth}</span>
                            {h.hostKeyPolicy && h.hostKeyPolicy !== 'tofu' && (
                              <span className={`badge ${h.hostKeyPolicy === 'off' ? 'badge-danger' : 'badge-info'}`}>
                                hk:{h.hostKeyPolicy}
                              </span>
                            )}
                            {h.forwardAgent && (
                              <span className="badge badge-warning" title="Agent Forwarding (-A)">
                                <Shield size={10} /> -A
                              </span>
                            )}
                          </div>
                        </div>

                        <div className="mono muted" style={{ fontSize: 11.5 }}>
                          {h.user}@{h.host}:{h.port}
                        </div>

                        {(h.proxyJump.length > 0 || h.proxyCommandConfigured) && (
                          <div className="muted" style={{ fontSize: 11 }}>
                            {h.proxyJump.length > 0
                              ? `ProxyJump: ${h.proxyJump.join(' -> ')}`
                              : 'ProxyCommand configured'}
                          </div>
                        )}

                        {h.description && <div style={{ fontSize: 11.5 }}>{h.description}</div>}

                        {h.tags.length > 0 && (
                          <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                            {h.tags.map((tg) => (
                              <span key={tg} className="badge badge-info">
                                #{tg}
                              </span>
                            ))}
                          </div>
                        )}

                        {tr && (
                          <div
                            className={`badge ${tr.ok ? 'badge-success' : 'badge-danger'}`}
                            style={{ alignSelf: 'flex-start' }}
                          >
                            {tr.ok ? `${t.common.ok} · ${tr.latencyMs ?? 0}ms` : tr.error ?? t.common.failed}
                          </div>
                        )}

                        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', marginTop: 4 }}>
                          <button className="btn btn-sm btn-primary" onClick={() => onOpenTerminal(h.alias)}>
                            <Terminal size={12} /> {t.hosts.openTerminal}
                          </button>
                          <button className="btn btn-sm" onClick={() => onOpenSftp(h.alias)}>
                            <FolderOpen size={12} /> {t.hosts.openSftp}
                          </button>
                          <button className="btn btn-sm" disabled={isBusy} onClick={() => void handleTest(h.alias)}>
                            {isBusy ? t.common.testing : t.common.test}
                          </button>
                          <button
                            className="btn btn-sm btn-icon"
                            title={t.hosts.attachRef}
                            onClick={() => void handleAttachRef(h)}
                          >
                            <Paperclip size={12} />
                          </button>
                          <button className="btn btn-sm btn-icon" title={t.common.edit} onClick={() => openEdit(h)}>
                            <Pencil size={12} />
                          </button>
                          <button
                            className="btn btn-sm btn-icon btn-danger"
                            title={t.common.delete}
                            onClick={() => void handleDelete(h.alias)}
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })
      )}

      {/* Host Create / Edit Modal */}
      {form && (
        <div className="modal-backdrop">
          <div className="modal-card">
            <div className="modal-header">
              <span>{form.mode === 'create' ? t.hosts.addHost : `${t.common.edit}: ${form.alias}`}</span>
              <button className="btn btn-sm btn-icon" onClick={() => setForm(null)}>
                <X size={14} />
              </button>
            </div>
            <div className="form-grid">
              <div className="form-field">
                <label className="form-label">{t.hosts.alias} *</label>
                <input
                  className="input mono"
                  disabled={form.mode === 'edit'}
                  value={form.alias}
                  onChange={(e) => setForm({ ...form, alias: e.target.value })}
                  placeholder="prod-web-01"
                />
              </div>
              <div className="form-field">
                <label className="form-label">{t.hosts.host} *</label>
                <input
                  className="input mono"
                  value={form.host}
                  onChange={(e) => setForm({ ...form, host: e.target.value })}
                  placeholder="10.0.1.20"
                />
              </div>
              <div className="form-field">
                <label className="form-label">{t.hosts.user} *</label>
                <input
                  className="input mono"
                  value={form.user}
                  onChange={(e) => setForm({ ...form, user: e.target.value })}
                />
              </div>
              <div className="form-field">
                <label className="form-label">{t.hosts.port}</label>
                <input
                  className="input mono"
                  type="number"
                  value={form.port}
                  onChange={(e) => setForm({ ...form, port: e.target.value })}
                />
              </div>

              <div className="form-field full">
                <label className="form-label">{t.hosts.authKind}</label>
                <select
                  className="select"
                  value={form.authKind}
                  onChange={(e) => setForm({ ...form, authKind: e.target.value as 'key' | 'password' | 'agent' })}
                >
                  <option value="key">{t.hosts.authKey}</option>
                  <option value="password">{t.hosts.authPassword}</option>
                  <option value="agent">{t.hosts.authAgent}</option>
                </select>
              </div>

              {form.authKind === 'key' && (
                <>
                  <div className="form-field full">
                    <label className="form-label">{t.hosts.managedKey}</label>
                    <select
                      className="select"
                      value={form.managedKeyId}
                      onChange={(e) => setForm({ ...form, managedKeyId: e.target.value })}
                    >
                      <option value="">{t.hosts.customKeyPath}</option>
                      {keys.map((k) => (
                        <option key={k.id} value={k.id}>
                          {k.name} ({k.source === 'inline' ? 'inline' : k.path})
                        </option>
                      ))}
                    </select>
                  </div>
                  {!form.managedKeyId && (
                    <>
                      {form.mode === 'edit' && form.hasPrivateKey && !form.keyPath && (
                        <div className="form-field full">
                          <span className="badge badge-info">{t.hosts.inlineKeySaved}</span>
                        </div>
                      )}
                      <div className="form-field full">
                        <label className="form-label">{t.hosts.keyPath}</label>
                        <input
                          className="input mono"
                          value={form.keyPath}
                          onChange={(e) => setForm({ ...form, keyPath: e.target.value })}
                          placeholder={form.hasPrivateKey ? '' : '~/.ssh/id_ed25519'}
                        />
                      </div>
                      <div className="form-field full">
                        <label className="form-label">{t.hosts.privateKey}</label>
                        <textarea
                          className="textarea"
                          rows={3}
                          value={form.privateKey}
                          onChange={(e) => setForm({ ...form, privateKey: e.target.value })}
                          placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                        />
                      </div>
                      <div className="form-field full">
                        <label className="form-label">{t.hosts.passphrase}</label>
                        <input
                          className="input"
                          type="password"
                          disabled={form.clearPassphrase}
                          value={form.passphrase}
                          onChange={(e) => setForm({ ...form, passphrase: e.target.value })}
                        />
                        {form.mode === 'edit' && form.hasPassphrase && (
                          <label style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 4, cursor: 'pointer' }}>
                            <input
                              type="checkbox"
                              checked={form.clearPassphrase}
                              onChange={(e) =>
                                setForm({
                                  ...form,
                                  clearPassphrase: e.target.checked,
                                  ...(e.target.checked ? { passphrase: '' } : {}),
                                })
                              }
                            />
                            <span className="muted">{t.hosts.clearPassphrase}</span>
                          </label>
                        )}
                      </div>
                    </>
                  )}
                </>
              )}

              {form.authKind === 'password' && (
                <div className="form-field full">
                  <label className="form-label">{t.hosts.password}</label>
                  <input
                    className="input"
                    type="password"
                    value={form.password}
                    onChange={(e) => setForm({ ...form, password: e.target.value })}
                  />
                </div>
              )}

              {form.authKind === 'agent' && (
                <div className="form-field full">
                  <label className="form-label">{t.hosts.agentPath}</label>
                  <input
                    className="input mono"
                    value={form.agentPath}
                    onChange={(e) => setForm({ ...form, agentPath: e.target.value })}
                  />
                </div>
              )}

              <div className="form-field full">
                <label className="form-label">{t.hosts.hostKeyPolicy}</label>
                <select
                  className="select"
                  value={form.hostKeyPolicy}
                  onChange={(e) => setForm({ ...form, hostKeyPolicy: e.target.value as HostKeyPolicy })}
                >
                  <option value="tofu">{t.hosts.hostKeyTofu}</option>
                  <option value="strict">{t.hosts.hostKeyStrict}</option>
                  <option value="off">{t.hosts.hostKeyOff}</option>
                </select>
              </div>

              <div className="form-field full">
                <label className="form-label">{t.hosts.proxyJump}</label>
                <input
                  className="input mono"
                  value={form.proxyJump}
                  onChange={(e) => setForm({ ...form, proxyJump: e.target.value })}
                  placeholder="bastion-01"
                />
              </div>

              <div className="form-field full">
                <label className="form-label">{t.hosts.proxyCommand}</label>
                <input
                  className="input mono"
                  value={form.proxyCommand}
                  onChange={(e) => setForm({ ...form, proxyCommand: e.target.value })}
                  placeholder="ssh -W %h:%p bastion"
                />
              </div>

              <div className="form-field full">
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={form.forwardAgent}
                    onChange={(e) => setForm({ ...form, forwardAgent: e.target.checked })}
                  />
                  <span>{t.hosts.forwardAgent}</span>
                </label>
              </div>

              <div className="form-field">
                <label className="form-label">{t.hosts.environment}</label>
                <input
                  className="input"
                  value={form.environment}
                  onChange={(e) => setForm({ ...form, environment: e.target.value })}
                />
              </div>
              <div className="form-field">
                <label className="form-label">{t.hosts.tags}</label>
                <input
                  className="input"
                  value={form.tags}
                  onChange={(e) => setForm({ ...form, tags: e.target.value })}
                  placeholder="web, nginx"
                />
              </div>
              <div className="form-field">
                <label className="form-label">{t.hosts.location}</label>
                <input
                  className="input"
                  value={form.location}
                  onChange={(e) => setForm({ ...form, location: e.target.value })}
                />
              </div>
              <div className="form-field">
                <label className="form-label">{t.hosts.description}</label>
                <input
                  className="input"
                  value={form.description}
                  onChange={(e) => setForm({ ...form, description: e.target.value })}
                />
              </div>
            </div>
            <div className="modal-footer">
              <button className="btn" onClick={() => setForm(null)}>
                {t.common.cancel}
              </button>
              <button className="btn btn-primary" disabled={saving} onClick={() => void handleSave()}>
                {t.common.save}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Import ~/.ssh/config Modal */}
      {importOpen && (
        <div className="modal-backdrop">
          <div className="modal-card">
            <div className="modal-header">
              <span>{t.hosts.importConfig}</span>
              <button className="btn btn-sm btn-icon" onClick={() => setImportOpen(false)}>
                <X size={14} />
              </button>
            </div>
            <div className="form-field">
              <label className="form-label">{t.hosts.importPathLabel}</label>
              <input
                className="input mono"
                value={importPath}
                onChange={(e) => setImportPath(e.target.value)}
                placeholder="~/.ssh/config"
              />
            </div>
            {importResult && (
              <div className="card" style={{ marginTop: 10 }}>
                <div>
                  <strong>{t.hosts.importedCount}:</strong> {importResult.imported.length} &nbsp;|&nbsp;{' '}
                  <strong>{t.hosts.skippedCount}:</strong> {importResult.skipped.length}
                </div>
                {importResult.securityWarnings &&
                  (importResult.securityWarnings.proxyCommandAliases.length > 0 ||
                    importResult.securityWarnings.forwardAgentAliases.length > 0) && (
                    <div
                      style={{
                        marginTop: 8,
                        padding: '8px 10px',
                        borderRadius: 6,
                        background: 'var(--bg-warning)',
                        color: 'var(--text-warning)',
                        fontSize: 11.5,
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: 5, fontWeight: 600, marginBottom: 4 }}>
                        <AlertTriangle size={13} /> {t.hosts.securityWarningTitle}
                      </div>
                      {importResult.securityWarnings.proxyCommandAliases.length > 0 && (
                        <div>
                          {t.hosts.proxyCommandWarn}{' '}
                          <span className="mono">{importResult.securityWarnings.proxyCommandAliases.join(', ')}</span>
                        </div>
                      )}
                      {importResult.securityWarnings.forwardAgentAliases.length > 0 && (
                        <div>
                          {t.hosts.forwardAgentWarn}{' '}
                          <span className="mono">{importResult.securityWarnings.forwardAgentAliases.join(', ')}</span>
                        </div>
                      )}
                    </div>
                  )}
                {importResult.skipped.length > 0 && (
                  <pre className="output-pre">
                    {importResult.skipped
                      .map((s) => `${s.name} -> ${s.reason}${s.detail ? ` (${s.detail})` : ''}`)
                      .join('\n')}
                  </pre>
                )}
              </div>
            )}
            <div className="modal-footer">
              <button className="btn" onClick={() => setImportOpen(false)}>
                {t.common.close}
              </button>
              <button className="btn btn-primary" disabled={importing} onClick={() => void handleImportConfig()}>
                {importing ? t.common.loading : t.hosts.importConfig}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Encrypted Export/Import Modal */}
      {backupOpen && (
        <div className="modal-backdrop">
          <div className="modal-card">
            <div className="modal-header">
              <span>{t.hosts.backup}</span>
              <button className="btn btn-sm btn-icon" onClick={closeBackupModal}>
                <X size={14} />
              </button>
            </div>
            <div className="form-field" style={{ marginBottom: 8 }}>
              <label className="form-label">{t.hosts.exportPassphrase}</label>
              <input
                className="input"
                type="password"
                value={backupPass}
                onChange={(e) => setBackupPass(e.target.value)}
              />
            </div>
            <div className="toolbar">
              <button className="btn btn-primary" onClick={() => void handleExportBundle()}>
                {t.hosts.exportBtn}
              </button>
              <button className="btn" onClick={() => void handleImportBundle()}>
                {t.hosts.importBtn}
              </button>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                <input
                  type="checkbox"
                  checked={backupOverwrite}
                  onChange={(e) => setBackupOverwrite(e.target.checked)}
                />
                <span>{t.hosts.overwriteExisting}</span>
              </label>
            </div>
            <textarea
              className="textarea"
              rows={9}
              value={backupJson}
              onChange={(e) => setBackupJson(e.target.value)}
              placeholder='{"format":"agy-sshtool-export-v1",...}'
            />
            <div className="modal-footer">
              <button className="btn" onClick={closeBackupModal}>
                {t.common.close}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Known Hosts Modal */}
      {knownHostsOpen && (
        <div className="modal-backdrop">
          <div className="modal-card" style={{ width: 'min(720px, 100%)' }}>
            <div className="modal-header">
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <Shield size={14} /> {t.hosts.knownHostsTitle}
              </span>
              <button className="btn btn-sm btn-icon" onClick={() => setKnownHostsOpen(false)}>
                <X size={14} />
              </button>
            </div>
            <p className="muted" style={{ margin: '4px 0 10px', fontSize: 11.5 }}>
              {t.hosts.knownHostsHint}
            </p>
            <div className="toolbar" style={{ marginBottom: 8 }}>
              <button className="btn btn-sm" disabled={knownHostsLoading} onClick={() => void loadKnownHosts()}>
                <RefreshCw size={12} /> {t.common.refresh}
              </button>
            </div>
            {knownHostsLoading && knownHosts.length === 0 ? (
              <div className="empty-state">{t.common.loading}</div>
            ) : knownHosts.length === 0 ? (
              <div className="empty-state">{t.hosts.knownHostsEmpty}</div>
            ) : (
              <div style={{ maxHeight: 340, overflowY: 'auto' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>{t.hosts.hostPort}</th>
                      <th>{t.hosts.keyType}</th>
                      <th>{t.hosts.fingerprint}</th>
                      <th>{t.hosts.source}</th>
                      <th style={{ width: 70 }}></th>
                    </tr>
                  </thead>
                  <tbody>
                    {knownHosts.map((kh) => (
                      <tr key={kh.hostPort}>
                        <td className="mono">{kh.hostPort}</td>
                        <td className="mono">{kh.keyType}</td>
                        <td
                          className="mono"
                          title={kh.fingerprint}
                          style={{ maxWidth: 240, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                        >
                          {kh.fingerprint}
                        </td>
                        <td>
                          <span className="badge">{kh.source}</span>
                        </td>
                        <td>
                          <button
                            className="btn btn-sm btn-danger btn-icon"
                            disabled={removingHostPort === kh.hostPort}
                            title={t.common.delete}
                            onClick={() => void handleRemoveKnownHost(kh.hostPort)}
                          >
                            <Trash2 size={12} />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <div className="modal-footer">
              <button className="btn" onClick={() => setKnownHostsOpen(false)}>
                {t.common.close}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Delete Host Confirmation Modal */}
      {pendingDelete && (
        <div className="modal-backdrop">
          <div className="modal-card" style={{ width: 'min(400px, 100%)' }}>
            <div className="modal-header">
              <span>{t.hosts.deleteConfirm}</span>
              <button className="btn btn-sm btn-icon" onClick={() => setPendingDelete(null)}>
                <X size={14} />
              </button>
            </div>
            <p style={{ margin: '4px 0 0' }}>
              {t.hosts.deleteConfirm} <strong className="mono">{pendingDelete}</strong>?
            </p>
            <div className="modal-footer">
              <button className="btn" disabled={deleting} onClick={() => setPendingDelete(null)}>
                {t.common.cancel}
              </button>
              <button className="btn btn-danger" disabled={deleting} onClick={() => void confirmDelete()}>
                {t.common.delete}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
