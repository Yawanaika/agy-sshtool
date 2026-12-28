import React, { useState } from 'react';
import { KeyRound, Pencil, Plus, Trash2, X } from 'lucide-react';
import { bridge } from '../bridge';
import { useT, type Lang } from '../i18n';
import type { SshKeySummary } from '../types';

interface Props {
  lang: Lang;
  keys: SshKeySummary[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, kind?: 'info' | 'success' | 'error') => void;
}

interface KeyFormState {
  mode: 'create' | 'edit';
  id?: string;
  name: string;
  source: 'path' | 'inline';
  path: string;
  privateKey: string;
  passphrase: string;
  hasPassphrase: boolean;
  clearPassphrase: boolean;
  note: string;
}

const EMPTY_KEY: KeyFormState = {
  mode: 'create',
  name: '',
  source: 'path',
  path: '~/.ssh/id_ed25519',
  privateKey: '',
  passphrase: '',
  hasPassphrase: false,
  clearPassphrase: false,
  note: '',
};

export const KeysPanel: React.FC<Props> = ({ lang, keys, onRefresh, onNotify }) => {
  const t = useT(lang);
  const [form, setForm] = useState<KeyFormState | null>(null);
  const [saving, setSaving] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<SshKeySummary | null>(null);
  const [forceDelete, setForceDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const handleSave = async () => {
    if (!form) return;
    setSaving(true);
    try {
      const payload: Record<string, unknown> = {
        name: form.name.trim(),
        source: form.source,
        note: form.note.trim(),
      };
      if (form.source === 'path') {
        payload.path = form.path.trim();
      } else if (form.privateKey.trim() !== '') {
        payload.privateKey = form.privateKey.trim();
      }
      if (form.clearPassphrase) {
        payload.passphrase = '';
      } else if (form.passphrase !== '') {
        payload.passphrase = form.passphrase;
      }

      const res =
        form.mode === 'create'
          ? await bridge.callTool('app_keys', { op: 'create', payload })
          : await bridge.callTool('app_keys', { op: 'update', id: form.id, payload });

      if (!res.ok) {
        onNotify(res.error ?? 'Failed to save key', 'error');
        return;
      }
      setForm(null);
      await onRefresh();
      onNotify(t.common.save, 'success');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = (k: SshKeySummary) => {
    setForceDelete(false);
    setPendingDelete(k);
  };

  const confirmDelete = async () => {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      const res = await bridge.callTool('app_keys', {
        op: 'delete',
        id: pendingDelete.id,
        force: forceDelete,
      });
      if (!res.ok) {
        onNotify(res.error ?? 'Delete failed', 'error');
        return;
      }
      setPendingDelete(null);
      setForceDelete(false);
      await onRefresh();
      onNotify(t.common.delete, 'success');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="panel-scroll">
      <div className="toolbar">
        <button className="btn btn-primary" onClick={() => setForm({ ...EMPTY_KEY })}>
          <Plus size={14} /> {t.keys.addKey}
        </button>
      </div>

      {keys.length === 0 ? (
        <div className="empty-state">{t.keys.noKeys}</div>
      ) : (
        <table className="data-table">
          <thead>
            <tr>
              <th>{t.keys.name}</th>
              <th>{t.keys.source}</th>
              <th>Status</th>
              <th>{t.keys.usedBy}</th>
              <th>{t.keys.note}</th>
              <th style={{ width: 90 }}></th>
            </tr>
          </thead>
          <tbody>
            {keys.map((k) => (
              <tr key={k.id}>
                <td>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontWeight: 600 }}>
                    <KeyRound size={13} /> {k.name}
                  </span>
                  {k.hasPassphrase && (
                    <span className="badge" style={{ marginLeft: 6 }}>
                      passphrase
                    </span>
                  )}
                </td>
                <td className="mono">{k.source === 'inline' ? 'inline (encrypted)' : k.path}</td>
                <td>
                  <span className={`badge ${k.exists ? 'badge-success' : 'badge-danger'}`}>
                    {k.exists ? t.keys.ready : t.keys.missing}
                  </span>
                </td>
                <td className="mono muted">{k.usedBy.length > 0 ? k.usedBy.join(', ') : '-'}</td>
                <td className="muted">{k.note ?? '-'}</td>
                <td>
                  <div style={{ display: 'flex', gap: 4 }}>
                    <button
                      className="btn btn-sm btn-icon"
                      onClick={() =>
                        setForm({
                          mode: 'edit',
                          id: k.id,
                          name: k.name,
                          source: k.source,
                          path: k.path ?? '',
                          privateKey: '',
                          passphrase: '',
                          hasPassphrase: k.hasPassphrase,
                          clearPassphrase: false,
                          note: k.note ?? '',
                        })
                      }
                    >
                      <Pencil size={12} />
                    </button>
                    <button className="btn btn-sm btn-icon btn-danger" onClick={() => void handleDelete(k)}>
                      <Trash2 size={12} />
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {form && (
        <div className="modal-backdrop">
          <div className="modal-card">
            <div className="modal-header">
              <span>{form.mode === 'create' ? t.keys.addKey : `${t.common.edit}: ${form.name}`}</span>
              <button className="btn btn-sm btn-icon" onClick={() => setForm(null)}>
                <X size={14} />
              </button>
            </div>
            <div className="form-grid">
              <div className="form-field full">
                <label className="form-label">{t.keys.name} *</label>
                <input
                  className="input"
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  placeholder="prod-ed25519"
                />
              </div>
              <div className="form-field full">
                <label className="form-label">{t.keys.source}</label>
                <select
                  className="select"
                  value={form.source}
                  onChange={(e) => setForm({ ...form, source: e.target.value as 'path' | 'inline' })}
                >
                  <option value="path">{t.keys.sourcePath}</option>
                  <option value="inline">{t.keys.sourceInline}</option>
                </select>
              </div>
              {form.source === 'path' ? (
                <div className="form-field full">
                  <label className="form-label">{t.keys.path} *</label>
                  <input
                    className="input mono"
                    value={form.path}
                    onChange={(e) => setForm({ ...form, path: e.target.value })}
                  />
                </div>
              ) : (
                <div className="form-field full">
                  <label className="form-label">{t.keys.body}</label>
                  <textarea
                    className="textarea"
                    rows={5}
                    value={form.privateKey}
                    onChange={(e) => setForm({ ...form, privateKey: e.target.value })}
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                  />
                </div>
              )}
              <div className="form-field full">
                <label className="form-label">{t.keys.passphrase}</label>
                <input
                  className="input"
                  type="password"
                  disabled={form.clearPassphrase}
                  value={form.passphrase}
                  onChange={(e) => setForm({ ...form, passphrase: e.target.value, clearPassphrase: false })}
                />
                {form.mode === 'edit' && form.hasPassphrase && (
                  <label style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 6, cursor: 'pointer' }}>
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
                    <span>{t.keys.clearPassphrase}</span>
                  </label>
                )}
              </div>
              <div className="form-field full">
                <label className="form-label">{t.keys.note}</label>
                <input className="input" value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} />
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
              {t.common.delete} <strong>{pendingDelete.name}</strong>?
            </p>
            {pendingDelete.usedBy.length > 0 && (
              <>
                <p className="muted" style={{ margin: '6px 0 0' }}>
                  {t.keys.usedBy}: <span className="mono">{pendingDelete.usedBy.join(', ')}</span>
                </p>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 8, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={forceDelete}
                    onChange={(e) => setForceDelete(e.target.checked)}
                  />
                  <span>{t.keys.forceDelete}</span>
                </label>
              </>
            )}
            <div className="modal-footer">
              <button className="btn" disabled={deleting} onClick={() => setPendingDelete(null)}>
                {t.common.cancel}
              </button>
              <button
                className="btn btn-danger"
                disabled={deleting || (pendingDelete.usedBy.length > 0 && !forceDelete)}
                onClick={() => void confirmDelete()}
              >
                {t.common.delete}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
