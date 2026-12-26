import React, { useEffect, useState } from 'react';
import { Plus, Save, ShieldAlert, Trash2 } from 'lucide-react';
import { bridge } from '../bridge';
import { useT, type Lang } from '../i18n';
import type { GrantsConfig, SshPanelHostSummary, UiState } from '../types';

interface Props {
  lang: Lang;
  grants: GrantsConfig;
  hosts: SshPanelHostSummary[];
  uiState: UiState;
  activeProject: string;
  initialAlias?: string;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, kind?: 'info' | 'success' | 'error') => void;
}

export const GrantsPanel: React.FC<Props> = ({
  lang,
  grants,
  hosts,
  uiState,
  activeProject,
  initialAlias,
  onRefresh,
  onNotify,
}) => {
  const t = useT(lang);
  const [projectKey, setProjectKey] = useState(activeProject || '*');
  const [target, setTarget] = useState(initialAlias || '*');
  const [level, setLevel] = useState<'rw' | 'ro' | 'deny'>('ro');
  const [connectTimeoutMs, setConnectTimeoutMs] = useState(String(uiState.connectTimeoutMs));
  const [terminalFontFamily, setTerminalFontFamily] = useState(uiState.terminalFontFamily);

  useEffect(() => {
    setProjectKey(activeProject || '*');
  }, [activeProject]);

  useEffect(() => {
    if (initialAlias) setTarget(initialAlias);
  }, [initialAlias]);

  useEffect(() => {
    setConnectTimeoutMs(String(uiState.connectTimeoutMs));
    setTerminalFontFamily(uiState.terminalFontFamily);
  }, [uiState.connectTimeoutMs, uiState.terminalFontFamily]);

  const handleGlobalDefault = async (next: 'rw' | 'ro' | 'none') => {
    const res = await bridge.callTool('app_grants', { op: 'set_global_default', level: next });
    if (!res.ok) {
      onNotify(res.error ?? 'Failed', 'error');
      return;
    }
    await onRefresh();
    onNotify(`${t.grants.globalDefault}: ${next}`, 'success');
  };

  const handleAddRule = async () => {
    const res = await bridge.callTool('app_grants', {
      op: 'set_grant',
      project_key: projectKey.trim() || '*',
      target: target.trim() || '*',
      level,
    });
    if (!res.ok) {
      onNotify(res.error ?? 'Failed', 'error');
      return;
    }
    await onRefresh();
    onNotify(t.common.save, 'success');
  };

  const handleRemoveRule = async (pk: string, tgt: string) => {
    const res = await bridge.callTool('app_grants', {
      op: 'remove_grant',
      project_key: pk,
      target: tgt,
    });
    if (!res.ok) {
      onNotify(res.error ?? 'Failed', 'error');
      return;
    }
    await onRefresh();
  };

  const handleSaveSettings = async () => {
    const timeout = Number(connectTimeoutMs);
    const res = await bridge.callTool('app_state', {
      op: 'patch',
      patch: {
        connectTimeoutMs: Number.isFinite(timeout) ? timeout : 30000,
        terminalFontFamily: terminalFontFamily.trim(),
      },
    });
    if (!res.ok) {
      onNotify(res.error ?? 'Failed', 'error');
      return;
    }
    await onRefresh();
    onNotify(t.common.save, 'success');
  };

  const ruleRows: Array<{ projectKey: string; target: string; level: string }> = [];
  for (const [pk, targets] of Object.entries(grants.projects)) {
    for (const [tgt, lvl] of Object.entries(targets)) {
      ruleRows.push({ projectKey: pk, target: tgt, level: lvl });
    }
  }

  return (
    <div className="panel-scroll">
      <div className="card">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
          <div>
            <strong>{t.grants.globalDefault}</strong>
            <div className="muted" style={{ fontSize: 11.5 }}>
              {t.grants.globalDefaultHint}
            </div>
          </div>
          <select
            className="select"
            style={{ width: 155 }}
            value={grants.globalDefault}
            onChange={(e) => void handleGlobalDefault(e.target.value as 'rw' | 'ro' | 'none')}
          >
            <option value="ro">ro (Read-Only)</option>
            <option value="none">none (Strict)</option>
            <option value="rw">rw (Read-Write)</option>
          </select>
        </div>
        <div
          style={{
            marginTop: 8,
            padding: '7px 10px',
            borderRadius: 6,
            background: 'var(--bg-warning)',
            color: 'var(--text-warning)',
            fontSize: 11.5,
            display: 'flex',
            alignItems: 'center',
            gap: 6,
          }}
        >
          <ShieldAlert size={14} style={{ flexShrink: 0 }} />
          <span>{t.grants.prodNotice}</span>
        </div>
      </div>

      <div className="card">
        <strong style={{ display: 'block', marginBottom: 8 }}>{t.grants.addRule}</strong>
        <div className="form-grid">
          <div className="form-field">
            <label className="form-label">{t.grants.projectKey}</label>
            <input className="input mono" value={projectKey} onChange={(e) => setProjectKey(e.target.value)} />
          </div>
          <div className="form-field">
            <label className="form-label">{t.grants.targetHost}</label>
            <select className="select mono" value={target} onChange={(e) => setTarget(e.target.value)}>
              <option value="*">* (all hosts)</option>
              {hosts.map((h) => (
                <option key={h.alias} value={h.alias}>
                  {h.alias}
                </option>
              ))}
            </select>
          </div>
          <div className="form-field">
            <label className="form-label">{t.grants.level}</label>
            <select className="select" value={level} onChange={(e) => setLevel(e.target.value as 'rw' | 'ro' | 'deny')}>
              <option value="rw">rw</option>
              <option value="ro">ro</option>
              <option value="deny">deny</option>
            </select>
          </div>
          <div className="form-field" style={{ justifyContent: 'flex-end' }}>
            <button className="btn btn-primary" onClick={() => void handleAddRule()}>
              <Plus size={13} /> {t.grants.addRule}
            </button>
          </div>
        </div>

        {ruleRows.length > 0 && (
          <table className="data-table" style={{ marginTop: 10 }}>
            <thead>
              <tr>
                <th>Project</th>
                <th>Host</th>
                <th>Level</th>
                <th style={{ width: 60 }}></th>
              </tr>
            </thead>
            <tbody>
              {ruleRows.map((r) => (
                <tr key={`${r.projectKey}::${r.target}`}>
                  <td className="mono">{r.projectKey}</td>
                  <td className="mono">{r.target}</td>
                  <td>
                    <span
                      className={`badge ${
                        r.level === 'rw' ? 'badge-success' : r.level === 'ro' ? 'badge-warning' : 'badge-danger'
                      }`}
                    >
                      {r.level}
                    </span>
                  </td>
                  <td>
                    <button
                      className="btn btn-sm btn-icon btn-danger"
                      onClick={() => void handleRemoveRule(r.projectKey, r.target)}
                    >
                      <Trash2 size={12} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card">
        <strong style={{ display: 'block', marginBottom: 8 }}>{t.grants.settingsTitle}</strong>
        <div className="form-grid">
          <div className="form-field">
            <label className="form-label">{t.grants.connectTimeout}</label>
            <input
              className="input mono"
              type="number"
              min={1000}
              max={600000}
              value={connectTimeoutMs}
              onChange={(e) => setConnectTimeoutMs(e.target.value)}
            />
          </div>
          <div className="form-field">
            <label className="form-label">{t.grants.terminalFont}</label>
            <input
              className="input mono"
              value={terminalFontFamily}
              onChange={(e) => setTerminalFontFamily(e.target.value)}
              placeholder='"JetBrains Mono", monospace'
            />
          </div>
        </div>
        <div className="toolbar" style={{ marginTop: 10, marginBottom: 0 }}>
          <button className="btn btn-primary" onClick={() => void handleSaveSettings()}>
            <Save size={13} /> {t.grants.saveSettings}
          </button>
        </div>
      </div>
    </div>
  );
};
