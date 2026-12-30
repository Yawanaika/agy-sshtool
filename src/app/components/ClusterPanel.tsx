import React, { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Paperclip, Play } from 'lucide-react';
import { bridge } from '../bridge';
import { useT, type Lang } from '../i18n';
import type { ClusterResult, SshPanelHostSummary } from '../types';

interface Props {
  lang: Lang;
  hosts: SshPanelHostSummary[];
  initialAlias?: string;
  recentCommands: string[];
  activeProject: string;
  onNotify: (msg: string, kind?: 'info' | 'success' | 'error') => void;
}

interface PendingDanger {
  challengeId: string;
  reason: string;
  command: string;
}

export const ClusterPanel: React.FC<Props> = ({
  lang,
  hosts,
  initialAlias,
  recentCommands,
  activeProject,
  onNotify,
}) => {
  const t = useT(lang);
  const [selectedAliases, setSelectedAliases] = useState<string[]>(initialAlias ? [initialAlias] : []);

  useEffect(() => {
    if (initialAlias) {
      setSelectedAliases((prev) => (prev.includes(initialAlias) ? prev : [...prev, initialAlias]));
    }
  }, [initialAlias]);
  const [environment, setEnvironment] = useState('');
  const [tags, setTags] = useState('');
  const [maxWorkers, setMaxWorkers] = useState('8');
  const [command, setCommand] = useState('uptime && df -h /');
  const [running, setRunning] = useState(false);
  const [results, setResults] = useState<ClusterResult[]>([]);
  const [danger, setDanger] = useState<PendingDanger | null>(null);

  const environments = useMemo(
    () => [...new Set(hosts.map((h) => h.environment).filter((e): e is string => Boolean(e)))].sort(),
    [hosts],
  );

  const toggleAlias = (alias: string) => {
    setSelectedAliases((prev) => (prev.includes(alias) ? prev.filter((a) => a !== alias) : [...prev, alias]));
  };

  const executeCluster = async (challengeId?: string) => {
    if (!command.trim()) return;
    setRunning(true);
    try {
      const res = await bridge.callTool<{ results: ClusterResult[] }>('app_cluster', {
        op: 'run',
        command: command.trim(),
        aliases: selectedAliases.length > 0 ? selectedAliases : undefined,
        environment: environment.trim() || undefined,
        tags: tags
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        max_workers: Number(maxWorkers) || 8,
        project_path: activeProject,
        challenge_id: challengeId,
      });
      if (!res.ok) {
        if (res.code === 'NEEDS_CONFIRMATION' && res.details?.challengeId) {
          setDanger({
            challengeId: String(res.details.challengeId),
            reason: String(res.details.reason ?? res.error ?? 'Dangerous command'),
            command: command.trim(),
          });
          return;
        }
        onNotify(res.error ?? 'Cluster run failed', 'error');
        return;
      }
      setDanger(null);
      setResults(res.data?.results ?? []);
    } finally {
      setRunning(false);
    }
  };

  const handleAttachSummary = async () => {
    if (results.length === 0) return;
    const MAX_HOST_STDOUT_CHARS = 4_000;
    const MAX_HOST_STDERR_CHARS = 1_500;
    const MAX_TOTAL_CHARS = 32_000;
    const capChars = (s: string, max: number): string =>
      s.length > max ? `${s.slice(0, max)}\n...[truncated ${s.length - max} chars]` : s;

    const raw = results
      .map((r) => {
        const out = r.stdout ? capChars(r.stdout, MAX_HOST_STDOUT_CHARS) : '';
        const err = r.stderr ? `\nSTDERR:\n${capChars(r.stderr, MAX_HOST_STDERR_CHARS)}` : '';
        const errLine = r.error ? `\nERROR: ${r.error}` : '';
        return `## ${r.alias} (${r.ok ? 'OK' : 'FAILED'}, exit=${r.exitCode ?? 'null'})\n${out}${err}${errLine}`;
      })
      .join('\n\n');
    const text = capChars(raw, MAX_TOTAL_CHARS);
    const status = await bridge.attachContext(`Cluster: ${command.slice(0, 40)}`, text, {
      id: `cluster:${command.slice(0, 40)}`,
    });
    if (status === 'failed') {
      onNotify(t.common.attachFailed, 'error');
    } else {
      onNotify(status === 'attached' ? t.common.attached : t.common.copied, 'success');
    }
  };

  return (
    <div className="panel-scroll">
      <div className="card">
        <div className="form-grid" style={{ marginBottom: 8 }}>
          <div className="form-field">
            <label className="form-label">{t.cluster.filterEnv}</label>
            <select className="select" value={environment} onChange={(e) => setEnvironment(e.target.value)}>
              <option value="">{t.common.all}</option>
              {environments.map((env) => (
                <option key={env} value={env}>
                  {env}
                </option>
              ))}
            </select>
          </div>
          <div className="form-field">
            <label className="form-label">{t.cluster.filterTags}</label>
            <input className="input" value={tags} onChange={(e) => setTags(e.target.value)} placeholder="web, prod" />
          </div>
          <div className="form-field">
            <label className="form-label">{t.cluster.concurrency}</label>
            <input
              className="input mono"
              type="number"
              min={1}
              max={32}
              value={maxWorkers}
              onChange={(e) => setMaxWorkers(e.target.value)}
            />
          </div>
          {recentCommands.length > 0 && (
            <div className="form-field">
              <label className="form-label">History</label>
              <select
                className="select mono"
                value=""
                onChange={(e) => {
                  if (e.target.value) setCommand(e.target.value);
                }}
              >
                <option value="">-- select recent command --</option>
                {recentCommands.map((c, idx) => (
                  <option key={idx} value={c}>
                    {c.slice(0, 80)}
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>

        <div className="form-field" style={{ marginBottom: 8 }}>
          <label className="form-label">{t.cluster.filterAliases}</label>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {hosts.map((h) => {
              const checked = selectedAliases.includes(h.alias);
              return (
                <button
                  key={h.alias}
                  type="button"
                  className={`btn btn-sm ${checked ? 'btn-primary' : ''}`}
                  onClick={() => toggleAlias(h.alias)}
                >
                  <span className="mono">{h.alias}</span>
                </button>
              );
            })}
          </div>
        </div>

        <textarea
          className="textarea"
          rows={3}
          value={command}
          onChange={(e) => setCommand(e.target.value)}
          placeholder={t.cluster.commandPlaceholder}
        />

        <div className="toolbar" style={{ marginTop: 8, marginBottom: 0 }}>
          <button className="btn btn-primary" disabled={running || !command.trim()} onClick={() => void executeCluster()}>
            <Play size={13} /> {running ? t.cluster.running : t.cluster.run}
          </button>
          {results.length > 0 && (
            <button className="btn" onClick={() => void handleAttachSummary()}>
              <Paperclip size={13} /> {t.cluster.attachSummary}
            </button>
          )}
        </div>
      </div>

      {results.map((r) => (
        <div key={r.alias} className="card">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
            <strong className="mono">{r.alias}</strong>
            <div style={{ display: 'flex', gap: 6 }}>
              <span className={`badge ${r.ok ? 'badge-success' : 'badge-danger'}`}>
                {r.ok ? t.common.ok : r.timedOut ? 'TIMEOUT' : t.common.failed} (exit: {r.exitCode ?? 'null'})
              </span>
              {r.durationMs !== undefined && <span className="badge">{r.durationMs} ms</span>}
            </div>
          </div>
          {r.error && (
            <div style={{ color: 'var(--text-danger)', marginTop: 4 }} className="mono">
              {r.error}
            </div>
          )}
          {r.stdout && <pre className="output-pre">{r.stdout}</pre>}
          {r.stderr && (
            <pre className="output-pre" style={{ borderColor: 'var(--text-danger)' }}>
              {r.stderr}
            </pre>
          )}
        </div>
      ))}

      {danger && (
        <div className="modal-backdrop">
          <div className="modal-card">
            <div className="modal-header" style={{ color: 'var(--text-danger)' }}>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <AlertTriangle size={16} /> {t.cluster.dangerTitle}
              </span>
            </div>
            <p>{t.cluster.dangerHint}</p>
            <div className="badge badge-danger" style={{ marginBottom: 8 }}>
              {danger.reason}
            </div>
            <pre className="output-pre">{danger.command}</pre>
            <div className="modal-footer">
              <button className="btn" onClick={() => setDanger(null)}>
                {t.common.cancel}
              </button>
              <button
                className="btn btn-danger"
                disabled={running}
                onClick={() => void executeCluster(danger.challengeId)}
              >
                {t.cluster.confirmExec}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
