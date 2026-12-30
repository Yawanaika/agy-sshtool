import React, { useEffect, useRef, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { bridge } from '../bridge';
import { useT, type Lang } from '../i18n';
import type { AuditEntry } from '../types';

interface Props {
  lang: Lang;
  initialAlias?: string;
  isVisible: boolean;
}

export const AuditPanel: React.FC<Props> = ({ lang, initialAlias, isVisible }) => {
  const t = useT(lang);
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [outcome, setOutcome] = useState('');
  const [dangerLevel, setDangerLevel] = useState('');
  const [query, setQuery] = useState(initialAlias ?? '');
  const [loading, setLoading] = useState(false);
  const prevInitialAliasRef = useRef<string | undefined>(initialAlias);
  const loadSeqRef = useRef<number>(0);

  const load = async (overrideQuery?: string) => {
    const effectiveQuery = (overrideQuery !== undefined ? overrideQuery : query).trim();
    const reqSeq = ++loadSeqRef.current;
    setLoading(true);
    try {
      const res = await bridge.callTool<{ entries: AuditEntry[] }>('app_grants', {
        op: 'audit_list',
        limit: 200,
        outcome: outcome || undefined,
        danger_level: dangerLevel || undefined,
        query: effectiveQuery || undefined,
      });
      if (reqSeq !== loadSeqRef.current) return;
      if (res.ok && res.data?.entries) setEntries(res.data.entries);
    } finally {
      if (reqSeq === loadSeqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    if (initialAlias !== prevInitialAliasRef.current) {
      prevInitialAliasRef.current = initialAlias;
      const nextQuery = initialAlias ?? '';
      setQuery(nextQuery);
      if (isVisible) void load(nextQuery);
    }
  }, [initialAlias, isVisible]);

  useEffect(() => {
    if (isVisible) void load();
  }, [isVisible, outcome, dangerLevel]);

  return (
    <div className="panel-scroll">
      <div className="toolbar">
        <input
          className="input"
          style={{ maxWidth: 220 }}
          placeholder={t.common.search}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void load();
          }}
        />
        <select className="select" style={{ width: 140 }} value={outcome} onChange={(e) => setOutcome(e.target.value)}>
          <option value="">{t.audit.outcome}: {t.common.all}</option>
          <option value="ok">ok</option>
          <option value="denied">denied</option>
          <option value="needs_confirmation">needs_confirmation</option>
          <option value="error">error</option>
        </select>
        <select
          className="select"
          style={{ width: 130 }}
          value={dangerLevel}
          onChange={(e) => setDangerLevel(e.target.value)}
        >
          <option value="">{t.audit.danger}: {t.common.all}</option>
          <option value="danger">danger</option>
          <option value="warning">warning</option>
          <option value="none">none</option>
        </select>
        <button className="btn" disabled={loading} onClick={() => void load()}>
          <RefreshCw size={13} /> {t.common.refresh}
        </button>
      </div>

      {entries.length === 0 ? (
        <div className="empty-state">{t.audit.noLogs}</div>
      ) : (
        <table className="data-table">
          <thead>
            <tr>
              <th>{t.audit.time}</th>
              <th>{t.audit.actor}</th>
              <th>{t.audit.action}</th>
              <th>{t.audit.alias}</th>
              <th>{t.audit.command}</th>
              <th>{t.audit.outcome}</th>
              <th>{t.audit.danger}</th>
              <th>{t.audit.detail}</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((e) => (
              <tr key={e.id}>
                <td className="muted" style={{ whiteSpace: 'nowrap' }} title={new Date(e.ts).toISOString()}>
                  {new Date(e.ts).toLocaleString()}
                </td>
                <td>
                  <span className="badge">{e.actor}</span>
                </td>
                <td className="mono">{e.action}</td>
                <td className="mono">{e.alias ?? '-'}</td>
                <td
                  className="mono"
                  title={e.command ?? ''}
                  style={{ maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                >
                  {e.command ?? '-'}
                </td>
                <td>
                  <span
                    className={`badge ${
                      e.outcome === 'ok'
                        ? 'badge-success'
                        : e.outcome === 'needs_confirmation'
                          ? 'badge-warning'
                          : 'badge-danger'
                    }`}
                  >
                    {e.outcome}
                  </span>
                </td>
                <td>
                  <span
                    className={`badge ${
                      e.dangerLevel === 'danger'
                        ? 'badge-danger'
                        : e.dangerLevel === 'warning'
                          ? 'badge-warning'
                          : ''
                    }`}
                  >
                    {e.dangerLevel}
                  </span>
                </td>
                <td
                  className="muted"
                  title={e.detail ?? ''}
                  style={{ maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                >
                  {e.detail ?? '-'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
};
