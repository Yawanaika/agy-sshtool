import React, { useEffect, useState } from 'react';
import { Copy, Play, RefreshCw, Square } from 'lucide-react';
import { bridge } from '../bridge';
import { useT, type Lang } from '../i18n';
import type { SshPanelHostSummary, TunnelInfo } from '../types';

interface Props {
  lang: Lang;
  hosts: SshPanelHostSummary[];
  initialAlias?: string;
  initialTunnels: TunnelInfo[];
  isVisible: boolean;
  onTunnelsChange?: (tunnels: TunnelInfo[]) => void;
  onNotify: (msg: string, kind?: 'info' | 'success' | 'error') => void;
}

export const TunnelsPanel: React.FC<Props> = ({
  lang,
  hosts,
  initialAlias,
  initialTunnels,
  isVisible,
  onTunnelsChange,
  onNotify,
}) => {
  const t = useT(lang);
  const [tunnels, setTunnels] = useState<TunnelInfo[]>(initialTunnels);
  const [alias, setAlias] = useState(initialAlias || hosts[0]?.alias || '');
  const [localPort, setLocalPort] = useState('');
  const [remoteHost, setRemoteHost] = useState('127.0.0.1');
  const [remotePort, setRemotePort] = useState('5432');
  const [starting, setStarting] = useState(false);

  useEffect(() => {
    setTunnels(initialTunnels);
  }, [initialTunnels]);

  useEffect(() => {
    if (initialAlias) setAlias(initialAlias);
  }, [initialAlias]);

  useEffect(() => {
    if (!alias && hosts[0]) setAlias(hosts[0].alias);
  }, [hosts, alias]);

  const refreshTunnels = async () => {
    const res = await bridge.callTool<{ tunnels: TunnelInfo[] }>('app_tunnels', { op: 'list' });
    if (res.ok && res.data?.tunnels) {
      setTunnels(res.data.tunnels);
      onTunnelsChange?.(res.data.tunnels);
    }
  };

  // Auto-refresh every 5s while tab and document are visible
  useEffect(() => {
    if (!isVisible) return;
    void refreshTunnels();
    let inFlight = false;
    const timer = setInterval(() => {
      if (document.hidden || inFlight) return;
      inFlight = true;
      void refreshTunnels().finally(() => {
        inFlight = false;
      });
    }, 5000);
    return () => clearInterval(timer);
  }, [isVisible]);

  const handleStart = async () => {
    if (!alias) return;
    setStarting(true);
    try {
      const res = await bridge.callTool<{ tunnel: TunnelInfo }>('app_tunnels', {
        op: 'start',
        alias,
        remote_host: remoteHost.trim() || '127.0.0.1',
        remote_port: Number(remotePort),
        local_port: localPort.trim() ? Number(localPort) : undefined,
      });
      if (!res.ok || !res.data?.tunnel) {
        onNotify(res.error ?? 'Failed to start tunnel', 'error');
        return;
      }
      await refreshTunnels();
      onNotify(`127.0.0.1:${res.data.tunnel.localPort} -> ${res.data.tunnel.remoteHost}:${res.data.tunnel.remotePort}`, 'success');
    } finally {
      setStarting(false);
    }
  };

  const handleStop = async (id: string) => {
    const res = await bridge.callTool('app_tunnels', { op: 'stop', tunnel_id: id });
    if (!res.ok) {
      onNotify(res.error ?? 'Failed to stop tunnel', 'error');
      return;
    }
    await refreshTunnels();
    onNotify(`${t.tunnels.stop}: ${id}`, 'success');
  };

  const handleCopy = async (port: number) => {
    try {
      await navigator.clipboard.writeText(`127.0.0.1:${port}`);
      onNotify(`${t.common.copied}: 127.0.0.1:${port}`, 'success');
    } catch {
      onNotify(`127.0.0.1:${port}`, 'info');
    }
  };

  return (
    <div className="panel-scroll">
      <div className="card">
        <div className="form-grid">
          <div className="form-field">
            <label className="form-label">{t.common.selectHost}</label>
            <select className="select" value={alias} onChange={(e) => setAlias(e.target.value)}>
              {hosts.map((h) => (
                <option key={h.alias} value={h.alias}>
                  {h.alias} ({h.host})
                </option>
              ))}
            </select>
          </div>
          <div className="form-field">
            <label className="form-label">{t.tunnels.localPort}</label>
            <input
              className="input mono"
              type="number"
              value={localPort}
              onChange={(e) => setLocalPort(e.target.value)}
              placeholder="0 (auto)"
            />
          </div>
          <div className="form-field">
            <label className="form-label">{t.tunnels.remoteHost}</label>
            <input className="input mono" value={remoteHost} onChange={(e) => setRemoteHost(e.target.value)} />
          </div>
          <div className="form-field">
            <label className="form-label">{t.tunnels.remotePort}</label>
            <input
              className="input mono"
              type="number"
              value={remotePort}
              onChange={(e) => setRemotePort(e.target.value)}
            />
          </div>
        </div>
        <div className="toolbar" style={{ marginTop: 10, marginBottom: 0 }}>
          <button className="btn btn-primary" disabled={!alias || starting} onClick={() => void handleStart()}>
            <Play size={13} /> {t.tunnels.startTunnel}
          </button>
          <button className="btn" onClick={() => void refreshTunnels()}>
            <RefreshCw size={13} /> {t.common.refresh}
          </button>
        </div>
      </div>

      <div className="muted" style={{ marginBottom: 6, fontSize: 11.5 }}>
        {t.tunnels.activeTunnels}
      </div>

      {tunnels.length === 0 ? (
        <div className="empty-state">{t.tunnels.noTunnels}</div>
      ) : (
        <table className="data-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Host</th>
              <th>Local</th>
              <th>Remote</th>
              <th>State</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {tunnels.map((tun) => (
              <tr key={tun.id}>
                <td className="mono">{tun.id}</td>
                <td className="mono">{tun.alias}</td>
                <td className="mono">
                  127.0.0.1:{tun.localPort}{' '}
                  <button className="btn btn-sm btn-icon" onClick={() => void handleCopy(tun.localPort)}>
                    <Copy size={11} />
                  </button>
                </td>
                <td className="mono">
                  {tun.remoteHost}:{tun.remotePort}
                </td>
                <td>
                  <span className={`badge ${tun.state === 'forwarding' ? 'badge-success' : 'badge-warning'}`}>
                    {tun.state}
                  </span>
                </td>
                <td>
                  <button className="btn btn-sm btn-danger" onClick={() => void handleStop(tun.id)}>
                    <Square size={11} /> {t.tunnels.stop}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
};
