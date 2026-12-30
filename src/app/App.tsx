import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  FileText,
  FolderSync,
  Globe,
  KeyRound,
  Layers,
  Network,
  Server,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { bridge } from './bridge';
import { AuditPanel } from './components/AuditPanel';
import { ClusterPanel } from './components/ClusterPanel';
import { GrantsPanel } from './components/GrantsPanel';
import { HostsPanel } from './components/HostsPanel';
import { KeysPanel } from './components/KeysPanel';
import { TerminalPanel } from './components/TerminalPanel';
import { TransferPanel } from './components/TransferPanel';
import { TunnelsPanel } from './components/TunnelsPanel';
import { useT, type Lang } from './i18n';
import type { AppServerState, TabKey, TunnelInfo } from './types';

const DEFAULT_STATE: AppServerState = {
  hosts: [],
  keys: [],
  tunnels: [],
  terminals: [],
  grants: { globalDefault: 'ro', projects: {} },
  uiState: {
    lang: 'zh',
    activeTab: 'hosts',
    activeProject: '*',
    connectTimeoutMs: 30_000,
    terminalFontFamily: '',
    recentCommands: [],
  },
  roots: [],
  activeProject: '*',
  dataDir: '',
};

const VALID_TABS = new Set<TabKey>(['hosts', 'terminal', 'transfer', 'tunnels', 'cluster', 'keys', 'grants', 'audit']);

function detectInitialTheme(): 'light' | 'dark' {
  if (typeof document !== 'undefined') {
    if (document.documentElement.dataset.theme === 'dark' || document.documentElement.classList.contains('dark')) {
      return 'dark';
    }
    if (document.documentElement.dataset.theme === 'light' || document.documentElement.classList.contains('light')) {
      return 'light';
    }
  }
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'dark';
}

export const App: React.FC = () => {
  const [state, setState] = useState<AppServerState>(DEFAULT_STATE);
  const [activeTab, setActiveTab] = useState<TabKey>('hosts');
  const [lang, setLang] = useState<Lang>('zh');
  const [theme, setTheme] = useState<'light' | 'dark'>(detectInitialTheme);
  const [canSendMessage, setCanSendMessage] = useState(false);
  const [toast, setToast] = useState<{ msg: string; kind: 'info' | 'success' | 'error' } | null>(null);
  const [terminalLaunch, setTerminalLaunch] = useState<{ alias: string; seq: number } | null>(null);
  const [sftpTarget, setSftpTarget] = useState<{ alias?: string; path?: string; seq?: number }>({});
  const [focusedAlias, setFocusedAlias] = useState<string | undefined>(undefined);
  const hydratedTabRef = useRef(false);

  const t = useT(lang);

  const notify = useCallback((msg: string, kind: 'info' | 'success' | 'error' = 'info') => {
    setToast({ msg, kind });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 3200);
    return () => clearTimeout(timer);
  }, [toast]);

  const applyServerState = useCallback((next: AppServerState, applyInitial = false) => {
    setState(next);
    setLang(next.uiState.lang === 'en' ? 'en' : 'zh');

    const persistedTab = VALID_TABS.has(next.uiState.activeTab) ? next.uiState.activeTab : 'hosts';

    if (applyInitial && next.initial) {
      const targetTab = next.initial.tab && VALID_TABS.has(next.initial.tab) ? next.initial.tab : persistedTab;
      setActiveTab(targetTab);
      hydratedTabRef.current = true;

      if (next.initial.alias) {
        const alias = next.initial.alias;
        setFocusedAlias(alias);
        if (targetTab === 'terminal') {
          setTerminalLaunch({ alias, seq: Date.now() });
        } else if (targetTab === 'transfer') {
          setSftpTarget({ alias, path: next.initial.remote_path || '/', seq: Date.now() });
        }
      } else if (targetTab === 'transfer' && next.initial.remote_path) {
        setSftpTarget({ path: next.initial.remote_path, seq: Date.now() });
      }
      return;
    }

    // Restore persisted activeTab on initial connect hydration (when no explicit initial.tab arrived)
    if (!hydratedTabRef.current) {
      hydratedTabRef.current = true;
      setActiveTab(persistedTab);
    }
  }, []);

  const refreshState = useCallback(async () => {
    const res = await bridge.callTool<AppServerState>('app_state', { op: 'get' });
    if (res.ok && res.data) {
      applyServerState(res.data, false);
    }
  }, [applyServerState]);

  useEffect(() => {
    bridge.setListeners({
      onToolResult: (incoming) => applyServerState(incoming, true),
      onHostContext: (ctx) => {
        if (ctx.theme === 'dark' || ctx.theme === 'light') {
          setTheme(ctx.theme);
        }
      },
    });
    void bridge.connect().then(async (caps) => {
      setCanSendMessage(caps.canSendMessage);
      if (caps.hostContext?.theme === 'dark' || caps.hostContext?.theme === 'light') {
        setTheme(caps.hostContext.theme);
      }
      await refreshState();
    });
  }, [applyServerState, refreshState]);

  const handleToggleLang = async () => {
    const nextLang: Lang = lang === 'zh' ? 'en' : 'zh';
    setLang(nextLang);
    await bridge.callTool('app_state', { op: 'patch', patch: { lang: nextLang } });
  };

  const handleTabChange = (tab: TabKey) => {
    setActiveTab(tab);
    void bridge.callTool('app_state', { op: 'patch', patch: { activeTab: tab } });
  };

  const handleOpenTerminal = (alias: string) => {
    setActiveTab('terminal');
    setTerminalLaunch({ alias, seq: Date.now() });
  };

  const handleOpenSftp = (alias: string) => {
    setSftpTarget({ alias, path: '/', seq: Date.now() });
    setActiveTab('transfer');
  };

  const handleTunnelsChange = useCallback((tunnels: TunnelInfo[]) => {
    setState((prev) => ({ ...prev, tunnels }));
  }, []);

  const tabs: Array<{ key: TabKey; label: string; icon: React.ReactNode }> = [
    { key: 'hosts', label: t.tabs.hosts, icon: <Server size={13} /> },
    { key: 'terminal', label: t.tabs.terminal, icon: <Terminal size={13} /> },
    { key: 'transfer', label: t.tabs.transfer, icon: <FolderSync size={13} /> },
    { key: 'tunnels', label: t.tabs.tunnels, icon: <Network size={13} /> },
    { key: 'cluster', label: t.tabs.cluster, icon: <Layers size={13} /> },
    { key: 'keys', label: t.tabs.keys, icon: <KeyRound size={13} /> },
    { key: 'grants', label: t.tabs.grants, icon: <ShieldCheck size={13} /> },
    { key: 'audit', label: t.tabs.audit, icon: <FileText size={13} /> },
  ];

  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="brand">
          <Terminal size={16} color="var(--text-info)" />
          <span>{t.brand}</span>
        </div>

        <nav className="nav-tabs">
          {tabs.map((tab) => (
            <button
              key={tab.key}
              className={`nav-tab ${activeTab === tab.key ? 'active' : ''}`}
              onClick={() => handleTabChange(tab.key)}
            >
              {tab.icon}
              <span>{tab.label}</span>
            </button>
          ))}
        </nav>

        <div className="header-actions">
          <button className="btn btn-sm" onClick={() => void handleToggleLang()}>
            <Globe size={12} /> {lang === 'zh' ? 'EN' : '中文'}
          </button>
        </div>
      </header>

      <div className="project-bar">
        <span>
          {t.common.project}: <strong className="mono">{state.activeProject}</strong>
        </span>
        <span>
          {state.hosts.length} {t.tabs.hosts} · {state.tunnels.length} {t.tabs.tunnels} ·{' '}
          <span className="badge badge-info">default: {state.grants.globalDefault}</span>
        </span>
      </div>

      <main className="app-body">
        {activeTab === 'hosts' && (
          <HostsPanel
            lang={lang}
            hosts={state.hosts}
            keys={state.keys}
            initialAlias={focusedAlias}
            onRefresh={refreshState}
            onOpenTerminal={handleOpenTerminal}
            onOpenSftp={handleOpenSftp}
            onNotify={notify}
          />
        )}

        {/* Keep TerminalPanel mounted while hidden so open xterm state survives tab switches cleanly */}
        <div style={{ display: activeTab === 'terminal' ? 'flex' : 'none', flex: 1, minHeight: 0, flexDirection: 'column' }}>
          <TerminalPanel
            lang={lang}
            hosts={state.hosts}
            initialSessions={state.terminals}
            fontFamily={state.uiState.terminalFontFamily}
            theme={theme}
            canSendMessage={canSendMessage}
            isVisible={activeTab === 'terminal'}
            launchRequest={terminalLaunch}
            onNotify={notify}
          />
        </div>

        {activeTab === 'transfer' && (
          <TransferPanel
            lang={lang}
            hosts={state.hosts}
            initialAlias={sftpTarget.alias ?? focusedAlias}
            initialPath={sftpTarget.path}
            targetSeq={sftpTarget.seq}
            onNotify={notify}
          />
        )}

        {activeTab === 'tunnels' && (
          <TunnelsPanel
            lang={lang}
            hosts={state.hosts}
            initialAlias={focusedAlias}
            initialTunnels={state.tunnels}
            isVisible={activeTab === 'tunnels'}
            onTunnelsChange={handleTunnelsChange}
            onNotify={notify}
          />
        )}

        {activeTab === 'cluster' && (
          <ClusterPanel
            lang={lang}
            hosts={state.hosts}
            initialAlias={focusedAlias}
            recentCommands={state.uiState.recentCommands}
            activeProject={state.activeProject}
            onNotify={notify}
          />
        )}

        {activeTab === 'keys' && (
          <KeysPanel lang={lang} keys={state.keys} onRefresh={refreshState} onNotify={notify} />
        )}

        {activeTab === 'grants' && (
          <GrantsPanel
            lang={lang}
            grants={state.grants}
            hosts={state.hosts}
            uiState={state.uiState}
            activeProject={state.activeProject}
            initialAlias={focusedAlias}
            onRefresh={refreshState}
            onNotify={notify}
          />
        )}

        {activeTab === 'audit' && (
          <AuditPanel lang={lang} initialAlias={focusedAlias} isVisible={activeTab === 'audit'} />
        )}
      </main>

      {toast && <div className={`toast ${toast.kind}`}>{toast.msg}</div>}
    </div>
  );
};
