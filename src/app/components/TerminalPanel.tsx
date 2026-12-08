import React, { useEffect, useRef, useState } from 'react';
import { FitAddon } from '@xterm/addon-fit';
import { Terminal as XTerm } from '@xterm/xterm';
import { Paperclip, Plus, X } from 'lucide-react';
import { bridge } from '../bridge';
import { useT, type Lang } from '../i18n';
import type { SshPanelHostSummary, TerminalAuthPrompt, TerminalPollResult, TerminalSessionInfo } from '../types';

interface Props {
  lang: Lang;
  hosts: SshPanelHostSummary[];
  initialSessions: TerminalSessionInfo[];
  fontFamily: string;
  launchRequest?: { alias: string; seq: number } | null;
  onNotify: (msg: string, kind?: 'info' | 'success' | 'error') => void;
}

export const TerminalPanel: React.FC<Props> = ({
  lang,
  hosts,
  initialSessions,
  fontFamily,
  launchRequest,
  onNotify,
}) => {
  const t = useT(lang);
  const [sessions, setSessions] = useState<TerminalSessionInfo[]>(initialSessions);
  const [activeId, setActiveId] = useState<string>(initialSessions[0]?.sessionId ?? '');
  const [selectedAlias, setSelectedAlias] = useState<string>(hosts[0]?.alias ?? '');
  const [opening, setOpening] = useState(false);
  const [authPrompt, setAuthPrompt] = useState<{ sessionId: string; prompt: TerminalAuthPrompt } | null>(null);
  const [authAnswers, setAuthAnswers] = useState<string[]>([]);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const xtermRef = useRef<XTerm | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const activeIdRef = useRef<string>(activeId);
  const lastSeqRef = useRef<number>(0);
  const lastLaunchSeqRef = useRef<number>(0);

  activeIdRef.current = activeId;

  useEffect(() => {
    if (!selectedAlias && hosts[0]) setSelectedAlias(hosts[0].alias);
  }, [hosts, selectedAlias]);

  const openNewTerminal = async (alias: string) => {
    if (!alias) return;
    setOpening(true);
    try {
      const cols = xtermRef.current?.cols ?? 100;
      const rows = xtermRef.current?.rows ?? 28;
      const res = await bridge.callTool<TerminalSessionInfo>('app_terminal', {
        op: 'open',
        alias,
        cols,
        rows,
      });
      if (!res.ok || !res.data) {
        onNotify(res.error ?? 'Failed to open terminal', 'error');
        return;
      }
      const created = res.data;
      setSessions((prev) => [...prev, created]);
      setActiveId(created.sessionId);
    } finally {
      setOpening(false);
    }
  };

  useEffect(() => {
    if (launchRequest && launchRequest.seq !== lastLaunchSeqRef.current) {
      lastLaunchSeqRef.current = launchRequest.seq;
      setSelectedAlias(launchRequest.alias);
      void openNewTerminal(launchRequest.alias);
    }
  }, [launchRequest]);

  // Mount single xterm instance and re-attach when activeId changes
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const term = new XTerm({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: fontFamily.trim() || 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      theme: {
        background: '#0d1117',
        foreground: '#e6edf3',
        cursor: '#58a6ff',
        selectionBackground: 'rgba(88, 166, 255, 0.3)',
      },
      scrollback: 5000,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);
    fit.fit();

    xtermRef.current = term;
    fitRef.current = fit;

    // Input batching for smooth typing over MCP
    let inputBuf = '';
    let flushTimer: ReturnType<typeof setTimeout> | null = null;
    const flushInput = () => {
      flushTimer = null;
      const sid = activeIdRef.current;
      if (!sid || !inputBuf) return;
      const payload = inputBuf;
      inputBuf = '';
      void bridge.callTool('app_terminal', { op: 'write', session_id: sid, data: payload });
    };

    const dataDisposable = term.onData((data) => {
      if (!activeIdRef.current) return;
      inputBuf += data;
      if (!flushTimer) {
        flushTimer = setTimeout(flushInput, 16);
      }
    });

    const resizeDisposable = term.onResize(({ cols, rows }) => {
      const sid = activeIdRef.current;
      if (!sid) return;
      void bridge.callTool('app_terminal', { op: 'resize', session_id: sid, cols, rows });
    });

    const observer = new ResizeObserver(() => {
      try {
        fit.fit();
      } catch {
        /* ignore hidden container */
      }
    });
    observer.observe(el);

    return () => {
      if (flushTimer) clearTimeout(flushTimer);
      observer.disconnect();
      dataDisposable.dispose();
      resizeDisposable.dispose();
      term.dispose();
      xtermRef.current = null;
      fitRef.current = null;
    };
  }, []);

  // Apply live fontFamily changes without reconnecting
  useEffect(() => {
    if (!xtermRef.current) return;
    xtermRef.current.options.fontFamily =
      fontFamily.trim() || 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace';
    try {
      fitRef.current?.fit();
    } catch {
      /* ignore */
    }
  }, [fontFamily]);

  // Attach & long-poll loop for the active terminal tab
  useEffect(() => {
    if (!activeId) return;
    let cancelled = false;
    const term = xtermRef.current;
    if (term) {
      term.reset();
      term.focus();
    }
    lastSeqRef.current = 0;

    const applyPollResult = (res: TerminalPollResult) => {
      if (cancelled) return;
      for (const ch of res.chunks) {
        xtermRef.current?.write(ch.data);
      }
      lastSeqRef.current = res.lastSeq;
      setSessions((prev) =>
        prev.map((s) =>
          s.sessionId === res.sessionId
            ? {
                ...s,
                state: res.state,
                lastSeq: res.lastSeq,
                exitCode: res.exitCode,
                exitError: res.exitError,
                pendingAuth: res.pendingAuth,
              }
            : s,
        ),
      );
      if (res.pendingAuth) {
        setAuthPrompt((cur) => {
          if (cur?.sessionId === res.sessionId) return cur;
          setAuthAnswers(res.pendingAuth!.prompts.map(() => ''));
          return { sessionId: res.sessionId, prompt: res.pendingAuth! };
        });
      } else {
        setAuthPrompt((cur) => (cur?.sessionId === res.sessionId ? null : cur));
      }
    };

    const runLoop = async () => {
      const cols = xtermRef.current?.cols ?? 100;
      const rows = xtermRef.current?.rows ?? 28;
      const attached = await bridge.callTool<TerminalPollResult>('app_terminal', {
        op: 'attach',
        session_id: activeId,
        cols,
        rows,
      });
      if (cancelled) return;
      if (!attached.ok || !attached.data) {
        xtermRef.current?.writeln(`\r\n\x1b[31m[${attached.error ?? 'Session ended'}]\x1b[0m`);
        return;
      }
      applyPollResult(attached.data);

      while (!cancelled) {
        if (document.hidden) {
          await new Promise((r) => setTimeout(r, 400));
          continue;
        }
        const poll = await bridge.callTool<TerminalPollResult>('app_terminal', {
          op: 'poll',
          session_id: activeId,
          after_seq: lastSeqRef.current,
          wait_ms: 450,
        });
        if (cancelled) break;
        if (!poll.ok || !poll.data) {
          break;
        }
        applyPollResult(poll.data);
        if (poll.data.state === 'exited') {
          const msg = poll.data.exitError
            ? `[Exited: ${poll.data.exitError}]`
            : `[Process exited with code ${poll.data.exitCode ?? 'null'}]`;
          xtermRef.current?.writeln(`\r\n\x1b[33m${msg}\x1b[0m`);
          break;
        }
      }
    };

    void runLoop();
    return () => {
      cancelled = true;
    };
  }, [activeId]);

  const handleCloseTab = async (sessionId: string) => {
    const res = await bridge.callTool<{ closed: boolean }>('app_terminal', {
      op: 'close',
      session_id: sessionId,
    });
    if (!res.ok) {
      onNotify(res.error ?? 'Failed to close terminal', 'error');
      return;
    }
    setSessions((prev) => {
      const next = prev.filter((s) => s.sessionId !== sessionId);
      if (activeId === sessionId) {
        setActiveId(next[0]?.sessionId ?? '');
      }
      return next;
    });
  };

  const handleSubmitAuth = async () => {
    if (!authPrompt) return;
    await bridge.callTool('app_terminal', {
      op: 'auth_response',
      session_id: authPrompt.sessionId,
      responses: authAnswers,
    });
    setAuthPrompt(null);
  };

  const handleAttachSnapshot = async () => {
    if (!activeId) return;
    const active = sessions.find((s) => s.sessionId === activeId);
    const res = await bridge.callTool<{ text: string }>('app_terminal', {
      op: 'snapshot',
      session_id: activeId,
    });
    if (!res.ok || !res.data) {
      onNotify(res.error ?? 'Snapshot failed', 'error');
      return;
    }
    const status = await bridge.attachContext(
      `@ssh:${active?.alias ?? activeId} terminal`,
      res.data.text || '(empty terminal output)',
    );
    onNotify(status === 'attached' ? t.common.attached : t.common.copied, 'success');
  };

  return (
    <div className="terminal-shell">
      <div className="terminal-bar">
        <select
          className="select"
          style={{ width: 200 }}
          value={selectedAlias}
          onChange={(e) => setSelectedAlias(e.target.value)}
        >
          {hosts.length === 0 && <option value="">{t.common.selectHost}</option>}
          {hosts.map((h) => (
            <option key={h.alias} value={h.alias}>
              {h.alias} ({h.user}@{h.host})
            </option>
          ))}
        </select>
        <button
          className="btn btn-primary"
          disabled={!selectedAlias || opening}
          onClick={() => void openNewTerminal(selectedAlias)}
        >
          <Plus size={14} /> {t.terminal.newTab}
        </button>
        {activeId && (
          <button className="btn" onClick={() => void handleAttachSnapshot()}>
            <Paperclip size={13} /> {t.terminal.attachSnapshot}
          </button>
        )}
      </div>

      {sessions.length > 0 && (
        <div className="terminal-tabs">
          {sessions.map((s) => (
            <div
              key={s.sessionId}
              className={`terminal-tab ${s.sessionId === activeId ? 'active' : ''}`}
              onClick={() => setActiveId(s.sessionId)}
            >
              <span
                style={{
                  width: 7,
                  height: 7,
                  borderRadius: '50%',
                  background: s.state === 'ready' ? '#34d399' : s.state === 'connecting' ? '#fbbf24' : '#f87171',
                }}
              />
              <span className="mono">{s.alias}</span>
              <span style={{ opacity: 0.7, fontSize: 10.5 }}>
                {s.state === 'ready'
                  ? t.terminal.ready
                  : s.state === 'connecting'
                    ? t.terminal.connecting
                    : t.terminal.exited}
              </span>
              <button
                style={{
                  border: 'none',
                  background: 'transparent',
                  color: 'inherit',
                  cursor: 'pointer',
                  padding: 0,
                  display: 'inline-flex',
                }}
                onClick={(e) => {
                  e.stopPropagation();
                  void handleCloseTab(s.sessionId);
                }}
              >
                <X size={12} />
              </button>
            </div>
          ))}
        </div>
      )}

      <div className="terminal-stage" style={{ display: sessions.length === 0 ? 'flex' : 'block', alignItems: 'center', justifyContent: 'center' }}>
        {sessions.length === 0 && (
          <div style={{ color: '#9ca3af', maxWidth: 420, textAlign: 'center', padding: 24 }}>{t.terminal.noTabs}</div>
        )}
        <div
          ref={containerRef}
          className="terminal-canvas"
          style={{ display: sessions.length === 0 ? 'none' : 'block' }}
        />
      </div>

      {authPrompt && (
        <div className="modal-backdrop">
          <div className="modal-card">
            <div className="modal-header">
              <span>{authPrompt.prompt.name || t.terminal.authTitle}</span>
            </div>
            {authPrompt.prompt.instructions && <p className="muted">{authPrompt.prompt.instructions}</p>}
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {authPrompt.prompt.prompts.map((p, idx) => (
                <div key={idx} className="form-field">
                  <label className="form-label">{p.prompt}</label>
                  <input
                    className="input"
                    type={p.echo ? 'text' : 'password'}
                    value={authAnswers[idx] ?? ''}
                    onChange={(e) => {
                      const next = [...authAnswers];
                      next[idx] = e.target.value;
                      setAuthAnswers(next);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') void handleSubmitAuth();
                    }}
                  />
                </div>
              ))}
            </div>
            <div className="modal-footer">
              <button className="btn btn-primary" onClick={() => void handleSubmitAuth()}>
                {t.terminal.submitAuth}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
