import React, { useCallback, useEffect, useRef, useState } from 'react';
import { FitAddon } from '@xterm/addon-fit';
import { Terminal as XTerm, type IDisposable, type ITheme } from '@xterm/xterm';
import { Paperclip, Plus, Send, X } from 'lucide-react';
import { bridge } from '../bridge';
import { useT, type Lang } from '../i18n';
import type { SshPanelHostSummary, TerminalAuthPrompt, TerminalPollResult, TerminalSessionInfo } from '../types';

interface Props {
  lang: Lang;
  hosts: SshPanelHostSummary[];
  initialSessions: TerminalSessionInfo[];
  fontFamily: string;
  theme?: 'light' | 'dark';
  canSendMessage?: boolean;
  isVisible: boolean;
  launchRequest?: { alias: string; seq: number } | null;
  onNotify: (msg: string, kind?: 'info' | 'success' | 'error') => void;
}

const DEFAULT_FONT_FAMILY = 'ui-monospace, "SF Mono", SFMono-Regular, Menlo, Monaco, Consolas, monospace';

const XTERM_DARK_THEME: ITheme = {
  background: '#0d1117',
  foreground: '#e6edf3',
  cursor: '#58a6ff',
  selectionBackground: 'rgba(88, 166, 255, 0.3)',
};

const XTERM_LIGHT_THEME: ITheme = {
  background: '#f8fafc',
  foreground: '#1e293b',
  cursor: '#2563eb',
  selectionBackground: 'rgba(37, 99, 235, 0.22)',
};

function resolveFontFamily(custom: string): string {
  const trimmed = custom.trim();
  return trimmed ? `${trimmed}, ${DEFAULT_FONT_FAMILY}` : DEFAULT_FONT_FAMILY;
}

export const TerminalPanel: React.FC<Props> = ({
  lang,
  hosts,
  initialSessions,
  fontFamily,
  theme = 'dark',
  canSendMessage = false,
  isVisible,
  launchRequest,
  onNotify,
}) => {
  const t = useT(lang);
  const [sessions, setSessions] = useState<TerminalSessionInfo[]>(initialSessions);
  const [activeId, setActiveId] = useState<string>(initialSessions[0]?.sessionId ?? '');
  const [selectedAlias, setSelectedAlias] = useState<string>(hosts[0]?.alias ?? '');
  const [opening, setOpening] = useState(false);
  const [dims, setDims] = useState<{ cols: number; rows: number } | null>(null);
  const [authPrompt, setAuthPrompt] = useState<{ sessionId: string; prompt: TerminalAuthPrompt } | null>(null);
  const [authAnswers, setAuthAnswers] = useState<string[]>([]);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const xtermRef = useRef<XTerm | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const disposablesRef = useRef<IDisposable[]>([]);
  const activeIdRef = useRef<string>(activeId);
  const isVisibleRef = useRef<boolean>(isVisible);
  const fontFamilyRef = useRef<string>(fontFamily);
  const themeRef = useRef<'light' | 'dark'>(theme);
  const langRef = useRef<Lang>(lang);
  const onNotifyRef = useRef(onNotify);
  const lastSeqRef = useRef<number>(0);
  const seenAuthSeqRef = useRef<number>(0);
  const handledAuthSeqRef = useRef<number>(0);
  const isFirstInitialSessionsRef = useRef<boolean>(true);
  const lastLaunchSeqRef = useRef<number>(0);
  const lastSentSizeRef = useRef<{ sessionId: string; cols: number; rows: number } | null>(null);
  const resizeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const fitRafRef = useRef<number | null>(null);
  const inputQueueRef = useRef<{ sessionId: string; buf: string; flushing: boolean }>({
    sessionId: '',
    buf: '',
    flushing: false,
  });

  activeIdRef.current = activeId;
  isVisibleRef.current = isVisible;
  fontFamilyRef.current = fontFamily;
  themeRef.current = theme;
  langRef.current = lang;
  onNotifyRef.current = onNotify;

  // Initialize KBI answers cleanly in an effect (including multi-step KBI with same prompt count)
  useEffect(() => {
    if (authPrompt) {
      setAuthAnswers(authPrompt.prompt.prompts.map(() => ''));
    } else {
      setAuthAnswers([]);
    }
  }, [authPrompt?.sessionId, authPrompt?.prompt.authSeq, authPrompt?.prompt.prompts.length]);

  useEffect(() => {
    if (!selectedAlias && hosts[0]) setSelectedAlias(hosts[0].alias);
  }, [hosts, selectedAlias]);

  // Sync authoritative server terminal sessions (rehydrate on reopen and prune closed/revoked tabs)
  useEffect(() => {
    if (isFirstInitialSessionsRef.current) {
      isFirstInitialSessionsRef.current = false;
      return;
    }
    const serverIds = new Set(initialSessions.map((s) => s.sessionId));
    setSessions((prev) => {
      const prevById = new Map(prev.map((s) => [s.sessionId, s]));
      return initialSessions.map((s) => {
        const existing = prevById.get(s.sessionId);
        return existing ? { ...s, lastSeq: Math.max(existing.lastSeq, s.lastSeq) } : s;
      });
    });
    setActiveId((cur) => {
      if (cur && serverIds.has(cur)) return cur;
      const next = initialSessions[0]?.sessionId ?? '';
      if (!next) {
        xtermRef.current?.reset();
        setDims(null);
      }
      return next;
    });
    setAuthPrompt((cur) => (cur && serverIds.has(cur.sessionId) ? cur : null));
  }, [initialSessions]);

  const sendResize = useCallback((sessionId: string, cols: number, rows: number, force = false) => {
    if (!sessionId || cols < 20 || rows < 4) return;
    const last = lastSentSizeRef.current;
    if (!force && last && last.sessionId === sessionId && last.cols === cols && last.rows === rows) {
      return;
    }
    lastSentSizeRef.current = { sessionId, cols, rows };
    void bridge.callTool('app_terminal', { op: 'resize', session_id: sessionId, cols, rows });
  }, []);

  const scheduleResize = useCallback(
    (sessionId: string, cols: number, rows: number) => {
      if (!sessionId) return;
      if (resizeTimerRef.current) clearTimeout(resizeTimerRef.current);
      resizeTimerRef.current = setTimeout(() => {
        resizeTimerRef.current = null;
        sendResize(sessionId, cols, rows);
      }, 60);
    },
    [sendResize],
  );

  const flushInputQueue = useCallback(async () => {
    const queue = inputQueueRef.current;
    if (queue.flushing) return;
    queue.flushing = true;
    try {
      while (queue.buf.length > 0) {
        const sid = queue.sessionId;
        const payload = queue.buf;
        queue.buf = '';
        if (!sid || sid !== activeIdRef.current) break;
        const res = await bridge.callTool<{ written?: boolean }>('app_terminal', {
          op: 'write',
          session_id: sid,
          data: payload,
        });
        if (!res.ok) {
          const errMsg = res.error ?? 'Failed to write to terminal session';
          queue.buf = '';
          if (sid === activeIdRef.current) {
            xtermRef.current?.writeln(`\r\n\x1b[31m[Write error: ${errMsg}]\x1b[0m`);
            onNotifyRef.current(errMsg, 'error');
            if (res.code === 'UNAUTHORIZED_PROJECT' || res.code === 'READ_ONLY' || res.code === 'NOT_FOUND') {
              setSessions((prev) =>
                prev.map((s) => (s.sessionId === sid ? { ...s, state: 'exited', exitError: errMsg } : s)),
              );
            }
          }
          break;
        }
      }
    } finally {
      queue.flushing = false;
      if (queue.buf.length > 0 && queue.sessionId === activeIdRef.current) {
        void flushInputQueue();
      }
    }
  }, []);

  // Lazily create and open xterm ONLY once container has real visible pixel dimensions.
  // Opening xterm inside a `display: none` ancestor corrupts cell metrics & FitAddon geometry.
  const ensureTerm = useCallback((): { term: XTerm; fit: FitAddon } | null => {
    if (xtermRef.current && fitRef.current) {
      return { term: xtermRef.current, fit: fitRef.current };
    }
    const el = containerRef.current;
    if (!el || !isVisibleRef.current || el.clientWidth < 40 || el.clientHeight < 40) {
      return null;
    }

    const term = new XTerm({
      convertEol: false,
      cursorBlink: true,
      fontSize: 13,
      lineHeight: 1.2,
      macOptionIsMeta: true,
      fontFamily: resolveFontFamily(fontFamilyRef.current),
      theme: themeRef.current === 'light' ? XTERM_LIGHT_THEME : XTERM_DARK_THEME,
      scrollback: 5000,
    });

    term.attachCustomKeyEventHandler((ev) => {
      if (ev.type === 'keydown' && ev.ctrlKey && ev.shiftKey && ev.key.toLowerCase() === 'c' && term.hasSelection()) {
        const text = term.getSelection();
        if (text) void navigator.clipboard?.writeText(text).catch(() => {});
        return false;
      }
      return true;
    });

    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);

    const dataDisposable = term.onData((data) => {
      const sid = activeIdRef.current;
      if (!sid) return;
      const queue = inputQueueRef.current;
      if (queue.sessionId !== sid) {
        queue.sessionId = sid;
        queue.buf = '';
      }
      queue.buf += data;
      void flushInputQueue();
    });

    const resizeDisposable = term.onResize(({ cols, rows }) => {
      setDims((prev) => (prev && prev.cols === cols && prev.rows === rows ? prev : { cols, rows }));
      const container = containerRef.current;
      if (!isVisibleRef.current || !container || container.clientWidth < 40 || container.clientHeight < 40) {
        return;
      }
      const sid = activeIdRef.current;
      if (sid) scheduleResize(sid, cols, rows);
    });

    xtermRef.current = term;
    fitRef.current = fit;
    disposablesRef.current = [dataDisposable, resizeDisposable];
    return { term, fit };
  }, [flushInputQueue, scheduleResize]);

  const fitNow = useCallback((): { cols: number; rows: number } | null => {
    const el = containerRef.current;
    if (!isVisibleRef.current || !el || el.clientWidth < 40 || el.clientHeight < 40) {
      return null;
    }
    const inst = ensureTerm();
    if (!inst) return null;
    try {
      inst.fit.fit();
    } catch {
      return null;
    }
    const { cols, rows } = inst.term;
    if (cols < 20 || rows < 4) return null;
    setDims((prev) => (prev && prev.cols === cols && prev.rows === rows ? prev : { cols, rows }));
    return { cols, rows };
  }, [ensureTerm]);

  const waitForLayoutAndFit = useCallback(async (): Promise<{ cols: number; rows: number }> => {
    for (let i = 0; i < 12; i += 1) {
      const measured = fitNow();
      if (measured) return measured;
      await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
    }
    const fallback = xtermRef.current;
    if (fallback && fallback.cols >= 20 && fallback.rows >= 4) {
      return { cols: fallback.cols, rows: fallback.rows };
    }
    return { cols: 100, rows: 28 };
  }, [fitNow]);

  // Observe container & window resizes and dispose xterm on unmount
  useEffect(() => {
    const el = containerRef.current;
    const triggerFit = () => {
      if (fitRafRef.current !== null) cancelAnimationFrame(fitRafRef.current);
      fitRafRef.current = requestAnimationFrame(() => {
        fitRafRef.current = null;
        const measured = fitNow();
        if (measured && activeIdRef.current) {
          scheduleResize(activeIdRef.current, measured.cols, measured.rows);
        }
      });
    };

    window.addEventListener('resize', triggerFit);
    const observer =
      el && typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(() => {
            triggerFit();
          })
        : null;
    if (el && observer) observer.observe(el);

    return () => {
      if (fitRafRef.current !== null) cancelAnimationFrame(fitRafRef.current);
      if (resizeTimerRef.current) clearTimeout(resizeTimerRef.current);
      observer?.disconnect();
      window.removeEventListener('resize', triggerFit);
      for (const d of disposablesRef.current) d.dispose();
      disposablesRef.current = [];
      xtermRef.current?.dispose();
      xtermRef.current = null;
      fitRef.current = null;
    };
  }, [fitNow, scheduleResize]);

  // Refit, sync PTY size, and focus whenever Terminal tab becomes visible or fonts finish loading
  useEffect(() => {
    if (!isVisible) return;
    let cancelled = false;
    const syncVisible = () => {
      if (cancelled) return;
      const measured = fitNow();
      if (measured && activeIdRef.current) {
        sendResize(activeIdRef.current, measured.cols, measured.rows, true);
      }
      xtermRef.current?.focus();
    };
    const raf1 = requestAnimationFrame(() => {
      syncVisible();
      requestAnimationFrame(syncVisible);
    });
    if (typeof document !== 'undefined' && document.fonts?.ready) {
      void document.fonts.ready.then(syncVisible);
    }
    return () => {
      cancelled = true;
      cancelAnimationFrame(raf1);
    };
  }, [isVisible, fitNow, sendResize]);

  // Apply live fontFamily changes without reconnecting
  useEffect(() => {
    if (!xtermRef.current) return;
    xtermRef.current.options.fontFamily = resolveFontFamily(fontFamily);
    const measured = fitNow();
    if (measured && activeIdRef.current) {
      sendResize(activeIdRef.current, measured.cols, measured.rows, true);
    }
  }, [fontFamily, fitNow, sendResize]);

  // Dynamically sync xterm theme with host light/dark mode
  useEffect(() => {
    if (!xtermRef.current) return;
    xtermRef.current.options.theme = theme === 'light' ? XTERM_LIGHT_THEME : XTERM_DARK_THEME;
  }, [theme]);

  const openNewTerminal = useCallback(
    async (alias: string) => {
      if (!alias) return;
      setOpening(true);
      try {
        const { cols, rows } = await waitForLayoutAndFit();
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
        lastSentSizeRef.current = { sessionId: created.sessionId, cols, rows };
        setSessions((prev) => [...prev, created]);
        setActiveId(created.sessionId);
      } finally {
        setOpening(false);
      }
    },
    [onNotify, waitForLayoutAndFit],
  );

  useEffect(() => {
    if (launchRequest && launchRequest.seq !== lastLaunchSeqRef.current) {
      lastLaunchSeqRef.current = launchRequest.seq;
      setSelectedAlias(launchRequest.alias);
      void openNewTerminal(launchRequest.alias);
    }
  }, [launchRequest, openNewTerminal]);

  // Attach & long-poll loop for the active terminal tab
  useEffect(() => {
    if (!activeId) return;
    let cancelled = false;
    let wasReady = false;
    lastSeqRef.current = 0;
    seenAuthSeqRef.current = 0;
    handledAuthSeqRef.current = 0;

    const applyPollResult = (res: TerminalPollResult) => {
      if (cancelled) return;
      if (res.truncated) {
        const notice =
          langRef.current === 'zh'
            ? '[提示: 部分终端输出因缓冲区上限已被截断]'
            : '[Notice: Some terminal output was truncated due to scrollback buffer limit]';
        xtermRef.current?.writeln(`\r\n\x1b[33m${notice}\x1b[0m`);
      }
      for (const ch of res.chunks) {
        xtermRef.current?.write(ch.data);
      }
      lastSeqRef.current = res.lastSeq;
      if (!wasReady && res.state === 'ready') {
        wasReady = true;
        const measured = fitNow();
        if (measured) {
          sendResize(res.sessionId, measured.cols, measured.rows, true);
        }
        xtermRef.current?.focus();
      }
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
        const seq = res.pendingAuth.authSeq ?? 0;
        if (seq > seenAuthSeqRef.current) {
          seenAuthSeqRef.current = seq;
        }
        if (seq > handledAuthSeqRef.current) {
          setAuthPrompt((cur) => {
            if (cur?.sessionId === res.sessionId && (cur.prompt.authSeq ?? 0) === seq) return cur;
            return { sessionId: res.sessionId, prompt: res.pendingAuth! };
          });
        }
      } else {
        setAuthPrompt((cur) => (cur?.sessionId === res.sessionId ? null : cur));
      }
    };

    const runLoop = async () => {
      // Wait until the Terminal tab is visible and xterm is mounted before attaching,
      // otherwise initial scrollback replay would be dropped when xtermRef.current is null.
      while (!cancelled && (!isVisibleRef.current || !ensureTerm())) {
        await new Promise((r) => setTimeout(r, 80));
      }
      if (cancelled) return;

      const { cols, rows } = await waitForLayoutAndFit();
      if (cancelled || !xtermRef.current) return;

      const term = xtermRef.current;
      term.reset();
      term.focus();

      lastSentSizeRef.current = { sessionId: activeId, cols, rows };
      const attached = await bridge.callTool<TerminalPollResult>('app_terminal', {
        op: 'attach',
        session_id: activeId,
        cols,
        rows,
      });
      if (cancelled) return;
      if (!attached.ok || !attached.data) {
        const errMsg = attached.error ?? 'Session ended';
        xtermRef.current?.writeln(`\r\n\x1b[31m[${errMsg}]\x1b[0m`);
        setSessions((prev) =>
          prev.map((s) => (s.sessionId === activeId ? { ...s, state: 'exited', exitError: errMsg } : s)),
        );
        onNotifyRef.current(errMsg, 'error');
        return;
      }
      wasReady = attached.data.state === 'ready';
      applyPollResult(attached.data);

      let consecutiveErrors = 0;
      while (!cancelled) {
        if (document.hidden || !isVisibleRef.current) {
          await new Promise((r) => setTimeout(r, 350));
          continue;
        }
        const poll = await bridge.callTool<TerminalPollResult>('app_terminal', {
          op: 'poll',
          session_id: activeId,
          after_seq: lastSeqRef.current,
          after_auth_seq: seenAuthSeqRef.current,
          wait_ms: 450,
        });
        if (cancelled) break;
        if (!poll.ok || !poll.data) {
          const errMsg = poll.error ?? 'Terminal session disconnected';
          const isFatal =
            poll.code === 'UNAUTHORIZED_PROJECT' || poll.code === 'READ_ONLY' || poll.code === 'NOT_FOUND';
          consecutiveErrors += 1;
          if (isFatal || consecutiveErrors >= 3) {
            xtermRef.current?.writeln(`\r\n\x1b[31m[Disconnected: ${errMsg}]\x1b[0m`);
            setSessions((prev) =>
              prev.map((s) => (s.sessionId === activeId ? { ...s, state: 'exited', exitError: errMsg } : s)),
            );
            onNotifyRef.current(errMsg, 'error');
            break;
          }
          await new Promise((r) => setTimeout(r, 300));
          continue;
        }
        consecutiveErrors = 0;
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
  }, [activeId, ensureTerm, fitNow, sendResize, waitForLayoutAndFit]);

  const handleCloseTab = async (sessionId: string) => {
    const res = await bridge.callTool<{ closed: boolean }>('app_terminal', {
      op: 'close',
      session_id: sessionId,
    });
    if (!res.ok) {
      onNotify(res.error ?? 'Failed to close terminal', 'error');
      return;
    }
    setAuthPrompt((cur) => (cur?.sessionId === sessionId ? null : cur));
    setSessions((prev) => {
      const next = prev.filter((s) => s.sessionId !== sessionId);
      if (activeId === sessionId) {
        const nextActive = next[0]?.sessionId ?? '';
        setActiveId(nextActive);
        if (!nextActive) {
          xtermRef.current?.reset();
          setDims(null);
        }
      }
      return next;
    });
  };

  const handleSubmitAuth = async () => {
    if (!authPrompt) return;
    const seq = authPrompt.prompt.authSeq ?? 0;
    const sid = authPrompt.sessionId;
    const answers = [...authAnswers];
    if (sid === activeIdRef.current) {
      handledAuthSeqRef.current = Math.max(handledAuthSeqRef.current, seq);
      seenAuthSeqRef.current = Math.max(seenAuthSeqRef.current, seq);
    }
    setAuthPrompt(null);
    await bridge.callTool('app_terminal', {
      op: 'auth_response',
      session_id: sid,
      responses: answers,
    });
  };

  const handleCancelAuth = async () => {
    if (!authPrompt) return;
    const seq = authPrompt.prompt.authSeq ?? 0;
    const sid = authPrompt.sessionId;
    if (sid === activeIdRef.current) {
      handledAuthSeqRef.current = Math.max(handledAuthSeqRef.current, seq);
      seenAuthSeqRef.current = Math.max(seenAuthSeqRef.current, seq);
    }
    setAuthPrompt(null);
    await bridge.callTool('app_terminal', {
      op: 'auth_response',
      session_id: sid,
      responses: [],
    });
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
      { id: `term:${activeId}`, description: `Terminal output from ${active?.alias ?? activeId}` },
    );
    if (status === 'failed') {
      onNotify(t.common.attachFailed, 'error');
    } else {
      onNotify(status === 'attached' ? t.common.attached : t.common.copied, 'success');
    }
  };

  const handleSendToAi = async () => {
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
    const label = active?.alias ?? activeId;
    const snippet = (res.data.text || '(empty terminal output)').slice(-8000);
    const prompt =
      lang === 'zh'
        ? `请帮我诊断远端主机 \`@ssh:${label}\` 的终端输出：\n\`\`\`text\n${snippet}\n\`\`\``
        : `Please diagnose the following terminal output from \`@ssh:${label}\`:\n\`\`\`text\n${snippet}\n\`\`\``;
    const sent = await bridge.sendChatMessage(prompt);
    if (sent) {
      onNotify(t.terminal.sentToAi, 'success');
      return;
    }
    const fallback = await bridge.attachContext(`@ssh:${label} terminal`, snippet, {
      id: `term:${activeId}`,
      description: `Terminal output from ${label}`,
    });
    if (fallback === 'failed') {
      onNotify(t.common.attachFailed, 'error');
    } else {
      onNotify(fallback === 'attached' ? t.common.attached : t.common.copied, 'success');
    }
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
          <>
            <button className="btn" onClick={() => void handleAttachSnapshot()}>
              <Paperclip size={13} /> {t.terminal.attachSnapshot}
            </button>
            <button
              className="btn"
              title={canSendMessage ? t.terminal.sendToAi : t.terminal.attachSnapshot}
              onClick={() => void handleSendToAi()}
            >
              <Send size={13} /> {t.terminal.sendToAi}
            </button>
          </>
        )}
        {dims && (
          <span className="badge mono" style={{ marginLeft: 'auto' }}>
            {dims.cols}×{dims.rows}
          </span>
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

      <div className="terminal-stage" onClick={() => xtermRef.current?.focus()}>
        <div ref={containerRef} className="terminal-canvas" />
        {sessions.length === 0 && (
          <div className="terminal-placeholder">
            <div style={{ maxWidth: 420 }}>{t.terminal.noTabs}</div>
          </div>
        )}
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
              <button className="btn" onClick={() => void handleCancelAuth()}>
                {t.common.cancel}
              </button>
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
