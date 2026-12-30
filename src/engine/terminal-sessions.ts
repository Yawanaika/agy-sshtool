/**
 * Pure-MCP PTY Session Registry (`McpTerminalRegistry`).
 *
 * Hosts persistent SSH PTY shells inside the MCP server with zero local HTTP/WS ports:
 * - Each session maintains a bounded UTF-8 scrollback ring buffer (default 256 KB)
 *   tagged with monotonic sequence numbers.
 * - The MCP App UI opens, writes, resizes, attaches (full scrollback replay), and
 *   polls (with optional short long-poll waitMs) purely over `app_terminal` tool calls.
 * - Survives panel close/reopen; reaps idle sessions after 15 minutes and retains
 *   exited sessions briefly (2 minutes) so the final screen remains readable.
 */
import { randomBytes } from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';
import { redactText } from 'agy-plugin-kit/redact';
import type { TerminalAuthPrompt, TerminalPollResult, TerminalSessionInfo } from '../protocol.js';
import type { KeyboardInteractiveHandler } from './connection-pool.js';
import type { ShellSession } from './pty.js';

const DEFAULT_MAX_BUFFER_BYTES = 256 * 1024;
const DEFAULT_IDLE_MS = 15 * 60_000;
const DEFAULT_EXIT_GRACE_MS = 2 * 60_000;
const DEFAULT_MAX_SESSIONS = 12;

interface ChunkRecord {
  seq: number;
  data: string;
  bytes: number;
}

interface HostedMcpTerminal {
  id: string;
  alias: string;
  createdAt: number;
  lastActivityAt: number;
  state: 'connecting' | 'ready' | 'exited';
  cols: number;
  rows: number;
  shell?: ShellSession;
  decoder: StringDecoder;
  chunks: Array<ChunkRecord | undefined>;
  chunkHead: number;
  bufferBytes: number;
  lastSeq: number;
  truncatedBeforeSeq: number;
  exitCode?: number | null;
  exitError?: string;
  authSeq: number;
  pendingAuth?: TerminalAuthPrompt;
  pendingAuthFinish?: (responses: string[]) => void;
  waiters: Set<() => void>;
  reapTimer?: ReturnType<typeof setTimeout>;
}

export interface McpTerminalDeps {
  openShell(
    alias: string,
    size: { cols: number; rows: number },
    onKeyboardInteractive?: KeyboardInteractiveHandler,
  ): Promise<ShellSession>;
  maxBufferBytes?: number;
  idleMs?: number;
  exitGraceMs?: number;
  maxSessions?: number;
}

function clampDim(value: unknown, min: number, max: number, fallback: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback;
  return Math.max(min, Math.min(max, Math.trunc(value)));
}

export class McpTerminalRegistry {
  private readonly sessions = new Map<string, HostedMcpTerminal>();
  private readonly deps: McpTerminalDeps;
  private readonly maxBufferBytes: number;
  private readonly idleMs: number;
  private readonly exitGraceMs: number;
  private readonly maxSessions: number;

  constructor(deps: McpTerminalDeps) {
    this.deps = deps;
    this.maxBufferBytes = deps.maxBufferBytes ?? DEFAULT_MAX_BUFFER_BYTES;
    this.idleMs = deps.idleMs ?? DEFAULT_IDLE_MS;
    this.exitGraceMs = deps.exitGraceMs ?? DEFAULT_EXIT_GRACE_MS;
    this.maxSessions = Math.max(1, deps.maxSessions ?? DEFAULT_MAX_SESSIONS);
  }

  private toInfo(s: HostedMcpTerminal): TerminalSessionInfo {
    return {
      sessionId: s.id,
      alias: s.alias,
      state: s.state,
      createdAt: s.createdAt,
      lastSeq: s.lastSeq,
      ...(s.exitCode !== undefined ? { exitCode: s.exitCode } : {}),
      ...(s.exitError !== undefined ? { exitError: s.exitError } : {}),
      ...(s.pendingAuth !== undefined ? { pendingAuth: s.pendingAuth } : {}),
    };
  }

  list(): TerminalSessionInfo[] {
    return [...this.sessions.values()].map((s) => this.toInfo(s));
  }

  getAlias(sessionId: string): string | undefined {
    return this.sessions.get(sessionId)?.alias;
  }

  async open(alias: string, cols = 100, rows = 28): Promise<TerminalSessionInfo> {
    // Reclaim exited sessions first before enforcing concurrent active session limit
    if (this.sessions.size >= this.maxSessions) {
      for (const s of [...this.sessions.values()]) {
        if (s.state === 'exited') this.endSession(s);
      }
    }
    const activeCount = [...this.sessions.values()].filter((s) => s.state !== 'exited').length;
    if (activeCount >= this.maxSessions) {
      throw new Error(
        `Maximum concurrent PTY terminal sessions (${this.maxSessions}) reached; close an existing terminal tab first`,
      );
    }

    const now = Date.now();
    const safeCols = clampDim(cols, 20, 400, 100);
    const safeRows = clampDim(rows, 4, 200, 28);
    const session: HostedMcpTerminal = {
      id: 'term_' + randomBytes(6).toString('hex'),
      alias,
      createdAt: now,
      lastActivityAt: now,
      state: 'connecting',
      cols: safeCols,
      rows: safeRows,
      decoder: new StringDecoder('utf8'),
      chunks: [],
      chunkHead: 0,
      bufferBytes: 0,
      lastSeq: 0,
      truncatedBeforeSeq: 0,
      authSeq: 0,
      waiters: new Set(),
    };
    this.sessions.set(session.id, session);
    this.touchIdle(session);

    // Launch asynchronously so keyboard-interactive challenges can be answered via MCP tool calls
    void this.deps
      .openShell(alias, { cols: safeCols, rows: safeRows }, this.makeKeyboardHandler(session))
      .then((shell) => {
        if (!this.sessions.has(session.id)) {
          shell.close();
          return;
        }
        session.shell = shell;
        session.state = 'ready';
        session.pendingAuth = undefined;
        session.pendingAuthFinish = undefined;
        if (session.cols !== safeCols || session.rows !== safeRows) {
          shell.resize(session.cols, session.rows);
        }
        shell.onData = (data: Buffer) => {
          const text = session.decoder.write(data);
          if (text !== '') this.pushChunk(session, text);
        };
        shell.onExit = (code, error) => {
          this.markExited(session, code, error);
        };
        this.notifyWaiters(session);
      })
      .catch((err) => {
        if (!this.sessions.has(session.id)) return;
        this.markExited(session, null, err instanceof Error ? err.message : String(err));
      });

    // Brief yield (up to 350ms) so fast hosts immediately return `ready` or `pendingAuth`
    await this.waitForEvent(session, 350);
    return this.toInfo(session);
  }

  attach(sessionId: string, cols?: number, rows?: number): TerminalPollResult | null {
    const session = this.sessions.get(sessionId);
    if (!session) return null;
    this.touchIdle(session);
    if (cols !== undefined && rows !== undefined && session.state !== 'exited') {
      const nextCols = clampDim(cols, 20, 400, session.cols);
      const nextRows = clampDim(rows, 4, 200, session.rows);
      const changed = nextCols !== session.cols || nextRows !== session.rows;
      session.cols = nextCols;
      session.rows = nextRows;
      if (session.state === 'ready' && session.shell && changed) {
        session.shell.resize(nextCols, nextRows);
      }
    }
    return this.buildPollResult(session, 0);
  }

  write(sessionId: string, data: string): boolean {
    const session = this.sessions.get(sessionId);
    if (!session || session.state !== 'ready' || !session.shell) return false;
    this.touchIdle(session);
    session.shell.send(data);
    return true;
  }

  resize(sessionId: string, cols: number, rows: number): boolean {
    const session = this.sessions.get(sessionId);
    if (!session || session.state === 'exited') return false;
    this.touchIdle(session);
    const nextCols = clampDim(cols, 20, 400, session.cols);
    const nextRows = clampDim(rows, 4, 200, session.rows);
    const changed = nextCols !== session.cols || nextRows !== session.rows;
    session.cols = nextCols;
    session.rows = nextRows;
    if (session.state === 'ready' && session.shell && changed) {
      session.shell.resize(nextCols, nextRows);
    }
    return true;
  }

  submitAuth(sessionId: string, responses: string[]): boolean {
    const session = this.sessions.get(sessionId);
    if (!session || !session.pendingAuthFinish) return false;
    this.touchIdle(session);
    const finish = session.pendingAuthFinish;
    session.pendingAuth = undefined;
    session.pendingAuthFinish = undefined;
    finish(responses);
    this.notifyWaiters(session);
    return true;
  }

  async poll(sessionId: string, afterSeq: number, waitMs = 450, afterAuthSeq?: number): Promise<TerminalPollResult | null> {
    const session = this.sessions.get(sessionId);
    if (!session) return null;

    const hasUnseenAuth =
      session.pendingAuth !== undefined &&
      (afterAuthSeq === undefined || session.pendingAuth.authSeq > afterAuthSeq);
    const hasNew = session.lastSeq > afterSeq || session.state === 'exited' || hasUnseenAuth;
    if (!hasNew && waitMs > 0) {
      await this.waitForEvent(session, Math.min(waitMs, 800));
    }
    const latest = this.sessions.get(sessionId);
    if (!latest) return null;
    const result = this.buildPollResult(latest, afterSeq);
    // Only refresh idle timeout when actual remote output arrived; empty polls must not prevent idle reaping
    if (result.chunks.length > 0) {
      this.touchIdle(latest);
    }
    return result;
  }

  close(sessionId: string): boolean {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    this.endSession(session);
    return true;
  }

  closeAlias(alias: string): number {
    let count = 0;
    for (const session of [...this.sessions.values()]) {
      if (session.alias === alias) {
        this.endSession(session);
        count += 1;
      }
    }
    return count;
  }

  getScrollbackText(sessionId: string, maxChars = 16_000): string {
    const session = this.sessions.get(sessionId);
    if (!session) return '';
    const parts: string[] = [];
    for (let i = session.chunkHead; i < session.chunks.length; i += 1) {
      const c = session.chunks[i];
      if (c) parts.push(c.data);
    }
    const raw = parts.join('');
    // Strip ANSI CSI and OSC escape sequences (non-greedy across ST-terminated OSC sequences)
    const plain = raw.replace(
      /\x1B\[[0-?]*[ -/]*[@-~]|\x1B\](?:[^\x07\x1B]|\x1B(?!\\))*(?:\x07|\x1B\\)/g,
      '',
    );
    const redacted = redactText(plain);
    return redacted.length > maxChars ? redacted.slice(-maxChars) : redacted;
  }

  dispose(): void {
    for (const session of [...this.sessions.values()]) {
      this.endSession(session);
    }
    this.sessions.clear();
  }

  private buildPollResult(session: HostedMcpTerminal, afterSeq: number): TerminalPollResult {
    const chunks: Array<{ seq: number; data: string }> = [];
    for (let i = session.chunkHead; i < session.chunks.length; i += 1) {
      const c = session.chunks[i];
      if (c && c.seq > afterSeq) {
        chunks.push({ seq: c.seq, data: c.data });
      }
    }
    return {
      sessionId: session.id,
      alias: session.alias,
      state: session.state,
      chunks,
      lastSeq: session.lastSeq,
      ...(afterSeq > 0 && afterSeq < session.truncatedBeforeSeq ? { truncated: true } : {}),
      ...(session.exitCode !== undefined ? { exitCode: session.exitCode } : {}),
      ...(session.exitError !== undefined ? { exitError: session.exitError } : {}),
      ...(session.pendingAuth !== undefined ? { pendingAuth: session.pendingAuth } : {}),
    };
  }

  private pushChunk(session: HostedMcpTerminal, data: string): void {
    const bytes = Buffer.byteLength(data, 'utf8');
    session.lastSeq += 1;
    session.chunks.push({ seq: session.lastSeq, data, bytes });
    session.bufferBytes += bytes;
    while (session.bufferBytes > this.maxBufferBytes && session.chunks.length - session.chunkHead > 1) {
      const removed = session.chunks[session.chunkHead]!;
      session.chunks[session.chunkHead] = undefined;
      session.chunkHead += 1;
      session.bufferBytes -= removed.bytes;
      session.truncatedBeforeSeq = removed.seq;
    }
    if (session.chunkHead >= 64 && session.chunkHead * 2 >= session.chunks.length) {
      session.chunks = session.chunks.slice(session.chunkHead);
      session.chunkHead = 0;
    }
    this.touchIdle(session);
    this.notifyWaiters(session);
  }

  private markExited(session: HostedMcpTerminal, code: number | null, error?: string): void {
    if (session.state === 'exited') return;
    const tail = session.decoder.end();
    if (tail !== '') this.pushChunk(session, tail);
    session.state = 'exited';
    session.exitCode = code;
    session.exitError = error;
    session.pendingAuth = undefined;
    session.pendingAuthFinish = undefined;
    session.shell = undefined;
    this.scheduleReap(session, this.exitGraceMs);
    this.notifyWaiters(session);
  }

  private endSession(session: HostedMcpTerminal): void {
    if (session.reapTimer) clearTimeout(session.reapTimer);
    session.reapTimer = undefined;
    this.sessions.delete(session.id);
    if (session.pendingAuthFinish) {
      try {
        session.pendingAuthFinish([]);
      } catch {
        /* ignore */
      }
      session.pendingAuthFinish = undefined;
    }
    if (session.shell) {
      session.shell.onData = undefined;
      session.shell.onExit = undefined;
      session.shell.close();
      session.shell = undefined;
    }
    this.notifyWaiters(session);
  }

  private makeKeyboardHandler(session: HostedMcpTerminal): KeyboardInteractiveHandler {
    return (name, instructions, _lang, prompts, finish) => {
      if (!this.sessions.has(session.id)) {
        finish([]);
        return;
      }
      if (prompts.length === 0) {
        if (instructions && instructions.trim() !== '') {
          const normalized = instructions.replace(/\r?\n/g, '\r\n');
          this.pushChunk(session, normalized.endsWith('\r\n') ? normalized : `${normalized}\r\n`);
        }
        finish([]);
        return;
      }
      session.authSeq += 1;
      session.pendingAuth = { authSeq: session.authSeq, name, instructions, prompts };
      session.pendingAuthFinish = finish;
      this.notifyWaiters(session);
    };
  }

  private touchIdle(session: HostedMcpTerminal): void {
    session.lastActivityAt = Date.now();
    if (session.state !== 'exited') {
      this.scheduleReap(session, this.idleMs);
    }
  }

  private scheduleReap(session: HostedMcpTerminal, delayMs: number): void {
    if (session.reapTimer) clearTimeout(session.reapTimer);
    session.reapTimer = setTimeout(() => {
      this.endSession(session);
    }, delayMs);
    session.reapTimer.unref?.();
  }

  private waitForEvent(session: HostedMcpTerminal, timeoutMs: number): Promise<void> {
    return new Promise<void>((resolve) => {
      let done = false;
      const onWake = (): void => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        session.waiters.delete(onWake);
        resolve();
      };
      const timer = setTimeout(onWake, timeoutMs);
      timer.unref?.();
      session.waiters.add(onWake);
    });
  }

  private notifyWaiters(session: HostedMcpTerminal): void {
    for (const w of [...session.waiters]) {
      w();
    }
    session.waiters.clear();
  }
}
