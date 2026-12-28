/** Persistent MCP App UI state & runtime settings (`ui-state.json`, mode 0600), backed by agy-plugin-kit/state. */
import * as path from 'node:path';
import { redactText } from 'agy-plugin-kit/redact';
import { JsonStateStore } from 'agy-plugin-kit/state';
import type { UiState } from '../protocol.js';

const DEFAULT_UI_STATE: UiState = {
  lang: 'zh',
  activeTab: 'hosts',
  activeProject: '*',
  connectTimeoutMs: 30_000,
  terminalFontFamily: '',
  recentCommands: [],
};

function clampTimeout(ms: unknown): number | undefined {
  return typeof ms === 'number' && ms >= 1000 && ms <= 600_000 ? Math.trunc(ms) : undefined;
}

export class UiStateStore {
  private readonly inner: JsonStateStore<UiState>;

  constructor(dataDir: string) {
    this.inner = new JsonStateStore<UiState>(path.join(dataDir, 'ui-state.json'), {
      defaults: () => ({ ...DEFAULT_UI_STATE, recentCommands: [] }),
      sanitize: (raw) => ({
        lang: raw.lang === 'en' ? 'en' : 'zh',
        activeTab: raw.activeTab ?? 'hosts',
        activeProject: typeof raw.activeProject === 'string' && raw.activeProject.trim() !== '' ? raw.activeProject : '*',
        connectTimeoutMs: clampTimeout(raw.connectTimeoutMs) ?? 30_000,
        terminalFontFamily: typeof raw.terminalFontFamily === 'string' ? raw.terminalFontFamily : '',
        recentCommands: Array.isArray(raw.recentCommands)
          ? raw.recentCommands.filter((c): c is string => typeof c === 'string').slice(0, 30)
          : [],
      }),
      merge: (cur, update) => {
        const timeout = clampTimeout(update.connectTimeoutMs);
        return {
          ...cur,
          ...(update.lang === 'en' || update.lang === 'zh' ? { lang: update.lang } : {}),
          ...(update.activeTab ? { activeTab: update.activeTab } : {}),
          ...(typeof update.activeProject === 'string' ? { activeProject: update.activeProject || '*' } : {}),
          ...(timeout !== undefined ? { connectTimeoutMs: timeout } : {}),
          ...(typeof update.terminalFontFamily === 'string' ? { terminalFontFamily: update.terminalFontFamily } : {}),
          ...(Array.isArray(update.recentCommands) ? { recentCommands: update.recentCommands.slice(0, 30) } : {}),
        };
      },
    });
  }

  get(): UiState {
    return this.inner.get();
  }

  patch(update: Partial<UiState>): UiState {
    return this.inner.patch(update);
  }

  pushRecentCommand(cmd: string): void {
    const trimmed = redactText(cmd.trim());
    if (!trimmed) return;
    this.inner.update((cur) => ({
      ...cur,
      recentCommands: [trimmed, ...cur.recentCommands.filter((c) => c !== trimmed)].slice(0, 30),
    }));
  }
}
