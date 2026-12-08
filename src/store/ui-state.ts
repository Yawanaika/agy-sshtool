/** Persistent MCP App UI state & runtime settings (`ui-state.json`, mode 0600). */
import * as path from 'node:path';
import type { UiState } from '../protocol.js';
import { readJson, writeJsonAtomic } from './io.js';

const DEFAULT_UI_STATE: UiState = {
  lang: 'zh',
  activeTab: 'hosts',
  activeProject: '*',
  connectTimeoutMs: 30_000,
  terminalFontFamily: '',
  recentCommands: [],
};

export class UiStateStore {
  private readonly filePath: string;

  constructor(dataDir: string) {
    this.filePath = path.join(dataDir, 'ui-state.json');
  }

  get(): UiState {
    const raw = readJson<Partial<UiState>>(this.filePath, DEFAULT_UI_STATE);
    return {
      lang: raw.lang === 'en' ? 'en' : 'zh',
      activeTab: raw.activeTab ?? 'hosts',
      activeProject: typeof raw.activeProject === 'string' && raw.activeProject.trim() !== '' ? raw.activeProject : '*',
      connectTimeoutMs:
        typeof raw.connectTimeoutMs === 'number' && raw.connectTimeoutMs >= 1000 && raw.connectTimeoutMs <= 600_000
          ? Math.trunc(raw.connectTimeoutMs)
          : 30_000,
      terminalFontFamily: typeof raw.terminalFontFamily === 'string' ? raw.terminalFontFamily : '',
      recentCommands: Array.isArray(raw.recentCommands)
        ? raw.recentCommands.filter((c): c is string => typeof c === 'string').slice(0, 30)
        : [],
    };
  }

  patch(update: Partial<UiState>): UiState {
    const cur = this.get();
    const next: UiState = {
      ...cur,
      ...(update.lang === 'en' || update.lang === 'zh' ? { lang: update.lang } : {}),
      ...(update.activeTab ? { activeTab: update.activeTab } : {}),
      ...(typeof update.activeProject === 'string' ? { activeProject: update.activeProject || '*' } : {}),
      ...(typeof update.connectTimeoutMs === 'number' &&
      update.connectTimeoutMs >= 1000 &&
      update.connectTimeoutMs <= 600_000
        ? { connectTimeoutMs: Math.trunc(update.connectTimeoutMs) }
        : {}),
      ...(typeof update.terminalFontFamily === 'string' ? { terminalFontFamily: update.terminalFontFamily } : {}),
      ...(Array.isArray(update.recentCommands) ? { recentCommands: update.recentCommands.slice(0, 30) } : {}),
    };
    writeJsonAtomic(this.filePath, next);
    return next;
  }

  pushRecentCommand(cmd: string): void {
    const trimmed = cmd.trim();
    if (!trimmed) return;
    const cur = this.get();
    const deduped = [trimmed, ...cur.recentCommands.filter((c) => c !== trimmed)].slice(0, 30);
    this.patch({ recentCommands: deduped });
  }
}
