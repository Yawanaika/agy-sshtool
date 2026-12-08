/**
 * Hybrid Project & Global Authorization Store (`grants.json`, mode 0600).
 *
 * Resolution priority (most specific wins):
 * 1. Explicit project -> specific host alias
 * 2. Explicit project -> '*' (all hosts in project)
 * 3. Global '*' -> specific host alias
 * 4. Global default (`globalDefault`, defaults to 'rw' for frictionless out-of-the-box use)
 */
import * as path from 'node:path';
import type { GrantLevel, GrantRuleValue, GrantsConfig } from '../protocol.js';
import { readJson, writeJsonAtomic } from './io.js';

export const GLOBAL_PROJECT_KEY = '*';

export function normalizeProjectKey(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed === '' || trimmed === GLOBAL_PROJECT_KEY) return GLOBAL_PROJECT_KEY;
  return trimmed.replace(/\\/g, '/').replace(/\/+$/, '') || GLOBAL_PROJECT_KEY;
}

const DEFAULT_GRANTS: GrantsConfig = {
  globalDefault: 'rw',
  projects: {},
};

function ruleToLevel(rule: GrantRuleValue): GrantLevel {
  return rule === 'deny' ? 'none' : rule;
}

export class GrantsStore {
  private readonly filePath: string;

  constructor(dataDir: string) {
    this.filePath = path.join(dataDir, 'grants.json');
  }

  getConfig(): GrantsConfig {
    const raw = readJson<Partial<GrantsConfig>>(this.filePath, DEFAULT_GRANTS);
    const globalDefault: GrantLevel =
      raw.globalDefault === 'ro' || raw.globalDefault === 'none' || raw.globalDefault === 'rw'
        ? raw.globalDefault
        : 'rw';
    const projects: Record<string, Record<string, GrantRuleValue>> = {};
    if (raw.projects && typeof raw.projects === 'object') {
      for (const [k, v] of Object.entries(raw.projects)) {
        if (v && typeof v === 'object') {
          projects[normalizeProjectKey(k)] = { ...v };
        }
      }
    }
    return { globalDefault, projects };
  }

  private save(cfg: GrantsConfig): void {
    writeJsonAtomic(this.filePath, cfg);
  }

  setGlobalDefault(level: GrantLevel): GrantsConfig {
    const cfg = this.getConfig();
    cfg.globalDefault = level;
    this.save(cfg);
    return cfg;
  }

  setGrant(projectKey: string, aliasOrWildcard: string, level: GrantRuleValue): GrantsConfig {
    const cfg = this.getConfig();
    const normProject = normalizeProjectKey(projectKey);
    const target = aliasOrWildcard.trim() || '*';
    if (!cfg.projects[normProject]) cfg.projects[normProject] = {};
    cfg.projects[normProject]![target] = level;
    this.save(cfg);
    return cfg;
  }

  removeGrant(projectKey: string, aliasOrWildcard: string): GrantsConfig {
    const cfg = this.getConfig();
    const normProject = normalizeProjectKey(projectKey);
    const target = aliasOrWildcard.trim() || '*';
    if (cfg.projects[normProject]) {
      delete cfg.projects[normProject]![target];
      if (Object.keys(cfg.projects[normProject]!).length === 0) {
        delete cfg.projects[normProject];
      }
    }
    this.save(cfg);
    return cfg;
  }

  effectiveGrant(projectKey: string, alias: string): GrantLevel {
    const cfg = this.getConfig();
    const normProject = normalizeProjectKey(projectKey);

    // 1. Explicit project rules (exact match or ancestor path match)
    if (normProject !== GLOBAL_PROJECT_KEY) {
      const exact = cfg.projects[normProject];
      if (exact) {
        if (exact[alias] !== undefined) return ruleToLevel(exact[alias]!);
        if (exact['*'] !== undefined) return ruleToLevel(exact['*']!);
      }
    }

    // 2. Global '*' project overrides
    const globalRules = cfg.projects[GLOBAL_PROJECT_KEY];
    if (globalRules) {
      if (globalRules[alias] !== undefined) return ruleToLevel(globalRules[alias]!);
      if (globalRules['*'] !== undefined) return ruleToLevel(globalRules['*']!);
    }

    // 3. Global default
    return cfg.globalDefault;
  }
}
