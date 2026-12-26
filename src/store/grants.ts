/**
 * Hybrid Project & Global Authorization Store (`grants.json`, mode 0600).
 *
 * Resolution priority (most specific wins):
 * 1. Deepest matching project/ancestor path -> specific host alias
 * 2. Deepest matching project/ancestor path -> '*' (all hosts in project)
 * 3. Global '*' project overrides -> specific host alias, then '*'
 * 4. Fallback:
 *    - Hosts tagged `environment: 'prod'` (or `'production'`) default to `'none'`
 *      unless explicitly authorized via a rule in `projects[...]`
 *    - All other hosts fall back to `globalDefault` (defaults to `'ro'` for new installs;
 *      existing saved `grants.json` preferences are preserved verbatim)
 */
import * as path from 'node:path';
import {
  GLOBAL_PROJECT_KEY,
  matchDeepestAncestorKey,
  normalizeProjectKey as kitNormalizeProjectKey,
} from 'agy-plugin-kit/mcp';
import type { GrantLevel, GrantRuleValue, GrantsConfig } from '../protocol.js';
import { readJson, writeJsonAtomic } from './io.js';

export { GLOBAL_PROJECT_KEY };

export function normalizeProjectKey(raw: string): string {
  const norm = kitNormalizeProjectKey(raw);
  return norm === '' ? GLOBAL_PROJECT_KEY : norm;
}

const DEFAULT_GRANTS: GrantsConfig = {
  globalDefault: 'ro',
  projects: {},
};

function ruleToLevel(rule: GrantRuleValue): GrantLevel {
  return rule === 'deny' ? 'none' : rule;
}

function isProdEnvironment(env?: string): boolean {
  if (!env) return false;
  const lower = env.trim().toLowerCase();
  return lower === 'prod' || lower === 'production';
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
        : 'ro';
    const projects: Record<string, Record<string, GrantRuleValue>> = {};
    if (raw.projects && typeof raw.projects === 'object') {
      for (const [k, v] of Object.entries(raw.projects)) {
        if (v && typeof v === 'object') {
          const normKey = normalizeProjectKey(k);
          const cleanRules: Record<string, GrantRuleValue> = {};
          for (const [target, rule] of Object.entries(v)) {
            if (rule === 'rw' || rule === 'ro' || rule === 'deny') {
              cleanRules[target] = rule;
            }
          }
          if (Object.keys(cleanRules).length > 0) {
            projects[normKey] = { ...(projects[normKey] ?? {}), ...cleanRules };
          }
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

  effectiveGrant(projectKey: string, alias: string, options?: { environment?: string }): GrantLevel {
    const cfg = this.getConfig();
    const normProject = normalizeProjectKey(projectKey);

    if (normProject !== GLOBAL_PROJECT_KEY) {
      // 1. Deepest matching project or ancestor path with an explicit per-host rule
      const perHostProjectKeys = Object.keys(cfg.projects).filter(
        (k) => k !== GLOBAL_PROJECT_KEY && cfg.projects[k]?.[alias] !== undefined,
      );
      const bestHostProject = matchDeepestAncestorKey(perHostProjectKeys, normProject);
      if (bestHostProject !== undefined) {
        return ruleToLevel(cfg.projects[bestHostProject]![alias]!);
      }

      // 2. Deepest matching project or ancestor path with a wildcard '*' rule
      const wildcardProjectKeys = Object.keys(cfg.projects).filter(
        (k) => k !== GLOBAL_PROJECT_KEY && cfg.projects[k]?.['*'] !== undefined,
      );
      const bestWildcardProject = matchDeepestAncestorKey(wildcardProjectKeys, normProject);
      if (bestWildcardProject !== undefined) {
        return ruleToLevel(cfg.projects[bestWildcardProject]!['*']!);
      }
    }

    // 3. Global '*' explicit overrides
    const globalRules = cfg.projects[GLOBAL_PROJECT_KEY];
    if (globalRules) {
      if (globalRules[alias] !== undefined) return ruleToLevel(globalRules[alias]!);
      if (globalRules['*'] !== undefined) return ruleToLevel(globalRules['*']!);
    }

    // 4. Production protection: ungranted 'prod' hosts default to 'none'
    if (isProdEnvironment(options?.environment)) {
      return 'none';
    }

    // 5. Global default ('ro' on fresh installs; preserves user's saved preference)
    return cfg.globalDefault;
  }
}
