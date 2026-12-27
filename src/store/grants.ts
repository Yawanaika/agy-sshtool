/**
 * Hybrid Project & Global Authorization Store (`grants.json`, mode 0600).
 * Backed by `agy-plugin-kit/grants` (`PolicyGrantStore`).
 */
import {
  GLOBAL_PROJECT_KEY,
  PolicyGrantStore,
  normalizePolicyProjectKey,
} from 'agy-plugin-kit/grants';
import type { GrantLevel, GrantRuleValue, GrantsConfig } from '../protocol.js';

export { GLOBAL_PROJECT_KEY };

export function normalizeProjectKey(raw: string): string {
  return normalizePolicyProjectKey(raw);
}

export class GrantsStore {
  private readonly inner: PolicyGrantStore;

  constructor(dataDir: string) {
    this.inner = new PolicyGrantStore(dataDir, {
      fileName: 'grants.json',
      defaultGlobalLevel: 'ro',
      restrictedEnvironments: ['prod', 'production'],
    });
  }

  getConfig(): GrantsConfig {
    return this.inner.getConfig();
  }

  setGlobalDefault(level: GrantLevel): GrantsConfig {
    return this.inner.setGlobalDefault(level);
  }

  setGrant(projectKey: string, aliasOrWildcard: string, level: GrantRuleValue): GrantsConfig {
    return this.inner.setGrant(projectKey, aliasOrWildcard, level);
  }

  removeGrant(projectKey: string, aliasOrWildcard: string): GrantsConfig {
    return this.inner.removeGrant(projectKey, aliasOrWildcard);
  }

  effectiveGrant(projectKey: string, alias: string, options?: { environment?: string }): GrantLevel {
    return this.inner.effectiveGrant(projectKey, alias, options);
  }
}
