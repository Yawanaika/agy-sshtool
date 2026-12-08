/** Concurrent multi-host command execution filtered by aliases, environment, or tags. */
import type { ClusterResult } from '../protocol.js';
import { execCommand, type PoolEngine } from './connection-pool.js';

export interface ClusterSelector {
  aliases?: string[];
  environment?: string;
  tags?: string[];
}

function normalizeStringList(values: unknown): string[] | undefined {
  if (!Array.isArray(values)) return undefined;
  return values
    .filter((v): v is string => typeof v === 'string')
    .map((v) => v.trim())
    .filter((v) => v !== '');
}

export function hasClusterSelector(options: ClusterSelector): boolean {
  const aliases = normalizeStringList(options.aliases);
  if (aliases !== undefined && aliases.length > 0) return true;
  if (typeof options.environment === 'string' && options.environment.trim() !== '') return true;
  const tags = normalizeStringList(options.tags);
  return tags !== undefined && tags.length > 0;
}

export interface ClusterOptions extends ClusterSelector {
  command: string;
  timeoutMs?: number;
  maxWorkers?: number;
  signal?: AbortSignal;
  /** Optional filter predicate (e.g. for project grant enforcement). */
  allowAlias?: (alias: string) => boolean;
}

export function resolveClusterTargets(engine: PoolEngine, selector: ClusterSelector): string[] {
  const aliases = normalizeStringList(selector.aliases);
  const environment =
    typeof selector.environment === 'string' && selector.environment.trim() !== ''
      ? selector.environment.trim()
      : undefined;
  const tags = normalizeStringList(selector.tags);
  if (!hasClusterSelector({ aliases, environment, tags })) {
    throw new Error('cluster execution requires aliases, environment, or tags to limit the target set');
  }
  let targets = engine.store.list();
  if (aliases !== undefined && aliases.length > 0) {
    targets = targets.filter((e) => aliases.includes(e.alias));
  }
  if (environment !== undefined) {
    targets = targets.filter((e) => e.environment === environment);
  }
  if (tags !== undefined && tags.length > 0) {
    targets = targets.filter((e) => tags.every((tag) => e.tags.includes(tag)));
  }
  return targets.map((e) => e.alias);
}

export async function cluster(engine: PoolEngine, options: ClusterOptions): Promise<ClusterResult[]> {
  const matched = resolveClusterTargets(engine, options);
  if (matched.length === 0) return [];
  if (options.maxWorkers !== undefined && (!Number.isInteger(options.maxWorkers) || options.maxWorkers < 1)) {
    throw new Error('maxWorkers must be a positive integer');
  }
  const workers = Math.min(
    engine.opts.defaultMaxWorkers,
    options.maxWorkers ?? engine.opts.defaultMaxWorkers,
    matched.length,
  );
  const results: ClusterResult[] = [];
  const queue = [...matched];

  const run = async (): Promise<void> => {
    while (queue.length > 0) {
      const alias = queue.shift()!;
      if (options.allowAlias && !options.allowAlias(alias)) {
        results.push({ alias, ok: false, error: 'denied by project grant policy' });
        continue;
      }
      try {
        const result = await execCommand(engine, alias, options.command, options.timeoutMs, options.signal);
        results.push({
          alias,
          ok: result.success,
          exitCode: result.exitCode,
          timedOut: result.timedOut,
          stdout: result.stdout,
          stderr: result.stderr,
          durationMs: result.durationMs,
          ...(result.error !== undefined ? { error: result.error } : {}),
        });
      } catch (error) {
        results.push({
          alias,
          ok: false,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  };

  await Promise.all(Array.from({ length: workers }, () => run()));
  return results.sort((a, b) => a.alias.localeCompare(b.alias));
}
