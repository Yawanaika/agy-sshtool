/**
 * Rotating, secret-redacting JSONL audit log (`audit.jsonl`, mode 0600, 10 MiB rotation).
 * Automatically scrubs passwords, tokens, URL credentials, and PEM keys before writing,
 * and scans backwards from EOF so sparse filters never miss entries older than 500 lines.
 */
import { randomBytes } from 'node:crypto';
import * as path from 'node:path';
import { RotatingAuditLog } from 'agy-plugin-kit/audit';
import type { AuditEntry, DangerLevel } from '../protocol.js';

export interface AuditInput {
  actor: 'agent' | 'console';
  projectKey: string;
  action: string;
  alias?: string;
  command?: string;
  dangerLevel: DangerLevel;
  outcome: 'ok' | 'denied' | 'needs_confirmation' | 'error';
  durationMs?: number;
  detail?: string;
}

export class AuditLog {
  private readonly log: RotatingAuditLog<Record<string, unknown>>;

  constructor(dataDir: string, options?: { maxBytes?: number }) {
    this.log = new RotatingAuditLog<Record<string, unknown>>(path.join(dataDir, 'audit.jsonl'), {
      maxBytes: options?.maxBytes,
      redactFields: ['command', 'detail'],
      maxFieldLength: 1000,
    });
  }

  get filePath(): string {
    return this.log.filePath;
  }

  record(input: AuditInput, extraSecrets?: readonly string[]): AuditEntry {
    const entry: AuditEntry = {
      id: randomBytes(6).toString('hex'),
      ts: Date.now(),
      ...input,
    };
    return this.log.append(entry as unknown as Record<string, unknown>, extraSecrets) as unknown as AuditEntry;
  }

  list(filter?: {
    limit?: number;
    alias?: string;
    outcome?: AuditEntry['outcome'];
    dangerLevel?: DangerLevel;
    query?: string;
    maxScanLines?: number;
  }): AuditEntry[] {
    const limit = Math.max(1, Math.min(filter?.limit ?? 200, 1000));
    const q = filter?.query?.trim().toLowerCase() ?? '';
    const hasFilter = Boolean(filter?.alias || filter?.outcome || filter?.dangerLevel || q !== '');

    const rows = this.log.tail(limit, {
      newestFirst: true,
      maxScanLines: filter?.maxScanLines ?? Math.max(limit * 50, 20_000),
      filter: hasFilter
        ? (raw) => {
            const r = raw as unknown as AuditEntry;
            if (filter?.alias && r.alias !== filter.alias) return false;
            if (filter?.outcome && r.outcome !== filter.outcome) return false;
            if (filter?.dangerLevel && r.dangerLevel !== filter.dangerLevel) return false;
            if (q !== '') {
              const hit =
                (r.alias?.toLowerCase().includes(q) ?? false) ||
                r.action.toLowerCase().includes(q) ||
                (r.command?.toLowerCase().includes(q) ?? false) ||
                (r.detail?.toLowerCase().includes(q) ?? false);
              if (!hit) return false;
            }
            return true;
          }
        : undefined,
    });

    return rows as unknown as AuditEntry[];
  }
}
