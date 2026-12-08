/** Append-only audit log (`audit.jsonl`, mode 0600). */
import { randomBytes } from 'node:crypto';
import * as path from 'node:path';
import type { AuditEntry, DangerLevel } from '../protocol.js';
import { appendJsonl, readJsonlTail } from './io.js';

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
  private readonly filePath: string;

  constructor(dataDir: string) {
    this.filePath = path.join(dataDir, 'audit.jsonl');
  }

  record(input: AuditInput): AuditEntry {
    const entry: AuditEntry = {
      id: randomBytes(6).toString('hex'),
      ts: Date.now(),
      ...input,
      ...(input.command && input.command.length > 500 ? { command: input.command.slice(0, 500) + '…' } : {}),
    };
    appendJsonl(this.filePath, entry);
    return entry;
  }

  list(filter?: {
    limit?: number;
    alias?: string;
    outcome?: AuditEntry['outcome'];
    dangerLevel?: DangerLevel;
    query?: string;
  }): AuditEntry[] {
    const raw = readJsonlTail<AuditEntry>(this.filePath, Math.max(filter?.limit ?? 200, 500)).reverse();
    let rows = raw;
    if (filter?.alias) rows = rows.filter((r) => r.alias === filter.alias);
    if (filter?.outcome) rows = rows.filter((r) => r.outcome === filter.outcome);
    if (filter?.dangerLevel) rows = rows.filter((r) => r.dangerLevel === filter.dangerLevel);
    if (filter?.query && filter.query.trim() !== '') {
      const q = filter.query.trim().toLowerCase();
      rows = rows.filter(
        (r) =>
          (r.alias?.toLowerCase().includes(q) ?? false) ||
          r.action.toLowerCase().includes(q) ||
          (r.command?.toLowerCase().includes(q) ?? false) ||
          (r.detail?.toLowerCase().includes(q) ?? false),
      );
    }
    return rows.slice(0, filter?.limit ?? 200);
  }
}
