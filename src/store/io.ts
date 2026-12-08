/** Atomic JSON file I/O and JSONL append helpers with strict 0700/0600 permissions. */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { randomBytes } from 'node:crypto';

export const DIR_MODE = 0o700;
export const FILE_MODE = 0o600;

export function ensureDir(dir: string, mode = DIR_MODE): void {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode });
  }
  try {
    fs.chmodSync(dir, mode);
  } catch {
    // Ignore on platforms where chmod is unsupported
  }
}

export function readJson<T>(filePath: string, fallback: T): T {
  if (!fs.existsSync(filePath)) return fallback;
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    if (raw.trim() === '') return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function writeJsonAtomic(filePath: string, data: unknown, mode = FILE_MODE): void {
  const dir = path.dirname(filePath);
  ensureDir(dir);
  const tmp = path.join(dir, `.${path.basename(filePath)}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`);
  const payload = JSON.stringify(data, null, 2) + '\n';
  fs.writeFileSync(tmp, payload, { encoding: 'utf8', mode });
  try {
    fs.chmodSync(tmp, mode);
  } catch {
    // Ignore on Windows
  }
  fs.renameSync(tmp, filePath);
}

export function appendJsonl(filePath: string, record: unknown, mode = FILE_MODE): void {
  const dir = path.dirname(filePath);
  ensureDir(dir);
  const line = JSON.stringify(record) + '\n';
  fs.appendFileSync(filePath, line, { encoding: 'utf8', mode });
}

export function readJsonlTail<T>(filePath: string, limit = 200): T[] {
  if (!fs.existsSync(filePath)) return [];
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    const lines = raw.split(/\r?\n/).filter((l) => l.trim() !== '');
    const slice = limit > 0 ? lines.slice(-limit) : lines;
    const out: T[] = [];
    for (const line of slice) {
      try {
        out.push(JSON.parse(line) as T);
      } catch {
        // skip malformed lines
      }
    }
    return out;
  } catch {
    return [];
  }
}
