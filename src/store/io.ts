/** Atomic JSON file I/O, rotating JSONL append, and reverse chunked tail reader backed by agy-plugin-kit. */
import { homedir } from 'node:os';
import * as path from 'node:path';

export {
  DIR_MODE,
  FILE_MODE,
  DEFAULT_AUDIT_MAX_BYTES,
  chmodBestEffort,
  ensureDir,
  readJson,
  writeJsonAtomic,
  appendJsonl,
  readJsonlTail,
  withFileLock,
  type ReadJsonOptions,
  type AppendJsonlOptions,
  type ReadJsonlTailOptions,
  type FileLockOptions,
} from 'agy-plugin-kit/io';

export function expandHome(filePath: string): string {
  if (filePath === '~') return homedir();
  if (filePath.startsWith('~/') || filePath.startsWith('~\\')) {
    return path.join(homedir(), filePath.slice(2));
  }
  return filePath;
}
