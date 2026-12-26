/** Atomic JSON file I/O, rotating JSONL append, and reverse chunked tail reader backed by agy-plugin-kit. */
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
