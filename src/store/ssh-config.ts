/**
 * OpenSSH config (~/.ssh/config) parser with Include expansion, Match skipping,
 * segment globs, tilde expansion, and cycle protection.
 */
import { existsSync, readFileSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join } from 'node:path';
import type { ImportSkipBlock } from '../protocol.js';

export interface SshBlock {
  pattern: string;
  props: Record<string, string>;
}

export interface SshConfigRead {
  blocks: SshBlock[];
  skipped: ImportSkipBlock[];
}

const MAX_INCLUDE_DEPTH = 16;
const LINE_RE = /^([A-Za-z0-9_-]+)(?:\s*=|\s+)(.+)$/;

function expandTilde(filePath: string): string {
  if (filePath === '~') return homedir();
  if (filePath.startsWith('~/')) return join(homedir(), filePath.slice(2));
  return filePath;
}

function stripQuotes(val: string): string {
  const trimmed = val.trim();
  if (trimmed.length >= 2 && ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'")))) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function segmentMatcher(segment: string): RegExp {
  const escaped = segment.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  return new RegExp('^' + escaped.replace(/\*/g, '.*').replace(/\?/g, '.') + '$');
}

function globSegments(prefix: string, segments: string[]): string[] {
  const [head, ...rest] = segments;
  if (head === undefined) return [prefix];
  if (!/[*?]/.test(head)) return globSegments(join(prefix, head), rest);
  let names: string[];
  try {
    names = readdirSync(prefix);
  } catch {
    return [];
  }
  const matcher = segmentMatcher(head);
  return names
    .filter((name) => matcher.test(name))
    .sort()
    .flatMap((name) => globSegments(join(prefix, name), rest));
}

function resolveInclude(spec: string, baseDir: string): string[] {
  const expanded = expandTilde(stripQuotes(spec));
  const full = isAbsolute(expanded) ? expanded : join(baseDir, expanded);
  if (!/[*?]/.test(full)) return existsSync(full) ? [full] : [];
  const root = /^([A-Za-z]:[\\/]|[\\/])/.exec(full)?.[1] ?? '';
  const segments = full
    .slice(root.length)
    .split(/[\\/]+/)
    .filter((part) => part !== '');
  const files = globSegments(root === '' ? '.' : root, segments);
  return files.filter((p) => {
    try {
      return statSync(p).isFile();
    } catch {
      return false;
    }
  });
}

function readLines(file: string, baseDir: string, visited: Set<string>, depth: number): string[] {
  if (depth > MAX_INCLUDE_DEPTH) return [];
  let key: string;
  try {
    key = realpathSync(file);
  } catch {
    return [];
  }
  if (visited.has(key)) return [];
  visited.add(key);
  let text: string;
  try {
    text = readFileSync(key, 'utf8');
  } catch {
    return [];
  }
  const out: string[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const trimmed = raw.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    const match = LINE_RE.exec(trimmed);
    if (match === null || match[1]!.toLowerCase() !== 'include') {
      out.push(trimmed);
      continue;
    }
    for (const spec of match[2]!.trim().split(/\s+/).filter((p) => p !== '')) {
      for (const included of resolveInclude(spec, baseDir)) {
        out.push(...readLines(included, baseDir, visited, depth + 1));
      }
    }
  }
  return out;
}

export function readSshConfigBlocks(configPath: string): SshConfigRead {
  const blocks: SshBlock[] = [];
  const skipped: ImportSkipBlock[] = [];
  const lines = readLines(configPath, dirname(configPath), new Set<string>(), 0);
  let current: SshBlock | undefined;
  for (const raw of lines) {
    const match = LINE_RE.exec(raw.trim());
    if (match === null) continue;
    const key = match[1]!.toLowerCase();
    const value = stripQuotes(match[2]!);
    if (key === 'host') {
      current = { pattern: value, props: {} };
      blocks.push(current);
      continue;
    }
    if (key === 'match') {
      skipped.push({ name: 'Match ' + value, reason: 'match' });
      current = undefined;
      continue;
    }
    if (current !== undefined) {
      current.props[key] = value;
    }
  }
  return { blocks, skipped };
}
