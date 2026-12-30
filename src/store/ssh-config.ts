/**
 * OpenSSH config (~/.ssh/config) parser with:
 * - Recursive `Include` glob expansion (depth, file-count, file-size, and cycle limits)
 * - Multi-alias `Host web1 web2` splitting
 * - `Host *` and wildcard pattern directive inheritance (with `!negation` support)
 * - OpenSSH first-match-wins semantics (earlier values are never overwritten by later lines)
 * - `Match` and wildcard-only block skip reporting
 */
import { existsSync, readFileSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { dirname, isAbsolute, join } from 'node:path';
import type { ImportSkipBlock } from '../protocol.js';
import { expandHome } from './io.js';

export interface SshBlock {
  pattern: string;
  props: Record<string, string>;
}

export interface SshConfigRead {
  blocks: SshBlock[];
  skipped: ImportSkipBlock[];
}

const MAX_INCLUDE_DEPTH = 16;
const MAX_INCLUDE_FILES = 64;
const MAX_CONFIG_FILE_BYTES = 1024 * 1024; // 1 MiB per file
const LINE_RE = /^([A-Za-z0-9_-]+)(?:\s*=|\s+)(.+)$/;

interface RawSection {
  rawPattern: string;
  patterns: string[];
  /** Enclosing concrete Host block pattern lists when this wildcard section came from a scoped Include. */
  enclosingPatterns?: string[][];
  props: Record<string, string>;
}

function stripQuotes(val: string): string {
  const trimmed = val.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function segmentMatcher(segment: string): RegExp {
  const escaped = segment.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  return new RegExp('^' + escaped.replace(/\*/g, '.*').replace(/\?/g, '.') + '$');
}

function isWildcardToken(token: string): boolean {
  return /[*?!]/.test(token);
}

function matchesHostPatterns(alias: string, patterns: string[]): boolean {
  let matchedPositive = false;
  for (const pat of patterns) {
    if (!pat) continue;
    if (pat.startsWith('!')) {
      const inner = pat.slice(1);
      if (inner && segmentMatcher(inner).test(alias)) return false;
    } else if (segmentMatcher(pat).test(alias)) {
      matchedPositive = true;
    }
  }
  return matchedPositive;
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
  const expanded = expandHome(stripQuotes(spec));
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

function tokenizeSshArgs(raw: string): string[] {
  const tokens: string[] = [];
  let cur = '';
  let hasToken = false;
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!;
    if (quote !== null) {
      if (ch === '\\' && quote === '"' && i + 1 < raw.length && (raw[i + 1] === '"' || raw[i + 1] === '\\')) {
        cur += raw[i + 1]!;
        i += 1;
      } else if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      hasToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(cur);
        cur = '';
        hasToken = false;
      }
      continue;
    }
    cur += ch;
    hasToken = true;
  }
  if (hasToken) tokens.push(cur);
  return tokens;
}

function parseConfigFile(
  file: string,
  baseDir: string,
  visited: Set<string>,
  depth: number,
  state: { filesRead: number },
  sections: RawSection[],
  skipped: ImportSkipBlock[],
  inheritedPattern?: { rawPattern: string; patterns: string[] },
  enclosingPatterns: string[][] = [],
): void {
  if (depth > MAX_INCLUDE_DEPTH || state.filesRead >= MAX_INCLUDE_FILES) return;
  let key: string;
  try {
    key = realpathSync(file);
  } catch {
    return;
  }
  if (visited.has(key)) return;
  visited.add(key);

  try {
    let text: string;
    try {
      const stat = statSync(key);
      if (!stat.isFile() || stat.size > MAX_CONFIG_FILE_BYTES) return;
      state.filesRead += 1;
      text = readFileSync(key, 'utf8');
    } catch {
      return;
    }

    let current: RawSection | undefined;
    let activeHostPattern: { rawPattern: string; patterns: string[] } | undefined = inheritedPattern;
    let inMatchBlock = false;

    for (const raw of text.split(/\r?\n/)) {
      const trimmed = raw.trim();
      if (trimmed === '' || trimmed.startsWith('#')) continue;
      const match = LINE_RE.exec(trimmed);
      if (match === null) continue;
      const directive = match[1]!.toLowerCase();
      const rawValue = match[2]!.trim();

      if (directive === 'host') {
        inMatchBlock = false;
        const patterns = tokenizeSshArgs(rawValue).filter((p) => p !== '');
        const isWildcardOnly = patterns.length > 0 && patterns.every((p) => isWildcardToken(p));
        activeHostPattern = { rawPattern: rawValue, patterns };
        current = {
          rawPattern: rawValue,
          patterns,
          ...(isWildcardOnly && enclosingPatterns.length > 0 ? { enclosingPatterns: [...enclosingPatterns] } : {}),
          props: {},
        };
        sections.push(current);
        continue;
      }

      if (directive === 'match') {
        skipped.push({ name: 'Match ' + stripQuotes(rawValue), reason: 'match' });
        current = undefined;
        activeHostPattern = undefined;
        inMatchBlock = true;
        continue;
      }

      // Ignore all directives (including conditional Includes) inside Match blocks
      if (inMatchBlock) continue;

      if (directive === 'include') {
        const beforeCount = sections.length;
        const nextEnclosing =
          activeHostPattern !== undefined && activeHostPattern.patterns.some((p) => !isWildcardToken(p))
            ? [...enclosingPatterns, activeHostPattern.patterns]
            : enclosingPatterns;
        for (const spec of tokenizeSshArgs(rawValue).filter((p) => p !== '')) {
          for (const included of resolveInclude(spec, baseDir)) {
            if (state.filesRead >= MAX_INCLUDE_FILES) break;
            parseConfigFile(
              included,
              baseDir,
              visited,
              depth + 1,
              state,
              sections,
              skipped,
              activeHostPattern,
              nextEnclosing,
            );
          }
        }
        // If included files appended sections, force subsequent parent directives to open a continuation
        // section under the parent's own activeHostPattern so ordering & isolation remain exact.
        if (sections.length > beforeCount) {
          current = undefined;
        }
        continue;
      }

      const value = stripQuotes(rawValue);
      if (current === undefined) {
        if (activeHostPattern !== undefined) {
          const isWildcardOnly =
            activeHostPattern.patterns.length > 0 && activeHostPattern.patterns.every((p) => isWildcardToken(p));
          current = {
            rawPattern: activeHostPattern.rawPattern,
            patterns: activeHostPattern.patterns,
            ...(isWildcardOnly && enclosingPatterns.length > 0 ? { enclosingPatterns: [...enclosingPatterns] } : {}),
            props: {},
          };
        } else {
          // Directives appearing before the first Host/Match apply globally (or scoped if inside a conditional Include)
          current = {
            rawPattern: '*',
            patterns: ['*'],
            ...(enclosingPatterns.length > 0 ? { enclosingPatterns: [...enclosingPatterns] } : {}),
            props: {},
          };
        }
        sections.push(current);
      }
      // OpenSSH first-match-wins within a block
      if (!(directive in current.props)) {
        current.props[directive] = value;
      }
    }
  } finally {
    visited.delete(key);
  }
}

export function readSshConfigBlocks(configPath: string): SshConfigRead {
  const skipped: ImportSkipBlock[] = [];
  const sections: RawSection[] = [];
  parseConfigFile(
    configPath,
    dirname(configPath),
    new Set<string>(),
    0,
    { filesRead: 0 },
    sections,
    skipped,
  );

  // Collect concrete host aliases in order of appearance and report wildcard-only Host blocks
  const concreteAliases: string[] = [];
  const seenAliases = new Set<string>();
  const reportedWildcards = new Set<string>();

  for (const sec of sections) {
    let hasConcrete = false;
    for (const token of sec.patterns) {
      if (isWildcardToken(token)) continue;
      hasConcrete = true;
      if (!seenAliases.has(token)) {
        seenAliases.add(token);
        concreteAliases.push(token);
      }
    }
    if (
      !hasConcrete &&
      (!sec.enclosingPatterns || sec.enclosingPatterns.length === 0) &&
      sec.rawPattern &&
      !reportedWildcards.has(sec.rawPattern)
    ) {
      reportedWildcards.add(sec.rawPattern);
      skipped.push({ name: sec.rawPattern, reason: 'wildcard' });
    }
  }

  // Resolve effective directives for each concrete alias using OpenSSH first-match-wins
  const blocks: SshBlock[] = concreteAliases.map((alias) => {
    const merged: Record<string, string> = {};
    for (const sec of sections) {
      if (!matchesHostPatterns(alias, sec.patterns)) continue;
      if (sec.enclosingPatterns && !sec.enclosingPatterns.every((ep) => matchesHostPatterns(alias, ep))) {
        continue;
      }
      for (const [k, v] of Object.entries(sec.props)) {
        if (!(k in merged)) {
          merged[k] = v;
        }
      }
    }
    return { pattern: alias, props: merged };
  });

  return { blocks, skipped };
}
