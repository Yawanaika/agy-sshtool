/**
 * Remote shell command danger classifier, strict read-only validator,
 * and one-time SHA-256 scope-bound confirmation challenges (backed by agy-plugin-kit/guard).
 */
import { ChallengeStore as KitChallengeStore, sha256Hex } from 'agy-plugin-kit/guard';
import type { DangerLevel } from '../protocol.js';

export interface GuardVerdict {
  level: DangerLevel;
  reason?: string;
}

export interface ReadOnlyCheckResult {
  allowed: boolean;
  reason?: string;
}

function normalizeContinuations(raw: string): string {
  return raw
    .replace(/\\\r?\n/g, '')
    .replace(/[ \t]+/g, ' ')
    .trim();
}

function deobfuscateShellTokens(input: string): string {
  // Decode simple ANSI-C single-quoted tokens ($'rm' -> rm)
  let out = input.replace(/\$'([A-Za-z0-9_./-]+)'/g, '$1');
  // Remove inline backslash escapes in command names (\rm, r\m, \/bin\/rm)
  out = out.replace(/\\([A-Za-z0-9_./-])/g, '$1');
  // Collapse empty or adjacent quote-splitting inside tokens (r''m, r''''m, r""m, r'm', "r"m) to fixed point
  for (let pass = 0; pass < 8; pass += 1) {
    const prev = out;
    out = out.replace(/([A-Za-z0-9_./-])(?:''|"")+(?=[A-Za-z0-9_./'"-])/g, '$1');
    out = out.replace(/(^|[\s;|&(])(?:''|"")+([A-Za-z0-9_./-]+)/g, '$1$2');
    out = out.replace(/([A-Za-z0-9_./-]+)(?:''|"")+(?=$|[\s;|&)])/g, '$1');
    out = out.replace(
      /([A-Za-z0-9_./-]+)(?:'([A-Za-z0-9_./-]+)'|"([A-Za-z0-9_./-]+)")/g,
      (_, a: string, b?: string, c?: string) => a + (b ?? c ?? ''),
    );
    out = out.replace(
      /(^|[\s;|&(])(?:'([A-Za-z0-9_./-]+)'|"([A-Za-z0-9_./-]+)")(?=[A-Za-z0-9_./'"-])/g,
      (_, sep: string, a?: string, b?: string) => sep + (a ?? b ?? ''),
    );
    // Unquote standalone quoted command executable at start of a command segment ('rm' -rf /tmp)
    out = out.replace(
      /(^|[;&|]\s*)(?:'([A-Za-z0-9_./-]+)'|"([A-Za-z0-9_./-]+)")(?=\s|$)/g,
      (_, sep: string, a?: string, b?: string) => sep + (a ?? b ?? ''),
    );
    if (out === prev) break;
  }
  return out.replace(/[ \t]+/g, ' ').trim();
}

function hasSplitRmRecursiveForce(cmd: string): boolean {
  const segments = cmd.split(/[;\n|&]+/);
  for (const seg of segments) {
    const trimmed = seg.trim();
    if (!/(?:^|\s|\/)rm(?:\s|$)/i.test(trimmed)) continue;
    const hasRecursive = /(?:^|\s)(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)(?:\s|$)/.test(trimmed);
    const hasForce = /(?:^|\s)(?:-[a-zA-Z]*f[a-zA-Z]*|--force)(?:\s|$)/.test(trimmed);
    if (hasRecursive && hasForce) return true;
  }
  return false;
}

const DANGER_PATTERNS: Array<{ re: RegExp; reason: string }> = [
  {
    re: /\$'(?:[^'\\]|\\.)*\\(?:x[0-9a-fA-F]{2}|[0-7]{1,3}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|')/,
    reason: 'Obfuscated ANSI-C hex/octal/unicode or quote-escape shell sequence',
  },
  {
    re: /\brm\s+[^\n]*-[a-zA-Z]*[rR][a-zA-Z]*f|\brm\s+[^\n]*-[a-zA-Z]*f[a-zA-Z]*[rR]|\brm\s+-rf\b/i,
    reason: 'Recursive force delete (rm -rf) can permanently destroy files or system directories',
  },
  {
    re: /\brm\s+[^\n]*\s+\/(\s|$|\*|etc|usr|var|bin|sbin|lib|boot|home|root)\b/i,
    reason: 'Deleting critical system path under /',
  },
  {
    re: /\bfind\b[^\n;]*\s(?:-delete|-exec(?:dir)?\s+[^\n;]*\brm\b)/i,
    reason: 'Destructive find -delete / find -exec rm operation',
  },
  {
    re: /\brsync\b[^\n;]*\s--delete(?:-[a-z]+)?(?:\s|$)/i,
    reason: 'Destructive rsync --delete can wipe remote destination files',
  },
  {
    re: /\bxargs\b[^\n;]*\brm\b/i,
    reason: 'Batch file deletion via xargs rm',
  },
  {
    re: /\b(mkfs(\.[a-z0-9]+)?|wipefs|fdisk|parted|sfdisk|gdisk|lvremove|vgremove|pvremove)\b/i,
    reason: 'Disk or filesystem formatting/partitioning command',
  },
  {
    re: /\bdd\s+[^\n]*\bof=\/dev\//i,
    reason: 'Raw block device write via dd to /dev/*',
  },
  {
    re: /\b(shutdown|reboot|poweroff|halt|telinit\s+[06]|init\s+[06])\b/i,
    reason: 'Server power/reboot operation',
  },
  {
    re: /\bsystemctl\s+(poweroff|reboot|halt|isolate|rescue|emergency)\b/i,
    reason: 'Systemd power/runlevel state change',
  },
  {
    re: /\b(iptables\s+(-F|--flush|-X|--delete-chain)|ufw\s+(reset|disable)|nft\s+flush\s+ruleset|firewall-cmd\s+--reload)\b/i,
    reason: 'Firewall rules flush or disable may lock out SSH access',
  },
  {
    re: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:/,
    reason: 'Fork bomb pattern detected',
  },
  {
    re: /\b(chmod|chown)\s+[^\n]*-[a-zA-Z]*R[^\n]*\s+\/(\s|$|\*|etc|usr|var|bin|lib)/i,
    reason: 'Recursive permission/ownership modification on root or system directory',
  },
  {
    re: /\bkill\s+(-9|-KILL|-SIGKILL)\s+(-1|1)\b|\bkillall\b/i,
    reason: 'Broad process termination (PID 1 / all processes)',
  },
  {
    re: />\s*\/dev\/(sd[a-z]|nvme|vd[a-z]|xvd[a-z]|hd[a-z]|disk)/i,
    reason: 'Direct redirection overwriting a block device',
  },
  {
    re: /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da|k|a)?sh\b/i,
    reason: 'Piping remote script directly into a shell',
  },
  {
    re: /\bbase64\b[^\n|]*(?:-d|--decode)[^\n|]*\|\s*(sudo\s+)?(ba|z|da|k|a)?sh\b/i,
    reason: 'Piping decoded base64 payload directly into a shell',
  },
  {
    re: /\b(?:python\d*(?:\.\d+)?|pypy\d*)\s+(?:[^\n;]*\s)?-[a-zA-Z]*c(?:\s|$)/i,
    reason: 'Inline Python execution (python -c) can bypass static shell inspection',
  },
  {
    re: /\bperl\s+(?:[^\n;]*\s)?-[a-zA-Z]*[eE](?:\s|$)/i,
    reason: 'Inline Perl execution (perl -e) can bypass static shell inspection',
  },
  {
    re: /\b(?:node|nodejs|deno|bun)\s+(?:[^\n;]*\s)?(?:-[a-zA-Z]*[ep]|--eval|--print)(?:\s|=|$)/i,
    reason: 'Inline JavaScript execution (node -e) can bypass static shell inspection',
  },
  {
    re: /\b(?:ruby|php)\s+(?:[^\n;]*\s)?-[a-zA-Z]*[er](?:\s|$)/i,
    reason: 'Inline script execution can bypass static shell inspection',
  },
  {
    re: /\b(?:ba|z|da|k|a)?sh\s+(?:[^\n;]*\s)?-[a-zA-Z]*c(?:\s|$)/i,
    reason: 'Nested shell execution (sh/bash -c) can bypass static shell inspection',
  },
  {
    re: /(?:^|[;&|(\s])eval(?:\s|$)/i,
    reason: 'Dynamic shell eval can bypass static command inspection',
  },
  {
    re: /\bcurl\b[^\n;]*(?:--data(?:-[a-z]+)?|--form|--upload-file|--json(?:\s|=|$)|\s-[a-zA-Z]*[dFT](?:\s|=|$))/,
    reason: 'Outbound data upload/exfiltration via curl (-d/-F/-T/--data/--json)',
  },
  {
    re: /\bwget\b[^\n;]*(?:--post-data|--post-file|--body-data|--body-file)/i,
    reason: 'Outbound data upload/exfiltration via wget',
  },
  {
    re: /\b(dropdb|redis-cli\b[^\n]*\b(flushall|flushdb)|mongo[^\n]*dropDatabase)\b/i,
    reason: 'Destructive database wipe command',
  },
  {
    re: /\b(docker\s+system\s+prune\s+[^\n]*-a|kubectl\s+delete\s+(ns|namespace|node|pv))\b/i,
    reason: 'Destructive container or Kubernetes cluster resource deletion',
  },
];

const WRITE_PATTERNS: RegExp[] = [
  /\b(rm|rmdir|mv|cp|mkdir|touch|ln|chmod|chown|chgrp|install|truncate|shred)\b/i,
  /\b(tee|dd|patch)\b/i,
  /\bsed\s+[^\n]*(?:-[a-zA-Z]*i|--in-place)\b/i,
  /\b(apt|apt-get|yum|dnf|apk|pacman|zypper|brew|pip|pip3|npm|pnpm|yarn|cargo)\s+(?:[^\n;|&]*\s)?(install|remove|purge|uninstall|upgrade|update|autoremove|add|del)\b/i,
  /\bsystemctl\s+(?:[^\n;|&]*\s)?(start|stop|restart|reload|force-reload|enable|disable|mask|unmask|kill|clean|set-default)\b/i,
  /\bservice\s+\S+\s+(start|stop|restart|reload|force-reload)\b/i,
  /\b(docker|podman|ctr)\s+(?:[^\n;|&]*\s)?(run|exec|rm|rmi|stop|kill|restart|start|compose\s+(?:[^\n;|&]*\s)?(up|down|restart)|prune)\b/i,
  /\b(kubectl|helm)\s+(?:[^\n;|&]*\s)?(apply|create|delete|patch|edit|replace|scale|rollout|install|upgrade|uninstall|run|exec|drain|cordon)\b/i,
  /\b(kill|pkill|useradd|userdel|usermod|groupadd|groupdel|passwd|chpasswd|crontab\s+-[er]|visudo)\b/i,
  /\bgit\s+(?:[^\n;|&]*\s)?(push|reset|checkout|clean|rebase|merge|commit|pull|stash\s+drop)\b/i,
  /\b(nginx|apache2|httpd|caddy|sshd)\s+[^\n]*(-s\s+(stop|reload|quit))/i,
  /\b(sudo|su)\b/i,
];

const SAFE_READONLY_ENV_VARS = new Set([
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'LC_COLLATE',
  'LC_TIME',
  'LC_NUMERIC',
  'LC_MESSAGES',
  'TZ',
  'NO_COLOR',
  'CLICOLOR',
  'TERM',
  'COLUMNS',
  'LINES',
]);

const SAFE_READONLY_CMDS = new Set([
  // System & host info
  'uname', 'uptime', 'whoami', 'id',
  'w', 'who', 'last', 'users', 'arch', 'nproc', 'lscpu', 'lsblk', 'lsmem', 'lspci',
  'lsusb', 'dmidecode', 'free', 'df', 'du', 'findmnt', 'lsmod',
  'ulimit', 'locale', 'printenv', 'pwd', 'echo', 'printf', 'true', 'false', 'test', '[',
  // Process & metrics
  'ps', 'top', 'pgrep', 'pidof', 'lsof', 'vmstat', 'iostat', 'mpstat', 'sar', 'pidstat', 'slabtop', 'pmap', 'pstree',
  // Filesystem & text inspection
  'ls', 'll', 'dir', 'stat', 'file', 'readlink', 'realpath', 'basename', 'dirname', 'tree',
  'cat', 'tac', 'head', 'tail', 'more', 'nl', 'wc', 'grep', 'egrep', 'fgrep', 'ag',
  'zgrep', 'zcat', 'bzcat', 'xzcat', 'cut', 'tr', 'uniq', 'comm', 'diff', 'cmp',
  'md5sum', 'sha256sum', 'sha1sum', 'cksum', 'strings', 'hexdump', 'od', 'jq',
  'column', 'fold', 'fmt', 'rev', 'paste', 'join', 'seq', 'which', 'whereis', 'type',
  // Network inspection
  'ss', 'netstat', 'dig', 'nslookup', 'host', 'ping',
  'traceroute', 'tracepath', 'mtr',
]);

interface RedirScanResult {
  stripped: string;
  hasUnquotedWriteRedir: boolean;
  hasUnquotedBackground: boolean;
  hasUnclosedQuote: boolean;
}

const BENIGN_REDIR_PATTERNS: RegExp[] = [
  /^2>\s*\/dev\/null(?=$|[\s;|&)\n])/,
  /^2>&1(?=$|[\s;|&)\n])/,
  /^>&2(?=$|[\s;|&)\n])/,
  /^&>\s*\/dev\/null(?=$|[\s;|&)\n])/,
];

function isRedirDelimBefore(input: string, idx: number): boolean {
  return idx === 0 || /[\s;|&(\n]/.test(input[idx - 1]!);
}

/**
 * Quote-aware scanner for unquoted shell redirections and backgrounding (`&`).
 * - Ignores operators inside single/double quotes (respecting `\` escapes in double quotes and outside quotes).
 * - Strips only exact unquoted benign redirections: `2>/dev/null`, `2>&1`, `>&2`, `&>/dev/null`.
 * - Flags any remaining unquoted `>`, `>>`, `>|`, `&>`, `<>` (including numeric FD prefixes like `1>`, `1>>`, `2>`, `3>`).
 */
function scanRedirections(input: string): RedirScanResult {
  let out = '';
  let quote: "'" | '"' | "$'" | null = null;
  let hasUnquotedWriteRedir = false;
  let hasUnquotedBackground = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i]!;
    if (quote !== null) {
      out += ch;
      if (ch === '\\' && (quote === '"' || quote === "$'") && i + 1 < input.length) {
        out += input[i + 1]!;
        i += 1;
      } else if (quote === "$'" ? ch === "'" : ch === quote) {
        quote = null;
      }
      continue;
    }

    if (ch === '$' && input[i + 1] === "'") {
      quote = "$'";
      out += "$'";
      i += 1;
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      out += ch;
      continue;
    }

    if (ch === '\\' && i + 1 < input.length) {
      out += ch + input[i + 1]!;
      i += 1;
      continue;
    }

    const rest = input.slice(i);

    // Strip exact unquoted benign redirections
    if (isRedirDelimBefore(input, i)) {
      let benignLen = 0;
      for (const re of BENIGN_REDIR_PATTERNS) {
        const m = re.exec(rest);
        if (m) {
          benignLen = m[0].length;
          break;
        }
      }
      if (benignLen > 0) {
        out += ' ';
        i += benignLen - 1;
        continue;
      }

      // Numeric FD prefixed output/rw redirections: 1>, 1>>, 2>, 3>, 2>|, 3<>, 1>&...
      const fdRedir = /^\d+(?:>>|>\||>&|<>|>)/.exec(rest);
      if (fdRedir) {
        hasUnquotedWriteRedir = true;
        out += fdRedir[0];
        i += fdRedir[0].length - 1;
        continue;
      }
    }

    // Unquoted &>> / &>
    if (ch === '&' && input[i + 1] === '>') {
      hasUnquotedWriteRedir = true;
      const op = input[i + 2] === '>' ? '&>>' : '&>';
      out += op;
      i += op.length - 1;
      continue;
    }

    // Unquoted <>
    if (ch === '<' && input[i + 1] === '>') {
      hasUnquotedWriteRedir = true;
      out += '<>';
      i += 1;
      continue;
    }

    // Unquoted >>, >|, >&, >
    if (ch === '>') {
      hasUnquotedWriteRedir = true;
      const next = input[i + 1];
      if (next === '>' || next === '|' || next === '&') {
        out += ch + next;
        i += 1;
      } else {
        out += ch;
      }
      continue;
    }

    // Unquoted & (allow &&)
    if (ch === '&') {
      if (input[i + 1] === '&') {
        out += '&&';
        i += 1;
      } else {
        hasUnquotedBackground = true;
        out += ch;
      }
      continue;
    }

    out += ch;
  }

  return {
    stripped: out,
    hasUnquotedWriteRedir,
    hasUnquotedBackground,
    hasUnclosedQuote: quote !== null,
  };
}

function splitShellSegments(cmd: string): string[] {
  const segments: string[] = [];
  let cur = '';
  let quote: "'" | '"' | "$'" | null = null;
  for (let i = 0; i < cmd.length; i += 1) {
    const ch = cmd[i]!;
    if (quote !== null) {
      cur += ch;
      if (ch === '\\' && (quote === '"' || quote === "$'") && i + 1 < cmd.length) {
        cur += cmd[i + 1]!;
        i += 1;
      } else if (quote === "$'" ? ch === "'" : ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '$' && cmd[i + 1] === "'") {
      quote = "$'";
      cur += "$'";
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '\\' && i + 1 < cmd.length) {
      cur += ch + cmd[i + 1]!;
      i += 1;
      continue;
    }
    if (ch === ';' || ch === '\n') {
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      continue;
    }
    if (ch === '|' && cmd[i + 1] === '|') {
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      i += 1;
      continue;
    }
    if (ch === '&' && cmd[i + 1] === '&') {
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      i += 1;
      continue;
    }
    if (ch === '|') {
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) segments.push(cur.trim());
  return segments;
}

interface ParsedToken {
  value: string;
  hasUnquotedEscape: boolean;
}

interface TokenizeResult {
  tokens: ParsedToken[];
  danglingEscape: boolean;
}

function tokenizeSegment(seg: string): TokenizeResult {
  const tokens: ParsedToken[] = [];
  let cur = '';
  let hasToken = false;
  let tokenHasUnquotedEscape = false;
  let danglingEscape = false;
  let quote: "'" | '"' | "$'" | null = null;

  for (let i = 0; i < seg.length; i += 1) {
    const ch = seg[i]!;
    if (quote !== null) {
      if (quote === "$'") {
        if (ch === '\\') {
          if (i + 1 < seg.length) {
            cur += ch + seg[i + 1]!;
            i += 1;
          } else {
            danglingEscape = true;
          }
        } else if (ch === "'") {
          quote = null;
        } else {
          cur += ch;
        }
        continue;
      }
      if (ch === '\\' && quote === '"' && i + 1 < seg.length) {
        const next = seg[i + 1]!;
        if (next === '$' || next === '`' || next === '"' || next === '\\' || next === '\n') {
          cur += next;
        } else {
          cur += ch + next;
        }
        i += 1;
      } else if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === '$' && seg[i + 1] === "'") {
      quote = "$'";
      hasToken = true;
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
      continue;
    }
    if (ch === '\\') {
      if (i + 1 < seg.length) {
        cur += seg[i + 1]!;
        hasToken = true;
        tokenHasUnquotedEscape = true;
        i += 1;
      } else {
        danglingEscape = true;
      }
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push({ value: cur, hasUnquotedEscape: tokenHasUnquotedEscape });
        cur = '';
        hasToken = false;
        tokenHasUnquotedEscape = false;
      }
      continue;
    }
    cur += ch;
    hasToken = true;
  }
  if (hasToken) {
    tokens.push({ value: cur, hasUnquotedEscape: tokenHasUnquotedEscape });
  }
  return { tokens, danglingEscape };
}

function extractPositionals(args: string[], valueFlags: Set<string>): string[] {
  const pos: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i]!;
    if (a === '--') {
      pos.push(...args.slice(i + 1));
      break;
    }
    if (a.startsWith('-') && a !== '-') {
      if (!a.includes('=') && valueFlags.has(a) && i + 1 < args.length) {
        i += 1;
      }
      continue;
    }
    pos.push(a);
  }
  return pos;
}

function findSubcommandSkippingFlags(
  args: string[],
  globalValueFlags: Set<string>,
): { sub: string; index: number; beforeFlags: string[]; afterArgs: string[] } {
  const beforeFlags: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i]!;
    if (a === '--') {
      const sub = args[i + 1] ?? '';
      return { sub, index: i + 1, beforeFlags, afterArgs: args.slice(i + 2) };
    }
    if (a.startsWith('-')) {
      beforeFlags.push(a);
      if (!a.includes('=') && globalValueFlags.has(a) && i + 1 < args.length) {
        beforeFlags.push(args[i + 1]!);
        i += 1;
      }
      continue;
    }
    return { sub: a, index: i, beforeFlags, afterArgs: args.slice(i + 1) };
  }
  return { sub: '', index: args.length, beforeFlags, afterArgs: [] };
}

/**
 * Scan a POSIX regex bracket expression `[...]` starting at `startIdx` (`src[startIdx] === '['`).
 * Handles leading `]` / `^]` and nested POSIX classes `[:...:]`, `[....]`, `[=...=]`.
 * Returns the index immediately after the closing `]`, or `-1` if unterminated.
 */
function scanBracketExpr(src: string, startIdx: number): number {
  const len = src.length;
  let j = startIdx + 1;
  if (j < len && src[j] === '^') j += 1;
  if (j < len && src[j] === ']') j += 1;
  while (j < len) {
    if (src[j] === '[' && j + 1 < len && (src[j + 1] === ':' || src[j + 1] === '.' || src[j + 1] === '=')) {
      const kind = src[j + 1]!;
      j += 2;
      let closedClass = false;
      while (j < len) {
        if (src[j] === kind && src[j + 1] === ']') {
          j += 2;
          closedClass = true;
          break;
        }
        j += 1;
      }
      if (!closedClass) return -1;
      continue;
    }
    if (src[j] === ']') {
      return j + 1;
    }
    j += 1;
  }
  return -1;
}

/**
 * Inspect a sed script for mutating/executing commands (`w`, `W`, `e`, `s///w`, `s///e`).
 * Tracks `[...]` bracket expressions inside address and `s` regexes, and fails closed on unterminated delimiters.
 */
function sedHasUnsafeScript(script: string): boolean {
  let i = 0;
  const len = script.length;
  const skipWsAndSeps = (): void => {
    while (i < len && /[\s;{}]/.test(script[i]!)) i += 1;
  };
  const skipAddress = (): boolean => {
    while (i < len) {
      while (i < len && /[ \t]/.test(script[i]!)) i += 1;
      const ch = script[i];
      if (!ch) break;
      if (/[0-9$~,!+]/.test(ch)) {
        i += 1;
        continue;
      }
      if (ch === '/' || ch === '\\') {
        if (ch === '\\' && i + 1 >= len) return false;
        const delim = ch === '\\' ? script[i + 1]! : '/';
        i += ch === '\\' ? 2 : 1;
        let closed = false;
        while (i < len) {
          if (script[i] === '\\' && i + 1 < len) {
            i += 2;
            continue;
          }
          if (script[i] === '[') {
            const after = scanBracketExpr(script, i);
            if (after < 0) return false;
            i = after;
            continue;
          }
          if (script[i] === delim) {
            i += 1;
            closed = true;
            break;
          }
          i += 1;
        }
        if (!closed) return false;
        // Optional regex flags after address (I, M)
        while (i < len && /[IM]/.test(script[i]!)) i += 1;
        continue;
      }
      break;
    }
    return true;
  };

  while (i < len) {
    skipWsAndSeps();
    if (i >= len) break;
    if (script[i] === '#') {
      while (i < len && script[i] !== '\n') i += 1;
      continue;
    }
    if (!skipAddress()) return true;
    while (i < len && /[ \t!{}]/.test(script[i]!)) i += 1;
    if (i >= len) break;
    const cmd = script[i]!;
    if (cmd === ';' || cmd === '\n') {
      i += 1;
      continue;
    }
    if (cmd === 'w' || cmd === 'W' || cmd === 'e') {
      return true;
    }
    if (cmd === 's') {
      i += 1;
      if (i >= len) return true;
      const delim = script[i]!;
      if (delim === '\n' || delim === '\\') return true;
      i += 1;
      // Scan regex pattern delimited by `delim`, tracking `[...]` bracket expressions
      let patternClosed = false;
      while (i < len) {
        if (script[i] === '\\' && i + 1 < len) {
          i += 2;
          continue;
        }
        if (script[i] === '[') {
          const after = scanBracketExpr(script, i);
          if (after < 0) return true;
          i = after;
          continue;
        }
        if (script[i] === delim) {
          i += 1;
          patternClosed = true;
          break;
        }
        i += 1;
      }
      if (!patternClosed) return true;
      // Scan replacement delimited by `delim` (not a regex; `[` is literal)
      let replClosed = false;
      while (i < len) {
        if (script[i] === '\\' && i + 1 < len) {
          i += 2;
          continue;
        }
        if (script[i] === delim) {
          i += 1;
          replClosed = true;
          break;
        }
        i += 1;
      }
      if (!replClosed) return true;
      // Read flags until separator/newline/}
      let flags = '';
      while (i < len && script[i] !== ';' && script[i] !== '\n' && script[i] !== '}') {
        flags += script[i]!;
        i += 1;
      }
      if (/[eEwW]/.test(flags)) return true;
      continue;
    }
    if (cmd === 'y') {
      i += 1;
      if (i >= len) return true;
      const delim = script[i]!;
      if (delim === '\n' || delim === '\\') return true;
      i += 1;
      let partsLeft = 2;
      while (i < len && partsLeft > 0) {
        if (script[i] === '\\' && i + 1 < len) {
          i += 2;
          continue;
        }
        if (script[i] === delim) partsLeft -= 1;
        i += 1;
      }
      if (partsLeft > 0) return true;
      continue;
    }
    // Advance past simple command until next command delimiter
    if (cmd === 'a' || cmd === 'i' || cmd === 'c' || cmd === 'r' || cmd === 'R' || cmd === 'b' || cmd === 't' || cmd === 'T' || cmd === ':') {
      while (i < len && script[i] !== '\n' && script[i] !== ';') i += 1;
    } else {
      i += 1;
    }
  }
  return false;
}

/**
 * Lexer-aware inspection of awk/gawk/mawk program text.
 * Blocks `system(`, `getline`, `@load`, `@include`, unquoted/variable `|`/`|&`/`>>` redirections,
 * and `>` output redirections inside `print`/`printf` statements while allowing numeric comparisons like `$5 > 100`.
 * Fails closed on unterminated strings/regexes and preserves division parsing after postfix `++`/`--`.
 */
function awkHasUnsafeProgram(prog: string): boolean {
  let i = 0;
  const len = prog.length;
  let inPrint = false;
  let printParenDepth = 0;
  let canStartRegex = true;

  const isIdentStart = (c: string): boolean => /[A-Za-z_@]/.test(c);
  const isIdentPart = (c: string): boolean => /[A-Za-z0-9_]/.test(c);

  while (i < len) {
    const ch = prog[i]!;

    // Whitespace (newline ends a print statement at depth 0)
    if (ch === ' ' || ch === '\t' || ch === '\r') {
      i += 1;
      continue;
    }
    if (ch === '\n') {
      if (printParenDepth === 0) inPrint = false;
      canStartRegex = true;
      i += 1;
      continue;
    }

    // Comment
    if (ch === '#') {
      while (i < len && prog[i] !== '\n') i += 1;
      continue;
    }

    // String literal "..." (fail closed on unescaped newline or EOF)
    if (ch === '"') {
      i += 1;
      let closed = false;
      while (i < len) {
        if (prog[i] === '\\' && i + 1 < len) {
          i += 2;
          continue;
        }
        if (prog[i] === '\n') return true;
        if (prog[i] === '"') {
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) return true;
      canStartRegex = false;
      continue;
    }

    // Regex literal /.../ (fail closed on unescaped newline or EOF)
    if (ch === '/' && canStartRegex) {
      i += 1;
      let closed = false;
      while (i < len) {
        if (prog[i] === '\\' && i + 1 < len) {
          i += 2;
          continue;
        }
        if (prog[i] === '\n') return true;
        if (prog[i] === '[') {
          const after = scanBracketExpr(prog, i);
          if (after < 0 || prog.slice(i, after).includes('\n')) return true;
          i = after;
          continue;
        }
        if (prog[i] === '/') {
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) return true;
      canStartRegex = false;
      continue;
    }

    // Identifiers & directives (@load, @include, system, getline, print, printf)
    if (isIdentStart(ch)) {
      let end = i + 1;
      while (end < len && isIdentPart(prog[end]!)) end += 1;
      const word = prog.slice(i, end);
      i = end;

      if (word === '@load' || word === '@include' || word === 'getline') {
        return true;
      }
      if (word === 'system') {
        let j = i;
        while (j < len && /[ \t]/.test(prog[j]!)) j += 1;
        if (prog[j] === '(') return true;
      }
      if (word === 'print' || word === 'printf') {
        inPrint = true;
        printParenDepth = 0;
        canStartRegex = true;
      } else if (['if', 'while', 'for', 'do', 'else', 'return', 'in', 'delete'].includes(word)) {
        canStartRegex = true;
      } else {
        canStartRegex = false;
      }
      continue;
    }

    // Numbers
    if (/[0-9]/.test(ch)) {
      while (i < len && /[0-9.eE]/.test(prog[i]!)) i += 1;
      canStartRegex = false;
      continue;
    }

    // Field access ($1, $NF)
    if (ch === '$') {
      i += 1;
      canStartRegex = false;
      continue;
    }

    // Increment / decrement: preserve canStartRegex = false on postfix ++/-- so trailing `/` is division, not regex
    if ((ch === '+' && prog[i + 1] === '+') || (ch === '-' && prog[i + 1] === '-')) {
      i += 2;
      continue;
    }

    // Pipe redirections: single `|` or `|&` are ALWAYS command pipes in awk (allow `||`)
    if (ch === '|') {
      if (prog[i + 1] === '|') {
        i += 2;
        canStartRegex = true;
        continue;
      }
      return true;
    }

    // Append `>>` is ALWAYS file redirection in awk; single `>` (not `>=`) inside print/printf at depth 0 is file redirection
    if (ch === '>') {
      if (prog[i + 1] === '>') return true;
      if (prog[i + 1] === '=') {
        i += 2;
        canStartRegex = true;
        continue;
      }
      if (inPrint && printParenDepth === 0) return true;
      i += 1;
      canStartRegex = true;
      continue;
    }

    // Parentheses / statement delimiters
    if (ch === '(') {
      if (inPrint) printParenDepth += 1;
      canStartRegex = true;
      i += 1;
      continue;
    }
    if (ch === ')') {
      if (inPrint && printParenDepth > 0) printParenDepth -= 1;
      canStartRegex = false;
      i += 1;
      continue;
    }
    if (ch === ';' || ch === '}') {
      if (printParenDepth === 0) inPrint = false;
      canStartRegex = true;
      i += 1;
      continue;
    }
    if (ch === ']') {
      canStartRegex = false;
      i += 1;
      continue;
    }

    // Any other punctuation / operator
    canStartRegex = true;
    i += 1;
  }
  return false;
}

const ETHTOOL_READONLY_FLAGS = new Set([
  '-i', '--driver',
  '-S', '--statistics',
  '-a', '--show-pause',
  '-c', '--show-coalesce',
  '-g', '--show-ring',
  '-k', '--show-features', '--show-offload',
  '-l', '--show-channels',
  '-m', '--dump-module-eeprom', '--module-info',
  '-P', '--show-permaddr',
  '-T', '--show-time-stamping',
  '-x', '--show-rxfh-indir', '--show-rxfh',
  '-n', '-u', '--show-nfc', '--show-ntuple',
  '-d', '--register-dump',
  '-e', '--eeprom-dump',
  '--show-priv-flags',
  '--show-eee',
  '--show-fec',
  '--show-tunnels',
  '--version',
  '-h', '--help',
]);

const SYSTEMCTL_VALUE_FLAGS = new Set([
  '-t', '--type', '--state', '-p', '--property', '-n', '--lines', '-o', '--output',
  '-H', '--host', '-M', '--machine', '--root', '--image', '--timestamp',
  '-s', '--signal', '--kill-who',
]);

const DOCKER_GLOBAL_VALUE_FLAGS = new Set([
  '-H', '--host', '-c', '--context', '--config', '-l', '--log-level',
  '--tlscacert', '--tlscert', '--tlskey', '--url', '--identity', '--connection',
  '--root', '--runroot', '--storage-driver', '--storage-opt', '--runtime',
  '--tmpdir', '--events-backend', '--cgroup-manager', '--network-config-dir', '--hooks-dir',
]);

const DOCKER_COMPOSE_VALUE_FLAGS = new Set([
  '-f', '--file', '-p', '--project-name', '--project-directory', '--env-file', '--profile',
  '--ansi', '--progress', '--parallel',
]);

const KUBECTL_GLOBAL_VALUE_FLAGS = new Set([
  '-n', '--namespace', '--context', '--cluster', '--user', '--kubeconfig',
  '-s', '--server', '--token', '--username', '--password', '--certificate-authority',
  '--client-certificate', '--client-key', '--as', '--as-group', '--as-uid',
  '--cache-dir', '--request-timeout', '-v', '--v', '--vmodule', '--tls-server-name',
  '--profile', '--profile-output',
]);

const GIT_GLOBAL_VALUE_FLAGS = new Set([
  '-C', '--git-dir', '--work-tree', '--namespace', '--super-prefix',
  '-c', '--config-env', '--exec-path', '--list-cmds',
]);

const XXD_VALUE_FLAGS = new Set(['-c', '-cols', '-g', '-groupsize', '-l', '-len', '-o', '-s', '-seek', '-n', '-name']);

const HOSTNAMECTL_VALUE_FLAGS = new Set(['-H', '--host', '-M', '--machine', '--json']);
const TIMEDATECTL_VALUE_FLAGS = new Set(['-H', '--host', '-M', '--machine', '-p', '--property']);
const RESOLVECTL_VALUE_FLAGS = new Set(['-i', '--interface', '-p', '--protocol', '-t', '--type', '-c', '--class']);

const HOSTNAME_READONLY_LONG_FLAGS = new Set([
  '--fqdn', '--long', '--short', '--ip-address', '--all-ip-addresses',
  '--domain', '--alias', '--all-fqdns', '--nis', '--yp', '--version', '--help',
]);
const DATE_VALUE_FLAGS = new Set(['-d', '--date', '-f', '--file', '-r', '--reference', '--rfc-3339']);
const AWK_SAFE_BOOL_LONG_FLAGS = new Set([
  '--characters-as-bytes', '--traditional', '--copyright', '--help', '--bignum',
  '--non-decimal-data', '--use-lc-numeric', '--optimize', '--posix', '--re-interval',
  '--no-optimize', '--sandbox', '--lint-old', '--version', '--csv',
]);
const IP_READONLY_ACTIONS = new Set(['', 'show', 'list', 'lst', 'ls', 'get', 'sh']);
const APT_VALUE_FLAGS = new Set([
  '-c', '-t', '-o', '--option', '--config-file', '--target-release', '--default-release',
]);
const DPKG_QUERY_ACTION_FLAGS = new Set([
  '-l', '-s', '-L', '-S', '-W',
  '--list', '--status', '--listfiles', '--search', '--show',
  '--print-avail', '--audit', '--verify',
  '--print-architecture', '--print-foreign-architectures', '--version', '--help',
]);
const DPKG_READONLY_OPTION_FLAGS = new Set(['--no-pager']);

function isSegmentReadOnly(rawSegment: string): ReadOnlyCheckResult {
  const { tokens: parsedTokens, danglingEscape } = tokenizeSegment(rawSegment);
  if (danglingEscape) {
    return { allowed: false, reason: 'Dangling backslash escape is blocked in read-only mode' };
  }
  let idx = 0;
  // Allow only strictly allowlisted leading env variable assignments (e.g. LC_ALL=C, LANG=C)
  while (idx < parsedTokens.length) {
    const tok = parsedTokens[idx]!;
    const envMatch = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(tok.value);
    if (!envMatch) break;
    const varName = envMatch[1]!;
    if (tok.hasUnquotedEscape || !SAFE_READONLY_ENV_VARS.has(varName)) {
      return {
        allowed: false,
        reason: `Environment assignment '${varName}=...' is not allowed in read-only mode`,
      };
    }
    idx += 1;
  }
  const rawCmdTok = parsedTokens[idx];
  if (!rawCmdTok || !rawCmdTok.value) return { allowed: false, reason: 'Empty shell command segment' };

  // Reject obfuscated executable names containing backslashes
  if (rawCmdTok.hasUnquotedEscape || /\\/.test(rawCmdTok.value)) {
    return { allowed: false, reason: `Obfuscated command '${rawCmdTok.value}' is blocked in read-only mode` };
  }

  const base = rawCmdTok.value.split('/').pop()!.toLowerCase();
  const rest = parsedTokens.slice(idx + 1).map((t) => t.value);

  if (SAFE_READONLY_CMDS.has(base)) {
    return { allowed: true };
  }

  switch (base) {
    case 'hostname':
      if (rest.every((a) => HOSTNAME_READONLY_LONG_FLAGS.has(a) || /^-[fsiIdaAyVh]+$/.test(a))) {
        return { allowed: true };
      }
      return { allowed: false, reason: 'hostname with rename operand or -F/--file is not read-only' };
    case 'date': {
      for (const a of rest) {
        if (a === '--') break;
        if (/^--set(?:=|$)/.test(a)) {
          return { allowed: false, reason: 'date with -s/--set is not read-only' };
        }
        if (a.startsWith('-') && !a.startsWith('--')) {
          for (const f of a.slice(1)) {
            if (f === 's') {
              return { allowed: false, reason: 'date with -s/--set is not read-only' };
            }
            if ('dfrI'.includes(f)) break;
          }
        }
      }
      const pos = extractPositionals(rest, DATE_VALUE_FLAGS);
      if (pos.some((p) => !p.startsWith('+'))) {
        return { allowed: false, reason: 'date with non-format operand sets system clock and is not read-only' };
      }
      return { allowed: true };
    }
    case 'less': {
      for (const a of rest) {
        if (a === '--') break;
        if (/^--log-file(?:=|$)/i.test(a)) {
          return { allowed: false, reason: 'less with -o/-O/--log-file is not read-only' };
        }
        if (a.startsWith('-') && !a.startsWith('--')) {
          for (const f of a.slice(1)) {
            if (f === 'o' || f === 'O') {
              return { allowed: false, reason: 'less with -o/-O/--log-file is not read-only' };
            }
            if ('bDhjkpPtTxyz'.includes(f)) break;
          }
        }
      }
      return { allowed: true };
    }
    case 'ack':
      if (rest.some((a) => /^--(?:pager|ackrc)(?:=|$)/.test(a))) {
        return { allowed: false, reason: 'ack with --pager/--ackrc is not read-only' };
      }
      return { allowed: true };
    case 'env':
      if (rest.length === 0 || rest.every((a) => a === '-0' || a === '--null')) {
        return { allowed: true };
      }
      return { allowed: false, reason: 'env with command or modification arguments is not read-only' };
    case 'mount':
      if (rest.length === 0 || rest.every((a) => a === '-l' || a === '--show-labels' || a === '-V' || a === '--version')) {
        return { allowed: true };
      }
      return { allowed: false, reason: 'mount with arguments other than -l is not read-only' };
    case 'sort':
      if (
        rest.some(
          (a) =>
            /^--(?:output|compress-program)(?:=|$)/.test(a) ||
            /^-[a-zA-Z]*o/.test(a),
        )
      ) {
        return { allowed: false, reason: 'sort with -o/--output/--compress-program is not read-only' };
      }
      return { allowed: true };
    case 'rg':
      if (rest.some((a) => /^--pre(?:=|$)/.test(a))) {
        return { allowed: false, reason: 'rg --pre executes external commands and is not read-only' };
      }
      return { allowed: true };
    case 'dmesg':
      if (
        rest.some(
          (a) =>
            /^--(?:clear|read-clear|console-off|console-on|console-level)(?:=|$)/.test(a) ||
            /^-[a-zA-Z]*[cCDEn]/.test(a),
        )
      ) {
        return { allowed: false, reason: 'dmesg ring-buffer/console mutation flags are not read-only' };
      }
      return { allowed: true };
    case 'journalctl':
      if (
        rest.some((a) =>
          /^--(?:vacuum-(?:size|time|files)|rotate|flush|relinquish-var|smart-relinquish-var|sync|setup-keys|update-catalog)(?:=|$)/.test(
            a,
          ),
        )
      ) {
        return { allowed: false, reason: 'journalctl maintenance/mutation flags are not read-only' };
      }
      return { allowed: true };
    case 'yq':
      if (rest.some((a) => /^--in-?place(?:=|$)/.test(a) || /^-[a-zA-Z]*i/.test(a))) {
        return { allowed: false, reason: 'yq with -i/--inplace is not read-only' };
      }
      return { allowed: true };
    case 'xxd': {
      const pos = extractPositionals(rest, XXD_VALUE_FLAGS);
      if (pos.length > 1) {
        return { allowed: false, reason: 'xxd with output file argument is not read-only' };
      }
      return { allowed: true };
    }
    case 'hostnamectl': {
      const pos = extractPositionals(rest, HOSTNAMECTL_VALUE_FLAGS);
      if (pos.length === 0 || (pos.length === 1 && pos[0] === 'status')) {
        return { allowed: true };
      }
      return { allowed: false, reason: `hostnamectl ${pos.join(' ')} is not read-only` };
    }
    case 'timedatectl': {
      const pos = extractPositionals(rest, TIMEDATECTL_VALUE_FLAGS);
      const sub = pos[0] ?? '';
      if (
        pos.length === 0 ||
        (pos.length === 1 && ['status', 'show', 'timesync-status', 'show-timesync', 'list-timezones'].includes(sub))
      ) {
        return { allowed: true };
      }
      return { allowed: false, reason: `timedatectl ${pos.join(' ')} is not read-only` };
    }
    case 'resolvectl': {
      const pos = extractPositionals(rest, RESOLVECTL_VALUE_FLAGS);
      const sub = pos[0] ?? '';
      if (
        pos.length === 0 ||
        ['status', 'statistics', 'query', 'show-cache', 'show-server-state'].includes(sub)
      ) {
        return { allowed: true };
      }
      return { allowed: false, reason: `resolvectl ${sub} is not read-only` };
    }
    case 'ifconfig': {
      const flags = rest.filter((a) => a.startsWith('-'));
      const pos = rest.filter((a) => !a.startsWith('-'));
      if (flags.every((f) => /^-[asv]+$/.test(f)) && pos.length <= 1) {
        return { allowed: true };
      }
      return { allowed: false, reason: 'ifconfig interface modification is not read-only' };
    }
    case 'route': {
      const pos = extractPositionals(rest, new Set(['-A']));
      if (pos.length === 0) {
        return { allowed: true };
      }
      return { allowed: false, reason: `route ${pos[0]} is not read-only` };
    }
    case 'arp':
      if (
        rest.some(
          (a) =>
            /^--(?:delete|set|file|use-device)(?:=|$)/.test(a) ||
            /^-[a-zA-Z]*[dsfSD]/.test(a),
        )
      ) {
        return { allowed: false, reason: 'arp cache mutation flags (-d/-s/-f) are not read-only' };
      }
      return { allowed: true };
    case 'ethtool': {
      const flags = rest.filter((a) => a.startsWith('-'));
      const pos = rest.filter((a) => !a.startsWith('-'));
      if (flags.every((f) => ETHTOOL_READONLY_FLAGS.has(f)) && pos.length <= 1) {
        return { allowed: true };
      }
      return { allowed: false, reason: 'ethtool modification flags are not read-only' };
    }
    case 'iwconfig': {
      if (
        rest.length === 0 ||
        rest.every((a) => a === '--version' || a === '-v') ||
        (rest.length === 1 && !rest[0]!.startsWith('-'))
      ) {
        return { allowed: true };
      }
      return { allowed: false, reason: 'iwconfig interface modification is not read-only' };
    }
    case 'find':
      if (rest.some((a) => /^-(?:delete|exec|execdir|ok|okdir|fls|fprint0?|fprintf)$/i.test(a))) {
        return { allowed: false, reason: 'find with -delete/-exec/-fprint is not read-only' };
      }
      return { allowed: true };
    case 'awk':
    case 'gawk':
    case 'mawk': {
      const programs: string[] = [];
      let sawExplicitSource = false;
      for (let i = 0; i < rest.length; i += 1) {
        const a = rest[i]!;
        if (a === '--') {
          if (!sawExplicitSource && i + 1 < rest.length) {
            programs.push(rest[i + 1]!);
          }
          break;
        }
        if (
          /^--(?:file|include|load|exec)(?:=|$)/.test(a) ||
          (a.startsWith('-') && !a.startsWith('--') && /^-[a-zA-Z]*[filE]/.test(a))
        ) {
          return { allowed: false, reason: `${base} with -f/-i/-l/-E is not read-only` };
        }
        if (
          /^--(?:profile|pretty-print|debug|dump-variables)(?:=|$)/.test(a) ||
          (a.startsWith('-') && !a.startsWith('--') && /^-[a-zA-Z]*[WopDd]/.test(a))
        ) {
          return {
            allowed: false,
            reason: `${base} with -W/-o/-p/-D/--profile/--pretty-print/--debug is not read-only`,
          };
        }
        if (a === '-e' || a === '--source') {
          sawExplicitSource = true;
          if (i + 1 < rest.length) {
            programs.push(rest[i + 1]!);
            i += 1;
          }
          continue;
        }
        if (a.startsWith('--source=')) {
          sawExplicitSource = true;
          programs.push(a.slice('--source='.length));
          continue;
        }
        if (a.startsWith('-e') && a.length > 2) {
          sawExplicitSource = true;
          programs.push(a.slice(2));
          continue;
        }
        if (a === '-F' || a === '-v' || a === '--field-separator' || a === '--assign') {
          i += 1;
          continue;
        }
        if (
          (a.startsWith('-F') && a.length > 2) ||
          (a.startsWith('-v') && a.length > 2) ||
          a.startsWith('--field-separator=') ||
          a.startsWith('--assign=')
        ) {
          continue;
        }
        if (AWK_SAFE_BOOL_LONG_FLAGS.has(a) || /^-[bcChMnNOPrsStVk]+$/.test(a)) {
          continue;
        }
        if (a.startsWith('-') && a !== '-') {
          return { allowed: false, reason: `${base} flag '${a}' is not allowed in read-only mode` };
        }
        if (!sawExplicitSource && programs.length === 0) {
          programs.push(a);
        }
      }
      for (const prog of programs) {
        if (awkHasUnsafeProgram(prog)) {
          return { allowed: false, reason: `${base} with system(), getline, @load, or output/pipe redirection is not read-only` };
        }
      }
      return { allowed: true };
    }
    case 'sed': {
      const scripts: string[] = [];
      let sawExplicitExpr = false;
      for (let i = 0; i < rest.length; i += 1) {
        const a = rest[i]!;
        if (a === '--') {
          if (!sawExplicitExpr && i + 1 < rest.length) {
            scripts.push(rest[i + 1]!);
          }
          break;
        }
        if (/^--in-place(?:=|$)/.test(a) || /^-[a-zA-Z]*i/.test(a)) {
          return { allowed: false, reason: 'sed with -i/--in-place is not read-only' };
        }
        if (/^--file(?:=|$)/.test(a) || /^-[a-zA-Z]*f/.test(a)) {
          return { allowed: false, reason: 'sed with -f/--file is not read-only' };
        }
        if (a === '-e' || a === '--expression') {
          sawExplicitExpr = true;
          if (i + 1 < rest.length) {
            scripts.push(rest[i + 1]!);
            i += 1;
          }
          continue;
        }
        if (a.startsWith('--expression=')) {
          sawExplicitExpr = true;
          scripts.push(a.slice('--expression='.length));
          continue;
        }
        if (/^-[a-zA-Z]*e/.test(a)) {
          sawExplicitExpr = true;
          const eIdx = a.indexOf('e');
          const attached = a.slice(eIdx + 1);
          if (attached) {
            scripts.push(attached);
          } else if (i + 1 < rest.length) {
            scripts.push(rest[i + 1]!);
            i += 1;
          }
          continue;
        }
        if (a.startsWith('-')) continue;
        if (!sawExplicitExpr && scripts.length === 0) {
          scripts.push(a);
        }
      }
      for (const script of scripts) {
        if (sedHasUnsafeScript(script)) {
          return { allowed: false, reason: 'sed with w/e command or s///e / s///w flag is not read-only' };
        }
      }
      return { allowed: true };
    }
    case 'sysctl':
      if (
        rest.some(
          (a) =>
            a.includes('=') ||
            /^--(?:write|load|system)(?:=|$)/.test(a) ||
            (a.startsWith('-') && !a.startsWith('--') && /^-[a-zA-Z]*[wpf]/.test(a)),
        )
      ) {
        return {
          allowed: false,
          reason: 'sysctl write/load flags (-w/-p/-f/--write/--load/--system or assignment) are not read-only',
        };
      }
      return { allowed: true };
    case 'systemctl': {
      const { sub } = findSubcommandSkippingFlags(rest, SYSTEMCTL_VALUE_FLAGS);
      if (
        ['status', 'is-active', 'is-enabled', 'is-failed', 'list-units', 'list-unit-files', 'list-timers', 'list-sockets', 'show', 'cat', 'get-default'].includes(
          sub,
        )
      ) {
        return { allowed: true };
      }
      return { allowed: false, reason: `systemctl ${sub || '(unknown)'} is not read-only` };
    }
    case 'service':
      if (
        (rest.length === 1 && rest[0] === '--status-all') ||
        (rest.length === 2 && !rest[0]!.startsWith('-') && rest[1] === 'status')
      ) {
        return { allowed: true };
      }
      return { allowed: false, reason: 'Only service <unit> status or service --status-all is allowed in read-only mode' };
    case 'docker':
    case 'podman': {
      const { sub, afterArgs } = findSubcommandSkippingFlags(rest, DOCKER_GLOBAL_VALUE_FLAGS);
      if (['ps', 'images', 'logs', 'inspect', 'stats', 'info', 'version', 'top', 'port'].includes(sub)) {
        return { allowed: true };
      }
      if (sub === 'network' || sub === 'volume') {
        const { sub: sub2 } = findSubcommandSkippingFlags(afterArgs, new Set());
        if (['ls', 'inspect'].includes(sub2)) return { allowed: true };
      }
      if (sub === 'compose') {
        const { sub: sub2, afterArgs: composeArgs } = findSubcommandSkippingFlags(afterArgs, DOCKER_COMPOSE_VALUE_FLAGS);
        if (sub2 === 'config') {
          if (
            composeArgs.some(
              (a) =>
                /^--output(?:=|$)/.test(a) ||
                (a.startsWith('-') && !a.startsWith('--') && /^-[a-zA-Z]*o/.test(a)),
            )
          ) {
            return { allowed: false, reason: `${base} compose config with -o/--output writes files and is not read-only` };
          }
          return { allowed: true };
        }
        if (['ps', 'logs', 'ls'].includes(sub2)) return { allowed: true };
      }
      return { allowed: false, reason: `${base} ${sub || '(unknown)'} is not read-only` };
    }
    case 'kubectl': {
      if (rest.some((a) => /^--(?:profile-output|log-file|log-dir)(?:=|$)/.test(a))) {
        return {
          allowed: false,
          reason: 'kubectl --profile-output/--log-file/--log-dir writes local files and is not read-only',
        };
      }
      const { sub } = findSubcommandSkippingFlags(rest, KUBECTL_GLOBAL_VALUE_FLAGS);
      if (['get', 'describe', 'logs', 'top', 'version', 'cluster-info', 'api-resources', 'explain'].includes(sub)) {
        return { allowed: true };
      }
      return { allowed: false, reason: `kubectl ${sub || '(unknown)'} is not read-only` };
    }
    case 'git': {
      const { sub, beforeFlags, afterArgs } = findSubcommandSkippingFlags(rest, GIT_GLOBAL_VALUE_FLAGS);
      if (
        beforeFlags.some(
          (a) =>
            /^-c(?:$|.)/.test(a) ||
            /^--config-env(?:=|$)/.test(a) ||
            /^--exec-path(?:=|$)/.test(a),
        )
      ) {
        return { allowed: false, reason: 'git global -c/--config-env/--exec-path overrides are not read-only' };
      }
      if (['status', 'log', 'diff', 'show', 'rev-parse', 'describe', 'ls-files', 'remote'].includes(sub)) {
        if (
          (sub === 'diff' || sub === 'show' || sub === 'log') &&
          afterArgs.some((a) => /^--output(?:=|$)/.test(a) || a === '--ext-diff')
        ) {
          return { allowed: false, reason: `git ${sub} with --output/--ext-diff is not read-only` };
        }
        if (sub === 'remote') {
          const remotePos = extractPositionals(afterArgs, new Set());
          if (remotePos.length > 0 && remotePos[0] !== 'show' && remotePos[0] !== 'get-url') {
            return { allowed: false, reason: 'git remote mutation is not read-only' };
          }
        }
        return { allowed: true };
      }
      if (sub === 'branch') {
        if (
          afterArgs.some(
            (a) =>
              /^-[a-zA-Z]*[dDmMcCfMu]/.test(a) ||
              /^--(?:delete|move|copy|force|set-upstream-to|unset-upstream|edit-description|track)(?:=|$)/.test(a),
          )
        ) {
          return { allowed: false, reason: 'git branch mutation flags are not read-only' };
        }
        const hasListFlag = afterArgs.some((a) => a === '-l' || a === '--list' || /^-[a-zA-Z]*l/.test(a));
        const pos = extractPositionals(
          afterArgs,
          new Set(['--contains', '--no-contains', '--merged', '--no-merged', '--points-at', '--sort', '--format', '--abbrev', '--color', '--column']),
        );
        if (pos.length > 0 && !hasListFlag) {
          return { allowed: false, reason: 'git branch with positional arguments creates a branch and is not read-only' };
        }
        return { allowed: true };
      }
      if (sub === 'tag') {
        if (
          afterArgs.some(
            (a) =>
              /^-[a-zA-Z]*[asumFdf]/.test(a) ||
              /^--(?:annotate|sign|local-user|message|file|delete|force|cleanup)(?:=|$)/.test(a),
          )
        ) {
          return { allowed: false, reason: 'git tag mutation flags are not read-only' };
        }
        const hasReadFlag = afterArgs.some(
          (a) => a === '-l' || a === '--list' || a === '-v' || a === '--verify' || /^-[a-zA-Z]*[lv]/.test(a),
        );
        const pos = extractPositionals(
          afterArgs,
          new Set(['-n', '--contains', '--no-contains', '--merged', '--no-merged', '--points-at', '--sort', '--format', '--color', '--column']),
        );
        if (pos.length > 0 && !hasReadFlag) {
          return { allowed: false, reason: 'git tag with positional arguments creates a tag and is not read-only' };
        }
        return { allowed: true };
      }
      return { allowed: false, reason: `git ${sub || '(unknown)'} is not read-only` };
    }
    case 'ip': {
      if (
        rest.some(
          (a) =>
            a === '-b' ||
            a === '-batch' ||
            a === '--batch' ||
            a.startsWith('-batch=') ||
            a.startsWith('--batch='),
        )
      ) {
        return { allowed: false, reason: 'ip -batch is not read-only' };
      }
      const { sub, afterArgs } = findSubcommandSkippingFlags(rest, new Set(['-f', '-family', '-netns', '-n', '-b', '-batch']));
      const action = afterArgs[0] ?? '';
      if (
        ['addr', 'a', 'address', 'route', 'r', 'link', 'neigh', 'rule'].includes(sub) &&
        IP_READONLY_ACTIONS.has(action)
      ) {
        return { allowed: true };
      }
      return { allowed: false, reason: `ip ${sub || '(unknown)'} ${action || ''} is not read-only`.trim() };
    }
    case 'curl': {
      for (let i = 0; i < rest.length; i += 1) {
        const a = rest[i]!;
        if (a === '--') break;
        if (
          /^--(?:data|form|upload-file|output|remote-name|json|dump-header|cookie-jar|trace|config|etag-save|hsts|alt-svc|libcurl|stderr|quote|mail-from|mail-rcpt|create-dirs)(?:[-=]|$)/.test(
            a,
          )
        ) {
          return { allowed: false, reason: `curl with ${a} is not read-only` };
        }
        if (a === '--request') {
          const method = (rest[i + 1] ?? '').toUpperCase();
          if (method !== 'GET' && method !== 'HEAD') {
            return { allowed: false, reason: `curl --request ${method || '(empty)'} is not read-only` };
          }
          i += 1;
          continue;
        }
        if (a.startsWith('--request=')) {
          const method = a.slice('--request='.length).toUpperCase();
          if (method !== 'GET' && method !== 'HEAD') {
            return { allowed: false, reason: `curl --request=${method} is not read-only` };
          }
          continue;
        }
        if (a.startsWith('-') && !a.startsWith('--')) {
          const flags = a.slice(1);
          // Inspect short-flag cluster up to any value-taking flag (-X, -d, -F, -T, -o, -O, -D, -c, -K, -Q)
          for (let j = 0; j < flags.length; j += 1) {
            const f = flags[j]!;
            if ('dFToODcKQ'.includes(f)) {
              return { allowed: false, reason: `curl with -${f} is not read-only` };
            }
            if (f === 'X') {
              const attached = flags.slice(j + 1);
              const method = (attached !== '' ? attached : (rest[i + 1] ?? '')).toUpperCase();
              if (method !== 'GET' && method !== 'HEAD') {
                return { allowed: false, reason: `curl -X ${method || '(empty)'} is not read-only` };
              }
              if (attached === '') i += 1;
              break;
            }
            // Value-taking read-only short flags consume rest of token or next arg
            if ('HAubemw'.includes(f)) {
              if (j === flags.length - 1) i += 1;
              break;
            }
          }
          continue;
        }
        if (/^(?:POST|PUT|DELETE|PATCH)$/i.test(a)) {
          return { allowed: false, reason: `curl HTTP method ${a} is not read-only` };
        }
      }
      return { allowed: true };
    }
    case 'crontab': {
      const isSimpleList = rest.length === 1 && rest[0] === '-l';
      const isUserList =
        rest.length === 3 &&
        ((rest[0] === '-u' && rest[1] !== '' && !rest[1]!.startsWith('-') && rest[2] === '-l') ||
          (rest[0] === '-l' && rest[1] === '-u' && rest[2] !== '' && !rest[2]!.startsWith('-')));
      return isSimpleList || isUserList
        ? { allowed: true }
        : { allowed: false, reason: 'Only crontab -l or crontab -u <user> -l is allowed in read-only mode' };
    }
    case 'nginx':
    case 'httpd':
    case 'apache2':
    case 'apachectl':
    case 'sshd':
      return rest.every((a) => /^-[tTvV]$/.test(a))
        ? { allowed: true }
        : { allowed: false, reason: `Only config/version checks (-t/-T/-v/-V) are allowed for ${base} in read-only mode` };
    case 'dpkg': {
      let hasQueryAction = false;
      for (let i = 0; i < rest.length; i += 1) {
        const a = rest[i]!;
        if (a === '--') break;
        if (!a.startsWith('-') || a === '-') continue;
        if (
          /^--(?:install|remove|purge|unpack|configure|triggers-only|clear-avail|set-selections|clear-selections|update-avail|merge-avail|add-architecture|remove-architecture|status-fd|status-logger|pre-invoke|post-invoke|path-include|path-exclude|root|instdir)(?:=|$)/.test(
            a,
          ) ||
          (a.startsWith('-') && !a.startsWith('--') && /^-[a-zA-Z]*[irP]/.test(a))
        ) {
          return { allowed: false, reason: `dpkg mutating/hook flag '${a}' is not read-only` };
        }
        if (a === '--showformat') {
          i += 1;
          continue;
        }
        if (a.startsWith('--showformat=')) {
          continue;
        }
        if (DPKG_QUERY_ACTION_FLAGS.has(a)) {
          hasQueryAction = true;
          continue;
        }
        if (DPKG_READONLY_OPTION_FLAGS.has(a)) {
          continue;
        }
        return { allowed: false, reason: `dpkg flag '${a}' is not in the read-only query allowlist` };
      }
      return hasQueryAction
        ? { allowed: true }
        : { allowed: false, reason: 'Only dpkg query flags are allowed in read-only mode' };
    }
    case 'rpm': {
      let hasQuery = false;
      for (const a of rest) {
        if (a === '--') break;
        if (!a.startsWith('-') || a === '-') continue;
        if (
          /^--(?:eval|define|pipe|rcfile|macros|load|predefine|install|upgrade|freshen|erase|reinstall|rebuilddb|initdb|import|setperms|setugids|setcaps|restore|addsign|resign|delsign)(?:=|$)/.test(
            a,
          )
        ) {
          return { allowed: false, reason: `rpm flag '${a}' is not read-only` };
        }
        if (!a.startsWith('--')) {
          if (/^-[a-zA-Z]*[UFeDE]/.test(a)) {
            return { allowed: false, reason: `rpm flag '${a}' is not read-only` };
          }
          if (a.includes('i') && !a.startsWith('-q')) {
            return { allowed: false, reason: `rpm install flag '${a}' is not read-only` };
          }
        }
        if (a === '--query' || (a.startsWith('-q') && !a.startsWith('--') && /^-[a-zA-Z]+$/.test(a))) {
          hasQuery = true;
        }
      }
      return hasQuery
        ? { allowed: true }
        : { allowed: false, reason: 'Only rpm -q/--query queries are allowed in read-only mode' };
    }
    case 'apt':
    case 'apt-cache': {
      for (const a of rest) {
        if (a === '--') break;
        if (
          /^--(?:option|config-file)(?:=|$)/.test(a) ||
          (a.startsWith('-') && !a.startsWith('--') && /^-[a-zA-Z]*[oc]/.test(a))
        ) {
          return { allowed: false, reason: `${base} with -o/--option/-c/--config-file is not read-only` };
        }
      }
      const { sub } = findSubcommandSkippingFlags(rest, APT_VALUE_FLAGS);
      return ['list', 'show', 'search', 'policy'].includes(sub)
        ? { allowed: true }
        : { allowed: false, reason: `${base} ${sub || '(unknown)'} is not read-only` };
    }
    case 'pip':
    case 'pip3':
    case 'npm': {
      const first = rest[0] ?? '';
      if (rest.length === 1) {
        if (first === '--version' || (base === 'npm' ? first === '-v' : first === '-V')) {
          return { allowed: true };
        }
      }
      const allowedSubs = base === 'npm' ? ['list', 'ls', 'show', 'view'] : ['list', 'show'];
      return allowedSubs.includes(first)
        ? { allowed: true }
        : { allowed: false, reason: `${base} ${first || '(unknown)'} is not read-only` };
    }
    case 'node':
    case 'python':
    case 'python3':
    case 'java':
    case 'go':
    case 'rustc':
    case 'ruby':
    case 'php':
      return rest.length > 0 && rest.every((a) => a === '--version' || a === '-v' || a === '-V' || a === 'version')
        ? { allowed: true }
        : { allowed: false, reason: `Running ${base} code is not allowed in read-only mode` };
    case 'openssl': {
      if (
        rest.some((a) =>
          /^--?(?:out|keylogfile|engine|writerand|provider|provider-path|sess_out|config|CAserial|CAcreateserial)(?:=|$)/.test(
            a,
          ),
        )
      ) {
        return {
          allowed: false,
          reason:
            'openssl with -out/-keylogfile/-engine/-writerand/-provider/-provider-path/-sess_out/-config/-CAserial/-CAcreateserial is not read-only',
        };
      }
      const sub = rest[0] ?? '';
      return ['x509', 's_client', 'version', 'verify'].includes(sub)
        ? { allowed: true }
        : { allowed: false, reason: `openssl ${sub || '(unknown)'} is not read-only` };
    }
    case 'command': {
      let sawQueryFlag = false;
      let opIdx = 0;
      while (opIdx < rest.length) {
        const a = rest[opIdx]!;
        if (a === '--') {
          opIdx += 1;
          break;
        }
        if (!a.startsWith('-') || a === '-') break;
        if (!/^-[pvV]+$/.test(a)) {
          return { allowed: false, reason: `Unsupported flag '${a}' for command in read-only mode` };
        }
        if (a.includes('v') || a.includes('V')) sawQueryFlag = true;
        opIdx += 1;
      }
      return sawQueryFlag && opIdx < rest.length
        ? { allowed: true }
        : { allowed: false, reason: 'Only command [-p] -v|-V <name...> is allowed in read-only mode' };
    }
    default:
      return {
        allowed: false,
        reason: `Command '${base}' is not in the safe read-only allowlist`,
      };
  }
}

export function commandHash(command: string): string {
  return sha256Hex(command.trim());
}

export function classifyShellCommand(command: string): GuardVerdict {
  const cleaned = normalizeContinuations(command);
  if (cleaned === '') {
    return { level: 'danger', reason: 'Empty command is not allowed' };
  }
  const deobfuscated = deobfuscateShellTokens(cleaned);

  if (hasSplitRmRecursiveForce(cleaned) || hasSplitRmRecursiveForce(deobfuscated)) {
    return {
      level: 'danger',
      reason: 'Recursive force delete (rm -r -f / rm --recursive --force) can permanently destroy files or directories',
    };
  }

  for (const rule of DANGER_PATTERNS) {
    if (rule.re.test(cleaned) || rule.re.test(deobfuscated)) {
      return { level: 'danger', reason: rule.reason };
    }
  }
  if (scanRedirections(cleaned).hasUnquotedWriteRedir) {
    return { level: 'warning', reason: 'Command redirects output to a file or descriptor' };
  }
  for (const re of WRITE_PATTERNS) {
    if (re.test(cleaned) || re.test(deobfuscated)) {
      return { level: 'warning', reason: 'Command modifies remote state or files' };
    }
  }
  return { level: 'none' };
}

/**
 * Strict read-only command validation used by `ro` host grants and `ssh_query` (`exec_readonly` / `cluster_readonly`).
 * Blocks non-allowlisted commands, subshell/command substitution, and unquoted file redirections
 * (except exact benign `2>/dev/null`, `2>&1`, `>&2`, `&>/dev/null`).
 */
export function validateReadOnlyCommand(command: string): ReadOnlyCheckResult {
  const cleaned = normalizeContinuations(command);
  if (cleaned === '') {
    return { allowed: false, reason: 'Empty command is not allowed' };
  }
  const verdict = classifyShellCommand(cleaned);
  if (verdict.level !== 'none') {
    return { allowed: false, reason: verdict.reason ?? 'Command modifies remote state or is dangerous' };
  }

  // Block ANSI-C quoting ($'...') unconditionally in strict read-only mode
  if (/\$'/.test(cleaned)) {
    return { allowed: false, reason: "ANSI-C quoting ($'...') is blocked in read-only mode" };
  }

  // Block command substitution and process substitution in strict read-only mode
  if (/`|\$\(|<\(|>\(/.test(cleaned)) {
    return { allowed: false, reason: 'Command/process substitution is blocked in read-only mode' };
  }

  const redir = scanRedirections(cleaned);
  if (redir.hasUnclosedQuote) {
    return { allowed: false, reason: 'Unclosed quote is blocked in read-only mode' };
  }
  if (redir.hasUnquotedBackground) {
    return { allowed: false, reason: 'Background execution (&) is blocked in read-only mode' };
  }
  if (redir.hasUnquotedWriteRedir) {
    return { allowed: false, reason: 'Output redirection is blocked in read-only mode' };
  }

  const segments = splitShellSegments(redir.stripped);
  if (segments.length === 0) {
    return { allowed: false, reason: 'No executable command found' };
  }
  for (const seg of segments) {
    const check = isSegmentReadOnly(seg);
    if (!check.allowed) return check;
  }
  return { allowed: true };
}

export interface Challenge {
  id: string;
  commandHash: string;
  scopeKey: string;
  createdAt: number;
  expiresAt: number;
}

export interface ChallengeStoreOptions {
  ttlMs?: number;
  maxEntries?: number;
  now?: () => number;
}

export class ChallengeStore {
  private readonly inner: KitChallengeStore;

  constructor(opts?: ChallengeStoreOptions) {
    this.inner = new KitChallengeStore({
      ttlMs: opts?.ttlMs ?? 5 * 60_000,
      maxEntries: opts?.maxEntries ?? 1024,
      prefix: '',
      idBytes: 12,
      now: opts?.now,
    });
  }

  get size(): number {
    return this.inner.size;
  }

  issue(command: string, scopeKey: string): Challenge {
    const stored = this.inner.issue(command.trim(), scopeKey);
    return {
      id: stored.id,
      commandHash: stored.hash,
      scopeKey: stored.scopeKey,
      createdAt: stored.createdAt,
      expiresAt: stored.expiresAt,
    };
  }

  consume(id: string, command: string, scopeKey: string): boolean {
    return this.inner.consume(id, command.trim(), scopeKey);
  }

  sweep(): void {
    this.inner.sweep();
  }

  dispose(): void {
    this.inner.dispose();
  }
}
