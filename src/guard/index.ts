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
  // Collapse empty or adjacent quote-splitting inside tokens (r''m, r""m, r'm', "r"m)
  out = out.replace(/([A-Za-z0-9_./-])(?:''|"")(?=[A-Za-z0-9_./-])/g, '$1');
  out = out.replace(/(^|[\s;|&(])(?:''|"")([A-Za-z0-9_./-]+)/g, '$1$2');
  out = out.replace(/([A-Za-z0-9_./-]+)(?:'([A-Za-z0-9_./-]+)'|"([A-Za-z0-9_./-]+)")/g, (_, a: string, b?: string, c?: string) => a + (b ?? c ?? ''));
  out = out.replace(/(^|[\s;|&(])(?:'([A-Za-z0-9_./-]+)'|"([A-Za-z0-9_./-]+)")(?=[A-Za-z0-9_./-])/g, (_, sep: string, a?: string, b?: string) => sep + (a ?? b ?? ''));
  // Unquote standalone quoted command executable at start of a command segment ('rm' -rf /tmp)
  out = out.replace(/(^|[;&|]\s*)(?:'([A-Za-z0-9_./-]+)'|"([A-Za-z0-9_./-]+)")(?=\s|$)/g, (_, sep: string, a?: string, b?: string) => sep + (a ?? b ?? ''));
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
    re: /\$'[^']*\\(?:x[0-9a-fA-F]{2}|[0-7]{1,3}|u[0-9a-fA-F]{4})/,
    reason: 'Obfuscated ANSI-C hex/octal shell escape sequence',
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
    re: /\bcurl\b[^\n;]*(?:--data(?:-[a-z]+)?|--form|--upload-file|\s-[a-zA-Z]*[dFT](?:\s|=|$))/,
    reason: 'Outbound data upload/exfiltration via curl (-d/-F/-T/--data)',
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
  /\bsed\s+[^\n]*-i\b/i,
  /(^|[^0-9&])>>?\s*(?!\/dev\/null\b)(?!&1\b)[^\s&]/,
  /\b(apt|apt-get|yum|dnf|apk|pacman|zypper|brew|pip|pip3|npm|pnpm|yarn|cargo)\s+(install|remove|purge|uninstall|upgrade|update|autoremove|add|del)\b/i,
  /\b(systemctl|service)\s+(start|stop|restart|reload|enable|disable|mask|unmask)\b/i,
  /\b(docker|podman|ctr)\s+(run|exec|rm|rmi|stop|kill|restart|start|compose\s+(up|down|restart)|prune)\b/i,
  /\b(kubectl|helm)\s+(apply|create|delete|patch|edit|replace|scale|rollout|install|upgrade|uninstall)\b/i,
  /\b(kill|pkill|useradd|userdel|usermod|groupadd|groupdel|passwd|chpasswd|crontab\s+-[er]|visudo)\b/i,
  /\bgit\s+(push|reset|checkout|clean|rebase|merge|commit|pull|stash\s+drop)\b/i,
  /\b(nginx|apache2|httpd|caddy|sshd)\s+[^\n]*(-s\s+(stop|reload|quit))/i,
  /\b(sudo|su)\b/i,
];

const SAFE_READONLY_CMDS = new Set([
  // System & host info
  'uname', 'hostname', 'hostnamectl', 'uptime', 'date', 'timedatectl', 'whoami', 'id',
  'w', 'who', 'last', 'users', 'arch', 'nproc', 'lscpu', 'lsblk', 'lsmem', 'lspci',
  'lsusb', 'dmidecode', 'free', 'df', 'du', 'mount', 'findmnt', 'lsmod', 'dmesg',
  'ulimit', 'locale', 'env', 'printenv', 'pwd', 'echo', 'printf', 'true', 'false', 'test', '[',
  // Process & metrics
  'ps', 'top', 'pgrep', 'pidof', 'lsof', 'vmstat', 'iostat', 'mpstat', 'sar', 'pidstat', 'slabtop', 'pmap', 'pstree',
  // Filesystem & text inspection
  'ls', 'll', 'dir', 'stat', 'file', 'readlink', 'realpath', 'basename', 'dirname', 'tree',
  'cat', 'tac', 'head', 'tail', 'less', 'more', 'nl', 'wc', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack',
  'zgrep', 'zcat', 'bzcat', 'xzcat', 'cut', 'tr', 'sort', 'uniq', 'comm', 'diff', 'cmp',
  'md5sum', 'sha256sum', 'sha1sum', 'cksum', 'strings', 'hexdump', 'od', 'xxd', 'jq', 'yq',
  'column', 'fold', 'fmt', 'rev', 'paste', 'join', 'seq', 'which', 'whereis', 'type',
  // Network inspection
  'ifconfig', 'ss', 'netstat', 'route', 'arp', 'dig', 'nslookup', 'host', 'ping',
  'traceroute', 'tracepath', 'mtr', 'ethtool', 'iwconfig', 'resolvectl',
  // Logs
  'journalctl',
]);

function splitShellSegments(cmd: string): string[] {
  const segments: string[] = [];
  let cur = '';
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < cmd.length; i += 1) {
    const ch = cmd[i]!;
    if (quote !== null) {
      cur += ch;
      if (ch === '\\' && quote === '"' && i + 1 < cmd.length) {
        cur += cmd[i + 1]!;
        i += 1;
      } else if (ch === quote) {
        quote = null;
      }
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

function tokenizeSegment(seg: string): string[] {
  const tokens: string[] = [];
  let cur = '';
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < seg.length; i += 1) {
    const ch = seg[i]!;
    if (quote !== null) {
      if (ch === '\\' && quote === '"' && i + 1 < seg.length) {
        cur += seg[i + 1]!;
        i += 1;
      } else if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (cur !== '') {
        tokens.push(cur);
        cur = '';
      }
      continue;
    }
    cur += ch;
  }
  if (cur !== '') tokens.push(cur);
  return tokens;
}

function isSegmentReadOnly(rawSegment: string): ReadOnlyCheckResult {
  const tokens = tokenizeSegment(rawSegment);
  let idx = 0;
  // Skip leading simple env variable assignments (e.g., LC_ALL=C)
  while (idx < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx]!)) {
    idx += 1;
  }
  const rawCmd = tokens[idx];
  if (!rawCmd) return { allowed: false, reason: 'Empty shell command segment' };

  // Reject obfuscated executable names containing backslashes or quotes
  if (/\\/.test(rawCmd)) {
    return { allowed: false, reason: `Obfuscated command '${rawCmd}' is blocked in read-only mode` };
  }

  const base = rawCmd.split('/').pop()!.toLowerCase();
  const rest = tokens.slice(idx + 1);
  const restJoined = rest.join(' ');

  if (SAFE_READONLY_CMDS.has(base)) {
    return { allowed: true };
  }

  switch (base) {
    case 'find':
      if (rest.some((a) => /^-(?:delete|exec|execdir|ok|okdir|fls|fprint0?|fprintf)$/i.test(a))) {
        return { allowed: false, reason: 'find with -delete/-exec/-fprint is not read-only' };
      }
      return { allowed: true };
    case 'awk':
    case 'gawk':
    case 'mawk':
      if (/\bsystem\s*\(|\bgetline\b|[>|]\s*["']/.test(restJoined)) {
        return { allowed: false, reason: 'awk with system(), getline, or file output is not read-only' };
      }
      return { allowed: true };
    case 'sed':
      if (rest.some((a) => /^-[a-zA-Z]*i/.test(a) || a === '--in-place') || /(?:^|[\s;])(?:w\s+\S|e(?:\s|$))/.test(restJoined)) {
        return { allowed: false, reason: 'sed with -i / w / e is not read-only' };
      }
      return { allowed: true };
    case 'sysctl':
      if (rest.some((a) => a === '-w' || a === '--write' || a.includes('='))) {
        return { allowed: false, reason: 'sysctl write (-w / assignment) is not read-only' };
      }
      return { allowed: true };
    case 'systemctl': {
      const sub = rest.find((a) => !a.startsWith('-')) ?? '';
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
      if (rest.includes('status') || rest.includes('--status-all')) return { allowed: true };
      return { allowed: false, reason: 'Only service status is allowed in read-only mode' };
    case 'docker':
    case 'podman': {
      const sub = rest.find((a) => !a.startsWith('-')) ?? '';
      const sub2 = rest.filter((a) => !a.startsWith('-'))[1] ?? '';
      if (['ps', 'images', 'logs', 'inspect', 'stats', 'info', 'version', 'top', 'port'].includes(sub)) {
        return { allowed: true };
      }
      if ((sub === 'network' || sub === 'volume') && ['ls', 'inspect'].includes(sub2)) {
        return { allowed: true };
      }
      if (sub === 'compose' && ['ps', 'logs', 'config', 'ls'].includes(sub2)) {
        return { allowed: true };
      }
      return { allowed: false, reason: `${base} ${sub} is not read-only` };
    }
    case 'kubectl': {
      const sub = rest.find((a) => !a.startsWith('-')) ?? '';
      if (['get', 'describe', 'logs', 'top', 'version', 'cluster-info', 'api-resources', 'explain'].includes(sub)) {
        return { allowed: true };
      }
      return { allowed: false, reason: `kubectl ${sub} is not read-only` };
    }
    case 'git': {
      const sub = rest.find((a) => !a.startsWith('-')) ?? '';
      if (['status', 'log', 'diff', 'show', 'rev-parse', 'describe', 'ls-files', 'remote'].includes(sub)) {
        if (sub === 'remote' && rest.some((a) => ['add', 'remove', 'rm', 'set-url', 'rename', 'prune'].includes(a))) {
          return { allowed: false, reason: 'git remote mutation is not read-only' };
        }
        return { allowed: true };
      }
      if ((sub === 'branch' || sub === 'tag') && !rest.some((a) => /^-[dDmM]|--delete|--move/.test(a))) {
        return { allowed: true };
      }
      return { allowed: false, reason: `git ${sub} is not read-only` };
    }
    case 'ip': {
      const sub = rest.find((a) => !a.startsWith('-')) ?? '';
      if (
        ['addr', 'a', 'address', 'route', 'r', 'link', 'neigh', 'rule'].includes(sub) &&
        !rest.some((a) => ['add', 'del', 'delete', 'set', 'change', 'replace', 'flush'].includes(a))
      ) {
        return { allowed: true };
      }
      return { allowed: false, reason: `ip ${sub} with mutating arguments is not read-only` };
    }
    case 'curl': {
      const hasMutating = rest.some(
        (a) =>
          /^--(?:data|form|upload-file|output|remote-name)/.test(a) ||
          /^-[a-zA-Z]*[dFToO]/.test(a) ||
          /^(?:POST|PUT|DELETE|PATCH)$/i.test(a),
      );
      if (hasMutating) {
        return { allowed: false, reason: 'curl with write/upload/output flags is not read-only' };
      }
      return { allowed: true };
    }
    case 'crontab':
      return rest.includes('-l') && !rest.some((a) => /^-[er]$/.test(a))
        ? { allowed: true }
        : { allowed: false, reason: 'Only crontab -l is allowed in read-only mode' };
    case 'nginx':
    case 'httpd':
    case 'apache2':
    case 'apachectl':
    case 'sshd':
      return rest.every((a) => /^-[tTvV]$/.test(a))
        ? { allowed: true }
        : { allowed: false, reason: `Only config/version checks (-t/-T/-v/-V) are allowed for ${base} in read-only mode` };
    case 'dpkg':
      return rest.some((a) => /^-[lsL]|^--(?:list|status)/.test(a))
        ? { allowed: true }
        : { allowed: false, reason: 'Only dpkg query flags are allowed in read-only mode' };
    case 'rpm':
      return rest.some((a) => /^-q/.test(a))
        ? { allowed: true }
        : { allowed: false, reason: 'Only rpm -q queries are allowed in read-only mode' };
    case 'apt':
    case 'apt-cache': {
      const sub = rest.find((a) => !a.startsWith('-')) ?? '';
      return ['list', 'show', 'search', 'policy'].includes(sub)
        ? { allowed: true }
        : { allowed: false, reason: `${base} ${sub} is not read-only` };
    }
    case 'pip':
    case 'pip3':
    case 'npm': {
      const sub = rest.find((a) => !a.startsWith('-')) ?? '';
      return ['list', 'ls', 'show', 'view'].includes(sub) || rest.includes('--version') || rest.includes('-v')
        ? { allowed: true }
        : { allowed: false, reason: `${base} ${sub} is not read-only` };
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
      const sub = rest.find((a) => !a.startsWith('-')) ?? '';
      return ['x509', 's_client', 'version', 'verify'].includes(sub)
        ? { allowed: true }
        : { allowed: false, reason: `openssl ${sub} is not read-only` };
    }
    case 'command':
      return rest.includes('-v') || rest.includes('-V')
        ? { allowed: true }
        : { allowed: false, reason: 'Only command -v/-V is allowed in read-only mode' };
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
  for (const re of WRITE_PATTERNS) {
    if (re.test(cleaned) || re.test(deobfuscated)) {
      return { level: 'warning', reason: 'Command modifies remote state or files' };
    }
  }
  return { level: 'none' };
}

/**
 * Strict read-only command validation used by `ro` host grants and `ssh_query` (`exec_readonly` / `cluster_readonly`).
 * Blocks non-allowlisted commands, subshell/command substitution, and file redirections (except 2>/dev/null and 2>&1).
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

  // Block command substitution, process substitution, and background jobs in strict read-only mode
  if (/`|\$\(|<\(|>\(/.test(cleaned)) {
    return { allowed: false, reason: 'Command/process substitution is blocked in read-only mode' };
  }
  // Block single `&` backgrounding (allow `&&` and `2>&1` / `>&2`)
  if (/(^|[^&>])&(?!&)(?!\d)/.test(cleaned)) {
    return { allowed: false, reason: 'Background execution (&) is blocked in read-only mode' };
  }
  // Block output redirection except safe stderr-to-null/stdout (`2>/dev/null`, `2>&1`)
  const withoutSafeRedir = cleaned
    .replace(/\b2>\s*\/dev\/null\b/g, '')
    .replace(/\b2>&1\b/g, '')
    .replace(/&>\s*\/dev\/null\b/g, '');
  if (/(^|[^0-9&])>>?/.test(withoutSafeRedir)) {
    return { allowed: false, reason: 'Output redirection is blocked in read-only mode' };
  }

  const segments = splitShellSegments(withoutSafeRedir);
  if (segments.length === 0) {
    return { allowed: false, reason: 'No executable command found' };
  }
  for (const seg of segments) {
    // Strip trailing `2>/dev/null` already removed; check segment command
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
