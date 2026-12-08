/**
 * Remote shell command danger classifier + one-time SHA-256 scope-bound confirmation challenges.
 */
import { createHash, randomBytes } from 'node:crypto';
import type { DangerLevel } from '../protocol.js';

export interface GuardVerdict {
  level: DangerLevel;
  reason?: string;
}

const DANGER_PATTERNS: Array<{ re: RegExp; reason: string }> = [
  {
    re: /\brm\s+[^\n]*-[a-zA-Z]*[rR][a-zA-Z]*f|\brm\s+[^\n]*-[a-zA-Z]*f[a-zA-Z]*[rR]|\brm\s+-rf\b/i,
    reason: 'Recursive force delete (rm -rf) can permanently destroy files or system directories',
  },
  {
    re: /\brm\s+[^\n]*\s+\/(\s|$|\*|etc|usr|var|bin|sbin|lib|boot|home|root)\b/i,
    reason: 'Deleting critical system path under /',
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
    re: /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b/i,
    reason: 'Piping remote script directly into a shell',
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
  /(^|[^0-9])>>?\s*[^\s&]/,
  /\b(apt|apt-get|yum|dnf|apk|pacman|zypper|brew|pip|pip3|npm|pnpm|yarn|cargo)\s+(install|remove|purge|uninstall|upgrade|update|autoremove|add|del)\b/i,
  /\b(systemctl|service)\s+(start|stop|restart|reload|enable|disable|mask|unmask)\b/i,
  /\b(docker|podman|ctr)\s+(run|exec|rm|rmi|stop|kill|restart|start|compose\s+(up|down|restart)|prune)\b/i,
  /\b(kubectl|helm)\s+(apply|create|delete|patch|edit|replace|scale|rollout|install|upgrade|uninstall)\b/i,
  /\b(kill|pkill|useradd|userdel|usermod|groupadd|groupdel|passwd|chpasswd|crontab\s+-[er]|visudo)\b/i,
  /\bgit\s+(push|reset|checkout|clean|rebase|merge|commit|pull|stash\s+drop)\b/i,
  /\b(nginx|apache2|httpd|caddy|sshd)\s+[^\n]*(-s\s+(stop|reload|quit))/i,
  /\b(sudo|su)\b/i,
];

export function commandHash(command: string): string {
  return createHash('sha256').update(command.trim(), 'utf8').digest('hex');
}

export function classifyShellCommand(command: string): GuardVerdict {
  const trimmed = command.trim();
  if (trimmed === '') {
    return { level: 'danger', reason: 'Empty command is not allowed' };
  }
  for (const rule of DANGER_PATTERNS) {
    if (rule.re.test(trimmed)) {
      return { level: 'danger', reason: rule.reason };
    }
  }
  for (const re of WRITE_PATTERNS) {
    if (re.test(trimmed)) {
      return { level: 'warning', reason: 'Command modifies remote state or files' };
    }
  }
  return { level: 'none' };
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
  now?: () => number;
}

export class ChallengeStore {
  private readonly ttlMs: number;
  private readonly nowFn: () => number;
  private readonly map = new Map<string, Challenge>();
  private readonly timer: NodeJS.Timeout | undefined;

  constructor(opts?: ChallengeStoreOptions) {
    this.ttlMs = opts?.ttlMs ?? 5 * 60_000;
    this.nowFn = opts?.now ?? (() => Date.now());
    this.timer = setInterval(() => this.sweep(), 60_000);
    this.timer.unref?.();
  }

  issue(command: string, scopeKey: string): Challenge {
    const now = this.nowFn();
    const challenge: Challenge = {
      id: randomBytes(12).toString('hex'),
      commandHash: commandHash(command),
      scopeKey,
      createdAt: now,
      expiresAt: now + this.ttlMs,
    };
    this.map.set(challenge.id, challenge);
    return challenge;
  }

  consume(id: string, command: string, scopeKey: string): boolean {
    const found = this.map.get(id);
    if (!found) return false;
    this.map.delete(id);
    if (this.nowFn() > found.expiresAt) return false;
    if (found.scopeKey !== scopeKey) return false;
    return found.commandHash === commandHash(command);
  }

  sweep(): void {
    const now = this.nowFn();
    for (const [id, ch] of this.map) {
      if (now > ch.expiresAt) this.map.delete(id);
    }
  }

  dispose(): void {
    if (this.timer) clearInterval(this.timer);
    this.map.clear();
  }
}
