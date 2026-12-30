/**
 * Execute an OpenSSH ProxyCommand and expose its stdio as a Duplex transport for ssh2.
 * Supports %h, %p, %r, %n, and %% token expansion with POSIX process-group cleanup.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import { Duplex } from 'node:stream';
import { isSafeAlias, isSafeHostname, isSafeUsername } from '../store/hosts.js';

export interface ProxyTarget {
  host: string;
  port: number;
  user: string;
  alias: string;
}

const MAX_STDERR = 4096;
const KILL_GRACE_MS = 2_000;

export function expandProxyTokens(command: string, target: ProxyTarget): string {
  if (/[\r\n\0]/.test(command)) {
    throw new Error('ProxyCommand must not contain newline or NUL control characters');
  }
  if (!isSafeHostname(target.host)) {
    throw new Error(`Unsafe ProxyCommand %h host value rejected: '${target.host}'`);
  }
  if (!Number.isInteger(target.port) || target.port < 1 || target.port > 65535) {
    throw new Error(`Invalid ProxyCommand %p port value rejected: '${String(target.port)}'`);
  }
  if (!isSafeUsername(target.user)) {
    throw new Error(`Unsafe ProxyCommand %r username value rejected: '${target.user}'`);
  }
  if (!isSafeAlias(target.alias)) {
    throw new Error(`Unsafe ProxyCommand %n alias value rejected: '${target.alias}'`);
  }
  return command.replace(/%[hprn%]/g, (token) => {
    switch (token) {
      case '%h':
        return target.host;
      case '%p':
        return String(target.port);
      case '%r':
        return target.user;
      case '%n':
        return target.alias;
      default:
        return '%';
    }
  });
}

interface SpawnSpec {
  file: string;
  args: string[];
  windowsVerbatimArguments?: boolean;
}

function spawnSpec(command: string): SpawnSpec {
  if (process.platform === 'win32') {
    return {
      file: process.env['ComSpec'] || 'cmd.exe',
      args: ['/d', '/s', '/c', '"' + command + '"'],
      windowsVerbatimArguments: true,
    };
  }
  return { file: process.env['SHELL'] || '/bin/sh', args: ['-c', command] };
}

export interface ProxyCommandProcess {
  stream: Duplex;
  child: ChildProcess;
}

export function startProxyCommand(rawCommand: string, target: ProxyTarget): ProxyCommandProcess {
  const command = expandProxyTokens(rawCommand, target);
  const spec = spawnSpec(command);
  const child = spawn(spec.file, spec.args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
    ...(spec.windowsVerbatimArguments === true ? { windowsVerbatimArguments: true } : {}),
    ...(process.platform === 'win32' ? {} : { detached: true }),
  });

  // Prevent unhandled EPIPE 'error' events if the proxy exits before stdin writes complete
  child.stdin?.on('error', () => {
    /* handled in write/final & exit */
  });

  let stderr = '';
  child.stderr?.on('data', (chunk: Buffer) => {
    stderr = (stderr + chunk.toString('utf8')).slice(-MAX_STDERR);
  });

  let killed = false;
  let exited = false;
  let escalateTimer: ReturnType<typeof setTimeout> | undefined;

  const clearEscalate = (): void => {
    if (escalateTimer === undefined) return;
    clearTimeout(escalateTimer);
    escalateTimer = undefined;
  };

  const killWindowsTree = (pid: number, force: boolean): void => {
    try {
      const tk = spawn('taskkill', ['/PID', String(pid), '/T', ...(force ? ['/F'] : [])], {
        stdio: 'ignore',
        windowsHide: true,
      });
      tk.on('error', () => {
        try {
          child.kill(force ? 'SIGKILL' : undefined);
        } catch {
          /* already gone */
        }
      });
      tk.unref();
    } catch {
      try {
        child.kill(force ? 'SIGKILL' : undefined);
      } catch {
        /* already gone */
      }
    }
  };

  const kill = (): void => {
    if (killed || exited || child.exitCode !== null || child.signalCode !== null) return;
    killed = true;
    const pid = child.pid;
    const group = process.platform !== 'win32' && pid !== undefined;
    try {
      if (group) process.kill(-pid, 'SIGTERM');
      else if (process.platform === 'win32' && pid !== undefined) killWindowsTree(pid, false);
      else child.kill();
    } catch {
      /* already gone */
    }
    escalateTimer = setTimeout(() => {
      escalateTimer = undefined;
      if (exited || child.exitCode !== null || child.signalCode !== null) return;
      try {
        if (group) process.kill(-pid, 'SIGKILL');
        else if (process.platform === 'win32' && pid !== undefined) killWindowsTree(pid, true);
        else child.kill('SIGKILL');
      } catch {
        /* already gone */
      }
    }, KILL_GRACE_MS);
    escalateTimer.unref();
  };

  function formatExitError(code: number | null, signal: NodeJS.Signals | null, stderrDetail: string): Error {
    const status = signal !== null ? 'signal ' + signal : 'code ' + String(code ?? 'unknown');
    const detail = stderrDetail.trim();
    return new Error('ProxyCommand exited (' + status + ')' + (detail === '' ? '' : ': ' + detail));
  }

  let failed = false;
  const fail = (error: Error): void => {
    if (failed || stream.destroyed) return;
    failed = true;
    stream.destroy(error);
  };

  const stream = new Duplex({
    read() {
      child.stdout?.resume();
    },
    write(chunk, _encoding, callback) {
      const stdin = child.stdin;
      if (stream.destroyed || stdin === null || stdin.destroyed) {
        callback(new Error('ProxyCommand stdin is already closed'));
        return;
      }
      stdin.write(chunk, (err) => {
        if (!err) {
          callback();
          return;
        }
        if ((child.exitCode !== null && child.exitCode !== 0) || child.signalCode !== null) {
          const exitErr = formatExitError(child.exitCode, child.signalCode, stderr);
          fail(exitErr);
          callback(exitErr);
          return;
        }
        let resolved = false;
        const onExit = (code: number | null, signal: NodeJS.Signals | null) => {
          if (resolved) return;
          resolved = true;
          clearTimeout(timer);
          const exitErr =
            (code !== null && code !== 0) || signal !== null
              ? formatExitError(code, signal, stderr)
              : new Error('ProxyCommand transport write failed: ' + err.message);
          fail(exitErr);
          callback(exitErr);
        };
        const timer = setTimeout(() => {
          if (resolved) return;
          resolved = true;
          child.removeListener('exit', onExit);
          const transportErr = new Error('ProxyCommand transport write failed: ' + err.message);
          fail(transportErr);
          callback(transportErr);
        }, 200);
        timer.unref();
        child.once('exit', onExit);
      });
    },
    final(callback) {
      const stdin = child.stdin;
      if (stdin === null || stdin.destroyed) {
        callback();
        return;
      }
      stdin.end((err?: Error | null) => {
        if (err) callback(new Error('ProxyCommand transport close failed: ' + err.message));
        else callback();
      });
    },
    destroy(error, callback) {
      kill();
      callback(error);
    },
  });

  stream.on('error', () => {
    /* surfaced through ssh2 client */
  });

  let stdoutEnded = false;
  const finishIfClean = (): void => {
    if (exited && stdoutEnded && !failed && !stream.destroyed) stream.push(null);
  };

  child.stdout?.on('data', (chunk: Buffer) => {
    if (stream.push(chunk) === false) child.stdout?.pause();
  });
  child.stdout?.on('end', () => {
    stdoutEnded = true;
    finishIfClean();
  });
  child.on('error', (error: Error) => {
    clearEscalate();
    exited = true;
    fail(new Error('ProxyCommand spawn failed: ' + error.message));
  });
  child.on('exit', (code, signal) => {
    clearEscalate();
    exited = true;
    if (killed) {
      finishIfClean();
      return;
    }
    if ((code !== null && code !== 0) || signal !== null) {
      fail(formatExitError(code, signal, stderr));
      return;
    }
    finishIfClean();
  });

  return { stream, child };
}
