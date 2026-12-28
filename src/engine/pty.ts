/** Standalone PTY shell channel outside the pooled exec/tunnel connection. */
import { connectChain, type KeyboardInteractiveHandler, type PoolEngine } from './connection-pool.js';

export interface ShellSession {
  onData?: (data: Buffer) => void;
  onExit?: (code: number | null, error?: string) => void;
  send(data: string): void;
  resize(cols: number, rows: number): void;
  close(): void;
  pause(): void;
  resume(): void;
}

export async function openShell(
  engine: PoolEngine,
  alias: string,
  size: { cols: number; rows: number },
  onKeyboardInteractive?: KeyboardInteractiveHandler,
): Promise<ShellSession> {
  const entry = engine.store.find(alias);
  if (entry === undefined) throw new Error(`alias '${alias}' not found — add it first`);
  const { client, hops, transports } = await connectChain(engine, entry, onKeyboardInteractive);
  const cleanupChain = (): void => {
    try {
      client.end();
    } catch {
      /* closed */
    }
    for (const hop of hops) {
      try {
        hop.end();
      } catch {
        /* closed */
      }
    }
    for (const transport of transports) {
      try {
        transport.destroy();
      } catch {
        /* closed */
      }
    }
  };
  return await new Promise<ShellSession>((resolve, reject) => {
    let shellSettled = false;

    const failPendingShell = (err: unknown): void => {
      if (shellSettled) return;
      shellSettled = true;
      clearTimeout(shellTimer);
      client.removeListener?.('close', onPreShellClose);
      client.removeListener?.('error', onPreShellError);
      cleanupChain();
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const onPreShellClose = (): void => {
      failPendingShell(new Error('SSH connection closed while opening shell'));
    };
    const onPreShellError = (err: Error): void => {
      failPendingShell(err);
    };

    const shellTimer = setTimeout(() => {
      failPendingShell(new Error(`SSH shell open timed out after ${engine.opts.connectTimeoutMs} ms`));
    }, engine.opts.connectTimeoutMs);
    shellTimer.unref?.();

    client.once('close', onPreShellClose);
    client.once('error', onPreShellError);

    client.shell(
      { term: 'xterm-256color', cols: size.cols, rows: size.rows, width: 0, height: 0 },
      (error, stream) => {
        if (shellSettled) {
          if (stream) {
            try {
              stream.close();
            } catch {
              /* gone */
            }
          }
          cleanupChain();
          return;
        }
        clearTimeout(shellTimer);
        client.removeListener?.('close', onPreShellClose);
        client.removeListener?.('error', onPreShellError);
        if (error !== undefined) {
          shellSettled = true;
          cleanupChain();
          reject(error);
          return;
        }
        shellSettled = true;

        let tornDown = false;
        let exited = false;
        const teardown = (): void => {
          if (tornDown) return;
          tornDown = true;
          cleanupChain();
        };
        let onDataCb: ((data: Buffer) => void) | undefined;
        let onExitCb: ((code: number | null, error?: string) => void) | undefined;
        const earlyChunks: Buffer[] = [];
        let earlyExit: { code: number | null; error?: string } | undefined;

        const emitData = (chunk: Buffer): void => {
          if (onDataCb) onDataCb(chunk);
          else earlyChunks.push(chunk);
        };
        const emitExit = (code: number | null, msg?: string): void => {
          if (exited) return;
          exited = true;
          teardown();
          if (onExitCb) onExitCb(code, msg);
          else earlyExit = { code, error: msg };
        };

        const session: ShellSession = {
          get onData() {
            return onDataCb;
          },
          set onData(cb: ((data: Buffer) => void) | undefined) {
            onDataCb = cb;
            if (cb && earlyChunks.length > 0) {
              for (const c of earlyChunks.splice(0)) cb(c);
            }
          },
          get onExit() {
            return onExitCb;
          },
          set onExit(cb: ((code: number | null, error?: string) => void) | undefined) {
            onExitCb = cb;
            if (cb && earlyExit) {
              const ev = earlyExit;
              earlyExit = undefined;
              cb(ev.code, ev.error);
            }
          },
          send: (data) => {
            try {
              stream.write(data);
            } catch {
              /* gone */
            }
          },
          resize: (cols, rows) => {
            try {
              stream.setWindow(rows, cols, 0, 0);
            } catch {
              /* gone */
            }
          },
          close: () => {
            try {
              stream.close();
            } catch {
              /* gone */
            }
            teardown();
          },
          pause: () => {
            try {
              stream.pause();
            } catch {
              /* gone */
            }
          },
          resume: () => {
            try {
              stream.resume();
            } catch {
              /* gone */
            }
          },
        };
        stream.on('data', emitData);
        stream.stderr?.on('data', emitData);
        stream.on('close', (code: number | null | undefined) => {
          emitExit(typeof code === 'number' ? code : null);
        });
        stream.on('error', (streamError: Error) => {
          const msg = streamError instanceof Error ? streamError.message : String(streamError);
          emitExit(null, msg);
        });
        client.on('error', (clientError: Error) => {
          const msg = clientError instanceof Error ? clientError.message : String(clientError);
          emitExit(null, msg);
        });
        client.on('close', () => {
          emitExit(null);
        });
        resolve(session);
      },
    );
  });
}
