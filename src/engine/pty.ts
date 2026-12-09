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
  const { client, hops } = await connectChain(engine, entry, onKeyboardInteractive);
  return await new Promise<ShellSession>((resolve, reject) => {
    client.shell(
      { term: 'xterm-256color', cols: size.cols, rows: size.rows, width: 0, height: 0 },
      (error, stream) => {
      if (error !== undefined) {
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
        reject(error);
        return;
      }
      let tornDown = false;
      const teardown = (): void => {
        if (tornDown) return;
        tornDown = true;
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
      };
      let onDataCb: ((data: Buffer) => void) | undefined;
      let onExitCb: ((code: number | null, error?: string) => void) | undefined;
      const earlyChunks: Buffer[] = [];
      let earlyExit: { code: number | null; error?: string } | undefined;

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
      stream.on('data', (chunk: Buffer) => {
        if (onDataCb) onDataCb(chunk);
        else earlyChunks.push(chunk);
      });
      stream.on('close', (code: number | null) => {
        teardown();
        if (onExitCb) onExitCb(code);
        else earlyExit = { code };
      });
      stream.on('error', (streamError: Error) => {
        teardown();
        const msg = streamError instanceof Error ? streamError.message : String(streamError);
        if (onExitCb) onExitCb(null, msg);
        else earlyExit = { code: null, error: msg };
      });
      resolve(session);
    });
  });
}
