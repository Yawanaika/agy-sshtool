/** Local port-forward tunnels strictly bound to 127.0.0.1 with automatic retirement on SSH link drop. */
import { createServer, type Server as NetServer, type Socket } from 'node:net';
import type { TunnelInfo } from '../protocol.js';
import { acquire, disposeRecord, endRecordChain, type PoolEngine, type PoolRecord } from './connection-pool.js';

export interface TunnelRecord {
  info: TunnelInfo;
  server: NetServer;
  alias: string;
  record: PoolRecord;
  sockets: Set<Socket>;
  detachLink?: () => void;
}

export interface TunnelEngine extends PoolEngine {
  readonly tunnels: Map<string, TunnelRecord>;
  nextTunnelId: number;
}

function destroyQuietly(target: { destroy(): void }): void {
  try {
    target.destroy();
  } catch {
    /* already closed */
  }
}

function abortTunnel(engine: TunnelEngine, id: string): void {
  try {
    stopTunnel(engine, id);
  } catch {
    /* teardown in progress */
  }
}

export async function startTunnel(
  engine: TunnelEngine,
  alias: string,
  options: { remotePort: number; remoteHost?: string; localPort?: number },
): Promise<TunnelInfo> {
  if (!Number.isInteger(options.remotePort) || options.remotePort < 1 || options.remotePort > 65535) {
    throw new Error('remotePort must be an integer in 1..65535');
  }
  if (
    options.localPort !== undefined &&
    options.localPort !== 0 &&
    (!Number.isInteger(options.localPort) || options.localPort < 1 || options.localPort > 65535)
  ) {
    throw new Error('localPort must be an integer in 1..65535');
  }
  const entry = engine.store.find(alias);
  if (entry === undefined) throw new Error(`alias '${alias}' not found — add it first`);
  const remoteHost = options.remoteHost?.trim() || '127.0.0.1';
  const id = 'tun-' + engine.nextTunnelId;
  engine.nextTunnelId += 1;

  const info: TunnelInfo = {
    id,
    alias,
    localPort: 0,
    remoteHost,
    remotePort: options.remotePort,
    state: 'connecting',
    startedAt: Date.now(),
  };

  const existing = engine.pool.get(alias);
  if (existing !== undefined && existing.broken) disposeRecord(engine, alias, existing);
  const record = engine.pool.get(alias) ?? (await acquire(engine, alias));
  const client = record.client;
  const sockets = new Set<Socket>();

  const onLinkClosed = (): void => {
    abortTunnel(engine, id);
  };
  const detachLink = (): void => {
    client.off('close', onLinkClosed);
  };

  const server = createServer((socket) => {
    socket.on('error', () => destroyQuietly(socket));
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    if (record.broken) {
      destroyQuietly(socket);
      abortTunnel(engine, id);
      return;
    }
    try {
      client.forwardOut('127.0.0.1', 0, remoteHost, options.remotePort, (error, stream) => {
        if (error !== undefined) {
          destroyQuietly(socket);
          return;
        }
        if (socket.destroyed) {
          try {
            stream.close();
          } catch {
            /* gone */
          }
          destroyQuietly(stream);
          return;
        }
        const destroyBoth = (): void => {
          destroyQuietly(socket);
          try {
            stream.close();
          } catch {
            /* gone */
          }
          destroyQuietly(stream);
        };
        const endSocketGracefully = (): void => {
          if (!socket.destroyed && !socket.writableEnded) {
            try {
              socket.end();
            } catch {
              destroyQuietly(socket);
            }
          }
        };
        stream.on('error', destroyBoth);
        socket.on('error', destroyBoth);
        stream.on('end', endSocketGracefully);
        stream.on('close', endSocketGracefully);
        socket.on('close', (hadError: boolean) => {
          if (hadError) {
            destroyQuietly(stream);
            return;
          }
          try {
            stream.end();
          } catch {
            /* gone */
          }
        });
        stream.pipe(socket);
        socket.pipe(stream);
      });
    } catch {
      destroyQuietly(socket);
      abortTunnel(engine, id);
    }
  });

  record.inFlight += 1;
  try {
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(options.localPort ?? 0, '127.0.0.1', () => {
        server.removeListener('error', reject);
        resolve();
      });
    });
  } catch (error) {
    record.inFlight -= 1;
    if (!record.pinned && record.inFlight === 0) disposeRecord(engine, alias, record);
    throw error;
  }

  record.pinned = true;
  record.inFlight -= 1;
  server.on('error', () => abortTunnel(engine, id));
  const address = server.address();
  info.localPort = typeof address === 'object' && address !== null ? address.port : 0;
  info.state = 'forwarding';
  engine.tunnels.set(id, { info, server, alias, record, sockets, detachLink });
  client.once('close', onLinkClosed);

  if (record.broken) {
    info.state = 'failed';
    info.error = 'ssh link closed while the tunnel was starting';
    abortTunnel(engine, id);
    throw new Error(info.error);
  }
  return info;
}

export function listTunnels(engine: TunnelEngine): TunnelInfo[] {
  return [...engine.tunnels.values()].map((t) => ({ ...t.info }));
}

export function stopTunnel(engine: TunnelEngine, id: string): boolean {
  const tunnel = engine.tunnels.get(id);
  if (tunnel === undefined) return false;
  engine.tunnels.delete(id);
  try {
    tunnel.detachLink?.();
  } catch {
    /* detached */
  }
  try {
    tunnel.server.close();
  } catch {
    /* closed */
  }
  for (const socket of tunnel.sockets) destroyQuietly(socket);
  tunnel.sockets.clear();

  const shared = [...engine.tunnels.values()].some((c) => c.record === tunnel.record);
  if (!shared) {
    if (engine.pool.get(tunnel.alias) === tunnel.record) {
      if (!tunnel.record.broken && tunnel.record.inFlight > 0) {
        tunnel.record.pinned = false;
        tunnel.record.idleAt = Date.now();
      } else {
        disposeRecord(engine, tunnel.alias, tunnel.record);
      }
    } else {
      endRecordChain(tunnel.record);
    }
  }
  return true;
}

export function stopAllTunnels(engine: TunnelEngine, alias?: string): number {
  let count = 0;
  for (const [id, tunnel] of [...engine.tunnels]) {
    if (alias === undefined || tunnel.alias === alias) {
      stopTunnel(engine, id);
      count += 1;
    }
  }
  return count;
}
