import {
  AgyAppBridge,
  type BridgeCapabilitiesSummary,
  type BridgeContextItem,
  type BridgeListeners,
  type McpUiHostContext,
} from 'agy-plugin-kit/bridge';
import type { AppRpcResult, AppServerState } from './types';

export type { BridgeCapabilitiesSummary, BridgeContextItem, BridgeListeners, McpUiHostContext };

const APP_VERSION = typeof __APP_VERSION__ !== 'undefined' ? __APP_VERSION__ : '1.1.0';

class SshToolBridge extends AgyAppBridge<AppServerState> {
  constructor() {
    super({
      name: 'AGY SSH Tool',
      version: APP_VERSION,
      contextPrefix: 'AGY SSH Tool Reference',
      defaultErrorCode: 'SSH_ERROR',
      isInitialState: (sc): sc is Record<string, unknown> & AppServerState =>
        'hosts' in sc && Array.isArray(sc.hosts) && 'uiState' in sc,
    });
  }

  override async callTool<T = unknown>(name: string, args: Record<string, unknown>): Promise<AppRpcResult<T>> {
    return (await super.callTool<T>(name, args)) as AppRpcResult<T>;
  }
}

export const bridge = new SshToolBridge();
