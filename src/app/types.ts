import type { BridgeRpcResult } from 'agy-plugin-kit/bridge';
import type {
  AuditEntry,
  ClusterResult,
  GrantsConfig,
  HostKeyPolicy,
  ImportConfigResult,
  KnownHostRecord,
  RemoteDirEntry,
  SshKeySummary,
  SshPanelHostSummary,
  TerminalAuthPrompt,
  TerminalPollResult,
  TerminalSessionInfo,
  TestResult,
  TunnelInfo,
  UiState,
} from '../protocol';

export type {
  AuditEntry,
  ClusterResult,
  GrantsConfig,
  HostKeyPolicy,
  ImportConfigResult,
  KnownHostRecord,
  RemoteDirEntry,
  SshKeySummary,
  SshPanelHostSummary,
  TerminalAuthPrompt,
  TerminalPollResult,
  TerminalSessionInfo,
  TestResult,
  TunnelInfo,
  UiState,
};

export type TabKey = UiState['activeTab'];

export interface AppServerState {
  hosts: SshPanelHostSummary[];
  keys: SshKeySummary[];
  tunnels: TunnelInfo[];
  terminals: TerminalSessionInfo[];
  grants: GrantsConfig;
  uiState: UiState;
  roots: string[];
  activeProject: string;
  dataDir: string;
  initial?: {
    tab?: TabKey;
    alias?: string;
    remote_path?: string;
    project_path?: string;
  };
}

export interface AppRpcResult<T = unknown> extends BridgeRpcResult<T> {
  details?: Record<string, unknown>;
}
