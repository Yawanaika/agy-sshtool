/**
 * AES-256-GCM credential vault + scrypt-based encrypted export/import bundles.
 *
 * Delegates to `agy-plugin-kit/vault` while preserving 100% wire compatibility with
 * existing `<dataDir>/.master.key` files, `AGY_SSHTOOL_MASTER_KEY`, `SecretEnvelope`,
 * and legacy `agy-sshtool-export-v1` export bundles.
 */
import {
  FileSecretVault as KitFileSecretVault,
  decryptExportBundle as kitDecryptExportBundle,
  encryptExportBundle as kitEncryptExportBundle,
  isSecretEnvelope,
  type EncryptedExportBundle as KitEncryptedExportBundle,
  type SecretEnvelope,
  type SecretVault,
} from 'agy-plugin-kit/vault';

export { isSecretEnvelope, type SecretEnvelope, type SecretVault };

export const EXPORT_BUNDLE_FORMAT = 'agy-sshtool-export-v1' as const;
export type EncryptedExportBundle = KitEncryptedExportBundle<typeof EXPORT_BUNDLE_FORMAT>;

export class FileSecretVault extends KitFileSecretVault {
  constructor(dataDir: string) {
    super(dataDir, { envKeyName: 'AGY_SSHTOOL_MASTER_KEY' });
  }
}

export function encryptExportBundle(payload: unknown, passphrase: string): EncryptedExportBundle {
  return kitEncryptExportBundle(payload, passphrase, {
    format: EXPORT_BUNDLE_FORMAT,
    minPassphraseLength: 8,
  });
}

export function decryptExportBundle<T = unknown>(bundle: unknown, passphrase: string): T {
  return kitDecryptExportBundle<T>(bundle, passphrase, {
    expectedFormat: EXPORT_BUNDLE_FORMAT,
  });
}
