/**
 * AES-256-GCM credential vault + scrypt-based encrypted export/import bundles.
 *
 * Uses Node's built-in `node:crypto` with a 32-byte master key stored in
 * `<dataDir>/.master.key` (mode 0600), or overridden via `AGY_SSHTOOL_MASTER_KEY`
 * (base64 32-byte key). Zero native compilation dependencies, reliable on macOS,
 * Linux, Windows, and headless environments.
 */
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { ensureDir, FILE_MODE } from './io.js';

const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;

export interface SecretEnvelope {
  version: 1;
  algorithm: 'aes-256-gcm';
  iv: string;
  tag: string;
  ciphertext: string;
}

export interface SecretVault {
  encrypt(value: string, context: string): SecretEnvelope;
  decrypt(envelope: SecretEnvelope, context: string): string;
}

export function isSecretEnvelope(value: unknown): value is SecretEnvelope {
  if (typeof value !== 'object' || value === null) return false;
  const e = value as Record<string, unknown>;
  return (
    e.version === 1 &&
    e.algorithm === 'aes-256-gcm' &&
    typeof e.iv === 'string' &&
    typeof e.tag === 'string' &&
    typeof e.ciphertext === 'string'
  );
}

export class FileSecretVault implements SecretVault {
  private readonly keyPath: string;
  private cachedKey: Buffer | undefined;

  constructor(dataDir: string) {
    this.keyPath = path.join(dataDir, '.master.key');
  }

  encrypt(value: string, context: string): SecretEnvelope {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv('aes-256-gcm', this.loadOrCreateMasterKey(true), iv);
    cipher.setAAD(Buffer.from(context, 'utf8'));
    const ciphertext = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
    return {
      version: 1,
      algorithm: 'aes-256-gcm',
      iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };
  }

  decrypt(envelope: SecretEnvelope, context: string): string {
    const iv = Buffer.from(envelope.iv, 'base64');
    const tag = Buffer.from(envelope.tag, 'base64');
    if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
      throw new Error('Stored SSH secret envelope is malformed');
    }
    try {
      const decipher = createDecipheriv('aes-256-gcm', this.loadOrCreateMasterKey(false), iv);
      decipher.setAAD(Buffer.from(context, 'utf8'));
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, 'base64')), decipher.final()]).toString(
        'utf8',
      );
    } catch (err) {
      throw new Error(
        'Stored SSH secret could not be decrypted; re-enter credentials or restore the master key',
        { cause: err },
      );
    }
  }

  private loadOrCreateMasterKey(allowCreate: boolean): Buffer {
    if (this.cachedKey) return this.cachedKey;

    const envKey = process.env['AGY_SSHTOOL_MASTER_KEY']?.trim();
    if (envKey) {
      const decoded = Buffer.from(envKey, 'base64');
      if (decoded.length !== KEY_BYTES) {
        throw new Error('AGY_SSHTOOL_MASTER_KEY must be a base64-encoded 32-byte key');
      }
      this.cachedKey = decoded;
      return decoded;
    }

    if (fs.existsSync(this.keyPath)) {
      const raw = fs.readFileSync(this.keyPath, 'utf8').trim();
      const decoded = Buffer.from(raw, 'base64');
      if (decoded.length !== KEY_BYTES) {
        throw new Error(`Invalid master key in ${this.keyPath}`);
      }
      this.cachedKey = decoded;
      return decoded;
    }

    if (!allowCreate) {
      throw new Error(`Master key not found at ${this.keyPath}; stored SSH secrets cannot be decrypted`);
    }

    ensureDir(path.dirname(this.keyPath));
    const created = randomBytes(KEY_BYTES);
    fs.writeFileSync(this.keyPath, created.toString('base64') + '\n', { encoding: 'utf8', mode: FILE_MODE });
    try {
      fs.chmodSync(this.keyPath, FILE_MODE);
    } catch {
      // ignore on Windows
    }
    this.cachedKey = created;
    return created;
  }
}

export interface EncryptedExportBundle {
  format: 'agy-sshtool-export-v1';
  salt: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

export function encryptExportBundle(payload: unknown, passphrase: string): EncryptedExportBundle {
  if (!passphrase || passphrase.length < 4) {
    throw new Error('Export passphrase must be at least 4 characters');
  }
  const salt = randomBytes(16);
  const iv = randomBytes(IV_BYTES);
  const key = scryptSync(passphrase, salt, KEY_BYTES);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from('agy-sshtool-export-v1', 'utf8'));
  const json = JSON.stringify(payload);
  const ciphertext = Buffer.concat([cipher.update(json, 'utf8'), cipher.final()]);
  return {
    format: 'agy-sshtool-export-v1',
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

export function decryptExportBundle<T = unknown>(bundle: unknown, passphrase: string): T {
  if (typeof bundle !== 'object' || bundle === null) {
    throw new Error('Invalid export bundle format');
  }
  const b = bundle as Partial<EncryptedExportBundle>;
  if (
    b.format !== 'agy-sshtool-export-v1' ||
    typeof b.salt !== 'string' ||
    typeof b.iv !== 'string' ||
    typeof b.tag !== 'string' ||
    typeof b.ciphertext !== 'string'
  ) {
    throw new Error('Unsupported or malformed export bundle');
  }
  const salt = Buffer.from(b.salt, 'base64');
  const iv = Buffer.from(b.iv, 'base64');
  const tag = Buffer.from(b.tag, 'base64');
  const key = scryptSync(passphrase, salt, KEY_BYTES);
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(Buffer.from('agy-sshtool-export-v1', 'utf8'));
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(Buffer.from(b.ciphertext, 'base64')), decipher.final()]).toString(
      'utf8',
    );
    return JSON.parse(plain) as T;
  } catch (err) {
    throw new Error('Failed to decrypt export bundle (wrong passphrase or corrupted file)', { cause: err });
  }
}
