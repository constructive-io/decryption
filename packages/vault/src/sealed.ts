import { ed25519 } from '@decryption/curves/ed25519';
import { sha256 } from '@decryption/hashes/sha2';
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from '@decryption/hashes/utils';
import {
  Identity,
  openAs,
  recipientFromString,
  recipientToString,
  SealedPayload,
  sealTo,
} from '@decryption/keys';

import { FieldPurpose, ItemKind, VaultPublicTarget } from './types';

/** The envelope version written by this package: the sender is bound into what is sealed. */
export const SEALED_ENVELOPE_VERSION = 2;
/**
 * The version before the sender was bound into the sealed payload. Still opened, never written.
 * Its signature can be taken off or replaced without the sealed payload noticing, so a version 1
 * drop is only as trustworthy as the policy for drops with no signature at all.
 */
export const UNBOUND_ENVELOPE_VERSION = 1;
export const VAULT_TARGET_PREFIX = 'dcrypt-vault:v1:';
export const WRITER_PUB_PREFIX = 'ed25519:';
export const WRITER_SEC_PREFIX = 'dcrypt-writer-sec:v1:';

const VALID_KINDS: ReadonlySet<string> = new Set<ItemKind>([
  'login',
  'note',
  'card',
  'identity',
  'wallet',
  'totp',
  'ssh_key',
  'account',
  'api_key',
  'passkey',
]);

export type SealedItemErrorCode =
  | 'invalid_envelope'
  | 'invalid_target'
  | 'wrong_vault'
  | 'replay'
  | 'tampered'
  | 'unauthorized_writer'
  | 'invalid_signature'
  | 'unsigned_rejected';

export class SealedItemError extends Error {
  readonly code: SealedItemErrorCode;

  constructor(message: string, code: SealedItemErrorCode) {
    super(message);
    this.name = 'SealedItemError';
    this.code = code;
  }
}

export interface SealedItemField {
  name: string;
  purpose?: FieldPurpose;
  value: string;
  concealed?: boolean;
}

export interface SealedItemPayload {
  kind: ItemKind;
  title: string;
  fields: SealedItemField[];
  urls?: string[];
  tags?: string[];
  folder?: string;
}

export interface SealedItemEnvelope {
  dcrypt_sealed_item: 1 | 2;
  vault_id: string;
  item_id: string;
  nonce: string;
  created_at: string;
  payload: SealedPayload;
  sender_key_id?: string;
  sender_sig?: string;
}

export interface SealedItemBatch {
  dcrypt_sealed_batch: 1;
  items: SealedItemEnvelope[];
}

export interface WriterKeyPair {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
  keyId: string;
}

export interface StoredWriterKey {
  dcrypt_writer_key: 1;
  key_id: string;
  public_key: string;
  private_key: string;
  label?: string;
}

export interface SealItemOptions {
  writerPrivateKey?: Uint8Array;
  itemId?: string;
  nonce?: string;
  createdAt?: string;
}

const isHex = (value: string, expectedBytes?: number): boolean => {
  if (!/^[0-9a-f]+$/i.test(value) || value.length % 2 !== 0) return false;
  if (expectedBytes !== undefined && value.length !== expectedBytes * 2) return false;
  return true;
};

/** 16-hex-char SHA-256 fingerprint of an Ed25519 writer public key. */
export const writerKeyId = (publicKey: Uint8Array): string =>
  bytesToHex(sha256(publicKey)).slice(0, 16);

export const generateWriterKey = (): WriterKeyPair =>
  writerKeyFromPrivate(randomBytes(32));

export const writerKeyFromPrivate = (privateKey: Uint8Array): WriterKeyPair => {
  if (privateKey.length !== 32) {
    throw new SealedItemError('writer private key must be 32 bytes', 'invalid_envelope');
  }
  const publicKey = ed25519.getPublicKey(privateKey);
  return { privateKey, publicKey, keyId: writerKeyId(publicKey) };
};

export const formatWriterPublicKey = (publicKey: Uint8Array): string =>
  `${WRITER_PUB_PREFIX}${bytesToHex(publicKey)}`;

export const serializeWriterKey = (pair: WriterKeyPair, label?: string): StoredWriterKey => ({
  dcrypt_writer_key: 1,
  key_id: pair.keyId,
  public_key: formatWriterPublicKey(pair.publicKey),
  private_key: `${WRITER_SEC_PREFIX}${bytesToHex(pair.privateKey)}`,
  ...(label ? { label } : {}),
});

/** Parses a writer private key from JSON file contents, `dcrypt-writer-sec:v1:<hex>`, or raw hex. */
export const parseWriterPrivateKey = (input: string): WriterKeyPair => {
  const trimmed = input.trim();
  if (trimmed.startsWith('{')) {
    let parsed: StoredWriterKey;
    try {
      parsed = JSON.parse(trimmed) as StoredWriterKey;
    } catch {
      throw new SealedItemError('writer key file is not valid JSON', 'invalid_envelope');
    }
    if (parsed.dcrypt_writer_key !== 1 || typeof parsed.private_key !== 'string') {
      throw new SealedItemError('not a dcrypt writer key file', 'invalid_envelope');
    }
    return parseWriterPrivateKey(parsed.private_key);
  }
  const hex = trimmed.startsWith(WRITER_SEC_PREFIX)
    ? trimmed.slice(WRITER_SEC_PREFIX.length)
    : trimmed;
  if (!isHex(hex, 32)) {
    throw new SealedItemError('invalid writer private key', 'invalid_envelope');
  }
  return writerKeyFromPrivate(hexToBytes(hex));
};

/**
 * Parses an Ed25519 public key from `ed25519:<hex>`, raw 64-char hex, or an OpenSSH
 * `ssh-ed25519 <base64> [comment]` public key line.
 */
export const parseWriterPublicKey = (input: string): Uint8Array => {
  const trimmed = input.trim();
  if (trimmed.startsWith('ssh-ed25519 ')) {
    const parts = trimmed.split(/\s+/);
    if (parts.length < 2) {
      throw new SealedItemError('malformed ssh-ed25519 public key', 'invalid_target');
    }
    const blob = Buffer.from(parts[1], 'base64');
    if (blob.length < 4) {
      throw new SealedItemError('malformed ssh-ed25519 public key blob', 'invalid_target');
    }
    const typeLen = blob.readUInt32BE(0);
    if (4 + typeLen + 4 > blob.length) {
      throw new SealedItemError('truncated ssh-ed25519 public key blob', 'invalid_target');
    }
    const keyType = blob.subarray(4, 4 + typeLen).toString('ascii');
    if (keyType !== 'ssh-ed25519') {
      throw new SealedItemError(`unsupported SSH key type "${keyType}"; expected ssh-ed25519`, 'invalid_target');
    }
    const keyLen = blob.readUInt32BE(4 + typeLen);
    const keyStart = 4 + typeLen + 4;
    if (keyLen !== 32 || keyStart + keyLen > blob.length) {
      throw new SealedItemError('invalid ssh-ed25519 public key length', 'invalid_target');
    }
    return new Uint8Array(blob.subarray(keyStart, keyStart + 32));
  }
  const hex = trimmed.startsWith(WRITER_PUB_PREFIX)
    ? trimmed.slice(WRITER_PUB_PREFIX.length)
    : trimmed;
  if (!isHex(hex, 32)) {
    throw new SealedItemError(
      'invalid writer public key: expected ed25519:<hex>, 64-char hex, or ssh-ed25519 public key',
      'invalid_target'
    );
  }
  return hexToBytes(hex);
};

/** Compact copy-pasteable string encoding of a vault's write-only target (`vault_id` + `vault_pub`). */
export const formatVaultTarget = (target: VaultPublicTarget): string =>
  `${VAULT_TARGET_PREFIX}${target.vault_id}:${target.vault_pub}`;

/** Parses a vault target from `dcrypt-vault:v1:<vault_id>:<dcrypt1…>` or `vault.pub.json` content. */
export const parseVaultTarget = (input: string): VaultPublicTarget => {
  const trimmed = input.trim();
  if (trimmed.startsWith('{')) {
    let parsed: VaultPublicTarget;
    try {
      parsed = JSON.parse(trimmed) as VaultPublicTarget;
    } catch {
      throw new SealedItemError('vault public target is not valid JSON', 'invalid_target');
    }
    return validateVaultTarget(parsed);
  }
  if (trimmed.startsWith(VAULT_TARGET_PREFIX)) {
    const rest = trimmed.slice(VAULT_TARGET_PREFIX.length);
    const sep = rest.indexOf(':');
    if (sep <= 0) {
      throw new SealedItemError('malformed vault target string', 'invalid_target');
    }
    const vault_id = rest.slice(0, sep);
    const vault_pub = rest.slice(sep + 1);
    return validateVaultTarget({ version: 1, vault_id, vault_pub });
  }
  throw new SealedItemError(
    'invalid vault target: expected "dcrypt-vault:v1:<vault_id>:<dcrypt1…>" or vault.pub.json',
    'invalid_target'
  );
};

const validateVaultTarget = (target: VaultPublicTarget): VaultPublicTarget => {
  if (
    target?.version !== 1 ||
    typeof target.vault_id !== 'string' ||
    !/^[a-z0-9-]{8,128}$/i.test(target.vault_id) ||
    typeof target.vault_pub !== 'string'
  ) {
    throw new SealedItemError('invalid vault target metadata', 'invalid_target');
  }
  let canonicalPub: string;
  try {
    canonicalPub = recipientToString(recipientFromString(target.vault_pub));
  } catch {
    throw new SealedItemError('invalid vault public key', 'invalid_target');
  }
  return {
    version: 1,
    vault_id: target.vault_id,
    vault_pub: canonicalPub,
    ...(typeof target.name === 'string' && target.name.length ? { name: target.name } : {}),
  };
};

/**
 * What the sealed payload is bound to. From version 2 that includes who signed the envelope (or
 * that nobody did), so the signature cannot be taken off, or replaced by another writer's, and
 * the payload still open. Written as a JSON array so no field can run into the next.
 */
const envelopeAad = (envelope: Omit<SealedItemEnvelope, 'payload'>): string =>
  envelope.dcrypt_sealed_item === UNBOUND_ENVELOPE_VERSION
    ? `dcrypt-sealed-item:v1:${envelope.vault_id}:${envelope.item_id}:${envelope.nonce}:${envelope.created_at}`
    : JSON.stringify([
      'dcrypt-sealed-item',
      envelope.dcrypt_sealed_item,
      envelope.vault_id,
      envelope.item_id,
      envelope.nonce,
      envelope.created_at,
      envelope.sender_key_id || null,
    ]);

const signingDigest = (envelope: SealedItemEnvelope): Uint8Array =>
  sha256(
    utf8ToBytes(
      JSON.stringify([
        envelope.dcrypt_sealed_item,
        envelope.vault_id,
        envelope.item_id,
        envelope.nonce,
        envelope.created_at,
        envelope.payload.stanzas,
        envelope.payload.ciphertext,
        envelope.sender_key_id ?? null,
      ])
    )
  );

const validatePayload = (payload: SealedItemPayload): SealedItemPayload => {
  if (!payload || typeof payload !== 'object') {
    throw new SealedItemError('sealed item payload must be an object', 'invalid_envelope');
  }
  if (typeof payload.title !== 'string' || !payload.title.trim()) {
    throw new SealedItemError('sealed item must have a non-empty title', 'invalid_envelope');
  }
  if (typeof payload.kind !== 'string' || !VALID_KINDS.has(payload.kind)) {
    throw new SealedItemError(`unsupported item kind "${String(payload.kind)}"`, 'invalid_envelope');
  }
  if (!Array.isArray(payload.fields)) {
    throw new SealedItemError('sealed item fields must be an array', 'invalid_envelope');
  }
  for (const field of payload.fields) {
    if (!field || typeof field.name !== 'string' || !field.name.length || typeof field.value !== 'string') {
      throw new SealedItemError('each sealed item field must have a string name and value', 'invalid_envelope');
    }
  }
  return {
    kind: payload.kind,
    title: payload.title.trim(),
    fields: payload.fields.map((f) => ({
      name: f.name,
      ...(f.purpose ? { purpose: f.purpose } : {}),
      value: f.value,
      ...(f.concealed !== undefined ? { concealed: Boolean(f.concealed) } : {}),
    })),
    ...(Array.isArray(payload.urls) ? { urls: payload.urls.filter((u) => typeof u === 'string' && u.length > 0) } : {}),
    ...(Array.isArray(payload.tags) ? { tags: payload.tags.filter((t) => typeof t === 'string' && t.length > 0) } : {}),
    ...(typeof payload.folder === 'string' && payload.folder.trim() ? { folder: payload.folder.trim() } : {}),
  };
};

export const assertValidEnvelope = (value: unknown): SealedItemEnvelope => {
  if (!value || typeof value !== 'object') {
    throw new SealedItemError('sealed item envelope must be an object', 'invalid_envelope');
  }
  const env = value as Partial<SealedItemEnvelope>;
  if (env.dcrypt_sealed_item !== SEALED_ENVELOPE_VERSION && env.dcrypt_sealed_item !== UNBOUND_ENVELOPE_VERSION) {
    throw new SealedItemError('unsupported or missing dcrypt_sealed_item version', 'invalid_envelope');
  }
  if (typeof env.vault_id !== 'string' || !env.vault_id.length) {
    throw new SealedItemError('sealed item envelope is missing vault_id', 'invalid_envelope');
  }
  if (typeof env.item_id !== 'string' || !env.item_id.length) {
    throw new SealedItemError('sealed item envelope is missing item_id', 'invalid_envelope');
  }
  if (typeof env.nonce !== 'string' || !/^[0-9a-f]{16,128}$/i.test(env.nonce)) {
    throw new SealedItemError('sealed item envelope has an invalid nonce', 'invalid_envelope');
  }
  if (typeof env.created_at !== 'string' || Number.isNaN(Date.parse(env.created_at))) {
    throw new SealedItemError('sealed item envelope has an invalid created_at timestamp', 'invalid_envelope');
  }
  if (
    env.dcrypt_sealed_item === SEALED_ENVELOPE_VERSION &&
    env.sender_key_id !== undefined &&
    (typeof env.sender_key_id !== 'string' || !/^[0-9a-f]{16}$/.test(env.sender_key_id))
  ) {
    throw new SealedItemError('sealed item envelope has an invalid sender key id', 'invalid_envelope');
  }
  if (
    !env.payload ||
    typeof env.payload !== 'object' ||
    !Array.isArray(env.payload.stanzas) ||
    env.payload.stanzas.length === 0 ||
    typeof env.payload.ciphertext !== 'string' ||
    !env.payload.ciphertext.length
  ) {
    throw new SealedItemError('sealed item envelope is missing encrypted payload', 'invalid_envelope');
  }
  return env as SealedItemEnvelope;
};

/**
 * Encrypts a single item to a vault's write-only public key (`vault_pub`), bound to `vault_id`,
 * `item_id`, `nonce`, `created_at` and the signing writer's key id via AEAD AAD. Optionally signs
 * the envelope with an Ed25519 writer private key; the writer's public key then also travels
 * inside the sealed payload, where only the vault can read it.
 */
export const sealItem = (
  item: SealedItemPayload,
  targetInput: VaultPublicTarget | string,
  options: SealItemOptions = {}
): SealedItemEnvelope => {
  const target = typeof targetInput === 'string' ? parseVaultTarget(targetInput) : validateVaultTarget(targetInput);
  const clean = validatePayload(item);
  const item_id = options.itemId ?? bytesToHex(randomBytes(16));
  const nonce = options.nonce ?? bytesToHex(randomBytes(24));
  const created_at = options.createdAt ?? new Date().toISOString();
  const writer = options.writerPrivateKey ? writerKeyFromPrivate(options.writerPrivateKey) : null;
  const header: Omit<SealedItemEnvelope, 'payload'> = {
    dcrypt_sealed_item: SEALED_ENVELOPE_VERSION,
    vault_id: target.vault_id,
    item_id,
    nonce,
    created_at,
    ...(writer ? { sender_key_id: writer.keyId } : {}),
  };
  const sealed: SealedItemPayload & { writer?: string } = writer
    ? { ...clean, writer: formatWriterPublicKey(writer.publicKey) }
    : clean;
  const envelope: SealedItemEnvelope = {
    ...header,
    payload: sealTo(JSON.stringify(sealed), [target.vault_pub], envelopeAad(header)),
  };
  if (writer) {
    envelope.sender_sig = bytesToHex(ed25519.sign(signingDigest(envelope), writer.privateKey));
  }
  return envelope;
};

/** Verifies an envelope's Ed25519 `sender_sig` against a trusted writer's public key. */
export const verifyEnvelopeSignature = (
  envelope: SealedItemEnvelope,
  writerPublicKey: Uint8Array | string
): boolean => {
  if (!envelope.sender_key_id || !envelope.sender_sig) return false;
  let pubBytes: Uint8Array;
  try {
    pubBytes = typeof writerPublicKey === 'string' ? parseWriterPublicKey(writerPublicKey) : writerPublicKey;
  } catch {
    return false;
  }
  if (writerKeyId(pubBytes) !== envelope.sender_key_id) return false;
  if (!isHex(envelope.sender_sig, 64)) return false;
  try {
    return ed25519.verify(hexToBytes(envelope.sender_sig), signingDigest(envelope), pubBytes);
  } catch {
    return false;
  }
};

/** A sealed item once opened, with what the sealed payload itself says about who wrote it. */
export interface UnsealedItem {
  payload: SealedItemPayload;
  /**
   * The public key of the writer named inside the sealed payload: the one whose key id the
   * envelope carries. `null` for a drop sealed without a signature, and for a version 1 drop,
   * which names nobody inside.
   */
  writerPublicKey: Uint8Array | null;
}

/** Decrypts and authenticates a sealed item envelope using the vault's private seal identity. */
export const openSealedItem = (
  envelopeInput: SealedItemEnvelope,
  vaultIdentity: Identity,
  expectedVaultId: string
): SealedItemPayload => unsealItem(envelopeInput, vaultIdentity, expectedVaultId).payload;

/**
 * {@link openSealedItem}, also returning the writer the sealed payload names. Opening fails when
 * the envelope's sender is not the one the payload was sealed for: a signature that was taken
 * off, added, or swapped for another writer's.
 */
export const unsealItem = (
  envelopeInput: SealedItemEnvelope,
  vaultIdentity: Identity,
  expectedVaultId: string
): UnsealedItem => {
  const envelope = assertValidEnvelope(envelopeInput);
  if (envelope.vault_id !== expectedVaultId) {
    throw new SealedItemError(
      `sealed item targets vault "${envelope.vault_id}", not "${expectedVaultId}"`,
      'wrong_vault'
    );
  }
  const aad = envelopeAad(envelope);
  let plaintextBytes: Uint8Array;
  try {
    plaintextBytes = openAs(envelope.payload, vaultIdentity, aad);
  } catch (error) {
    const reason = error instanceof Error ? error.message : 'decryption failed';
    throw new SealedItemError(`failed to unseal item: ${reason}`, 'tampered');
  }
  let parsed: SealedItemPayload & { writer?: unknown };
  try {
    parsed = JSON.parse(Buffer.from(plaintextBytes).toString('utf8')) as SealedItemPayload;
  } catch {
    throw new SealedItemError('unsealed item payload is not valid JSON', 'tampered');
  }
  const payload = validatePayload(parsed);
  if (envelope.dcrypt_sealed_item === UNBOUND_ENVELOPE_VERSION) return { payload, writerPublicKey: null };
  return { payload, writerPublicKey: writerNamedInside(parsed?.writer, envelope.sender_key_id || null) };
};

/** The writer a version 2 payload names, checked against the key id on its envelope. */
const writerNamedInside = (writer: unknown, senderKeyId: string | null): Uint8Array | null => {
  if (senderKeyId === null) {
    if (writer !== undefined) {
      throw new SealedItemError('sealed item names a writer but its envelope carries none', 'tampered');
    }
    return null;
  }
  let publicKey: Uint8Array;
  try {
    if (typeof writer !== 'string') throw new Error('missing');
    publicKey = parseWriterPublicKey(writer);
  } catch {
    throw new SealedItemError('sealed item does not name the writer its envelope carries', 'tampered');
  }
  if (writerKeyId(publicKey) !== senderKeyId) {
    throw new SealedItemError('sealed item names a different writer than its envelope carries', 'tampered');
  }
  return publicKey;
};

/**
 * Parses one or more sealed envelopes from a JSON envelope, a `{ dcrypt_sealed_batch: 1, items }`
 * packet, a JSON array, or newline-delimited JSON.
 */
export const parseSealedEnvelopes = (raw: string): SealedItemEnvelope[] => {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new SealedItemError('empty sealed item input', 'invalid_envelope');
  }
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (Array.isArray(parsed)) {
      if (parsed.length === 0) throw new SealedItemError('sealed item list is empty', 'invalid_envelope');
      return parsed.map(assertValidEnvelope);
    }
    if (parsed && typeof parsed === 'object' && (parsed as Partial<SealedItemBatch>).dcrypt_sealed_batch === 1) {
      const items = (parsed as SealedItemBatch).items;
      if (!Array.isArray(items) || items.length === 0) {
        throw new SealedItemError('sealed item batch is empty', 'invalid_envelope');
      }
      return items.map(assertValidEnvelope);
    }
    return [assertValidEnvelope(parsed)];
  } catch (error) {
    if (error instanceof SealedItemError) throw error;
    // Try newline-delimited JSON
    const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length <= 1) {
      throw new SealedItemError('sealed item input is not valid JSON', 'invalid_envelope');
    }
    return lines.map((line) => {
      try {
        return assertValidEnvelope(JSON.parse(line));
      } catch (err) {
        if (err instanceof SealedItemError) throw err;
        throw new SealedItemError('sealed item line is not valid JSON', 'invalid_envelope');
      }
    });
  }
};
