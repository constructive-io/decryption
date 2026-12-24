import { decryptFromString, encryptToString, KdfParams, KdfProfile } from '@decryption/core';
import { bytesToHex, hexToBytes, randomBytes } from '@decryption/hashes/utils';
import {
  fingerprint,
  Identity,
  recipientFromString,
  recipientToString,
  Stanza,
  unwrapFileKey,
  wrapFileKey,
} from '@decryption/keys';

/**
 * How a vault unlocks. A vault with a lock is encrypted under a random vault key, and the lock
 * holds one copy of that key per way of opening it; any one opens the vault. A vault without a
 * lock opens with its master password directly.
 *
 * The lock holds no plaintext: it can travel next to the vault file, in a backup or a share.
 */
export interface VaultLock {
  version: 1;
  name: string;
  slots: VaultSlot[];
}

/** The vault key under a passphrase of its own. */
export interface PassphraseSlot {
  type: 'passphrase';
  /** Armored envelope around the vault key. */
  wrapped: string;
}

/** The vault key sealed to one person's key: how a vault is shared. */
export interface RecipientSlot {
  type: 'recipient';
  /** Public recipient string, `dcrypt1…`. */
  recipient: string;
  label?: string;
  stanza: Stanza;
}

/** The vault key kept as an item of another vault, so this vault opens whenever that one does. */
export interface VaultRefSlot {
  type: 'vault';
  vault: string;
  item: string;
}

export type VaultSlot = PassphraseSlot | RecipientSlot | VaultRefSlot;
export type SlotType = VaultSlot['type'];

export const LOCK_VERSION = 1;

/** The field of the item a {@link VaultRefSlot} points at that holds the vault key. */
export const VAULT_KEY_FIELD = 'vault_key';

/**
 * Argon2id cost for a vault opened by its vault key. The key is 256 random bits, so stretching
 * it buys nothing; the passphrase slot, which a person chooses, keeps the full cost.
 */
export const VAULT_KEY_KDF: KdfParams = { t: 1, m: 8192, p: 1 };

export class VaultLockError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VaultLockError';
  }
}

/** A fresh vault key, as the string a vault is opened with. */
export const generateVaultKey = (): string => bytesToHex(randomBytes(32));

export const passphraseSlot = async (
  vaultKey: string,
  passphrase: string,
  kdf: KdfProfile | KdfParams = 'moderate'
): Promise<PassphraseSlot> => ({ type: 'passphrase', wrapped: await encryptToString(vaultKey, passphrase, { kdf }) });

export const recipientSlot = (vaultKey: string, recipient: string, label?: string): RecipientSlot => {
  const publicKey = recipientFromString(recipient);
  const key = hexToBytes(vaultKey);
  try {
    return {
      type: 'recipient',
      recipient: recipientToString(publicKey),
      ...(label ? { label } : {}),
      stanza: wrapFileKey(key, publicKey),
    };
  } finally {
    key.fill(0);
  }
};

export const vaultRefSlot = (vault: string, item: string): VaultRefSlot => ({ type: 'vault', vault, item });

export const createLock = (name: string, slots: VaultSlot[]): VaultLock => {
  if (slots.length === 0) throw new VaultLockError('a vault needs at least one way to unlock');
  return { version: LOCK_VERSION, name, slots };
};

export const parseLock = (text: string): VaultLock => {
  let lock: VaultLock;
  try {
    lock = JSON.parse(text) as VaultLock;
  } catch {
    throw new VaultLockError('vault lock is not valid JSON');
  }
  if (lock?.version !== LOCK_VERSION || typeof lock.name !== 'string' || !Array.isArray(lock.slots)) {
    throw new VaultLockError('not a dcrypt vault lock');
  }
  return lock;
};

export const slotsOf = <T extends SlotType>(lock: VaultLock, type: T): Extract<VaultSlot, { type: T }>[] =>
  lock.slots.filter((slot): slot is Extract<VaultSlot, { type: T }> => slot.type === type);

/** The vault key from the lock's passphrase slot. Throws the envelope's own error on a wrong passphrase. */
export const unlockWithPassphrase = async (lock: VaultLock, passphrase: string): Promise<string> => {
  const [slot] = slotsOf(lock, 'passphrase');
  if (!slot) throw new VaultLockError(`vault "${lock.name}" does not unlock with a passphrase`);
  return decryptFromString(slot.wrapped, passphrase);
};

/** Whether `identity` is one of the keys the vault is shared with. */
export const isRecipient = (lock: VaultLock, publicKey: Uint8Array): boolean => {
  const mine = fingerprint(publicKey);
  return slotsOf(lock, 'recipient').some((slot) => slot.stanza.recipient === mine);
};

/** The vault key from the slot sealed to `identity`. */
export const unlockWithIdentity = (lock: VaultLock, identity: Identity): string => {
  const key = unwrapFileKey(
    slotsOf(lock, 'recipient').map((slot) => slot.stanza),
    identity
  );
  try {
    return bytesToHex(key);
  } finally {
    key.fill(0);
  }
};

/** Finds a recipient slot by its `dcrypt1…` string, fingerprint or label. */
export const findRecipient = (lock: VaultLock, ref: string): RecipientSlot | undefined =>
  slotsOf(lock, 'recipient').find(
    (slot) => slot.recipient === ref || slot.stanza.recipient === ref || slot.label === ref
  );

/** Adds a slot, replacing one that opens the same way for the same holder. */
export const withSlot = (lock: VaultLock, slot: VaultSlot): VaultLock => ({
  ...lock,
  slots: [...lock.slots.filter((existing) => !sameHolder(existing, slot)), slot],
});

const sameHolder = (a: VaultSlot, b: VaultSlot): boolean => {
  if (a.type === 'passphrase' && b.type === 'passphrase') return true;
  if (a.type === 'recipient' && b.type === 'recipient') return a.recipient === b.recipient;
  if (a.type === 'vault' && b.type === 'vault') return a.vault === b.vault;
  return false;
};

/** What a slot needs to be sealed again under a new vault key. */
export interface RewrapSecrets {
  /** The passphrase of the passphrase slot; required when the lock has one. */
  passphrase?: string;
  kdf?: KdfProfile | KdfParams;
}

/**
 * The same lock under a new vault key. Recipient slots are sealed again from their public keys;
 * vault slots are kept, and the caller writes the new key to the item they point at. Dropping a
 * slot before calling this is how someone loses access: the key they hold opens nothing new.
 */
export const rewrapLock = async (
  lock: VaultLock,
  vaultKey: string,
  secrets: RewrapSecrets = {}
): Promise<VaultLock> => {
  const slots: VaultSlot[] = [];
  for (const slot of lock.slots) {
    if (slot.type === 'recipient') {
      slots.push(recipientSlot(vaultKey, slot.recipient, slot.label));
    } else if (slot.type === 'vault') {
      slots.push(slot);
    } else {
      if (secrets.passphrase === undefined) {
        throw new VaultLockError(
          `vault "${lock.name}" also unlocks with a passphrase, which is needed to seal it again`
        );
      }
      slots.push(await passphraseSlot(vaultKey, secrets.passphrase, secrets.kdf));
    }
  }
  return { ...lock, slots };
};
