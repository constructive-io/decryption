import {
  authenticationTag,
  decryptFromString,
  encryptToString,
  KdfParams,
  KdfProfile,
  verifyAuthenticationTag,
} from '@decryption/core';
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from '@decryption/hashes/utils';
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
 * From version 2 it carries a tag made with the vault key, so nobody without that key can add,
 * remove or relabel a way in and have the lock still open.
 */
export interface VaultLock {
  version: 1 | 2;
  name: string;
  slots: VaultSlot[];
  /**
   * Tag over the passphrase and recipient slots, hex-encoded. A slot that points into another
   * vault is not covered: it only means something on one computer, and is dropped on export.
   */
  mac?: string;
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

/** The version written by this package: the one whose slots are authenticated. */
export const LOCK_VERSION = 2;

/**
 * The version before slots were authenticated. Such a lock still opens its vault. It becomes a
 * version {@link LOCK_VERSION} lock when the vault is next given a new key, or sooner when there
 * is nobody else's key in it to vouch for.
 */
export const UNAUTHENTICATED_LOCK_VERSION = 1;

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

/** The lock's slots were changed by someone who does not hold the vault key. */
export class LockTamperedError extends VaultLockError {
  constructor(message: string) {
    super(message);
    this.name = 'LockTamperedError';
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

const SLOTS_CONTEXT = 'dcrypt-vault-lock-slots-v2';
const TAG = /^[0-9a-f]{64}$/;

const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The bytes the tag covers: every passphrase and recipient slot, each as a JSON array of its
 * parts, in code-unit order so the order slots are stored in does not matter. The lock's name is
 * left out: it is a local label, and a vault may be imported under another one.
 */
const authenticatedBytes = (lock: VaultLock): Uint8Array =>
  utf8ToBytes(
    JSON.stringify([
      LOCK_VERSION,
      lock.slots
        .filter((slot) => slot.type !== 'vault')
        .map((slot) =>
          JSON.stringify(
            slot.type === 'passphrase'
              ? [slot.type, slot.wrapped]
              : slot.type === 'recipient'
                ? [
                  slot.type,
                  slot.recipient,
                  slot.label ?? null,
                  slot.stanza.recipient,
                  slot.stanza.ephemeral,
                  slot.stanza.wrapped,
                ]
                : []
          )
        )
        .sort(byCodeUnit),
    ])
  );

const withVaultKey = <T>(vaultKey: string, use: (key: Uint8Array) => T): T => {
  const key = hexToBytes(vaultKey);
  try {
    return use(key);
  } finally {
    key.fill(0);
  }
};

/** True when the lock's slots carry a tag that is checked whenever the vault key is recovered. */
export const lockAuthenticated = (lock: VaultLock): boolean =>
  lock.version !== UNAUTHENTICATED_LOCK_VERSION;

/** The lock as this version writes it: its slots tagged with the vault key they hold. */
export const sealLock = (lock: VaultLock, vaultKey: string): VaultLock => ({
  version: LOCK_VERSION,
  name: lock.name,
  slots: lock.slots,
  mac: withVaultKey(vaultKey, (key) => bytesToHex(authenticationTag(key, SLOTS_CONTEXT, authenticatedBytes(lock)))),
});

/**
 * Checks the lock's slots against its tag. A lock written before slots were authenticated has no
 * tag and passes: see {@link lockAuthenticated} for telling the two apart.
 */
export const verifyLock = (lock: VaultLock, vaultKey: string): void => {
  if (!lockAuthenticated(lock)) return;
  const tag = lock.mac;
  const matches =
    typeof tag === 'string' &&
    TAG.test(tag) &&
    withVaultKey(vaultKey, (key) =>
      verifyAuthenticationTag(key, SLOTS_CONTEXT, authenticatedBytes(lock), hexToBytes(tag))
    );
  if (!matches) {
    throw new LockTamperedError(
      `the ways vault "${lock.name}" opens were changed without its key: its lock file was edited by hand. ` +
        'Restore a copy you trust before using it.'
    );
  }
};

/** A new lock, tagged with the vault key its slots hold. */
export const createLock = (name: string, slots: VaultSlot[], vaultKey: string): VaultLock => {
  if (slots.length === 0) throw new VaultLockError('a vault needs at least one way to unlock');
  return sealLock({ version: LOCK_VERSION, name, slots }, vaultKey);
};

export const parseLock = (text: string): VaultLock => {
  let lock: VaultLock;
  try {
    lock = JSON.parse(text) as VaultLock;
  } catch {
    throw new VaultLockError('vault lock is not valid JSON');
  }
  if (
    (lock?.version !== LOCK_VERSION && lock?.version !== UNAUTHENTICATED_LOCK_VERSION) ||
    typeof lock.name !== 'string' ||
    !Array.isArray(lock.slots)
  ) {
    throw new VaultLockError('not a dcrypt vault lock');
  }
  // The tag belongs to the newer version and to nothing else.
  if (lock.version === LOCK_VERSION ? typeof lock.mac !== 'string' || !TAG.test(lock.mac) : lock.mac !== undefined) {
    throw new VaultLockError('not a dcrypt vault lock');
  }
  return lock;
};

export const slotsOf = <T extends SlotType>(lock: VaultLock, type: T): Extract<VaultSlot, { type: T }>[] =>
  lock.slots.filter((slot): slot is Extract<VaultSlot, { type: T }> => slot.type === type);

/**
 * The vault key from the lock's passphrase slot, once the lock's tag has been checked with it.
 * Throws the envelope's own error on a wrong passphrase.
 */
export const unlockWithPassphrase = async (lock: VaultLock, passphrase: string): Promise<string> => {
  const [slot] = slotsOf(lock, 'passphrase');
  if (!slot) throw new VaultLockError(`vault "${lock.name}" does not unlock with a passphrase`);
  const vaultKey = await decryptFromString(slot.wrapped, passphrase);
  verifyLock(lock, vaultKey);
  return vaultKey;
};

/** Whether `identity` is one of the keys the vault is shared with. */
export const isRecipient = (lock: VaultLock, publicKey: Uint8Array): boolean => {
  const mine = fingerprint(publicKey);
  return slotsOf(lock, 'recipient').some((slot) => slot.stanza.recipient === mine);
};

/** The vault key from the slot sealed to `identity`, once the lock's tag has been checked with it. */
export const unlockWithIdentity = (lock: VaultLock, identity: Identity): string => {
  const key = unwrapFileKey(
    slotsOf(lock, 'recipient').map((slot) => slot.stanza),
    identity
  );
  let vaultKey: string;
  try {
    vaultKey = bytesToHex(key);
  } finally {
    key.fill(0);
  }
  verifyLock(lock, vaultKey);
  return vaultKey;
};

/** Finds a recipient slot by its `dcrypt1…` string, fingerprint or label. */
export const findRecipient = (lock: VaultLock, ref: string): RecipientSlot | undefined =>
  slotsOf(lock, 'recipient').find(
    (slot) => slot.recipient === ref || slot.stanza.recipient === ref || slot.label === ref
  );

/**
 * Adds a slot, replacing one that opens the same way for the same holder. The result carries no
 * tag: the old one no longer describes it. Pass it to {@link sealLock} with the vault key.
 */
export const withSlot = (lock: VaultLock, slot: VaultSlot): VaultLock => ({
  version: lock.version,
  name: lock.name,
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
 * The same lock under a new vault key, tagged with it. Recipient slots are sealed again from
 * their public keys; vault slots are kept, and the caller writes the new key to the item they
 * point at. Dropping a slot before calling this is how someone loses access: the key they hold
 * opens nothing new.
 *
 * Every recipient in `lock` is handed the new key, so the lock must be one whose slots are known
 * to be right: opened with {@link unlockWithIdentity} or {@link unlockWithPassphrase}, or checked
 * with {@link verifyLock}, and for a lock without a tag, with its recipients confirmed by the
 * caller ({@link assertRecipientsConfirmed}).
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
  return sealLock({ ...lock, slots }, vaultKey);
};

/**
 * The keys a lock without a tag would have to be taken on trust for: every key it is shared with
 * except those in `known`, which the caller holds from somewhere other than the lock (its own key).
 */
export const unconfirmedRecipients = (lock: VaultLock, known: string[] = []): RecipientSlot[] =>
  lockAuthenticated(lock) ? [] : slotsOf(lock, 'recipient').filter((slot) => !known.includes(slot.recipient));

const describeSlots = (slots: RecipientSlot[]): string =>
  slots.map(({ label, recipient }) => `  ${label ?? 'unnamed'}  ${recipient}`).join('\n');

/**
 * Refuses unless the keys the lock is shared with are exactly the `dcrypt1…` strings in
 * `confirmed`. Leaving `confirmed` out is allowed for a lock whose slots are authenticated, and
 * for one that is shared with nobody but the keys in `known`.
 */
export const assertRecipientsConfirmed = (
  lock: VaultLock,
  confirmed: string[] | undefined,
  known: string[] = []
): void => {
  const slots = slotsOf(lock, 'recipient');
  if (confirmed === undefined) {
    const onTrust = unconfirmedRecipients(lock, known);
    if (onTrust.length === 0) return;
    throw new VaultLockError(
      `vault "${lock.name}" was last saved by an older version, which did not protect the list of keys ` +
        'it is shared with against changes. Check that these are the keys that should open it, then ' +
        `repeat with the keys confirmed:\n${describeSlots(onTrust)}`
    );
  }
  const expected = new Set(confirmed);
  const listed = new Set(slots.map((slot) => slot.recipient));
  const unexpected = slots.filter((slot) => !expected.has(slot.recipient));
  const missing = [...expected].filter((recipient) => !listed.has(recipient));
  if (unexpected.length || missing.length) {
    throw new VaultLockError(
      `the keys vault "${lock.name}" is shared with are not the ones that were confirmed.` +
        (unexpected.length ? `\nIn its lock but not confirmed:\n${describeSlots(unexpected)}` : '') +
        (missing.length ? `\nConfirmed but not in its lock:\n${missing.map((r) => `  ${r}`).join('\n')}` : '')
    );
  }
};
