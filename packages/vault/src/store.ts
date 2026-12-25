import { KdfParams, KdfProfile, parseHeader } from '@decryption/core';
import { generateIdentity, Identity, recipientFromString, recipientToString } from '@decryption/keys';
import { recoverIdentity, splitRecoveryIdentity } from '@decryption/secrets';
import { armorShare } from '@decryption/shamir';
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';

import {
  assertRecipientsConfirmed,
  createLock,
  findRecipient,
  generateVaultKey,
  isRecipient,
  lockAuthenticated,
  LockTamperedError,
  parseLock,
  passphraseSlot,
  recipientSlot,
  rewrapLock,
  sealLock,
  slotsOf,
  SlotType,
  UNAUTHENTICATED_LOCK_VERSION,
  unconfirmedRecipients,
  unlockWithIdentity,
  unlockWithPassphrase,
  VAULT_KEY_FIELD,
  VAULT_KEY_KDF,
  VaultLock,
  VaultLockError,
  vaultRefSlot,
  VaultSlot,
  verifyLock,
  withSlot,
} from './locks';
import {
  assertValidEnvelope,
  parseVaultTarget,
  SealedItemEnvelope,
  SealedItemError,
} from './sealed';
import { DrainReport, VaultPublicTarget } from './types';
import { SnapshotKeyDeriver, Vault } from './vault';

/** The vault that exists without being created, and that other vaults can follow. */
export const DEFAULT_VAULT = 'personal';
/** The label of the recipient whose key is split among custodians. */
export const BREAK_GLASS = 'break-glass';

const NAME = /^[a-z0-9][a-z0-9-]{0,62}$/;

export type VaultStoreErrorCode =
  | 'usage'
  | 'auth'
  | 'not_found'
  | 'permission'
  | 'corrupt'
  /** The keys a vault is shared with have to be confirmed by the caller before this can be done. */
  | 'unconfirmed';

export class VaultStoreError extends Error {
  readonly code: VaultStoreErrorCode;

  constructor(message: string, code: VaultStoreErrorCode = 'usage') {
    super(message);
    this.name = 'VaultStoreError';
    this.code = code;
  }
}

/** Where the secrets that open a vault come from; each is asked for only when needed. */
export interface VaultSecrets {
  /** The master password of a vault without a lock, or the passphrase of a passphrase slot. */
  passphrase?: (name: string) => Promise<string>;
  /** The user's unlocked personal key, for vaults shared by key. */
  identity?: () => Promise<Identity>;
  /** The public half of that key, when there is one, without unlocking it. */
  recipient?: () => string | null;
  /** Pick one way in when a vault has several; default is whichever asks for the least. */
  prefer?: SlotType;
  /** Cost of a passphrase slot or a master password written with these secrets. */
  kdf?: KdfProfile | KdfParams;
  /**
   * The `dcrypt1…` keys the caller expects the vault to be shared with now, from a copy it trusts
   * or after a person has checked them. A vault whose lock was written before its slots were
   * authenticated is not given a new key without this; when given for any vault, a change to who
   * can open it is refused unless its lock lists exactly these.
   */
  confirmedRecipients?: string[];
}

/** What opening a vault took, kept so its lock can be sealed again. */
export interface Unlocked {
  /** What the vault file is encrypted under: the master password, or the vault key. */
  secret: string;
  kdf?: KdfProfile | KdfParams;
  lock: VaultLock | null;
  /** How it opened: the master password of a vault without a lock, or a slot of its lock. */
  via: 'master' | SlotType;
  /** The passphrase given, when that is how it opened. */
  passphrase?: string;
}

/** How a new vault unlocks. */
export type NewVaultLock =
  | { type: 'passphrase'; passphrase: string }
  | { type: 'recipient'; recipient: string; label?: string }
  | { type: 'vault'; vault?: string };

export interface VaultSummary {
  name: string;
  file: string;
  /** `master` for a vault that opens with its master password directly. */
  unlock: ('master' | SlotType)[];
  sharedWith: { recipient: string; label: string | null }[];
  /** The vaults whose being open opens this one. */
  follows: string[];
}

/** A vault as one file that can be sent: its lock and its encrypted snapshot. */
interface VaultBundle {
  dcrypt_vault: 1;
  name: string;
  lock: VaultLock;
  /** The encrypted vault file, base64. */
  data: string;
}

/** A vault another vault's key lives in, borrowed for one read or write. */
export interface Holder {
  vault: Vault;
  /** Called when done; `changed` says whether something was written. */
  release: (changed: boolean) => Promise<void>;
}

export interface VaultStoreOptions {
  /** The directory holding `vault.dcrypt` and `vaults/`. */
  dir: string;
  /** The dcrypt-vault pgpm module, deployed into a vault being created. */
  modulePath: string;
  deriveKey?: SnapshotKeyDeriver;
  /**
   * Lends an already open vault instead of opening its file a second time. An app that keeps
   * vaults open must supply this, or two copies of one database would overwrite each other.
   */
  borrow?: (name: string) => Holder | null;
}

/**
 * Every vault on this computer and how each unlocks. The personal vault is `vault.dcrypt`; every
 * other one is `vaults/<name>.dcrypt` with `vaults/<name>.lock.json` beside it. The CLI and the
 * desktop app both go through this, so a vault made by one opens in the other.
 */
export class VaultStore {
  constructor(private readonly options: VaultStoreOptions) {}

  private get vaultsDir(): string {
    return join(this.options.dir, 'vaults');
  }

  static assertName(name: string): string {
    if (!NAME.test(name) || name === 'vault') {
      throw new VaultStoreError(`"${name}" is not a vault name: use lowercase letters, digits and dashes`);
    }
    return name;
  }

  file(name: string = DEFAULT_VAULT): string {
    return name === DEFAULT_VAULT
      ? join(this.options.dir, 'vault.dcrypt')
      : join(this.vaultsDir, `${VaultStore.assertName(name)}.dcrypt`);
  }

  lockFile(name: string): string {
    return join(this.vaultsDir, `${VaultStore.assertName(name)}.lock.json`);
  }

  /** Unencrypted write-only public metadata (`vault_id` + `vault_pub`) for dropping sealed items. */
  pubFile(name: string = DEFAULT_VAULT): string {
    return name === DEFAULT_VAULT
      ? join(this.options.dir, 'vault.pub.json')
      : join(this.vaultsDir, `${VaultStore.assertName(name)}.pub.json`);
  }

  /** Directory where sealed item envelopes wait until the vault is unlocked or live-watched. */
  dropboxDir(name: string = DEFAULT_VAULT): string {
    const safe = name === DEFAULT_VAULT ? DEFAULT_VAULT : VaultStore.assertName(name);
    return join(this.options.dir, 'sealed', safe);
  }

  readPublicTarget(name: string = DEFAULT_VAULT): VaultPublicTarget | null {
    const file = this.pubFile(name);
    if (!existsSync(file)) return null;
    try {
      return parseVaultTarget(readFileSync(file, 'utf8'));
    } catch {
      throw new VaultStoreError(`vault "${name}" public key file is corrupt`, 'corrupt');
    }
  }

  writePublicTarget(name: string, target: VaultPublicTarget): void {
    const file = this.pubFile(name);
    mkdirSync(dirname(file), { recursive: true });
    const data: VaultPublicTarget = {
      version: 1,
      vault_id: target.vault_id,
      vault_pub: target.vault_pub,
      name,
    };
    const tmp = `${file}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
    renameSync(tmp, file);
  }

  /**
   * Drops a sealed item envelope into the vault's on-disk queue without needing the master password
   * or an open Desktop process.
   */
  dropSealed(name: string, envelopeInput: SealedItemEnvelope): string {
    const envelope = assertValidEnvelope(envelopeInput);
    const known = this.readPublicTarget(name);
    if (known && envelope.vault_id !== known.vault_id) {
      throw new VaultStoreError(
        `sealed item targets vault "${envelope.vault_id}", not "${name}" (${known.vault_id})`,
        'usage'
      );
    }
    const dir = this.dropboxDir(name);
    mkdirSync(dir, { recursive: true });
    const safeNonce = envelope.nonce.replace(/[^0-9a-f]/gi, '');
    const target = join(dir, `${Date.now()}-${safeNonce}.sealed.json`);
    const tmp = `${target}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(envelope, null, 2) + '\n', { mode: 0o600 });
    renameSync(tmp, target);
    return target;
  }

  /** Pending `.sealed.json` files currently waiting in the vault's dropbox directory. */
  listDropped(name: string = DEFAULT_VAULT): string[] {
    const dir = this.dropboxDir(name);
    if (!existsSync(dir)) return [];
    return readdirSync(dir)
      .filter((entry) => entry.endsWith('.sealed.json'))
      .sort()
      .map((entry) => join(dir, entry));
  }

  /**
   * Unseals and absorbs every pending envelope in `dropboxDir(name)` into an already-open vault.
   * Invalid, tampered, replayed, or unauthorized envelopes are moved to `rejected/` and reported.
   */
  async drainDropbox(name: string, vault: Vault): Promise<DrainReport> {
    this.writePublicTarget(name, await vault.getPublicTarget(name));
    const report: DrainReport = { absorbed: [], pending: [], rejected: [] };
    const files = this.listDropped(name);
    if (!files.length) return report;

    const consumed: string[] = [];
    for (const file of files) {
      let envelope: SealedItemEnvelope;
      try {
        envelope = assertValidEnvelope(JSON.parse(readFileSync(file, 'utf8')));
      } catch (error) {
        const code = error instanceof SealedItemError ? error.code : 'invalid_envelope';
        const message = error instanceof Error ? error.message : String(error);
        this.quarantineDropped(name, file);
        report.rejected.push({ file, code, error: message });
        continue;
      }

      try {
        const result = await vault.absorbSealedItem(envelope);
        if (result.status === 'absorbed') report.absorbed.push(result);
        else report.pending.push(result);
        consumed.push(file);
      } catch (error) {
        const code = error instanceof SealedItemError ? error.code : 'error';
        const message = error instanceof Error ? error.message : String(error);
        this.quarantineDropped(name, file);
        report.rejected.push({ file, code, error: message });
      }
    }

    if (consumed.length > 0) {
      await vault.save();
      for (const file of consumed) {
        rmSync(file, { force: true });
      }
    }
    return report;
  }

  private quarantineDropped(name: string, file: string): void {
    if (!existsSync(file)) return;
    const rejectedDir = join(this.dropboxDir(name), 'rejected');
    mkdirSync(rejectedDir, { recursive: true });
    const base = file.split(/[/\\]/).pop() ?? `${Date.now()}.sealed.json`;
    renameSync(file, join(rejectedDir, base));
  }

  exists(name: string): boolean {
    return existsSync(this.file(name));
  }

  /** Every vault on this computer, the personal one first. */
  names(): string[] {
    const named = existsSync(this.vaultsDir)
      ? readdirSync(this.vaultsDir)
        .filter((file) => file.endsWith('.dcrypt'))
        .map((file) => file.slice(0, -'.dcrypt'.length))
        .sort()
      : [];
    return this.exists(DEFAULT_VAULT) ? [DEFAULT_VAULT, ...named] : named;
  }

  readLock(name: string): VaultLock | null {
    return existsSync(this.lockFile(name)) ? parseLock(readFileSync(this.lockFile(name), 'utf8')) : null;
  }

  private writeLock(lock: VaultLock): void {
    if (lockAuthenticated(lock) && lock.mac === undefined) {
      throw new VaultStoreError(`refusing to save the lock of vault "${lock.name}" without its tag`, 'corrupt');
    }
    mkdirSync(this.vaultsDir, { recursive: true });
    writeFileSync(this.lockFile(lock.name), JSON.stringify(lock, null, 2) + '\n', { mode: 0o600 });
  }

  require(name: string): void {
    if (!this.exists(name)) throw new VaultStoreError(`no vault named "${name}"`, 'not_found');
  }

  describe(name: string): VaultSummary {
    const lock = this.readLock(name);
    return {
      name,
      file: this.file(name),
      unlock: lock ? [...new Set(lock.slots.map((slot) => slot.type))] : ['master'],
      sharedWith: lock
        ? slotsOf(lock, 'recipient').map(({ recipient, label }) => ({ recipient, label: label ?? null }))
        : [],
      follows: lock ? slotsOf(lock, 'vault').map((slot) => slot.vault) : [],
    };
  }

  list(): VaultSummary[] {
    return this.names().map((name) => this.describe(name));
  }

  /** The vaults whose key is the item `itemId` of the vault `holder`. */
  openedBy(holder: string, itemId: string): string[] {
    return this.names().filter((name) =>
      slotsOf(this.readLock(name) ?? { version: 1, name, slots: [] }, 'vault').some(
        (slot) => slot.vault === holder && slot.item === itemId
      )
    );
  }

  /** The way in that asks for the least: another open vault, then the user's key, then a passphrase. */
  private pick(lock: VaultLock, secrets: VaultSecrets): SlotType {
    if (secrets.prefer) {
      if (!slotsOf(lock, secrets.prefer).length) {
        throw new VaultStoreError(`vault "${lock.name}" does not unlock that way`, 'permission');
      }
      return secrets.prefer;
    }
    if (slotsOf(lock, 'vault').some((slot) => this.exists(slot.vault))) return 'vault';
    const recipient = secrets.recipient?.();
    if (recipient && isRecipient(lock, recipientFromString(recipient))) return 'recipient';
    if (slotsOf(lock, 'passphrase').length) return 'passphrase';
    throw new VaultStoreError(
      `vault "${lock.name}" is not shared with your key and has no passphrase`,
      'permission'
    );
  }

  private async passphrase(name: string, secrets: VaultSecrets): Promise<string> {
    if (!secrets.passphrase) throw new VaultStoreError(`vault "${name}" needs its passphrase`, 'auth');
    return secrets.passphrase(name);
  }

  private async withHolder<T>(
    name: string,
    secrets: VaultSecrets,
    use: (vault: Vault) => Promise<T>,
    changes = false
  ): Promise<T> {
    const borrowed = this.options.borrow?.(name);
    if (borrowed) {
      const result = await use(borrowed.vault);
      await borrowed.release(changes);
      return result;
    }
    const vault = await this.open(name, { ...secrets, prefer: undefined });
    try {
      return await use(vault);
    } finally {
      if (changes) await vault.lock();
      else await vault.discard();
    }
  }

  /**
   * Resolves whatever opens the vault `name`. A lock that carries a tag is checked against it with
   * the vault key, whichever way that key was reached.
   */
  async unlock(name: string, secrets: VaultSecrets): Promise<Unlocked> {
    try {
      return await this.unlockUnchecked(name, secrets);
    } catch (error) {
      if (error instanceof LockTamperedError) throw new VaultStoreError(error.message, 'corrupt');
      throw error;
    }
  }

  private async unlockUnchecked(name: string, secrets: VaultSecrets): Promise<Unlocked> {
    const lock = this.readLock(name);
    if (!lock) {
      const passphrase = await this.passphrase(name, secrets);
      return { secret: passphrase, kdf: secrets.kdf, lock, via: 'master', passphrase };
    }
    const via = this.pick(lock, secrets);
    if (via === 'recipient') {
      if (!secrets.identity) throw new VaultStoreError(`vault "${name}" needs your key`, 'auth');
      const identity = await secrets.identity();
      try {
        return { secret: unlockWithIdentity(lock, identity), lock, via };
      } finally {
        identity.privateKey.fill(0);
      }
    }
    if (via === 'passphrase') {
      const passphrase = await this.passphrase(name, secrets);
      return { secret: await unlockWithPassphrase(lock, passphrase), lock, via, passphrase };
    }
    const slot = slotsOf(lock, 'vault').find((candidate) => this.exists(candidate.vault));
    if (!slot) {
      throw new VaultStoreError(`the vault that opens "${name}" is not on this computer`, 'not_found');
    }
    const secret = await this.withHolder(slot.vault, secrets, (holder) =>
      holder.revealField(slot.item, VAULT_KEY_FIELD)
    );
    verifyLock(lock, secret);
    return { secret, lock, via };
  }

  /**
   * A changed lock as it is saved. It is tagged when the lock it came from was, when the caller
   * confirmed the keys that lock is shared with, or when it is shared with nobody, so there is
   * nothing to vouch for. Otherwise it is saved as it was, without a tag: tagging it would vouch
   * for a list of keys nobody checked.
   */
  private resealed(next: VaultLock, previous: VaultLock, key: string, secrets: VaultSecrets = {}): VaultLock {
    if (
      secrets.confirmedRecipients === undefined &&
      unconfirmedRecipients(previous, VaultStore.ownKeys(secrets)).length
    ) {
      return { version: UNAUTHENTICATED_LOCK_VERSION, name: next.name, slots: next.slots };
    }
    this.confirm(previous, previous, secrets);
    return sealLock(next, key);
  }

  /** The caller's own key: the one key in a lock that is not taken from the lock on trust. */
  private static ownKeys(secrets: VaultSecrets): string[] {
    const own = secrets.recipient?.();
    return own ? [own] : [];
  }

  /**
   * Refuses unless the keys in `receiving` can be given the vault key: `lock` carries a tag, or
   * the caller confirmed the keys `lock` is shared with, or `receiving` holds nobody's key but
   * the caller's own.
   */
  private confirm(lock: VaultLock, receiving: VaultLock, secrets: VaultSecrets): void {
    try {
      if (secrets.confirmedRecipients !== undefined) assertRecipientsConfirmed(lock, secrets.confirmedRecipients);
      else assertRecipientsConfirmed(receiving, undefined, VaultStore.ownKeys(secrets));
    } catch (error) {
      if (error instanceof VaultLockError) throw new VaultStoreError(error.message, 'unconfirmed');
      throw error;
    }
  }

  /**
   * Opens the vault file with what {@link unlock} resolved. When the lock it was resolved from is
   * given, the lock is held to the format the vault remembers: see {@link holdToLockFormat}.
   */
  async openUnlocked(
    name: string,
    unlocked: Pick<Unlocked, 'secret' | 'kdf'> & { lock?: VaultLock | null },
    options: { drain?: boolean } = {}
  ): Promise<Vault> {
    const vault = await Vault.open({
      file: this.file(name),
      passphrase: unlocked.secret,
      modulePath: this.options.modulePath,
      kdf: unlocked.kdf,
      deriveKey: this.options.deriveKey,
    });
    if (unlocked.lock) await this.holdToLockFormat(name, vault, unlocked.lock);
    if (options.drain !== false) {
      await this.drainDropbox(name, vault);
    }
    return vault;
  }

  /**
   * A lock whose slots are authenticated says so with its version, and a lock file can be edited
   * to claim the older version, whose slots are taken on trust. The vault itself remembers the
   * newest lock format it was opened under, inside what the vault key encrypts, so nobody without
   * that key can make it forget. A lock marked older than that is refused before anything is read
   * from the vault or written to it. A lock of a newer format is recorded.
   */
  private async holdToLockFormat(name: string, vault: Vault, lock: VaultLock): Promise<void> {
    try {
      if (lock.version < (await vault.lockFormat())) {
        throw new VaultStoreError(
          `the lock of vault "${name}" is marked as an older version than the vault was last opened under: ` +
            'its lock file was changed by hand. Restore a copy you trust before using it.',
          'corrupt'
        );
      }
      if (lockAuthenticated(lock)) await vault.recordLockFormat(lock.version);
    } catch (error) {
      await vault.discard();
      throw error;
    }
  }

  /** Opens the vault `name`. Only the personal vault is created by being opened. */
  async open(name: string, secrets: VaultSecrets, options: { drain?: boolean } = {}): Promise<Vault> {
    if (name !== DEFAULT_VAULT) this.require(name);
    return this.openUnlocked(name, await this.unlock(name, secrets), options);
  }

  async create(name: string, how: NewVaultLock, secrets: VaultSecrets = {}): Promise<VaultSummary> {
    VaultStore.assertName(name);
    if (name === DEFAULT_VAULT) {
      throw new VaultStoreError('the personal vault is created the first time you use it');
    }
    if (this.exists(name)) throw new VaultStoreError(`vault "${name}" already exists`);

    const key = generateVaultKey();
    let slot: VaultSlot;
    if (how.type === 'passphrase') {
      slot = await passphraseSlot(key, how.passphrase, secrets.kdf);
    } else if (how.type === 'recipient') {
      slot = recipientSlot(key, how.recipient, how.label);
    } else {
      const holder = how.vault ?? DEFAULT_VAULT;
      const item = await this.withHolder(
        holder,
        secrets,
        async (vault) => {
          const created = await vault.createItem('note', `Vault key: ${name}`);
          await vault.setField(created.id, VAULT_KEY_FIELD, 'token', key);
          return created.id;
        },
        true
      );
      slot = vaultRefSlot(holder, item);
    }
    const lock = createLock(name, [slot], key);
    mkdirSync(this.vaultsDir, { recursive: true });
    const vault = await this.openUnlocked(name, { secret: key, kdf: VAULT_KEY_KDF, lock });
    await vault.lock();
    this.writeLock(lock);
    return this.describe(name);
  }

  /** A vault that opens with a master password gets a lock, so more ways to open it can be added. */
  private async ensureLock(name: string, unlocked: Unlocked): Promise<Unlocked & { lock: VaultLock }> {
    if (unlocked.lock) return { ...unlocked, lock: unlocked.lock };
    if (name === DEFAULT_VAULT) {
      throw new VaultStoreError('the personal vault is yours alone; make another vault to share');
    }
    if (this.options.borrow?.(name)) {
      throw new VaultStoreError(`lock vault "${name}" first: it is about to be encrypted under a new key`);
    }
    const key = generateVaultKey();
    const lock = createLock(name, [await passphraseSlot(key, unlocked.secret, unlocked.kdf)], key);
    const vault = await this.openUnlocked(name, unlocked);
    try {
      await vault.changePassphrase(key, VAULT_KEY_KDF);
      await vault.recordLockFormat(lock.version);
    } finally {
      await vault.lock();
    }
    this.writeLock(lock);
    return { secret: key, kdf: VAULT_KEY_KDF, lock, via: 'passphrase', passphrase: unlocked.secret };
  }

  /** Lets one more key open the vault. The vault key does not change. */
  async share(name: string, recipient: string, label: string | undefined, secrets: VaultSecrets): Promise<VaultSummary> {
    this.require(name);
    const unlocked = await this.ensureLock(name, await this.unlock(name, secrets));
    this.writeLock(
      this.resealed(
        withSlot(unlocked.lock, recipientSlot(unlocked.secret, recipient, label)),
        unlocked.lock,
        unlocked.secret,
        secrets
      )
    );
    return this.describe(name);
  }

  /**
   * Takes a key away: the vault is encrypted again under a new key the others are given. The
   * others are read from the lock, so the lock has to be one nobody could have added a key to:
   * its tag was checked when it was opened, or the caller confirmed the keys it lists.
   */
  async unshare(name: string, ref: string, secrets: VaultSecrets): Promise<VaultSummary> {
    this.require(name);
    if (this.options.borrow?.(name)) {
      throw new VaultStoreError(`lock vault "${name}" first: it is about to be encrypted under a new key`);
    }
    const unlocked = await this.unlock(name, secrets);
    const slot = unlocked.lock && findRecipient(unlocked.lock, ref);
    if (!unlocked.lock || !slot) {
      throw new VaultStoreError(`vault "${name}" is not shared with "${ref}"`, 'not_found');
    }
    const slots = unlocked.lock.slots.filter((existing) => existing !== slot);
    if (!slots.length) throw new VaultStoreError('that is the only way this vault opens; add another first');

    // Opened first: the lock is held to the format the vault remembers before anything in it is
    // believed, the question of who to confirm included.
    const vault = await this.openUnlocked(name, unlocked);
    let next: string;
    let rotated: VaultLock;
    try {
      this.confirm(unlocked.lock, { ...unlocked.lock, slots }, secrets);

      // a passphrase slot is sealed again under the new key, which takes the passphrase itself
      let passphrase = unlocked.passphrase;
      if (passphrase === undefined && slots.some((existing) => existing.type === 'passphrase')) {
        passphrase = await this.passphrase(name, secrets);
        await unlockWithPassphrase(unlocked.lock, passphrase);
      }
      next = generateVaultKey();
      rotated = await rewrapLock({ ...unlocked.lock, slots }, next, { passphrase, kdf: secrets.kdf });
      await vault.changePassphrase(next, VAULT_KEY_KDF);
      await vault.recordLockFormat(rotated.version);
    } finally {
      await vault.lock();
    }
    this.writeLock(rotated);
    for (const ref of slotsOf(rotated, 'vault')) {
      await this.withHolder(
        ref.vault,
        secrets,
        (holder) => holder.setField(ref.item, VAULT_KEY_FIELD, 'token', next),
        true
      );
    }
    return this.describe(name);
  }

  /**
   * The vault as bytes to send or keep, still encrypted. A vault with a lock becomes one JSON
   * file carrying the lock; a slot that points into another vault only means something on this
   * computer and is left out.
   */
  export(name: string): Uint8Array {
    this.require(name);
    const lock = this.readLock(name);
    const data = readFileSync(this.file(name));
    if (!lock) return new Uint8Array(data);
    const slots = lock.slots.filter((slot) => slot.type !== 'vault');
    if (!slots.length) {
      throw new VaultStoreError(
        `vault "${name}" only opens through another vault here; share it with a key or give it a passphrase first`
      );
    }
    const bundle: VaultBundle = {
      dcrypt_vault: 1,
      name,
      lock: { ...lock, slots },
      data: data.toString('base64'),
    };
    return new Uint8Array(Buffer.from(JSON.stringify(bundle) + '\n'));
  }

  /** Loads what {@link export} wrote as a vault, never over an existing one unless `replace`. */
  import(raw: Uint8Array, options: { as?: string; replace?: boolean } = {}): VaultSummary {
    let bundle: VaultBundle | null = null;
    if (raw[0] === 0x7b) {
      try {
        bundle = JSON.parse(Buffer.from(raw).toString('utf8')) as VaultBundle;
      } catch {
        throw new VaultStoreError('that file is not a vault backup', 'corrupt');
      }
      if (bundle.dcrypt_vault !== 1 || typeof bundle.data !== 'string') {
        throw new VaultStoreError('that file is not a vault backup', 'corrupt');
      }
    }
    const data = bundle ? new Uint8Array(Buffer.from(bundle.data, 'base64')) : raw;
    parseHeader(data);

    const wanted = options.as ?? bundle?.name;
    if (!wanted) throw new VaultStoreError('name the vault this backup becomes');
    const name = wanted === DEFAULT_VAULT ? wanted : VaultStore.assertName(wanted);
    if (bundle && name === DEFAULT_VAULT) {
      throw new VaultStoreError('that backup cannot become the personal vault; pick another name');
    }
    if (this.options.borrow?.(name)) throw new VaultStoreError(`lock vault "${name}" first`);
    const lock = bundle ? VaultStore.importedLock(parseLock(JSON.stringify(bundle.lock)), name) : null;
    const file = this.file(name);
    if (existsSync(file)) {
      if (!options.replace) throw new VaultStoreError(`vault "${name}" already exists`);
      // the vault being replaced stays openable: its file and its lock are kept side by side
      renameSync(file, `${file}.replaced`);
      rmSync(`${this.lockFile(name)}.replaced`, { force: true });
      if (existsSync(this.lockFile(name))) renameSync(this.lockFile(name), `${this.lockFile(name)}.replaced`);
    }
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, data, { mode: 0o600 });
    if (lock) this.writeLock(lock);
    else if (name !== DEFAULT_VAULT) rmSync(this.lockFile(name), { force: true });
    // Invalidate any cached write-only public target so drops never seal to the replaced vault's key
    rmSync(this.pubFile(name), { force: true });
    return this.describe(name);
  }

  /**
   * The lock a backup carries, as it is kept here. A slot that points into another vault is never
   * taken from a file: {@link export} leaves such slots out, a lock's tag does not cover them, and
   * one that arrived from elsewhere would name a vault and an item on this computer.
   */
  private static importedLock(lock: VaultLock, name: string): VaultLock {
    const slots = lock.slots.filter((slot) => slot.type !== 'vault');
    if (!slots.length) throw new VaultStoreError('that backup has no way to be opened', 'corrupt');
    return { ...lock, name, slots };
  }

  /** Removes a vault from this computer. Its key item in another vault, if any, is left alone. */
  remove(name: string): void {
    if (name === DEFAULT_VAULT) throw new VaultStoreError('the personal vault cannot be removed');
    this.require(name);
    if (this.options.borrow?.(name)) throw new VaultStoreError(`lock vault "${name}" first`);
    rmSync(this.file(name), { force: true });
    rmSync(this.lockFile(name), { force: true });
    rmSync(this.pubFile(name), { force: true });
    rmSync(this.dropboxDir(name), { recursive: true, force: true });
  }

  hasRecovery(name: string): boolean {
    const lock = this.readLock(name);
    return Boolean(lock && findRecipient(lock, BREAK_GLASS));
  }

  /**
   * Adds a new key as a recipient and returns it split into shares for custodians. The key is
   * kept nowhere else: any `threshold` of the shares open the vault, fewer tell nothing.
   */
  async setupRecovery(
    name: string,
    split: { shares: number; threshold: number },
    secrets: VaultSecrets
  ): Promise<string[]> {
    this.require(name);
    const unlocked = await this.ensureLock(name, await this.unlock(name, secrets));
    if (findRecipient(unlocked.lock, BREAK_GLASS)) {
      throw new VaultStoreError(`vault "${name}" already has recovery shares; retire them first`);
    }
    const recovery = generateIdentity();
    try {
      const shares = splitRecoveryIdentity(recovery, split).map(armorShare);
      this.writeLock(
        this.resealed(
          withSlot(
            unlocked.lock,
            recipientSlot(unlocked.secret, recipientToString(recovery.publicKey), BREAK_GLASS)
          ),
          unlocked.lock,
          unlocked.secret,
          secrets
        )
      );
      return shares;
    } finally {
      recovery.privateKey.fill(0);
    }
  }

  /** Lets `recipient` open the vault, given enough recovery shares. */
  recover(name: string, shares: string[], recipient: string, label = 'recovered'): VaultSummary {
    this.require(name);
    const lock = this.readLock(name);
    if (!lock || !findRecipient(lock, BREAK_GLASS)) {
      throw new VaultStoreError(`vault "${name}" has no recovery shares`, 'not_found');
    }
    if (shares.length < 2) throw new VaultStoreError('at least two shares are required');
    const recovery = recoverIdentity(shares);
    try {
      const key = unlockWithIdentity(lock, recovery);
      this.writeLock(this.resealed(withSlot(lock, recipientSlot(key, recipient, label)), lock, key));
    } catch (error) {
      if (error instanceof LockTamperedError) throw new VaultStoreError(error.message, 'corrupt');
      throw error;
    } finally {
      recovery.privateKey.fill(0);
    }
    return this.describe(name);
  }
}
