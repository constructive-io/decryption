import { KdfParams, KdfProfile } from '@decryption/core';
import { Identity, recipientFromString } from '@decryption/keys';
import {
  defaultModulePath,
  isRecipient,
  parseLock,
  slotsOf,
  SlotType,
  unlockWithIdentity,
  unlockWithPassphrase,
  Vault,
  VAULT_KEY_FIELD,
  VAULT_KEY_KDF,
  VaultLock,
} from '@decryption/vault';
import { existsSync, readFileSync } from 'fs';
import { Inquirerer } from 'inquirerer';
import { ParsedArgs } from 'minimist';

import { resolveKdf } from '../commands/encrypt';
import { CliError, EXIT } from './errors';
import { resolvePassphrase } from './passphrase';
import {
  DEFAULT_VAULT,
  hasIdentity,
  loadIdentity,
  readStoredIdentity,
  vaultFile,
  vaultLockFile,
  writeJson,
} from './stash';

/** The ways `--unlock` can name a slot type. */
export const UNLOCK_NAMES: Record<string, SlotType> = {
  passphrase: 'passphrase',
  key: 'recipient',
  main: 'vault',
};

const NAME = /^[a-z0-9][a-z0-9-]{0,62}$/;

export const assertVaultName = (name: string): string => {
  if (!NAME.test(name) || name === 'vault') {
    throw new CliError(`"${name}" is not a vault name: use lowercase letters, digits and dashes`);
  }
  return name;
};

/** The vault a command works on: `--vault <name>`, then `DCRYPT_VAULT`, then the personal vault. */
export const vaultName = (argv: ParsedArgs): string => {
  const name = typeof argv.vault === 'string' && argv.vault.length ? argv.vault : process.env.DCRYPT_VAULT;
  return name ? assertVaultName(name) : DEFAULT_VAULT;
};

export const readLock = (name: string): VaultLock | null =>
  existsSync(vaultLockFile(name)) ? parseLock(readFileSync(vaultLockFile(name), 'utf8')) : null;

export const writeLock = (lock: VaultLock): void => writeJson(vaultLockFile(lock.name), lock);

export const requireVault = (name: string): void => {
  if (!existsSync(vaultFile(name))) {
    throw new CliError(`no vault named "${name}"; run "dcrypt vault create ${name}"`, EXIT.notFound);
  }
};

export const unlockIdentity = async (argv: ParsedArgs, prompter: Inquirerer): Promise<Identity> =>
  loadIdentity(
    await resolvePassphrase(argv, prompter, { message: 'Identity passphrase', remembered: 'identity' })
  );

/** What opening a vault took, kept so its lock can be sealed again. */
export interface Unlocked {
  /** What the vault file is encrypted under: the master password, or the vault key. */
  secret: string;
  kdf: KdfProfile | KdfParams;
  lock: VaultLock | null;
  /** How it opened: the master password of a vault without a lock, or a slot of its lock. */
  via: 'master' | SlotType;
  /** The passphrase typed, when that is how it opened. */
  passphrase?: string;
}

const wrongPassword = (error: unknown): unknown =>
  error instanceof Error && /passphrase/i.test(error.constructor.name)
    ? new CliError('wrong master password', EXIT.auth)
    : error;

const pickSlot = (argv: ParsedArgs, lock: VaultLock): SlotType => {
  if (typeof argv.unlock === 'string') {
    const type = UNLOCK_NAMES[argv.unlock];
    if (!type) throw new CliError(`unknown --unlock "${argv.unlock}"; use passphrase, key or main`);
    if (!slotsOf(lock, type).length) {
      throw new CliError(`vault "${lock.name}" does not unlock that way`, EXIT.permission);
    }
    return type;
  }
  if (slotsOf(lock, 'vault').some((slot) => existsSync(vaultFile(slot.vault)))) return 'vault';
  if (hasIdentity() && isRecipient(lock, recipientFromString(readStoredIdentity().recipient))) {
    return 'recipient';
  }
  if (slotsOf(lock, 'passphrase').length) return 'passphrase';
  throw new CliError(
    `vault "${lock.name}" is not shared with your key and has no passphrase`,
    EXIT.permission
  );
};

/** Resolves whatever opens the vault `name`, asking for the least it can. */
export const unlock = async (argv: ParsedArgs, prompter: Inquirerer, name: string): Promise<Unlocked> => {
  const lock = readLock(name);
  if (!lock) {
    const passphrase = await resolvePassphrase(argv, prompter, {
      message: 'Master password',
      remembered: 'vault',
      file: vaultFile(name),
    });
    return { secret: passphrase, kdf: resolveKdf(argv.kdf), lock, via: 'master', passphrase };
  }

  const via = pickSlot(argv, lock);
  if (via === 'recipient') {
    const identity = await unlockIdentity(argv, prompter);
    try {
      return { secret: unlockWithIdentity(lock, identity), kdf: VAULT_KEY_KDF, lock, via };
    } finally {
      identity.privateKey.fill(0);
    }
  }
  if (via === 'passphrase') {
    const passphrase = await resolvePassphrase(argv, prompter, {
      message: `Passphrase for vault "${name}"`,
      remembered: 'vault',
      file: vaultFile(name),
    });
    try {
      return { secret: unlockWithPassphrase(lock, passphrase), kdf: VAULT_KEY_KDF, lock, via, passphrase };
    } catch (error) {
      throw wrongPassword(error);
    }
  }
  const slot = slotsOf(lock, 'vault').find((candidate) => existsSync(vaultFile(candidate.vault)));
  if (!slot) throw new CliError(`the vault that opens "${name}" is not on this computer`, EXIT.notFound);
  const holder = await openVaultNamed(argv, prompter, slot.vault);
  try {
    return { secret: await holder.revealField(slot.item, VAULT_KEY_FIELD), kdf: VAULT_KEY_KDF, lock, via };
  } finally {
    await holder.lock();
  }
};

export const openUnlocked = async (name: string, unlocked: Unlocked): Promise<Vault> => {
  try {
    return await Vault.open({
      file: vaultFile(name),
      passphrase: unlocked.secret,
      modulePath: defaultModulePath(),
      kdf: unlocked.kdf,
    });
  } catch (error) {
    throw wrongPassword(error);
  }
};

/** Opens the vault `name`. Only the personal vault is created by being opened. */
export const openVaultNamed = async (argv: ParsedArgs, prompter: Inquirerer, name: string): Promise<Vault> => {
  if (name !== DEFAULT_VAULT) requireVault(name);
  return openUnlocked(name, await unlock(argv, prompter, name));
};
