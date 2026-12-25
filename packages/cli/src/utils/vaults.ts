import { Identity } from '@decryption/keys';
import {
  DEFAULT_VAULT,
  defaultModulePath,
  SlotType,
  Vault,
  VaultSecrets,
  VaultStore,
  VaultStoreError,
} from '@decryption/vault';
import { Inquirerer } from 'inquirerer';
import { ParsedArgs } from 'minimist';
import { dirname } from 'path';

import { resolveKdf } from '../commands/encrypt';
import { CliError, EXIT } from './errors';
import { resolvePassphrase } from './passphrase';
import { hasIdentity, loadIdentity, readStoredIdentity, vaultFile } from './stash';

/** The ways `--unlock` can name a slot type. */
export const UNLOCK_NAMES: Record<string, SlotType> = {
  passphrase: 'passphrase',
  key: 'recipient',
  main: 'vault',
};

/** Every vault on this computer; the desktop app reads the same files. */
export const vaultStore = (): VaultStore =>
  new VaultStore({ dir: dirname(vaultFile()), modulePath: defaultModulePath() });

/** The vault a command works on: `--vault <name>`, then `DCRYPT_VAULT`, then the personal vault. */
export const vaultName = (argv: ParsedArgs): string => {
  const name = typeof argv.vault === 'string' && argv.vault.length ? argv.vault : process.env.DCRYPT_VAULT;
  return name ? VaultStore.assertName(name) : DEFAULT_VAULT;
};

export const unlockIdentity = async (argv: ParsedArgs, prompter: Inquirerer): Promise<Identity> =>
  loadIdentity(
    await resolvePassphrase(argv, prompter, { message: 'Identity passphrase', remembered: 'identity' })
  );

export const unlockSlot = (argv: ParsedArgs): SlotType | undefined => {
  if (typeof argv.unlock !== 'string') return undefined;
  const type = UNLOCK_NAMES[argv.unlock];
  if (!type) throw new CliError(`unknown --unlock "${argv.unlock}"; use passphrase, key or main`);
  return type;
};

/** Where this command's secrets come from: flags, the environment, the OS store, then a prompt. */
export const secretsFrom = (argv: ParsedArgs, prompter: Inquirerer): VaultSecrets => ({
  passphrase: (name) =>
    resolvePassphrase(argv, prompter, {
      message: name === DEFAULT_VAULT ? 'Master password' : `Passphrase for vault "${name}"`,
      remembered: 'vault',
      file: vaultFile(name),
    }),
  identity: () => unlockIdentity(argv, prompter),
  recipient: () => (hasIdentity() ? readStoredIdentity().recipient : null),
  prefer: unlockSlot(argv),
  kdf: argv.kdf === undefined ? undefined : resolveKdf(argv.kdf),
});

/** Said whenever a change is refused until the caller has checked who a vault is shared with. */
export const CONFIRM_RECIPIENTS_HINT =
  'Once you have checked them, repeat the command with --confirm-recipients.';

/**
 * The store's secrets for a change to who can open the vault `name`. With `--confirm-recipients`
 * the caller vouches for the keys the vault is shared with as they are listed right now.
 */
export const sharingSecretsFrom = (argv: ParsedArgs, prompter: Inquirerer, name: string): VaultSecrets => ({
  ...secretsFrom(argv, prompter),
  ...(argv['confirm-recipients']
    ? { confirmedRecipients: vaultStore().describe(name).sharedWith.map(({ recipient }) => recipient) }
    : {}),
});

const STORE_EXIT: Record<VaultStoreError['code'], number> = {
  usage: EXIT.usage,
  auth: EXIT.auth,
  not_found: EXIT.notFound,
  permission: EXIT.permission,
  corrupt: EXIT.corrupt,
  unconfirmed: EXIT.usage,
};

/** Runs a store operation, turning what it throws into the CLI's errors and exit codes. */
export const inStore = async <T>(run: (store: VaultStore) => T | Promise<T>): Promise<T> => {
  try {
    return await run(vaultStore());
  } catch (error) {
    if (error instanceof VaultStoreError) {
      const hint = error.code === 'unconfirmed' ? `\n${CONFIRM_RECIPIENTS_HINT}` : '';
      throw new CliError(error.message + hint, STORE_EXIT[error.code]);
    }
    if (error instanceof Error && /passphrase/i.test(error.constructor.name)) {
      throw new CliError('wrong master password', EXIT.auth);
    }
    throw error;
  }
};

export const openVaultNamed = (
  argv: ParsedArgs,
  prompter: Inquirerer,
  name: string,
  options: { drain?: boolean } = {}
): Promise<Vault> => inStore((store) => store.open(name, secretsFrom(argv, prompter), options));
