import { decrypt } from '@decryption/core';
import { unlockWithPassphrase } from '@decryption/vault';
import { existsSync, readFileSync } from 'fs';
import { Inquirerer } from 'inquirerer';
import { ParsedArgs } from 'minimist';

import { runSubcommand, takeFirst } from '../utils/dispatch';
import { CliError, EXIT } from '../utils/errors';
import { emit } from '../utils/io';
import { accountFor, labelFor, OsStore, osStores, REMEMBER_SLOTS, RememberSlot } from '../utils/os-store';
import { rememberedFile, rememberedPassphrase, resolvePassphrase } from '../utils/passphrase';
import { loadIdentity, vaultFile } from '../utils/stash';
import { vaultName, vaultStore } from '../utils/vaults';

export const passphraseUsage = `
Passphrase Command:

  dcrypt passphrase <subcommand> [identity|vault]

  Let this computer remember a passphrase, so dcrypt stops asking for it. It is
  kept in the operating system's credential store (Keychain on macOS, the system
  keyring on Linux), never in a file of dcrypt's own. The encrypted files do not
  change, and still open with the passphrase anywhere else.

  identity   the passphrase that protects your X25519 identity
  vault      the master password of the personal vault, or the passphrase of
             the vault --vault names

Subcommands:
  remember <which>        Check the passphrase, then store it
  forget <which>          Remove it from the credential store
  status                  Show what is remembered (never the value)

Options:
  --ask                   On any command: prompt even when a passphrase is remembered
  --json                  Machine-readable output
  --passphrase-file <p>   Read the passphrase from a file
  --passphrase-stdin      Read the passphrase from stdin
  --help, -h              Show this help message

  Anything running as you can ask the credential store for a remembered
  passphrase, as it can read DCRYPT_PASSPHRASE from your shell. Do not remember
  one on a shared account.

Examples:
  dcrypt passphrase remember identity
  dcrypt decrypt-workspace                # no prompt
  dcrypt passphrase forget identity
`;

const slotFrom = (argv: ParsedArgs): { slot: RememberSlot; newArgv: ParsedArgs } => {
  const { first, newArgv } = takeFirst(argv);
  if (!REMEMBER_SLOTS.includes(first as RememberSlot)) {
    throw new CliError(`say which passphrase: ${REMEMBER_SLOTS.join(' or ')}`);
  }
  return { slot: first as RememberSlot, newArgv };
};

const requireStore = (): OsStore => {
  const store = osStores.current();
  if (!store) {
    throw new CliError(`remembering a passphrase is not supported on ${process.platform} yet`);
  }
  return store;
};

/** Throws unless `passphrase` opens what `slot` protects, so a typo is never remembered. */
const check = async (slot: RememberSlot, file: string, argv: ParsedArgs, passphrase: string): Promise<void> => {
  if (!existsSync(file)) {
    throw new CliError(
      slot === 'identity' ? 'no identity yet; run "dcrypt keys generate"' : 'no vault yet',
      EXIT.notFound
    );
  }
  if (slot === 'identity') {
    const identity = await loadIdentity(passphrase);
    identity.privateKey.fill(0);
    return;
  }
  // the vault file is one envelope: opening it proves the password without starting the database
  const lock = vaultStore().readLock(vaultName(argv));
  if (lock) await unlockWithPassphrase(lock, passphrase);
  else (await decrypt(new Uint8Array(readFileSync(file)), passphrase)).fill(0);
};

/** The file a remembered passphrase opens: the identity, or the vault `--vault` names. */
const fileFor = (slot: RememberSlot, argv: ParsedArgs): string =>
  slot === 'identity' ? rememberedFile(slot) : vaultFile(vaultName(argv));

const remember = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const { slot, newArgv } = slotFrom(argv);
  const store = requireStore();
  const passphrase = await resolvePassphrase(newArgv, prompter, {
    message: slot === 'identity' ? 'Identity passphrase' : 'Master password',
  });
  const file = fileFor(slot, newArgv);
  await check(slot, file, newArgv, passphrase);
  try {
    store.set(accountFor(slot, file), labelFor(slot), passphrase);
  } catch (error) {
    throw new CliError(error instanceof Error ? error.message : String(error));
  }
  emit(newArgv, { slot, store: store.name, remembered: true }, () => `${slot} passphrase remembered in ${store.name}`);
};

const forget = (argv: ParsedArgs): void => {
  const { slot, newArgv } = slotFrom(argv);
  const store = requireStore();
  try {
    store.delete(accountFor(slot, fileFor(slot, newArgv)));
  } catch (error) {
    throw new CliError(error instanceof Error ? error.message : String(error));
  }
  emit(newArgv, { slot, store: store.name, remembered: false }, () => `${slot} passphrase forgotten`);
};

const status = (argv: ParsedArgs): void => {
  const store = osStores.current();
  const slots = REMEMBER_SLOTS.map((slot) => ({
    slot,
    remembered: rememberedPassphrase(slot, fileFor(slot, argv)) !== null,
  }));
  emit(argv, { store: store?.name ?? null, slots }, () =>
    store
      ? [
        `store: ${store.name}`,
        ...slots.map(({ slot, remembered }) => `${slot.padEnd(9)} ${remembered ? 'remembered' : 'not remembered'}`),
      ].join('\n')
      : `remembering a passphrase is not supported on ${process.platform} yet`
  );
};

export const passphraseCommand = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  await runSubcommand(argv, prompter, {
    name: 'passphrase',
    usage: passphraseUsage,
    handlers: { remember, forget, status },
  });
};
