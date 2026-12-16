import { existsSync, readFileSync } from 'fs';
import { Inquirerer } from 'inquirerer';
import { ParsedArgs } from 'minimist';

import { fromEnv } from './env';
import { CliError, EXIT } from './errors';
import { readStdin } from './io';
import { accountFor, osStores, RememberSlot } from './os-store';
import { identityPath, vaultFile } from './stash';

export interface PassphraseOptions {
  /** Ask twice and compare — used when creating something new. */
  confirm?: boolean;
  message?: string;
  /** Which remembered passphrase may answer instead of a prompt (`dcrypt passphrase remember`). */
  remembered?: RememberSlot;
  /** The file the remembered passphrase opens, when it is not the slot's default one. */
  file?: string;
}

export const rememberedFile = (slot: RememberSlot): string =>
  slot === 'identity' ? identityPath() : vaultFile();

/**
 * The passphrase the OS credential store holds for `slot`, or null. A passphrase outlives the
 * file it opened when that file is erased, and must not then answer for whatever replaces it.
 */
export const rememberedPassphrase = (
  slot: RememberSlot,
  file: string = rememberedFile(slot)
): string | null => (existsSync(file) ? (osStores.current()?.get(accountFor(slot, file)) ?? null) : null);

/** The slot whose remembered passphrase answered last, so a rejection can say what to do about it. */
export const lastRemembered: { slot: RememberSlot | null } = { slot: null };

/**
 * Resolves a passphrase without ever accepting one on the command line.
 *
 * Order: `--passphrase-file <path>`, `DCRYPT_PASSPHRASE`, `--passphrase-stdin`, the passphrase
 * remembered in the OS credential store (skipped with `--ask`), then an interactive masked prompt. Passing `--passphrase` is rejected outright: argv is visible
 * to every process on the machine.
 */
export const resolvePassphrase = async (
  argv: ParsedArgs,
  prompter: Inquirerer,
  options: PassphraseOptions = {}
): Promise<string> => {
  if (argv.passphrase !== undefined || argv.password !== undefined) {
    throw new CliError(
      'refusing to read a passphrase from argv (it is visible in `ps`); use --passphrase-file <path> or --passphrase-stdin'
    );
  }

  const file = argv['passphrase-file'] ?? argv.passphraseFile;
  if (typeof file === 'string' && file.length) {
    try {
      return readFileSync(file, 'utf8').replace(/\r?\n$/, '');
    } catch {
      throw new CliError(`cannot read passphrase file ${file}`, EXIT.notFound);
    }
  }

  const fromEnvironment = fromEnv('passphrase');
  if (fromEnvironment !== undefined) {
    return fromEnvironment.replace(/\r?\n$/, '');
  }

  if (argv['passphrase-stdin'] || argv.passphraseStdin) {
    return readStdin().replace(/\r?\n$/, '');
  }

  if (options.remembered && !argv.ask) {
    const remembered = rememberedPassphrase(options.remembered, options.file);
    if (remembered !== null) {
      lastRemembered.slot = options.remembered;
      return remembered;
    }
  }

  if (!process.stdin.isTTY) {
    throw new CliError(
      'no passphrase: stdin is not a terminal, so there is nothing to prompt on; use --passphrase-file <path>, DCRYPT_PASSPHRASE or --passphrase-stdin'
    );
  }

  const message = options.message ?? 'Passphrase';
  const { passphrase } = await prompter.prompt<{ passphrase: string }>({} as { passphrase: string }, [
    { type: 'password', name: 'passphrase', message, required: true },
  ]);
  if (!passphrase) throw new CliError('a passphrase is required');

  if (options.confirm) {
    const { confirmation } = await prompter.prompt<{ confirmation: string }>({} as { confirmation: string }, [
      { type: 'password', name: 'confirmation', message: 'Confirm passphrase', required: true },
    ]);
    if (confirmation !== passphrase) throw new CliError('passphrases do not match');
  }
  return passphrase;
};
