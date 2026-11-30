import { CommandHandler, getPackageJson, Inquirerer } from 'inquirerer';
import { ParsedArgs } from 'minimist';

import { accountCommand } from './commands/account';
import { agentCommand } from './commands/agent';
import { cosmologyCommand } from './commands/cosmology';
import { doctorCommand } from './commands/doctor';
import { decryptCommand, encryptCommand } from './commands/encrypt';
import { guardCommand } from './commands/guard';
import { keychainCommand } from './commands/keychain';
import { keysCommand } from './commands/keys';
import { passkeyCommand } from './commands/passkey';
import { passphraseCommand } from './commands/passphrase';
import { saltCommand } from './commands/salt';
import { sealCommand } from './commands/seal';
import { secretsCommand } from './commands/secrets';
import { shamirCommand } from './commands/shamir';
import { vaultCommand } from './commands/vault';
import { walletCommand } from './commands/wallet';
import { decryptWorkspaceCommand, encryptSectionCommand, statusCommand } from './commands/workspace';
import { Handler, takeFirst } from './utils/dispatch';
import { envUsage } from './utils/env';
import { EXIT, exitCodeFor, messageFor } from './utils/errors';
import { lastRemembered } from './utils/passphrase';

export const usageText = `
dcrypt — local-first encryption, wallets and team secrets

Usage:
  dcrypt <command> [subcommand] [OPTIONS]

Commands:
  encrypt                 Encrypt data with a passphrase, or to X25519 recipients
  decrypt                 Decrypt data with a passphrase, or with your identity
  encrypt-section         Encrypt one folder of a workspace into a single bundle
  decrypt-workspace       Decrypt a workspace's bundles, with one passphrase prompt
  status                  Show which sections are in sync, changed or not decrypted
  doctor                  Check this machine and workspace; warn on a missing recovery key
  guard                   Keep plaintext out of git: pre-commit check, hook and snippets
  wallet                  Create BIP39 wallets and derive addresses (offline)
  keys                    Manage your X25519 identity
  secrets                 Team secrets files (.env generation, recipients, rekeying)
  vault                   The local encrypted vault, shared with the desktop app
  seal                    Seal item(s) to a vault's write-only public key for cross-machine drop
  account                 Constructive accounts and API keys, stored in the vault
  agent                   Lend vault secrets to a command, approved in the desktop app
  passkey                 Passkeys held in the vault; dcrypt signs for the site
  keychain                Store named secrets locally, always encrypted
  passphrase              Let this computer remember your identity or vault passphrase
  shamir                  Split and recombine a secret into authenticated shares
  salt                    Two-layer encryption: data under a salt, salt under your passphrase
  cosmology               Read and upgrade data written by the cosmology CLI

Global options:
  --json                  Machine-readable output where supported
  --in <file> / --out     Read input from, and write output to, files ("-" is stdin)
  --passphrase-file <p>   Read the passphrase from a file
  --passphrase-stdin      Read the passphrase from stdin
  --ask                   Prompt even when a passphrase is remembered
  --version, -v           Print the version
  --help, -h              Show this help; "dcrypt <command> --help" for a command

Only "dcrypt account" reaches the network, and only the endpoint you name.
Passphrases and passwords are never accepted in argv.
${envUsage}
Exit codes:
  1 usage    2 wrong passphrase    3 corrupt input    4 not found    5 not a recipient
`;

export const createCommandMap = (): Record<string, Handler> => ({
  encrypt: encryptCommand,
  decrypt: decryptCommand,
  'encrypt-section': encryptSectionCommand,
  'decrypt-workspace': decryptWorkspaceCommand,
  status: statusCommand,
  doctor: doctorCommand,
  guard: guardCommand,
  wallet: walletCommand,
  keys: keysCommand,
  secrets: secretsCommand,
  vault: vaultCommand,
  seal: sealCommand,
  account: accountCommand,
  agent: agentCommand,
  passkey: passkeyCommand,
  keychain: keychainCommand,
  passphrase: passphraseCommand,
  shamir: shamirCommand,
  salt: saltCommand,
  cosmology: cosmologyCommand,
});

/** Runs one command and maps thrown errors onto exit codes; used by the bin and by tests. */
export const dispatch = async (argv: ParsedArgs, prompter: Inquirerer): Promise<number> => {
  const commandMap = createCommandMap();
  let { first: command, newArgv } = takeFirst(argv);

  if (command === 'help' || (!command && (argv.help || argv.h))) {
    process.stdout.write(usageText);
    return 0;
  }
  if (!command) {
    const answer = await prompter.prompt(newArgv, [
      {
        type: 'autocomplete',
        name: 'command',
        message: 'What do you want to do?',
        options: Object.keys(commandMap),
      },
    ]);
    command = answer.command as string;
  }

  const handler = commandMap[command];
  if (!handler) {
    process.stdout.write(usageText);
    process.stderr.write(`Error: unknown command: ${command}\n`);
    return 1;
  }

  lastRemembered.slot = null;
  try {
    await handler(newArgv, prompter);
    return 0;
  } catch (error) {
    process.stderr.write(`Error: ${messageFor(error)}\n`);
    const code = exitCodeFor(error);
    if (code === EXIT.auth && lastRemembered.slot) {
      const slot = lastRemembered.slot;
      process.stderr.write(
        `The remembered ${slot} passphrase was used and may be out of date: retry with --ask, then run "dcrypt passphrase remember ${slot}".\n`
      );
    }
    return code;
  }
};

export const commands: CommandHandler = async (argv, prompter, _options) => {
  if (argv.version || argv.v) {
    process.stdout.write(`${getPackageJson(__dirname).version}\n`);
    return;
  }
  const code = await dispatch(argv, prompter);
  prompter.close();
  if (code !== 0) process.exit(code);
};
