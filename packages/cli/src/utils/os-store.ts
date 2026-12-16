import { spawnSync } from 'child_process';
import { createHash } from 'crypto';

/** The two passphrases dcrypt asks for again and again; everything else is typed each time. */
export type RememberSlot = 'identity' | 'vault';
export const REMEMBER_SLOTS: readonly RememberSlot[] = ['identity', 'vault'];

export interface CommandResult {
  /** Exit status; null when the command could not be started. */
  status: number | null;
  stdout: string;
}

/** Runs one OS tool. A secret only ever travels on `input` (stdin), never in `args`. */
export type CommandRunner = (command: string, args: string[], input?: string) => CommandResult;

/** The operating system's credential store: Keychain on macOS, the Secret Service on Linux. */
export interface OsStore {
  /** What to call it in messages. */
  name: string;
  get(account: string): string | null;
  /** Throws when the store did not keep the secret. */
  set(account: string, label: string, secret: string): void;
  delete(account: string): void;
}

const SERVICE = 'dcrypt';

const run: CommandRunner = (command, args, input) => {
  const result = spawnSync(command, args, { input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'ignore'] });
  return { status: result.error ? null : result.status, stdout: result.stdout ?? '' };
};

// Stored as hex: no quoting, and no guessing how a tool prints a non-ASCII secret.
const encode = (secret: string): string => Buffer.from(secret, 'utf8').toString('hex');
const decode = (stored: string): string | null => {
  const hex = stored.trim();
  if (!hex || hex.length % 2 || !/^[0-9a-f]+$/.test(hex)) return null;
  return Buffer.from(hex, 'hex').toString('utf8');
};

const read = (result: CommandResult): string | null =>
  result.status === 0 ? decode(result.stdout) : null;

const macos = (exec: CommandRunner): OsStore => ({
  name: 'Keychain',
  get: (account) => read(exec('security', ['find-generic-password', '-s', SERVICE, '-a', account, '-w'])),
  set(account, label, secret) {
    // `security -i` reads its command from stdin, which keeps the secret out of argv.
    exec(
      'security',
      ['-i'],
      `add-generic-password -U -s ${SERVICE} -a ${account} -l ${label} -w ${encode(secret)}\n`
    );
    if (this.get(account) !== secret) throw new Error('Keychain did not store the passphrase');
  },
  delete(account) {
    exec('security', ['delete-generic-password', '-s', SERVICE, '-a', account]);
    if (this.get(account) !== null) throw new Error('Keychain still holds the passphrase');
  },
});

const linux = (exec: CommandRunner): OsStore => ({
  name: 'the system keyring',
  get: (account) => read(exec('secret-tool', ['lookup', 'service', SERVICE, 'account', account])),
  set(account, label, secret) {
    exec(
      'secret-tool',
      ['store', '--label', label, 'service', SERVICE, 'account', account],
      encode(secret)
    );
    if (this.get(account) !== secret) {
      throw new Error(
        'the system keyring did not store the passphrase; it needs secret-tool (libsecret) and a running keyring'
      );
    }
  },
  delete(account) {
    exec('secret-tool', ['clear', 'service', SERVICE, 'account', account]);
    if (this.get(account) !== null) throw new Error('the system keyring still holds the passphrase');
  },
});

/** The store for a platform, or null where dcrypt has none. */
export const createOsStore = (
  platform: NodeJS.Platform = process.platform,
  exec: CommandRunner = run
): OsStore | null => {
  if (platform === 'darwin') return macos(exec);
  if (platform === 'linux') return linux(exec);
  return null;
};

/** Replaceable, so tests never touch the real credential store. */
export const osStores = { current: (): OsStore | null => createOsStore() };

/**
 * One entry per protected file, so a second stash (another `APPSTASH_BASE_DIR`)
 * never answers with the first one's passphrase.
 */
export const accountFor = (slot: RememberSlot, file: string): string =>
  `${slot}-${createHash('sha256').update(file).digest('hex').slice(0, 16)}`;

export const labelFor = (slot: RememberSlot): string => `dcrypt-${slot}-passphrase`;
