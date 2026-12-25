import { mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { Inquirerer, parseArgv } from 'inquirerer';
import { tmpdir } from 'os';
import { join } from 'path';

import { dispatch, EXIT, options, readStoredIdentity } from '../src';
import { secretsFrom, vaultStore } from '../src/utils/vaults';

/** The weakest Argon2id costs the core accepts — the tests assert behaviour, not work factor. */
const FAST_KDF = 't=1,m=8192,p=1';

jest.setTimeout(900000);

let work: string;
let out: string[];
let pass: string;

const run = async (line: string): Promise<number> => {
  out = [];
  const argv = parseArgv(
    ['node', 'dcrypt', ...`${line} --passphrase-file ${pass} --kdf ${FAST_KDF}`.split(' ').filter(Boolean)],
    options.minimistOpts
  );
  const prompter = new Inquirerer({ noTty: true, useDefaults: true });
  try {
    return await dispatch(argv, prompter);
  } finally {
    prompter.close();
  }
};

const stdout = (): string => out.join('').trim();
const json = <T>(): T => JSON.parse(stdout()) as T;

/** A separate dcrypt home, as a different person's computer would be. */
const computer = (): string => mkdtempSync(join(tmpdir(), 'dcrypt-home-'));
const at = (home: string): void => {
  process.env.APPSTASH_BASE_DIR = home;
};

/**
 * Takes out of a vault what this release records inside it about its lock. For tests only:
 * nothing in the packages themselves can make a vault forget.
 */
const forgetLockFormat = async (name: string): Promise<void> => {
  const argv = parseArgv(['node', 'dcrypt', '--passphrase-file', pass, '--kdf', FAST_KDF], options.minimistOpts);
  const prompter = new Inquirerer({ noTty: true, useDefaults: true });
  try {
    const store = vaultStore();
    const { secret, kdf } = await store.unlock(name, secretsFrom(argv, prompter));
    const vault = await store.openUnlocked(name, { secret, kdf });
    const database = Reflect.get(vault, 'database') as { query(sql: string): Promise<unknown> };
    await database.query(`DELETE FROM dcrypt_vault.meta WHERE key = 'lock_format'`);
    (Reflect.get(vault, 'markDirty') as (items?: boolean) => void).call(vault, false);
    await vault.lock();
  } finally {
    prompter.close();
  }
};

const file = (name: string, contents = ''): string => {
  const path = join(work, name);
  if (contents) writeFileSync(path, contents);
  return path;
};

beforeEach(() => {
  work = mkdtempSync(join(tmpdir(), 'dcrypt-work-'));
  pass = file('pass.txt', 'a strong passphrase');
  jest.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
    out.push(String(chunk));
    return true;
  });
  jest.spyOn(process.stderr, 'write').mockImplementation(() => true);
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe('dcrypt vault, more than one', () => {
  it('shares a vault by key, takes a key away, and recovers it from shares', async () => {
    const ada = computer();
    const bob = computer();
    const cy = computer();
    const secret = file('db.txt', 'postgres://prod');

    at(bob);
    await run('keys generate');
    const bobKey = readStoredIdentity().recipient;
    at(cy);
    await run('keys generate');

    at(ada);
    await run('keys generate');
    expect(await run('vault create work --unlock key')).toBe(0);
    expect(await run(`vault item add db --vault work --in ${secret}`)).toBe(0);
    expect(await run(`vault share add ${bobKey} --label bob --vault work`)).toBe(0);
    const shared = file('work.dcryptvault');
    expect(await run(`vault backup --vault work --out ${shared}`)).toBe(0);

    at(bob);
    expect(await run(`vault restore ${shared}`)).toBe(0);
    expect(await run('vault item get db --vault work --reveal --json')).toBe(0);
    expect(json<{ fields: Record<string, string> }>().fields.password).toBe('postgres://prod');
    // the copy bob already holds must not be replaced by accident
    expect(await run(`vault restore ${shared}`)).toBe(EXIT.usage);

    at(ada);
    expect(await run('vault share rm bob --vault work')).toBe(0);
    expect(await run('vault recovery setup --vault work --shares 3 --threshold 2 --json')).toBe(0);
    const { shares } = json<{ shares: string[] }>();
    expect(shares).toHaveLength(3);
    const rotated = file('work-2.dcryptvault');
    await run(`vault backup --vault work --out ${rotated}`);
    expect(await run('vault item get db --vault work --reveal --json')).toBe(0);
    expect(json<{ fields: Record<string, string> }>().fields.password).toBe('postgres://prod');

    at(bob);
    expect(await run(`vault restore ${rotated} --replace`)).toBe(0);
    expect(await run('vault item get db --vault work --reveal --json')).toBe(EXIT.permission);

    at(cy);
    expect(await run(`vault restore ${rotated} --as company`)).toBe(0);
    expect(await run(`vault recovery use --vault company --share ${shares[0]}`)).toBe(EXIT.usage);
    const custody = file('shares.txt', `${shares[2]}\n${shares[0]}\n`);
    expect(await run(`vault recovery use --vault company --in ${custody}`)).toBe(0);
    expect(await run('vault item get db --vault company --reveal --json')).toBe(0);
    expect(json<{ fields: Record<string, string> }>().fields.password).toBe('postgres://prod');
  });

  it('takes a key away from a vault saved by an older version only once its keys are confirmed', async () => {
    const teammate = computer();
    at(teammate);
    await run('keys generate');
    const teammateKey = readStoredIdentity().recipient;

    at(computer());
    await run('keys generate');
    const contractorKey = readStoredIdentity().recipient;

    const mine = computer();
    at(mine);
    await run('keys generate');
    expect(await run('vault create work --unlock key')).toBe(0);
    expect(await run(`vault share add ${teammateKey} --label teammate --vault work`)).toBe(0);
    expect(await run(`vault share add ${contractorKey} --label contractor --vault work`)).toBe(0);

    // Marked as the older version by hand, the lock is refused: the vault remembers inside
    // itself that its lock carries a tag.
    const lockFile = vaultStore().lockFile('work');
    const { mac, ...lock } = JSON.parse(readFileSync(lockFile, 'utf8'));
    expect(mac).toMatch(/^[0-9a-f]{64}$/);
    const tagged = readFileSync(lockFile, 'utf8');
    writeFileSync(lockFile, JSON.stringify({ ...lock, version: 1 }, null, 2) + '\n');
    expect(await run('vault item list --vault work')).toBe(EXIT.corrupt);
    expect(await run('vault share rm contractor --vault work --confirm-recipients')).toBe(EXIT.corrupt);

    // The vault as the release before this one left it: the same slots, no tag, and nothing
    // remembered inside the vault about its lock.
    writeFileSync(lockFile, tagged);
    await forgetLockFormat('work');
    writeFileSync(lockFile, JSON.stringify({ ...lock, version: 1 }, null, 2) + '\n');
    const before = readFileSync(lockFile, 'utf8');

    expect(await run('vault item list --vault work')).toBe(0);
    const errors: string[] = [];
    (process.stderr.write as jest.Mock).mockImplementation((chunk) => {
      errors.push(String(chunk));
      return true;
    });
    // the teammate would be given the new vault key on nothing but the lock file's word
    expect(await run('vault share rm contractor --vault work')).toBe(EXIT.usage);
    expect(errors.join('')).toMatch(/older version[\s\S]*teammate\s+dcrypt1[\s\S]*--confirm-recipients/);
    expect(readFileSync(lockFile, 'utf8')).toBe(before);

    expect(await run('vault share rm contractor --vault work --confirm-recipients')).toBe(0);
    const saved = JSON.parse(readFileSync(lockFile, 'utf8'));
    expect(saved.version).toBe(2);
    expect(saved.mac).toMatch(/^[0-9a-f]{64}$/);
    expect(saved.slots).toHaveLength(2);
    // from here on nothing has to be confirmed
    expect(await run('vault share rm teammate --vault work')).toBe(0);
  });

  it('keeps vaults that open with a passphrase, with the personal vault, and from a plain backup', async () => {
    at(computer());
    const note = file('note.txt', 'the wifi password');

    expect(await run('vault item list --vault missing')).toBe(EXIT.notFound);
    expect(await run('vault create Bad_Name')).toBe(EXIT.usage);

    expect(await run('vault create home --unlock passphrase')).toBe(0);
    expect(await run(`vault item add wifi --vault home --in ${note}`)).toBe(0);

    // nothing to type for "scratch": its key is an item of the personal vault
    expect(await run('vault create scratch --unlock main')).toBe(0);
    expect(await run(`vault item add todo --vault scratch --kind note --in ${note}`)).toBe(0);
    expect(await run('vault item get todo --vault scratch --reveal --json')).toBe(0);
    expect(json<{ fields: Record<string, string> }>().fields.value).toBe('the wifi password');

    // its only way in lives in another vault, so a copy sent elsewhere could never be opened
    expect(await run(`vault backup --vault scratch --out ${file('scratch.dcryptvault')}`)).toBe(EXIT.usage);

    const plain = file('personal.dcrypt');
    expect(await run(`vault backup --out ${plain}`)).toBe(0);
    expect(await run(`vault restore ${plain} --as old`)).toBe(0);
    expect(await run('vault item list --vault old --json')).toBe(0);
    expect(json<{ title: string }[]>().map((item) => item.title)).toEqual(['Vault key: scratch']);

    expect(await run('vault list --json')).toBe(0);
    expect(json<{ name: string; unlock: string[] }[]>().map(({ name, unlock }) => [name, unlock])).toEqual([
      ['personal', ['master']],
      ['home', ['passphrase']],
      ['old', ['master']],
      ['scratch', ['vault']],
    ]);

    const wrong = file('wrong.txt', 'not the passphrase');
    pass = wrong;
    expect(await run('vault item list --vault home')).toBe(EXIT.auth);
  });
});
