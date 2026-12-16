import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { Inquirerer, parseArgv } from 'inquirerer';
import { tmpdir } from 'os';
import { join } from 'path';

import {
  CommandRunner,
  createOsStore,
  dispatch,
  EXIT,
  identityPath,
  options,
  OsStore,
  osStores,
} from '../src';

// Opening the vault starts a database, which is slow under jest.
jest.setTimeout(300000);

const FAST_KDF = 't=1,m=8192,p=1';

let home: string;
let work: string;
let out: string[];
let held: Map<string, string>;
const original = osStores.current;

const run = async (line: string): Promise<number> => {
  const argv = parseArgv(['node', 'dcrypt', ...line.split(' ').filter(Boolean)], options.minimistOpts);
  const prompter = new Inquirerer({ noTty: true, useDefaults: true });
  try {
    return await dispatch(argv, prompter);
  } finally {
    prompter.close();
  }
};

const file = (name: string, contents: string): string => {
  const path = join(work, name);
  writeFileSync(path, contents);
  return path;
};

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'dcrypt-home-'));
  work = mkdtempSync(join(tmpdir(), 'dcrypt-work-'));
  process.env.APPSTASH_BASE_DIR = home;
  out = [];
  held = new Map();
  const store: OsStore = {
    name: 'test store',
    get: (account) => held.get(account) ?? null,
    set: (account, _label, secret) => void held.set(account, secret),
    delete: (account) => void held.delete(account),
  };
  osStores.current = () => store;
  jest.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
    out.push(String(chunk));
    return true;
  });
  jest.spyOn(process.stderr, 'write').mockImplementation(() => true);
});

afterEach(() => {
  osStores.current = original;
  jest.restoreAllMocks();
});

describe('dcrypt passphrase', () => {
  it('remembers the identity passphrase, answers with it, and forgets it', async () => {
    const pass = file('pass.txt', 'correct horse battery staple');
    expect(await run(`keys generate --kdf ${FAST_KDF} --passphrase-file ${pass}`)).toBe(0);

    // nothing remembered, nothing to prompt on
    expect(await run('keys verify')).toBe(EXIT.usage);

    expect(await run(`passphrase remember identity --passphrase-file ${pass}`)).toBe(0);
    expect([...held.values()]).toEqual(['correct horse battery staple']);
    expect(await run('keys verify')).toBe(0);

    // --ask ignores the remembered passphrase
    expect(await run('keys verify --ask')).toBe(EXIT.usage);

    out = [];
    expect(await run('passphrase status --json')).toBe(0);
    expect(JSON.parse(out.join(''))).toEqual({
      store: 'test store',
      slots: [
        { slot: 'identity', remembered: true },
        { slot: 'vault', remembered: false },
      ],
    });

    expect(await run('passphrase forget identity')).toBe(0);
    expect(held.size).toBe(0);
    expect(await run('keys verify')).toBe(EXIT.usage);
  });

  it('refuses to remember a passphrase that does not open the identity', async () => {
    const pass = file('pass.txt', 'correct horse battery staple');
    await run(`keys generate --kdf ${FAST_KDF} --passphrase-file ${pass}`);
    const wrong = file('wrong.txt', 'not the passphrase');
    expect(await run(`passphrase remember identity --passphrase-file ${wrong}`)).toBe(EXIT.auth);
    expect(held.size).toBe(0);
  });

  it('says so when a remembered passphrase no longer opens the identity', async () => {
    const pass = file('pass.txt', 'correct horse battery staple');
    await run(`keys generate --kdf ${FAST_KDF} --passphrase-file ${pass}`);
    await run(`passphrase remember identity --passphrase-file ${pass}`);
    const [account] = [...held.keys()];
    held.set(account, 'the passphrase before it was changed');
    const errors: string[] = [];
    jest.spyOn(process.stderr, 'write').mockImplementation((chunk) => {
      errors.push(String(chunk));
      return true;
    });
    expect(await run('keys verify')).toBe(EXIT.auth);
    expect(errors.join('')).toContain('retry with --ask');
  });

  it('does not answer for a file that is gone', async () => {
    const pass = file('pass.txt', 'correct horse battery staple');
    await run(`keys generate --kdf ${FAST_KDF} --passphrase-file ${pass}`);
    await run(`passphrase remember identity --passphrase-file ${pass}`);
    rmSync(identityPath());
    out = [];
    await run('passphrase status --json');
    expect(JSON.parse(out.join('')).slots[0]).toEqual({ slot: 'identity', remembered: false });
    expect(held.size).toBe(1);
  });

  it('keeps an explicit passphrase ahead of a remembered one', async () => {
    const pass = file('pass.txt', 'correct horse battery staple');
    await run(`keys generate --kdf ${FAST_KDF} --passphrase-file ${pass}`);
    await run(`passphrase remember identity --passphrase-file ${pass}`);
    const wrong = file('wrong.txt', 'not the passphrase');
    expect(await run(`keys verify --passphrase-file ${wrong}`)).toBe(EXIT.auth);
  });

  it('remembers the vault master password', async () => {
    const pass = file('pass.txt', 'a strong master password');
    const secret = file('secret.txt', 'hunter2-but-longer');
    expect(await run('passphrase remember vault --passphrase-file ' + pass)).toBe(EXIT.notFound);
    expect(
      await run(`vault item add github --kind login --in ${secret} --passphrase-file ${pass} --kdf ${FAST_KDF}`)
    ).toBe(0);
    const wrong = file('wrong.txt', 'not the master password');
    expect(await run(`passphrase remember vault --passphrase-file ${wrong}`)).toBe(EXIT.auth);
    expect(await run(`passphrase remember vault --passphrase-file ${pass}`)).toBe(0);
    out = [];
    expect(await run(`vault item list --kdf ${FAST_KDF}`)).toBe(0);
    expect(out.join('')).toContain('github');
  });
});

/** Stands in for `security` and `secret-tool`, keeping what a real one would. */
const fakeTools = (): { exec: CommandRunner; calls: string[][]; items: Map<string, string> } => {
  const items = new Map<string, string>();
  const calls: string[][] = [];
  const after = (args: string[], flag: string): string => args[args.indexOf(flag) + 1];
  const exec: CommandRunner = (command, args, input) => {
    calls.push([command, ...args]);
    if (command === 'security') {
      if (args[0] === '-i') {
        const words = (input ?? '').trim().split(' ');
        items.set(after(words, '-a'), after(words, '-w'));
        return { status: 0, stdout: '' };
      }
      const account = after(args, '-a');
      if (args[0] === 'find-generic-password') {
        return items.has(account)
          ? { status: 0, stdout: `${items.get(account)}\n` }
          : { status: 44, stdout: '' };
      }
      items.delete(account);
      return { status: 0, stdout: '' };
    }
    const account = after(args, 'account');
    if (args[0] === 'store') items.set(account, input ?? '');
    if (args[0] === 'clear') items.delete(account);
    if (args[0] === 'lookup') {
      return items.has(account) ? { status: 0, stdout: items.get(account)! } : { status: 1, stdout: '' };
    }
    return { status: 0, stdout: '' };
  };
  return { exec, calls, items };
};

describe.each(['darwin', 'linux'] as const)('the %s credential store', (platform) => {
  const secret = 'pässphrase with "quotes" and spaces';

  it('round-trips a passphrase and never puts it in argv', () => {
    const { exec, calls, items } = fakeTools();
    const store = createOsStore(platform, exec)!;
    expect(store.get('identity-abc')).toBeNull();
    store.set('identity-abc', 'dcrypt-identity-passphrase', secret);
    expect(store.get('identity-abc')).toBe(secret);
    const hex = Buffer.from(secret, 'utf8').toString('hex');
    expect([...items.values()]).toEqual([hex]);
    for (const call of calls) {
      expect(call.join(' ')).not.toContain(secret);
      expect(call.join(' ')).not.toContain(hex);
    }
    store.delete('identity-abc');
    expect(store.get('identity-abc')).toBeNull();
  });

  it('fails loudly when the store keeps nothing', () => {
    const store = createOsStore(platform, () => ({ status: null, stdout: '' }))!;
    expect(store.get('vault-abc')).toBeNull();
    expect(() => store.set('vault-abc', 'dcrypt-vault-passphrase', secret)).toThrow(/did not store/);
  });
});

it('has no credential store on other platforms', () => {
  expect(createOsStore('win32')).toBeNull();
});
