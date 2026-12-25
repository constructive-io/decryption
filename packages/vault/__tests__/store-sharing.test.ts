import { generateIdentity, recipientToString } from '@decryption/keys';
import { promises as fs, readFileSync, writeFileSync } from 'fs';
import * as os from 'os';
import * as path from 'path';

import {
  generateVaultKey,
  recipientSlot,
  VaultLock,
  VaultSecrets,
  VaultStore,
  VaultStoreError,
} from '../src';

jest.setTimeout(300000);

const MODULE_PATH = path.resolve(__dirname, '../../../pgpm-modules/dcrypt-vault');
const FAST = { t: 1, m: 8192, p: 1 };

/**
 * Takes out of an open vault what this release records about its lock, leaving the vault as the
 * release before this one would have saved it. For tests only: nothing in the package itself can
 * make a vault forget.
 */
const forgetLockFormat = async (vault: object): Promise<void> => {
  const database = Reflect.get(vault, 'database') as { query(sql: string): Promise<unknown> };
  await database.query(`DELETE FROM dcrypt_vault.meta WHERE key = 'lock_format'`);
  (Reflect.get(vault, 'markDirty') as (items?: boolean) => void).call(vault, false);
};

const setup = async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'dcrypt-sharing-'));
  const store = new VaultStore({ dir, modulePath: MODULE_PATH });
  const owner = generateIdentity();
  const teammate = generateIdentity();
  const outsider = generateIdentity();
  const keyOf = (who: typeof owner): string => recipientToString(who.publicKey);
  const secrets: VaultSecrets = {
    passphrase: async () => 'a passphrase for tests',
    identity: async () => ({ ...owner, privateKey: Uint8Array.from(owner.privateKey) }),
    recipient: () => keyOf(owner),
    kdf: FAST,
  };
  await store.create('work', { type: 'recipient', recipient: keyOf(owner), label: 'owner' });
  await store.share('work', keyOf(teammate), 'teammate', secrets);

  const read = (): VaultLock => JSON.parse(readFileSync(store.lockFile('work'), 'utf8')) as VaultLock;
  const write = (lock: VaultLock): void => writeFileSync(store.lockFile('work'), JSON.stringify(lock, null, 2) + '\n');
  /** The edit someone with write access to the lock file can make: mark it as the older version. */
  const markAsOlderVersion = (): void => {
    const lock = read();
    delete lock.mac;
    write({ ...lock, version: 1 });
  };
  /**
   * The vault as the release before this one left it: the same slots in its lock, no tag, and
   * nothing remembered inside the vault about its lock.
   */
  const saveAsOlderVersion = async (): Promise<void> => {
    const { secret, kdf } = await store.unlock('work', secrets);
    const vault = await store.openUnlocked('work', { secret, kdf });
    await forgetLockFormat(vault);
    await vault.lock();
    markAsOlderVersion();
  };
  /** The edit someone with write access to the lock file, and no key, can make. */
  const injectKey = (): void => {
    const lock = read();
    write({ ...lock, slots: [...lock.slots, recipientSlot(generateVaultKey(), keyOf(outsider), 'backup')] });
  };
  const labels = (): string[] => store.describe('work').sharedWith.map((person) => person.label ?? '');
  return { store, secrets, owner, teammate, outsider, keyOf, read, write, saveAsOlderVersion, markAsOlderVersion, injectKey, labels };
};

const codeOf = async (attempt: Promise<unknown>): Promise<string> => {
  try {
    await attempt;
  } catch (error) {
    if (error instanceof VaultStoreError) return error.code;
    throw error;
  }
  throw new Error('expected the store to refuse');
};

describe('who a vault is shared with', () => {
  it('is saved with a tag, and a key added to the lock by hand stops the vault from opening', async () => {
    const { store, secrets, read, injectKey } = await setup();
    expect(read().version).toBe(2);
    expect(read().mac).toMatch(/^[0-9a-f]{64}$/);

    injectKey();
    expect(await codeOf(store.open('work', secrets))).toBe('corrupt');
    await expect(store.unshare('work', 'teammate', secrets)).rejects.toThrow(/changed without its key/);
    await expect(store.share('work', recipientToString(generateIdentity().publicKey), 'new', secrets)).rejects.toThrow(
      /changed without its key/
    );
    // the vault key was not given to anyone: the lock on disk is the tampered one, untouched
    expect(read().slots).toHaveLength(3);
  });

  it('keeps a lock from an older version working, and asks before giving its keys a new vault key', async () => {
    const { store, secrets, keyOf, owner, teammate, read, saveAsOlderVersion, labels } = await setup();
    await saveAsOlderVersion();

    const vault = await store.open('work', secrets);
    await vault.discard();

    // adding a key says nothing about the keys already there, so the lock stays as it was
    const third = generateIdentity();
    await store.share('work', keyOf(third), 'third', secrets);
    expect(read().version).toBe(1);
    expect(read().mac).toBeUndefined();

    expect(await codeOf(store.unshare('work', 'third', secrets))).toBe('unconfirmed');
    // the keys to check are the ones that would be given the new vault key on the lock's word
    await expect(store.unshare('work', 'third', secrets)).rejects.toThrow(
      /older version[\s\S]*confirmed:\n {2}teammate {2}dcrypt1\S+$/
    );
    expect(labels()).toEqual(['owner', 'teammate', 'third']);

    await store.unshare('work', 'third', {
      ...secrets,
      confirmedRecipients: [keyOf(owner), keyOf(teammate), keyOf(third)],
    });
    expect(labels()).toEqual(['owner', 'teammate']);
    expect(read().version).toBe(2);
    expect(read().mac).toMatch(/^[0-9a-f]{64}$/);
    // from here on nothing has to be confirmed
    await store.unshare('work', 'teammate', secrets);
    expect(labels()).toEqual(['owner']);
  });

  it('does not give the new vault key to a key added by hand to an older lock', async () => {
    const { store, secrets, keyOf, owner, teammate, outsider, read, saveAsOlderVersion, injectKey } = await setup();
    await saveAsOlderVersion();
    injectKey();

    // Control: the older format opens with the extra key in it.
    const vault = await store.open('work', secrets);
    await vault.discard();

    const before = readFileSync(store.lockFile('work'), 'utf8');
    await expect(
      store.unshare('work', 'teammate', { ...secrets, confirmedRecipients: [keyOf(owner), keyOf(teammate)] })
    ).rejects.toThrow(/In its lock but not confirmed:\n {2}backup/);
    expect(await codeOf(store.unshare('work', 'teammate', secrets))).toBe('unconfirmed');
    expect(readFileSync(store.lockFile('work'), 'utf8')).toBe(before);

    // only someone who names the added key as expected hands it the new one
    await store.unshare('work', 'backup', {
      ...secrets,
      confirmedRecipients: [keyOf(owner), keyOf(teammate), keyOf(outsider)],
    });
    expect(read().slots.map((slot) => (slot.type === 'recipient' ? slot.label : slot.type))).toEqual([
      'owner',
      'teammate',
    ]);
  });

  it('needs nothing confirmed when the new vault key goes to the caller alone', async () => {
    const { store, secrets, read, saveAsOlderVersion, labels } = await setup();
    await saveAsOlderVersion();
    await store.unshare('work', 'teammate', secrets);
    expect(labels()).toEqual(['owner']);
    expect(read().version).toBe(2);
    expect(read().mac).toMatch(/^[0-9a-f]{64}$/);
  });

  it('tags an older lock at the next change when it is shared with nobody', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'dcrypt-sharing-'));
    const store = new VaultStore({ dir, modulePath: MODULE_PATH });
    const secrets: VaultSecrets = { passphrase: async () => 'a passphrase for tests', kdf: FAST };
    await store.create('notes', { type: 'passphrase', passphrase: 'a passphrase for tests' }, secrets);
    const file = store.lockFile('notes');
    const lock = JSON.parse(readFileSync(file, 'utf8')) as VaultLock;
    delete lock.mac;
    writeFileSync(file, JSON.stringify({ ...lock, version: 1 }));

    await store.share('notes', recipientToString(generateIdentity().publicKey), 'teammate', secrets);
    const saved = JSON.parse(readFileSync(file, 'utf8')) as VaultLock;
    expect(saved.version).toBe(2);
    expect(saved.mac).toMatch(/^[0-9a-f]{64}$/);
  });

  it('takes no slot that points into another vault from a backup someone sent', async () => {
    const { store, secrets } = await setup();
    const bundle = JSON.parse(Buffer.from(store.export('work')).toString('utf8'));
    bundle.lock.slots.push({ type: 'vault', vault: 'personal', item: 'an item on this computer' });
    store.import(Buffer.from(JSON.stringify(bundle)), { as: 'received' });

    const kept = JSON.parse(readFileSync(store.lockFile('received'), 'utf8')) as VaultLock;
    expect(kept.slots.map((slot) => slot.type)).toEqual(['recipient', 'recipient']);
    expect(store.describe('received').follows).toEqual([]);
    // the tag does not cover such slots, so the lock still opens
    const vault = await store.open('received', secrets);
    await vault.lock();

    bundle.lock.slots = [{ type: 'vault', vault: 'personal', item: 'an item on this computer' }];
    expect(() => store.import(Buffer.from(JSON.stringify(bundle)), { as: 'unopenable' })).toThrow(
      /no way to be opened/
    );
  });

  it('remembers inside the vault that its lock is authenticated, and refuses a lock marked as older', async () => {
    const { store, secrets, keyOf, owner, teammate, outsider, read, markAsOlderVersion, injectKey, labels } = await setup();
    const opened = await store.open('work', secrets);
    expect(await opened.lockFormat()).toBe(2);
    await opened.discard();

    // Marked as the older version, the lock would open with its slots taken on trust.
    markAsOlderVersion();
    injectKey();
    const before = JSON.stringify(read());
    expect(await codeOf(store.open('work', secrets))).toBe('corrupt');
    await expect(store.open('work', secrets)).rejects.toThrow(/marked as an older version[\s\S]*changed by hand/);
    // Taking a key away is refused for the same reason, before anyone is asked to confirm
    // anything, and whatever is confirmed.
    expect(await codeOf(store.unshare('work', 'teammate', secrets))).toBe('corrupt');
    expect(
      await codeOf(
        store.unshare('work', 'teammate', {
          ...secrets,
          confirmedRecipients: [owner, teammate, outsider].map(keyOf),
        })
      )
    ).toBe('corrupt');
    expect(JSON.stringify(read())).toBe(before);
    expect(labels()).toEqual(['owner', 'teammate', 'backup']);
  });

  it('carries what it remembers with it in a backup', async () => {
    const { store, secrets } = await setup();
    const bundle = JSON.parse(Buffer.from(store.export('work')).toString('utf8'));
    delete bundle.lock.mac;
    bundle.lock.version = 1;
    store.import(Buffer.from(JSON.stringify(bundle)), { as: 'received' });
    expect(await codeOf(store.open('received', secrets))).toBe('corrupt');
  });

  it('starts remembering when a lock from an older version is first tagged', async () => {
    const { store, secrets, keyOf, owner, teammate, saveAsOlderVersion, markAsOlderVersion, read } = await setup();
    await saveAsOlderVersion();

    // an older lock opens, and nothing is recorded about it
    const old = await store.open('work', secrets);
    expect(await old.lockFormat()).toBe(0);
    await old.discard();

    await store.unshare('work', 'teammate', { ...secrets, confirmedRecipients: [keyOf(owner), keyOf(teammate)] });
    expect(read().version).toBe(2);
    markAsOlderVersion();
    expect(await codeOf(store.open('work', secrets))).toBe('corrupt');
  });
});
