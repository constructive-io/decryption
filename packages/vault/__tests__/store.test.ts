import { generateIdentity, recipientToString } from '@decryption/keys';
import { promises as fs } from 'fs';
import * as os from 'os';
import * as path from 'path';

import { DEFAULT_VAULT, Holder, Vault, VaultSecrets, VaultStore } from '../src';

jest.setTimeout(300000);

const MODULE_PATH = path.resolve(__dirname, '../../../pgpm-modules/dcrypt-vault');
const FAST = { t: 1, m: 8192, p: 1 };
const MASTER = 'the one master password';

const home = async (): Promise<string> => fs.mkdtemp(path.join(os.tmpdir(), 'dcrypt-store-'));

describe('VaultStore under an app that keeps vaults open', () => {
  it('lends the open personal vault, shares a work vault, and moves it to another computer', async () => {
    const dir = await home();
    const open = new Map<string, Vault>();
    const borrow = (name: string): Holder | null => {
      const vault = open.get(name);
      return vault ? { vault, release: async (changed) => (changed ? vault.save() : undefined) } : null;
    };
    const store = new VaultStore({ dir, modulePath: MODULE_PATH, borrow });
    const me = generateIdentity();
    const secrets: VaultSecrets = {
      passphrase: async () => MASTER,
      identity: async () => ({ ...me, privateKey: Uint8Array.from(me.privateKey) }),
      recipient: () => recipientToString(me.publicKey),
      kdf: FAST,
    };

    const personal = await store.open(DEFAULT_VAULT, secrets);
    open.set(DEFAULT_VAULT, personal);

    // follows the personal vault: its key becomes an item of the vault that is already open
    await store.create('side', { type: 'vault' }, secrets);
    const [keyItem] = await personal.listItems({ kind: 'note' });
    expect(store.openedBy(DEFAULT_VAULT, keyItem.id)).toEqual(['side']);
    const side = await store.open('side', secrets);
    await side.createItem('login', 'Side project');
    await side.lock();

    // it has no way in of its own, so it cannot travel until it is shared
    expect(() => store.export('side')).toThrow(/only opens through another vault/);

    // a vault that opens with a key, shared with a teammate
    await store.create('work', { type: 'recipient', recipient: recipientToString(me.publicKey), label: 'me' });
    const work = await store.open('work', secrets);
    await work.createItem('login', 'Company bank');
    await work.lock();
    const teammate = generateIdentity();
    await store.share('work', recipientToString(teammate.publicKey), 'sam', secrets);
    expect(store.describe('work').sharedWith.map((person) => person.label)).toEqual(['me', 'sam']);

    // an open vault is not re-keyed under the app's feet
    open.set('work', await store.open('work', secrets));
    await expect(store.unshare('work', 'sam', secrets)).rejects.toThrow(/lock vault "work" first/);
    await open.get('work')!.lock();
    open.delete('work');

    // the teammate's computer: the file arrives, lands beside their own vaults, opens with their key
    const theirs = new VaultStore({ dir: await home(), modulePath: MODULE_PATH });
    const landed = theirs.import(store.export('work'), { as: 'acme' });
    expect(landed.name).toBe('acme');
    const theirSecrets: VaultSecrets = {
      identity: async () => ({ ...teammate, privateKey: Uint8Array.from(teammate.privateKey) }),
      recipient: () => recipientToString(teammate.publicKey),
    };
    const acme = await theirs.open('acme', theirSecrets);
    expect((await acme.listItems()).map((item) => item.title)).toEqual(['Company bank']);
    await acme.discard();

    // recovery shares bring a new key in; the removed teammate is out for good
    const shares = await store.setupRecovery('work', { shares: 3, threshold: 2 }, secrets);
    await store.unshare('work', 'sam', secrets);
    const fresh = theirs.import(store.export('work'), { as: 'acme', replace: true });
    expect(fresh.sharedWith.map((person) => person.label)).toEqual(['me', 'break-glass']);
    await expect(theirs.open('acme', theirSecrets)).rejects.toThrow();
    theirs.recover('acme', shares.slice(0, 2), recipientToString(teammate.publicKey));
    const back = await theirs.open('acme', theirSecrets);
    expect((await back.listItems()).map((item) => item.title)).toEqual(['Company bank']);
    await back.discard();

    // a name is never a path
    expect(() => store.remove('../vault')).toThrow(/not a vault name/);
    store.remove('side');
    expect(store.names()).toEqual([DEFAULT_VAULT, 'work']);
    await personal.lock();
  });
});
