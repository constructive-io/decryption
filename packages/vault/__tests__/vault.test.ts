import { deriveKey, parseHeader, WrongPassphraseError } from '@decryption/core';
import { argon2id } from '@decryption/hashes/argon2';
import { utf8ToBytes } from '@decryption/hashes/utils';
import { promises as fs } from 'fs';
import * as os from 'os';
import * as path from 'path';

import { Vault } from '../src';

jest.setTimeout(120000);

const MODULE_PATH = path.resolve(__dirname, '../../../pgpm-modules/dcrypt-vault');
const FAST = { t: 1, m: 8192, p: 1 };
const PASSPHRASE = 'a rather long master passphrase';

let dir: string;

beforeAll(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'dcrypt-vault-'));
});

afterAll(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

describe('Vault', () => {
  it('opens a snapshot written by the legacy Argon2id implementation without rewriting it', async () => {
    const file = path.join(dir, 'legacy.dcrypt');
    const options = { file, passphrase: PASSPHRASE, modulePath: MODULE_PATH };
    const vault = await Vault.open({
      ...options,
      kdf: FAST,
      deriveKey: (passphrase, salt, params) =>
        argon2id(utf8ToBytes(passphrase), salt, { ...params, dkLen: 32 }),
    });
    await vault.createItem('note', 'Legacy snapshot');
    await vault.lock();
    const original = await fs.readFile(file);

    const reopened = await Vault.open(options);
    try {
      expect((await reopened.listItems()).map((item) => item.title)).toEqual(['Legacy snapshot']);
    } finally {
      await reopened.lock();
    }
    expect(await fs.readFile(file)).toEqual(original);
  });

  it('initializes, stores, persists and reopens', async () => {
    const file = path.join(dir, 'vault.dcrypt');
    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });

    const item = await vault.createItem('login', 'GitHub');
    await vault.setField(item.id, 'username', 'username', 'octocat', false);
    await vault.setField(item.id, 'password', 'password', 'correct horse battery staple');
    await vault.addUrl(item.id, 'https://github.com');
    await vault.tagItem(item.id, 'work');

    const totp = await vault.createItem('totp', 'Example 2FA');
    await vault.setField(totp.id, 'seed', 'totp_seed', 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    expect(await vault.totpCode(totp.id)).toMatch(/^\d{6}$/);

    expect(await vault.revealField(item.id, 'password')).toBe('correct horse battery staple');
    expect((await vault.searchItems('github')).map((i) => i.id)).toContain(item.id);

    await vault.lock();
    expect(vault.isLocked).toBe(true);
    await expect(vault.listItems()).rejects.toThrow(/locked/);

    // the file on disk must not leak plaintext
    const raw = await fs.readFile(file);
    expect(raw.includes(Buffer.from('GitHub'))).toBe(false);
    expect(raw.includes(Buffer.from('octocat'))).toBe(false);

    const reopened = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    const items = await reopened.listItems();
    expect(items.map((i) => i.title).sort()).toEqual(['Example 2FA', 'GitHub']);
    const github = items.find((i) => i.title === 'GitHub')!;
    expect(await reopened.revealField(github.id, 'password')).toBe('correct horse battery staple');
    expect(await reopened.listUrls(github.id)).toEqual(['https://github.com']);
    expect((await reopened.listTags(github.id)).map((t) => t.name)).toEqual(['work']);
    const reopenedTotp = items.find((i) => i.title === 'Example 2FA')!;
    expect(await reopened.totpCode(reopenedTotp.id)).toMatch(/^\d{6}$/);
    await reopened.lock();
  });

  it('generates codes for keys containing NUL bytes', async () => {
    const file = path.join(dir, 'nul-seed.dcrypt');
    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    const item = await vault.createItem('totp', 'Zero Bytes');
    // decodes to sixteen 0x00 bytes, which cannot survive a text round-trip
    await vault.setField(item.id, 'seed', 'totp_seed', 'AAAAAAAAAAAAAAAAAAAAAAAAAA');
    expect(await vault.totpCode(item.id)).toMatch(/^\d{6}$/);
    await vault.lock();
  });

  it('rejects the wrong passphrase', async () => {
    const file = path.join(dir, 'wrong-pass.dcrypt');
    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    await vault.lock();
    await expect(
      Vault.open({ file, passphrase: 'not the passphrase', modulePath: MODULE_PATH, kdf: FAST })
    ).rejects.toThrow(WrongPassphraseError);
  });

  it('manages folders, favorites and trash', async () => {
    const file = path.join(dir, 'organize.dcrypt');
    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });

    const folder = await vault.createFolder('Work');
    const item = await vault.createItem('note', 'Meeting notes', folder.id);
    expect((await vault.listItems({ folderId: folder.id })).map((i) => i.id)).toEqual([item.id]);

    await vault.setFavorite(item.id, true);
    expect((await vault.getItem(item.id))!.favorite).toBe(true);

    await vault.trashItem(item.id);
    expect(await vault.listItems()).toHaveLength(0);
    expect((await vault.listItems({ trashed: true })).map((i) => i.id)).toEqual([item.id]);

    await vault.restoreItem(item.id);
    expect((await vault.listItems()).map((i) => i.id)).toEqual([item.id]);

    await vault.deleteItemForever(item.id);
    expect(await vault.getItem(item.id)).toBeNull();
    await vault.lock();
  });

  it('only deletes an item from Trash if it has not already been restored', async () => {
    const file = path.join(dir, 'stale-trash.dcrypt');
    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    const item = await vault.createItem('login', 'Restorable login');
    const options = { onlyTrashed: true };
    await vault.trashItem(item.id);
    await vault.restoreItem(item.id);

    await expect(vault.deleteItemForever(item.id, options)).rejects.toThrow('no longer in the trash');
    expect((await vault.getItem(item.id))?.id).toBe(item.id);

    await vault.trashItem(item.id);
    await vault.deleteItemForever(item.id, options);
    expect(await vault.getItem(item.id)).toBeNull();
    await expect(vault.deleteItemForever(item.id, options)).rejects.toThrow('no longer in the trash');
    await vault.lock();
  });

  it('changes the passphrase and re-encrypts values', async () => {
    const file = path.join(dir, 'rotate.dcrypt');
    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    const item = await vault.createItem('login', 'Rotated');
    await vault.setField(item.id, 'password', 'password', 'old-secret');

    await vault.changePassphrase('the new master passphrase');
    expect(await vault.revealField(item.id, 'password')).toBe('old-secret');
    await vault.lock();

    await expect(
      Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST })
    ).rejects.toThrow(WrongPassphraseError);

    const reopened = await Vault.open({
      file,
      passphrase: 'the new master passphrase',
      modulePath: MODULE_PATH,
      kdf: FAST,
    });
    const items = await reopened.listItems();
    expect(await reopened.revealField(items[0].id, 'password')).toBe('old-secret');
    await reopened.lock();
  });

  it('rebuilds the database and carries every row across', async () => {
    const file = path.join(dir, 'rebuild.dcrypt');
    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });

    const parent = await vault.createFolder('Personal');
    const child = await vault.createFolder('Banking', parent.id);
    const login = await vault.createItem('login', 'Bank', child.id);
    await vault.setField(login.id, 'username', 'username', 'dan', false);
    await vault.setField(login.id, 'password', 'password', 'correct horse battery staple');
    await vault.addUrl(login.id, 'https://bank.example');
    await vault.tagItem(login.id, 'money');
    await vault.setFavorite(login.id, true);
    const code = await vault.createItem('totp', 'Bank 2FA');
    const seed = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    await vault.setField(code.id, 'seed', 'totp_seed', seed);

    // the rebuild asserts the fresh database really carries the deployed schema,
    // so this passing at all rules out a deploy that quietly did nothing
    await vault.rebuild(MODULE_PATH);

    // same ids, same ciphertext, same passphrase — nothing was re-keyed
    expect((await vault.listItems()).map((item) => item.id).sort()).toEqual(
      [login.id, code.id].sort()
    );
    expect(await vault.revealField(login.id, 'password')).toBe('correct horse battery staple');
    expect(await vault.revealField(login.id, 'username')).toBe('dan');
    expect(await vault.listUrls(login.id)).toEqual(['https://bank.example']);
    expect((await vault.listTags(login.id)).map((tag) => tag.name)).toEqual(['money']);
    expect((await vault.getItem(login.id))!.favorite).toBe(true);
    expect((await vault.getItem(login.id))!.folderId).toBe(child.id);
    // the seed, not the code it produces: codes read either side of the rebuild
    // can straddle the 30s window and differ for reasons of clock, not of copy
    expect(await vault.revealField(code.id, 'seed')).toBe(seed);
    expect(await vault.totpCode(code.id)).toMatch(/^\d{6}$/);
    const folders = await vault.listFolders();
    expect(folders.find((folder) => folder.id === child.id)!.parentId).toBe(parent.id);

    await vault.lock();
    const reopened = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    expect(await reopened.revealField(login.id, 'password')).toBe('correct horse battery staple');
    await reopened.lock();
  });

  it('discards without persisting, for erase-all', async () => {
    const file = path.join(dir, 'discard.dcrypt');
    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    await vault.createItem('note', 'Written after the last save');
    await vault.discard();
    expect(vault.isLocked).toBe(true);

    const reopened = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    expect(await reopened.listItems()).toHaveLength(0);
    await reopened.lock();
  });

  it('writes overlapping saves one after another, each a whole snapshot', async () => {
    const file = path.join(dir, 'overlap.dcrypt');
    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    const saves: Promise<void>[] = [];
    for (let i = 0; i < 4; i++) {
      await vault.createItem('note', `Note ${i}`);
      saves.push(vault.save());
    }
    await Promise.all(saves);
    expect((await fs.readdir(dir)).filter((name) => name.startsWith('overlap.dcrypt.'))).toEqual([]);
    await vault.discard();

    const reopened = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    expect(await reopened.listItems()).toHaveLength(4);
    await reopened.lock();
  });

  it('records reveals in the audit log', async () => {
    const file = path.join(dir, 'audit.dcrypt');
    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    const item = await vault.createItem('login', 'Audited');
    await vault.setField(item.id, 'password', 'password', 'value');
    await vault.revealField(item.id, 'password');
    const log = await vault.auditLog(item.id);
    expect(log.map((entry) => entry.action)).toEqual(['reveal', 'set']);
    await vault.lock();
  });

  it('reuses the authenticated snapshot key and only rewrites when dirty', async () => {
    const file = path.join(dir, 'dirty.dcrypt');
    const derive = jest.fn(deriveKey);
    const options = { file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, deriveKey: derive };
    const created = await Vault.open({ ...options, kdf: FAST });
    const item = await created.createItem('login', 'Original');
    await created.setField(item.id, 'password', 'password', 'value');
    await created.lock();
    const original = await fs.readFile(file);
    const header = parseHeader(original);

    derive.mockClear();
    const clean = await Vault.open(options);
    expect(derive).toHaveBeenCalledTimes(1);
    expect(await clean.listItems()).toHaveLength(1);
    await expect(clean.revealField(item.id, 'missing')).rejects.toThrow(/not found/);
    await clean.save();
    await clean.lock();
    expect((await fs.readFile(file)).equals(original)).toBe(true);

    derive.mockClear();
    const dirty = await Vault.open({ ...options, kdf: FAST });
    await dirty.renameItem(item.id, 'Renamed');
    await dirty.lock();
    const renamed = parseHeader(await fs.readFile(file));
    expect(derive).toHaveBeenCalledTimes(1);
    expect(renamed.salt).toEqual(header.salt);
    expect(renamed.kdf).toEqual(FAST);
    expect(renamed.nonce).not.toEqual(header.nonce);

    const audited = await Vault.open(options);
    expect((await audited.getItem(item.id))?.title).toBe('Renamed');
    expect(await audited.revealField(item.id, 'password')).toBe('value');
    await audited.lock();
    expect(parseHeader(await fs.readFile(file)).nonce).not.toEqual(renamed.nonce);

    derive.mockClear();
    const nextKdf = { ...FAST, m: 9216 };
    const upgraded = await Vault.open({ ...options, kdf: nextKdf });
    expect(derive).toHaveBeenCalledTimes(2);
    expect((await upgraded.auditLog(item.id)).some(({ action }) => action === 'reveal')).toBe(true);
    await upgraded.lock();
    const next = parseHeader(await fs.readFile(file));
    expect(next.kdf).toEqual(nextKdf);
    expect(next.salt).not.toEqual(header.salt);

    derive.mockClear();
    await expect(Vault.open({ ...options, passphrase: 'wrong' })).rejects.toThrow(WrongPassphraseError);
    expect(derive).toHaveBeenCalledTimes(1);
    await expect(derive.mock.results[0].value).resolves.toEqual(new Uint8Array(32));
  });

  it('caches TOTP inputs for ticks, invalidates on edits, and clears inputs on lock', async () => {
    const file = path.join(dir, 'totp-cache.dcrypt');
    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    const cache = vault as unknown as { totpProfiles: Promise<{ seed: Uint8Array }[]> | null };
    const login = await vault.createItem('login', 'Account');
    expect(await vault.displayTotpCodes()).toEqual([]);
    await vault.setField(login.id, 'seed', 'totp_seed', 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    await vault.setField(login.id, 'digits', 'text', '8');

    const audit = await vault.auditLog(login.id);
    expect(await vault.displayTotpCodes(login.id, 59)).toMatchObject([
      { item: { id: login.id }, code: '94287082', period: 30, remaining: 1 },
    ]);
    const cached = cache.totpProfiles!;
    expect(await vault.displayTotpCodes(undefined, 60)).toMatchObject([
      { code: '37359152', remaining: 30 },
    ]);
    expect(cache.totpProfiles).toBe(cached);
    expect(await vault.auditLog(login.id)).toEqual(audit);

    const [{ seed: oldSeed }] = await cached;
    await vault.setField(login.id, 'period', 'text', '60');
    expect(oldSeed.every((byte) => byte === 0)).toBe(true);
    expect(await vault.displayTotpCodes(undefined, 60)).toMatchObject([
      { code: '94287082', period: 60, remaining: 60 },
    ]);
    expect(cache.totpProfiles).not.toBe(cached);
    const [{ seed }] = await cache.totpProfiles!;
    await vault.lock();
    expect(cache.totpProfiles).toBeNull();
    expect(seed.every((byte) => byte === 0)).toBe(true);
    await expect(vault.displayTotpCodes()).rejects.toThrow('vault is locked');
  });

  it('keeps showing valid TOTP codes when another setup key is malformed or trashed', async () => {
    const file = path.join(dir, 'totp-malformed.dcrypt');
    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    try {
      const valid = await vault.createItem('totp', 'Valid');
      const malformed = await vault.createItem('totp', 'Malformed');
      await vault.setField(valid.id, 'seed', 'totp_seed', 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
      await vault.setField(malformed.id, 'seed', 'totp_seed', 'invalid!key');

      const expected = [{ item: { id: valid.id }, code: '287082' }];
      expect(await vault.displayTotpCodes(undefined, 59)).toMatchObject(expected);
      expect(await vault.displayTotpCodes(valid.id, 59)).toMatchObject(expected);
      expect(await vault.displayTotpCodes(malformed.id, 59)).toEqual([]);

      await vault.setField(malformed.id, 'seed', 'totp_seed', 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
      await vault.setField(malformed.id, 'digits', 'text', '10');
      expect(await vault.displayTotpCodes(undefined, 59)).toMatchObject(expected);

      await vault.setField(malformed.id, 'seed', 'totp_seed', 'invalid!key');
      await vault.trashItem(malformed.id);
      expect(await vault.displayTotpCodes(undefined, 59)).toMatchObject(expected);
      await vault.trashItem(valid.id);
      expect(await vault.displayTotpCodes(undefined, 59)).toEqual([]);
      expect(await vault.displayTotpCodes(valid.id, 59)).toMatchObject(expected);
    } finally {
      await vault.discard();
    }
  });

  it('reveals only opted-in items to agents, and audits who asked', async () => {
    const file = path.join(dir, 'agents.dcrypt');
    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    const item = await vault.createItem('api_key', 'GitHub token');
    await vault.setField(item.id, 'token', 'token', 'ghp_example');

    await expect(vault.revealFieldForAgent(item.id, 'token', 'Claude Code', true)).rejects.toThrow(
      /not shared with agents/
    );

    expect(await vault.agentAccessOf(item.id)).toBe('never');
    await vault.setAgentAccess(item.id, 'ask');
    expect(await vault.agentAccess()).toEqual([{ itemId: item.id, level: 'ask' }]);
    expect(await vault.agentAccessOf(item.id)).toBe('ask');
    expect(await vault.revealFieldForAgent(item.id, 'token', 'Claude Code', true)).toBe('ghp_example');
    const log = await vault.auditLog(item.id);
    expect(log[0]).toMatchObject({ action: 'agent_reveal', actor: 'Claude Code', fieldName: 'token' });

    await vault.trashItem(item.id);
    expect(await vault.agentAccess()).toEqual([]);
    expect(await vault.agentAccessOf(item.id)).toBe('never');
    await vault.restoreItem(item.id);

    await vault.setAgentAccess(item.id, 'never');
    await expect(vault.revealFieldForAgent(item.id, 'token', 'Claude Code', true)).rejects.toThrow(
      /not shared with agents/
    );
    await vault.lock();
  });

  it('keeps three levels of agent access, and records which one applied to each reveal', async () => {
    const file = path.join(dir, 'levels.dcrypt');
    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    const item = await vault.createItem('api_key', 'CI token');
    await vault.setField(item.id, 'token', 'token', 'tok');

    await vault.setAgentAccess(item.id, 'allow');
    expect(await vault.agentAccess()).toEqual([{ itemId: item.id, level: 'allow' }]);
    await vault.revealFieldForAgent(item.id, 'token', 'Codex', false);
    await vault.setAgentAccess(item.id, 'ask');
    await expect(vault.revealFieldForAgent(item.id, 'token', 'Codex', false)).rejects.toThrow(/approval/);
    await vault.revealFieldForAgent(item.id, 'token', 'Codex', true);
    // setting the level it already has is not a change, and leaves no entry
    await vault.setAgentAccess(item.id, 'ask');
    await vault.setAgentAccess(item.id, 'never');

    const actions = (await vault.auditLog(item.id)).map((entry) => entry.action).reverse();
    expect(actions.filter((action) => action.startsWith('agent_'))).toEqual([
      'agent_allow',
      'agent_reveal_allowed',
      'agent_share',
      'agent_reveal',
      'agent_unshare',
    ]);
    await expect(vault.setAgentAccess(item.id, 'always' as never)).rejects.toThrow(/unknown agent access/);
    await vault.lock();
  });

  it('upgrades a vault that predates agent access, and keeps it across a rebuild', async () => {
    const file = path.join(dir, 'old.dcrypt');
    const old = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    const item = await old.createItem('api_key', 'Old token');
    await old.setField(item.id, 'token', 'token', 'tok-old');
    // make the snapshot look like one written before the change existed
    const db = (old as unknown as { db: { exec(sql: string): Promise<unknown> } }).db;
    await db.exec(`
      DROP FUNCTION dcrypt_vault.agent_reveal_field(uuid, text, text, text, boolean);
      ALTER TABLE dcrypt_vault.audit_log DROP COLUMN actor;
      DROP TABLE dcrypt_vault.agent_access;
    `);
    await old.lock();

    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    await vault.setAgentAccess(item.id, 'allow');
    expect(await vault.revealFieldForAgent(item.id, 'token', 'Codex', false)).toBe('tok-old');

    await vault.rebuild(MODULE_PATH);
    expect(await vault.agentAccess()).toEqual([{ itemId: item.id, level: 'allow' }]);
    const log = await vault.auditLog(item.id);
    expect(log.find((entry) => entry.action === 'agent_reveal_allowed')?.actor).toBe('Codex');
    await vault.lock();
  });

  it('gives a vault whose agent table has no level the column, with every item at "ask"', async () => {
    const file = path.join(dir, 'no-level.dcrypt');
    const old = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    const item = await old.createItem('api_key', 'Shared before levels');
    await old.setField(item.id, 'token', 'token', 'tok');
    await old.setAgentAccess(item.id, 'ask');
    const db = (old as unknown as { db: { exec(sql: string): Promise<unknown> } }).db;
    await db.exec('ALTER TABLE dcrypt_vault.agent_access DROP COLUMN level');
    await old.lock();

    const vault = await Vault.open({ file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST });
    expect(await vault.agentAccess()).toEqual([{ itemId: item.id, level: 'ask' }]);
    await vault.setAgentAccess(item.id, 'allow');
    expect(await vault.agentAccessOf(item.id)).toBe('allow');
    await vault.lock();
  });

  it('writes agent access changes and agent reveals to disk with nothing else edited', async () => {
    const file = path.join(dir, 'agent-dirty.dcrypt');
    const options = { file, passphrase: PASSPHRASE, modulePath: MODULE_PATH, kdf: FAST };
    const vault = await Vault.open(options);
    const item = await vault.createItem('api_key', 'Token');
    await vault.setField(item.id, 'token', 'token', 'tok');
    await vault.save();

    await vault.setAgentAccess(item.id, 'ask');
    await vault.save();
    const shared = await fs.readFile(file);
    await vault.revealFieldForAgent(item.id, 'token', 'Codex', true);
    await vault.save();
    expect((await fs.readFile(file)).equals(shared)).toBe(false);
    // discard, not lock: only what save() wrote may be there afterwards
    await vault.discard();

    const revealed = await Vault.open(options);
    expect(await revealed.agentAccessOf(item.id)).toBe('ask');
    expect((await revealed.auditLog(item.id))[0]).toMatchObject({ action: 'agent_reveal', actor: 'Codex' });
    await revealed.setAgentAccess(item.id, 'never');
    await revealed.save();
    await revealed.discard();

    const revoked = await Vault.open(options);
    expect(await revoked.agentAccessOf(item.id)).toBe('never');
    await expect(revoked.revealFieldForAgent(item.id, 'token', 'Codex', true)).rejects.toThrow(/not shared with agents/);
    await revoked.discard();
  });
});
