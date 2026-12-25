import { generateIdentity, recipientToString } from '@decryption/keys';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import * as path from 'path';

import {
  DEFAULT_VAULT,
  formatVaultTarget,
  formatWriterPublicKey,
  generateWriterKey,
  openSealedItem,
  parseSealedEnvelopes,
  parseVaultTarget,
  parseWriterPrivateKey,
  parseWriterPublicKey,
  SealedItemEnvelope,
  SealedItemError,
  sealItem,
  serializeWriterKey,
  Vault,
  VaultPublicTarget,
  VaultStore,
  verifyEnvelopeSignature,
  writerKeyId,
} from '../src';

const MODULE_PATH = path.resolve(__dirname, '../../../pgpm-modules/dcrypt-vault');
const FAST = { t: 1, m: 8192, p: 1 };
const PASS = 'correct horse battery staple';
const PASS_B = 'another strong vault passphrase';

const scratch = () => mkdtempSync(path.join(tmpdir(), 'dcrypt-sealed-'));

const flipBase64 = (b64: string): string => {
  const buf = Buffer.from(b64, 'base64');
  buf[buf.length - 1] ^= 0xff;
  return buf.toString('base64');
};

describe('sealed item envelope primitives', () => {
  test('seals and opens with both VaultPublicTarget object and compact target string', () => {
    const id = generateIdentity();
    const target: VaultPublicTarget = {
      version: 1,
      vault_id: '0123456789abcdef0123456789abcdef',
      vault_pub: recipientToString(id.publicKey),
    };
    const compact = formatVaultTarget(target);
    expect(parseVaultTarget(compact)).toEqual(target);

    const payload = {
      title: 'SSH prod',
      kind: 'login' as const,
      fields: [
        { name: 'username', purpose: 'username' as const, value: 'ubuntu', concealed: false },
        { name: 'password', purpose: 'password' as const, value: 's3cr3t!' },
      ],
      tags: ['prod', 'ssh'],
      urls: ['ssh://prod.example.com'],
    };

    const env1 = sealItem(payload, target);
    const env2 = sealItem(payload, compact);
    expect(env1.nonce).not.toBe(env2.nonce);
    expect(env1.payload.ciphertext).not.toBe(env2.payload.ciphertext);

    const opened = openSealedItem(env1, id, target.vault_id);
    expect(opened.title).toBe('SSH prod');
    expect(opened.fields).toHaveLength(2);
    expect(opened.fields[1].value).toBe('s3cr3t!');
    expect(opened.tags).toEqual(['prod', 'ssh']);
    expect(opened.urls).toEqual(['ssh://prod.example.com']);
  });

  test('rejects wrong-vault packet and tampered ciphertext or AAD', () => {
    const id = generateIdentity();
    const target: VaultPublicTarget = {
      version: 1,
      vault_id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      vault_pub: recipientToString(id.publicKey),
    };
    const env = sealItem(
      {
        title: 'API Token',
        kind: 'api_key',
        fields: [{ name: 'token', purpose: 'token', value: 'tok_live_123' }],
      },
      target
    );

    expect(() => openSealedItem(env, id, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb')).toThrow(
      SealedItemError
    );

    const tamperedCt: SealedItemEnvelope = {
      ...env,
      payload: { ...env.payload, ciphertext: flipBase64(env.payload.ciphertext) },
    };
    expect(() => openSealedItem(tamperedCt, id, target.vault_id)).toThrow(SealedItemError);

    const tamperedAad: SealedItemEnvelope = {
      ...env,
      nonce: '00'.repeat(16),
    };
    expect(() => openSealedItem(tamperedAad, id, target.vault_id)).toThrow(SealedItemError);
  });

  test('signs and verifies envelopes with Ed25519 writer keys', () => {
    const id = generateIdentity();
    const target: VaultPublicTarget = {
      version: 1,
      vault_id: '11223344556677889900aabbccddeeff',
      vault_pub: recipientToString(id.publicKey),
    };
    const writer = generateWriterKey();
    const stored = serializeWriterKey(writer, 'agent-laptop');
    expect(parseWriterPrivateKey(JSON.stringify(stored)).keyId).toBe(writer.keyId);
    expect(writerKeyId(parseWriterPublicKey(formatWriterPublicKey(writer.publicKey)))).toBe(
      writer.keyId
    );

    const env = sealItem(
      {
        title: 'Signed Secret',
        kind: 'api_key',
        fields: [{ name: 'api_key', purpose: 'token', value: 'sk_123' }],
      },
      target,
      { writerPrivateKey: writer.privateKey }
    );
    expect(env.sender_key_id).toBe(writer.keyId);
    expect(verifyEnvelopeSignature(env, writer.publicKey)).toBe(true);

    const badSig: SealedItemEnvelope = { ...env, sender_sig: flipBase64(env.sender_sig!) };
    expect(verifyEnvelopeSignature(badSig, writer.publicKey)).toBe(false);

    const badMeta: SealedItemEnvelope = { ...env, item_id: 'forged-id' };
    expect(verifyEnvelopeSignature(badMeta, writer.publicKey)).toBe(false);

    const otherWriter = generateWriterKey();
    expect(verifyEnvelopeSignature(env, otherWriter.publicKey)).toBe(false);
  });

  test('parseSealedEnvelopes supports single envelope, batch, and array', () => {
    const id = generateIdentity();
    const target: VaultPublicTarget = {
      version: 1,
      vault_id: 'fedcba9876543210fedcba9876543210',
      vault_pub: recipientToString(id.publicKey),
    };
    const e1 = sealItem(
      { title: 'One', kind: 'note', fields: [{ name: 'k', purpose: 'text', value: '1' }] },
      target
    );
    const e2 = sealItem(
      { title: 'Two', kind: 'note', fields: [{ name: 'k', purpose: 'text', value: '2' }] },
      target
    );

    expect(parseSealedEnvelopes(JSON.stringify(e1))).toHaveLength(1);
    expect(parseSealedEnvelopes(JSON.stringify([e1, e2]))).toHaveLength(2);
    expect(
      parseSealedEnvelopes(JSON.stringify({ dcrypt_sealed_batch: 1, items: [e1, e2] }))
    ).toHaveLength(2);
    expect(() => parseSealedEnvelopes('not-json')).toThrow(SealedItemError);
  });
});

describe('Vault & VaultStore sealed drop-in security regressions', () => {
  jest.setTimeout(120_000);

  let dir: string;
  let dirB: string;

  beforeEach(() => {
    dir = scratch();
    dirB = scratch();
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
    rmSync(dirB, { recursive: true, force: true });
  });

  test('local drop without master password absorbs on unlock and prevents replay & silent overwrite', async () => {
    const store = new VaultStore({ dir, modulePath: MODULE_PATH });

    const initial = await Vault.open({
      file: store.file(DEFAULT_VAULT),
      passphrase: PASS,
      modulePath: MODULE_PATH,
      kdf: FAST,
    });
    const pubTarget = await initial.getPublicTarget(DEFAULT_VAULT);
    store.writePublicTarget(DEFAULT_VAULT, pubTarget);
    const existing = await initial.createItem('login', 'GitHub');
    await initial.setField(existing.id, 'password', 'password', 'original-secret');
    // this vault chose to take unsigned drops straight in; by default they wait to be approved
    await initial.setUnsignedDropPolicy('inbox');
    await initial.save();
    await initial.lock();

    const readBack = store.readPublicTarget(DEFAULT_VAULT)!;
    expect(readBack.vault_id).toBe(pubTarget.vault_id);
    expect(readBack.vault_pub).toBe(pubTarget.vault_pub);

    const env = sealItem(
      {
        title: 'GitHub',
        kind: 'login',
        fields: [
          { name: 'username', purpose: 'username', value: 'bot', concealed: false },
          { name: 'password', purpose: 'password', value: 'dropped-secret' },
        ],
        tags: ['cli'],
      },
      readBack
    );
    const dropPath = store.dropSealed(DEFAULT_VAULT, env);
    expect(existsSync(dropPath)).toBe(true);

    const reopened = await store.openUnlocked(DEFAULT_VAULT, { secret: PASS, kdf: FAST });
    expect(existsSync(dropPath)).toBe(false);

    // Original item MUST NOT have been overwritten
    expect(await reopened.revealField(existing.id, 'password')).toBe('original-secret');

    // Dropped item absorbed as versioned copy with inbox tag
    const items = await reopened.listItems();
    const dropped = items.find((i) => i.title === 'GitHub (drop 1)');
    expect(dropped).toBeDefined();
    expect(await reopened.revealField(dropped!.id, 'password')).toBe('dropped-secret');
    const tags = await reopened.listTags(dropped!.id);
    expect(tags.map((t) => t.name)).toEqual(expect.arrayContaining(['cli', 'Inbox']));

    // Replay MUST fail immediately
    await expect(reopened.absorbSealedItem(env)).rejects.toMatchObject({ code: 'replay' });
    await reopened.lock();

    // Replay MUST still fail after vault reopen (seen_nonces persisted)
    const reopenedAgain = await Vault.open({
      file: store.file(DEFAULT_VAULT),
      passphrase: PASS,
      modulePath: MODULE_PATH,
      kdf: FAST,
    });
    await expect(reopenedAgain.absorbSealedItem(env)).rejects.toMatchObject({ code: 'replay' });
    await reopenedAgain.lock();
  });

  test('rejects wrong-vault packet, tampered ciphertext, unauthorized writer, and revoked writer', async () => {
    const storeA = new VaultStore({ dir, modulePath: MODULE_PATH });
    const storeB = new VaultStore({ dir: dirB, modulePath: MODULE_PATH });

    const vaultA = await Vault.open({
      file: storeA.file(DEFAULT_VAULT),
      passphrase: PASS,
      modulePath: MODULE_PATH,
      kdf: FAST,
    });
    const targetA = await vaultA.getPublicTarget(DEFAULT_VAULT);
    storeA.writePublicTarget(DEFAULT_VAULT, targetA);

    const vaultB = await Vault.open({
      file: storeB.file(DEFAULT_VAULT),
      passphrase: PASS_B,
      modulePath: MODULE_PATH,
      kdf: FAST,
    });
    const targetB = await vaultB.getPublicTarget(DEFAULT_VAULT);
    await vaultB.lock();

    // 1. Wrong-vault packet
    const wrongVaultEnv = sealItem(
      {
        title: 'Wrong Vault',
        kind: 'api_key',
        fields: [{ name: 'k', purpose: 'token', value: 'v' }],
      },
      targetB
    );
    await expect(vaultA.absorbSealedItem(wrongVaultEnv)).rejects.toMatchObject({
      code: 'wrong_vault',
    });

    // 2. Tampered ciphertext
    const validEnv = sealItem(
      {
        title: 'Tampered',
        kind: 'api_key',
        fields: [{ name: 'k', purpose: 'token', value: 'v' }],
      },
      targetA
    );
    const tamperedEnv: SealedItemEnvelope = {
      ...validEnv,
      payload: { ...validEnv.payload, ciphertext: flipBase64(validEnv.payload.ciphertext) },
    };
    await expect(vaultA.absorbSealedItem(tamperedEnv)).rejects.toMatchObject({
      code: 'tampered',
    });

    // 3. Unauthorized writer
    const unknownWriter = generateWriterKey();
    const unauthorizedEnv = sealItem(
      {
        title: 'Unauthorized',
        kind: 'api_key',
        fields: [{ name: 'k', purpose: 'token', value: 'v' }],
      },
      targetA,
      { writerPrivateKey: unknownWriter.privateKey }
    );
    await expect(vaultA.absorbSealedItem(unauthorizedEnv)).rejects.toMatchObject({
      code: 'unauthorized_writer',
    });

    // 4. Registered trusted writer auto-absorbs without inbox/unverified tags
    const trustedWriter = generateWriterKey();
    const registered = await vaultA.addTrustedWriter(
      formatWriterPublicKey(trustedWriter.publicKey),
      'ci-agent'
    );
    expect(registered.keyId).toBe(trustedWriter.keyId);

    const signedEnv = sealItem(
      {
        title: 'Trusted Secret',
        kind: 'api_key',
        fields: [{ name: 'token', purpose: 'token', value: 'tok_ok' }],
      },
      targetA,
      { writerPrivateKey: trustedWriter.privateKey }
    );
    const absorbed = await vaultA.absorbSealedItem(signedEnv);
    expect(absorbed.status).toBe('absorbed');
    if (absorbed.status === 'absorbed') {
      expect(absorbed.trusted).toBe(true);
      expect(absorbed.writerLabel).toBe('ci-agent');
      const tags = await vaultA.listTags(absorbed.item.id);
      expect(tags.map((t) => t.name)).not.toContain('Inbox');
    }

    // 5. Forged signature claiming the registered writer's key_id
    const forgedSig = sealItem(
      {
        title: 'Forged',
        kind: 'api_key',
        fields: [{ name: 'token', purpose: 'token', value: 'bad' }],
      },
      targetA,
      { writerPrivateKey: trustedWriter.privateKey }
    );
    forgedSig.sender_sig = flipBase64(forgedSig.sender_sig!);
    await expect(vaultA.absorbSealedItem(forgedSig)).rejects.toMatchObject({
      code: 'invalid_signature',
    });

    // 6. Revoking trusted writer rejects subsequent drops
    expect(await vaultA.removeTrustedWriter('ci-agent')).toBe(true);
    const postRevokeEnv = sealItem(
      {
        title: 'After Revoke',
        kind: 'api_key',
        fields: [{ name: 'token', purpose: 'token', value: 'no' }],
      },
      targetA,
      { writerPrivateKey: trustedWriter.privateKey }
    );
    await expect(vaultA.absorbSealedItem(postRevokeEnv)).rejects.toMatchObject({
      code: 'unauthorized_writer',
    });

    // 7. dropSealed rejects wrong-vault packets up front, and dropbox quarantines rogue files into rejected/
    expect(() => storeA.dropSealed(DEFAULT_VAULT, wrongVaultEnv)).toThrow(/targets vault/);
    const dropDir = storeA.dropboxDir(DEFAULT_VAULT);
    mkdirSync(dropDir, { recursive: true });
    writeFileSync(path.join(dropDir, 'rogue.sealed.json'), JSON.stringify(wrongVaultEnv));
    const report = await storeA.drainDropbox(DEFAULT_VAULT, vaultA);
    expect(report.rejected).toHaveLength(1);
    const rejectedDir = path.join(dropDir, 'rejected');
    expect(readdirSync(rejectedDir)).toHaveLength(1);

    await vaultA.lock();
  });

  test('enforces unsigned drop policies (approve / reject) and seal-key rotation', async () => {
    const store = new VaultStore({ dir, modulePath: MODULE_PATH });
    const vault = await Vault.open({
      file: store.file(DEFAULT_VAULT),
      passphrase: PASS,
      modulePath: MODULE_PATH,
      kdf: FAST,
    });
    const target1 = await vault.getPublicTarget(DEFAULT_VAULT);

    // Policy: approve -> queues in sealed_items without creating a vault item yet
    await vault.setUnsignedDropPolicy('approve');
    const pendingEnv = sealItem(
      {
        title: 'Needs Approval',
        kind: 'login',
        fields: [{ name: 'secret', purpose: 'password', value: 'p@ss' }],
      },
      target1
    );
    const pendingRes = await vault.absorbSealedItem(pendingEnv);
    expect(pendingRes.status).toBe('pending');
    expect((await vault.listItems()).find((i) => i.title === 'Needs Approval')).toBeUndefined();

    const pendingList = await vault.listPendingSealedItems();
    expect(pendingList).toHaveLength(1);
    const approved = await vault.approvePendingSealedItem(pendingList[0].id);
    expect(approved.item.title).toBe('Needs Approval');
    expect(await vault.revealField(approved.item.id, 'secret')).toBe('p@ss');
    expect(await vault.listPendingSealedItems()).toHaveLength(0);

    // Reject pending item deletes it without creating a vault item
    const pendingEnv2 = sealItem(
      {
        title: 'Will Reject',
        kind: 'login',
        fields: [{ name: 'secret', purpose: 'password', value: 'nope' }],
      },
      target1
    );
    const pendingRes2 = await vault.absorbSealedItem(pendingEnv2);
    expect(pendingRes2.status).toBe('pending');
    if (pendingRes2.status === 'pending') {
      await vault.rejectPendingSealedItem(pendingRes2.sealedItemId);
    }
    expect(await vault.listPendingSealedItems()).toHaveLength(0);
    expect((await vault.listItems()).find((i) => i.title === 'Will Reject')).toBeUndefined();

    // Policy: reject -> rejects unsigned drops immediately
    await vault.setUnsignedDropPolicy('reject');
    const unsignedEnv = sealItem(
      {
        title: 'Blocked',
        kind: 'login',
        fields: [{ name: 'secret', purpose: 'password', value: 'no' }],
      },
      target1
    );
    await expect(vault.absorbSealedItem(unsignedEnv)).rejects.toMatchObject({
      code: 'unsigned_rejected',
    });

    // Seal key rotation: vault_id preserved, vault_pub rotated, old packets fail, new succeed
    await vault.setUnsignedDropPolicy('inbox');
    const target2 = await vault.rotateSealKey(DEFAULT_VAULT);
    expect(target2.vault_id).toBe(target1.vault_id);
    expect(target2.vault_pub).not.toBe(target1.vault_pub);

    const oldKeyEnv = sealItem(
      { title: 'Old Key', kind: 'note', fields: [{ name: 'k', purpose: 'text', value: 'old' }] },
      target1
    );
    await expect(vault.absorbSealedItem(oldKeyEnv)).rejects.toMatchObject({
      code: 'tampered',
    });

    const newKeyEnv = sealItem(
      { title: 'New Key', kind: 'note', fields: [{ name: 'k', purpose: 'text', value: 'new' }] },
      target2
    );
    const newRes = await vault.absorbSealedItem(newKeyEnv);
    expect(newRes.status).toBe('absorbed');

    await vault.lock();
  });
});
