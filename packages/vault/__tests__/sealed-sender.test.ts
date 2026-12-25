import { ed25519 } from '@decryption/curves/ed25519';
import { sha256 } from '@decryption/hashes/sha2';
import { bytesToHex, randomBytes, utf8ToBytes } from '@decryption/hashes/utils';
import { generateIdentity, identityFromPrivateKey, recipientToString, sealTo } from '@decryption/keys';
import { mkdtempSync, readFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import * as path from 'path';

import {
  DEFAULT_VAULT,
  formatWriterPublicKey,
  generateWriterKey,
  openSealedItem,
  SealedItemEnvelope,
  SealedItemPayload,
  sealItem,
  unsealItem,
  Vault,
  VaultPublicTarget,
  VaultStore,
  verifyEnvelopeSignature,
  writerKeyFromPrivate,
  WriterKeyPair,
} from '../src';

const MODULE_PATH = path.resolve(__dirname, '../../../pgpm-modules/dcrypt-vault');
const FAST = { t: 1, m: 8192, p: 1 };

const ITEM: SealedItemPayload = {
  kind: 'api_key',
  title: 'Example service',
  fields: [{ name: 'token', value: 'example-token' }],
};

/** The same envelope with the signature of `writer` in place of whatever it carried. */
const signedBy = (envelope: SealedItemEnvelope, writer: WriterKeyPair): SealedItemEnvelope => {
  const digest = sha256(
    utf8ToBytes(
      JSON.stringify([
        envelope.dcrypt_sealed_item,
        envelope.vault_id,
        envelope.item_id,
        envelope.nonce,
        envelope.created_at,
        envelope.payload.stanzas,
        envelope.payload.ciphertext,
        writer.keyId,
      ])
    )
  );
  return { ...envelope, sender_key_id: writer.keyId, sender_sig: bytesToHex(ed25519.sign(digest, writer.privateKey)) };
};

const unsigned = (envelope: SealedItemEnvelope): SealedItemEnvelope => {
  const rest = { ...envelope };
  delete rest.sender_key_id;
  delete rest.sender_sig;
  return rest;
};

/** A drop as the release before this one sealed it: the sender is no part of what is sealed. */
const sealVersion1 = (target: VaultPublicTarget, writer?: WriterKeyPair): SealedItemEnvelope => {
  const item_id = bytesToHex(randomBytes(16));
  const nonce = bytesToHex(randomBytes(24));
  const created_at = new Date().toISOString();
  const envelope: SealedItemEnvelope = {
    dcrypt_sealed_item: 1,
    vault_id: target.vault_id,
    item_id,
    nonce,
    created_at,
    payload: sealTo(
      JSON.stringify(ITEM),
      [target.vault_pub],
      `dcrypt-sealed-item:v1:${target.vault_id}:${item_id}:${nonce}:${created_at}`
    ),
  };
  return writer ? signedBy(envelope, writer) : envelope;
};

describe('the sender of a sealed drop', () => {
  const vault = generateIdentity();
  const target: VaultPublicTarget = {
    version: 1,
    vault_id: 'test-vault-0001',
    vault_pub: recipientToString(vault.publicKey),
  };
  const writer = generateWriterKey();
  const other = generateWriterKey();

  it('is part of what is sealed: the drop names its writer inside', () => {
    const envelope = sealItem(ITEM, target, { writerPrivateKey: writer.privateKey });
    expect(envelope.dcrypt_sealed_item).toBe(2);
    expect(verifyEnvelopeSignature(envelope, writer.publicKey)).toBe(true);
    const opened = unsealItem(envelope, vault, target.vault_id);
    expect(opened.payload).toEqual(ITEM);
    expect(formatWriterPublicKey(opened.writerPublicKey!)).toBe(formatWriterPublicKey(writer.publicKey));
    expect(unsealItem(sealItem(ITEM, target), vault, target.vault_id).writerPublicKey).toBeNull();
  });

  it('cannot be taken off, added or swapped: the drop no longer opens', () => {
    const signed = sealItem(ITEM, target, { writerPrivateKey: writer.privateKey });
    const stripped = unsigned(signed);
    const swapped = signedBy(unsigned(signed), other);
    const added = signedBy(sealItem(ITEM, target), other);
    // the swapped and the added signatures are valid signatures by the other writer
    expect(verifyEnvelopeSignature(swapped, other.publicKey)).toBe(true);
    expect(verifyEnvelopeSignature(added, other.publicKey)).toBe(true);
    for (const forged of [stripped, swapped, added]) {
      expect(() => openSealedItem(forged, vault, target.vault_id)).toThrow(
        expect.objectContaining({ code: 'tampered' })
      );
    }
    expect(openSealedItem(signed, vault, target.vault_id)).toEqual(ITEM);
  });

  it('has to be the writer the sealed payload names', () => {
    const header = {
      dcrypt_sealed_item: 2 as const,
      vault_id: target.vault_id,
      item_id: '33'.repeat(16),
      nonce: 'c3'.repeat(24),
      created_at: '2026-01-01T00:00:00.000Z',
    };
    const aad = (senderKeyId: string | null): string =>
      JSON.stringify(['dcrypt-sealed-item', 2, header.vault_id, header.item_id, header.nonce, header.created_at, senderKeyId]);
    const seal = (inside: object, senderKeyId: string | null): SealedItemEnvelope => ({
      ...header,
      ...(senderKeyId ? { sender_key_id: senderKeyId } : {}),
      payload: sealTo(JSON.stringify(inside), [target.vault_pub], aad(senderKeyId)),
    });
    const named = (pair: WriterKeyPair) => ({ ...ITEM, writer: formatWriterPublicKey(pair.publicKey) });

    expect(() => openSealedItem(seal(named(other), writer.keyId), vault, target.vault_id)).toThrow(
      /names a different writer/
    );
    expect(() => openSealedItem(seal(ITEM, writer.keyId), vault, target.vault_id)).toThrow(
      /does not name the writer/
    );
    expect(() => openSealedItem(seal(named(writer), null), vault, target.vault_id)).toThrow(
      /names a writer but its envelope carries none/
    );
    expect(openSealedItem(seal(named(writer), writer.keyId), vault, target.vault_id)).toEqual(ITEM);
  });
});

describe('a drop sealed by the release before the sender was bound', () => {
  // Fixed test-only keys: the fixture was written by that release.
  const fixture = JSON.parse(readFileSync(path.join(__dirname, '__fixtures__', 'sealed-v1.json'), 'utf8')) as {
    target: VaultPublicTarget;
    unsigned: SealedItemEnvelope;
    signed: SealedItemEnvelope;
  };
  const vault = identityFromPrivateKey(new Uint8Array(32).fill(4));
  const writer = writerKeyFromPrivate(new Uint8Array(32).fill(3));

  it('still opens, signed or not, and its signature still verifies', () => {
    expect(fixture.unsigned.dcrypt_sealed_item).toBe(1);
    expect(openSealedItem(fixture.unsigned, vault, fixture.target.vault_id)).toEqual(ITEM);
    expect(openSealedItem(fixture.signed, vault, fixture.target.vault_id)).toEqual(ITEM);
    expect(verifyEnvelopeSignature(fixture.signed, writer.publicKey)).toBe(true);
    expect(unsealItem(fixture.signed, vault, fixture.target.vault_id).writerPublicKey).toBeNull();
  });

  it('does not notice its signature being taken off, which the new version does', () => {
    // Control: the same edit that stops a version 2 drop from opening goes through here.
    expect(openSealedItem(unsigned(fixture.signed), vault, fixture.target.vault_id)).toEqual(ITEM);
  });

  it('cannot be passed off as a version 2 drop, nor the other way round', () => {
    expect(() => openSealedItem({ ...fixture.signed, dcrypt_sealed_item: 2 }, vault, fixture.target.vault_id)).toThrow(
      expect.objectContaining({ code: 'tampered' })
    );
    const current = sealItem(ITEM, fixture.target);
    expect(() => openSealedItem({ ...current, dcrypt_sealed_item: 1 }, vault, fixture.target.vault_id)).toThrow(
      expect.objectContaining({ code: 'tampered' })
    );
  });
});

describe('a vault taking sealed drops', () => {
  jest.setTimeout(120_000);
  let dir: string;
  let vault: Vault;
  let target: VaultPublicTarget;

  beforeEach(async () => {
    dir = mkdtempSync(path.join(tmpdir(), 'dcrypt-sender-'));
    const store = new VaultStore({ dir, modulePath: MODULE_PATH });
    vault = await Vault.open({
      file: store.file(DEFAULT_VAULT),
      passphrase: 'a passphrase for tests',
      modulePath: MODULE_PATH,
      kdf: FAST,
    });
    target = await vault.getPublicTarget(DEFAULT_VAULT);
  });

  afterEach(async () => {
    await vault.discard();
    rmSync(dir, { recursive: true, force: true });
  });

  it('holds an unsigned drop for approval unless the vault chose otherwise', async () => {
    expect(await vault.getUnsignedDropPolicy()).toBe('approve');
    const result = await vault.absorbSealedItem(sealItem(ITEM, target));
    expect(result.status).toBe('pending');
    expect(await vault.listItems()).toHaveLength(0);
    const [pending] = await vault.listPendingSealedItems();
    expect(pending.title).toBe('Example service');
    await vault.approvePendingSealedItem(pending.id);
    expect((await vault.listItems()).map((item) => item.title)).toEqual(['Example service']);
  });

  it('refuses a trusted writer’s drop whose signature was taken off, and still takes the real one', async () => {
    const writer = generateWriterKey();
    await vault.addTrustedWriter(formatWriterPublicKey(writer.publicKey), 'ci');
    const signed = sealItem(ITEM, target, { writerPrivateKey: writer.privateKey });

    await expect(vault.absorbSealedItem(unsigned(signed))).rejects.toMatchObject({ code: 'tampered' });
    expect(await vault.listPendingSealedItems()).toHaveLength(0);
    expect(await vault.listItems()).toHaveLength(0);

    const result = await vault.absorbSealedItem(signed);
    expect(result).toMatchObject({ status: 'absorbed', trusted: true, writerLabel: 'ci' });
  });

  it('refuses a drop one trusted writer signed over another’s sealed payload', async () => {
    const first = generateWriterKey();
    const second = generateWriterKey();
    await vault.addTrustedWriter(formatWriterPublicKey(first.publicKey), 'ci');
    await vault.addTrustedWriter(formatWriterPublicKey(second.publicKey), 'deploy');
    const signed = sealItem(ITEM, target, { writerPrivateKey: first.privateKey });
    const swapped = signedBy(unsigned(signed), second);
    expect(verifyEnvelopeSignature(swapped, second.publicKey)).toBe(true);

    await expect(vault.absorbSealedItem(swapped)).rejects.toMatchObject({ code: 'tampered' });
    expect(await vault.listItems()).toHaveLength(0);
  });

  it('still takes version 1 drops: from a trusted writer directly, unsigned ones for approval', async () => {
    const writer = generateWriterKey();
    await vault.addTrustedWriter(formatWriterPublicKey(writer.publicKey), 'ci');
    expect(await vault.absorbSealedItem(sealVersion1(target, writer))).toMatchObject({
      status: 'absorbed',
      trusted: true,
      writerLabel: 'ci',
    });
    // with its signature taken off, a version 1 drop is an unsigned drop: it waits for approval
    expect(await vault.absorbSealedItem(unsigned(sealVersion1(target, writer)))).toMatchObject({
      status: 'pending',
    });
  });
});
