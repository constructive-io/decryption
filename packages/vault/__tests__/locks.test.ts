import { generateIdentity, recipientToString } from '@decryption/keys';

import {
  createLock,
  findRecipient,
  generateVaultKey,
  isRecipient,
  parseLock,
  passphraseSlot,
  recipientSlot,
  rewrapLock,
  unlockWithIdentity,
  unlockWithPassphrase,
  vaultRefSlot,
  withSlot,
} from '../src/locks';

const FAST = { t: 1, m: 8192, p: 1 };

describe('vault locks', () => {
  const alice = generateIdentity();
  const bob = generateIdentity();
  const key = generateVaultKey();

  it('opens with any one of its slots', async () => {
    const lock = createLock('work', [
      await passphraseSlot(key, 'correct horse', FAST),
      recipientSlot(key, recipientToString(alice.publicKey), 'alice'),
      recipientSlot(key, recipientToString(bob.publicKey)),
    ], key);
    const stored = parseLock(JSON.stringify(lock));
    await expect(unlockWithPassphrase(stored, 'correct horse')).resolves.toBe(key);
    expect(unlockWithIdentity(stored, alice)).toBe(key);
    expect(unlockWithIdentity(stored, bob)).toBe(key);
    expect(JSON.stringify(stored)).not.toContain(key);
  });

  it('refuses a wrong passphrase and a key it was not shared with', async () => {
    const lock = createLock('work', [
      await passphraseSlot(key, 'correct horse', FAST),
      recipientSlot(key, recipientToString(alice.publicKey)),
    ], key);
    await expect(unlockWithPassphrase(lock, 'wrong horse')).rejects.toThrow();
    expect(() => unlockWithIdentity(lock, bob)).toThrow(/not a recipient/);
    expect(isRecipient(lock, alice.publicKey)).toBe(true);
    expect(isRecipient(lock, bob.publicKey)).toBe(false);
  });

  it('seals a lock again under a new key, without the people who were dropped', async () => {
    const shared = createLock('work', [
      recipientSlot(key, recipientToString(alice.publicKey), 'alice'),
      recipientSlot(key, recipientToString(bob.publicKey), 'bob'),
      vaultRefSlot('personal', 'item-1'),
    ], key);
    const bobSlot = findRecipient(shared, 'bob');
    const next = generateVaultKey();
    const rotated = await rewrapLock({ ...shared, slots: shared.slots.filter((slot) => slot !== bobSlot) }, next);
    expect(unlockWithIdentity(rotated, alice)).toBe(next);
    expect(() => unlockWithIdentity(rotated, bob)).toThrow(/not a recipient/);
    expect(rotated.slots).toContainEqual(vaultRefSlot('personal', 'item-1'));
  });

  it('needs the passphrase to seal a passphrase slot again', async () => {
    const lock = createLock('work', [await passphraseSlot(key, 'correct horse', FAST)], key);
    const next = generateVaultKey();
    await expect(rewrapLock(lock, next)).rejects.toThrow(/passphrase/);
    const rotated = await rewrapLock(lock, next, { passphrase: 'correct horse', kdf: FAST });
    await expect(unlockWithPassphrase(rotated, 'correct horse')).resolves.toBe(next);
  });

  it('keeps one slot per holder', () => {
    const recipient = recipientToString(alice.publicKey);
    const lock = withSlot(createLock('work', [recipientSlot(key, recipient, 'old')], key), recipientSlot(key, recipient, 'new'));
    expect(lock.slots).toHaveLength(1);
    expect(findRecipient(lock, 'new')).toBeDefined();
    expect(() => createLock('empty', [], key)).toThrow(/at least one/);
    expect(() => parseLock('{"version":2}')).toThrow(/not a dcrypt vault lock/);
  });
});
