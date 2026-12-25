import { identityFromPrivateKey, recipientToString } from '@decryption/keys';
import { readFileSync } from 'fs';
import { join } from 'path';

import {
  assertRecipientsConfirmed,
  createLock,
  generateVaultKey,
  lockAuthenticated,
  LockTamperedError,
  parseLock,
  passphraseSlot,
  recipientSlot,
  rewrapLock,
  sealLock,
  unconfirmedRecipients,
  unlockWithIdentity,
  unlockWithPassphrase,
  VaultLock,
  vaultRefSlot,
  verifyLock,
  withSlot,
} from '../src/locks';

const FAST = { t: 1, m: 8192, p: 1 };

// Fixed test-only keys, so the version 1 fixture (a lock written by the release before slots
// were authenticated) can be opened here.
const identity = (byte: number) => identityFromPrivateKey(new Uint8Array(32).fill(byte));
const owner = identity(1);
const teammate = identity(2);
const outsider = identity(9);
const keyOf = (who: typeof owner): string => recipientToString(who.publicKey);

const fixture = JSON.parse(readFileSync(join(__dirname, '__fixtures__', 'lock-v1.json'), 'utf8')) as {
  vaultKey: string;
  lock: VaultLock;
};
const version1 = (): VaultLock => parseLock(JSON.stringify(fixture.lock));

/** The edit someone with write access to the lock file, and no key, can make. */
const withInjectedKey = (lock: VaultLock): VaultLock => ({
  ...lock,
  slots: [...lock.slots, recipientSlot(generateVaultKey(), keyOf(outsider), 'backup')],
});

describe('a lock written by this version', () => {
  const key = generateVaultKey();
  const shared = (): VaultLock =>
    createLock('work', [recipientSlot(key, keyOf(owner), 'owner'), recipientSlot(key, keyOf(teammate), 'teammate')], key);

  it('carries a tag that survives a write and a read, in whatever order its slots are stored', () => {
    const lock = shared();
    expect(lock.version).toBe(2);
    expect(lock.mac).toMatch(/^[0-9a-f]{64}$/);
    expect(lockAuthenticated(lock)).toBe(true);
    const stored = parseLock(JSON.stringify({ ...lock, slots: [...lock.slots].reverse() }));
    expect(unlockWithIdentity(stored, teammate)).toBe(key);
  });

  it('does not open once a key has been added, removed or relabelled by hand', async () => {
    const lock = withSlot(shared(), await passphraseSlot(key, 'correct horse', FAST));
    const sealed = sealLock(lock, key);
    const added = withInjectedKey(sealed);
    const removed = { ...sealed, slots: sealed.slots.filter((slot) => slot.type !== 'recipient' || slot.label !== 'teammate') };
    const relabelled = {
      ...sealed,
      slots: sealed.slots.map((slot) => (slot.type === 'recipient' && slot.label === 'teammate' ? { ...slot, label: 'owner' } : slot)),
    };
    for (const tampered of [added, removed, relabelled]) {
      expect(() => unlockWithIdentity(tampered, owner)).toThrow(LockTamperedError);
      await expect(unlockWithPassphrase(tampered, 'correct horse')).rejects.toThrow(LockTamperedError);
      expect(() => verifyLock(tampered, key)).toThrow(/changed without its key/);
    }
    expect(unlockWithIdentity(sealed, owner)).toBe(key);
  });

  it('cannot be saved or read without its tag, or with the tag of another key', () => {
    const lock = shared();
    const untagged = { ...lock };
    delete untagged.mac;
    expect(() => parseLock(JSON.stringify(untagged))).toThrow(/not a dcrypt vault lock/);
    expect(() => parseLock(JSON.stringify({ ...lock, version: 1 }))).toThrow(/not a dcrypt vault lock/);
    expect(() => verifyLock(untagged, key)).toThrow(LockTamperedError);
    expect(() => verifyLock(sealLock(lock, generateVaultKey()), key)).toThrow(LockTamperedError);
    // a slot added through the library has to be sealed again before the lock opens
    expect(() => unlockWithIdentity(withSlot(lock, recipientSlot(key, keyOf(outsider))), owner)).toThrow(
      LockTamperedError
    );
  });

  it('leaves out of the tag the slots that only mean something on one computer, and the name', () => {
    const lock = sealLock(withSlot(shared(), vaultRefSlot('personal', 'item-1')), key);
    const exported = { ...lock, slots: lock.slots.filter((slot) => slot.type !== 'vault') };
    expect(unlockWithIdentity(exported, owner)).toBe(key);
    expect(unlockWithIdentity({ ...exported, name: 'acme' }, owner)).toBe(key);
  });

  it('is tagged with the new key when it is sealed again', async () => {
    const next = generateVaultKey();
    const lock = shared();
    const rotated = await rewrapLock({ ...lock, slots: lock.slots.slice(0, 1) }, next);
    expect(rotated.mac).not.toBe(lock.mac);
    expect(unlockWithIdentity(rotated, owner)).toBe(next);
    expect(() => verifyLock(rotated, key)).toThrow(LockTamperedError);
  });
});

describe('a lock written before slots were authenticated', () => {
  it('still parses and opens', () => {
    const lock = version1();
    expect(lock.version).toBe(1);
    expect(lockAuthenticated(lock)).toBe(false);
    expect(unlockWithIdentity(lock, owner)).toBe(fixture.vaultKey);
    expect(unlockWithIdentity(lock, teammate)).toBe(fixture.vaultKey);
    expect(() => verifyLock(lock, fixture.vaultKey)).not.toThrow();
  });

  it('names the keys that would have to be taken on trust, and wants them confirmed', () => {
    const lock = version1();
    expect(unconfirmedRecipients(lock).map((slot) => slot.label)).toEqual(['owner', 'teammate']);
    expect(() => assertRecipientsConfirmed(lock, undefined)).toThrow(/older version[\s\S]*owner[\s\S]*teammate/);
    // the caller's own key is not taken from the lock on trust
    expect(unconfirmedRecipients(lock, [keyOf(owner)]).map((slot) => slot.label)).toEqual(['teammate']);
    expect(() => assertRecipientsConfirmed(lock, undefined, [keyOf(owner)])).toThrow(/confirmed:\n {2}teammate {2}dcrypt1/);
    expect(() => assertRecipientsConfirmed({ ...lock, slots: lock.slots.slice(0, 1) }, undefined, [keyOf(owner)])).not.toThrow();
    expect(() => assertRecipientsConfirmed(lock, [keyOf(owner), keyOf(teammate)])).not.toThrow();
    expect(() => assertRecipientsConfirmed(lock, [keyOf(owner)])).toThrow(/In its lock but not confirmed:\n {2}teammate/);
  });

  it('does not notice a key added by hand, which is why the caller is asked', () => {
    const tampered = withInjectedKey(version1());
    // Control: the old format opens as before with the extra key in it.
    expect(unlockWithIdentity(tampered, owner)).toBe(fixture.vaultKey);
    expect(() => assertRecipientsConfirmed(tampered, [keyOf(owner), keyOf(teammate)])).toThrow(
      /In its lock but not confirmed:\n {2}backup {2}dcrypt1/
    );
  });

  it('has nothing to confirm when it is shared with nobody', async () => {
    const lock: VaultLock = {
      version: 1,
      name: 'notes',
      slots: [await passphraseSlot(fixture.vaultKey, 'correct horse', FAST)],
    };
    expect(unconfirmedRecipients(lock)).toEqual([]);
    expect(() => assertRecipientsConfirmed(lock, undefined)).not.toThrow();
  });
});
