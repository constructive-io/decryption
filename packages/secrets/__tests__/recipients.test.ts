import { base64 } from '@decryption/base';
import { sealWithKey } from '@decryption/core';
import { generateFileKey, identityFromPrivateKey, recipientToString, wrapFileKey } from '@decryption/keys';
import { readFileSync } from 'fs';
import { join } from 'path';

import {
  addRecipient,
  createVault,
  deleteValue,
  getValue,
  getValues,
  parseVault,
  Recipient,
  recipientsAuthenticated,
  RecipientsTamperedError,
  removeRecipient,
  rotateFileKey,
  serializeVault,
  setValue,
  setValues,
  UnconfirmedRecipientsError,
  Vault,
  VAULT_VERSION,
} from '../src';

// Fixed test-only keys, so the version 1 fixture below (written by the release before the
// recipient list was authenticated) can be opened here.
const identity = (byte: number) => identityFromPrivateKey(new Uint8Array(32).fill(byte));
const owner = identity(1);
const teammate = identity(2);
const outsider = identity(9);

const asRecipient = (who: typeof owner, label: string): Recipient => ({
  label,
  recipient: recipientToString(who.publicKey),
});

const shared = (): Vault =>
  addRecipient(
    setValues(createVault({ name: 'staging', recipients: [asRecipient(owner, 'owner')] }), owner, {
      API_TOKEN: 'example-token',
    }),
    owner,
    asRecipient(teammate, 'teammate')
  );

/** The edit someone with write access to the file, and no key, can make: list one more recipient. */
const withInjectedRecipient = (vault: Vault): Vault => ({
  ...vault,
  recipients: [...vault.recipients, asRecipient(outsider, 'ci')],
  keys: [...vault.keys, wrapFileKey(generateFileKey(), outsider.publicKey)],
});

/**
 * A version 1 file built here from the format's description: no tag, and each value bound to its
 * name alone.
 */
const version1For = (who: Array<typeof owner>): Vault => {
  const fileKey = generateFileKey();
  return {
    dcrypt: 1,
    name: 'staging',
    recipients: who.map((one, index) => asRecipient(one, index === 0 ? 'owner' : `member-${index}`)),
    keys: who.map((one) => wrapFileKey(fileKey, one.publicKey)),
    values: { API_TOKEN: base64.encode(sealWithKey(fileKey, 'example-token', 'dcrypt-secret:API_TOKEN')) },
  };
};

const version1 = (): Vault =>
  parseVault(readFileSync(join(__dirname, '__fixtures__', 'vault-v1.json'), 'utf8'));

describe('a vault written by this version', () => {
  it('carries a tag over its recipients that survives a write and a read', () => {
    const vault = shared();
    expect(vault.dcrypt).toBe(VAULT_VERSION);
    expect(vault.mac).toMatch(/^[0-9a-f]{64}$/);
    expect(recipientsAuthenticated(vault)).toBe(true);
    const restored = parseVault(serializeVault(vault));
    expect(restored.mac).toBe(vault.mac);
    expect(getValue(restored, teammate, 'API_TOKEN')).toBe('example-token');
  });

  it('keeps the tag valid when values are set or removed', () => {
    const changed = deleteValue(setValue(shared(), teammate, 'ANOTHER', 'value'), 'API_TOKEN');
    expect(getValues(changed, owner)).toEqual({ ANOTHER: 'value' });
    expect(() => rotateFileKey(changed, owner)).not.toThrow();
  });

  it('refuses to open, and to rekey, once a recipient has been added by hand', () => {
    const tampered = withInjectedRecipient(shared());
    expect(() => getValue(tampered, owner, 'API_TOKEN')).toThrow(RecipientsTamperedError);
    expect(() => rotateFileKey(tampered, owner)).toThrow(RecipientsTamperedError);
    expect(() => removeRecipient(tampered, owner, 'teammate')).toThrow(RecipientsTamperedError);
    expect(() => addRecipient(tampered, owner, asRecipient(identity(7), 'new'))).toThrow(
      RecipientsTamperedError
    );
    // and so does a file that went through the serializer on its way
    expect(() => rotateFileKey(parseVault(serializeVault(tampered)), owner)).toThrow(
      RecipientsTamperedError
    );
  });

  it('refuses a wrapped key added on its own, and a recipient or a wrapped key taken away', () => {
    const vault = shared();
    const extraKey = { ...vault, keys: [...vault.keys, wrapFileKey(generateFileKey(), outsider.publicKey)] };
    const fewerRecipients = { ...vault, recipients: vault.recipients.filter((r) => r.label !== 'teammate') };
    const fewerKeys = { ...vault, keys: vault.keys.slice(0, 1) };
    for (const tampered of [extraKey, fewerRecipients]) {
      expect(() => rotateFileKey(tampered, owner)).toThrow(RecipientsTamperedError);
    }
    // whoever still has a wrapped key is told; whoever lost theirs simply cannot open the file
    const stillListed = [owner, teammate].filter((who) => {
      try {
        getValue(fewerKeys, who, 'API_TOKEN');
        return false;
      } catch (error) {
        return error instanceof RecipientsTamperedError;
      }
    });
    expect(stillListed).toHaveLength(1);
  });

  it('refuses a recipient given another label, and a vault given another name', () => {
    const vault = shared();
    const relabelled = {
      ...vault,
      recipients: vault.recipients.map((r) => (r.label === 'teammate' ? { ...r, label: 'owner' } : r)),
    };
    expect(() => getValue(relabelled, owner, 'API_TOKEN')).toThrow(RecipientsTamperedError);
    expect(() => getValue({ ...vault, name: 'production' }, owner, 'API_TOKEN')).toThrow(
      RecipientsTamperedError
    );
  });

  it('cannot have its tag removed or shortened', () => {
    const text = serializeVault(shared());
    const stripped = JSON.parse(text);
    delete stripped.mac;
    expect(() => parseVault(JSON.stringify(stripped))).toThrow(/authenticates its recipients/);
    expect(() => parseVault(JSON.stringify({ ...stripped, mac: 'abcd' }))).toThrow(
      /authenticates its recipients/
    );
    expect(() => getValue({ ...shared(), mac: undefined }, owner, 'API_TOKEN')).toThrow(
      RecipientsTamperedError
    );
  });

  it('is rekeyed only for the recipients the caller confirmed, when the caller names them', () => {
    const vault = shared();
    const all = vault.recipients.map((r) => r.recipient);
    expect(() => rotateFileKey(vault, owner, { confirmedRecipients: all })).not.toThrow();
    expect(() => rotateFileKey(vault, owner, { confirmedRecipients: all.slice(0, 1) })).toThrow(
      UnconfirmedRecipientsError
    );
    expect(() =>
      rotateFileKey(vault, owner, {
        confirmedRecipients: [...all, recipientToString(outsider.publicKey)],
      })
    ).toThrow(/Confirmed but not in the file/);
  });
});

describe('a vault written before recipients were authenticated', () => {
  it('still opens, and its values can still be changed without changing its format', () => {
    const vault = version1();
    expect(vault.dcrypt).toBe(1);
    expect(recipientsAuthenticated(vault)).toBe(false);
    expect(getValues(vault, owner)).toEqual({
      API_TOKEN: 'example-token',
      DATABASE_URL: 'postgres://app@localhost/app',
    });
    expect(getValue(vault, teammate, 'API_TOKEN')).toBe('example-token');
    const changed = setValue(vault, teammate, 'API_TOKEN', 'next-token');
    expect(changed.dcrypt).toBe(1);
    expect(changed.mac).toBeUndefined();
    expect(serializeVault(changed)).not.toContain('"mac"');
    expect(getValue(parseVault(serializeVault(changed)), owner, 'API_TOKEN')).toBe('next-token');
  });

  it('is not rekeyed for anyone on the word of the file alone', () => {
    const vault = version1();
    for (const rekey of [
      () => rotateFileKey(vault, owner),
      () => rotateFileKey(vault, teammate),
      () => addRecipient(vault, owner, asRecipient(identity(7), 'new')),
    ]) {
      expect(rekey).toThrow(UnconfirmedRecipientsError);
    }
    expect.assertions(5);
    try {
      rotateFileKey(vault, owner);
    } catch (error) {
      // the caller's own key is not in question; everyone else in the file is
      expect((error as UnconfirmedRecipientsError).recipients.map((r) => r.label)).toEqual(['teammate']);
      expect((error as Error).message).toMatch(/older version[\s\S]*teammate {2}dcrypt1/);
    }
  });

  it('is rekeyed without asking when the new key goes to nobody the file had to be believed about', () => {
    // removing the only other recipient leaves the caller, and a recipient the caller adds is the caller's word
    const alone = removeRecipient(version1(), owner, 'teammate');
    expect(alone.dcrypt).toBe(VAULT_VERSION);
    expect(alone.recipients.map((r) => r.label)).toEqual(['owner']);
    const grown = addRecipient(version1For([owner]), owner, asRecipient(identity(7), 'new'));
    expect(grown.dcrypt).toBe(VAULT_VERSION);
    expect(getValue(grown, identity(7), 'API_TOKEN')).toBe('example-token');
  });

  it('is rekeyed for the recipients the caller confirmed, and is authenticated from then on', () => {
    const vault = version1();
    const confirmedRecipients = [owner, teammate].map((who) => recipientToString(who.publicKey));
    const rekeyed = rotateFileKey(vault, owner, { confirmedRecipients });
    expect(rekeyed.dcrypt).toBe(VAULT_VERSION);
    expect(rekeyed.recipients.map((r) => r.label)).toEqual(['owner', 'teammate']);
    expect(getValue(rekeyed, teammate, 'API_TOKEN')).toBe('example-token');
    expect(rekeyed.values.API_TOKEN).not.toBe(vault.values.API_TOKEN);
    expect(() => rotateFileKey(withInjectedRecipient(rekeyed), owner)).toThrow(RecipientsTamperedError);
  });

  it('does not hand the new key to a recipient added by hand', () => {
    const tampered = withInjectedRecipient(version1());
    // Control: nothing about the old format notices the edit. The file opens as before, which is
    // why the recipients must come from the caller.
    expect(getValue(tampered, owner, 'API_TOKEN')).toBe('example-token');

    const confirmedRecipients = [owner, teammate].map((who) => recipientToString(who.publicKey));
    expect(() => rotateFileKey(tampered, owner, { confirmedRecipients })).toThrow(
      /In the file but not confirmed:\n {2}ci {2}dcrypt1/
    );
    expect(() => rotateFileKey(tampered, owner)).toThrow(UnconfirmedRecipientsError);
    // taking the real teammate away would leave the added key to be believed: still refused
    expect(() => removeRecipient(tampered, owner, 'teammate')).toThrow(/ci {2}dcrypt1/);
  });

  it('cannot be made to look old: its values no longer open', () => {
    // Marking a file as version 1 would skip the check of its recipient list. Its values are
    // bound to the version they were written under, so the relabelled file is refused outright.
    const current = shared();
    const downgraded = parseVault(
      serializeVault(withInjectedRecipient({ ...current, dcrypt: 1, mac: undefined }))
    );
    expect(() => getValue(downgraded, owner, 'API_TOKEN')).toThrow(RecipientsTamperedError);
    expect(() => getValue(downgraded, owner, 'API_TOKEN')).toThrow(/its version was changed by hand/);
    expect(() => rotateFileKey(downgraded, owner)).toThrow(RecipientsTamperedError);
    const confirmedRecipients = downgraded.recipients.map(({ recipient }) => recipient);
    expect(() => rotateFileKey(downgraded, owner, { confirmedRecipients })).toThrow(RecipientsTamperedError);
    expect(() => removeRecipient(downgraded, owner, 'teammate', { confirmedRecipients })).toThrow(
      RecipientsTamperedError
    );
    // a tag left on a file marked as version 1 is refused when the file is read
    expect(() => parseVault(JSON.stringify({ ...JSON.parse(serializeVault(current)), dcrypt: 1 }))).toThrow(
      /does not carry a recipient tag/
    );
  });

  it('with every value taken out as well, is asked for the same confirmation as any old file', () => {
    // With no value left there is nothing that says which version wrote the file. Whoever empties
    // it gains no key by that, and a rekey still names every key it would go to.
    const emptied = withInjectedRecipient({ ...shared(), dcrypt: 1, mac: undefined, values: {} });
    expect(() => rotateFileKey(parseVault(serializeVault(emptied)), owner)).toThrow(/ci {2}dcrypt1/);
    expect(() => rotateFileKey(parseVault(serializeVault(emptied)), owner)).toThrow(UnconfirmedRecipientsError);
  });

  it('binds a value to its version whatever the value is called', () => {
    // a name chosen to look like the newer form does not make an old value pass for a new one
    const odd = setValues(version1For([owner]), owner, { 'v2:API_TOKEN': 'old' });
    expect(odd.dcrypt).toBe(1);
    expect(getValue(odd, owner, 'v2:API_TOKEN')).toBe('old');
    const current = setValues(createVault({ name: 'staging', recipients: [asRecipient(owner, 'owner')] }), owner, {
      API_TOKEN: 'new',
    });
    const moved: Vault = { ...current, dcrypt: 1, mac: undefined, values: { 'v2:API_TOKEN': current.values.API_TOKEN } };
    expect(() => getValue(moved, owner, 'v2:API_TOKEN')).toThrow();
  });
});
