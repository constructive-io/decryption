import { base64, hex } from '@decryption/base';
import { authenticationTag, openWithKey, sealWithKey, verifyAuthenticationTag } from '@decryption/core';
import {
  fingerprint,
  generateFileKey,
  Identity,
  recipientFromString,
  recipientToString,
  Stanza,
  unwrapFileKey,
  wrapFileKey,
} from '@decryption/keys';

/** File format version written by this package. From this version the recipient list is authenticated. */
export const VAULT_VERSION = 2;

/**
 * The version before the recipient list was authenticated. Such a file still opens and its values
 * can still be changed; it becomes a version {@link VAULT_VERSION} file the next time it is rekeyed.
 */
export const UNAUTHENTICATED_VAULT_VERSION = 1;

export class VaultError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/** The recipient list or the wrapped keys were changed by someone who does not hold the file key. */
export class RecipientsTamperedError extends VaultError {}

/**
 * A rekey was asked for on a file whose recipient list is not authenticated, and the caller did not
 * say which recipients it expects. The new file key is never handed to a list taken on trust.
 */
export class UnconfirmedRecipientsError extends VaultError {
  /** The recipients that have to be checked: the ones the new key would go to on the file's word. */
  readonly recipients: Recipient[];

  constructor(message: string, recipients: Recipient[]) {
    super(message);
    this.recipients = recipients;
  }
}

/** A teammate (or machine) allowed to read the vault. */
export interface Recipient {
  /** Human label — a name, an email, `ci`, `break-glass`. */
  label: string;
  /** `dcrypt1…` public recipient string. */
  recipient: string;
}

/**
 * A team secrets file. One file key encrypts every value; each recipient gets a stanza wrapping
 * that file key. Values are stored individually so a git diff shows *which* secret changed.
 */
export interface Vault {
  dcrypt: number;
  name: string;
  recipients: Recipient[];
  keys: Stanza[];
  /**
   * Tag over the name, the recipients and the wrapped keys, made with the file key, hex-encoded.
   * Present from version 2. Without the file key nobody can add, remove or relabel a recipient
   * and still produce it.
   */
  mac?: string;
  values: Record<string, string>;
}

/** What a rekey may be told by its caller. */
export interface RekeyOptions {
  /**
   * The `dcrypt1…` strings of the recipients the caller expects the vault to have now, from a copy
   * it trusts or after a person has checked them. Required for a file whose recipient list is not
   * authenticated, when the rekey would hand the new key to anyone but the caller and a recipient
   * the caller is adding. When given for any file, the rekey is refused unless the file lists
   * exactly these.
   */
  confirmedRecipients?: string[];
}

export interface CreateVaultOptions {
  name: string;
  recipients: Recipient[];
}

/** Creates an empty vault readable by `recipients`. */
export const createVault = ({ name, recipients }: CreateVaultOptions): Vault => {
  if (recipients.length === 0) throw new VaultError('a vault needs at least one recipient');
  const fileKey = generateFileKey();
  try {
    return seal(fileKey, {
      dcrypt: VAULT_VERSION,
      name,
      recipients: recipients.map(validateRecipient),
      keys: recipients.map((recipient) => wrapFileKey(fileKey, recipient.recipient)),
      values: {},
    });
  } finally {
    fileKey.fill(0);
  }
};

/** True when the vault's recipient list carries a tag that is checked every time it is opened. */
export const recipientsAuthenticated = (vault: Vault): boolean =>
  vault.dcrypt !== UNAUTHENTICATED_VAULT_VERSION;

/**
 * Recovers the vault's file key, and checks the recipient list against its tag when the file has
 * one. Callers must zero the key when finished — prefer {@link getValue} and friends unless you
 * are doing many operations at once.
 */
export const unlock = (vault: Vault, identity: Identity): Uint8Array => {
  const fileKey = unwrapFileKey(vault.keys, identity);
  if (recipientsAuthenticated(vault) && !tagMatches(fileKey, vault)) {
    fileKey.fill(0);
    throw new RecipientsTamperedError(
      'the recipient list of this vault was changed without its key: someone edited the file by hand. ' +
        'Restore a copy you trust before using it.'
    );
  }
  return fileKey;
};

/** Names of the secrets in the vault, sorted. Requires no key: names are not encrypted. */
export const listKeys = (vault: Vault): string[] => Object.keys(vault.values).sort();

/** Decrypts one value. */
export const getValue = (vault: Vault, identity: Identity, key: string): string => {
  const fileKey = unlock(vault, identity);
  try {
    return decodeValue(vault, fileKey, key);
  } finally {
    fileKey.fill(0);
  }
};

/** Decrypts every value into a plain object. */
export const getValues = (vault: Vault, identity: Identity): Record<string, string> => {
  const fileKey = unlock(vault, identity);
  try {
    return Object.fromEntries(
      listKeys(vault).map((key) => [key, decodeValue(vault, fileKey, key)])
    );
  } finally {
    fileKey.fill(0);
  }
};

/** Returns a new vault with `key` set to `value`. The input vault is not modified. */
export const setValue = (
  vault: Vault,
  identity: Identity,
  key: string,
  value: string
): Vault => setValues(vault, identity, { [key]: value });

/** {@link setValue} for several secrets at once. */
export const setValues = (
  vault: Vault,
  identity: Identity,
  values: Record<string, string>
): Vault => {
  const fileKey = unlock(vault, identity);
  try {
    const encrypted = Object.fromEntries(
      Object.entries(values).map(([key, value]) => [key, encodeValue(vault.dcrypt, fileKey, key, value)])
    );
    return normalize({ ...vault, values: { ...vault.values, ...encrypted } });
  } finally {
    fileKey.fill(0);
  }
};

/** Returns a new vault without `key`. Removing a secret needs no decryption key. */
export const deleteValue = (vault: Vault, key: string): Vault => {
  if (!(key in vault.values)) throw new VaultError(`no such secret: ${key}`);
  const values = { ...vault.values };
  delete values[key];
  return normalize({ ...vault, values });
};

/**
 * Adds a recipient. This rekeys the vault — a fresh file key is generated and every value is
 * re-encrypted — so the new recipient cannot decrypt copies of the file from before they joined.
 */
export const addRecipient = (
  vault: Vault,
  identity: Identity,
  recipient: Recipient,
  options: RekeyOptions = {}
): Vault => {
  validateRecipient(recipient);
  if (vault.recipients.some((existing) => sameRecipient(existing, recipient))) {
    throw new VaultError(`${recipient.recipient} is already a recipient`);
  }
  return rekey(vault, identity, [...vault.recipients, recipient], options, [recipient.recipient]);
};

/**
 * Removes a recipient and rekeys. The removed teammate keeps whatever they already read — rotate
 * the underlying secrets too — but cannot read anything written after this point.
 */
export const removeRecipient = (
  vault: Vault,
  identity: Identity,
  labelOrRecipient: string,
  options: RekeyOptions = {}
): Vault => {
  const remaining = vault.recipients.filter(
    (existing) =>
      existing.label !== labelOrRecipient && existing.recipient !== labelOrRecipient
  );
  if (remaining.length === vault.recipients.length) {
    throw new VaultError(`no such recipient: ${labelOrRecipient}`);
  }
  if (remaining.length === 0) throw new VaultError('cannot remove the last recipient');
  if (!remaining.some((r) => fingerprint(recipientFromString(r.recipient)) === fingerprint(identity.publicKey))) {
    throw new VaultError('refusing to remove yourself: you would lose access to the vault');
  }
  return rekey(vault, identity, remaining, options);
};

/** Re-encrypts the vault under a brand new file key, keeping the same recipients. */
export const rotateFileKey = (vault: Vault, identity: Identity, options: RekeyOptions = {}): Vault =>
  rekey(vault, identity, vault.recipients, options);

/** True when `identity` is one of the vault's recipients. */
export const canRead = (vault: Vault, identity: Identity): boolean => {
  const mine = fingerprint(identity.publicKey);
  return vault.keys.some((stanza) => stanza.recipient === mine);
};

/**
 * The one place a new file key is handed out. The recipients it goes to are derived from the
 * file's own list, so that list has to be trustworthy first: either its tag was just checked with
 * the old file key (`getValues` does that), or the caller named the recipients it expects. The
 * caller's own key and the keys in `vouchedFor`, which the caller supplied itself, need no such
 * check: they are not taken from the file on trust.
 */
const rekey = (
  vault: Vault,
  identity: Identity,
  recipients: Recipient[],
  options: RekeyOptions,
  vouchedFor: string[] = []
): Vault => {
  const plaintext = getValues(vault, identity);
  const known = new Set([recipientToString(identity.publicKey), ...vouchedFor]);
  assertRecipientsConfirmed(
    vault,
    options.confirmedRecipients,
    recipients.filter(({ recipient }) => !known.has(recipient))
  );
  const fileKey = generateFileKey();
  try {
    return seal(fileKey, {
      ...vault,
      dcrypt: VAULT_VERSION,
      recipients: recipients.map(validateRecipient),
      keys: recipients.map((recipient) => wrapFileKey(fileKey, recipient.recipient)),
      values: Object.fromEntries(
        Object.entries(plaintext).map(([key, value]) => [key, encodeValue(VAULT_VERSION, fileKey, key, value)])
      ),
    });
  } finally {
    fileKey.fill(0);
  }
};

/**
 * Sorts recipients, stanzas and secret names so serializing the same logical vault twice produces
 * the same file, byte for byte — the property that makes these files reviewable in git.
 */
export const normalize = (vault: Vault): Vault => ({
  dcrypt: vault.dcrypt,
  name: vault.name,
  recipients: [...vault.recipients].sort((a, b) => a.recipient.localeCompare(b.recipient)),
  keys: [...vault.keys].sort((a, b) => a.recipient.localeCompare(b.recipient)),
  ...(vault.mac === undefined ? {} : { mac: vault.mac }),
  values: Object.fromEntries(
    Object.entries(vault.values).sort(([a], [b]) => a.localeCompare(b))
  ),
});

const RECIPIENTS_CONTEXT = 'dcrypt-secrets-recipients-v2';

const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The bytes the tag covers: the name, every recipient with its label, and every wrapped key. They
 * are ordered by code unit rather than by locale, so two machines always agree, and written as
 * JSON arrays of strings, which cannot be read two ways.
 */
const authenticatedBytes = (vault: Vault): Uint8Array =>
  new TextEncoder().encode(
    JSON.stringify([
      VAULT_VERSION,
      vault.name,
      vault.recipients
        .map(({ label, recipient }) => [recipient, label])
        .sort((a, b) => byCodeUnit(a[0], b[0]) || byCodeUnit(a[1], b[1])),
      vault.keys
        .map(({ recipient, ephemeral, wrapped }) => [recipient, ephemeral, wrapped])
        .sort((a, b) => byCodeUnit(a[0], b[0]) || byCodeUnit(a[1], b[1]) || byCodeUnit(a[2], b[2])),
    ])
  );

/** The vault with its tag, made with the file key the wrapped keys hold. */
const seal = (fileKey: Uint8Array, vault: Vault): Vault =>
  normalize({
    ...vault,
    mac: hex.encode(authenticationTag(fileKey, RECIPIENTS_CONTEXT, authenticatedBytes(vault))),
  });

const tagMatches = (fileKey: Uint8Array, vault: Vault): boolean => {
  if (typeof vault.mac !== 'string' || !/^[0-9a-f]{64}$/.test(vault.mac)) return false;
  return verifyAuthenticationTag(
    fileKey,
    RECIPIENTS_CONTEXT,
    authenticatedBytes(vault),
    hex.decode(vault.mac)
  );
};

const describeRecipients = (recipients: Recipient[]): string =>
  recipients.map(({ label, recipient }) => `  ${label}  ${recipient}`).join('\n');

/**
 * `onTrust` are the recipients the new key would go to on nothing but the file's word.
 */
const assertRecipientsConfirmed = (
  vault: Vault,
  confirmed: string[] | undefined,
  onTrust: Recipient[]
): void => {
  if (confirmed === undefined) {
    if (recipientsAuthenticated(vault) || onTrust.length === 0) return;
    throw new UnconfirmedRecipientsError(
      'this vault was written by an older version, which did not protect its recipient list against ' +
        'changes. Check that these are the people who should have access, then repeat with the ' +
        `recipients confirmed:\n${describeRecipients(onTrust)}`,
      onTrust
    );
  }
  const listed = new Set(vault.recipients.map(({ recipient }) => recipient));
  const expected = new Set(confirmed);
  const unexpected = vault.recipients.filter(({ recipient }) => !expected.has(recipient));
  const missing = [...expected].filter((recipient) => !listed.has(recipient));
  if (unexpected.length || missing.length) {
    throw new UnconfirmedRecipientsError(
      'the recipients in this vault are not the ones that were confirmed.' +
        (unexpected.length ? `\nIn the file but not confirmed:\n${describeRecipients(unexpected)}` : '') +
        (missing.length ? `\nConfirmed but not in the file:\n${missing.map((r) => `  ${r}`).join('\n')}` : ''),
      vault.recipients
    );
  }
};

/**
 * What a value is bound to. Always its own name, so moving a ciphertext to another key fails to
 * decrypt. From version 2 the file's version as well: the version decides whether the recipient
 * list is checked, so a file must not be able to pass for an older one. The two forms never
 * coincide, whatever the name.
 */
const valueContext = (version: number, key: string): string =>
  version === UNAUTHENTICATED_VAULT_VERSION ? `dcrypt-secret:${key}` : `dcrypt-secret-v${VAULT_VERSION}:${key}`;

const encodeValue = (version: number, fileKey: Uint8Array, key: string, value: string): string =>
  base64.encode(sealWithKey(fileKey, value, valueContext(version, key)));

const decodeValue = (vault: Vault, fileKey: Uint8Array, key: string): string => {
  const encoded = vault.values[key];
  if (encoded === undefined) throw new VaultError(`no such secret: ${key}`);
  const sealed = base64.decode(encoded);
  try {
    return new TextDecoder().decode(openWithKey(fileKey, sealed, valueContext(vault.dcrypt, key)));
  } catch (error) {
    if (recipientsAuthenticated(vault) || !opensAs(VAULT_VERSION, fileKey, sealed, key)) throw error;
    throw new RecipientsTamperedError(
      'this vault holds values written by a newer version than the one it is marked as: its version ' +
        'was changed by hand, which would skip the check of its recipient list. Restore a copy you trust ' +
        'before using it.'
    );
  }
};

const opensAs = (version: number, fileKey: Uint8Array, sealed: Uint8Array, key: string): boolean => {
  try {
    openWithKey(fileKey, sealed, valueContext(version, key)).fill(0);
    return true;
  } catch {
    return false;
  }
};

const validateRecipient = (recipient: Recipient): Recipient => {
  if (!recipient.label.trim()) throw new VaultError('recipients need a label');
  // throws if the recipient string is malformed
  recipientToString(recipientFromString(recipient.recipient));
  return recipient;
};

const sameRecipient = (a: Recipient, b: Recipient): boolean => a.recipient === b.recipient;
