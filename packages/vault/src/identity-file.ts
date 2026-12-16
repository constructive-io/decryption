import { decryptFromString, encryptToString, KdfParams, KdfProfile } from '@decryption/core';
import { Identity, identityFromString, identityToString, recipientToString } from '@decryption/keys';

/**
 * A personal key as it is kept on disk (`config/identity.json`): the public half in the clear,
 * so vaults can be shared with it without unlocking anything, and the private half under a
 * passphrase. The CLI and the desktop app read and write the same file.
 */
export interface StoredIdentity {
  version: 1;
  /** The `dcrypt1…` string to hand to whoever shares a vault with you. */
  recipient: string;
  encrypted: string;
}

export const sealIdentity = (
  identity: Identity,
  passphrase: string,
  kdf: KdfProfile | KdfParams = 'moderate'
): StoredIdentity => ({
  version: 1,
  recipient: recipientToString(identity.publicKey),
  encrypted: encryptToString(identityToString(identity), passphrase, { kdf }),
});

export const openIdentity = (stored: StoredIdentity, passphrase: string): Identity =>
  identityFromString(decryptFromString(stored.encrypted, passphrase));
