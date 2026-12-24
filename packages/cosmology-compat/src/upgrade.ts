import { armor, encrypt, EncryptOptions } from '@decryption/core';

import { decrypt, decryptWithEncryptedSalt } from './cosmology';

/**
 * Reads a legacy `@cosmology/core` blob and re-encrypts it as a modern, authenticated
 * `@decryption/core` envelope. This is the one-way door out of the CryptoJS scheme.
 */
export const upgradeEnvelope = async (
  legacyCiphertext: string,
  legacySalt: string,
  passphrase: string,
  options?: EncryptOptions
): Promise<Uint8Array> => encrypt(decrypt(legacySalt, legacyCiphertext), passphrase, options);

/** {@link upgradeEnvelope} for the two-layer (salt + encrypted salt) variant. */
export const upgradeTwoLayerEnvelope = async (
  legacyCiphertext: string,
  legacySalt: string,
  legacyEncryptedSalt: string,
  passphrase: string,
  options?: EncryptOptions
): Promise<Uint8Array> =>
  encrypt(
    decryptWithEncryptedSalt(legacySalt, legacyEncryptedSalt, legacyCiphertext),
    passphrase,
    options
  );

/** {@link upgradeEnvelope}, returning the armored text form. */
export const upgradeEnvelopeToString = async (
  legacyCiphertext: string,
  legacySalt: string,
  passphrase: string,
  options?: EncryptOptions
): Promise<string> => armor(await upgradeEnvelope(legacyCiphertext, legacySalt, passphrase, options));
