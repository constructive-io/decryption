import { argon2id } from '@decryption/hashes/argon2';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@decryption/hashes/utils';

import { deriveKey, KDF_PROFILES } from '../src';

const filled = (length: number, byte: number): Uint8Array => new Uint8Array(length).fill(byte);

describe('Argon2id', () => {
  // Upstream's third-party audit of @noble/hashes excludes argon2, so the one check this
  // repository can make itself is made here: the vendored code reproduces the RFC's own vector.
  it('reproduces the RFC 9106 test vector (section 5.3)', () => {
    const tag = argon2id(filled(32, 0x01), filled(16, 0x02), {
      t: 3,
      m: 32,
      p: 4,
      dkLen: 32,
      key: filled(8, 0x03),
      personalization: filled(12, 0x04),
    });

    expect(bytesToHex(tag)).toBe('0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659');
  });

  it('matches the old implementation at the default vault cost', async () => {
    const salt = hexToBytes('000102030405060708090a0b0c0d0e0f');
    const key = await deriveKey('Decryption benchmark only — 🧪', salt, KDF_PROFILES.moderate);
    expect(bytesToHex(key)).toBe('a0026994cb8630a2da8cf0fd4972404d31e1175d4f4ae2a3c3e6925ecf553f44');
  }, 15000);

  it('matches the old implementation for byte passphrases and custom costs', async () => {
    const password = utf8ToBytes('päss\u0000phrase');
    const salt = filled(16, 0x02);
    const params = { t: 2, m: 8193, p: 3 };
    const expected = argon2id(password, salt, { ...params, dkLen: 32 });
    expect(bytesToHex(await deriveKey(password, salt, params))).toBe(bytesToHex(expected));
    expect(password).toEqual(utf8ToBytes('päss\u0000phrase'));
  }, 15000);

  it('rejects costs that cannot be represented by Argon2id', async () => {
    await expect(deriveKey('pw', filled(16, 2), { t: 2 ** 32, m: 8192, p: 1 })).rejects.toThrow();
  });
});
