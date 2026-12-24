import { bytesToHex, utf8ToBytes } from '@decryption/hashes/utils';

import {
  armor,
  ARMOR_PREFIX,
  CorruptEnvelopeError,
  dearmor,
  decrypt,
  decryptFromString,
  decryptWithDerivedKey,
  deriveEnvelopeKey,
  deriveKey,
  encrypt,
  encryptToString,
  encryptWithDerivedKey,
  InvalidParametersError,
  KDF_PROFILES,
  openWithKey,
  parseHeader,
  sealWithKey,
  Suite,
  UnsupportedEnvelopeError,
  VERSION,
  WrongPassphraseError,
} from '../src';

const PASSPHRASE = 'correct horse battery staple';
// This suite checks envelope behavior, so use the minimum accepted cost.
const FAST = { kdf: { t: 1, m: 8192, p: 1 } } as const;

describe('envelope', () => {
  it('round-trips text', async () => {
    const envelope = await encrypt('attack at dawn', PASSPHRASE, FAST);
    expect(new TextDecoder().decode(await decrypt(envelope, PASSPHRASE))).toBe('attack at dawn');
  });

  it('produces a different ciphertext every time (random salt + nonce)', async () => {
    const a = await encrypt('same', PASSPHRASE, FAST);
    const b = await encrypt('same', PASSPHRASE, FAST);
    expect(bytesToHex(a)).not.toBe(bytesToHex(b));
  });

  it('throws WrongPassphraseError instead of returning empty output', async () => {
    const envelope = await encrypt('secret', PASSPHRASE, FAST);
    await expect(decrypt(envelope, 'wrong passphrase')).rejects.toThrow(WrongPassphraseError);
  });

  it('records the kdf parameters in a parseable header', async () => {
    const envelope = await encrypt('x', PASSPHRASE, FAST);
    const header = parseHeader(envelope);
    expect(header).toMatchObject({
      version: VERSION,
      suite: Suite.Argon2idXChaCha20Poly1305,
      kdf: FAST.kdf,
    });
    expect(header.salt).toHaveLength(16);
    expect(header.nonce).toHaveLength(24);
  });

  it('detects tampering in the authenticated header', async () => {
    const envelope = await encrypt('secret', PASSPHRASE, FAST);
    envelope[20] ^= 0x01; // inside the salt
    await expect(decrypt(envelope, PASSPHRASE)).rejects.toThrow(WrongPassphraseError);
  });

  it('rejects non-envelopes and unsupported versions distinctly', async () => {
    expect(() => parseHeader(new Uint8Array(100))).toThrow(CorruptEnvelopeError);
    expect(() => parseHeader(utf8ToBytes('short'))).toThrow(CorruptEnvelopeError);
    const future = await encrypt('x', PASSPHRASE, FAST);
    future[6] = 99;
    expect(() => parseHeader(future)).toThrow(UnsupportedEnvelopeError);
    future[6] = VERSION;
    future[7] = 42;
    expect(() => parseHeader(future)).toThrow(UnsupportedEnvelopeError);
  });

  it('binds ciphertext to its associated data', async () => {
    const envelope = await encrypt('pg://...', PASSPHRASE, { ...FAST, aad: 'DATABASE_URL' });
    expect(new TextDecoder().decode(await decrypt(envelope, PASSPHRASE, { aad: 'DATABASE_URL' }))).toBe(
      'pg://...'
    );
    await expect(decrypt(envelope, PASSPHRASE, { aad: 'STRIPE_KEY' })).rejects.toThrow(WrongPassphraseError);
  });

  it('authenticates a v1 envelope using a caller-owned key', async () => {
    const derived = await deriveEnvelopeKey(PASSPHRASE, FAST.kdf);
    const envelope = encryptWithDerivedKey('snapshot', derived);
    expect(new TextDecoder().decode(decryptWithDerivedKey(envelope, derived.key))).toBe('snapshot');
    envelope[17] ^= 1;
    expect(() => decryptWithDerivedKey(envelope, derived.key)).toThrow(WrongPassphraseError);
    expect(derived.key).toEqual(await deriveKey(PASSPHRASE, derived.salt, FAST.kdf));
  });
});

describe('kdf', () => {
  it('ships profiles that only ever get more expensive', () => {
    expect(KDF_PROFILES.interactive.m).toBeLessThan(KDF_PROFILES.moderate.m);
    expect(KDF_PROFILES.moderate.m).toBeLessThan(KDF_PROFILES.sensitive.m);
  });

  it('is deterministic for a given passphrase, salt and cost', async () => {
    const salt = new Uint8Array(16).fill(1);
    expect(bytesToHex(await deriveKey('pw', salt, FAST.kdf))).toBe(
      bytesToHex(await deriveKey('pw', salt, FAST.kdf))
    );
    expect(bytesToHex(await deriveKey('pw', salt, FAST.kdf))).not.toBe(
      bytesToHex(await deriveKey('pw2', salt, FAST.kdf))
    );
  });

  it('rejects empty passphrases, short salts and downgraded cost', async () => {
    await expect(encrypt('x', '', FAST)).rejects.toThrow(InvalidParametersError);
    await expect(deriveKey('pw', new Uint8Array(8), FAST.kdf)).rejects.toThrow(InvalidParametersError);
    await expect(encrypt('x', PASSPHRASE, { kdf: { t: 1, m: 1, p: 1 } })).rejects.toThrow(
      InvalidParametersError
    );
  });
});

describe('armor', () => {
  it('round-trips through the text form', async () => {
    const armored = await encryptToString('hello', PASSPHRASE, FAST);
    expect(armored.startsWith(ARMOR_PREFIX)).toBe(true);
    await expect(decryptFromString(armored, PASSPHRASE)).resolves.toBe('hello');
  });

  it('tolerates surrounding whitespace and rejects foreign text', async () => {
    const armored = armor(await encrypt('hi', PASSPHRASE, FAST));
    expect(dearmor(`\n  ${armored}\n`)).toHaveLength(dearmor(armored).length);
    expect(() => dearmor('not-an-envelope')).toThrow(CorruptEnvelopeError);
    expect(() => dearmor(`${ARMOR_PREFIX}!!!!`)).toThrow(CorruptEnvelopeError);
  });
});

describe('raw key api', () => {
  const key = new Uint8Array(32).fill(42);

  it('round-trips payloads of every size, including empty', () => {
    for (const size of [0, 1, 15, 16, 17, 1024]) {
      const payload = new Uint8Array(size).map((_, i) => i % 251);
      expect(bytesToHex(openWithKey(key, sealWithKey(key, payload)))).toBe(bytesToHex(payload));
    }
  });

  it('rejects a wrong key, mismatched aad and tampered bytes', () => {
    const sealed = sealWithKey(key, 'value', 'KEY_NAME');
    expect(new TextDecoder().decode(openWithKey(key, sealed, 'KEY_NAME'))).toBe('value');
    expect(() => openWithKey(key, sealed, 'OTHER')).toThrow(WrongPassphraseError);
    expect(() => openWithKey(new Uint8Array(32).fill(7), sealed, 'KEY_NAME')).toThrow(
      WrongPassphraseError
    );
    sealed[sealed.length - 1] ^= 0x01;
    expect(() => openWithKey(key, sealed, 'KEY_NAME')).toThrow(WrongPassphraseError);
  });

  it('validates key length and payload length', () => {
    expect(() => sealWithKey(new Uint8Array(16), 'x')).toThrow(InvalidParametersError);
    expect(() => openWithKey(key, new Uint8Array(4))).toThrow(CorruptEnvelopeError);
  });
});

describe('deriveEnvelopeKey', () => {
  it('produces envelopes the passphrase alone can open', async () => {
    const derived = await deriveEnvelopeKey(PASSPHRASE, FAST.kdf);
    const envelope = encryptWithDerivedKey('reused key', derived);
    expect(new TextDecoder().decode(await decrypt(envelope, PASSPHRASE))).toBe('reused key');
    expect(parseHeader(envelope).kdf).toEqual(FAST.kdf);
  });

  it('uses a fresh nonce per call and rejects the wrong passphrase', async () => {
    const derived = await deriveEnvelopeKey(PASSPHRASE, FAST.kdf);
    const a = encryptWithDerivedKey('same', derived);
    const b = encryptWithDerivedKey('same', derived);
    expect(bytesToHex(a)).not.toBe(bytesToHex(b));
    await expect(decrypt(a, 'wrong')).rejects.toThrow(WrongPassphraseError);
  });
});
