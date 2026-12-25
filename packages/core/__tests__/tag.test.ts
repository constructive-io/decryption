import { hkdf } from '@decryption/hashes/hkdf';
import { hmac } from '@decryption/hashes/hmac';
import { sha256 } from '@decryption/hashes/sha2';
import { bytesToHex, utf8ToBytes } from '@decryption/hashes/utils';

import {
  authenticationTag,
  encodeFileHeader,
  InvalidParametersError,
  parseFileHeader,
  verifyAuthenticationTag,
} from '../src';

describe('authentication tags', () => {
  const key = new Uint8Array(32).fill(7);
  const data = utf8ToBytes('who may open this');

  it('is HMAC-SHA256 under a key derived for one context', () => {
    const expected = hmac(sha256, hkdf(sha256, key, undefined, utf8ToBytes('a-context'), 32), data);
    expect(bytesToHex(authenticationTag(key, 'a-context', data))).toBe(bytesToHex(expected));
    expect(bytesToHex(authenticationTag(key, utf8ToBytes('a-context'), data))).toBe(bytesToHex(expected));
  });

  it('verifies only the same key, context and data', () => {
    const tag = authenticationTag(key, 'a-context', data);
    expect(verifyAuthenticationTag(key, 'a-context', data, tag)).toBe(true);
    expect(verifyAuthenticationTag(key, 'another-context', data, tag)).toBe(false);
    expect(verifyAuthenticationTag(new Uint8Array(32).fill(8), 'a-context', data, tag)).toBe(false);
    expect(verifyAuthenticationTag(key, 'a-context', utf8ToBytes('who may open that'), tag)).toBe(false);
    expect(verifyAuthenticationTag(key, 'a-context', data, tag.subarray(0, 16))).toBe(false);
    expect(() => authenticationTag(key, '', data)).toThrow(InvalidParametersError);
  });

  it('is what the file header carries, under the header context', () => {
    const header = parseFileHeader(encodeFileHeader(key, [{ type: 2, body: new Uint8Array(40) }]));
    expect(bytesToHex(header.mac)).toBe(bytesToHex(authenticationTag(key, 'header', header.authenticated)));
  });
});
