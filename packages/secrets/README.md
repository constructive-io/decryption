# @decryption/secrets

<p align="center" width="100%">
  <img height="250" src="https://raw.githubusercontent.com/constructive-io/constructive/refs/heads/main/assets/outline-logo.svg" />
</p>

<p align="center" width="100%">
  <a href="https://github.com/constructive-io/decryption/actions/workflows/ci.yml">
    <img height="20" src="https://github.com/constructive-io/decryption/actions/workflows/ci.yml/badge.svg" />
  </a>
  <a href="https://github.com/constructive-io/decryption/blob/main/LICENSE">
    <img height="20" alt="MIT license" src="https://img.shields.io/badge/license-MIT-blue.svg" />
  </a>
  <a href="https://www.npmjs.com/package/@decryption/secrets"><img height="20" src="https://img.shields.io/github/package-json/v/constructive-io/decryption?filename=packages%2Fsecrets%2Fpackage.json"/></a>
</p>


Team secrets in a file you can commit. Every value is encrypted individually, so a pull request
shows *which* secret changed without revealing any of them, and membership is managed by adding or
removing recipients rather than by resharing a passphrase.

## Installation

```bash
npm install @decryption/secrets
```

## Usage

```typescript
import {
  createVault,
  setValues,
  getValue,
  addRecipient,
  exportValues,
  serializeVault,
  parseVault,
} from '@decryption/secrets';

let vault = createVault({
  name: 'production',
  recipients: [{ label: 'dan', recipient: 'dcrypt1…' }],
});

vault = setValues(vault, me, {
  DATABASE_URL: 'postgres://…',
  STRIPE_KEY: 'sk_live_…',
});

writeFileSync('secrets/production.json', serializeVault(vault));
```

Reading, on another machine:

```typescript
const vault = parseVault(readFileSync('secrets/production.json', 'utf8'));
getValue(vault, me, 'DATABASE_URL');
writeFileSync('.env', exportValues(vault, me, 'dotenv'));
```

Formats: `dotenv`, `shell` (`export FOO='…'`), `yaml`, `json`.

## Membership

```typescript
vault = addRecipient(vault, me, { label: 'ada', recipient: 'dcrypt1…' });
vault = removeRecipient(vault, me, 'ada');
```

Both **rekey the vault**: a fresh file key is generated and every value re-encrypted, so a new
recipient cannot read older copies of the file, and a removed one cannot read newer ones. Rotate
the underlying credentials too — anything a departing teammate already read is already read.

## File format

```json
{
  "dcrypt": 2,
  "name": "production",
  "recipients": [{ "label": "owner", "recipient": "dcrypt1…" }],
  "keys": [{ "recipient": "9f2c…", "ephemeral": "…", "wrapped": "…" }],
  "mac": "…hex…",
  "values": {
    "DATABASE_URL": "…base64…",
    "STRIPE_KEY": "…base64…"
  }
}
```

- One **file key** encrypts all values; `keys` holds one X25519 stanza per recipient
  ([`@decryption/keys`](../keys)).
- `mac` is a tag over the name, the recipients (with their labels) and the wrapped keys, made with
  the file key: HMAC-SHA256 under `HKDF-SHA256(file key, info = "dcrypt-secrets-recipients-v2")`.
  It is checked every time the file is opened. Someone who can edit the file but holds no key
  cannot add, remove or relabel a recipient without the file refusing to open, so a rekey never
  hands the new file key to a recipient who was added by hand.
- Each value is XChaCha20-Poly1305 with the secret's own name as associated data, so a ciphertext
  copied to a different key fails to decrypt instead of silently succeeding. From version 2 the
  associated data names the file's version as well (`dcrypt-secret-v2:<name>`), so a file cannot
  be marked as an older version, which has no `mac` to check, and still open its values.
- Recipients, stanzas and secret names are sorted, and the file ends with a newline — serializing
  the same logical vault twice gives identical bytes, which keeps diffs minimal.
- Secret **names are not encrypted**. That is deliberate: it is what makes reviews useful. Do not
  put sensitive information in a key name.

### Files from before version 2

A `"dcrypt": 1` file has no `mac`. It still opens, and its values can still be set and removed;
it stays a version 1 file while that is all that happens to it. A rekey is different: the new
file key goes to whoever the file lists, and nothing in a version 1 file says that list is the
one its members wrote. So `addRecipient`, `removeRecipient` and `rotateFileKey` refuse a version 1
file with `UnconfirmedRecipientsError` (it carries the list) until the caller says which
recipients it expects:

```typescript
vault = rotateFileKey(vault, me, {
  confirmedRecipients: ['dcrypt1…', 'dcrypt1…'], // from a copy you trust, or checked by a person
});
```

The rekey goes ahead only if the file lists exactly those, and the result is a version 2 file.
From the command line: check `dcrypt secrets recipients`, then repeat the command with
`--confirm-recipients`. Releases older than this one cannot read a version 2 file, so everyone
who shares the file needs to update before it is rekeyed.

## Break-glass recovery

```typescript
import { splitRecoveryIdentity, recoverIdentity } from '@decryption/secrets';

const shares = splitRecoveryIdentity(breakGlass, { shares: 5, threshold: 3 });
const restored = recoverIdentity([shares[0], shares[3], shares[4]]);
```

Add `breakGlass` to the vault as an ordinary recipient and give one share to each custodian.
Shamir is for this case only — see [`@decryption/shamir`](../shamir).
