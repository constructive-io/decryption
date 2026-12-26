# decryption

<p align="center">
  <img src="https://raw.githubusercontent.com/constructive-io/constructive/refs/heads/main/assets/outline-logo.svg" height="250">
  <br />
  Local-first password manager, encrypted vaults, team secrets, and cryptography tools for humans, teams, and agents
  <br />
  <a href="https://github.com/constructive-io/decryption/actions/workflows/ci.yml">
    <img height="20" src="https://github.com/constructive-io/decryption/actions/workflows/ci.yml/badge.svg" />
  </a>
  <a href="https://github.com/constructive-io/decryption/blob/main/LICENSE">
    <img height="20" src="https://img.shields.io/badge/license-MIT-blue.svg">
  </a>
  <a href="https://www.npmjs.com/package/decryption">
    <img height="20" src="https://img.shields.io/npm/v/decryption.svg" alt="decryption on npm">
  </a>
</p>

**Decryption by Constructive** is a local-first desktop password manager and encrypted vault application; **`dcrypt`** is its command-line companion, backed by modular TypeScript packages for envelope encryption, team secrets, passkeys, wallets, Shamir recovery, and lending secrets safely to AI coding agents.

Everything runs locally on your machine. The only component that touches the network is `dcrypt account` (`@decryption/accounts`), which talks only to the Constructive endpoint you configure.

## Desktop app

**Decryption by Constructive** (`apps/desktop`) is a native desktop app for managing passwords, secrets, one-time codes, passkeys, SSH keys, API keys, and crypto wallets locally — no cloud sync required. Download builds from [GitHub Releases](https://github.com/constructive-io/decryption/releases) or run it from source.

<p align="center">
  <img src="https://raw.githubusercontent.com/constructive-io/decryption/main/assets/desktop-passwords.png" alt="Decryption by Constructive — Passwords & logins" width="880" />
</p>

- **Encrypted local vaults** — Each vault runs PostgreSQL in-process (PGlite) and persists to disk as a single encrypted `.dcrypt` file; when locked, nothing leaks, not even item titles.
- **Multiple vaults & team sharing** — Create separate vaults (personal, passphrase-locked, or shared via X25519 recipient keys), export/import encrypted vault files, and generate Shamir break-glass recovery shares.

<p align="center">
  <img src="https://raw.githubusercontent.com/constructive-io/decryption/main/assets/desktop-vaults.png" alt="Decryption by Constructive — Vaults & sharing" width="880" />
</p>

- **Agent secret lending** — Let local coding agents and scripts borrow specific vault items for a single command without ever giving them your master password. Control every item individually (`Never`, `Ask me`, or `Allow`), approve requests in the app (with Touch ID on macOS), and revoke all grants instantly on lock.

<p align="center">
  <img src="https://raw.githubusercontent.com/constructive-io/decryption/main/assets/desktop-agents.png" alt="Decryption by Constructive — Agent access" width="880" />
</p>

- **Built-in everyday tools** — One-time TOTP codes, password generator, OS credential store / Touch ID unlock, encrypted backup and restore, Constructive account connections, and an offline crypto workbench for BIP39 wallets, file encryption, and Shamir split/combine.

## CLI (`dcrypt`)

Install the CLI globally (or run with `npx decryption --help`):

```bash
npm install -g decryption
dcrypt --help
```

### Quick start

```bash
# Encrypt a short secret or stream any file to X25519 recipients
dcrypt encrypt --in secret.txt
dcrypt encrypt --binary --recipient dcrypt1… --in backup.tar --out backup.tar.dcrypt

# Keep private folders encrypted inside a git repository
dcrypt encrypt-section finance          # finance/ → finance.tar.dcrypt
dcrypt decrypt-workspace                # decrypt every section with one prompt
dcrypt guard install && dcrypt doctor   # pre-commit plaintext guard & health checks

# Team secrets without resharing a passphrase or writing plaintext .env files
dcrypt secrets init && dcrypt secrets set DATABASE_URL
dcrypt secrets run -- pnpm dev

# Lend a vault secret to a local AI agent or script for one command
dcrypt agent list                       # opted-in item names only, never values
dcrypt agent run --secret GITHUB_TOKEN=GitHub -- gh pr list

# Offline wallets & Shamir break-glass recovery
dcrypt wallet create --words 24
dcrypt shamir split --shares 5 --threshold 3

# Constructive accounts & API keys stored straight in the vault
dcrypt account signin me@example.com --endpoint https://auth.example.com/graphql
dcrypt account key create ci --expires-days 30
```

See the [`@decryption/cli` README](./packages/cli) for the full command reference, encrypted workspace workflow, and non-interactive CI usage.

## Packages

Install individual libraries directly (e.g. `npm install @decryption/vault` or `npm install @decryption/core`):

| Package | npm | Source | Description |
|---------|-----|--------|-------------|
| **@decryption/vault** | [![npm](https://img.shields.io/npm/v/@decryption/vault.svg)](https://www.npmjs.com/package/@decryption/vault) | [GitHub](./packages/vault) | Passphrase- and key-locked local vault runtime backed by in-process PGlite |
| **@decryption/core** | [![npm](https://img.shields.io/npm/v/@decryption/core.svg)](https://www.npmjs.com/package/@decryption/core) | [GitHub](./packages/core) | Versioned Argon2id + XChaCha20-Poly1305 envelopes and streamed chunked file encryption |
| **@decryption/keys** | [![npm](https://img.shields.io/npm/v/@decryption/keys.svg)](https://www.npmjs.com/package/@decryption/keys) | [GitHub](./packages/keys) | X25519 identities, `dcrypt1…` recipient strings, and recipient-encrypted files |
| **@decryption/secrets** | [![npm](https://img.shields.io/npm/v/@decryption/secrets.svg)](https://www.npmjs.com/package/@decryption/secrets) | [GitHub](./packages/secrets) | Commit-friendly team secrets files, recipient rekeying, and `.env` / shell / JSON / YAML export |
| **@decryption/agent** | [![npm](https://img.shields.io/npm/v/@decryption/agent.svg)](https://www.npmjs.com/package/@decryption/agent) | [GitHub](./packages/agent) | Local socket broker for lending vault secrets to coding agents one command at a time |
| **@decryption/webauthn** | [![npm](https://img.shields.io/npm/v/@decryption/webauthn.svg)](https://www.npmjs.com/package/@decryption/webauthn) | [GitHub](./packages/webauthn) | Software WebAuthn authenticator storing P-256 passkeys inside the vault |
| **@decryption/accounts** | [![npm](https://img.shields.io/npm/v/@decryption/accounts.svg)](https://www.npmjs.com/package/@decryption/accounts) | [GitHub](./packages/accounts) | Constructive accounts, scoped principals, and API keys held in the local vault |
| **@decryption/shamir** | [![npm](https://img.shields.io/npm/v/@decryption/shamir.svg)](https://www.npmjs.com/package/@decryption/shamir) | [GitHub](./packages/shamir) | Authenticated, versioned Shamir secret sharing for break-glass recovery |
| **@decryption/wallet** | [![npm](https://img.shields.io/npm/v/@decryption/wallet.svg)](https://www.npmjs.com/package/@decryption/wallet) | [GitHub](./packages/wallet) | Offline BIP39 mnemonics, BIP32 HD derivation, and multi-chain address encoding |
| **@decryption/cosmology-compat** | [![npm](https://img.shields.io/npm/v/@decryption/cosmology-compat.svg)](https://www.npmjs.com/package/@decryption/cosmology-compat) | [GitHub](./packages/cosmology-compat) | Byte-compatible reader and upgrade path for legacy cosmology CLI ciphertexts |
| **@decryption/cli** | [![npm](https://img.shields.io/npm/v/@decryption/cli.svg)](https://www.npmjs.com/package/@decryption/cli) | [GitHub](./packages/cli) | The `dcrypt` command-line interface |
| **decryption** | [![npm](https://img.shields.io/npm/v/decryption.svg)](https://www.npmjs.com/package/decryption) | [GitHub](./packages/decryption) | Short global install alias for `dcrypt` |

This repository also includes:

- **`apps/desktop`** ([source](./apps/desktop)) — **Decryption by Constructive**, the Electron + React desktop application.
- **`pgpm-modules/dcrypt-vault`** ([source](./pgpm-modules/dcrypt-vault)) — The modular PostgreSQL schema (items, fields, folders, tags, password history, TOTP, sealed drops, agent access, and audit log) deployed inside every vault.

## Developing

```bash
pnpm install
pnpm build
pnpm test

# Launch the desktop app in development mode
pnpm --filter dcrypt-desktop dev
```

## Security model

- **Authenticated encryption** — Passphrase envelopes use Argon2id + XChaCha20-Poly1305 AEAD; large files and vaults use 64 KiB ChaCha20-Poly1305 STREAM chunks (the [age](https://age-encryption.org/v1) payload construction), authenticated chunk by chunk so reordering, truncation, or tampering fails loudly.
- **Zero-leak local vaults** — Vault databases run in-process and serialize to a single encrypted `.dcrypt` file on disk. Passphrases are never read from CLI arguments, and private keys are never written to disk unencrypted.
- **Per-recipient sharing** — Shared vaults, files, and team secrets use X25519 per-recipient wrapping so adding or removing teammates never requires resharing a passphrase. Shamir shares are reserved for break-glass recovery.
- **Scoped agent access** — Agents talk to an owner-only local Unix socket (`~/.dcrypt/run/agent.sock`) and can only request opted-in personal vault items; captured output masks leaked secret values, every release is logged, and locking the app ends all grants immediately.
- **Audit status** — The underlying cryptographic primitives are third-party audited upstream (excluding Argon2id); the envelope formats, vault runtime, CLI, and desktop app built on top of them have not yet undergone an independent third-party audit.

## Credits

- Built on Paul Miller's [`@noble`](https://paulmillr.com/noble/) and [`@scure`](https://github.com/paulmillr/scure-base) cryptographic libraries (vendored internally as dual CJS/ESM packages) and the [age](https://age-encryption.org) STREAM chunked file specification.
- **🛠 Built by the [Constructive](https://constructive.io) team — creators of modular Postgres tooling for secure, composable backends. If you like our work, contribute on [GitHub](https://github.com/constructive-io).**

## Disclaimer

AS DESCRIBED IN THE LICENSES, THE SOFTWARE IS PROVIDED "AS IS", AT YOUR OWN RISK, AND WITHOUT WARRANTIES OF ANY KIND.

No developer or entity involved in creating this software will be liable for any claims or damages whatsoever associated with your use, inability to use, or your interaction with other users of the code, including any direct, indirect, incidental, special, exemplary, punitive or consequential damages, or loss of profits, cryptocurrencies, tokens, or anything else of value.
