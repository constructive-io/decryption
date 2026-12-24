---
name: dcrypt
description: "Local-first CLI for write-only sealed vault drops, borrowing vault secrets for one command, team secrets, and git leak protection (`decryption` / `@decryption/cli`). Use when asked to 'seal a secret into a vault', 'drop credentials without the master password', 'ingest sealed items', 'manage trusted writer keys', 'set seal policy', 'rotate seal key', 'review pending drops', 'use a password or token from the vault in a command', 'borrow a credential from the vault', 'run a command with team secrets', 'import or export .env secrets', 'manage secret recipients', 'prevent git secret leaks', 'install dcrypt guard', or when working with `dcrypt` CLI workflows in automated agents or CI."
compatibility: dcrypt CLI (`decryption` or `@decryption/cli`), Node.js 22+
metadata:
  author: constructive-io
  version: "1.1.0"
---

# dcrypt

`dcrypt` is the local-first command-line companion to **Decryption by Constructive**. It runs offline (only `dcrypt account` touches the network) and shares vault files byte-for-byte with the desktop app.

```bash
npm install -g decryption   # or: npm install -g @decryption/cli
dcrypt --help
```

## When to Apply

Use this skill when:
- **Depositing credentials from an agent or remote host without holding the master password:** write-only sealed drop-in items (`dcrypt vault pubkey`, `dcrypt seal`, `dcrypt vault drop`, `dcrypt vault ingest`)
- **Authorizing automated writers and governing unsigned drops:** Ed25519 writer keys (`dcrypt vault writers`), unsigned drop policies (`dcrypt vault seal-policy`), pending approval queues (`dcrypt vault pending`), and seal key rotation (`dcrypt vault rotate-seal-key`)
- **Using a credential that lives in the person's vault, for one command:** `dcrypt agent list`, `dcrypt agent run --secret ENV=item -- <cmd>`, approved by the person in the desktop app
- **Injecting or sharing team secrets in repos and CI:** `dcrypt secrets run`, `import`/`export`, recipient management, and rekeying
- **Keeping plaintext secrets out of git:** `dcrypt guard`, pre-commit hooks, CI checks, and allow-list snippets

## Agent Security Rules

1. **Never pass passphrases in argv.** `--passphrase` is rejected outright because argv is visible to other processes. Use `--passphrase-file <path>`, `--passphrase-stdin`, `DCRYPT_PASSPHRASE`, or `dcrypt passphrase remember identity|vault`.
2. **Never put secret values in argv or shell history.** Pipe values on stdin or pass `--in <file>`, and write outputs with `--out <file>` (created with mode `0600`).
3. **Prefer write-only sealed drops for agent-generated credentials.** Agents provisioning API keys, logins, SSH keys, or wallets should seal them to the vault's public target (`dcrypt seal` / `dcrypt vault drop`) instead of requesting the vault master password.
4. **Prefer `dcrypt secrets run -- <cmd>` over exporting `.env` files.** Inject decrypted secrets directly into the child process environment so plaintext never touches disk.
5. **Use `--json` for programmatic parsing** and check exit codes rather than parsing human-formatted text.
6. **Borrow, don't ask.** When a command needs a password or token the person keeps in their vault, run it with `dcrypt agent run --secret ENV=item -- <cmd>`. Never ask the person to paste a secret into the conversation, and never ask for the master password.
7. **Leave borrowed values in the command's environment.** Do not echo them, write them to a file, or pass them on in arguments. Ask for one secret per need, in the command that uses it.

---

## 1. Write-Only Sealed Drop-In Items

Sealed drops let any agent, script, or remote machine encrypt new items to a vault's X25519 write-only public key (`vault_pub`) **without the master password and without an open Desktop process**. Drops land in an on-disk queue and are unsealed and absorbed automatically the next time the vault is unlocked (or immediately by the Desktop live watcher).

### Step 1: Export the Vault's Public Target

```bash
# Print compact target string: dcrypt-vault:v1:<vault_id>:<vault_pub>
dcrypt vault pubkey

# Export a target file for another machine or agent
dcrypt vault pubkey --out vault.pub.json

# Target a non-default vault (otherwise personal, or DCRYPT_VAULT)
dcrypt vault pubkey --vault work --out work.pub.json --json
```

- When `~/.dcrypt/data/db/vault.pub.json` (or `vaults/<name>.pub.json`) is already cached, `dcrypt vault pubkey` requires **no master password**.
- If the vault has never been unlocked since creation/restore, it unlocks once to read and cache the public target.

### Step 2: Seal Locally (`dcrypt vault drop`) or Cross-Machine (`dcrypt seal` + `dcrypt vault ingest`)

**Same machine — drop directly into the local vault queue (no master password):**

```bash
# Single item from stdin (leading/trailing whitespace in the secret is preserved)
printf '%s' "$API_TOKEN" | dcrypt vault drop "Stripe CI" \
  --kind api_key \
  --url https://dashboard.stripe.com \
  --tag billing --tag ci \
  --folder Production

# Single login item with username and value from file
dcrypt vault drop "GitHub Bot" \
  --kind login \
  --username bot-user \
  --in token.txt \
  --vault work

# Batch or multi-field drop from JSON
dcrypt vault drop --from-file creds.json --vault work --json
```

**Remote machine / agent VM — produce a portable sealed packet (needs no local vault or master password):**

```bash
# Seal to a compact target string or vault.pub.json file
printf '%s' "$SECRET" | dcrypt seal --to "$VAULT_TARGET" "Staging DB" --kind login --username app

# Pipe a batch over SSH straight into the destination vault's queue
dcrypt seal --to vault.pub.json --from-file creds.json | ssh host dcrypt vault ingest

# Or write a packet file and ingest later
dcrypt seal --to vault.pub.json --from-file creds.json --out drop.sealed.json
dcrypt vault ingest drop.sealed.json --vault work --json
```

#### Item Kinds and Default Fields

Supported `--kind` values: `login` (default), `note`, `card`, `identity`, `wallet`, `totp`, `ssh_key`, `account`, `api_key`, `passkey`.

| Kind | Default `--field` | Default purpose |
|------|-------------------|-----------------|
| `login` | `password` | `password` |
| `totp` | `seed` | `totp_seed` |
| `wallet` | `mnemonic` | `mnemonic` |
| `ssh_key` | `private_key` | `private_key` |
| `api_key` | `token` | `token` |
| *(others)* | `value` | `text` |

#### `--from-file` JSON Format

Accepts a single item object, an array of item objects, or `{ "items": [ ... ] }`:

```json
{
  "items": [
    {
      "kind": "login",
      "title": "Staging Postgres",
      "fields": {
        "username": "app_user",
        "password": "generated-password"
      },
      "urls": ["https://staging.example.com"],
      "tags": ["staging", "db"],
      "folder": "Infrastructure"
    },
    {
      "kind": "api_key",
      "title": "Deploy Token",
      "fields": [
        { "name": "token", "purpose": "token", "value": "tok_live_...", "concealed": true }
      ]
    }
  ]
}
```

Valid field `purpose` values: `username`, `password`, `totp_seed`, `mnemonic`, `private_key`, `text`, `url`, `token`.

### Step 3: Trusted Ed25519 Writer Keys (`dcrypt vault writers`)

Registering an agent's Ed25519 writer key lets the vault cryptographically verify who sealed a drop. Signed drops from a trusted writer are absorbed directly, bypassing the unsigned drop policy. Unknown, revoked, or invalid signatures are always rejected and quarantined.

```bash
# 1. Agent generates an Ed25519 writer keypair (saved mode 0600)
dcrypt vault writers keygen --label ci-agent --out agent-writer.json

# 2. Vault owner registers the agent's public key (accepts ed25519:<hex>, 64-char hex, or ssh-ed25519 line/file)
dcrypt vault writers add ed25519:<hex> --label ci-agent --vault work

# 3. Agent signs drops via --writer-key or DCRYPT_WRITER_KEY_FILE
dcrypt seal --to vault.pub.json --from-file creds.json --writer-key agent-writer.json
DCRYPT_WRITER_KEY_FILE=agent-writer.json dcrypt vault drop "CI Token" --kind api_key --in token.txt

# List or revoke trusted writers (requires unlocking the vault)
dcrypt vault writers list --vault work --json
dcrypt vault writers rm ci-agent --vault work   # accepts key_id or label
```

Adding a writer automatically saves and drains any queued drops already waiting in the dropbox.

### Step 4: Unsigned Drop Policy & Pending Review

Control how **unsigned** drops are handled when the vault drains its dropbox:

```bash
# Read current policy
dcrypt vault seal-policy --vault work

# Set policy (saves and immediately drains queued drops)
dcrypt vault seal-policy inbox --vault work     # default: absorb immediately and tag "Inbox"
dcrypt vault seal-policy approve --vault work   # hold in pending queue for manual approval
dcrypt vault seal-policy reject --vault work    # reject unsigned drops (require trusted writers)
```

When using `approve` policy, review queued unsigned drops:

```bash
dcrypt vault pending list --vault work --json         # shows id, kind, title, field names (never values)
dcrypt vault pending approve <id-or-nonce> --vault work
dcrypt vault pending reject <id-or-nonce> --vault work
```

### Step 5: Rotating the Seal Key

```bash
dcrypt vault rotate-seal-key --vault work --json
```

Rotates the vault's X25519 seal keypair (`vault_pub`/`vault_priv`) without changing the master password, updates the cached `.pub.json`, and automatically re-seals any pending drops under the new key so nothing awaiting approval is stranded. Distribute the new target to remote writers.

### Queue Layout, Replay Protection & Quarantine

- Dropped packets wait as `.sealed.json` files in `~/.dcrypt/data/db/sealed/<vault>/`.
- On unlock, `dcrypt` unseals every queued file, saves the vault, and deletes consumed files only after `vault.save()` succeeds.
- Every processed nonce is recorded to reject replays. Invalid, tampered, wrong-vault, replayed, or unauthorized envelopes are moved to `~/.dcrypt/data/db/sealed/<vault>/rejected/`.

---

## 2. Team Secrets (`dcrypt secrets`)

Team secrets store each value encrypted individually in a committable JSON file using X25519 per-recipient wrapping (no shared passphrase).

### Identity Setup

```bash
dcrypt keys generate                # create X25519 identity at ~/.dcrypt/config/identity.json
dcrypt keys show                    # print your dcrypt1… public recipient string
dcrypt keys verify                  # verify passphrase unlocks your identity
```

### Creating, Reading, and Running With Secrets

Every `dcrypt secrets` subcommand targets `~/.dcrypt/data/vaults/default.json` unless you pass `--vault <name>` or `--file <path>` (e.g., `--file ./secrets.prod.json` committed in a repo).

```bash
# Initialize a team secrets file with yourself as first recipient
dcrypt secrets init --file secrets.prod.json

# Store, read, list, and delete individual secrets
printf '%s' "$DATABASE_URL" | dcrypt secrets set DATABASE_URL --file secrets.prod.json
dcrypt secrets set API_KEY --in key.txt --file secrets.prod.json
dcrypt secrets list --file secrets.prod.json          # names only; no passphrase required
dcrypt secrets get DATABASE_URL --file secrets.prod.json
dcrypt secrets rm OLD_KEY --file secrets.prod.json

# Run a command with all secrets injected into its environment (preferred — no .env on disk)
dcrypt secrets run --file secrets.prod.json -- pnpm dev
dcrypt secrets run --vault production -- npm start
```

### Importing and Exporting `.env`

```bash
# Import a .env file (or stdin with --in -)
dcrypt secrets import --in .env.local --file secrets.prod.json

# Export secrets as dotenv (default), json, yaml, or shell
dcrypt secrets export --file secrets.prod.json --format dotenv --out .env
dcrypt secrets export --file secrets.prod.json --format json
dcrypt secrets export --file secrets.prod.json --format shell
```

### Recipient Management and Rekeying

```bash
dcrypt secrets recipients --file secrets.prod.json --json
dcrypt secrets add-recipient --label ada --recipient dcrypt1… --file secrets.prod.json
dcrypt secrets rm-recipient ada --file secrets.prod.json     # accepts label or dcrypt1… key; rekeys
dcrypt secrets rekey --file secrets.prod.json                # rotate file key without changing recipients
```

Both `add-recipient` and `rm-recipient` automatically rekey the vault file.

---

## 3. Git Leak Protection (`dcrypt guard`)

`dcrypt guard` inspects what git would record and blocks commits or CI builds on three violations:
1. A file inside an encrypted section's plaintext folder.
2. A `*.dcrypt` file whose content is not actually encrypted.
3. A file matched by `.gitignore` that was force-added (`git add -f`).

### Commands

```bash
dcrypt guard                  # check staged files (default; equivalent to --staged)
dcrypt guard --all            # check every tracked file (use in CI)
dcrypt guard install          # install fail-closed .git/hooks/pre-commit (refuses if dcrypt not on PATH)
dcrypt guard install --force  # replace an existing non-dcrypt pre-commit hook
dcrypt guard --json           # structured { ok, checked, violations } output
```

Pass `--workspace <dir>` if running outside the repository root (defaults to the nearest parent containing `recipients.txt`, otherwise cwd).

### Ready-to-Paste Snippets

```bash
dcrypt guard snippet                  # list available snippets
dcrypt guard snippet gitignore > .gitignore           # allow-list: ignores everything unless named
dcrypt guard snippet gitattributes > .gitattributes   # puts *.tar.dcrypt bundles in Git LFS
dcrypt guard snippet recipients > recipients.txt      # recipient list template (include a recovery key)
dcrypt guard snippet hook                             # pre-commit hook script
dcrypt guard snippet ci                               # GitHub Actions step running `guard --all`
```

### Encrypted Workspaces Quick Reference

When working in a repo with encrypted section folders (`<section>/` ↔ `<section>.tar.dcrypt`):

```bash
dcrypt doctor                    # read-only check of identity, recipients (incl. recovery key), hook, LFS, tracked plaintext
dcrypt status                    # per-section state: in sync | plaintext changed | bundle changed | conflict | not decrypted
dcrypt decrypt-workspace         # decrypt all changed bundles with one passphrase prompt
dcrypt encrypt-section finance   # re-encrypt one folder (public keys only; no passphrase needed)
```

---

## 4. Borrowing a Vault Secret for One Command (`dcrypt agent`)

The desktop app, while it is open and unlocked with agent access turned on, lends items of the person's personal vault to one command at a time. The master password is never involved. The person sets each item to one of three levels in the app:

| Level | What happens when you ask |
|-------|---------------------------|
| Never (the default) | The item does not exist as far as `dcrypt agent` can tell. |
| Ask me | The app shows the person your name, folder, the whole command and each secret. They deny, allow once, or allow for an hour. |
| Allow | The value is handed over at once, with no prompt. |

```bash
# Is the app serving, and is the vault unlocked?
dcrypt agent status --json            # { "serving": true, "unlocked": true, "socket": "…" }

# What may be asked for: titles, levels and field names, never values
dcrypt agent list
dcrypt agent list --json              # { "items": [ { "id", "title", "kind", "level", "fields": [ { "name", "concealed" } ] } ] }

# Run one command with a secret in its environment
dcrypt agent run --secret GITHUB_TOKEN=GitHub -- gh pr list

# Name the field when an item has several secret fields; repeat --secret for more than one
dcrypt agent run --secret PGUSER="Staging DB#username" --secret PGPASSWORD="Staging DB#password" -- psql -h db.internal

# Say who is asking, in words the person will recognise in the prompt
dcrypt agent run --as "deploy script" --secret NPM_TOKEN=npm -- npm publish
```

- `ENV=item` takes an item's title or id. `ENV=item#field` names the field. With no field, the item's one secret field is used; an item with several needs the field named.
- The command after `--` runs directly, not through a shell. For pipes or `&&`, write a script file and run that: the person approves the command they are shown, and a command longer than 600 characters is refused because it cannot be shown in full.
- An "Ask me" request waits for the person for up to two minutes. Tell them a prompt is waiting in Decryption, and allow the command at least that long.
- "Allow for 1 hour" covers later requests from the same caller name, in the same folder, for the same item and field. Keep `--as` and the working directory the same to stay within it.
- Where the command's output is captured, any borrowed value in it is replaced by `[hidden:ENV]`. Seeing that placeholder means the command printed the secret; it is not an error.
- Only the personal vault is lent from. Locking the app, or turning agent access off, ends every grant and every waiting request.

| Exit code | Meaning for `dcrypt agent` | What to do |
|-----------|----------------------------|------------|
| `0` | The command ran and succeeded | |
| `2` | The vault is locked | Ask the person to unlock Decryption |
| `4` | The app is not serving, or no item agents may use has that name | Ask the person to open Decryption and turn on agent access, or to set the item's "Agents" level; `dcrypt agent list` shows what exists |
| `5` | The person declined | Do not retry without asking them |
| other | The command's own exit code | |

---

## 5. Non-Interactive & CI Reference

When stdin is a pipe or file, `dcrypt` never prompts; a missing required passphrase fails immediately instead of hanging.

### Resolution Order

`explicit flag` → `environment variable` → `stdin` → `OS credential store` (if remembered) → `interactive prompt` (TTY only). Pass `--ask` to bypass a remembered passphrase.

### Environment Variables

| Variable | Used by |
|----------|---------|
| `DCRYPT_PASSPHRASE` | Any command requiring an identity or vault passphrase |
| `DCRYPT_VAULT` | Default vault name for `dcrypt vault …` (default: `personal`) |
| `DCRYPT_WRITER_KEY_FILE` | Default Ed25519 writer key file for `dcrypt seal` and `dcrypt vault drop` |
| `APPSTASH_BASE_DIR` | Override `~/.dcrypt` storage root (useful for isolated test profiles) |
| `DCRYPT_AUTH_ENDPOINT` / `DCRYPT_ACCOUNT_PASSWORD` | Unattended `dcrypt account` commands |
| `MNEMONIC` / `DCRYPT_MNEMONIC` | `dcrypt wallet address` / `validate` |
| `KEYCHAIN_ACCOUNT` / `DCRYPT_KEYCHAIN_ACCOUNT` | `dcrypt keychain` namespace (default: `dcrypt`) |

### Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Usage error (or guard violation) |
| `2` | Wrong passphrase, or ciphertext was tampered with; for `dcrypt agent`, the vault is locked |
| `3` | Corrupt or unsupported input (including invalid sealed envelope or manifest mismatch) |
| `4` | Not found (missing vault, identity, file, item, or LFS pointer not downloaded); for `dcrypt agent`, the app is not serving |
| `5` | Identity is not a recipient of this file; for `dcrypt agent`, the person declined |

### Storage Layout

```text
~/.dcrypt/
  config/identity.json              X25519 identity (passphrase-encrypted)
  config/agent.json                 Whether the desktop app serves agents (no secrets)
  run/agent.sock                    The desktop app's agent socket, while it serves (this user only)
  data/vaults/<name>.json           Team secrets files (`dcrypt secrets`)
  data/db/vault.dcrypt              Personal vault (shared with Desktop app)
  data/db/vault.pub.json            Cached write-only public target (personal)
  data/db/vaults/<name>.dcrypt      Named vaults
  data/db/vaults/<name>.pub.json    Cached write-only public target (named)
  data/db/sealed/<vault>/           Pending .sealed.json dropbox queue
  data/db/sealed/<vault>/rejected/  Quarantined invalid/replayed/unauthorized drops
```
