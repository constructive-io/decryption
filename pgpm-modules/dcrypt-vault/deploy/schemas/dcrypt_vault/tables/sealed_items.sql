-- Deploy schemas/dcrypt_vault/tables/sealed_items to pg
-- requires: schemas/dcrypt_vault/schema

BEGIN;

CREATE TABLE dcrypt_vault.vault_keys (
  id text PRIMARY KEY,
  public_key text NOT NULL,
  private_key_enc bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE dcrypt_vault.vault_keys IS 'Per-vault asymmetric keypairs (e.g. write-only seal keypair); private keys are encrypted under the vault key';

CREATE TABLE dcrypt_vault.trusted_writers (
  id uuid PRIMARY KEY DEFAULT uuidv7(),
  key_id text NOT NULL UNIQUE,
  label text NOT NULL,
  public_key text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE dcrypt_vault.trusted_writers IS 'Registered Ed25519 writer public keys whose sealed drops auto-absorb silently';

CREATE TABLE dcrypt_vault.seen_nonces (
  nonce text PRIMARY KEY,
  seen_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE dcrypt_vault.seen_nonces IS 'Nonces of sealed items already processed by this vault, preventing replay';

CREATE TABLE dcrypt_vault.sealed_items (
  id uuid PRIMARY KEY DEFAULT uuidv7(),
  nonce text NOT NULL UNIQUE,
  envelope_json text NOT NULL,
  sender_key_id text,
  status text NOT NULL DEFAULT 'pending',
  created_at timestamptz NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE dcrypt_vault.sealed_items IS 'Pending sealed item envelopes awaiting user approval inside the vault';

COMMIT;
