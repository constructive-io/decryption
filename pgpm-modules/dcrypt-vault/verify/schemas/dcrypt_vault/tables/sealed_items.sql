-- Verify schemas/dcrypt_vault/tables/sealed_items on pg

BEGIN;

SELECT id, public_key, private_key_enc, created_at FROM dcrypt_vault.vault_keys WHERE false;
SELECT id, key_id, label, public_key, created_at FROM dcrypt_vault.trusted_writers WHERE false;
SELECT nonce, seen_at FROM dcrypt_vault.seen_nonces WHERE false;
SELECT id, nonce, envelope_json, sender_key_id, status, created_at, received_at FROM dcrypt_vault.sealed_items WHERE false;

ROLLBACK;
