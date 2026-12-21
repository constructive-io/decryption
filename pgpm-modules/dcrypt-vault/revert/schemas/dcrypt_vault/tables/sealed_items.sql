-- Revert schemas/dcrypt_vault/tables/sealed_items from pg

BEGIN;

DROP TABLE IF EXISTS dcrypt_vault.sealed_items;
DROP TABLE IF EXISTS dcrypt_vault.seen_nonces;
DROP TABLE IF EXISTS dcrypt_vault.trusted_writers;
DROP TABLE IF EXISTS dcrypt_vault.vault_keys;

COMMIT;
