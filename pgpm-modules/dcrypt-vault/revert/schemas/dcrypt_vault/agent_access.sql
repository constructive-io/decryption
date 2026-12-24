-- Revert schemas/dcrypt_vault/agent_access from pg

BEGIN;

DROP FUNCTION dcrypt_vault.agent_reveal_field(uuid, text, text, text, boolean);
ALTER TABLE dcrypt_vault.audit_log DROP COLUMN actor;
DROP TABLE dcrypt_vault.agent_access;

COMMIT;
