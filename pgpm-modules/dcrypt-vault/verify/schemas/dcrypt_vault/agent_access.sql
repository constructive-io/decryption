-- Verify schemas/dcrypt_vault/agent_access on pg

BEGIN;

SELECT item_id, level, granted_at FROM dcrypt_vault.agent_access WHERE false;
SELECT actor FROM dcrypt_vault.audit_log WHERE false;
SELECT pg_catalog.has_function_privilege('dcrypt_vault.agent_reveal_field(uuid, text, text, text, boolean)', 'execute');

ROLLBACK;
