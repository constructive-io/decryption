-- Deploy schemas/dcrypt_vault/agent_access to pg
-- requires: schemas/dcrypt_vault/procedures/reveal_field

-- Which items a local agent may ask for, and a reveal path that enforces it.
--
-- An item is never reachable by an agent until its owner opts it in, and the
-- check lives here rather than in the caller, so no code path that reveals a
-- value for an agent can skip it. Every agent reveal is audited with who asked.
--
-- Written to be re-runnable: a vault is deployed once and later opens restore
-- its snapshot, so @decryption/vault runs this same file against vaults that
-- predate it.

BEGIN;

CREATE TABLE IF NOT EXISTS dcrypt_vault.agent_access (
  item_id uuid PRIMARY KEY REFERENCES dcrypt_vault.items (id) ON DELETE CASCADE,
  granted_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE dcrypt_vault.agent_access IS 'Items the owner has opted in to being requested by local agents; absent means never';

ALTER TABLE dcrypt_vault.audit_log ADD COLUMN IF NOT EXISTS actor text;

COMMENT ON COLUMN dcrypt_vault.audit_log.actor IS 'Who asked, as the caller described itself; null for the owner';

CREATE OR REPLACE FUNCTION dcrypt_vault.agent_reveal_field(
  in_item_id uuid,
  in_name text,
  in_key text,
  in_actor text
) RETURNS text
AS $$
DECLARE
  result text;
BEGIN
  IF in_actor IS NULL OR length(in_actor) = 0 THEN
    RAISE EXCEPTION 'an agent reveal must name who is asking';
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM dcrypt_vault.agent_access a
    JOIN dcrypt_vault.items i ON i.id = a.item_id
    WHERE a.item_id = in_item_id AND i.deleted_at IS NULL
  ) THEN
    RAISE EXCEPTION 'item % is not shared with agents', in_item_id
      USING ERRCODE = 'insufficient_privilege';
  END IF;

  SELECT pgp_sym_decrypt(f.value_enc, in_key)
  INTO result
  FROM dcrypt_vault.fields f
  WHERE f.item_id = in_item_id AND f.name = in_name;

  IF result IS NULL THEN
    RAISE EXCEPTION 'field "%" not found on item %', in_name, in_item_id;
  END IF;

  INSERT INTO dcrypt_vault.audit_log (item_id, field_name, action, actor)
  VALUES (in_item_id, in_name, 'agent_reveal', in_actor);

  RETURN result;
END;
$$
LANGUAGE plpgsql VOLATILE;

COMMENT ON FUNCTION dcrypt_vault.agent_reveal_field IS 'Decrypt one field for a local agent: refuses unless the item is opted in, and audits who asked';

COMMIT;
