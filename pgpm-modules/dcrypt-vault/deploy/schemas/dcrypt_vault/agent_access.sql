-- Deploy schemas/dcrypt_vault/agent_access to pg
-- requires: schemas/dcrypt_vault/procedures/reveal_field

-- Which items a local agent may use, and a reveal path that enforces it.
--
-- An item is never reachable by an agent until its owner opts it in, and the
-- check lives here rather than in the caller, so no code path that reveals a
-- value for an agent can skip it. Every agent reveal is audited with who asked.
--
-- An item opted in is at one of two levels. 'ask': the owner approves each
-- request, and a reveal without that approval is refused. 'allow': it is
-- released without asking. Absent means never. Whether the owner approved is
-- recorded with each reveal.
--
-- Written to be re-runnable: a vault is deployed once and later opens restore
-- its snapshot, so @decryption/vault runs this same file against vaults that
-- predate it.

BEGIN;

CREATE TABLE IF NOT EXISTS dcrypt_vault.agent_access (
  item_id uuid PRIMARY KEY REFERENCES dcrypt_vault.items (id) ON DELETE CASCADE,
  level text NOT NULL DEFAULT 'ask' CHECK (level IN ('ask', 'allow')),
  granted_at timestamptz NOT NULL DEFAULT now()
);

-- a table made before levels existed gains the column, every item at 'ask'
ALTER TABLE dcrypt_vault.agent_access
  ADD COLUMN IF NOT EXISTS level text NOT NULL DEFAULT 'ask' CHECK (level IN ('ask', 'allow'));

COMMENT ON TABLE dcrypt_vault.agent_access IS 'Items the owner has opted in to being used by local agents; absent means never';
COMMENT ON COLUMN dcrypt_vault.agent_access.level IS 'ask: the owner approves each request; allow: released without asking';

ALTER TABLE dcrypt_vault.audit_log ADD COLUMN IF NOT EXISTS actor text;

COMMENT ON COLUMN dcrypt_vault.audit_log.actor IS 'Who asked, as the caller described itself; null for the owner';

CREATE OR REPLACE FUNCTION dcrypt_vault.agent_reveal_field(
  in_item_id uuid,
  in_name text,
  in_key text,
  in_actor text,
  in_approved boolean
) RETURNS text
AS $$
DECLARE
  result text;
  item_level text;
BEGIN
  IF in_actor IS NULL OR length(in_actor) = 0 THEN
    RAISE EXCEPTION 'an agent reveal must name who is asking';
  END IF;

  SELECT a.level
  INTO item_level
  FROM dcrypt_vault.agent_access a
  JOIN dcrypt_vault.items i ON i.id = a.item_id
  WHERE a.item_id = in_item_id AND i.deleted_at IS NULL;

  IF item_level IS NULL THEN
    RAISE EXCEPTION 'item % is not shared with agents', in_item_id
      USING ERRCODE = 'insufficient_privilege';
  END IF;

  -- the level is read here, as the value is released: one lowered since the
  -- caller looked it up still holds
  IF item_level = 'ask' AND in_approved IS NOT TRUE THEN
    RAISE EXCEPTION 'item % needs its owner''s approval', in_item_id
      USING ERRCODE = 'insufficient_privilege';
  END IF;

  SELECT pgp_sym_decrypt(f.value_enc, in_key)
  INTO result
  FROM dcrypt_vault.fields f
  WHERE f.item_id = in_item_id AND f.name = in_name;

  IF result IS NULL THEN
    RAISE EXCEPTION 'field "%" not found on item %', in_name, in_item_id;
  END IF;

  -- 'agent_reveal': the owner approved it. 'agent_reveal_allowed': nobody was asked.
  INSERT INTO dcrypt_vault.audit_log (item_id, field_name, action, actor)
  VALUES (
    in_item_id,
    in_name,
    CASE WHEN in_approved THEN 'agent_reveal' ELSE 'agent_reveal_allowed' END,
    in_actor
  );

  RETURN result;
END;
$$
LANGUAGE plpgsql VOLATILE;

COMMENT ON FUNCTION dcrypt_vault.agent_reveal_field IS 'Decrypt one field for a local agent: refuses unless the item is opted in and, at the ask level, approved; audits who asked';

COMMIT;
