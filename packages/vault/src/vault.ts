import {
  decrypt,
  DerivedEnvelopeKey,
  deriveEnvelopeKey,
  encryptWithDerivedKey,
  KdfParams,
  KdfProfile,
} from '@decryption/core';
import { hkdf } from '@decryption/hashes/hkdf';
import { sha256 } from '@decryption/hashes/sha2';
import { bytesToHex, randomBytes, utf8ToBytes } from '@decryption/hashes/utils';
import {
  generateIdentity,
  Identity,
  identityFromString,
  identityToString,
  recipientToString,
} from '@decryption/keys';
import { PGlite } from '@electric-sql/pglite';
import { PgpmPackage } from '@pgpmjs/core';
import { getEnvOptions } from '@pgpmjs/env';
import { registerPglite } from '@pgpmjs/pglite-adapter';
import { promises as fs } from 'fs';
import * as path from 'path';
import { teardownPgPools } from 'pg-cache';

import {
  assertValidEnvelope,
  formatWriterPublicKey,
  openSealedItem,
  parseWriterPublicKey,
  SealedItemEnvelope,
  SealedItemError,
  SealedItemPayload,
  sealItem,
  verifyEnvelopeSignature,
  writerKeyId,
} from './sealed';
import {
  AbsorbResult,
  AuditEntry,
  FieldPurpose,
  ItemKind,
  PendingSealedItem,
  TotpOptions,
  TrustedWriter,
  UnsignedDropPolicy,
  VaultFieldMeta,
  VaultFolder,
  VaultItem,
  VaultPublicTarget,
  VaultTag,
} from './types';

// contrib extensions are exports-map-only, which node10 module resolution
// cannot type — resolve the CJS build at runtime instead
 
const { pgcrypto } = require('@electric-sql/pglite/contrib/pgcrypto');

const VAULT_SCHEMA = 'dcrypt_vault';

/** What a rebuild moved, so the UI can show that it was not a no-op. */
export interface RebuildReport {
  /** Tables in the freshly deployed schema that were copied through. */
  tables: number;
  /** Rows carried across, per table. */
  copied: Record<string, number>;
}

const DB_KEY_INFO = 'dcrypt/db-values';
const DB_KEY_SALT_META = 'db_key_salt';
const VAULT_ID_META = 'vault_id';
const UNSIGNED_POLICY_META = 'unsigned_drop_policy';
const SEAL_KEY_ID = 'seal';
const VALID_UNSIGNED_POLICIES: ReadonlySet<string> = new Set<UnsignedDropPolicy>([
  'inbox',
  'approve',
  'reject',
]);

const INFERRED_FIELD_PURPOSE: Record<string, FieldPurpose> = {
  username: 'username',
  password: 'password',
  seed: 'totp_seed',
  totp: 'totp_seed',
  mnemonic: 'mnemonic',
  private_key: 'private_key',
  token: 'token',
  api_key: 'token',
  url: 'url',
};

export interface OpenVaultOptions {
  /** Path of the encrypted vault snapshot (created if missing). */
  file: string;
  /** Master passphrase; never persisted. */
  passphrase: string;
  /** Directory of the dcrypt-vault pgpm module, used to deploy a fresh vault. */
  modulePath: string;
  /** KDF cost for the snapshot envelope. */
  kdf?: KdfProfile | KdfParams;
}

interface ItemRow {
  id: string;
  kind: ItemKind;
  title: string;
  folder_id: string | null;
  favorite: boolean;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

const toItem = (row: ItemRow): VaultItem => ({
  id: row.id,
  kind: row.kind,
  title: row.title,
  folderId: row.folder_id,
  favorite: row.favorite,
  createdAt: row.created_at,
  updatedAt: row.updated_at,
  deletedAt: row.deleted_at,
});

/**
 * A passphrase-locked local vault. The database lives in memory (PGlite) and is
 * persisted as a single `@decryption/core` envelope around a gzipped pgdata
 * tarball, so the file on disk leaks nothing — not even item titles.
 */
export class Vault {
  private constructor(
    private db: PGlite | null,
    private snapshotKey: DerivedEnvelopeKey | null,
    private dbKey: string,
    private readonly file: string
  ) {}

  /** Open an existing vault file, or initialize a new one via pgpm deploy. */
  static async open(options: OpenVaultOptions): Promise<Vault> {
    const { file, passphrase, modulePath, kdf = 'moderate' } = options;

    let exists = true;
    try {
      await fs.access(file);
    } catch {
      exists = false;
    }

    let db: PGlite;
    if (exists) {
      const envelope = new Uint8Array(await fs.readFile(file));
      const tarball = decrypt(envelope, passphrase);
      db = await PGlite.create({
        loadDataDir: new Blob([tarball.slice().buffer as ArrayBuffer], {
          type: 'application/x-gzip',
        }),
        extensions: { pgcrypto },
      });
    } else {
      db = await Vault.deployFresh(modulePath);
      await db.query(
        'INSERT INTO dcrypt_vault.meta (key, value) VALUES ($1, $2)',
        [DB_KEY_SALT_META, bytesToHex(randomBytes(16))]
      );
    }

    await Vault.ensureSchema(db);

    const salt = await Vault.readDbKeySalt(db);
    const dbKey = deriveDbKey(passphrase, salt);
    const initializedSeal = await Vault.ensureSealKeypair(db, dbKey);
    // derive the snapshot key once: every later save costs only the AEAD pass,
    // so locking and autosave never block on Argon2id
    const vault = new Vault(db, deriveEnvelopeKey(passphrase, kdf), dbKey, file);
    if (!exists || initializedSeal) {
      await vault.save();
    }
    return vault;
  }

  /** Runs `pgpm deploy` of the dcrypt-vault module into an empty PGlite. */
  private static async deployFresh(modulePath: string): Promise<PGlite> {
    const handle = await registerPglite({
      extensions: { pgcrypto },
      extensionSql: ['CREATE EXTENSION IF NOT EXISTS pgcrypto;'],
    });
    try {
      const proj = new PgpmPackage(modulePath);
      await proj.deploy(
        getEnvOptions({
          pg: { database: 'postgres' },
          deployment: { fast: true, usePlan: true, cache: false },
        }),
        proj.getModuleName()
      );
    } catch (error) {
      await teardownPgPools();
      await handle.close();
      throw error;
    }
    // evict the cached pool so the next open never reaches this instance
    await teardownPgPools();
    handle.unregister();
    await Vault.assertDeployed(handle.db as unknown as PGlite);
    // the adapter's PGlite type is resolved through the ESM declarations while
    // this CJS build resolves the CTS ones — identical runtime class
    return handle.db as unknown as PGlite;
  }

  /**
   * Adds enum values a vault file created by an older module predates. A vault
   * is only ever deployed once — later opens restore the snapshot — so schema
   * additions have to be applied to the loaded database as well as to
   * `deploy/schemas/dcrypt_vault/account_types.sql`, which is what a fresh
   * deploy and a rebuild run.
   */
  private static async ensureSchema(db: PGlite): Promise<void> {
    for (const statement of ADDED_ENUM_VALUES) await db.query(statement);
    for (const statement of ADDED_TABLES) await db.query(statement);
  }

  /** Lazily generates `vault_id` and the per-vault X25519 seal keypair (`vault_pub`/`vault_priv`). */
  private static async ensureSealKeypair(db: PGlite, dbKey: string): Promise<boolean> {
    let changed = false;
    const idRow = await db.query<{ value: string }>(
      'SELECT value FROM dcrypt_vault.meta WHERE key = $1',
      [VAULT_ID_META]
    );
    if (!idRow.rows.length) {
      await db.query(
        'INSERT INTO dcrypt_vault.meta (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING',
        [VAULT_ID_META, bytesToHex(randomBytes(16))]
      );
      changed = true;
    }

    const keyRow = await db.query<{ id: string }>(
      'SELECT id FROM dcrypt_vault.vault_keys WHERE id = $1',
      [SEAL_KEY_ID]
    );
    if (!keyRow.rows.length) {
      const identity = generateIdentity();
      try {
        const pub = recipientToString(identity.publicKey);
        const sec = identityToString(identity);
        await db.query(
          `INSERT INTO dcrypt_vault.vault_keys (id, public_key, private_key_enc)
           VALUES ($1, $2, pgp_sym_encrypt($3, $4, 'compress-algo=1, cipher-algo=aes256'))
           ON CONFLICT (id) DO NOTHING`,
          [SEAL_KEY_ID, pub, sec, dbKey]
        );
      } finally {
        identity.privateKey.fill(0);
      }
      changed = true;
    }
    return changed;
  }

  /**
   * A deploy that decides it has nothing to do would leave an empty database
   * that then silently swallows a rebuild, so prove the schema is really there.
   */
  private static async assertDeployed(db: PGlite): Promise<void> {
    const wanted = COPY_ORDER.map((spec) => spec.table);
    const found = await db.query<{ tablename: string }>(
      'SELECT tablename FROM pg_tables WHERE schemaname = $1',
      [VAULT_SCHEMA]
    );
    const present = new Set(found.rows.map((row) => row.tablename));
    const missing = wanted.filter((table) => !present.has(table));
    if (missing.length > 0) {
      throw new Error(
        `pgpm deployed nothing usable: ${VAULT_SCHEMA} is missing ${missing.join(', ')}`
      );
    }
  }

  /**
   * Re-deploys the pgpm module into a fresh database and copies every row
   * across, so a vault created by an older module picks up schema changes.
   * Values move as ciphertext and the key salt is preserved, so no plaintext
   * is materialised and the master passphrase still opens the result.
   */
  async rebuild(modulePath: string): Promise<RebuildReport> {
    const old = this.database;
    const next = await Vault.deployFresh(modulePath);
    const copied: Record<string, number> = {};
    try {
      for (const spec of COPY_ORDER) {
        copied[spec.table] = await copyTable(old, next, spec);
      }
      // folders were inserted detached to satisfy their self-reference
      await reattachFolders(old, next);
    } catch (error) {
      await next.close();
      throw error;
    }
    this.db = next;
    await old.close();
    await this.save();
    return { tables: COPY_ORDER.length, copied };
  }

  private static async readDbKeySalt(db: PGlite): Promise<string> {
    const result = await db.query<{ value: string }>(
      'SELECT value FROM dcrypt_vault.meta WHERE key = $1',
      [DB_KEY_SALT_META]
    );
    if (!result.rows.length) {
      throw new Error('vault is missing its db key salt — the file may be corrupt');
    }
    return result.rows[0].value;
  }

  private get database(): PGlite {
    if (!this.db) {
      throw new Error('vault is locked');
    }
    return this.db;
  }

  get isLocked(): boolean {
    return this.db === null;
  }

  /** Encrypt the current database state to the vault file (atomic rename). */
  async save(): Promise<void> {
    if (!this.snapshotKey) throw new Error('vault is locked');
    const dump = await this.database.dumpDataDir('gzip');
    const tarball = new Uint8Array(await dump.arrayBuffer());
    const envelope = encryptWithDerivedKey(tarball, this.snapshotKey);
    const tmp = `${this.file}.${process.pid}.tmp`;
    await fs.mkdir(path.dirname(this.file), { recursive: true });
    await fs.writeFile(tmp, envelope, { mode: 0o600 });
    await fs.rename(tmp, this.file);
  }

  /** Persist, close the database and drop key material from memory. */
  async lock(): Promise<void> {
    if (!this.db) return;
    await this.save();
    await this.discard();
  }

  /**
   * Close and forget the database *without* persisting it — for erasing the
   * vault, where writing the snapshot back out would be pointless or wrong.
   */
  async discard(): Promise<void> {
    if (!this.db) return;
    await this.db.close();
    this.db = null;
    this.snapshotKey?.key.fill(0);
    this.snapshotKey = null;
    this.dbKey = '';
  }

  // ─── items ────────────────────────────────────────────────────────────────

  async createItem(kind: ItemKind, title: string, folderId?: string): Promise<VaultItem> {
    const result = await this.database.query<ItemRow>(
      'INSERT INTO dcrypt_vault.items (kind, title, folder_id) VALUES ($1, $2, $3) RETURNING *',
      [kind, title, folderId ?? null]
    );
    return toItem(result.rows[0]);
  }

  async getItem(id: string): Promise<VaultItem | null> {
    const result = await this.database.query<ItemRow>(
      'SELECT * FROM dcrypt_vault.items WHERE id = $1',
      [id]
    );
    return result.rows.length ? toItem(result.rows[0]) : null;
  }

  async listItems(options: { kind?: ItemKind; folderId?: string; trashed?: boolean } = {}): Promise<VaultItem[]> {
    const clauses: string[] = [
      options.trashed ? 'deleted_at IS NOT NULL' : 'deleted_at IS NULL',
    ];
    const params: unknown[] = [];
    if (options.kind) {
      params.push(options.kind);
      clauses.push(`kind = $${params.length}`);
    }
    if (options.folderId) {
      params.push(options.folderId);
      clauses.push(`folder_id = $${params.length}`);
    }
    const result = await this.database.query<ItemRow>(
      `SELECT * FROM dcrypt_vault.items WHERE ${clauses.join(' AND ')} ORDER BY title`,
      params
    );
    return result.rows.map(toItem);
  }

  async renameItem(id: string, title: string): Promise<void> {
    await this.database.query('UPDATE dcrypt_vault.items SET title = $2 WHERE id = $1', [id, title]);
  }

  async setFavorite(id: string, favorite: boolean): Promise<void> {
    await this.database.query('UPDATE dcrypt_vault.items SET favorite = $2 WHERE id = $1', [
      id,
      favorite,
    ]);
  }

  async moveToFolder(id: string, folderId: string | null): Promise<void> {
    await this.database.query('UPDATE dcrypt_vault.items SET folder_id = $2 WHERE id = $1', [
      id,
      folderId,
    ]);
  }

  async trashItem(id: string): Promise<void> {
    await this.database.query('UPDATE dcrypt_vault.items SET deleted_at = now() WHERE id = $1', [id]);
  }

  async restoreItem(id: string): Promise<void> {
    await this.database.query('UPDATE dcrypt_vault.items SET deleted_at = NULL WHERE id = $1', [id]);
  }

  async deleteItemForever(id: string): Promise<void> {
    await this.database.query('DELETE FROM dcrypt_vault.items WHERE id = $1', [id]);
  }

  async searchItems(query: string): Promise<VaultItem[]> {
    const result = await this.database.query<ItemRow>(
      'SELECT * FROM dcrypt_vault.search_items($1)',
      [query]
    );
    return result.rows.map(toItem);
  }

  // ─── fields ───────────────────────────────────────────────────────────────

  async setField(
    itemId: string,
    name: string,
    purpose: FieldPurpose,
    value: string,
    concealed = true
  ): Promise<void> {
    await this.database.query('SELECT dcrypt_vault.set_field($1, $2, $3, $4, $5, $6)', [
      itemId,
      name,
      purpose,
      value,
      this.dbKey,
      concealed,
    ]);
  }

  async revealField(itemId: string, name: string): Promise<string> {
    const result = await this.database.query<{ v: string }>(
      'SELECT dcrypt_vault.reveal_field($1, $2, $3) AS v',
      [itemId, name, this.dbKey]
    );
    return result.rows[0].v;
  }

  async listFields(itemId: string): Promise<VaultFieldMeta[]> {
    const result = await this.database.query<{
      id: string;
      item_id: string;
      name: string;
      purpose: FieldPurpose;
      concealed: boolean;
      updated_at: string;
    }>(
      'SELECT id, item_id, name, purpose, concealed, updated_at FROM dcrypt_vault.fields WHERE item_id = $1 ORDER BY name',
      [itemId]
    );
    return result.rows.map((row) => ({
      id: row.id,
      itemId: row.item_id,
      name: row.name,
      purpose: row.purpose,
      concealed: row.concealed,
      updatedAt: row.updated_at,
    }));
  }

  async deleteField(itemId: string, name: string): Promise<void> {
    await this.database.query('DELETE FROM dcrypt_vault.fields WHERE item_id = $1 AND name = $2', [
      itemId,
      name,
    ]);
  }

  // ─── totp ─────────────────────────────────────────────────────────────────

  async totpCode(itemId: string, options: TotpOptions = {}): Promise<string> {
    const result = await this.database.query<{ c: string }>(
      'SELECT dcrypt_vault.totp_code($1, $2, $3, $4) AS c',
      [itemId, this.dbKey, options.period ?? 30, options.digits ?? 6]
    );
    return result.rows[0].c;
  }

  // ─── folders / tags / urls ────────────────────────────────────────────────

  async createFolder(name: string, parentId?: string): Promise<VaultFolder> {
    const result = await this.database.query<{ id: string; name: string; parent_id: string | null }>(
      'INSERT INTO dcrypt_vault.folders (name, parent_id) VALUES ($1, $2) RETURNING id, name, parent_id',
      [name, parentId ?? null]
    );
    const row = result.rows[0];
    return { id: row.id, name: row.name, parentId: row.parent_id };
  }

  async listFolders(): Promise<VaultFolder[]> {
    const result = await this.database.query<{ id: string; name: string; parent_id: string | null }>(
      'SELECT id, name, parent_id FROM dcrypt_vault.folders ORDER BY name'
    );
    return result.rows.map((row) => ({ id: row.id, name: row.name, parentId: row.parent_id }));
  }

  async deleteFolder(id: string): Promise<void> {
    await this.database.query('DELETE FROM dcrypt_vault.folders WHERE id = $1', [id]);
  }

  async tagItem(itemId: string, tagName: string): Promise<void> {
    await this.database.query(
      `WITH tag AS (
         INSERT INTO dcrypt_vault.tags (name) VALUES ($2)
         ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name
         RETURNING id
       )
       INSERT INTO dcrypt_vault.item_tags (item_id, tag_id)
       SELECT $1, tag.id FROM tag
       ON CONFLICT DO NOTHING`,
      [itemId, tagName]
    );
  }

  async untagItem(itemId: string, tagName: string): Promise<void> {
    await this.database.query(
      `DELETE FROM dcrypt_vault.item_tags it
       USING dcrypt_vault.tags t
       WHERE it.tag_id = t.id AND it.item_id = $1 AND t.name = $2`,
      [itemId, tagName]
    );
  }

  async listTags(itemId?: string): Promise<VaultTag[]> {
    const result = itemId
      ? await this.database.query<VaultTag>(
        `SELECT t.id, t.name FROM dcrypt_vault.tags t
           JOIN dcrypt_vault.item_tags it ON it.tag_id = t.id
           WHERE it.item_id = $1 ORDER BY t.name`,
        [itemId]
      )
      : await this.database.query<VaultTag>('SELECT id, name FROM dcrypt_vault.tags ORDER BY name');
    return result.rows;
  }

  async addUrl(itemId: string, url: string): Promise<void> {
    await this.database.query(
      'INSERT INTO dcrypt_vault.urls (item_id, url) VALUES ($1, $2) ON CONFLICT DO NOTHING',
      [itemId, url]
    );
  }

  async listUrls(itemId: string): Promise<string[]> {
    const result = await this.database.query<{ url: string }>(
      'SELECT url FROM dcrypt_vault.urls WHERE item_id = $1 ORDER BY url',
      [itemId]
    );
    return result.rows.map((row) => row.url);
  }

  // ─── audit ────────────────────────────────────────────────────────────────

  async auditLog(itemId?: string): Promise<AuditEntry[]> {
    const result = itemId
      ? await this.database.query<{
        id: string;
        item_id: string | null;
        field_name: string | null;
        action: string;
        occurred_at: string;
      }>(
        'SELECT * FROM dcrypt_vault.audit_log WHERE item_id = $1 ORDER BY occurred_at DESC',
        [itemId]
      )
      : await this.database.query<{
        id: string;
        item_id: string | null;
        field_name: string | null;
        action: string;
        occurred_at: string;
      }>('SELECT * FROM dcrypt_vault.audit_log ORDER BY occurred_at DESC');
    return result.rows.map((row) => ({
      id: row.id,
      itemId: row.item_id,
      fieldName: row.field_name,
      action: row.action,
      occurredAt: row.occurred_at,
    }));
  }

  /** Change the master passphrase; re-derives the value key and re-encrypts every field. */
  async changePassphrase(next: string): Promise<void> {
    const db = this.database;
    const salt = bytesToHex(randomBytes(16));
    const nextKey = deriveDbKey(next, salt);
    await db.exec('BEGIN');
    try {
      await db.query(
        `UPDATE dcrypt_vault.fields
         SET value_enc = pgp_sym_encrypt(pgp_sym_decrypt(value_enc, $1), $2, 'compress-algo=1, cipher-algo=aes256')`,
        [this.dbKey, nextKey]
      );
      await db.query(
        `UPDATE dcrypt_vault.password_history
         SET value_enc = pgp_sym_encrypt(pgp_sym_decrypt(value_enc, $1), $2, 'compress-algo=1, cipher-algo=aes256')`,
        [this.dbKey, nextKey]
      );
      await db.query(
        `UPDATE dcrypt_vault.vault_keys
         SET private_key_enc = pgp_sym_encrypt(pgp_sym_decrypt(private_key_enc, $1), $2, 'compress-algo=1, cipher-algo=aes256')`,
        [this.dbKey, nextKey]
      );
      await db.query('UPDATE dcrypt_vault.meta SET value = $2 WHERE key = $1', [
        DB_KEY_SALT_META,
        salt,
      ]);
      await db.exec('COMMIT');
    } catch (error) {
      await db.exec('ROLLBACK');
      throw error;
    }
    this.snapshotKey?.key.fill(0);
    this.snapshotKey = deriveEnvelopeKey(next, this.snapshotKey?.kdf ?? 'moderate');
    this.dbKey = nextKey;
    await this.save();
  }

  // ─── sealed drop-in items ─────────────────────────────────────────────────

  async getVaultId(): Promise<string> {
    const result = await this.database.query<{ value: string }>(
      'SELECT value FROM dcrypt_vault.meta WHERE key = $1',
      [VAULT_ID_META]
    );
    if (!result.rows.length) {
      throw new Error('vault is missing its vault_id');
    }
    return result.rows[0].value;
  }

  async getSealPublicKey(): Promise<string> {
    const result = await this.database.query<{ public_key: string }>(
      'SELECT public_key FROM dcrypt_vault.vault_keys WHERE id = $1',
      [SEAL_KEY_ID]
    );
    if (!result.rows.length) {
      throw new Error('vault is missing its seal public key');
    }
    return result.rows[0].public_key;
  }

  async getPublicTarget(name?: string): Promise<VaultPublicTarget> {
    const [vault_id, vault_pub] = await Promise.all([this.getVaultId(), this.getSealPublicKey()]);
    return {
      version: 1,
      vault_id,
      vault_pub,
      ...(name ? { name } : {}),
    };
  }

  private async revealSealIdentity(): Promise<Identity> {
    const result = await this.database.query<{ sec: string }>(
      'SELECT pgp_sym_decrypt(private_key_enc, $2) AS sec FROM dcrypt_vault.vault_keys WHERE id = $1',
      [SEAL_KEY_ID, this.dbKey]
    );
    if (!result.rows.length) {
      throw new Error('vault is missing its seal private key');
    }
    return identityFromString(result.rows[0].sec);
  }

  /** Rotates `vault_pub`/`vault_priv` inside the vault without changing the master password. */
  async rotateSealKey(name?: string): Promise<VaultPublicTarget> {
    const vault_id = await this.getVaultId();
    const oldIdentity = await this.revealSealIdentity();
    const identity = generateIdentity();
    let pub: string;
    try {
      pub = recipientToString(identity.publicKey);
      const sec = identityToString(identity);
      const newTarget: VaultPublicTarget = { version: 1, vault_id, vault_pub: pub };

      // Re-seal any pending drops under the new key so rotation never strands awaiting approvals
      const pendingRows = await this.database.query<{ id: string; envelope_json: string }>(
        `SELECT id, envelope_json FROM dcrypt_vault.sealed_items WHERE status = 'pending'`
      );
      for (const row of pendingRows.rows) {
        const oldEnv = assertValidEnvelope(JSON.parse(row.envelope_json));
        const payload = openSealedItem(oldEnv, oldIdentity, vault_id);
        const rewrapped = sealItem(payload, newTarget, {
          itemId: oldEnv.item_id,
          nonce: oldEnv.nonce,
          createdAt: oldEnv.created_at,
        });
        await this.database.query(
          'UPDATE dcrypt_vault.sealed_items SET envelope_json = $2 WHERE id = $1',
          [row.id, JSON.stringify(rewrapped)]
        );
      }

      await this.database.query(
        `INSERT INTO dcrypt_vault.vault_keys (id, public_key, private_key_enc)
         VALUES ($1, $2, pgp_sym_encrypt($3, $4, 'compress-algo=1, cipher-algo=aes256'))
         ON CONFLICT (id) DO UPDATE
           SET public_key = EXCLUDED.public_key,
               private_key_enc = EXCLUDED.private_key_enc,
               created_at = now()`,
        [SEAL_KEY_ID, pub, sec, this.dbKey]
      );
    } finally {
      oldIdentity.privateKey.fill(0);
      identity.privateKey.fill(0);
    }
    await this.save();
    return { version: 1, vault_id, vault_pub: pub, ...(name ? { name } : {}) };
  }

  async getUnsignedDropPolicy(): Promise<UnsignedDropPolicy> {
    const result = await this.database.query<{ value: string }>(
      'SELECT value FROM dcrypt_vault.meta WHERE key = $1',
      [UNSIGNED_POLICY_META]
    );
    const raw = result.rows[0]?.value;
    return raw && VALID_UNSIGNED_POLICIES.has(raw) ? (raw as UnsignedDropPolicy) : 'inbox';
  }

  async setUnsignedDropPolicy(policy: UnsignedDropPolicy): Promise<void> {
    if (!VALID_UNSIGNED_POLICIES.has(policy)) {
      throw new Error(`invalid unsigned drop policy "${policy}"; expected inbox, approve, or reject`);
    }
    await this.database.query(
      `INSERT INTO dcrypt_vault.meta (key, value) VALUES ($1, $2)
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
      [UNSIGNED_POLICY_META, policy]
    );
  }

  async addTrustedWriter(publicKey: string, label: string): Promise<TrustedWriter> {
    const cleanLabel = label.trim();
    if (!cleanLabel) throw new Error('trusted writer label is required');
    const pubBytes = parseWriterPublicKey(publicKey);
    const keyId = writerKeyId(pubBytes);
    const formatted = formatWriterPublicKey(pubBytes);
    const result = await this.database.query<{
      id: string;
      key_id: string;
      label: string;
      public_key: string;
      created_at: string;
    }>(
      `INSERT INTO dcrypt_vault.trusted_writers (key_id, label, public_key)
       VALUES ($1, $2, $3)
       ON CONFLICT (key_id) DO UPDATE SET label = EXCLUDED.label
       RETURNING id, key_id, label, public_key, created_at`,
      [keyId, cleanLabel, formatted]
    );
    const row = result.rows[0];
    return {
      id: row.id,
      keyId: row.key_id,
      label: row.label,
      publicKey: row.public_key,
      createdAt: row.created_at,
    };
  }

  async listTrustedWriters(): Promise<TrustedWriter[]> {
    const result = await this.database.query<{
      id: string;
      key_id: string;
      label: string;
      public_key: string;
      created_at: string;
    }>('SELECT id, key_id, label, public_key, created_at FROM dcrypt_vault.trusted_writers ORDER BY label, key_id');
    return result.rows.map((row) => ({
      id: row.id,
      keyId: row.key_id,
      label: row.label,
      publicKey: row.public_key,
      createdAt: row.created_at,
    }));
  }

  async removeTrustedWriter(ref: string): Promise<boolean> {
    const result = await this.database.query<{ id: string }>(
      `DELETE FROM dcrypt_vault.trusted_writers
       WHERE key_id = $1 OR label = $1 OR id::text = $1
       RETURNING id`,
      [ref]
    );
    return result.rows.length > 0;
  }

  private async isNonceSeen(nonce: string): Promise<boolean> {
    const result = await this.database.query<{ nonce: string }>(
      'SELECT nonce FROM dcrypt_vault.seen_nonces WHERE nonce = $1',
      [nonce]
    );
    return result.rows.length > 0;
  }

  private async recordSeenNonce(nonce: string): Promise<void> {
    await this.database.query(
      'INSERT INTO dcrypt_vault.seen_nonces (nonce) VALUES ($1)',
      [nonce]
    );
  }

  /**
   * Append-only promotion of a decrypted sealed item payload into normal vault items.
   * Never silently overwrites or deletes an existing item: title collisions get a
   * versioned suffix (`(drop 1)`, `(drop 2)`, ...).
   */
  private async promoteSealedPayload(
    payload: SealedItemPayload,
    extraTags: string[] = []
  ): Promise<{ item: VaultItem; conflictRenamed: boolean }> {
    const existing = await this.listItems();
    const titles = new Set(existing.map((entry) => entry.title));
    let title = payload.title;
    let conflictRenamed = false;
    if (titles.has(title)) {
      conflictRenamed = true;
      let suffix = 1;
      while (titles.has(`${payload.title} (drop ${suffix})`)) suffix += 1;
      title = `${payload.title} (drop ${suffix})`;
    }

    let folderId: string | undefined;
    if (payload.folder) {
      const folders = await this.listFolders();
      const match = folders.find((f) => f.name.toLowerCase() === payload.folder!.toLowerCase());
      folderId = match ? match.id : (await this.createFolder(payload.folder)).id;
    }

    const item = await this.createItem(payload.kind, title, folderId);
    for (const field of payload.fields) {
      const purpose = field.purpose ?? INFERRED_FIELD_PURPOSE[field.name.toLowerCase()] ?? 'text';
      const concealed = field.concealed ?? field.name.toLowerCase() !== 'username';
      await this.setField(item.id, field.name, purpose, field.value, concealed);
    }
    for (const url of payload.urls ?? []) {
      await this.addUrl(item.id, url);
    }
    const allTags = new Set([...(payload.tags ?? []), ...extraTags]);
    for (const tag of allTags) {
      await this.tagItem(item.id, tag);
    }
    return { item, conflictRenamed };
  }

  /**
   * Verifies and unseals a sealed item envelope:
   * - Checks `vault_id` binding, anti-replay `seen_nonces`, AEAD integrity, and optional Ed25519 writer signature.
   * - Trusted writers auto-absorb silently (append-only, never overwriting existing items).
   * - Unsigned drops follow `unsigned_drop_policy` (`inbox` adds an `Inbox` tag, `approve` queues in `sealed_items`, `reject` rejects).
   * - Unknown/revoked/invalid writer signatures are always rejected.
   */
  async absorbSealedItem(envelopeInput: SealedItemEnvelope): Promise<AbsorbResult> {
    const envelope = assertValidEnvelope(envelopeInput);
    const myVaultId = await this.getVaultId();
    if (envelope.vault_id !== myVaultId) {
      throw new SealedItemError(
        `sealed item targets vault "${envelope.vault_id}", not "${myVaultId}"`,
        'wrong_vault'
      );
    }

    if (await this.isNonceSeen(envelope.nonce)) {
      throw new SealedItemError(
        `sealed item nonce "${envelope.nonce}" has already been processed (replay rejected)`,
        'replay'
      );
    }

    let trusted = false;
    let writerLabel: string | null = null;
    const hasSenderKey = envelope.sender_key_id !== undefined && envelope.sender_key_id !== '';
    const hasSenderSig = envelope.sender_sig !== undefined && envelope.sender_sig !== '';

    if (hasSenderKey || hasSenderSig) {
      if (!hasSenderKey || !hasSenderSig) {
        throw new SealedItemError(
          'sealed item has incomplete sender signature metadata',
          'unauthorized_writer'
        );
      }
      const writerRow = await this.database.query<{ label: string; public_key: string }>(
        'SELECT label, public_key FROM dcrypt_vault.trusted_writers WHERE key_id = $1',
        [envelope.sender_key_id]
      );
      if (!writerRow.rows.length) {
        throw new SealedItemError(
          `writer key "${envelope.sender_key_id}" is not registered as a trusted writer`,
          'unauthorized_writer'
        );
      }
      const writer = writerRow.rows[0];
      if (!verifyEnvelopeSignature(envelope, writer.public_key)) {
        throw new SealedItemError(
          `invalid signature from writer "${writer.label}" (${envelope.sender_key_id})`,
          'invalid_signature'
        );
      }
      trusted = true;
      writerLabel = writer.label;
    }

    const identity = await this.revealSealIdentity();
    let payload: SealedItemPayload;
    try {
      payload = openSealedItem(envelope, identity, myVaultId);
    } finally {
      identity.privateKey.fill(0);
    }

    if (!trusted) {
      const policy = await this.getUnsignedDropPolicy();
      if (policy === 'reject') {
        throw new SealedItemError(
          'unsigned sealed drops are rejected by this vault policy',
          'unsigned_rejected'
        );
      }
      if (policy === 'approve') {
        await this.recordSeenNonce(envelope.nonce);
        const inserted = await this.database.query<{ id: string }>(
          `INSERT INTO dcrypt_vault.sealed_items (nonce, envelope_json, sender_key_id, status, created_at)
           VALUES ($1, $2, $3, 'pending', $4)
           RETURNING id`,
          [envelope.nonce, JSON.stringify(envelope), envelope.sender_key_id ?? null, envelope.created_at]
        );
        return {
          status: 'pending',
          sealedItemId: inserted.rows[0].id,
          nonce: envelope.nonce,
          title: payload.title,
          kind: payload.kind,
        };
      }
      // policy === 'inbox'
      await this.recordSeenNonce(envelope.nonce);
      const { item, conflictRenamed } = await this.promoteSealedPayload(payload, ['Inbox']);
      return {
        status: 'absorbed',
        item,
        conflictRenamed,
        trusted: false,
        writerLabel: null,
        nonce: envelope.nonce,
      };
    }

    await this.recordSeenNonce(envelope.nonce);
    const { item, conflictRenamed } = await this.promoteSealedPayload(payload);
    return {
      status: 'absorbed',
      item,
      conflictRenamed,
      trusted: true,
      writerLabel,
      nonce: envelope.nonce,
    };
  }

  /** Lists pending unsigned drops awaiting approval (metadata + field names only, never secret values). */
  async listPendingSealedItems(): Promise<PendingSealedItem[]> {
    const rows = await this.database.query<{
      id: string;
      nonce: string;
      envelope_json: string;
      sender_key_id: string | null;
      status: string;
      created_at: string;
      received_at: string;
    }>(
      `SELECT id, nonce, envelope_json, sender_key_id, status, created_at, received_at
       FROM dcrypt_vault.sealed_items
       WHERE status = 'pending'
       ORDER BY received_at ASC`
    );
    if (!rows.rows.length) return [];

    const myVaultId = await this.getVaultId();
    const identity = await this.revealSealIdentity();
    try {
      return rows.rows.map((row) => {
        const envelope = assertValidEnvelope(JSON.parse(row.envelope_json));
        const payload = openSealedItem(envelope, identity, myVaultId);
        return {
          id: row.id,
          nonce: row.nonce,
          senderKeyId: row.sender_key_id,
          status: row.status,
          createdAt: row.created_at,
          receivedAt: row.received_at,
          title: payload.title,
          kind: payload.kind,
          fieldNames: payload.fields.map((f) => f.name),
          tags: payload.tags ?? [],
          urls: payload.urls ?? [],
        };
      });
    } finally {
      identity.privateKey.fill(0);
    }
  }

  async approvePendingSealedItem(
    id: string
  ): Promise<Extract<AbsorbResult, { status: 'absorbed' }>> {
    const result = await this.database.query<{
      id: string;
      nonce: string;
      envelope_json: string;
    }>(
      `SELECT id, nonce, envelope_json FROM dcrypt_vault.sealed_items
       WHERE (id::text = $1 OR nonce = $1) AND status = 'pending'`,
      [id]
    );
    if (!result.rows.length) {
      throw new Error(`no pending sealed item "${id}"`);
    }
    const row = result.rows[0];
    const myVaultId = await this.getVaultId();
    const identity = await this.revealSealIdentity();
    let payload: SealedItemPayload;
    try {
      payload = openSealedItem(assertValidEnvelope(JSON.parse(row.envelope_json)), identity, myVaultId);
    } finally {
      identity.privateKey.fill(0);
    }
    const { item, conflictRenamed } = await this.promoteSealedPayload(payload, ['Inbox']);
    await this.database.query('DELETE FROM dcrypt_vault.sealed_items WHERE id = $1', [row.id]);
    return {
      status: 'absorbed',
      item,
      conflictRenamed,
      trusted: false,
      writerLabel: null,
      nonce: row.nonce,
    };
  }

  async rejectPendingSealedItem(id: string): Promise<void> {
    const result = await this.database.query<{ id: string }>(
      `DELETE FROM dcrypt_vault.sealed_items
       WHERE (id::text = $1 OR nonce = $1) AND status = 'pending'
       RETURNING id`,
      [id]
    );
    if (!result.rows.length) {
      throw new Error(`no pending sealed item "${id}"`);
    }
  }
}

/** Mirrors `deploy/schemas/dcrypt_vault/account_types.sql`; see ensureSchema. */
const ADDED_ENUM_VALUES: readonly string[] = [
  "ALTER TYPE dcrypt_vault.item_kind ADD VALUE IF NOT EXISTS 'account'",
  "ALTER TYPE dcrypt_vault.item_kind ADD VALUE IF NOT EXISTS 'api_key'",
  "ALTER TYPE dcrypt_vault.field_purpose ADD VALUE IF NOT EXISTS 'token'",
];

/** Mirrors `deploy/schemas/dcrypt_vault/tables/sealed_items.sql`; see ensureSchema. */
const ADDED_TABLES: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS dcrypt_vault.vault_keys (
    id text PRIMARY KEY,
    public_key text NOT NULL,
    private_key_enc bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
  )`,
  `CREATE TABLE IF NOT EXISTS dcrypt_vault.trusted_writers (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    key_id text NOT NULL UNIQUE,
    label text NOT NULL,
    public_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
  )`,
  `CREATE TABLE IF NOT EXISTS dcrypt_vault.seen_nonces (
    nonce text PRIMARY KEY,
    seen_at timestamptz NOT NULL DEFAULT now()
  )`,
  `CREATE TABLE IF NOT EXISTS dcrypt_vault.sealed_items (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    nonce text NOT NULL UNIQUE,
    envelope_json text NOT NULL,
    sender_key_id text,
    status text NOT NULL DEFAULT 'pending',
    created_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now()
  )`,
];

interface CopySpec {
  table: string;
  columns: string[];
  /** bytea columns, moved as hex so ciphertext survives the round trip. */
  binary?: string[];
  /** Enum columns, read as text and cast back on insert. */
  casts?: Record<string, string>;
  /** Columns forced to null on insert, set in a second pass. */
  detach?: string[];
  onConflict?: string;
}

/** Every table a vault owns, ordered so foreign keys are satisfied as we go. */
const COPY_ORDER: CopySpec[] = [
  { table: 'meta', columns: ['key', 'value'], onConflict: '(key) DO UPDATE SET value = EXCLUDED.value' },
  {
    table: 'folders',
    columns: ['id', 'name', 'parent_id', 'created_at'],
    detach: ['parent_id'],
  },
  {
    table: 'items',
    columns: [
      'id',
      'kind',
      'title',
      'folder_id',
      'favorite',
      'created_at',
      'updated_at',
      'deleted_at',
    ],
    casts: { kind: 'dcrypt_vault.item_kind' },
  },
  {
    table: 'fields',
    columns: [
      'id',
      'item_id',
      'name',
      'purpose',
      'value_enc',
      'concealed',
      'created_at',
      'updated_at',
    ],
    binary: ['value_enc'],
    casts: { purpose: 'dcrypt_vault.field_purpose' },
  },
  {
    table: 'password_history',
    columns: ['id', 'field_id', 'value_enc', 'replaced_at'],
    binary: ['value_enc'],
  },
  { table: 'tags', columns: ['id', 'name'], onConflict: '(name) DO NOTHING' },
  { table: 'item_tags', columns: ['item_id', 'tag_id'], onConflict: 'DO NOTHING' },
  { table: 'urls', columns: ['id', 'item_id', 'url'], onConflict: 'DO NOTHING' },
  {
    table: 'audit_log',
    columns: ['id', 'item_id', 'field_name', 'action', 'occurred_at'],
  },
  {
    table: 'vault_keys',
    columns: ['id', 'public_key', 'private_key_enc', 'created_at'],
    binary: ['private_key_enc'],
    onConflict: '(id) DO UPDATE SET public_key = EXCLUDED.public_key, private_key_enc = EXCLUDED.private_key_enc, created_at = EXCLUDED.created_at',
  },
  {
    table: 'trusted_writers',
    columns: ['id', 'key_id', 'label', 'public_key', 'created_at'],
    onConflict: '(key_id) DO NOTHING',
  },
  {
    table: 'seen_nonces',
    columns: ['nonce', 'seen_at'],
    onConflict: '(nonce) DO NOTHING',
  },
  {
    table: 'sealed_items',
    columns: ['id', 'nonce', 'envelope_json', 'sender_key_id', 'status', 'created_at', 'received_at'],
    onConflict: '(nonce) DO NOTHING',
  },
];

const copyTable = async (from: PGlite, to: PGlite, spec: CopySpec): Promise<number> => {
  const binary = new Set(spec.binary ?? []);
  const detached = new Set(spec.detach ?? []);
  const selected = spec.columns
    .map((column) => {
      if (binary.has(column)) return `encode(${column}, 'hex') AS ${column}`;
      if (spec.casts?.[column]) return `${column}::text AS ${column}`;
      return column;
    })
    .join(', ');
  const rows = await from.query<Record<string, unknown>>(
    `SELECT ${selected} FROM dcrypt_vault.${spec.table}`
  );
  if (!rows.rows.length) return 0;

  const placeholders = spec.columns
    .map((column, index) => {
      const slot = `$${index + 1}`;
      if (binary.has(column)) return `decode(${slot}, 'hex')`;
      const cast = spec.casts?.[column];
      return cast ? `${slot}::${cast}` : slot;
    })
    .join(', ');
  const conflict = spec.onConflict ? ` ON CONFLICT ${spec.onConflict}` : '';
  const sql = `INSERT INTO dcrypt_vault.${spec.table} (${spec.columns.join(', ')}) VALUES (${placeholders})${conflict}`;
  for (const row of rows.rows) {
    await to.query(
      sql,
      spec.columns.map((column) => (detached.has(column) ? null : (row[column] ?? null)))
    );
  }
  return rows.rows.length;
};

/** Second pass for folders, whose parent may be inserted after the child. */
const reattachFolders = async (from: PGlite, to: PGlite): Promise<void> => {
  const rows = await from.query<{ id: string; parent_id: string | null }>(
    'SELECT id, parent_id FROM dcrypt_vault.folders WHERE parent_id IS NOT NULL'
  );
  for (const row of rows.rows) {
    await to.query('UPDATE dcrypt_vault.folders SET parent_id = $2 WHERE id = $1', [
      row.id,
      row.parent_id,
    ]);
  }
};

/** Derive the per-value encryption key from the master passphrase. */
export const deriveDbKey = (passphrase: string, saltHex: string): string =>
  bytesToHex(hkdf(sha256, utf8ToBytes(passphrase), utf8ToBytes(saltHex), utf8ToBytes(DB_KEY_INFO), 32));
