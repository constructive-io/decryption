import {
  decryptWithDerivedKey,
  DEFAULT_KDF_PROFILE,
  DerivedEnvelopeKey,
  deriveKey,
  encryptWithDerivedKey,
  generateSalt,
  KdfParams,
  KdfProfile,
  parseHeader,
  resolveKdfParams,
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
import { createHmac } from 'crypto';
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
  unsealItem,
  verifyEnvelopeSignature,
  writerKeyId,
} from './sealed';
import {
  AbsorbResult,
  AgentAccess,
  AgentLevel,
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
const LOCK_FORMAT_META = 'lock_format';
const SEAL_KEY_ID = 'seal';
const VALID_UNSIGNED_POLICIES: ReadonlySet<string> = new Set<UnsignedDropPolicy>([
  'inbox',
  'approve',
  'reject',
]);
/**
 * What happens to a drop nobody signed in a vault that never chose: it waits to be approved.
 * Anyone who has the vault's public target can seal a drop, so nothing unsigned becomes an item
 * until the owner has looked at it.
 */
export const DEFAULT_UNSIGNED_POLICY: UnsignedDropPolicy = 'approve';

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
  deriveKey?: SnapshotKeyDeriver;
}

export type SnapshotKeyDeriver = (
  passphrase: string,
  salt: Uint8Array,
  params: KdfParams
) => Uint8Array | Promise<Uint8Array>;

const sameKdf = (a: KdfParams, b: KdfParams): boolean =>
  a.t === b.t && a.m === b.m && a.p === b.p;

const newSnapshotKey = async (
  passphrase: string,
  kdf: KdfParams,
  derive: SnapshotKeyDeriver
): Promise<DerivedEnvelopeKey> => {
  const salt = generateSalt();
  return { salt, kdf, key: await derive(passphrase, salt, kdf) };
};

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

interface TotpProfile {
  item: VaultItem;
  seed: Uint8Array;
  period: number;
  digits: number;
}

const positiveInt = (value: string | null, fallback: number): number => {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : fallback;
};

const codeAt = ({ item, seed, period, digits }: TotpProfile, now: number) => {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / period)));
  const mac = createHmac('sha1', seed).update(counter).digest();
  const offset = mac[mac.length - 1] & 0xf;
  const code = ((mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits)
    .toString().padStart(digits, '0');
  return { item, code, period, remaining: period - (now % period) };
};

/**
 * A passphrase-locked local vault. The database lives in memory (PGlite) and is
 * persisted as a single `@decryption/core` envelope around a gzipped pgdata
 * tarball, so the file on disk leaks nothing — not even item titles.
 */
export class Vault {
  private revision = 0;
  private savedRevision = 0;
  private pendingSnapshot = Promise.resolve();
  private totpProfiles: Promise<TotpProfile[]> | null = null;

  private constructor(
    private db: PGlite | null,
    private snapshotKey: DerivedEnvelopeKey | null,
    private dbKey: string,
    private readonly file: string,
    private readonly derive: SnapshotKeyDeriver
  ) {}

  /** Open an existing vault file, or initialize a new one via pgpm deploy. */
  static async open(options: OpenVaultOptions): Promise<Vault> {
    const { file, passphrase, modulePath, deriveKey: derive = deriveKey } = options;
    const requested = options.kdf === undefined ? undefined : resolveKdfParams(options.kdf);

    let exists = true;
    try {
      await fs.access(file);
    } catch {
      exists = false;
    }

    let db: PGlite | undefined;
    let snapshotKey: DerivedEnvelopeKey | undefined;
    try {
      if (exists) {
        const envelope = new Uint8Array(await fs.readFile(file));
        const { salt, kdf } = parseHeader(envelope);
        snapshotKey = { salt, kdf, key: await derive(passphrase, salt, kdf) };
        const tarball = decryptWithDerivedKey(envelope, snapshotKey.key);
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

      const migrated = await Vault.ensureSchema(db, modulePath);
      const salt = await Vault.readDbKeySalt(db);
      const dbKey = deriveDbKey(passphrase, salt);
      const initializedSeal = await Vault.ensureSealKeypair(db, dbKey);
      const changedKdf = !!(requested && snapshotKey && !sameKdf(requested, snapshotKey.kdf));
      if (!snapshotKey || changedKdf) {
        snapshotKey?.key.fill(0);
        snapshotKey = await newSnapshotKey(passphrase, requested ?? resolveKdfParams(DEFAULT_KDF_PROFILE), derive);
      }
      const vault = new Vault(db, snapshotKey, dbKey, file, derive);
      if (!exists || migrated || initializedSeal || changedKdf) {
        vault.markDirty();
        await vault.save();
      }
      return vault;
    } catch (error) {
      snapshotKey?.key.fill(0);
      await db?.close().catch((): void => {});
      throw error;
    }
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
  private static async ensureSchema(db: PGlite, modulePath: string): Promise<boolean> {
    const { rows } = await db.query<{ name: string; label: string | null }>(
      `SELECT t.typname AS name, e.enumlabel AS label
       FROM pg_enum e JOIN pg_type t ON t.oid = e.enumtypid
       JOIN pg_namespace n ON n.oid = t.typnamespace WHERE n.nspname = $1
       UNION ALL
       SELECT tablename, NULL FROM pg_tables WHERE schemaname = $1`,
      [VAULT_SCHEMA]
    );
    let changed = false;
    for (const [name, label] of ADDED_ENUM_VALUES) {
      if (rows.some((row) => row.name === name && row.label === label)) continue;
      await db.query(`ALTER TYPE dcrypt_vault.${name} ADD VALUE IF NOT EXISTS '${label}'`);
      changed = true;
    }
    for (const [name, definition] of ADDED_TABLES) {
      if (rows.some((row) => row.name === name && row.label === null)) continue;
      await db.query(`CREATE TABLE IF NOT EXISTS dcrypt_vault.${name} (${definition})`);
      changed = true;
    }
    // later changes are written to be re-runnable, so the module's own deploy
    // script is the single source of truth for upgrading an older snapshot
    for (const change of ADDED_CHANGES) {
      const present = await db.query(change.applied);
      if (present.rows.length) continue;
      const script = path.join(modulePath, 'deploy', `${change.name}.sql`);
      await db.exec(await fs.readFile(script, 'utf8'));
      changed = true;
    }
    return changed;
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
  rebuild(modulePath: string): Promise<RebuildReport> {
    return this.serializeSnapshot(() => this.rebuildDatabase(modulePath));
  }

  private async rebuildDatabase(modulePath: string): Promise<RebuildReport> {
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
    this.markDirty();
    await old.close();
    await this.writeSnapshot();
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

  private markDirty(items = true): void {
    this.revision++;
    if (items) this.clearTotpProfiles();
  }

  private async mutate<T>(sql: string, params: unknown[], items = true) {
    const result = await this.database.query<T>(sql, params);
    if (result.affectedRows || result.rows.length) this.markDirty(items);
    return result;
  }

  private serializeSnapshot<T>(run: () => Promise<T>): Promise<T> {
    const result = this.pendingSnapshot.then(run);
    this.pendingSnapshot = result.then((): void => {}, (): void => {});
    return result;
  }

  /** Encrypt the current database state to the vault file (atomic rename). */
  save(): Promise<void> {
    return this.serializeSnapshot(() => this.writeSnapshot());
  }

  private async writeSnapshot(): Promise<void> {
    if (!this.snapshotKey) throw new Error('vault is locked');
    const revision = this.revision;
    if (revision === this.savedRevision) return;
    const dump = await this.database.dumpDataDir('gzip');
    const tarball = new Uint8Array(await dump.arrayBuffer());
    const envelope = encryptWithDerivedKey(tarball, this.snapshotKey);
    const tmp = `${this.file}.${process.pid}.tmp`;
    await fs.mkdir(path.dirname(this.file), { recursive: true });
    await fs.writeFile(tmp, envelope, { mode: 0o600 });
    await fs.rename(tmp, this.file);
    this.savedRevision = revision;
  }

  /** Persist, close the database and drop key material from memory. */
  lock(): Promise<void> {
    return this.serializeSnapshot(async () => {
      if (!this.db) return;
      do {
        await this.writeSnapshot();
      } while (this.savedRevision !== this.revision);
      await this.closeDatabase();
    });
  }

  /**
   * Close and forget the database *without* persisting it — for erasing the
   * vault, where writing the snapshot back out would be pointless or wrong.
   */
  discard(): Promise<void> {
    return this.serializeSnapshot(() => this.closeDatabase());
  }

  private async closeDatabase(): Promise<void> {
    if (!this.db) return;
    const db = this.db;
    this.db = null;
    this.clearTotpProfiles();
    this.snapshotKey?.key.fill(0);
    this.snapshotKey = null;
    this.dbKey = '';
    await db.close();
  }

  // ─── items ────────────────────────────────────────────────────────────────

  async createItem(kind: ItemKind, title: string, folderId?: string): Promise<VaultItem> {
    const result = await this.mutate<ItemRow>(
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
    await this.mutate('UPDATE dcrypt_vault.items SET title = $2 WHERE id = $1', [id, title]);
  }

  async setFavorite(id: string, favorite: boolean): Promise<void> {
    await this.mutate('UPDATE dcrypt_vault.items SET favorite = $2 WHERE id = $1', [
      id,
      favorite,
    ]);
  }

  async moveToFolder(id: string, folderId: string | null): Promise<void> {
    await this.mutate('UPDATE dcrypt_vault.items SET folder_id = $2 WHERE id = $1', [
      id,
      folderId,
    ]);
  }

  async trashItem(id: string): Promise<void> {
    await this.mutate('UPDATE dcrypt_vault.items SET deleted_at = now() WHERE id = $1', [id]);
  }

  async restoreItem(id: string): Promise<void> {
    await this.mutate('UPDATE dcrypt_vault.items SET deleted_at = NULL WHERE id = $1', [id]);
  }

  async deleteItemForever(id: string, { onlyTrashed = false } = {}): Promise<void> {
    const condition = onlyTrashed ? ' AND deleted_at IS NOT NULL' : '';
    const result = await this.mutate(
      `DELETE FROM dcrypt_vault.items WHERE id = $1${condition}`,
      [id]
    );
    if (onlyTrashed && !result.affectedRows) throw new Error('This item is no longer in the trash.');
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
    await this.mutate('SELECT dcrypt_vault.set_field($1, $2, $3, $4, $5, $6)', [
      itemId,
      name,
      purpose,
      value,
      this.dbKey,
      concealed,
    ]);
  }

  async revealField(itemId: string, name: string): Promise<string> {
    const result = await this.mutate<{ v: string }>(
      'SELECT dcrypt_vault.reveal_field($1, $2, $3) AS v',
      [itemId, name, this.dbKey],
      false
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
    await this.mutate('DELETE FROM dcrypt_vault.fields WHERE item_id = $1 AND name = $2', [
      itemId,
      name,
    ]);
  }

  // ─── totp ─────────────────────────────────────────────────────────────────

  async totpCode(itemId: string, options: TotpOptions = {}): Promise<string> {
    const result = await this.mutate<{ c: string }>(
      'SELECT dcrypt_vault.totp_code($1, $2, $3, $4) AS c',
      [itemId, this.dbKey, options.period ?? 30, options.digits ?? 6],
      false
    );
    return result.rows[0].c;
  }

  private clearTotpProfiles(): void {
    const pending = this.totpProfiles;
    this.totpProfiles = null;
    void pending?.then((profiles) => {
      for (const { seed } of profiles) seed.fill(0);
    }, (): void => {});
  }

  private async loadTotpProfiles(): Promise<TotpProfile[]> {
    type ProfileRow = ItemRow & { seed: Uint8Array | null; period: string | null; digits: string | null };
    const { rows } = await this.database.query<ProfileRow>(
      `WITH profiles AS MATERIALIZED (
         SELECT i.*,
           pgp_sym_decrypt(seed.value_enc, $1) AS encoded_seed,
           pgp_sym_decrypt(period.value_enc, $1) AS period,
           pgp_sym_decrypt(digits.value_enc, $1) AS digits
         FROM dcrypt_vault.items i
         JOIN dcrypt_vault.fields seed ON seed.item_id = i.id AND seed.name = 'seed'
         LEFT JOIN dcrypt_vault.fields period ON period.item_id = i.id AND period.name = 'period'
         LEFT JOIN dcrypt_vault.fields digits ON digits.item_id = i.id AND digits.name = 'digits'
         WHERE EXISTS (SELECT 1 FROM dcrypt_vault.fields f
                       WHERE f.item_id = i.id AND f.purpose = 'totp_seed')
       )
       SELECT id, kind, title, folder_id, favorite, created_at, updated_at, deleted_at, period, digits,
         CASE WHEN base32.valid(encoded_seed)
           THEN decode(totp.base32_to_hex(encoded_seed), 'hex')
         END AS seed
       FROM profiles ORDER BY title`,
      [this.dbKey]
    );
    const profiles: TotpProfile[] = [];
    for (const row of rows) {
      if (!row.seed?.length) continue;
      const period = positiveInt(row.period, 30);
      const digits = positiveInt(row.digits, 6);
      if (digits > 9 || period > 0x7fffffff) {
        row.seed.fill(0);
        continue;
      }
      profiles.push({ item: toItem(row), seed: row.seed, period, digits });
    }
    return profiles;
  }

  /** Display codes without revealing raw seeds or auditing each countdown tick. */
  async displayTotpCodes(itemId?: string, now?: number) {
    for (;;) {
      if (this.isLocked) throw new Error('vault is locked');
      const pending = (this.totpProfiles ??= this.loadTotpProfiles());
      let profiles: TotpProfile[];
      try {
        profiles = await pending;
      } catch (error) {
        if (this.totpProfiles === pending) this.totpProfiles = null;
        throw error;
      }
      if (this.totpProfiles !== pending) continue;
      const seconds = now ?? Math.floor(Date.now() / 1000);
      return profiles
        .filter(({ item }) => itemId === undefined ? !item.deletedAt : item.id === itemId)
        .map((profile) => codeAt(profile, seconds));
    }
  }

  // ─── folders / tags / urls ────────────────────────────────────────────────

  async createFolder(name: string, parentId?: string): Promise<VaultFolder> {
    const result = await this.mutate<{ id: string; name: string; parent_id: string | null }>(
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
    await this.mutate('DELETE FROM dcrypt_vault.folders WHERE id = $1', [id]);
  }

  async tagItem(itemId: string, tagName: string): Promise<void> {
    await this.mutate(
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
    await this.mutate(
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
    await this.mutate(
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

  // ─── agent access ─────────────────────────────────────────────────────────

  /**
   * Set what local agents may do with an item: never see it, ask for it, or
   * use it without asking. Nothing is reachable by an agent until this is
   * set; the check is enforced in SQL by `dcrypt_vault.agent_reveal_field`,
   * not by callers. Setting the level it already has changes nothing.
   */
  async setAgentAccess(itemId: string, access: AgentAccess): Promise<void> {
    if (!AGENT_ACCESS.includes(access)) throw new Error(`unknown agent access "${String(access)}"`);
    if ((await this.agentAccessOf(itemId)) === access) return;
    if (access === 'never') {
      await this.mutate('DELETE FROM dcrypt_vault.agent_access WHERE item_id = $1', [
        itemId,
      ]);
    } else {
      await this.mutate(
        `INSERT INTO dcrypt_vault.agent_access (item_id, level) VALUES ($1, $2)
         ON CONFLICT (item_id) DO UPDATE SET level = EXCLUDED.level, granted_at = now()`,
        [itemId, access]
      );
    }
    await this.mutate(
      'INSERT INTO dcrypt_vault.audit_log (item_id, action) VALUES ($1, $2)',
      [itemId, AGENT_ACCESS_ACTION[access]]
    );
  }

  /** What agents may do with one item. A trashed item is never reachable. */
  async agentAccessOf(itemId: string): Promise<AgentAccess> {
    const result = await this.database.query<{ level: AgentLevel }>(
      `SELECT a.level FROM dcrypt_vault.agent_access a
       JOIN dcrypt_vault.items i ON i.id = a.item_id
       WHERE a.item_id = $1 AND i.deleted_at IS NULL`,
      [itemId]
    );
    return result.rows[0]?.level ?? 'never';
  }

  /** Every item agents can reach and at which level, trashed items excluded. */
  async agentAccess(): Promise<{ itemId: string; level: AgentLevel }[]> {
    const result = await this.database.query<{ item_id: string; level: AgentLevel }>(
      `SELECT a.item_id, a.level FROM dcrypt_vault.agent_access a
       JOIN dcrypt_vault.items i ON i.id = a.item_id
       WHERE i.deleted_at IS NULL
       ORDER BY a.granted_at, a.item_id`
    );
    return result.rows.map((row) => ({ itemId: row.item_id, level: row.level }));
  }

  /**
   * Reveal one field for an agent. Throws unless the item is opted in, or if
   * it is at the 'ask' level and the owner has not `approved` this, and records `actor` in the audit log — the caller's own description of itself,
   * which the vault cannot verify, so it is kept as a label and nothing more.
   */
  async revealFieldForAgent(
    itemId: string,
    name: string,
    actor: string,
    approved: boolean
  ): Promise<string> {
    const result = await this.mutate<{ v: string }>(
      'SELECT dcrypt_vault.agent_reveal_field($1, $2, $3, $4, $5) AS v',
      [itemId, name, this.dbKey, actor, approved],
      false
    );
    return result.rows[0].v;
  }

  // ─── audit ────────────────────────────────────────────────────────────────

  async auditLog(itemId?: string): Promise<AuditEntry[]> {
    const result = itemId
      ? await this.database.query<{
        id: string;
        item_id: string | null;
        field_name: string | null;
        action: string;
        actor: string | null;
        occurred_at: string;
      }>(
        'SELECT * FROM dcrypt_vault.audit_log WHERE item_id = $1 ORDER BY occurred_at DESC, id DESC',
        [itemId]
      )
      : await this.database.query<{
        id: string;
        item_id: string | null;
        field_name: string | null;
        action: string;
        actor: string | null;
        occurred_at: string;
      }>('SELECT * FROM dcrypt_vault.audit_log ORDER BY occurred_at DESC, id DESC');
    return result.rows.map((row) => ({
      id: row.id,
      itemId: row.item_id,
      fieldName: row.field_name,
      action: row.action,
      actor: row.actor ?? null,
      occurredAt: row.occurred_at,
    }));
  }

  /** Change the master passphrase; re-derives the value key and re-encrypts every field. */
  changePassphrase(next: string, kdf?: KdfProfile | KdfParams): Promise<void> {
    return this.serializeSnapshot(() => this.rotatePassphrase(next, kdf));
  }

  private async rotatePassphrase(next: string, kdf?: KdfProfile | KdfParams): Promise<void> {
    const db = this.database;
    const previous = this.snapshotKey!;
    const salt = bytesToHex(randomBytes(16));
    const nextKey = deriveDbKey(next, salt);
    const snapshotKey = await newSnapshotKey(next, kdf ? resolveKdfParams(kdf) : previous.kdf, this.derive);
    try {
      await db.transaction(async (tx) => {
        await tx.query(
          `UPDATE dcrypt_vault.fields
           SET value_enc = pgp_sym_encrypt(pgp_sym_decrypt(value_enc, $1), $2, 'compress-algo=1, cipher-algo=aes256')`,
          [this.dbKey, nextKey]
        );
        await tx.query(
          `UPDATE dcrypt_vault.password_history
           SET value_enc = pgp_sym_encrypt(pgp_sym_decrypt(value_enc, $1), $2, 'compress-algo=1, cipher-algo=aes256')`,
          [this.dbKey, nextKey]
        );
        await tx.query(
          `UPDATE dcrypt_vault.vault_keys
           SET private_key_enc = pgp_sym_encrypt(pgp_sym_decrypt(private_key_enc, $1), $2, 'compress-algo=1, cipher-algo=aes256')`,
          [this.dbKey, nextKey]
        );
        await tx.query('UPDATE dcrypt_vault.meta SET value = $2 WHERE key = $1', [
          DB_KEY_SALT_META,
          salt,
        ]);
      });
    } catch (error) {
      snapshotKey.key.fill(0);
      throw error;
    }
    previous.key.fill(0);
    this.snapshotKey = snapshotKey;
    this.dbKey = nextKey;
    this.markDirty(false);
    await this.writeSnapshot();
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
        await this.mutate(
          'UPDATE dcrypt_vault.sealed_items SET envelope_json = $2 WHERE id = $1',
          [row.id, JSON.stringify(rewrapped)]
        );
      }

      await this.mutate(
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

  /**
   * The newest lock format this vault has been opened under, or 0 when none is recorded. It is
   * kept inside the vault, where only a holder of the vault key can write, so it says what format
   * the vault's lock must have whatever the lock file itself claims.
   */
  async lockFormat(): Promise<number> {
    const result = await this.database.query<{ value: string }>(
      'SELECT value FROM dcrypt_vault.meta WHERE key = $1',
      [LOCK_FORMAT_META]
    );
    const recorded = Number(result.rows[0]?.value ?? 0);
    return Number.isInteger(recorded) && recorded > 0 ? recorded : 0;
  }

  /**
   * Records that the vault was opened under a lock of this format, and saves at once so the
   * record is kept even when nothing else changes. A lower format never replaces a higher one.
   */
  async recordLockFormat(version: number): Promise<void> {
    if (!Number.isInteger(version) || version < 1) throw new Error('a lock format is a positive whole number');
    if ((await this.lockFormat()) >= version) return;
    await this.mutate(
      `INSERT INTO dcrypt_vault.meta (key, value) VALUES ($1, $2)
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
      [LOCK_FORMAT_META, String(version)],
      false
    );
    await this.save();
  }

  async getUnsignedDropPolicy(): Promise<UnsignedDropPolicy> {
    const result = await this.database.query<{ value: string }>(
      'SELECT value FROM dcrypt_vault.meta WHERE key = $1',
      [UNSIGNED_POLICY_META]
    );
    const raw = result.rows[0]?.value;
    return raw && VALID_UNSIGNED_POLICIES.has(raw) ? (raw as UnsignedDropPolicy) : DEFAULT_UNSIGNED_POLICY;
  }

  async setUnsignedDropPolicy(policy: UnsignedDropPolicy): Promise<void> {
    if (!VALID_UNSIGNED_POLICIES.has(policy)) {
      throw new Error(`invalid unsigned drop policy "${policy}"; expected inbox, approve, or reject`);
    }
    await this.mutate(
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
    const result = await this.mutate<{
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
    const result = await this.mutate<{ id: string }>(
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
    await this.mutate(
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
   * - Unsigned drops follow `unsigned_drop_policy` (`approve`, the default, queues in `sealed_items`; `inbox` adds an `Inbox` tag; `reject` rejects).
   * - A signature cannot be taken off a drop, or swapped for another writer's: the sender is part of what was sealed, so the drop no longer opens.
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
    let trustedWriterKey: string | null = null;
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
      trustedWriterKey = writer.public_key;
    }

    const identity = await this.revealSealIdentity();
    let payload: SealedItemPayload;
    let namedInside: Uint8Array | null;
    try {
      ({ payload, writerPublicKey: namedInside } = unsealItem(envelope, identity, myVaultId));
    } finally {
      identity.privateKey.fill(0);
    }
    // The key id on the envelope is short. What was sealed names the writer's whole key, and it
    // has to be the trusted writer whose signature was just checked.
    if (
      trusted &&
      namedInside !== null &&
      formatWriterPublicKey(namedInside) !== formatWriterPublicKey(parseWriterPublicKey(trustedWriterKey!))
    ) {
      throw new SealedItemError(
        `sealed item was not sealed by writer "${writerLabel}" (${envelope.sender_key_id})`,
        'invalid_signature'
      );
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
        const inserted = await this.mutate<{ id: string }>(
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
    await this.mutate('DELETE FROM dcrypt_vault.sealed_items WHERE id = $1', [row.id]);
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
    const result = await this.mutate<{ id: string }>(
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
const ADDED_ENUM_VALUES = [
  ['item_kind', 'account'],
  ['item_kind', 'api_key'],
  ['field_purpose', 'token'],
] as const;

/** Mirrors `deploy/schemas/dcrypt_vault/tables/sealed_items.sql`; see ensureSchema. */
const ADDED_TABLES = [
  ['vault_keys', `
    id text PRIMARY KEY,
    public_key text NOT NULL,
    private_key_enc bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
  `],
  ['trusted_writers', `
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    key_id text NOT NULL UNIQUE,
    label text NOT NULL,
    public_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
  `],
  ['seen_nonces', `
    nonce text PRIMARY KEY,
    seen_at timestamptz NOT NULL DEFAULT now()
  `],
  ['sealed_items', `
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    nonce text NOT NULL UNIQUE,
    envelope_json text NOT NULL,
    sender_key_id text,
    status text NOT NULL DEFAULT 'pending',
    created_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now()
  `],
] as const;

/**
 * pgpm changes added after vaults already existed, each re-runnable, with a
 * query that returns a row once the change has been applied. See ensureSchema.
 */
const ADDED_CHANGES: readonly { name: string; applied: string }[] = [
  {
    name: 'schemas/dcrypt_vault/agent_access',
    applied: `SELECT 1 FROM information_schema.columns
              WHERE table_schema = 'dcrypt_vault' AND table_name = 'agent_access' AND column_name = 'level'`,
  },
];

const AGENT_ACCESS: readonly AgentAccess[] = ['never', 'ask', 'allow'];

/** The audit entry written when an item's agent access changes. */
const AGENT_ACCESS_ACTION: Record<AgentAccess, string> = {
  never: 'agent_unshare',
  ask: 'agent_share',
  allow: 'agent_allow',
};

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
  { table: 'agent_access', columns: ['item_id', 'level', 'granted_at'], onConflict: 'DO NOTHING' },
  {
    table: 'audit_log',
    columns: ['id', 'item_id', 'field_name', 'action', 'actor', 'occurred_at'],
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
