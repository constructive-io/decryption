import { deriveKey } from '@decryption/core';
import { generateIdentity, Identity } from '@decryption/keys';
import {
  DEFAULT_VAULT,
  DrainReport,
  formatVaultTarget,
  Holder,
  openIdentity,
  sealIdentity,
  SnapshotKeyDeriver,
  StoredIdentity,
  Vault,
  VAULT_KEY_FIELD,
  VaultSecrets,
  VaultStore,
} from '@decryption/vault';
import { appstash, resolve } from 'appstash';
import { randomBytes } from 'crypto';
import {
  existsSync,
  FSWatcher,
  mkdirSync,
  promises as fs,
  readFileSync,
  rmSync,
  watch,
  writeFileSync,
} from 'fs';
import * as path from 'path';

import type {
  RebuildReport,
  SealedAbsorbedEvent,
  SealedPubkeyInfo,
  TotpEntry,
  VaultInfo,
  VaultStatus,
} from '../shared/api';

const APP_NAME = 'dcrypt';

const appDirs = () => appstash(APP_NAME, { ensure: true });

/** Root of everything dcrypt keeps on this machine: vault, keychain, identity. */
export const appDataPath = (): string => appDirs().root;

export const vaultFilePath = (): string =>
  resolve(appDirs(), 'data', 'db') + path.sep + 'vault.dcrypt';

/** The user's personal key, the same file the CLI keeps. */
export const identityFilePath = (): string =>
  path.join(resolve(appDirs(), 'config'), 'identity.json');

/** The field of a personal-vault item that holds the passphrase of the personal key. */
export const IDENTITY_PASSPHRASE_FIELD = 'identity_passphrase';

/** Locate the dcrypt-vault pgpm module in dev (workspace) and packaged builds. */
export const vaultModulePath = (): string => {
  const candidates = [
    // packaged: bundled next to the app's resources
    path.join(process.resourcesPath ?? '', 'pgpm-modules', 'dcrypt-vault'),
    // dev: the workspace checkout
    path.resolve(__dirname, '../../../../pgpm-modules/dcrypt-vault'),
    path.resolve(__dirname, '../../../pgpm-modules/dcrypt-vault'),
  ];
  for (const candidate of candidates) {
    if (candidate && existsSync(path.join(candidate, 'pgpm.plan'))) {
      return candidate;
    }
  }
  throw new Error('cannot locate the dcrypt-vault pgpm module');
};

/**
 * Owns every open vault for the app. All key material lives here in the main
 * process; the renderer only ever sees call results.
 *
 * The personal vault is the door: it opens with the master password and
 * nothing else is reachable until it has. Every other vault opens on top of
 * it, and one of them is the vault the screens are showing (`active`).
 */
export class VaultService {
  constructor(private readonly deriveKey?: SnapshotKeyDeriver) {}

  private vault: Vault | null = null;
  private opening: Promise<void> | null = null;
  private unlockGeneration = 0;
  /** The vaults opened besides the personal one, by name. */
  private readonly others = new Map<string, Vault>();
  private active: string = DEFAULT_VAULT;
  private readonly dirty = new Set<string>();
  private saveTimer: NodeJS.Timeout | null = null;
  /** In-flight lock, so an unlock racing a pending flush waits for it. */
  private locking: Promise<void> | null = null;
  private lockListeners = new Set<() => void>();

  /** Called whenever the vault closes, however it closed. */
  onLock(listener: () => void): () => void {
    this.lockListeners.add(listener);
    return () => this.lockListeners.delete(listener);
  }

  private notifyLocked(): void {
    for (const listener of this.lockListeners) listener();
  }

  /** Live dropbox watchers for open vaults, by vault name. */
  private readonly dropboxWatchers = new Map<string, FSWatcher>();
  private readonly dropboxTimers = new Map<string, NodeJS.Timeout>();
  private readonly draining = new Map<string, Promise<DrainReport>>();
  private readonly sealedListeners = new Set<(event: SealedAbsorbedEvent) => void>();

  onSealedAbsorbed(listener: (event: SealedAbsorbedEvent) => void): () => void {
    this.sealedListeners.add(listener);
    return () => this.sealedListeners.delete(listener);
  }

  private emitSealedAbsorbed(event: SealedAbsorbedEvent): void {
    for (const listener of this.sealedListeners) {
      listener(event);
    }
  }

  private startWatchingDropbox(name: string): void {
    if (this.dropboxWatchers.has(name)) return;
    const dir = this.store.dropboxDir(name);
    mkdirSync(dir, { recursive: true });
    try {
      const watcher = watch(dir, (_eventType, filename) => {
        if (filename && !filename.toString().endsWith('.sealed.json')) return;
        const existing = this.dropboxTimers.get(name);
        if (existing) clearTimeout(existing);
        const timer = setTimeout(() => {
          this.dropboxTimers.delete(name);
          void this.drainSealed(name).catch(() => undefined);
        }, 100);
        this.dropboxTimers.set(name, timer);
      });
      watcher.on('error', () => {
        this.stopWatchingDropbox(name);
      });
      this.dropboxWatchers.set(name, watcher);
    } catch {
      // fs.watch may be unavailable on some filesystems; unlock-time drain still runs
    }
  }

  private stopWatchingDropbox(name: string): void {
    const timer = this.dropboxTimers.get(name);
    if (timer) {
      clearTimeout(timer);
      this.dropboxTimers.delete(name);
    }
    const watcher = this.dropboxWatchers.get(name);
    if (watcher) {
      watcher.close();
      this.dropboxWatchers.delete(name);
    }
  }

  private stopAllDropboxWatchers(): void {
    for (const name of [...this.dropboxWatchers.keys()]) {
      this.stopWatchingDropbox(name);
    }
  }

  /** Drains any pending `.sealed.json` envelopes for an open vault, serialized per vault. */
  async drainSealed(name: string = this.active): Promise<DrainReport> {
    const inflight = this.draining.get(name);
    if (inflight) return inflight;
    const vault = this.opened(name);
    if (!vault) return { absorbed: [], pending: [], rejected: [] };
    const promise = this.store
      .drainDropbox(name, vault)
      .then((report) => {
        if (report.absorbed.length > 0 || report.pending.length > 0) {
          this.emitSealedAbsorbed({
            vault: name,
            absorbed: report.absorbed.length,
            pending: report.pending.length,
          });
        }
        return report;
      })
      .finally(() => {
        this.draining.delete(name);
      });
    this.draining.set(name, promise);
    return promise;
  }

  async sealedPubkey(name?: string): Promise<SealedPubkeyInfo> {
    const targetName = name ?? this.active;
    const openVault = this.opened(targetName);
    const target = openVault
      ? await openVault.getPublicTarget(targetName)
      : this.store.readPublicTarget(targetName);
    if (!target) {
      throw new Error(`no seal public key available for vault "${targetName}"`);
    }
    if (openVault) {
      this.store.writePublicTarget(targetName, target);
    }
    return {
      vault_id: target.vault_id,
      vault_pub: target.vault_pub,
      target: formatVaultTarget(target),
    };
  }

  async rotateSealKey(): Promise<SealedPubkeyInfo> {
    const vault = this.current();
    const target = await vault.rotateSealKey(this.active);
    this.store.writePublicTarget(this.active, target);
    return {
      vault_id: target.vault_id,
      vault_pub: target.vault_pub,
      target: formatVaultTarget(target),
    };
  }

  /** Reads the files the CLI reads; an open vault is lent out, never opened twice. */
  readonly store = new VaultStore({
    dir: path.dirname(vaultFilePath()),
    deriveKey: (passphrase, salt, params) =>
      (this.deriveKey ?? deriveKey)(passphrase, salt, params),
    get modulePath() {
      return vaultModulePath();
    },
    borrow: (name): Holder | null => {
      const vault = this.opened(name);
      if (!vault) return null;
      return {
        vault,
        release: async (changed) => {
          if (changed) await vault.save();
        },
      };
    },
  });

  private opened(name: string): Vault | null {
    const vault = name === DEFAULT_VAULT ? this.vault : (this.others.get(name) ?? null);
    return vault && !vault.isLocked ? vault : null;
  }

  status(): VaultStatus {
    const file = vaultFilePath();
    return {
      exists: existsSync(file),
      unlocked: this.vault !== null && !this.vault.isLocked,
      file,
    };
  }

  async unlock(passphrase: string): Promise<void> {
    await this.locking;
    if (this.vault && !this.vault.isLocked) return;
    if (this.opening) {
      await this.opening;
      return;
    }
    const pending = this.openPersonal(passphrase, this.unlockGeneration);
    this.opening = pending;
    try {
      await pending;
    } finally {
      this.opening = null;
    }
  }

  private async openPersonal(passphrase: string, generation: number): Promise<void> {
    const vault = await Vault.open({
      file: vaultFilePath(),
      passphrase,
      modulePath: vaultModulePath(),
      deriveKey: this.deriveKey,
    });
    if (generation !== this.unlockGeneration) {
      await vault.discard();
      throw new Error('vault was locked while opening');
    }
    this.vault = vault;
    await this.drainSealed(DEFAULT_VAULT);
    if (this.vault !== vault) throw new Error('vault was locked while opening');
    this.startWatchingDropbox(DEFAULT_VAULT);
  }

  async lock(): Promise<void> {
    this.unlockGeneration++;
    this.stopAllDropboxWatchers();
    if (this.saveTimer) {
      clearTimeout(this.saveTimer);
      this.saveTimer = null;
    }
    this.dirty.clear();
    if (!this.vault) return;
    const vaults = [...this.others.values(), this.vault];
    this.vault = null;
    this.others.clear();
    this.active = DEFAULT_VAULT;
    this.notifyLocked();
    this.locking = Promise.all(vaults.map((vault) => vault.lock()))
      .then(() => undefined)
      .finally(() => {
        this.locking = null;
      });
    await this.locking;
  }

  // ─── more than one vault ───

  list(): VaultInfo[] {
    return this.store.list().map((summary) => ({
      ...summary,
      open: this.opened(summary.name) !== null,
      active: summary.name === this.active,
      recovery: this.store.hasRecovery(summary.name),
    }));
  }

  activeName(): string {
    return this.active;
  }

  /** The user's public key string, or null before they have a key. */
  recipient(): string | null {
    const file = identityFilePath();
    if (!existsSync(file)) return null;
    return (JSON.parse(readFileSync(file, 'utf8')) as StoredIdentity).recipient;
  }

  /**
   * Why the field `name` of an item of the showing vault must stay as it is, or null: it is the
   * only copy of another vault's key, or of the passphrase of the personal key.
   */
  async heldSecret(itemId: string, name?: string): Promise<string | null> {
    if (name === undefined || name === VAULT_KEY_FIELD) {
      const [vault] = this.store.openedBy(this.active, itemId);
      if (vault) {
        return `this item holds the key of the vault "${vault}"; remove that vault or give it another way to open first`;
      }
    }
    if (
      this.active === DEFAULT_VAULT &&
      (name === undefined || name === IDENTITY_PASSPHRASE_FIELD) &&
      (await this.identityItem()) === itemId
    ) {
      return 'this item opens your personal key, which the vaults shared with you open with';
    }
    return null;
  }

  private async identityItem(): Promise<string | null> {
    const personal = this.personal();
    for (const item of await personal.listItems({ kind: 'note' })) {
      const fields = await personal.listFields(item.id);
      if (fields.some((field) => field.name === IDENTITY_PASSPHRASE_FIELD)) return item.id;
    }
    return null;
  }

  /** Whether the personal vault can open the personal key without asking. */
  async identityReady(): Promise<boolean> {
    return this.recipient() !== null && (await this.identityItem()) !== null;
  }

  private async rememberIdentity(passphrase: string): Promise<void> {
    const personal = this.personal();
    const existing = await this.identityItem();
    const id = existing ?? (await personal.createItem('note', 'Personal key')).id;
    await personal.setField(id, IDENTITY_PASSPHRASE_FIELD, 'token', passphrase);
    await personal.save();
  }

  /**
   * Makes the user's personal key. Its passphrase is random and kept in the
   * personal vault, so the master password is the only thing ever typed.
   */
  async createIdentity(): Promise<string> {
    if (this.recipient()) throw new Error('you already have a personal key');
    const passphrase = randomBytes(32).toString('base64url');
    const identity = generateIdentity();
    try {
      const stored = await sealIdentity(identity, passphrase);
      this.personal();
      const file = identityFilePath();
      mkdirSync(path.dirname(file), { recursive: true });
      writeFileSync(file, JSON.stringify(stored, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
      try {
        await this.rememberIdentity(passphrase);
      } catch (error) {
        rmSync(file, { force: true });
        throw error;
      }
      return stored.recipient;
    } finally {
      identity.privateKey.fill(0);
    }
  }

  /** Adopts a key made by the CLI: its passphrase is checked, then kept in the personal vault. */
  async adoptIdentity(passphrase: string): Promise<void> {
    const file = identityFilePath();
    if (!existsSync(file)) throw new Error('there is no personal key on this computer yet');
    const identity = await openIdentity(JSON.parse(readFileSync(file, 'utf8')) as StoredIdentity, passphrase);
    identity.privateKey.fill(0);
    await this.rememberIdentity(passphrase);
  }

  private async loadIdentity(): Promise<Identity> {
    const item = await this.identityItem();
    if (!item) throw new Error('unlock your personal key first');
    const passphrase = await this.personal().revealField(item, IDENTITY_PASSPHRASE_FIELD);
    return openIdentity(
      JSON.parse(readFileSync(identityFilePath(), 'utf8')) as StoredIdentity,
      passphrase
    );
  }

  /** What the store may ask for: a typed passphrase if one was given, and the personal key. */
  secrets(passphrase?: string): VaultSecrets {
    return {
      passphrase: async (name) => {
        if (passphrase === undefined) throw new NeedsPassphraseError(name);
        return passphrase;
      },
      identity: () => this.loadIdentity(),
      recipient: () => this.recipient(),
    };
  }

  /** Opens a vault if it is not open yet, and shows it. */
  async select(name: string, passphrase?: string): Promise<void> {
    const personal = this.personal();
    if (name !== DEFAULT_VAULT && !this.opened(name)) {
      const vault = await this.store.open(name, this.secrets(passphrase));
      // dcrypt may have been locked while this one was opening
      if (this.vault !== personal || personal.isLocked) {
        // nothing was changed, and its file may have been erased meanwhile
        await vault.discard();
        throw new Error('vault is locked');
      }
      this.others.set(name, vault);
      this.startWatchingDropbox(name);
    }
    this.active = name;
  }

  /** Saves and closes one vault, e.g. before it is encrypted again under a new key. */
  async close(name: string): Promise<void> {
    if (name === DEFAULT_VAULT) throw new Error('lock Decryption to close the personal vault');
    this.stopWatchingDropbox(name);
    const vault = this.others.get(name);
    this.others.delete(name);
    this.dirty.delete(name);
    if (this.active === name) this.active = DEFAULT_VAULT;
    if (vault) await vault.lock();
  }

  /** Runs something that needs the vault closed, then opens it again if it was open. */
  async whileClosed<T>(name: string, passphrase: string | undefined, run: () => Promise<T>): Promise<T> {
    const wasOpen = this.opened(name) !== null && name !== DEFAULT_VAULT;
    const wasActive = this.active === name;
    if (wasOpen) await this.close(name);
    try {
      return await run();
    } finally {
      if (wasOpen && this.store.exists(name)) {
        await this.select(name, passphrase).catch(() => undefined);
        if (!wasActive) this.active = DEFAULT_VAULT;
      }
    }
  }

  personal(): Vault {
    if (!this.vault || this.vault.isLocked) throw new Error('vault is locked');
    return this.vault;
  }

  /** Debounced persistence after mutations. */
  scheduleSave(): void {
    if (this.saveTimer) clearTimeout(this.saveTimer);
    this.dirty.add(this.active);
    this.saveTimer = setTimeout(() => {
      this.saveTimer = null;
      void this.saveDirty();
    }, 2000);
  }

  private async saveDirty(): Promise<void> {
    const names = [...this.dirty];
    this.dirty.clear();
    for (const name of names) await this.opened(name)?.save();
  }

  /**
   * Re-runs the pgpm deploy into a fresh database and moves every row across,
   * so a vault created by an earlier module version picks up schema changes.
   */
  async rebuild(): Promise<RebuildReport> {
    await this.flush();
    return this.current().rebuild(vaultModulePath());
  }

  /**
   * Locks, then deletes every file dcrypt owns. The next launch starts at the
   * create-vault screen, which deploys the pgpm module again from scratch.
   */
  async eraseAll(): Promise<void> {
    this.unlockGeneration++;
    this.stopAllDropboxWatchers();
    if (this.saveTimer) {
      clearTimeout(this.saveTimer);
      this.saveTimer = null;
    }
    // drop the databases without persisting them: the files are about to go
    const vaults = [...this.others.values(), ...(this.vault ? [this.vault] : [])];
    this.vault = null;
    this.others.clear();
    this.dirty.clear();
    this.active = DEFAULT_VAULT;
    this.notifyLocked();
    await this.opening?.catch(() => undefined);
    await this.locking;
    for (const vault of vaults) await vault.discard();
    await fs.rm(appDataPath(), { recursive: true, force: true });
  }

  /** Writes any debounced edits now, so the file on disk matches the UI. */
  async flush(): Promise<void> {
    if (this.saveTimer) {
      clearTimeout(this.saveTimer);
      this.saveTimer = null;
    }
    await this.locking;
    this.dirty.clear();
    if (this.vault && !this.vault.isLocked) await this.vault.save();
    for (const vault of this.others.values()) await vault.save();
  }

  /** The vault the screens are showing. */
  current(): Vault {
    const vault = this.opened(this.active);
    if (!vault) throw new Error('vault is locked');
    return vault;
  }

  /** Null for items that carry no one-time-code seed, e.g. a plain login. */
  async totpEntry(itemId: string): Promise<TotpEntry | null> {
    const vault = this.current();
    const [entry] = await vault.displayTotpCodes(itemId);
    if (!entry && !(await vault.getItem(itemId))) throw new Error('item not found');
    if (this.current() !== vault) throw new Error('the vault changed; try again');
    return entry ?? null;
  }

  async totpList(): Promise<TotpEntry[]> {
    const vault = this.current();
    const entries = await vault.displayTotpCodes();
    if (this.current() !== vault) throw new Error('the vault changed; try again');
    return entries;
  }
}

/** A vault with a passphrase of its own was asked for without one; the UI then asks. */
export class NeedsPassphraseError extends Error {
  constructor(readonly vault: string) {
    super(`needs-passphrase:${vault}`);
    this.name = 'NeedsPassphraseError';
  }
}
