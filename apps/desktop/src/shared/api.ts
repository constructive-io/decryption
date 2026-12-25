import type {
  AccountRecord,
  ApiKeyRecord,
  PrincipalRecord,
  StepUpProof,
} from '@decryption/accounts';
import type { Grant } from '@decryption/agent';
import type {
  AuditEntry,
  FieldPurpose,
  ItemKind,
  PendingSealedItem,
  TrustedWriter,
  UnsignedDropPolicy,
  VaultFieldMeta,
  VaultFolder,
  VaultItem,
  VaultPublicTarget,
  VaultTag,
} from '@decryption/vault';

export type {
  AccountRecord,
  ApiKeyRecord,
  AuditEntry,
  FieldPurpose,
  Grant,
  ItemKind,
  PendingSealedItem,
  PrincipalRecord,
  StepUpProof,
  TrustedWriter,
  UnsignedDropPolicy,
  VaultFieldMeta,
  VaultFolder,
  VaultItem,
  VaultPublicTarget,
  VaultTag,
};

export interface SealedPubkeyInfo {
  vault_id: string;
  vault_pub: string;
  target: string;
}

export interface SealedAbsorbedEvent {
  vault: string;
  absorbed: number;
  pending: number;
}

export interface VaultStatus {
  exists: boolean;
  unlocked: boolean;
  file: string;
}

/** One vault on this computer and how it unlocks. */
export interface VaultInfo {
  name: string;
  file: string;
  /** `master`: the master password; `passphrase`: one of its own; `recipient`: personal keys; `vault`: opens with the personal vault. */
  unlock: ('master' | 'passphrase' | 'recipient' | 'vault')[];
  sharedWith: { recipient: string; label: string | null }[];
  follows: string[];
  open: boolean;
  /** The vault the screens are showing. */
  active: boolean;
  /** Whether recovery shares have been handed out for it. */
  recovery: boolean;
}

/** How a new vault unlocks: with the personal vault, a passphrase of its own, or your personal key. */
export type NewVaultUnlock = 'main' | 'passphrase' | 'key';

/** The user's personal key: what teammates share vaults with. */
export interface IdentityStatus {
  /** The `dcrypt1…` string to give a teammate; null before a key exists. */
  recipient: string | null;
  /** False for a key made by the CLI whose passphrase the app has not been given yet. */
  ready: boolean;
}

export interface WalletAccountInfo {
  network: string;
  path: string;
  address: string;
  publicKey: string;
}

export interface WalletResult {
  mnemonic: string;
  accounts: WalletAccountInfo[];
}

export interface TotpEntry {
  item: VaultItem;
  code: string;
  period: number;
  /** Seconds until the current code rolls over. */
  remaining: number;
}

/** What this machine can offer instead of typing the master password. */
export interface BiometricStatus {
  /** Whether the OS credential store can seal a secret at all. */
  available: boolean;
  /** Whether unlocking can be gated by a fingerprint (macOS Touch ID). */
  biometric: boolean;
  /** Whether a password is already remembered on this machine. */
  enrolled: boolean;
  /** What to call the store in the UI: "Keychain", "Credential Manager", … */
  store: string;
}

/** Where a backup was written, or which file was restored; null if cancelled. */
export interface BackupResult {
  path: string | null;
  /** For a restore, the copy kept of the vault that was replaced. */
  replaced?: string | null;
}

/**
 * A brand mark for an item, resolved from bundled sets: svgl's full-colour
 * logo markup where available, otherwise simple-icons' monochrome 24x24 path.
 */
export type BrandIcon =
  | { kind: 'logo'; title: string; slug: string; light: string; dark: string }
  | { kind: 'glyph'; title: string; slug: string; path: string; hex: string };

/** Credentials for a sign-in or sign-up; the password is used and discarded. */
export interface SignInRequest {
  endpoint: string;
  email: string;
  password: string;
}

export interface CreateKeyRequest {
  name: string;
  /** Lifetime in whole days; omitted means the server's default. */
  expiresDays?: number;
  accessLevel?: string;
  /** Mint the key as this principal, so it carries the principal's scope. */
  principalId?: string;
  /** Mint an org key rather than a personal one. */
  orgId?: string;
  /** Tag the key as this database's data-plane token, for a harness host. */
  databaseId?: string;
}

export interface CreatePrincipalRequest {
  name: string;
  /** Omitted for a personal principal, which reaches wherever its owner does. */
  orgId?: string;
  isReadOnly?: boolean;
  bypassStepUp?: boolean;
}

/** Whether this app is lending secrets to local agents right now. */
export interface AgentStatus {
  /** The person's setting: off until they turn it on. */
  enabled: boolean;
  /** Whether the socket is actually up; false with an error when it could not start. */
  serving: boolean;
  socketPath: string;
  error: string | null;
  unlocked: boolean;
}

/** How an item opted in to agent access is released: after you approve, or without asking. */
export type AgentLevel = 'ask' | 'allow';

/** What local agents may do with an item. 'never' is where every item starts. */
export type AgentAccess = 'never' | AgentLevel;

/** An item agents can reach, and how. */
export interface AgentSharedItem {
  item: VaultItem;
  level: AgentLevel;
}

/** An agent-related audit entry, with the item's title where it still exists. */
export interface AgentActivity extends AuditEntry {
  itemTitle: string | null;
}

/** What a rebuild carried across, so the UI can show it was not a no-op. */
export interface RebuildReport {
  tables: number;
  copied: Record<string, number>;
}

/**
 * The complete surface the renderer can reach. Everything crosses the context
 * bridge as plain JSON; secrets flow through only as explicit call results,
 * never as broadcast events.
 */
export interface DcryptApi {
  vault: {
    status(): Promise<VaultStatus>;
    unlock(passphrase: string): Promise<void>;
    lock(): Promise<void>;
    save(): Promise<void>;
    changePassphrase(next: string): Promise<void>;
    /** Re-deploys the pgpm module into a fresh database, keeping every item. */
    rebuild(): Promise<RebuildReport>;
    /** Deletes the vault and every other file dcrypt keeps on this machine. */
    eraseAll(): Promise<void>;
  };
  vaults: {
    list(): Promise<VaultInfo[]>;
    /** Opens the vault if needed and shows it. Rejects with `needs-passphrase:<name>` when it must be typed. */
    select(name: string, passphrase?: string): Promise<void>;
    create(name: string, unlock: NewVaultUnlock, passphrase?: string): Promise<void>;
    close(name: string): Promise<void>;
    /** Deletes the vault's files from this computer. */
    remove(name: string): Promise<void>;
    /** Lets a teammate's key open the vault. */
    share(name: string, recipient: string, label?: string, passphrase?: string): Promise<void>;
    /**
     * Takes a key away and encrypts the vault again under a new key. `sharedWith` is the list of
     * keys the person was shown: the others are only given the new key if the vault still lists
     * exactly those.
     */
    unshare(name: string, ref: string, passphrase?: string, sharedWith?: string[]): Promise<void>;
    /** Writes the vault, still encrypted, to a file to send or keep. */
    exportFile(name: string): Promise<BackupResult>;
    /** Loads a vault file someone sent, or a backup, as a new vault; resolves to its name. */
    importFile(): Promise<string | null>;
    /** Splits a new recovery key into shares; they are shown once and kept nowhere. */
    recoverySetup(name: string, shares: number, threshold: number, passphrase?: string): Promise<string[]>;
    /** Regains access for your personal key from enough recovery shares. */
    recover(name: string, shares: string[]): Promise<void>;
  };
  identity: {
    status(): Promise<IdentityStatus>;
    create(): Promise<string>;
    /** Gives the app the passphrase of a key made by the CLI. */
    adopt(passphrase: string): Promise<void>;
  };
  items: {
    list(options?: { kind?: ItemKind; folderId?: string; trashed?: boolean }): Promise<VaultItem[]>;
    get(id: string): Promise<VaultItem | null>;
    create(kind: ItemKind, title: string, folderId?: string): Promise<VaultItem>;
    rename(id: string, title: string): Promise<void>;
    favorite(id: string, favorite: boolean): Promise<void>;
    move(id: string, folderId: string | null): Promise<void>;
    trash(id: string): Promise<void>;
    restore(id: string): Promise<void>;
    destroy(id: string): Promise<void>;
    search(query: string): Promise<VaultItem[]>;
  };
  fields: {
    list(itemId: string): Promise<VaultFieldMeta[]>;
    set(
      itemId: string,
      name: string,
      purpose: FieldPurpose,
      value: string,
      concealed?: boolean
    ): Promise<void>;
    reveal(itemId: string, name: string): Promise<string>;
    remove(itemId: string, name: string): Promise<void>;
  };
  totp: {
    /** Null when the item carries no one-time-code seed. */
    code(itemId: string): Promise<TotpEntry | null>;
    list(): Promise<TotpEntry[]>;
    importUri(uri: string): Promise<VaultItem>;
    /** Puts a one-time code on an existing item, from its setup key or `otpauth://` link. */
    attach(itemId: string, secretOrUri: string): Promise<void>;
  };
  organize: {
    folders(): Promise<VaultFolder[]>;
    createFolder(name: string, parentId?: string): Promise<VaultFolder>;
    deleteFolder(id: string): Promise<void>;
    tags(itemId?: string): Promise<VaultTag[]>;
    tag(itemId: string, name: string): Promise<void>;
    untag(itemId: string, name: string): Promise<void>;
    urls(itemId: string): Promise<string[]>;
    addUrl(itemId: string, url: string): Promise<void>;
  };
  accounts: {
    list(): Promise<AccountRecord[]>;
    signIn(request: SignInRequest): Promise<AccountRecord>;
    signUp(request: SignInRequest): Promise<AccountRecord>;
    signOut(itemId: string): Promise<void>;
    /** Removes the account and its keys from this vault, server side untouched. */
    forget(itemId: string): Promise<void>;
    keys(accountItemId?: string): Promise<ApiKeyRecord[]>;
    createKey(
      accountItemId: string,
      request: CreateKeyRequest,
      /** Supplied on a retry, after the server asked for a fresh factor. */
      stepUp?: StepUpProof
    ): Promise<ApiKeyRecord>;
    /** Reads the secret back out of the vault, on demand only. */
    revealKey(itemId: string): Promise<string>;
    revokeKey(itemId: string, stepUp?: StepUpProof): Promise<void>;
    /** Tag a stored key as a database's data-plane token; the secret is untouched. */
    assignKeyToDatabase(itemId: string, databaseId: string): Promise<void>;
    /** Read from the server on demand — permissions are never mirrored locally. */
    principals(accountItemId: string): Promise<PrincipalRecord[]>;
    createPrincipal(
      accountItemId: string,
      request: CreatePrincipalRequest,
      stepUp?: StepUpProof
    ): Promise<string>;
    deletePrincipal(
      accountItemId: string,
      principalId: string,
      stepUp?: StepUpProof
    ): Promise<void>;
    /** Point an account at a vault code that then answers its MFA step-ups. */
    linkTotp(accountItemId: string, totpItemId: string): Promise<void>;
    unlinkTotp(accountItemId: string): Promise<void>;
  };
  audit: {
    log(itemId?: string): Promise<AuditEntry[]>;
  };
  agents: {
    status(): Promise<AgentStatus>;
    setEnabled(enabled: boolean): Promise<AgentStatus>;
    /** Items agents can reach. They are items of the personal vault, the only one lent from. */
    shared(): Promise<AgentSharedItem[]>;
    /** Null when the vault showing is not the personal one: its items cannot be lent. */
    access(itemId: string): Promise<AgentAccess | null>;
    /**
     * Resolves to the access now in force. Raising an item to "allow" is
     * confirmed in a native dialog first, and stays as it was if that is declined.
     */
    setAccess(itemId: string, access: AgentAccess): Promise<AgentAccess>;
    /** Live "allow for 1 hour" grants. */
    grants(): Promise<Grant[]>;
    revoke(grantId: string): Promise<void>;
    revokeAll(): Promise<void>;
    activity(): Promise<AgentActivity[]>;
  };
  workbench: {
    createWallet(networks: string[], words: number): Promise<WalletResult>;
    deriveAccounts(mnemonic: string, networks: string[]): Promise<WalletAccountInfo[]>;
    encryptText(plaintext: string, passphrase: string): Promise<string>;
    decryptText(armored: string, passphrase: string): Promise<string>;
    legacyDecrypt(ciphertext: string, salt: string): Promise<string>;
    shamirSplit(secret: string, shares: number, threshold: number): Promise<string[]>;
    shamirCombine(shares: string[]): Promise<string>;
  };
  backup: {
    /** Copies the encrypted vault file to a location the user chooses. */
    create(): Promise<BackupResult>;
    /** Locks the vault and replaces it with a chosen backup. */
    restore(): Promise<BackupResult>;
    /** Opens the vault's folder in the system file manager. */
    revealVault(): Promise<void>;
  };
  unlockKey: {
    status(): Promise<BiometricStatus>;
    /** Remember the master password on this machine, sealed by the OS store. */
    enrol(passphrase: string): Promise<void>;
    forget(): Promise<void>;
    /** Unlock using the remembered password; false when none is remembered. */
    unlock(): Promise<boolean>;
  };
  clipboard: {
    /** Copy a secret, and clear it again after `seconds`. */
    copy(value: string, seconds?: number): Promise<void>;
  };
  icons: {
    lookup(names: string[]): Promise<Record<string, BrandIcon | null>>;
  };
  theme: {
    getSystemDark(): Promise<boolean>;
  };
  sealed: {
    pubkey(name?: string): Promise<SealedPubkeyInfo>;
    policy(): Promise<UnsignedDropPolicy>;
    setPolicy(policy: UnsignedDropPolicy): Promise<void>;
    writers(): Promise<TrustedWriter[]>;
    addWriter(publicKey: string, label: string): Promise<TrustedWriter>;
    removeWriter(ref: string): Promise<boolean>;
    pending(): Promise<PendingSealedItem[]>;
    approve(id: string): Promise<VaultItem>;
    reject(id: string): Promise<void>;
    rotateKey(): Promise<SealedPubkeyInfo>;
    drain(): Promise<{ absorbed: number; pending: number; rejected: number }>;
  };
}

export const CHANNELS = {
  vaultStatus: 'vault:status',
  vaultUnlock: 'vault:unlock',
  vaultLock: 'vault:lock',
  vaultSave: 'vault:save',
  vaultChangePassphrase: 'vault:change-passphrase',
  vaultRebuild: 'vault:rebuild',
  vaultEraseAll: 'vault:erase-all',
  vaultsList: 'vaults:list',
  vaultsSelect: 'vaults:select',
  vaultsCreate: 'vaults:create',
  vaultsClose: 'vaults:close',
  vaultsRemove: 'vaults:remove',
  vaultsShare: 'vaults:share',
  vaultsUnshare: 'vaults:unshare',
  vaultsExport: 'vaults:export',
  vaultsImport: 'vaults:import',
  vaultsRecoverySetup: 'vaults:recovery-setup',
  vaultsRecover: 'vaults:recover',
  identityStatus: 'identity:status',
  identityCreate: 'identity:create',
  identityAdopt: 'identity:adopt',
  itemsList: 'items:list',
  itemsGet: 'items:get',
  itemsCreate: 'items:create',
  itemsRename: 'items:rename',
  itemsFavorite: 'items:favorite',
  itemsMove: 'items:move',
  itemsTrash: 'items:trash',
  itemsRestore: 'items:restore',
  itemsDestroy: 'items:destroy',
  itemsSearch: 'items:search',
  fieldsList: 'fields:list',
  fieldsSet: 'fields:set',
  fieldsReveal: 'fields:reveal',
  fieldsRemove: 'fields:remove',
  totpCode: 'totp:code',
  totpList: 'totp:list',
  totpImportUri: 'totp:import-uri',
  totpAttach: 'totp:attach',
  foldersList: 'folders:list',
  foldersCreate: 'folders:create',
  foldersDelete: 'folders:delete',
  tagsList: 'tags:list',
  tagsAdd: 'tags:add',
  tagsRemove: 'tags:remove',
  urlsList: 'urls:list',
  urlsAdd: 'urls:add',
  accountsList: 'accounts:list',
  accountsSignIn: 'accounts:sign-in',
  accountsSignUp: 'accounts:sign-up',
  accountsSignOut: 'accounts:sign-out',
  accountsForget: 'accounts:forget',
  accountsKeys: 'accounts:keys',
  accountsCreateKey: 'accounts:create-key',
  accountsRevealKey: 'accounts:reveal-key',
  accountsRevokeKey: 'accounts:revoke-key',
  accountsAssignKeyDatabase: 'accounts:assign-key-database',
  accountsPrincipals: 'accounts:principals',
  accountsCreatePrincipal: 'accounts:create-principal',
  accountsDeletePrincipal: 'accounts:delete-principal',
  accountsLinkTotp: 'accounts:link-totp',
  accountsUnlinkTotp: 'accounts:unlink-totp',
  auditLog: 'audit:log',
  agentsStatus: 'agents:status',
  agentsSetEnabled: 'agents:set-enabled',
  agentsShared: 'agents:shared',
  agentsAccess: 'agents:access',
  agentsSetAccess: 'agents:set-access',
  agentsGrants: 'agents:grants',
  agentsRevoke: 'agents:revoke',
  agentsRevokeAll: 'agents:revoke-all',
  agentsActivity: 'agents:activity',
  agentsChangedEvent: 'agents:changed-event',
  wbCreateWallet: 'workbench:create-wallet',
  wbDeriveAccounts: 'workbench:derive-accounts',
  wbEncryptText: 'workbench:encrypt-text',
  wbDecryptText: 'workbench:decrypt-text',
  wbLegacyDecrypt: 'workbench:legacy-decrypt',
  wbShamirSplit: 'workbench:shamir-split',
  wbShamirCombine: 'workbench:shamir-combine',
  backupCreate: 'backup:create',
  backupRestore: 'backup:restore',
  backupRevealVault: 'backup:reveal-vault',
  unlockKeyStatus: 'unlock-key:status',
  unlockKeyEnrol: 'unlock-key:enrol',
  unlockKeyForget: 'unlock-key:forget',
  unlockKeyUnlock: 'unlock-key:unlock',
  clipboardCopy: 'clipboard:copy',
  iconsLookup: 'icons:lookup',
  lockedEvent: 'vault:locked-event',
  sealedAbsorbedEvent: 'vault:sealed-absorbed-event',
  sealedPubkey: 'sealed:pubkey',
  sealedPolicy: 'sealed:policy',
  sealedSetPolicy: 'sealed:set-policy',
  sealedWriters: 'sealed:writers',
  sealedAddWriter: 'sealed:add-writer',
  sealedRemoveWriter: 'sealed:remove-writer',
  sealedPending: 'sealed:pending',
  sealedApprove: 'sealed:approve',
  sealedReject: 'sealed:reject',
  sealedRotateKey: 'sealed:rotate-key',
  sealedDrain: 'sealed:drain',
  themeGetSystemDark: 'theme:get-system-dark',
  themeSystemChanged: 'theme:system-changed',
} as const;
