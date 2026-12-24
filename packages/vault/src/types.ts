export type ItemKind =
  | 'login'
  | 'note'
  | 'card'
  | 'identity'
  | 'wallet'
  | 'totp'
  | 'ssh_key'
  | 'account'
  | 'api_key'
  | 'passkey';

export type FieldPurpose =
  | 'username'
  | 'password'
  | 'totp_seed'
  | 'mnemonic'
  | 'private_key'
  | 'text'
  | 'url'
  | 'token';

export interface VaultItem {
  id: string;
  kind: ItemKind;
  title: string;
  folderId: string | null;
  favorite: boolean;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export interface VaultFieldMeta {
  id: string;
  itemId: string;
  name: string;
  purpose: FieldPurpose;
  concealed: boolean;
  updatedAt: string;
}

export interface VaultFolder {
  id: string;
  name: string;
  parentId: string | null;
}

export interface VaultTag {
  id: string;
  name: string;
}

/** How an item opted in to agent access is released: after the owner approves, or without asking. */
export type AgentLevel = 'ask' | 'allow';

/** What local agents may do with an item. 'never' is where every item starts. */
export type AgentAccess = 'never' | AgentLevel;

export interface AuditEntry {
  id: string;
  itemId: string | null;
  fieldName: string | null;
  action: string;
  /** Who asked, as the caller described itself; null when it was the owner. */
  actor: string | null;
  occurredAt: string;
}

export interface TotpOptions {
  period?: number;
  digits?: number;
}

export type UnsignedDropPolicy = 'inbox' | 'approve' | 'reject';

export interface VaultPublicTarget {
  version: 1;
  vault_id: string;
  vault_pub: string;
  name?: string;
}

export interface TrustedWriter {
  id: string;
  keyId: string;
  label: string;
  publicKey: string;
  createdAt: string;
}

export interface PendingSealedItem {
  id: string;
  nonce: string;
  senderKeyId: string | null;
  status: string;
  createdAt: string;
  receivedAt: string;
  title: string;
  kind: ItemKind;
  fieldNames: string[];
  tags: string[];
  urls: string[];
}

export type AbsorbResult =
  | {
      status: 'absorbed';
      item: VaultItem;
      conflictRenamed: boolean;
      trusted: boolean;
      writerLabel: string | null;
      nonce: string;
    }
  | {
      status: 'pending';
      sealedItemId: string;
      nonce: string;
      title: string;
      kind: ItemKind;
    };

export interface DrainRejectedEntry {
  file: string;
  code: string;
  error: string;
}

export interface DrainReport {
  absorbed: Extract<AbsorbResult, { status: 'absorbed' }>[];
  pending: Extract<AbsorbResult, { status: 'pending' }>[];
  rejected: DrainRejectedEntry[];
}
