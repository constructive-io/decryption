/**
 * Time-boxed permissions handed out by "allow for an hour". Held in memory
 * only: locking the vault or quitting the app clears every one of them, so no
 * grant can outlive the session that approved it.
 */

export interface Grant {
  id: string;
  /** The caller's self-description at approval time. */
  client: string;
  cwd: string;
  itemId: string;
  itemTitle: string;
  field: string;
  grantedAt: number;
  expiresAt: number;
}

export type GrantInput = Omit<Grant, 'id' | 'grantedAt' | 'expiresAt'>;

let counter = 0;
const nextId = (): string => `g${Date.now().toString(36)}${(counter++).toString(36)}`;

export class GrantStore {
  private grants = new Map<string, Grant>();
  private listeners = new Set<() => void>();

  constructor(private readonly now: () => number = Date.now) {}

  add(input: GrantInput, durationMs: number): Grant {
    // replace rather than stack: a second approval extends, never duplicates
    for (const grant of this.grants.values()) {
      if (sameScope(grant, input)) this.grants.delete(grant.id);
    }
    const at = this.now();
    const grant: Grant = { ...input, id: nextId(), grantedAt: at, expiresAt: at + durationMs };
    this.grants.set(grant.id, grant);
    this.emit();
    return grant;
  }

  /** Whether a live grant covers exactly this caller, folder, item and field. */
  covers(scope: GrantInput): boolean {
    return this.list().some((grant) => sameScope(grant, scope));
  }

  /** Live grants, soonest to expire first; expired ones are dropped. */
  list(): Grant[] {
    const at = this.now();
    let pruned = false;
    for (const [id, grant] of this.grants) {
      if (grant.expiresAt <= at) {
        this.grants.delete(id);
        pruned = true;
      }
    }
    if (pruned) this.emit();
    return [...this.grants.values()].sort((a, b) => a.expiresAt - b.expiresAt);
  }

  revoke(id: string): boolean {
    const removed = this.grants.delete(id);
    if (removed) this.emit();
    return removed;
  }

  /** Drop grants for one item, e.g. when it stops being shared. */
  revokeItem(itemId: string): void {
    let removed = false;
    for (const [id, grant] of this.grants) {
      if (grant.itemId === itemId) {
        this.grants.delete(id);
        removed = true;
      }
    }
    if (removed) this.emit();
  }

  clear(): void {
    if (this.grants.size === 0) return;
    this.grants.clear();
    this.emit();
  }

  onChange(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private emit(): void {
    for (const listener of this.listeners) listener();
  }
}

const sameScope = (a: GrantInput, b: GrantInput): boolean =>
  a.client === b.client && a.cwd === b.cwd && a.itemId === b.itemId && a.field === b.field;
