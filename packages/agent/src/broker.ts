import { GrantStore } from './grants';
import { AgentRequest, AgentResponse, ClientInfo } from './protocol';

/** What the broker needs from a vault; @decryption/vault's Vault adapts to it. */
export interface BrokerVault {
  isUnlocked(): boolean;
  /** Items opted in to agent access (never trashed ones). */
  sharedItems(): Promise<BrokerItem[]>;
  listFields(itemId: string): Promise<{ name: string; concealed: boolean }[]>;
  /** Must enforce the opt-in itself and audit `actor`. */
  reveal(itemId: string, field: string, actor: string): Promise<string>;
}

export interface BrokerItem {
  id: string;
  title: string;
  kind: string;
}

export interface ApprovalSecret {
  env: string;
  itemId: string;
  itemTitle: string;
  field: string;
}

export interface ApprovalRequest {
  client: ClientInfo;
  command: string[];
  secrets: ApprovalSecret[];
}

/** "once" releases the values for this request only; "grant" also remembers it. */
export type Decision = 'deny' | 'once' | 'grant';

export interface BrokerOptions {
  vault: BrokerVault;
  /** Ask the person. Resolve 'deny' on timeout or when no one can be asked. */
  approve(request: ApprovalRequest): Promise<Decision>;
  grants?: GrantStore;
  /** How long a "grant" decision lasts. Default one hour. */
  grantMs?: number;
  /** Requests allowed to wait behind an open prompt before new ones are refused. */
  maxQueued?: number;
}

const HOUR = 60 * 60 * 1000;

class BrokerError extends Error {
  constructor(
    readonly code: Extract<AgentResponse, { ok: false }>['code'],
    message: string
  ) {
    super(message);
  }
}

/** The label stored in the audit log for a caller. */
export const actorLabel = (client: ClientInfo): string => `${client.name} in ${client.cwd}`.slice(0, 300);

/**
 * Decides what an agent request gets. Items are looked up among shared items
 * only, so a caller cannot even learn whether an unshared item exists; values
 * are released only after the person approves or a live grant covers every
 * requested secret; and prompts are shown one at a time.
 */
export class AgentBroker {
  readonly grants: GrantStore;
  private readonly grantMs: number;
  private readonly maxQueued: number;
  private queue: Promise<unknown> = Promise.resolve();
  private queued = 0;

  constructor(private readonly options: BrokerOptions) {
    this.grants = options.grants ?? new GrantStore();
    this.grantMs = options.grantMs ?? HOUR;
    this.maxQueued = options.maxQueued ?? 4;
  }

  async handle(request: AgentRequest): Promise<AgentResponse> {
    try {
      if (request.op === 'status') {
        return { ok: true, op: 'status', unlocked: this.options.vault.isUnlocked() };
      }
      return { ok: true, op: 'env', env: await this.env(request) };
    } catch (error) {
      if (error instanceof BrokerError) return { ok: false, code: error.code, message: error.message };
      return { ok: false, code: 'internal', message: error instanceof Error ? error.message : String(error) };
    }
  }

  private async env(request: Extract<AgentRequest, { op: 'env' }>): Promise<Record<string, string>> {
    const { vault } = this.options;
    if (!vault.isUnlocked()) throw new BrokerError('locked', 'the vault is locked: unlock it in the dcrypt app');

    const shared = await vault.sharedItems();
    const resolved: ApprovalSecret[] = [];
    for (const secret of request.secrets) {
      const item = pickItem(shared, secret.item);
      const field = await pickField(vault, item, secret.field);
      resolved.push({ env: secret.env, itemId: item.id, itemTitle: item.title, field });
    }

    const scope = (secret: ApprovalSecret) => ({
      client: request.client.name,
      cwd: request.client.cwd,
      itemId: secret.itemId,
      itemTitle: secret.itemTitle,
      field: secret.field,
    });

    if (!resolved.every((secret) => this.grants.covers(scope(secret)))) {
      const decision = await this.ask({ client: request.client, command: request.command, secrets: resolved });
      if (decision === 'deny') throw new BrokerError('denied', 'the request was declined in the dcrypt app');
      if (decision === 'grant') {
        for (const secret of resolved) this.grants.add(scope(secret), this.grantMs);
      }
    }

    // the vault may have locked while the prompt was open
    if (!vault.isUnlocked()) throw new BrokerError('locked', 'the vault was locked before the request finished');
    const actor = actorLabel(request.client);
    const env: Record<string, string> = {};
    for (const secret of resolved) {
      env[secret.env] = await vault.reveal(secret.itemId, secret.field, actor);
    }
    return env;
  }

  /** One prompt at a time; a flood of requests is refused rather than queued forever. */
  private ask(request: ApprovalRequest): Promise<Decision> {
    if (this.queued >= this.maxQueued) {
      return Promise.reject(new BrokerError('busy', 'too many requests are waiting for approval'));
    }
    this.queued++;
    const run = this.queue.then(() => this.options.approve(request));
    this.queue = run.catch((): void => undefined).finally(() => {
      this.queued--;
    });
    return run.catch((): Decision => 'deny');
  }
}

const pickItem = (shared: BrokerItem[], ref: string): BrokerItem => {
  const byId = shared.find((item) => item.id === ref);
  if (byId) return byId;
  const exact = shared.filter((item) => item.title === ref);
  const matches = exact.length ? exact : shared.filter((item) => item.title.toLowerCase() === ref.toLowerCase());
  if (matches.length === 1) return matches[0];
  if (matches.length > 1) {
    throw new BrokerError('ambiguous', `several shared items are called "${ref}": use the item id instead`);
  }
  throw new BrokerError(
    'not_found',
    `no item shared with agents is called "${ref}". In the dcrypt app, open the item and turn on "Agents may use this".`
  );
};

/**
 * The named field, or the item's one concealed field. Several concealed fields
 * and no name is refused rather than guessed: handing over the wrong secret is
 * worse than asking the caller to be specific.
 */
const pickField = async (vault: BrokerVault, item: BrokerItem, name?: string): Promise<string> => {
  const fields = await vault.listFields(item.id);
  if (name !== undefined) {
    if (!fields.some((field) => field.name === name)) {
      throw new BrokerError('not_found', `"${item.title}" has no field "${name}"`);
    }
    return name;
  }
  const concealed = fields.filter((field) => field.concealed);
  if (concealed.length === 1) return concealed[0].name;
  if (concealed.length === 0 && fields.length === 1) return fields[0].name;
  if (fields.length === 0) throw new BrokerError('not_found', `"${item.title}" has no fields`);
  const names = (concealed.length ? concealed : fields).map((field) => field.name).join(', ');
  throw new BrokerError('ambiguous', `"${item.title}" has several fields (${names}): name one as ${item.title}#<field>`);
};

/**
 * The parts of `@decryption/vault`'s Vault the broker uses, typed structurally
 * so this package does not depend on the vault (and its database) to serve it.
 */
export interface VaultLike {
  readonly isLocked: boolean;
  listItems(): Promise<BrokerItem[]>;
  agentAccessItemIds(): Promise<string[]>;
  listFields(itemId: string): Promise<{ name: string; concealed: boolean }[]>;
  revealFieldForAgent(itemId: string, name: string, actor: string): Promise<string>;
}

/**
 * Adapt a vault for the broker. `current` is asked on every call, so the broker
 * follows the app as it locks and unlocks and never holds a vault itself.
 */
export const brokerVault = (current: () => VaultLike | null): BrokerVault => {
  const open = (): VaultLike => {
    const vault = current();
    if (!vault || vault.isLocked) throw new Error('vault is locked');
    return vault;
  };
  return {
    isUnlocked: () => {
      const vault = current();
      return Boolean(vault && !vault.isLocked);
    },
    sharedItems: async () => {
      const vault = open();
      const shared = new Set(await vault.agentAccessItemIds());
      return (await vault.listItems()).filter((item) => shared.has(item.id));
    },
    listFields: (itemId) => open().listFields(itemId),
    reveal: (itemId, field, actor) => open().revealFieldForAgent(itemId, field, actor),
  };
};
