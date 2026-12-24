import { displayCommand, MAX_PROMPT_COMMAND, MAX_PROMPT_SECRETS } from './display';
import { GrantStore } from './grants';
import {
  AccessLevel,
  AgentRequest,
  AgentResponse,
  ClientInfo,
  ListedItem,
  MAX_WAITING_REQUESTS,
} from './protocol';

/** What the broker needs from a vault; @decryption/vault's Vault adapts to it. */
export interface BrokerVault {
  isUnlocked(): boolean;
  /** Items opted in to agent access (never trashed ones). */
  sharedItems(): Promise<BrokerItem[]>;
  listFields(itemId: string): Promise<{ name: string; concealed: boolean }[]>;
  /** Must enforce the opt-in itself, refuse an 'ask' item that is not `approved`, and audit `actor`. */
  reveal(itemId: string, field: string, actor: string, approved: boolean): Promise<string>;
}

export interface BrokerItem {
  id: string;
  title: string;
  kind: string;
  level: AccessLevel;
}

export interface ApprovalSecret {
  env: string;
  itemId: string;
  itemTitle: string;
  field: string;
  /** True when the item is released without asking; it is listed so the person sees all a command gets. */
  allowed?: boolean;
}

export interface ApprovalRequest {
  client: ClientInfo;
  command: string[];
  secrets: ApprovalSecret[];
}

/** "once" releases the values for this request only; "grant" also remembers it. */
export type Decision = 'deny' | 'once' | 'grant';

/** What a request is told about the world around it while it waits. */
export interface RequestContext {
  /**
   * Aborts when the answer can no longer be used: the caller hung up, the
   * vault locked, or agent access was turned off. A prompt still open then
   * should close.
   */
  signal: AbortSignal;
}

export interface BrokerOptions {
  vault: BrokerVault;
  /** Ask the person. Resolve 'deny' on timeout or when no one can be asked. */
  approve(request: ApprovalRequest, context: RequestContext): Promise<Decision>;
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
 * only, so a caller cannot even learn whether an unshared item exists. A
 * value is released when its item is at the 'allow' level, when a live grant
 * covers it, or after the person approves; a request is answered whole or not
 * at all; and prompts are shown one at a time.
 */
export class AgentBroker {
  readonly grants: GrantStore;
  private readonly grantMs: number;
  private readonly maxQueued: number;
  private queue: Promise<unknown> = Promise.resolve();
  private queued = 0;
  /** Counts sessions: a request that began in an earlier one is never answered. */
  private session = 0;
  private readonly waiting = new Set<AbortController>();

  constructor(private readonly options: BrokerOptions) {
    this.grants = options.grants ?? new GrantStore();
    this.grantMs = options.grantMs ?? HOUR;
    this.maxQueued = options.maxQueued ?? MAX_WAITING_REQUESTS;
  }

  /**
   * End the session: every grant goes, and every request still waiting — for
   * its turn, or on an open prompt — fails. The host calls this whenever the
   * vault locks and whenever agent access is turned off, so an answer given
   * to a prompt left open across either one releases nothing and leaves no
   * grant behind.
   */
  invalidate(): void {
    this.session++;
    this.grants.clear();
    for (const request of this.waiting) request.abort();
  }

  async handle(request: AgentRequest, context?: Partial<RequestContext>): Promise<AgentResponse> {
    try {
      if (request.op === 'status') {
        return { ok: true, op: 'status', unlocked: this.options.vault.isUnlocked() };
      }
      if (request.op === 'list') return { ok: true, op: 'list', items: await this.list() };
      return { ok: true, op: 'env', env: await this.env(request, context?.signal) };
    } catch (error) {
      if (error instanceof BrokerError) return { ok: false, code: error.code, message: error.message };
      return { ok: false, code: 'internal', message: error instanceof Error ? error.message : String(error) };
    }
  }

  /**
   * What a caller may ask for: the opted-in items and the names of their
   * fields. Nobody is asked first. The person chose these items for agents,
   * and an agent has no other way to learn what to ask for; no value is read,
   * and nothing else in the vault is named.
   */
  private async list(): Promise<ListedItem[]> {
    const { vault } = this.options;
    if (!vault.isUnlocked()) throw new BrokerError('locked', 'the vault is locked: unlock it in the dcrypt app');
    const items: ListedItem[] = [];
    for (const { id, title, kind, level } of await vault.sharedItems()) {
      // spelled out: whatever else a vault knows about an item or a field stays behind
      const fields = (await vault.listFields(id)).map(({ name, concealed }) => ({ name, concealed }));
      items.push({ id, title, kind, level, fields });
    }
    return items;
  }

  private async env(
    request: Extract<AgentRequest, { op: 'env' }>,
    callerGone?: AbortSignal
  ): Promise<Record<string, string>> {
    const { vault } = this.options;
    if (!vault.isUnlocked()) throw new BrokerError('locked', 'the vault is locked: unlock it in the dcrypt app');
    const session = this.session;
    const ended = (): BrokerError | null =>
      session !== this.session || !vault.isUnlocked()
        ? new BrokerError('locked', 'the vault was locked, or agent access was turned off, before the request finished')
        : null;

    const shared = await vault.sharedItems();
    const resolved: ApprovalSecret[] = [];
    for (const secret of request.secrets) {
      const item = pickItem(shared, secret.item);
      const field = await pickField(vault, item, secret.field);
      resolved.push({
        env: secret.env,
        itemId: item.id,
        itemTitle: item.title,
        field,
        ...(item.level === 'allow' ? { allowed: true } : {}),
      });
    }

    const scope = (secret: ApprovalSecret) => ({
      client: request.client.name,
      cwd: request.client.cwd,
      itemId: secret.itemId,
      itemTitle: secret.itemTitle,
      field: secret.field,
    });

    const settled = (secret: ApprovalSecret): boolean => secret.allowed === true || this.grants.covers(scope(secret));
    let prompted = false;
    if (!resolved.every(settled)) {
      // a person can only agree to what they can read in full
      const shown = displayCommand(request.command).length;
      if (shown > MAX_PROMPT_COMMAND) {
        throw new BrokerError(
          'bad_request',
          `the command is too long to show in full when asking for approval (${shown} characters, at most ${MAX_PROMPT_COMMAND}): put it in a script and run that`
        );
      }
      if (resolved.length > MAX_PROMPT_SECRETS) {
        throw new BrokerError(
          'bad_request',
          `too many secrets to show in one approval (${resolved.length}, at most ${MAX_PROMPT_SECRETS}): ask for fewer at a time`
        );
      }

      const waiting = new AbortController();
      const hangUp = (): void => waiting.abort();
      if (callerGone?.aborted) waiting.abort();
      callerGone?.addEventListener('abort', hangUp, { once: true });
      this.waiting.add(waiting);
      let decision: Decision;
      try {
        decision = await this.ask(
          { client: request.client, command: request.command, secrets: resolved },
          { signal: waiting.signal }
        );
      } finally {
        this.waiting.delete(waiting);
        callerGone?.removeEventListener('abort', hangUp);
      }

      // the answer counts only if nothing changed while the prompt was open
      const over = ended();
      if (over) throw over;
      if (callerGone?.aborted) throw new BrokerError('denied', 'the caller went away before the request was answered');
      if (decision === 'deny') throw new BrokerError('denied', 'the request was declined in the dcrypt app');
      prompted = true;
      if (decision === 'grant') {
        for (const secret of resolved) {
          if (!secret.allowed) this.grants.add(scope(secret), this.grantMs);
        }
      }
    }

    const actor = actorLabel(request.client);
    const env: Record<string, string> = {};
    for (const secret of resolved) {
      const over = ended();
      if (over) throw over;
      try {
        // an item that was at 'allow' was never put to the person: if it has
        // been lowered since, the vault refuses it
        const approved = !secret.allowed && (prompted || this.grants.covers(scope(secret)));
        env[secret.env] = await vault.reveal(secret.itemId, secret.field, actor, approved);
      } catch (error) {
        throw ended() ?? error;
      }
    }
    const over = ended();
    if (over) throw over;
    return env;
  }

  /** One prompt at a time; a flood of requests is refused rather than queued forever. */
  private ask(request: ApprovalRequest, context: RequestContext): Promise<Decision> {
    if (this.queued >= this.maxQueued) {
      return Promise.reject(new BrokerError('busy', 'too many requests are waiting for approval'));
    }
    this.queued++;
    // a request whose caller left, or whose session ended, while it waited its turn is never shown
    const run = this.queue.then(
      (): Decision | Promise<Decision> => (context.signal.aborted ? 'deny' : this.options.approve(request, context))
    );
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
    throw new BrokerError(
      'ambiguous',
      `several items agents may use are called "${ref}": use the item id instead (dcrypt agent list --json shows them)`
    );
  }
  throw new BrokerError(
    'not_found',
    `no item agents may use is called "${ref}". In the dcrypt app, open the item in your personal vault and set "Agents" to "Ask me".`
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
  listItems(): Promise<{ id: string; title: string; kind: string }[]>;
  agentAccess(): Promise<{ itemId: string; level: AccessLevel }[]>;
  listFields(itemId: string): Promise<{ name: string; concealed: boolean }[]>;
  revealFieldForAgent(itemId: string, name: string, actor: string, approved: boolean): Promise<string>;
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
      const levels = new Map((await vault.agentAccess()).map((entry) => [entry.itemId, entry.level]));
      const shared: BrokerItem[] = [];
      for (const item of await vault.listItems()) {
        const level = levels.get(item.id);
        if (level) shared.push({ id: item.id, title: item.title, kind: item.kind, level });
      }
      return shared;
    },
    listFields: (itemId) => open().listFields(itemId),
    reveal: (itemId, field, actor, approved) => open().revealFieldForAgent(itemId, field, actor, approved),
  };
};
