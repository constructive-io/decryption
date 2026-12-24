import {
  AgentBroker,
  AgentServer,
  APPROVAL_TIMEOUT_MS,
  ApprovalRequest,
  brokerVault,
  Decision,
  defaultSocketPath,
  Grant,
  RequestContext,
  serveAgent,
} from '@decryption/agent';
import type { Vault } from '@decryption/vault';
import { app, BrowserWindow, dialog, systemPreferences } from 'electron';
import { existsSync, promises as fs, readFileSync } from 'fs';
import * as os from 'os';
import * as path from 'path';

import { describeAllow, describeApproval } from '../shared/agent-prompt';
import type { AgentAccess, AgentActivity, AgentSharedItem, AgentStatus } from '../shared/api';
import { appDataPath, VaultService } from './vault-service';

const settingsFile = (): string => path.join(appDataPath(), 'config', 'agent.json');

const readEnabled = (): boolean => {
  try {
    if (!existsSync(settingsFile())) return false;
    return JSON.parse(readFileSync(settingsFile(), 'utf8')).enabled === true;
  } catch {
    return false;
  }
};

const tildify = (dir: string): string => {
  const home = os.homedir();
  return dir === home || dir.startsWith(home + path.sep) ? `~${dir.slice(home.length)}` : dir;
};

/** Resolves once the signal aborts; never rejects. */
const aborted = (signal: AbortSignal): Promise<void> =>
  new Promise((resolve) => {
    if (signal.aborted) resolve();
    else signal.addEventListener('abort', () => resolve(), { once: true });
  });

/**
 * Serves vault secrets to local agents through `@decryption/agent`, while this
 * app holds the unlocked vault. Off until the person turns it on; every
 * request is approved here; locking the vault ends every grant and every
 * request still waiting.
 *
 * Only the personal vault is served. A vault shared with other people carries
 * its whole database to them, so a choice made here about what agents may use
 * would arrive on their computers as if they had made it.
 */
export class AgentService {
  private server: AgentServer | null = null;
  private error: string | null = null;
  private readonly broker: AgentBroker;
  private enabled = readEnabled();
  private quitting = false;
  /** Starting and stopping run one after another, each settling on what is wanted by then. */
  private lifecycle: Promise<void> = Promise.resolve();

  constructor(
    private readonly vaults: VaultService,
    private readonly window: () => BrowserWindow | null,
    private readonly changed: () => void
  ) {
    const personal = (): Vault | null => {
      try {
        return vaults.personal();
      } catch {
        return null;
      }
    };
    const vault = brokerVault(personal);
    this.broker = new AgentBroker({
      vault: {
        ...vault,
        reveal: async (itemId, field, actor, approved) => {
          const value = await vault.reveal(itemId, field, actor, approved);
          // the record of this release is on disk before the value leaves the
          // app: ending the app straight afterwards cannot erase it
          await personal()?.save();
          this.changed();
          return value;
        },
      },
      approve: (request, context) => this.approve(request, context),
    });
    this.broker.grants.onChange(() => this.changed());
    vaults.onLock(() => this.broker.invalidate());
  }

  /** Serve, if the person has turned agent access on. */
  start(): Promise<void> {
    return this.settle();
  }

  /** Stop for good, whatever the setting says: the app is quitting. */
  stop(): Promise<void> {
    this.quitting = true;
    this.broker.invalidate();
    return this.settle();
  }

  status(): AgentStatus {
    return {
      enabled: this.enabled,
      serving: this.server !== null,
      socketPath: defaultSocketPath(),
      error: this.error,
      unlocked: this.vaults.status().unlocked,
    };
  }

  async setEnabled(enabled: boolean): Promise<AgentStatus> {
    this.enabled = enabled;
    // off means off now, whether or not the setting can be saved
    if (!enabled) this.broker.invalidate();
    try {
      await this.settle(true);
    } catch (error) {
      // access that could not be recorded as on is not on
      if (enabled) {
        this.enabled = false;
        await this.settle();
      }
      throw error;
    } finally {
      this.changed();
    }
    return this.status();
  }

  /**
   * Back to how a new install starts: off, with no listener. For erasing all
   * data, which deletes the setting and the socket's folder along with the vault.
   */
  async reset(): Promise<void> {
    this.enabled = false;
    this.broker.invalidate();
    await this.settle();
    this.changed();
  }

  grants(): Grant[] {
    return this.broker.grants.list();
  }

  revoke(id: string): void {
    this.broker.grants.revoke(id);
  }

  revokeAll(): void {
    this.broker.grants.clear();
  }

  /** Every item agents can reach, and how. */
  async shared(): Promise<AgentSharedItem[]> {
    const vault = this.vaults.personal();
    const levels = new Map((await vault.agentAccess()).map((entry) => [entry.itemId, entry.level]));
    const shared: AgentSharedItem[] = [];
    for (const item of await vault.listItems()) {
      const level = levels.get(item.id);
      if (level) shared.push({ item, level });
    }
    return shared;
  }

  /**
   * Set what agents may do with an item, and answer with what is now in
   * force. Lowering it takes effect at once. Raising it to "allow" takes the
   * same proof as approving a request, because it approves every later one:
   * a native dialog, and a finger where there is Touch ID. If that is
   * declined, nothing changes.
   */
  async setAccess(itemId: string, access: AgentAccess): Promise<AgentAccess> {
    const vault = this.vaults.personal();
    const before = await vault.agentAccessOf(itemId);
    if (before === access) return before;
    if (access === 'allow') {
      const item = (await vault.listItems()).find((entry) => entry.id === itemId);
      if (!item) throw new Error('that item is not in your personal vault');
      if (!(await this.confirmAllow(item.title))) return before;
      // the confirmation may have outlived the session it was asked in
      if (vault.isLocked) throw new Error('vault is locked');
    }
    await vault.setAgentAccess(itemId, access);
    // whatever was allowed for an hour was allowed under the old setting
    this.broker.grants.revokeItem(itemId);
    // on disk before this returns: a crash cannot bring back what was just taken away
    await vault.save();
    this.changed();
    return access;
  }

  /** Agent-related audit entries, newest first, with item titles attached. */
  async activity(limit = 100): Promise<AgentActivity[]> {
    const vault = this.vaults.personal();
    const [log, items, trashed] = await Promise.all([
      vault.auditLog(),
      vault.listItems(),
      vault.listItems({ trashed: true }),
    ]);
    const titles = new Map([...items, ...trashed].map((item) => [item.id, item.title]));
    return log
      .filter((entry) => entry.action.startsWith('agent_'))
      .slice(0, limit)
      .map((entry) => ({ ...entry, itemTitle: entry.itemId ? (titles.get(entry.itemId) ?? null) : null }));
  }

  /**
   * Bring the listener in line with what is wanted. Calls queue up, so turning
   * access off while it is still starting cannot leave a listener behind. The
   * listener closes before the setting is saved, and opens only after.
   */
  private settle(save = false): Promise<void> {
    const run = this.lifecycle.then(async () => {
      if (!this.wanted()) await this.unlisten();
      if (save) await this.saveSetting();
      if (this.wanted()) await this.listen();
      else await this.unlisten();
    });
    this.lifecycle = run.catch((): void => undefined);
    return run;
  }

  private wanted(): boolean {
    return this.enabled && !this.quitting;
  }

  private async saveSetting(): Promise<void> {
    await fs.mkdir(path.dirname(settingsFile()), { recursive: true });
    await fs.writeFile(settingsFile(), JSON.stringify({ enabled: this.enabled }), { mode: 0o600 });
  }

  private async listen(): Promise<void> {
    if (this.server) return;
    try {
      this.server = await serveAgent({
        socketPath: defaultSocketPath(),
        // a connection can still arrive between turning access off and the listener closing
        handle: async (request, context) =>
          this.wanted()
            ? this.broker.handle(request, context)
            : { ok: false, code: 'locked', message: 'agent access is turned off in the dcrypt app' },
      });
      this.error = null;
    } catch (error) {
      this.error = error instanceof Error ? error.message : String(error);
    }
  }

  private async unlisten(): Promise<void> {
    this.broker.invalidate();
    const server = this.server;
    this.server = null;
    if (!server) return;
    // the requests just ended answer their callers before the listener hangs up on them
    await new Promise((resolve) => setImmediate(resolve));
    await server.close();
  }

  /**
   * Ask in a native dialog, in front of everything. Touch ID, where there is
   * one, has to confirm an "allow": a click can be synthesized by any program
   * that drives the screen — an agent with computer use included — a finger
   * cannot.
   *
   * The whole decision has one deadline, and it also ends when the request
   * can no longer be answered (`context.signal`): the caller hung up, the
   * vault locked, or agent access was turned off.
   */
  private async approve(request: ApprovalRequest, context: RequestContext): Promise<Decision> {
    const text = describeApproval(request, tildify);
    const choice = await this.confirm(
      {
        title: 'Agent request',
        message: text.title,
        detail: text.detail,
        buttons: ['Deny', 'Allow once', 'Allow for 1 hour'],
        reason: `let ${text.caller} use ${text.what}`,
      },
      context.signal
    );
    return choice === 2 ? 'grant' : choice === 1 ? 'once' : 'deny';
  }

  /** Confirm that an item may be released without asking from now on. */
  private async confirmAllow(itemTitle: string): Promise<boolean> {
    const text = describeAllow(itemTitle);
    const locked = new AbortController();
    const forget = this.vaults.onLock(() => locked.abort());
    try {
      const choice = await this.confirm(
        {
          title: 'Agent access',
          message: text.title,
          detail: text.detail,
          buttons: ['Cancel', 'Allow without asking'],
          reason: `let agents use ${text.what} without asking`,
        },
        locked.signal
      );
      return choice === 1;
    } finally {
      forget();
    }
  }

  /**
   * Show a native dialog whose first button means no, then ask for a finger
   * where there is Touch ID. Answers with the button chosen, or 0 for
   * anything else: no window, a closed dialog, a refused finger, the
   * deadline, or `ended` aborting.
   */
  private async confirm(
    ask: { title: string; message: string; detail: string; buttons: string[]; reason: string },
    ended: AbortSignal
  ): Promise<number> {
    const window = this.window();
    if (!window || window.isDestroyed() || ended.aborted) return 0;
    if (window.isMinimized()) window.restore();
    window.show();
    app.focus({ steal: true });

    const over = new AbortController();
    const end = (): void => over.abort();
    const timer = setTimeout(end, APPROVAL_TIMEOUT_MS);
    ended.addEventListener('abort', end, { once: true });
    try {
      const { response } = await dialog.showMessageBox(window, {
        type: 'warning',
        title: ask.title,
        message: ask.message,
        detail: ask.detail,
        buttons: ask.buttons,
        defaultId: 0,
        cancelId: 0,
        noLink: true,
        signal: over.signal,
      });
      if (over.signal.aborted || response === 0) return 0;

      if (process.platform === 'darwin' && systemPreferences.canPromptTouchID()) {
        const touched = await Promise.race([
          systemPreferences.promptTouchID(ask.reason).then(
            () => true,
            () => false
          ),
          aborted(over.signal).then(() => false),
        ]);
        if (!touched || over.signal.aborted) return 0;
      }
      return response;
    } catch {
      return 0;
    } finally {
      clearTimeout(timer);
      ended.removeEventListener('abort', end);
    }
  }
}
