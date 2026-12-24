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

import { describeApproval } from '../shared/agent-prompt';
import type { AgentActivity, AgentStatus } from '../shared/api';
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
        reveal: async (itemId, field, actor) => {
          const value = await vault.reveal(itemId, field, actor);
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
    // off means off now: nothing already asked is answered once this returns
    if (!enabled) this.broker.invalidate();
    await fs.mkdir(path.dirname(settingsFile()), { recursive: true });
    await fs.writeFile(settingsFile(), JSON.stringify({ enabled }), { mode: 0o600 });
    await this.settle();
    this.changed();
    return this.status();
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

  /** An item stopped being shared: its grants go with it. */
  forgetItem(itemId: string): void {
    this.broker.grants.revokeItem(itemId);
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
   * access off while it is still starting cannot leave a listener behind.
   */
  private settle(): Promise<void> {
    const run = this.lifecycle.then(async () => {
      if (this.enabled && !this.quitting) await this.listen();
      else await this.unlisten();
    });
    this.lifecycle = run.catch((): void => undefined);
    return run;
  }

  private async listen(): Promise<void> {
    if (this.server) return;
    try {
      this.server = await serveAgent({
        socketPath: defaultSocketPath(),
        handle: (request, context) => this.broker.handle(request, context),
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
    await server?.close();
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
    const window = this.window();
    if (!window || window.isDestroyed() || context.signal.aborted) return 'deny';
    if (window.isMinimized()) window.restore();
    window.show();
    app.focus({ steal: true });

    const text = describeApproval(request, tildify);
    const over = new AbortController();
    const end = (): void => over.abort();
    const timer = setTimeout(end, APPROVAL_TIMEOUT_MS);
    context.signal.addEventListener('abort', end, { once: true });
    try {
      const { response } = await dialog.showMessageBox(window, {
        type: 'warning',
        title: 'Agent request',
        message: text.title,
        detail: text.detail,
        buttons: ['Deny', 'Allow once', 'Allow for 1 hour'],
        defaultId: 0,
        cancelId: 0,
        noLink: true,
        signal: over.signal,
      });
      if (over.signal.aborted || response === 0) return 'deny';

      if (process.platform === 'darwin' && systemPreferences.canPromptTouchID()) {
        const touched = await Promise.race([
          systemPreferences.promptTouchID(`let ${text.caller} use ${text.what}`).then(
            () => true,
            () => false
          ),
          aborted(over.signal).then(() => false),
        ]);
        if (!touched || over.signal.aborted) return 'deny';
      }
      return response === 2 ? 'grant' : 'once';
    } catch {
      return 'deny';
    } finally {
      clearTimeout(timer);
      context.signal.removeEventListener('abort', end);
    }
  }
}
