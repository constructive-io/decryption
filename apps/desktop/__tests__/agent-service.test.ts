import { askAgent, defaultSocketPath } from '@decryption/agent';
import * as nodeFs from 'fs';
import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'dca-svc-'));
process.env.APPSTASH_BASE_DIR = dir;

/** The native prompt, stood in for by a button the test presses. */
interface OpenDialog {
  options: { message: string; detail: string; buttons: string[]; signal: AbortSignal };
  press(button: number): void;
}
const dialogs: OpenDialog[] = [];
const touches: { reason: string; touch(ok: boolean): void }[] = [];
let touchId = false;

const realPlatform = process.platform;
Object.defineProperty(process, 'platform', { value: 'darwin', configurable: true });

vi.mock('electron', () => ({
  app: { focus: () => undefined },
  BrowserWindow: class {},
  dialog: {
    // like the real one: an aborted signal answers as if cancelled
    showMessageBox: (_window: unknown, options: OpenDialog['options']) =>
      new Promise<{ response: number }>((resolve) => {
        const press = (button: number): void => resolve({ response: button });
        options.signal.addEventListener('abort', () => press(0), { once: true });
        dialogs.push({ options, press });
      }),
  },
  systemPreferences: {
    canPromptTouchID: () => touchId,
    promptTouchID: (reason: string) =>
      new Promise<void>((resolve, reject) => {
        touches.push({ reason, touch: (ok) => (ok ? resolve() : reject(new Error('cancelled'))) });
      }),
  },
}));

/** The parts of a vault the service touches, in memory. */
const fakeVault = () => {
  const levels = new Map<string, 'ask' | 'allow'>([['i1', 'ask']]);
  const log: string[] = [];
  const items = [
    { id: 'i1', title: 'GitHub', kind: 'api_key' },
    { id: 'i2', title: 'CI token', kind: 'api_key' },
  ];
  const vault = {
    isLocked: false,
    listItems: async () => items,
    agentAccess: async () => [...levels].map(([itemId, level]) => ({ itemId, level })),
    agentAccessOf: async (itemId: string) => levels.get(itemId) ?? 'never',
    setAgentAccess: async (itemId: string, access: 'never' | 'ask' | 'allow') => {
      if (access === 'never') levels.delete(itemId);
      else levels.set(itemId, access);
      log.push(`${itemId} set to ${access}`);
    },
    listFields: async () => [{ name: 'token', concealed: true }],
    revealFieldForAgent: async (_id: string, _field: string, actor: string) => {
      log.push(`reveal by ${actor}`);
      return 'ghp_value';
    },
    save: async () => {
      log.push('save');
    },
    auditLog: async () => [],
  };
  return { vault, log };
};

const fakeVaults = (vault: ReturnType<typeof fakeVault>['vault']) => {
  const lockListeners = new Set<() => void>();
  return {
    personal: () => {
      if (vault.isLocked) throw new Error('vault is locked');
      return vault;
    },
    status: () => ({ exists: true, unlocked: !vault.isLocked, file: '' }),
    onLock: (listener: () => void) => {
      lockListeners.add(listener);
      return () => lockListeners.delete(listener);
    },
    lock: () => {
      vault.isLocked = true;
      for (const listener of lockListeners) listener();
    },
    unlock: () => {
      vault.isLocked = false;
    },
  };
};

vi.mock('../src/main/vault-service', () => ({ appDataPath: () => dir }));

const { AgentService } = await import('../src/main/agent-service');

const window = { isDestroyed: () => false, isMinimized: () => false, show: () => undefined, restore: () => undefined };

const make = () => {
  const fake = fakeVault();
  const vaults = fakeVaults(fake.vault);
  const service = new AgentService(vaults as never, () => window as never, () => undefined);
  return { ...fake, vaults, service };
};

const request = (overrides: Record<string, unknown> = {}) =>
  askAgent(
    {
      v: 1,
      op: 'env',
      client: { name: 'Claude Code', cwd: '/work/app' },
      command: ['gh', 'pr', 'list'],
      secrets: [{ env: 'GITHUB_TOKEN', item: 'GitHub' }],
      ...overrides,
    } as never,
    { socketPath: defaultSocketPath(), timeoutMs: 5000 }
  );

const until = async (ready: () => boolean): Promise<void> => {
  while (!ready()) await new Promise((r) => setTimeout(r, 2));
};

const serving = async (): Promise<boolean> =>
  askAgent({ v: 1, op: 'status' }, { socketPath: defaultSocketPath(), timeoutMs: 1000 }).then(
    () => true,
    () => false
  );

let current: ReturnType<typeof make> | null = null;

beforeEach(() => {
  dialogs.length = 0;
  touches.length = 0;
  touchId = false;
});

afterEach(async () => {
  await current?.service.stop();
  current = null;
});

afterAll(async () => {
  Object.defineProperty(process, 'platform', { value: realPlatform, configurable: true });
  delete process.env.APPSTASH_BASE_DIR;
  await fs.rm(dir, { recursive: true, force: true });
});

describe('AgentService', () => {
  it('stays off until it is turned on, and the setting is remembered', async () => {
    current = make();
    await current.service.start();
    expect(await serving()).toBe(false);

    expect(await current.service.setEnabled(true)).toMatchObject({ enabled: true, serving: true, error: null });
    expect(await serving()).toBe(true);

    // what a later launch reads
    const settings = JSON.parse(await fs.readFile(path.join(dir, 'config', 'agent.json'), 'utf8'));
    expect(settings).toEqual({ enabled: true });
    await current.service.setEnabled(false);
    expect(await serving()).toBe(false);
  });

  it('leaves no listener behind when turned off while it is still starting', async () => {
    current = make();
    const on = current.service.setEnabled(true);
    const off = current.service.setEnabled(false);
    await Promise.all([on, off]);
    expect(current.service.status()).toMatchObject({ enabled: false, serving: false });
    expect(await serving()).toBe(false);
  });

  it('ends up serving when turned off and straight back on', async () => {
    current = make();
    await current.service.setEnabled(true);
    await Promise.all([current.service.setEnabled(false), current.service.setEnabled(true)]);
    expect(current.service.status()).toMatchObject({ enabled: true, serving: true, error: null });
    expect(await serving()).toBe(true);
  });

  it('is off at once when turned off, even if that cannot be saved', async () => {
    current = make();
    await current.service.setEnabled(true);
    await current.vault.setAgentAccess('i1', 'allow');
    const write = vi.spyOn(nodeFs.promises, 'writeFile').mockRejectedValueOnce(new Error('disk full'));
    try {
      await expect(current.service.setEnabled(false)).rejects.toThrow('disk full');
    } finally {
      write.mockRestore();
    }
    expect(current.service.status()).toMatchObject({ enabled: false, serving: false });
    expect(await serving()).toBe(false);
  });

  it('has already stopped serving by the time the setting is being saved', async () => {
    current = make();
    await current.service.setEnabled(true);
    let during: boolean | null = null;
    const write = vi.spyOn(nodeFs.promises, 'writeFile').mockImplementationOnce(async () => {
      during = await serving();
    });
    try {
      await current.service.setEnabled(false);
    } finally {
      write.mockRestore();
    }
    expect(during).toBe(false);
  });

  it('stays off when turning it on cannot be saved', async () => {
    current = make();
    const write = vi.spyOn(nodeFs.promises, 'writeFile').mockRejectedValueOnce(new Error('disk full'));
    try {
      await expect(current.service.setEnabled(true)).rejects.toThrow('disk full');
    } finally {
      write.mockRestore();
    }
    expect(current.service.status()).toMatchObject({ enabled: false, serving: false });
  });

  it('is off after a reset, and can be turned on again once the data folder is gone', async () => {
    current = make();
    await current.service.setEnabled(true);
    await current.service.reset();
    expect(current.service.status()).toMatchObject({ enabled: false, serving: false });
    await fs.rm(dir, { recursive: true, force: true });
    expect(await current.service.setEnabled(true)).toMatchObject({ enabled: true, serving: true, error: null });
    expect(await serving()).toBe(true);
  });

  it('releases a value only after its record is saved', async () => {
    current = make();
    await current.service.setEnabled(true);
    const pending = request();
    await until(() => dialogs.length === 1);
    expect(current.log).toEqual([]);
    dialogs[0].press(1);
    expect(await pending).toEqual({ ok: true, op: 'env', env: { GITHUB_TOKEN: 'ghp_value' } });
    expect(current.log).toEqual(['reveal by Claude Code in /work/app', 'save']);
  });

  it('asks for a finger after "allow", and a refused finger is a denial', async () => {
    current = make();
    touchId = true;
    await current.service.setEnabled(true);

    const refused = request();
    await until(() => dialogs.length === 1);
    dialogs[0].press(1);
    await until(() => touches.length === 1);
    expect(touches[0].reason).toBe('let Claude Code use “GitHub”');
    touches[0].touch(false);
    expect(await refused).toMatchObject({ ok: false, code: 'denied' });

    const allowed = request();
    await until(() => dialogs.length === 2);
    dialogs[1].press(2);
    await until(() => touches.length === 2);
    touches[1].touch(true);
    expect(await allowed).toMatchObject({ ok: true });
    expect(current.service.grants()).toHaveLength(1);
  });

  it('closes the prompt when the caller gives up, and releases nothing', async () => {
    current = make();
    await current.service.setEnabled(true);
    const pending = askAgent(
      {
        v: 1,
        op: 'env',
        client: { name: 'Claude Code', cwd: '/work/app' },
        command: ['gh'],
        secrets: [{ env: 'T', item: 'GitHub' }],
      },
      { socketPath: defaultSocketPath(), timeoutMs: 100 }
    );
    await until(() => dialogs.length === 1);
    await expect(pending).rejects.toThrow('timed out');
    await until(() => dialogs[0].options.signal.aborted);
    expect(current.log).toEqual([]);
    expect(current.service.grants()).toEqual([]);
  });

  it('closes the prompt when the vault locks, and an answer already on its way counts for nothing', async () => {
    current = make();
    await current.service.setEnabled(true);
    const pending = request();
    await until(() => dialogs.length === 1);

    current.vaults.lock();
    expect(dialogs[0].options.signal.aborted).toBe(true);
    current.vaults.unlock();

    expect(await pending).toMatchObject({ ok: false, code: 'locked' });
    expect(current.log).toEqual([]);
    expect(current.service.grants()).toEqual([]);
  });

  it('turning access off closes an open prompt and tells its caller no, without waiting for an answer', async () => {
    current = make();
    await current.service.setEnabled(true);
    const pending = request();
    await until(() => dialogs.length === 1);

    // resolves on its own: nothing has to be pressed for the listener to close
    await current.service.setEnabled(false);

    expect(dialogs[0].options.signal.aborted).toBe(true);
    expect(await pending).toMatchObject({ ok: false, code: 'locked' });
    expect(current.log).toEqual([]);
    expect(await serving()).toBe(false);
  });

  it('stops waiting for a finger when the caller gives up', async () => {
    current = make();
    touchId = true;
    await current.service.setEnabled(true);
    const pending = askAgent(
      {
        v: 1,
        op: 'env',
        client: { name: 'Claude Code', cwd: '/work/app' },
        command: ['gh'],
        secrets: [{ env: 'T', item: 'GitHub' }],
      },
      { socketPath: defaultSocketPath(), timeoutMs: 150 }
    );
    await until(() => dialogs.length === 1);
    dialogs[0].press(2);
    await until(() => touches.length === 1);
    await expect(pending).rejects.toThrow('timed out');
    // a finger arriving late is for a request that is over
    await new Promise((r) => setTimeout(r, 30));
    touches[0].touch(true);
    await new Promise((r) => setTimeout(r, 30));
    expect(current.log).toEqual([]);
    expect(current.service.grants()).toEqual([]);
  });
});

describe('AgentService, what agents may do with an item', () => {
  it('lists what agents can reach, with each level', async () => {
    current = make();
    expect(await current.service.shared()).toEqual([
      { item: { id: 'i1', title: 'GitHub', kind: 'api_key' }, level: 'ask' },
    ]);
  });

  it('lowers access at once, saves before answering, and drops the hour already allowed', async () => {
    current = make();
    await current.service.setEnabled(true);
    const pending = request();
    await until(() => dialogs.length === 1);
    dialogs[0].press(2);
    await pending;
    expect(current.service.grants()).toHaveLength(1);
    current.log.length = 0;

    expect(await current.service.setAccess('i1', 'never')).toBe('never');
    expect(dialogs).toHaveLength(1);
    expect(current.log).toEqual(['i1 set to never', 'save']);
    expect(current.service.grants()).toEqual([]);
    expect(await request()).toMatchObject({ ok: false, code: 'not_found' });
  });

  it('lets agents ask for an item without any confirmation', async () => {
    current = make();
    expect(await current.service.setAccess('i2', 'ask')).toBe('ask');
    expect(dialogs).toEqual([]);
    expect(current.log).toEqual(['i2 set to ask', 'save']);
  });

  it('raises an item to "allow" only after a native confirmation', async () => {
    current = make();
    const raising = current.service.setAccess('i1', 'allow');
    await until(() => dialogs.length === 1);
    expect(dialogs[0].options.message).toBe('Let agents use “GitHub” without asking?');
    expect(dialogs[0].options.buttons).toEqual(['Cancel', 'Allow without asking']);
    expect(current.log).toEqual([]);
    dialogs[0].press(1);
    expect(await raising).toBe('allow');
    expect(current.log).toEqual(['i1 set to allow', 'save']);
  });

  it('changes nothing when that confirmation is cancelled', async () => {
    current = make();
    const raising = current.service.setAccess('i1', 'allow');
    await until(() => dialogs.length === 1);
    dialogs[0].press(0);
    expect(await raising).toBe('ask');
    expect(current.log).toEqual([]);
  });

  it('needs a finger as well where there is Touch ID, and a refused finger changes nothing', async () => {
    current = make();
    touchId = true;
    const refused = current.service.setAccess('i1', 'allow');
    await until(() => dialogs.length === 1);
    dialogs[0].press(1);
    await until(() => touches.length === 1);
    expect(touches[0].reason).toBe('let agents use “GitHub” without asking');
    touches[0].touch(false);
    expect(await refused).toBe('ask');
    expect(current.log).toEqual([]);

    const confirmed = current.service.setAccess('i1', 'allow');
    await until(() => dialogs.length === 2);
    dialogs[1].press(1);
    await until(() => touches.length === 2);
    touches[1].touch(true);
    expect(await confirmed).toBe('allow');
  });

  it('closes the confirmation when the vault locks, and changes nothing', async () => {
    current = make();
    const raising = current.service.setAccess('i1', 'allow');
    await until(() => dialogs.length === 1);
    current.vaults.lock();
    expect(dialogs[0].options.signal.aborted).toBe(true);
    expect(await raising).toBe('ask');
    expect(current.log).toEqual([]);
  });

  it('then hands an "allow" item over with no prompt, and records it first', async () => {
    current = make();
    await current.service.setEnabled(true);
    const raising = current.service.setAccess('i1', 'allow');
    await until(() => dialogs.length === 1);
    dialogs[0].press(1);
    await raising;
    current.log.length = 0;

    expect(await request()).toEqual({ ok: true, op: 'env', env: { GITHUB_TOKEN: 'ghp_value' } });
    expect(dialogs).toHaveLength(1);
    expect(current.log).toEqual(['reveal by Claude Code in /work/app', 'save']);
  });

  it('refuses an item that is not there', async () => {
    current = make();
    await expect(current.service.setAccess('missing', 'allow')).rejects.toThrow('not in your personal vault');
  });
});
