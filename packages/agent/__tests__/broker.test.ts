import {
  AgentBroker,
  AgentRequest,
  ApprovalRequest,
  BrokerVault,
  Decision,
  GrantStore,
  MAX_PROMPT_COMMAND,
  MAX_PROMPT_SECRETS,
  RequestContext,
} from '../src';

interface FakeItem {
  id: string;
  title: string;
  kind: string;
  shared: boolean;
  level?: 'ask' | 'allow';
  fields: Record<string, { value: string; concealed: boolean }>;
}

const makeVault = (items: FakeItem[]) => {
  const reveals: { itemId: string; field: string; actor: string }[] = [];
  let unlocked = true;
  const vault: BrokerVault = {
    isUnlocked: () => unlocked,
    sharedItems: async () =>
      items
        .filter((item) => item.shared)
        .map(({ id, title, kind, level }) => ({ id, title, kind, level: level ?? 'ask' })),
    // a real vault says more about a field than the broker may pass on
    listFields: async (itemId) =>
      Object.entries(items.find((item) => item.id === itemId)!.fields).map(([name, f]) => ({
        name,
        concealed: f.concealed,
        updatedAt: '2026-01-01T00:00:00Z',
      })),
    reveal: async (itemId, field, actor, approved) => {
      const item = items.find((candidate) => candidate.id === itemId)!;
      if (!item.shared) throw new Error('not shared with agents');
      if (item.level !== 'allow' && !approved) throw new Error('needs approval');
      reveals.push({ itemId, field, actor });
      return item.fields[field].value;
    },
  };
  const setLevel = (itemId: string, level: 'ask' | 'allow'): void => {
    items.find((item) => item.id === itemId)!.level = level;
  };
  return { vault, reveals, setLevel, lock: () => (unlocked = false), unlock: () => (unlocked = true) };
};

const items = (): FakeItem[] => [
  { id: 'i1', title: 'GitHub', kind: 'api_key', shared: true, fields: { token: { value: 'ghp_1', concealed: true } } },
  {
    id: 'i2',
    title: 'Database',
    kind: 'login',
    shared: true,
    fields: {
      username: { value: 'app', concealed: false },
      password: { value: 'pw', concealed: true },
      host: { value: 'secret-host', concealed: true },
    },
  },
  { id: 'i3', title: 'Bank', kind: 'login', shared: false, fields: { password: { value: 'nope', concealed: true } } },
  {
    id: 'i4',
    title: 'CI token',
    kind: 'api_key',
    shared: true,
    level: 'allow',
    fields: { token: { value: 'ci_1', concealed: true } },
  },
];

const request = (secrets: { env: string; item: string; field?: string }[], cwd = '/work/app'): AgentRequest => ({
  v: 1,
  op: 'env',
  client: { name: 'Claude Code', cwd },
  command: ['gh', 'pr', 'list'],
  secrets,
});

const setup = (decision: Decision | ((context: RequestContext) => Promise<Decision>) = 'once') => {
  const fake = makeVault(items());
  let now = 1_000_000;
  const asked: ApprovalRequest[] = [];
  const broker = new AgentBroker({
    vault: fake.vault,
    grants: new GrantStore(() => now),
    approve: async (req, context) => {
      asked.push(req);
      return typeof decision === 'function' ? decision(context) : decision;
    },
  });
  return { ...fake, broker, asked, advance: (ms: number) => (now += ms) };
};

/** A prompt the test answers by hand, to place events while it is open. */
const heldPrompt = () => {
  const open: { context: RequestContext; answer(decision: Decision): void }[] = [];
  const decide = (context: RequestContext) =>
    new Promise<Decision>((resolve) => {
      open.push({ context, answer: resolve });
    });
  const shown = async (count = 1): Promise<void> => {
    while (open.length < count) await new Promise((r) => setImmediate(r));
  };
  return { open, decide, shown };
};

describe('AgentBroker', () => {
  it('reports status without touching any secret', async () => {
    const { broker, reveals } = setup();
    expect(await broker.handle({ v: 1, op: 'status' })).toEqual({ ok: true, op: 'status', unlocked: true });
    expect(reveals).toEqual([]);
  });

  it('asks, then releases only what was requested, and audits the caller', async () => {
    const { broker, asked, reveals } = setup('once');
    const response = await broker.handle(request([{ env: 'GITHUB_TOKEN', item: 'github' }]));
    expect(response).toEqual({ ok: true, op: 'env', env: { GITHUB_TOKEN: 'ghp_1' } });
    expect(asked).toHaveLength(1);
    expect(asked[0].secrets).toEqual([{ env: 'GITHUB_TOKEN', itemId: 'i1', itemTitle: 'GitHub', field: 'token' }]);
    expect(reveals).toEqual([{ itemId: 'i1', field: 'token', actor: 'Claude Code in /work/app' }]);
  });

  it('releases nothing when declined', async () => {
    const { broker, reveals } = setup('deny');
    expect(await broker.handle(request([{ env: 'T', item: 'GitHub' }]))).toMatchObject({ ok: false, code: 'denied' });
    expect(reveals).toEqual([]);
  });

  it('treats a failed or crashed prompt as a denial', async () => {
    const { broker, reveals } = setup(() => Promise.reject(new Error('window gone')));
    expect(await broker.handle(request([{ env: 'T', item: 'GitHub' }]))).toMatchObject({ ok: false, code: 'denied' });
    expect(reveals).toEqual([]);
  });

  it('does not reveal whether an unshared item exists', async () => {
    const { broker, asked } = setup('once');
    const unshared = await broker.handle(request([{ env: 'P', item: 'Bank' }]));
    const missing = await broker.handle(request([{ env: 'P', item: 'Nothing' }]));
    expect(unshared).toMatchObject({ ok: false, code: 'not_found' });
    expect((unshared as { message: string }).message).toBe(
      (missing as { message: string }).message.replace('Nothing', 'Bank')
    );
    expect(asked).toEqual([]);
  });

  it('refuses to guess between several secret fields', async () => {
    const { broker, asked } = setup('once');
    expect(await broker.handle(request([{ env: 'P', item: 'Database' }]))).toMatchObject({
      ok: false,
      code: 'ambiguous',
    });
    expect(asked).toEqual([]);
    expect(await broker.handle(request([{ env: 'P', item: 'Database', field: 'password' }]))).toMatchObject({
      ok: true,
      env: { P: 'pw' },
    });
  });

  it('remembers a grant for the same caller, folder, item and field only, until it expires', async () => {
    const { broker, asked, advance } = setup('grant');
    await broker.handle(request([{ env: 'T', item: 'GitHub' }]));
    await broker.handle(request([{ env: 'OTHER_NAME', item: 'GitHub' }]));
    expect(asked).toHaveLength(1);

    await broker.handle(request([{ env: 'T', item: 'GitHub' }], '/elsewhere'));
    expect(asked).toHaveLength(2);

    advance(60 * 60 * 1000 + 1);
    await broker.handle(request([{ env: 'T', item: 'GitHub' }]));
    expect(asked).toHaveLength(3);
  });

  it('asks again when any one requested secret is not covered by a grant', async () => {
    const { broker, asked } = setup('grant');
    await broker.handle(request([{ env: 'T', item: 'GitHub' }]));
    await broker.handle(request([{ env: 'T', item: 'GitHub' }, { env: 'P', item: 'Database', field: 'password' }]));
    expect(asked).toHaveLength(2);
  });

  it('refuses when locked, including a lock that lands while the prompt is open', async () => {
    let fake: ReturnType<typeof makeVault>;
    const { broker, reveals, lock } = (() => {
      const s = setup(async () => {
        fake.lock();
        return 'once';
      });
      fake = s;
      return s;
    })();
    expect(await broker.handle(request([{ env: 'T', item: 'GitHub' }]))).toMatchObject({ ok: false, code: 'locked' });
    expect(reveals).toEqual([]);
    lock();
    expect(await broker.handle(request([{ env: 'T', item: 'GitHub' }]))).toMatchObject({ ok: false, code: 'locked' });
  });

  it('shows one prompt at a time and refuses a flood', async () => {
    const pending: ((d: Decision) => void)[] = [];
    let open = 0;
    let maxOpen = 0;
    const { broker } = setup(
      () =>
        new Promise<Decision>((resolve) => {
          open++;
          maxOpen = Math.max(maxOpen, open);
          pending.push((d) => {
            open--;
            resolve(d);
          });
        })
    );
    const results = Array.from({ length: 6 }, () => broker.handle(request([{ env: 'T', item: 'GitHub' }])));
    const busy = await Promise.race([results[4], results[5]]);
    expect(busy).toMatchObject({ ok: false, code: 'busy' });
    for (let i = 0; i < 4; i++) {
      await new Promise((r) => setImmediate(r));
      pending.shift()!('once');
    }
    const settled = await Promise.all(results);
    expect(settled.filter((r) => r.ok)).toHaveLength(4);
    expect(maxOpen).toBe(1);
  });
});

describe('AgentBroker, when things change under an open prompt', () => {
  it('releases nothing and leaves no grant when the vault locked and reopened before the answer', async () => {
    const prompt = heldPrompt();
    const { broker, reveals, lock, unlock, asked } = setup(prompt.decide);
    const pending = broker.handle(request([{ env: 'T', item: 'GitHub' }]));
    await prompt.shown();

    // what the host does on a lock; the person then unlocks again with the prompt still up
    lock();
    broker.invalidate();
    unlock();
    expect(prompt.open[0].context.signal.aborted).toBe(true);
    prompt.open[0].answer('grant');

    expect(await pending).toMatchObject({ ok: false, code: 'locked' });
    expect(reveals).toEqual([]);
    expect(broker.grants.list()).toEqual([]);

    // and the next request asks afresh instead of riding on that answer
    prompt.open.length = 0;
    const next = broker.handle(request([{ env: 'T', item: 'GitHub' }]));
    await prompt.shown();
    prompt.open[0].answer('once');
    expect(await next).toMatchObject({ ok: true });
    expect(asked).toHaveLength(2);
  });

  it('leaves no grant when the vault is still locked as the answer arrives', async () => {
    const prompt = heldPrompt();
    const { broker, lock, unlock } = setup(prompt.decide);
    const pending = broker.handle(request([{ env: 'T', item: 'GitHub' }]));
    await prompt.shown();
    lock();
    prompt.open[0].answer('grant');
    expect(await pending).toMatchObject({ ok: false, code: 'locked' });
    unlock();
    expect(broker.grants.list()).toEqual([]);
  });

  it('never shows a request that was still waiting its turn when the session ended', async () => {
    const prompt = heldPrompt();
    const { broker, asked, reveals } = setup(prompt.decide);
    const first = broker.handle(request([{ env: 'T', item: 'GitHub' }]));
    const second = broker.handle(request([{ env: 'P', item: 'Database', field: 'password' }]));
    await prompt.shown();

    broker.invalidate();
    prompt.open[0].answer('once');

    expect(await first).toMatchObject({ ok: false, code: 'locked' });
    expect(await second).toMatchObject({ ok: false, code: 'locked' });
    expect(asked).toHaveLength(1);
    expect(reveals).toEqual([]);
  });

  it('tells the prompt when the caller hangs up, and then releases nothing', async () => {
    const prompt = heldPrompt();
    const { broker, reveals } = setup(prompt.decide);
    const caller = new AbortController();
    const pending = broker.handle(request([{ env: 'T', item: 'GitHub' }]), { signal: caller.signal });
    await prompt.shown();

    caller.abort();
    expect(prompt.open[0].context.signal.aborted).toBe(true);
    // even an approval that slips in after the caller left counts for nothing
    prompt.open[0].answer('grant');

    expect(await pending).toMatchObject({ ok: false, code: 'denied' });
    expect(reveals).toEqual([]);
    expect(broker.grants.list()).toEqual([]);
  });

  it('never shows a request whose caller left while it waited its turn', async () => {
    const prompt = heldPrompt();
    const { broker, asked } = setup(prompt.decide);
    const caller = new AbortController();
    const first = broker.handle(request([{ env: 'T', item: 'GitHub' }]));
    const second = broker.handle(request([{ env: 'P', item: 'Database', field: 'password' }]), {
      signal: caller.signal,
    });
    await prompt.shown();
    caller.abort();
    prompt.open[0].answer('once');
    expect(await first).toMatchObject({ ok: true });
    expect(await second).toMatchObject({ ok: false, code: 'denied' });
    expect(asked).toHaveLength(1);
  });

  it('stops part-way when the vault locks between two secrets, and hands back neither', async () => {
    const { broker, vault, lock } = setup('once');
    const reveal = vault.reveal;
    vault.reveal = async (itemId, field, actor, approved) => {
      const value = await reveal(itemId, field, actor, approved);
      lock();
      return value;
    };
    const response = await broker.handle(
      request([{ env: 'T', item: 'GitHub' }, { env: 'P', item: 'Database', field: 'password' }])
    );
    expect(response).toMatchObject({ ok: false, code: 'locked' });
    expect(response).not.toHaveProperty('env');
  });
});

describe('AgentBroker, when a level is lowered during a request', () => {
  it('does not release an item lowered to "ask" on the strength of the old "allow"', async () => {
    const { broker, vault, reveals, asked, setLevel } = setup('once');
    const listFields = vault.listFields;
    vault.listFields = async (itemId) => {
      const fields = await listFields(itemId);
      setLevel('i4', 'ask');
      return fields;
    };
    expect(await broker.handle(request([{ env: 'CI', item: 'CI token' }]))).toMatchObject({ ok: false });
    expect(reveals).toEqual([]);
    expect(asked).toEqual([]);
  });

  it('hands over nothing when that happens under an open prompt for another item', async () => {
    const prompt = heldPrompt();
    const { broker, setLevel } = setup(prompt.decide);
    const pending = broker.handle(request([{ env: 'CI', item: 'CI token' }, { env: 'T', item: 'GitHub' }]));
    await prompt.shown();
    setLevel('i4', 'ask');
    prompt.open[0].answer('once');
    const response = await pending;
    expect(response).toMatchObject({ ok: false });
    expect(response).not.toHaveProperty('env');
  });
});

describe('AgentBroker, what a prompt can show', () => {
  const long = ['node', '-e', 'x'.repeat(MAX_PROMPT_COMMAND)];

  it('refuses a command too long to show in full, without asking', async () => {
    const { broker, asked, reveals } = setup('once');
    const response = await broker.handle({ ...request([{ env: 'T', item: 'GitHub' }]), command: long } as AgentRequest);
    expect(response).toMatchObject({ ok: false, code: 'bad_request' });
    expect((response as { message: string }).message).toContain('too long to show in full');
    expect(asked).toEqual([]);
    expect(reveals).toEqual([]);
  });

  it('measures the command as it would be drawn, escapes included', async () => {
    const { broker, asked } = setup('once');
    // short as typed, long once every line break is written out
    const command = ['sh', '-c', '\n'.repeat(MAX_PROMPT_COMMAND / 2 + 1)];
    expect(
      await broker.handle({ ...request([{ env: 'T', item: 'GitHub' }]), command } as AgentRequest)
    ).toMatchObject({ ok: false, code: 'bad_request' });
    expect(asked).toEqual([]);
  });

  it('runs a long command under a live grant, where nothing has to be shown', async () => {
    const { broker, asked } = setup('grant');
    await broker.handle(request([{ env: 'T', item: 'GitHub' }]));
    const response = await broker.handle({ ...request([{ env: 'T', item: 'GitHub' }]), command: long } as AgentRequest);
    expect(response).toMatchObject({ ok: true });
    expect(asked).toHaveLength(1);
  });

  it('refuses more secrets than one prompt can list', async () => {
    const { broker, asked } = setup('once');
    const many = Array.from({ length: MAX_PROMPT_SECRETS + 1 }, (_, i) => ({ env: `T${i}`, item: 'GitHub' }));
    expect(await broker.handle(request(many))).toMatchObject({ ok: false, code: 'bad_request' });
    expect(asked).toEqual([]);
  });
});

describe('AgentBroker, items released without asking', () => {
  it('hands over an "allow" item with no prompt, and still records who took it', async () => {
    const { broker, asked, reveals } = setup('deny');
    const response = await broker.handle(request([{ env: 'CI', item: 'CI token' }]));
    expect(response).toEqual({ ok: true, op: 'env', env: { CI: 'ci_1' } });
    expect(asked).toEqual([]);
    expect(reveals).toEqual([{ itemId: 'i4', field: 'token', actor: 'Claude Code in /work/app' }]);
    expect(broker.grants.list()).toEqual([]);
  });

  it('asks once for a mixed request, showing all of it, and remembers only what needed asking', async () => {
    const { broker, asked } = setup('grant');
    const response = await broker.handle(request([{ env: 'CI', item: 'CI token' }, { env: 'T', item: 'GitHub' }]));
    expect(response).toMatchObject({ ok: true, env: { CI: 'ci_1', T: 'ghp_1' } });
    expect(asked).toHaveLength(1);
    expect(asked[0].secrets).toEqual([
      { env: 'CI', itemId: 'i4', itemTitle: 'CI token', field: 'token', allowed: true },
      { env: 'T', itemId: 'i1', itemTitle: 'GitHub', field: 'token' },
    ]);
    expect(broker.grants.list().map((grant) => grant.itemId)).toEqual(['i1']);
  });

  it('hands over nothing, the "allow" item included, when a mixed request is declined', async () => {
    const { broker, reveals } = setup('deny');
    const response = await broker.handle(request([{ env: 'CI', item: 'CI token' }, { env: 'T', item: 'GitHub' }]));
    expect(response).toMatchObject({ ok: false, code: 'denied' });
    expect(reveals).toEqual([]);
  });

  it('still refuses an "allow" item while the vault is locked', async () => {
    const { broker, lock, reveals } = setup('once');
    lock();
    expect(await broker.handle(request([{ env: 'CI', item: 'CI token' }]))).toMatchObject({
      ok: false,
      code: 'locked',
    });
    expect(reveals).toEqual([]);
  });

  it('puts no limit of the prompt on a request that needs no prompt', async () => {
    const { broker, asked } = setup('deny');
    const command = ['node', '-e', 'x'.repeat(MAX_PROMPT_COMMAND * 2)];
    const response = await broker.handle({ ...request([{ env: 'CI', item: 'CI token' }]), command } as AgentRequest);
    expect(response).toMatchObject({ ok: true });
    expect(asked).toEqual([]);
  });
});

describe('AgentBroker, saying what may be asked for', () => {
  it('lists the opted-in items with their field names and levels, and nothing else', async () => {
    const { broker, asked, reveals } = setup('deny');
    const response = await broker.handle({ v: 1, op: 'list' });
    expect(response).toEqual({
      ok: true,
      op: 'list',
      items: [
        { id: 'i1', title: 'GitHub', kind: 'api_key', level: 'ask', fields: [{ name: 'token', concealed: true }] },
        {
          id: 'i2',
          title: 'Database',
          kind: 'login',
          level: 'ask',
          fields: [
            { name: 'username', concealed: false },
            { name: 'password', concealed: true },
            { name: 'host', concealed: true },
          ],
        },
        { id: 'i4', title: 'CI token', kind: 'api_key', level: 'allow', fields: [{ name: 'token', concealed: true }] },
      ],
    });
    // no prompt, no value read, and the item that was never opted in is not there
    expect(asked).toEqual([]);
    expect(reveals).toEqual([]);
    expect(JSON.stringify(response)).not.toContain('Bank');
    expect(JSON.stringify(response)).not.toMatch(/ghp_1|ci_1|"pw"|secret-host/);
  });

  it('lists nothing while the vault is locked', async () => {
    const { broker, lock } = setup('once');
    lock();
    expect(await broker.handle({ v: 1, op: 'list' })).toMatchObject({ ok: false, code: 'locked' });
  });
});
