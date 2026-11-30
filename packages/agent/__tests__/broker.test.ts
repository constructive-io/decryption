import { AgentBroker, AgentRequest, ApprovalRequest, BrokerVault, Decision, GrantStore } from '../src';

interface FakeItem {
  id: string;
  title: string;
  kind: string;
  shared: boolean;
  fields: Record<string, { value: string; concealed: boolean }>;
}

const makeVault = (items: FakeItem[]) => {
  const reveals: { itemId: string; field: string; actor: string }[] = [];
  let unlocked = true;
  const vault: BrokerVault = {
    isUnlocked: () => unlocked,
    sharedItems: async () => items.filter((item) => item.shared),
    listFields: async (itemId) =>
      Object.entries(items.find((item) => item.id === itemId)!.fields).map(([name, f]) => ({
        name,
        concealed: f.concealed,
      })),
    reveal: async (itemId, field, actor) => {
      const item = items.find((candidate) => candidate.id === itemId)!;
      if (!item.shared) throw new Error('not shared with agents');
      reveals.push({ itemId, field, actor });
      return item.fields[field].value;
    },
  };
  return { vault, reveals, lock: () => (unlocked = false) };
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
];

const request = (secrets: { env: string; item: string; field?: string }[], cwd = '/work/app'): AgentRequest => ({
  v: 1,
  op: 'env',
  client: { name: 'Claude Code', cwd },
  command: ['gh', 'pr', 'list'],
  secrets,
});

const setup = (decision: Decision | (() => Promise<Decision>) = 'once') => {
  const fake = makeVault(items());
  let now = 1_000_000;
  const asked: ApprovalRequest[] = [];
  const broker = new AgentBroker({
    vault: fake.vault,
    grants: new GrantStore(() => now),
    approve: async (req) => {
      asked.push(req);
      return typeof decision === 'function' ? decision() : decision;
    },
  });
  return { ...fake, broker, asked, advance: (ms: number) => (now += ms) };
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
