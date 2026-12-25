import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { Inquirerer, parseArgv } from 'inquirerer';
import { tmpdir } from 'os';
import { join } from 'path';

import { dispatch } from '../src';

const FAST_KDF = 't=1,m=8192,p=1';

jest.setTimeout(300000);

let home: string;
let work: string;
let out: string[];

const run = async (args: string[]): Promise<number> => {
  const argv = parseArgv(['node', 'dcrypt', ...args], {
    '--': true,
    string: [
      'in',
      'out',
      'passphrase-file',
      'kind',
      'field',
      'format',
      'from',
      'from-file',
      'kdf',
      'to',
      'vault',
      'writer-key',
      'label',
      'tag',
      'url',
      'title',
      'value',
      'value-file',
    ],
  });
  const prompter = new Inquirerer({ noTty: true, useDefaults: true });
  try {
    return await dispatch(argv, prompter);
  } finally {
    prompter.close();
  }
};

const stdout = (): string => out.join('').trim();

const file = (name: string, contents = ''): string => {
  const p = join(work, name);
  if (contents) writeFileSync(p, contents);
  return p;
};

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'dcrypt-seal-home-'));
  work = mkdtempSync(join(tmpdir(), 'dcrypt-seal-work-'));
  process.env.APPSTASH_BASE_DIR = home;
  out = [];
  jest.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
    out.push(String(chunk));
    return true;
  });
  jest.spyOn(process.stderr, 'write').mockImplementation(() => true);
});

afterEach(() => {
  jest.restoreAllMocks();
  rmSync(home, { recursive: true, force: true });
  rmSync(work, { recursive: true, force: true });
});

describe('dcrypt sealed drop-in CLI workflows', () => {
  it('supports pubkey export, passwordless local drop, cross-machine seal + ingest, trusted writers, and pending approval', async () => {
    const pass = file('pass.txt', 'a strong master password');
    const authFlags = ['--passphrase-file', pass, '--kdf', FAST_KDF];

    // 0. Initialize the vault first
    const initSecret = file('init-secret.txt', 'initial-item-value');
    expect(
      await run(['vault', 'item', 'add', 'Initial', '--kind', 'note', '--in', initSecret, ...authFlags])
    ).toBe(0);
    out = [];

    // 1. Export write-only public key target
    const pubFile = join(work, 'vault.pub.json');
    expect(await run(['vault', 'pubkey', '--out', pubFile, ...authFlags])).toBe(0);
    const pubTarget = JSON.parse(readFileSync(pubFile, 'utf8'));
    expect(pubTarget.version).toBe(1);
    expect(pubTarget.vault_id).toHaveLength(32);
    expect(pubTarget.vault_pub).toMatch(/^dcrypt1/);
    out = [];

    // This vault chooses to take unsigned drops straight in. A vault that never chose holds
    // them for approval, which the last steps of this test cover.
    expect(await run(['vault', 'seal-policy', ...authFlags])).toBe(0);
    expect(stdout()).toBe('approve');
    out = [];
    expect(await run(['vault', 'seal-policy', 'inbox', ...authFlags])).toBe(0);
    out = [];

    // 2. Passwordless local drop (no --passphrase-file!)
    const secretFile = file('drop-secret.txt', 'ssh-prod-p@ss!');
    expect(
      await run([
        'vault',
        'drop',
        'SSH Prod',
        '--kind',
        'login',
        '--field',
        'password',
        '--in',
        secretFile,
      ])
    ).toBe(0);
    expect(stdout()).toContain('dropped 1 sealed item');
    expect(stdout()).not.toContain('ssh-prod-p@ss!');
    out = [];

    // 3. Cross-machine portable seal (using only vault.pub.json, no vault access) + passwordless ingest
    const batchJson = file(
      'agent-secrets.json',
      JSON.stringify({
        title: 'Stripe Live',
        kind: 'api_key',
        fields: [{ name: 'api_key', purpose: 'api_key', value: 'sk_live_portable_999' }],
        tags: ['stripe'],
      })
    );
    const packetFile = join(work, 'packet.sealed.json');
    expect(
      await run(['seal', '--to', pubFile, '--from-file', batchJson, '--out', packetFile])
    ).toBe(0);
    const packetRaw = readFileSync(packetFile, 'utf8');
    expect(packetRaw).not.toContain('sk_live_portable_999');
    out = [];

    // Ingest into dropbox without master password
    expect(await run(['vault', 'ingest', packetFile])).toBe(0);
    expect(stdout()).toContain('ingested 1 sealed item');
    out = [];

    // 4. Opening the vault automatically absorbs both dropped items
    expect(await run(['vault', 'item', 'get', 'SSH Prod', '--reveal', ...authFlags])).toBe(0);
    expect(stdout()).toContain('ssh-prod-p@ss!');
    out = [];

    expect(await run(['vault', 'item', 'get', 'Stripe Live', '--reveal', ...authFlags])).toBe(0);
    expect(stdout()).toContain('sk_live_portable_999');
    out = [];

    // 5. Trusted writer workflow: keygen -> add -> signed drop
    const writerFile = join(work, 'writer.json');
    expect(await run(['vault', 'writers', 'keygen', '--label', 'agent-1', '--out', writerFile])).toBe(
      0
    );
    const writerKey = JSON.parse(readFileSync(writerFile, 'utf8'));
    expect(writerKey.public_key).toMatch(/^ed25519:/);
    out = [];

    expect(
      await run(['vault', 'writers', 'add', writerKey.public_key, '--label', 'agent-1', ...authFlags])
    ).toBe(0);
    out = [];

    // Set unsigned policy to approve so unsigned drops wait while trusted writer auto-absorbs
    expect(await run(['vault', 'seal-policy', 'approve', ...authFlags])).toBe(0);
    out = [];

    // Signed drop from trusted writer auto-absorbs
    const signedSecret = file('signed.txt', 'trusted-agent-secret');
    expect(
      await run([
        'vault',
        'drop',
        'Agent Cred',
        '--kind',
        'api_key',
        '--field',
        'token',
        '--in',
        signedSecret,
        '--writer-key',
        writerFile,
      ])
    ).toBe(0);
    out = [];

    // Unsigned drop queues in pending under `approve` policy
    const unsignedSecret = file('unsigned.txt', 'pending-approval-secret');
    expect(
      await run([
        'vault',
        'drop',
        'Pending Cred',
        '--kind',
        'api_key',
        '--field',
        'token',
        '--in',
        unsignedSecret,
      ])
    ).toBe(0);
    out = [];

    // Trusted writer item absorbed automatically
    expect(await run(['vault', 'item', 'get', 'Agent Cred', '--reveal', ...authFlags])).toBe(0);
    expect(stdout()).toContain('trusted-agent-secret');
    out = [];

    // Pending list shows queued unsigned item WITHOUT leaking its secret value
    expect(await run(['vault', 'pending', 'list', '--json', ...authFlags])).toBe(0);
    const pendingJson = stdout();
    expect(pendingJson).not.toContain('pending-approval-secret');
    const pendingItems = JSON.parse(pendingJson);
    expect(pendingItems).toHaveLength(1);
    out = [];

    // Approve pending item
    expect(await run(['vault', 'pending', 'approve', pendingItems[0].id, ...authFlags])).toBe(0);
    out = [];

    expect(await run(['vault', 'item', 'get', 'Pending Cred', '--reveal', ...authFlags])).toBe(0);
    expect(stdout()).toContain('pending-approval-secret');
  });
});
