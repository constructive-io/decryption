import { AgentBroker, AgentServer, brokerVault, Decision, defaultSocketPath, serveAgent } from '@decryption/agent';
import { defaultModulePath, Vault } from '@decryption/vault';
import { spawn } from 'child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { Inquirerer, parseArgv } from 'inquirerer';
import { tmpdir } from 'os';
import { join } from 'path';
import { PassThrough, Writable } from 'stream';

import { dispatch, EXIT } from '../src';
import { clientName, masked } from '../src/commands/agent';

jest.setTimeout(300000);

let home: string;
let work: string;
let out: string[];
let errors: string[];
let vault: Vault | null;
let server: AgentServer | null;
let decisions: Decision[];
let asked: number;

const run = async (args: string[]): Promise<number> => {
  const argv = parseArgv(['node', 'dcrypt', ...args], { '--': true, string: ['secret', 'as'], boolean: ['json', 'mask'] });
  const prompter = new Inquirerer({ noTty: true, useDefaults: true });
  try {
    return await dispatch(argv, prompter);
  } finally {
    prompter.close();
  }
};

const stdout = (): string => out.join('').trim();
const stderr = (): string => errors.join('').trim();

/** A child that records the variable it was given, so the test sees what the command saw. */
const recorder = (name: string): { args: string[]; read(): string } => {
  const script = join(work, 'record.js');
  const target = join(work, `${name}.out`);
  writeFileSync(script, `require('fs').writeFileSync(process.argv[2], process.env[process.argv[3]] ?? '<unset>')`);
  return { args: [process.execPath, script, target, name], read: () => readFileSync(target, 'utf8') };
};

const serve = async (): Promise<void> => {
  const broker = new AgentBroker({
    vault: brokerVault(() => vault),
    approve: async () => {
      asked++;
      return decisions.shift() ?? 'deny';
    },
  });
  server = await serveAgent({ socketPath: defaultSocketPath(), handle: (request) => broker.handle(request) });
};

beforeEach(async () => {
  home = mkdtempSync(join(tmpdir(), 'dca-home-'));
  work = mkdtempSync(join(tmpdir(), 'dca-work-'));
  process.env.APPSTASH_BASE_DIR = home;
  out = [];
  errors = [];
  decisions = [];
  asked = 0;
  server = null;
  vault = await Vault.open({
    file: join(home, 'vault.dcrypt'),
    passphrase: 'a strong master password',
    modulePath: defaultModulePath(),
    kdf: { t: 1, m: 8192, p: 1 },
  });
  jest.spyOn(process.stdout, 'write').mockImplementation((chunk: unknown, ...rest: unknown[]) => {
    out.push(String(chunk));
    const done = rest.find((arg) => typeof arg === 'function') as (() => void) | undefined;
    done?.();
    return true;
  });
  jest.spyOn(process.stderr, 'write').mockImplementation((chunk: unknown, ...rest: unknown[]) => {
    errors.push(String(chunk));
    const done = rest.find((arg) => typeof arg === 'function') as (() => void) | undefined;
    done?.();
    return true;
  });
});

afterEach(async () => {
  jest.restoreAllMocks();
  await server?.close();
  await vault?.discard();
  delete process.env.APPSTASH_BASE_DIR;
});

const sharedToken = async (
  title = 'GitHub',
  value = 'ghp_from_vault',
  access: 'ask' | 'allow' = 'ask'
): Promise<string> => {
  const item = await vault!.createItem('api_key', title);
  await vault!.setField(item.id, 'token', 'token', value);
  await vault!.setAgentAccess(item.id, access);
  return item.id;
};

/** A child that prints the variable it was given: what a careless command does. */
const printer = (script: string): string[] => [process.execPath, '-e', script];

describe('dcrypt agent', () => {
  it('says when nothing is serving', async () => {
    expect(await run(['agent', 'status'])).toBe(0);
    expect(stdout()).toContain('not serving');
    expect(await run(['agent', 'run', '--secret', 'T=GitHub', '--', 'true'])).toBe(EXIT.notFound);
    expect(stderr()).toContain('not serving agents');
  });

  it('runs a command with an approved secret in its environment, and prints no value', async () => {
    await sharedToken();
    await serve();
    decisions = ['once'];
    const child = recorder('GITHUB_TOKEN');
    expect(await run(['agent', 'run', '--secret', 'GITHUB_TOKEN=GitHub', '--', ...child.args])).toBe(0);
    expect(child.read()).toBe('ghp_from_vault');
    expect(stdout() + stderr()).not.toContain('ghp_from_vault');
    const log = await vault!.auditLog();
    expect(log[0]).toMatchObject({ action: 'agent_reveal', actor: expect.stringContaining(process.cwd()) });
  });

  it('runs nothing when the request is declined', async () => {
    await sharedToken();
    await serve();
    decisions = ['deny'];
    const child = recorder('GITHUB_TOKEN');
    expect(await run(['agent', 'run', '--secret', 'GITHUB_TOKEN=GitHub', '--', ...child.args])).toBe(EXIT.permission);
    expect(() => child.read()).toThrow();
  });

  it('cannot reach an item that is not shared, and never asks about it', async () => {
    const item = await vault!.createItem('login', 'Bank');
    await vault!.setField(item.id, 'password', 'password', 'hunter2');
    await serve();
    decisions = ['once'];
    expect(await run(['agent', 'run', '--secret', 'P=Bank', '--', 'true'])).toBe(EXIT.notFound);
    expect(asked).toBe(0);
  });

  it('stops serving secrets the moment the vault locks', async () => {
    await sharedToken();
    await serve();
    expect(await run(['agent', 'status'])).toBe(0);
    expect(stdout()).toContain('serving, unlocked');
    await vault!.lock();
    out = [];
    expect(await run(['agent', 'status'])).toBe(0);
    expect(stdout()).toContain('vault is locked');
    expect(await run(['agent', 'run', '--secret', 'T=GitHub', '--', 'true'])).toBe(EXIT.auth);
    expect(asked).toBe(0);
  });

  it('passes the command exit code through', async () => {
    await sharedToken();
    await serve();
    decisions = ['once'];
    expect(await run(['agent', 'run', '--secret', 'T=GitHub', '--', process.execPath, '-e', 'process.exit(7)'])).toBe(7);
  });

  it('hands over an item set to "allow" without asking, and records that nobody was asked', async () => {
    await sharedToken('CI token', 'ci_from_vault', 'allow');
    await serve();
    const child = recorder('CI_TOKEN');
    expect(await run(['agent', 'run', '--secret', 'CI_TOKEN=CI token', '--', ...child.args])).toBe(0);
    expect(child.read()).toBe('ci_from_vault');
    expect(asked).toBe(0);
    expect((await vault!.auditLog())[0]).toMatchObject({ action: 'agent_reveal_allowed' });
  });

  it('lists what can be asked for, with levels and field names and never a value', async () => {
    await serve();
    expect(await run(['agent', 'list'])).toBe(0);
    expect(stdout()).toContain('nothing can be asked for');

    await sharedToken();
    await sharedToken('CI token', 'ci_from_vault', 'allow');
    const bank = await vault!.createItem('login', 'Bank');
    await vault!.setField(bank.id, 'password', 'password', 'hunter2');
    out = [];
    expect(await run(['agent', 'list'])).toBe(0);
    // in the order the vault lists its items
    expect(stdout().split('\n')).toEqual(['CI token  allow  token', 'GitHub    ask    token']);

    out = [];
    expect(await run(['agent', 'list', '--json'])).toBe(0);
    const listed = JSON.parse(stdout()) as { items: { title: string; level: string; fields: unknown[] }[] };
    expect(listed.items.map((item) => [item.title, item.level])).toEqual([
      ['CI token', 'allow'],
      ['GitHub', 'ask'],
    ]);
    expect(listed.items[0].fields).toEqual([{ name: 'token', concealed: true }]);
    expect(stdout()).not.toMatch(/ghp_from_vault|ci_from_vault|Bank|hunter2/);
    expect(asked).toBe(0);
  });

  it('lists an item on one line whatever its title holds', async () => {
    await serve();
    await sharedToken('Two\nlines\u202e');
    expect(await run(['agent', 'list'])).toBe(0);
    expect(stdout()).toBe('Two\\nlines\\u202e  ask    token');
  });

  it('says so when the list is asked for and nothing is serving', async () => {
    expect(await run(['agent', 'list'])).toBe(EXIT.notFound);
    expect(stderr()).toContain('not serving agents');
  });

  it('hides a value the command prints, on both of its outputs', async () => {
    await sharedToken();
    await serve();
    decisions = ['once'];
    const script =
      "console.log('token is ' + process.env.GITHUB_TOKEN); console.error('curl -H \"Authorization: Bearer ' + process.env.GITHUB_TOKEN + '\"')";
    expect(await run(['agent', 'run', '--secret', 'GITHUB_TOKEN=GitHub', '--', ...printer(script)])).toBe(0);
    expect(stdout()).toBe('token is [hidden:GITHUB_TOKEN]');
    expect(stderr()).toBe('curl -H "Authorization: Bearer [hidden:GITHUB_TOKEN]"');
    expect(stdout() + stderr()).not.toContain('ghp_from_vault');
  });

  it('hides a value the command prints in pieces', async () => {
    await sharedToken();
    await serve();
    decisions = ['once'];
    const script = [
      'const v = process.env.GITHUB_TOKEN;',
      "process.stdout.write('a=' + v.slice(0, 5));",
      "setTimeout(() => process.stdout.write(v.slice(5) + ' done'), 60);",
    ].join(' ');
    expect(await run(['agent', 'run', '--secret', 'GITHUB_TOKEN=GitHub', '--', ...printer(script)])).toBe(0);
    expect(stdout()).toBe('a=[hidden:GITHUB_TOKEN] done');
  });

  it('leaves the rest of the output as it was, and keeps the exit code of a command that printed', async () => {
    await sharedToken();
    await serve();
    decisions = ['once'];
    const script = "console.log('one\\ntwo'); console.error('warning: three'); process.exit(3)";
    expect(await run(['agent', 'run', '--secret', 'GITHUB_TOKEN=GitHub', '--', ...printer(script)])).toBe(3);
    expect(stdout()).toBe('one\ntwo');
    expect(stderr()).toContain('warning: three');
  });

  it('warns that a very short value cannot be hidden', async () => {
    await sharedToken('PIN', '4821');
    await serve();
    decisions = ['once'];
    expect(await run(['agent', 'run', '--secret', 'PIN=PIN', '--', ...printer("console.log('ok')")])).toBe(0);
    expect(stderr()).toContain('too short to hide if this command prints it: PIN');
    expect(stdout()).toBe('ok');
  });

  it('says so when the command cannot be started', async () => {
    await sharedToken();
    await serve();
    decisions = ['once'];
    expect(await run(['agent', 'run', '--secret', 'T=GitHub', '--', 'no-such-command-dcrypt-test'])).toBe(EXIT.usage);
    expect(stderr()).toContain('failed to run no-such-command-dcrypt-test');
  });

  it('reports a command ended by a signal as a shell does', async () => {
    await sharedToken('CI token', 'ci_from_vault', 'allow');
    await serve();
    for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]] as const) {
      const child = printer(`process.kill(process.pid, '${signal}'); setTimeout(() => {}, 10000)`);
      expect(await run(['agent', 'run', '--secret', 'T=CI token', '--', ...child])).toBe(code);
    }
  });

  it('delivers all of the output of a failing command to a slow reader before it exits', async () => {
    await sharedToken('CI token', 'ci_from_vault', 'allow');
    await serve();
    const size = 1024 * 1024;
    const script = `process.stdout.write('x'.repeat(${size}), () => process.exit(7))`;
    const cli = spawn(
      process.execPath,
      ['-r', 'ts-node/register/transpile-only', join(__dirname, '..', 'src', 'index.ts'),
        'agent', 'run', '--secret', 'T=CI token', '--', ...printer(script)],
      { cwd: join(__dirname, '..'), env: { ...process.env, NODE_OPTIONS: '' }, stdio: ['ignore', 'pipe', 'ignore'] }
    );
    const exited = new Promise<number | null>((resolve) => cli.once('close', resolve));
    let received = 0;
    for await (const chunk of cli.stdout) {
      received += (chunk as Buffer).length;
      await new Promise((r) => setTimeout(r, 20));
    }
    expect(received).toBe(size);
    expect(await exited).toBe(7);
  });

  it('reads no faster than its own reader, and stops when that reader goes', async () => {
    const from = new PassThrough();
    const waiting: (() => void)[] = [];
    const to = new Writable({ highWaterMark: 1, write: (_chunk, _encoding, done) => void waiting.push(done) });
    const written = masked(from, to, { T: 'a-secret-value' });
    from.write('first output, longer than any secret');
    await new Promise((r) => setImmediate(r));
    expect(from.isPaused()).toBe(true);
    waiting.shift()!();
    await new Promise((r) => setImmediate(r));
    expect(from.isPaused()).toBe(false);

    to.destroy(new Error('EPIPE'));
    await written;
    expect(from.destroyed).toBe(true);
  });

  it('labels the caller from --as, or from a known agent environment', () => {
    expect(clientName({ _: [], as: 'deploy bot' })).toBe('deploy bot');
    expect(clientName({ _: [] }, { CLAUDECODE: '1' })).toBe('Claude Code');
    expect(clientName({ _: [] }, {})).toBe('dcrypt agent');
  });
});
