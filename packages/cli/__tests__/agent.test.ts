import { AgentBroker, AgentServer, brokerVault, Decision, defaultSocketPath, serveAgent } from '@decryption/agent';
import { defaultModulePath, Vault } from '@decryption/vault';
import { mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { Inquirerer, parseArgv } from 'inquirerer';
import { tmpdir } from 'os';
import { join } from 'path';

import { dispatch, EXIT } from '../src';
import { clientName } from '../src/commands/agent';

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
  const argv = parseArgv(['node', 'dcrypt', ...args], { '--': true, string: ['secret', 'as'] });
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
  jest.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
    out.push(String(chunk));
    return true;
  });
  jest.spyOn(process.stderr, 'write').mockImplementation((chunk) => {
    errors.push(String(chunk));
    return true;
  });
});

afterEach(async () => {
  jest.restoreAllMocks();
  await server?.close();
  await vault?.discard();
  delete process.env.APPSTASH_BASE_DIR;
});

const sharedToken = async (title = 'GitHub', value = 'ghp_from_vault'): Promise<string> => {
  const item = await vault!.createItem('api_key', title);
  await vault!.setField(item.id, 'token', 'token', value);
  await vault!.setAgentAccess(item.id, 'ask');
  return item.id;
};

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

  it('labels the caller from --as, or from a known agent environment', () => {
    expect(clientName({ _: [], as: 'deploy bot' })).toBe('deploy bot');
    expect(clientName({ _: [] }, { CLAUDECODE: '1' })).toBe('Claude Code');
    expect(clientName({ _: [] }, {})).toBe('dcrypt agent');
  });
});
