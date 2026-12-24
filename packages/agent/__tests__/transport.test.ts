import { spawn } from 'child_process';
import { promises as fs } from 'fs';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';

import {
  AgentAlreadyServingError,
  AgentResponse,
  AgentUnavailableError,
  AgentUnsupportedError,
  APPROVAL_TIMEOUT_MS,
  ASK_TIMEOUT_MS,
  askAgent,
  MAX_WAITING_REQUESTS,
  serveAgent,
} from '../src';

let dir: string;
let socketPath: string;

beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'dca-'));
  socketPath = path.join(dir, 'run', 'agent.sock');
});

afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

// the endpoint is a Unix socket; Windows is refused outright (see the last test)
const unix = process.platform === 'win32' ? it.skip : it;
const onUnix = process.platform === 'win32' ? describe.skip : describe;

const never = (): Promise<AgentResponse> => new Promise(() => undefined);

onUnix('serveAgent / askAgent', () => {
  it('round-trips a request', async () => {
    const server = await serveAgent({
      socketPath,
      handle: async () => ({ ok: true, op: 'status', unlocked: true }),
    });
    try {
      expect(await askAgent({ v: 1, op: 'status' }, { socketPath })).toEqual({ ok: true, op: 'status', unlocked: true });
    } finally {
      await server.close();
    }
  });

  unix('keeps the socket private to this user', async () => {
    const server = await serveAgent({ socketPath, handle: async () => ({ ok: true, op: 'status', unlocked: false }) });
    try {
      expect((await fs.stat(path.dirname(socketPath))).mode & 0o777).toBe(0o700);
      expect((await fs.stat(socketPath)).mode & 0o777).toBe(0o600);
    } finally {
      await server.close();
    }
  });

  it('answers a malformed request with bad_request and never calls the handler', async () => {
    const handle = jest.fn();
    const server = await serveAgent({ socketPath, handle });
    try {
      const reply = await new Promise<string>((resolve) => {
        const socket = net.connect(socketPath, () => socket.write('{"v":1,"op":"dump"}\n'));
        let data = '';
        socket.on('data', (chunk) => (data += chunk));
        socket.on('end', () => resolve(data));
      });
      expect(JSON.parse(reply)).toMatchObject({ ok: false, code: 'bad_request' });
      expect(handle).not.toHaveBeenCalled();
    } finally {
      await server.close();
    }
  });

  it('says plainly when nothing is serving', async () => {
    await expect(askAgent({ v: 1, op: 'status' }, { socketPath })).rejects.toBeInstanceOf(AgentUnavailableError);
  });

  unix('replaces a stale socket but refuses to take over a live one', async () => {
    const first = await serveAgent({ socketPath, handle: async () => ({ ok: true, op: 'status', unlocked: true }) });
    await expect(
      serveAgent({ socketPath, handle: async () => ({ ok: true, op: 'status', unlocked: true }) })
    ).rejects.toBeInstanceOf(AgentAlreadyServingError);
    await first.close();

    // a crash leaves the file behind with nobody listening: kill a listener outright
    const child = spawn(process.execPath, [
      '-e',
      `require('net').createServer().listen(${JSON.stringify(socketPath)}, () => process.stdout.write('up'))`,
    ]);
    await new Promise<void>((resolve) => child.stdout.once('data', () => resolve()));
    child.kill('SIGKILL');
    await new Promise((resolve) => child.once('exit', resolve));
    expect((await fs.lstat(socketPath)).isSocket()).toBe(true);

    const second = await serveAgent({ socketPath, handle: async () => ({ ok: true, op: 'status', unlocked: false }) });
    expect(await askAgent({ v: 1, op: 'status' }, { socketPath })).toMatchObject({ unlocked: false });
    await second.close();
  });

  it('tells the handler when the caller hangs up before it was answered', async () => {
    let signal: AbortSignal | undefined;
    const server = await serveAgent({
      socketPath,
      handle: (_request, context) => {
        signal = context.signal;
        return never();
      },
    });
    try {
      const asking = askAgent({ v: 1, op: 'status' }, { socketPath, timeoutMs: 50 });
      await expect(asking).rejects.toThrow('timed out');
      while (!signal?.aborted) await new Promise((r) => setImmediate(r));
      expect(signal.aborted).toBe(true);
    } finally {
      await server.close();
    }
  });

  it('closes at once even while a caller is still waiting, and that caller is told', async () => {
    let signal: AbortSignal | undefined;
    let entered = (): void => undefined;
    const handling = new Promise<void>((resolve) => (entered = resolve));
    const server = await serveAgent({
      socketPath,
      handle: (_request, context) => {
        signal = context.signal;
        entered();
        return never();
      },
    });
    const asking = askAgent({ v: 1, op: 'status' }, { socketPath });
    asking.catch((): void => undefined);
    await handling;

    await server.close();

    await expect(asking).rejects.toThrow();
    expect(signal?.aborted).toBe(true);
    await expect(askAgent({ v: 1, op: 'status' }, { socketPath })).rejects.toBeInstanceOf(AgentUnavailableError);
  });

  it('gives a caller long enough to be last in a full line of prompts', () => {
    expect(ASK_TIMEOUT_MS).toBeGreaterThan(MAX_WAITING_REQUESTS * APPROVAL_TIMEOUT_MS);
  });
});

describe('on Windows', () => {
  const real = process.platform;
  beforeEach(() => Object.defineProperty(process, 'platform', { value: 'win32', configurable: true }));
  afterEach(() => Object.defineProperty(process, 'platform', { value: real, configurable: true }));

  it('refuses to serve or to ask, rather than use an endpoint it cannot keep private', async () => {
    await expect(
      serveAgent({ socketPath: 'unused', handle: async () => ({ ok: true, op: 'status', unlocked: true }) })
    ).rejects.toBeInstanceOf(AgentUnsupportedError);
    await expect(askAgent({ v: 1, op: 'status' }, { socketPath: 'unused' })).rejects.toBeInstanceOf(
      AgentUnsupportedError
    );
  });
});
