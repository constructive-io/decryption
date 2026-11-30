import { promises as fs } from 'fs';
import * as net from 'net';
import * as path from 'path';

import {
  AgentProtocolError,
  AgentRequest,
  AgentResponse,
  MAX_REQUEST_BYTES,
  parseRequest,
} from './protocol';

/** Nothing is serving on the socket: the app is not running, or agent access is off. */
export class AgentUnavailableError extends Error {
  constructor(readonly socketPath: string) {
    super('the dcrypt app is not serving agents: open it and turn on agent access in its Agents screen');
    this.name = 'AgentUnavailableError';
  }
}

/** Another process is already serving on this socket. */
export class AgentAlreadyServingError extends Error {
  constructor(readonly socketPath: string) {
    super(`another dcrypt is already serving agents at ${socketPath}`);
    this.name = 'AgentAlreadyServingError';
  }
}

export interface AgentServer {
  readonly socketPath: string;
  close(): Promise<void>;
}

export interface ServeOptions {
  socketPath: string;
  handle(request: AgentRequest): Promise<AgentResponse>;
  /** How long a client may take to send its request. Default 10s. */
  requestTimeoutMs?: number;
}

const isWindowsPipe = (socketPath: string): boolean => socketPath.startsWith('\\\\.\\pipe\\');

const canConnect = (socketPath: string): Promise<boolean> =>
  new Promise((resolve) => {
    const probe = net.connect(socketPath);
    probe.once('connect', () => {
      probe.destroy();
      resolve(true);
    });
    probe.once('error', () => resolve(false));
  });

/**
 * Serve agent requests on a Unix socket (or Windows named pipe). The socket's
 * directory is created 0700 and the socket chmod 0600, so only this user's
 * processes can connect; a stale socket from a crashed app is replaced, a live
 * one is refused.
 */
export const serveAgent = async (options: ServeOptions): Promise<AgentServer> => {
  const { socketPath, handle, requestTimeoutMs = 10_000 } = options;

  if (!isWindowsPipe(socketPath)) {
    const dir = path.dirname(socketPath);
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    await fs.chmod(dir, 0o700);
    const existing = await fs.lstat(socketPath).catch((): null => null);
    if (existing) {
      if (!existing.isSocket()) throw new Error(`${socketPath} exists and is not a socket`);
      if (await canConnect(socketPath)) throw new AgentAlreadyServingError(socketPath);
      await fs.unlink(socketPath);
    }
  }

  const server = net.createServer((socket) => {
    let buffer = '';
    let done = false;
    socket.setEncoding('utf8');
    socket.setTimeout(requestTimeoutMs, () => socket.destroy());

    const reply = (response: AgentResponse): void => {
      if (!socket.destroyed) socket.end(`${JSON.stringify(response)}\n`);
    };

    socket.on('data', (chunk: string) => {
      if (done) return;
      buffer += chunk;
      if (buffer.length > MAX_REQUEST_BYTES) {
        done = true;
        reply({ ok: false, code: 'bad_request', message: 'request too large' });
        return;
      }
      const newline = buffer.indexOf('\n');
      if (newline === -1) return;
      done = true;
      // the request is in: waiting on a person to approve has no deadline here
      socket.setTimeout(0);
      let request: AgentRequest;
      try {
        request = parseRequest(buffer.slice(0, newline));
      } catch (error) {
        const message = error instanceof AgentProtocolError ? error.message : 'bad request';
        reply({ ok: false, code: 'bad_request', message });
        return;
      }
      handle(request).then(reply, (error: unknown) =>
        reply({ ok: false, code: 'internal', message: error instanceof Error ? error.message : String(error) })
      );
    });
    socket.on('error', () => socket.destroy());
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(socketPath, () => {
      server.off('error', reject);
      resolve();
    });
  });
  if (!isWindowsPipe(socketPath)) await fs.chmod(socketPath, 0o600);

  return {
    socketPath,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
      }),
  };
};

export interface AskOptions {
  socketPath: string;
  /** Overall deadline, approval included. Default 3 minutes. */
  timeoutMs?: number;
}

/** Send one request and wait for its response. */
export const askAgent = (request: AgentRequest, options: AskOptions): Promise<AgentResponse> => {
  const { socketPath, timeoutMs = 180_000 } = options;
  return new Promise((resolve, reject) => {
    const socket = net.connect(socketPath);
    let buffer = '';
    let settled = false;
    const finish = (fn: () => void): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      fn();
    };
    const timer = setTimeout(
      () => finish(() => reject(new Error('timed out waiting for the dcrypt app to answer'))),
      timeoutMs
    );
    socket.setEncoding('utf8');
    socket.once('connect', () => socket.write(`${JSON.stringify(request)}\n`));
    socket.on('data', (chunk: string) => {
      buffer += chunk;
      const newline = buffer.indexOf('\n');
      if (newline === -1) return;
      const line = buffer.slice(0, newline);
      finish(() => {
        try {
          resolve(JSON.parse(line) as AgentResponse);
        } catch {
          reject(new Error('the dcrypt app sent a response that is not JSON'));
        }
      });
    });
    socket.on('error', (error: NodeJS.ErrnoException) =>
      finish(() =>
        reject(
          error.code === 'ENOENT' || error.code === 'ECONNREFUSED'
            ? new AgentUnavailableError(socketPath)
            : error
        )
      )
    );
    socket.on('end', () => finish(() => reject(new Error('the dcrypt app closed the connection without answering'))));
  });
};
