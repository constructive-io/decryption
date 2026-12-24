import {
  AgentResponse,
  AgentUnavailableError,
  AgentUnsupportedError,
  askAgent,
  createMasker,
  defaultSocketPath,
  parseSecretSpec,
  PROTOCOL_VERSION,
  SecretRequest,
  visible,
} from '@decryption/agent';
import { spawn } from 'child_process';
import { Inquirerer } from 'inquirerer';
import { ParsedArgs } from 'minimist';
import { constants } from 'os';
import type { Readable } from 'stream';

import { runSubcommand } from '../utils/dispatch';
import { CliError, EXIT } from '../utils/errors';
import { emit } from '../utils/io';

export const agentUsage = `
Agent Command:

  dcrypt agent <subcommand> [OPTIONS]

  Lend secrets from the vault to a command, through the dcrypt desktop app,
  without the master password. The app must be open and unlocked, with agent
  access on. Only items of the personal vault that you set to "Ask me" or
  "Allow" can be used: an "Ask me" item is approved in the app each time,
  once or for an hour; an "Allow" item is handed over without asking.

Subcommands:
  status                  Whether the app is serving agents, and if it is unlocked
  list                    The items that can be asked for, and their fields (no values)
  run -- <cmd…>           Run a command with secrets in its environment

Options:
  --secret ENV=item       Put an item's secret in ENV (repeatable)
  --secret ENV=item#field Name the field when the item has several
  --as <name>             How to describe the caller in the approval prompt
  --mask                  Hide the values in the command's output even on a terminal
  --json                  Machine-readable output (status, list)
  --help, -h              Show this help message

The values go into the command's environment only. dcrypt never prints them
or writes them to disk. Where the command's output is captured rather than
shown on a terminal, any value in it is replaced by [hidden:ENV]; this
catches a value printed as it is, not one a command sets out to disclose,
so read the command before you approve it.

A request waits for your answer in the app for up to two minutes.

Examples:
  dcrypt agent status
  dcrypt agent list
  dcrypt agent run --secret GITHUB_TOKEN=GitHub -- gh pr list
  dcrypt agent run --secret PGPASSWORD="Staging DB#password" -- psql -h db.internal
`;

/** How the caller is labelled in the prompt and the audit log: self-reported. */
export const clientName = (argv: ParsedArgs, env: NodeJS.ProcessEnv = process.env): string => {
  if (typeof argv.as === 'string' && argv.as.trim()) return argv.as.trim();
  if (env.CLAUDECODE === '1') return 'Claude Code';
  if (env.CODEX_SANDBOX || env.CODEX_SANDBOX_NETWORK_DISABLED) return 'Codex';
  return 'dcrypt agent';
};

const failure = (response: Extract<AgentResponse, { ok: false }>): CliError => {
  const code =
    response.code === 'locked'
      ? EXIT.auth
      : response.code === 'denied'
        ? EXIT.permission
        : response.code === 'not_found'
          ? EXIT.notFound
          : EXIT.usage;
  return new CliError(response.message, code);
};

const ask: typeof askAgent = async (request, options) => {
  try {
    return await askAgent(request, options);
  } catch (error) {
    if (error instanceof AgentUnavailableError) throw new CliError(error.message, EXIT.notFound);
    if (error instanceof AgentUnsupportedError) throw new CliError(error.message);
    throw error;
  }
};

const status = async (argv: ParsedArgs): Promise<void> => {
  const socketPath = defaultSocketPath();
  let unlocked: boolean | null = null;
  try {
    const response = await askAgent({ v: PROTOCOL_VERSION, op: 'status' }, { socketPath, timeoutMs: 5000 });
    if (response.ok === false) throw failure(response);
    if (response.op === 'status') unlocked = response.unlocked;
  } catch (error) {
    if (error instanceof AgentUnsupportedError) throw new CliError(error.message);
    if (!(error instanceof AgentUnavailableError)) throw error;
  }
  const serving = unlocked !== null;
  emit(argv, { serving, unlocked: Boolean(unlocked), socket: socketPath }, () =>
    !serving
      ? 'not serving: open the dcrypt app and turn on agent access in its Agents screen'
      : unlocked
        ? 'serving, unlocked'
        : 'serving, but the vault is locked: unlock it in the dcrypt app'
  );
};

const specs = (argv: ParsedArgs): SecretRequest[] => {
  const raw = argv.secret;
  const list = Array.isArray(raw) ? raw : raw === undefined ? [] : [raw];
  if (list.length === 0) throw new CliError('name at least one secret: --secret ENV=item');
  return list.map((spec) => {
    if (typeof spec !== 'string') throw new CliError('--secret takes ENV=item');
    try {
      return parseSecretSpec(spec);
    } catch (error) {
      throw new CliError(error instanceof Error ? error.message : String(error));
    }
  });
};

const list = async (argv: ParsedArgs): Promise<void> => {
  const response = await ask({ v: PROTOCOL_VERSION, op: 'list' }, { socketPath: defaultSocketPath(), timeoutMs: 5000 });
  if (response.ok === false) throw failure(response);
  if (response.op !== 'list') throw new CliError('the dcrypt app answered a different question');
  const { items } = response;
  emit(argv, { items }, () => {
    if (items.length === 0) {
      return 'nothing can be asked for: in the dcrypt app, open an item of the personal vault and set "Agents" to "Ask me"';
    }
    // one line an item, whatever its title holds
    const rows = items.map((item) => ({
      title: visible(item.title),
      level: item.level,
      fields: item.fields.map((field) => visible(field.concealed ? field.name : `${field.name} (not secret)`)),
    }));
    const width = Math.max(...rows.map((row) => row.title.length));
    return rows.map((row) => `${row.title.padEnd(width)}  ${row.level.padEnd(5)}  ${row.fields.join(', ')}`).join('\n');
  });
};

/**
 * A stream's output, with the secret values in it hidden, written on as it
 * arrives and no faster than it is read. Resolves once all of it has been
 * written, or its reader has gone.
 */
export const masked = (from: Readable, to: NodeJS.WritableStream, env: Record<string, string>): Promise<void> =>
  new Promise((resolve) => {
    const masker = createMasker(env);
    let gone = false;
    // whoever was reading has gone (`… | head`): stop reading too, so the
    // command meets a closed pipe as it would have without dcrypt in between
    const readerGone = (): void => {
      gone = true;
      from.destroy();
    };
    const resume = (): void => {
      from.resume();
    };
    const finish = (): void => {
      to.off('error', readerGone);
      to.off('drain', resume);
      resolve();
    };
    to.on('error', readerGone);
    to.on('drain', resume);
    from.on('data', (chunk: Buffer) => {
      const safe = masker.write(chunk);
      if (safe.length && !to.write(safe)) from.pause();
    });
    from.once('close', () => {
      if (gone) return finish();
      // a failed write reports here before it emits 'error': stay to hear that
      to.write(masker.end(), (error) => (error ? setImmediate(finish) : finish()));
    });
  });

/**
 * Run the command and answer with how it ended. Output that is being
 * captured (not a terminal), or all of it with `--mask`, passes through a
 * filter that hides the values; output on a terminal is left attached to it,
 * so colours, prompts and pagers behave as they would without dcrypt.
 */
const runWith = (
  command: string[],
  env: Record<string, string>,
  mask: boolean
): Promise<{ status: number | null; signal: NodeJS.Signals | null }> =>
  new Promise((resolve, reject) => {
    const [bin, ...args] = command;
    const maskOut = mask || !process.stdout.isTTY;
    const maskErr = mask || !process.stderr.isTTY;
    const child = spawn(bin, args, {
      stdio: ['inherit', maskOut ? 'pipe' : 'inherit', maskErr ? 'pipe' : 'inherit'],
      env: { ...process.env, ...env },
    });
    const written = Promise.all([
      child.stdout && masked(child.stdout, process.stdout, env),
      child.stderr && masked(child.stderr, process.stderr, env),
    ]);

    // a signal sent to dcrypt is meant for the command. Ctrl-C at a terminal
    // already reaches both, so only pass it on when there is no terminal.
    const pass = (signal: NodeJS.Signals) => (): void => {
      if (signal === 'SIGINT' && process.stdin.isTTY) return;
      child.kill(signal);
    };
    const handlers = (['SIGINT', 'SIGTERM', 'SIGHUP'] as const).map((signal) => {
      const handler = pass(signal);
      process.on(signal, handler);
      return { signal, handler };
    });
    const settle = (finish: () => void): void => {
      for (const { signal, handler } of handlers) process.off(signal, handler);
      finish();
    };
    child.once('error', (error) => settle(() => reject(new CliError(`failed to run ${bin}: ${error.message}`))));
    // 'close' comes after the output has been read to its end; the CLI may exit
    // as soon as this settles, so what was read has to be written out first
    child.once('close', (status, signal) => {
      void written.then(() => settle(() => resolve({ status, signal })));
    });
  });

const run = async (argv: ParsedArgs): Promise<void> => {
  const command = argv['--'] as string[] | undefined;
  if (!command || command.length === 0) {
    throw new CliError('nothing to run: put the command after `--`');
  }
  const secrets = specs(argv);
  const response = await ask(
    {
      v: PROTOCOL_VERSION,
      op: 'env',
      client: { name: clientName(argv), cwd: process.cwd(), pid: process.pid },
      command,
      secrets,
    },
    { socketPath: defaultSocketPath() }
  );
  if (response.ok === false) throw failure(response);
  if (response.op !== 'env') throw new CliError('the dcrypt app answered a different question');

  const short = createMasker(response.env).unmasked;
  if (short.length) {
    process.stderr.write(`dcrypt: too short to hide if this command prints it: ${short.join(', ')}\n`);
  }
  const result = await runWith(command, response.env, argv.mask === true);
  if (result.status !== 0) {
    // a command ended by a signal has no status: report it as a shell does
    const code = result.status ?? (result.signal ? 128 + constants.signals[result.signal] : 1);
    throw new CliError(`${command[0]} exited with ${result.status ?? result.signal}`, code);
  }
};

export const agentCommand = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  await runSubcommand(argv, prompter, {
    name: 'agent',
    usage: agentUsage,
    handlers: { status, list, run },
  });
};
