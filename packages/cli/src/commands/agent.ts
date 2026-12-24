import {
  AgentResponse,
  AgentUnavailableError,
  AgentUnsupportedError,
  askAgent,
  defaultSocketPath,
  parseSecretSpec,
  PROTOCOL_VERSION,
  SecretRequest,
} from '@decryption/agent';
import { spawnSync } from 'child_process';
import { Inquirerer } from 'inquirerer';
import { ParsedArgs } from 'minimist';

import { runSubcommand } from '../utils/dispatch';
import { CliError, EXIT } from '../utils/errors';
import { emit } from '../utils/io';

export const agentUsage = `
Agent Command:

  dcrypt agent <subcommand> [OPTIONS]

  Lend secrets from the vault to a command, through the dcrypt desktop app,
  without the master password. The app must be open and unlocked, agent access
  must be on, and each item must be shared with agents. You approve every
  request in the app, once or for an hour.

Subcommands:
  status                  Whether the app is serving agents, and if it is unlocked
  run -- <cmd…>           Run a command with secrets in its environment

Options:
  --secret ENV=item       Put an item's secret in ENV (repeatable)
  --secret ENV=item#field Name the field when the item has several
  --as <name>             How to describe the caller in the approval prompt
  --json                  Machine-readable output (status)
  --help, -h              Show this help message

The values go into the command's environment only. They are never printed,
and never written to disk. A command that prints its environment can still
show them, so read the command before you approve it.

Examples:
  dcrypt agent status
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

  const [bin, ...args] = command;
  const result = spawnSync(bin, args, {
    stdio: 'inherit',
    env: { ...process.env, ...response.env },
  });
  if (result.error) throw new CliError(`failed to run ${bin}: ${result.error.message}`);
  if (result.status !== 0) throw new CliError(`${bin} exited with ${result.status ?? result.signal}`, result.status ?? 1);
};

export const agentCommand = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  await runSubcommand(argv, prompter, {
    name: 'agent',
    usage: agentUsage,
    handlers: { status, run },
  });
};
