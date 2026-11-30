# @decryption/agent

<p align="center" width="100%">
  <img height="250" src="https://raw.githubusercontent.com/constructive-io/constructive/refs/heads/main/assets/outline-logo.svg" />
</p>

<p align="center" width="100%">
  <a href="https://github.com/constructive-io/decryption/actions/workflows/ci.yml">
    <img height="20" src="https://github.com/constructive-io/decryption/actions/workflows/ci.yml/badge.svg" />
  </a>
  <a href="https://github.com/constructive-io/decryption/blob/main/LICENSE">
    <img height="20" alt="MIT license" src="https://img.shields.io/badge/license-MIT-blue.svg" />
  </a>
  <a href="https://www.npmjs.com/package/@decryption/agent"><img height="20" src="https://img.shields.io/github/package-json/v/constructive-io/decryption?filename=packages%2Fagent%2Fpackage.json"/></a>
</p>

Lend secrets from a dcrypt vault to local agents — coding agents, scripts, a harness — without giving
them the master password. Whatever holds the unlocked vault (the dcrypt desktop app) serves a local
socket; a caller asks for named secrets for one command; the person approves in the app, once or for
an hour; the values go into that command's environment and nowhere else.

The same idea as `ssh-agent`: the key stays with its owner, and callers get a narrow, revocable use of it.

## Installation

```bash
npm install @decryption/agent
```

Most people want the command instead: `dcrypt agent run` in `@decryption/cli`.

## Usage

```bash
dcrypt agent status
dcrypt agent run --secret GITHUB_TOKEN=GitHub -- gh pr list
dcrypt agent run --secret PGPASSWORD="Staging DB#password" -- psql -h db.internal
```

Serving, from the process that holds the vault:

```ts
import { AgentBroker, brokerVault, defaultSocketPath, serveAgent } from '@decryption/agent';

const broker = new AgentBroker({
  vault: brokerVault(() => currentVaultOrNull()),
  approve: async (request) => askThePerson(request), // 'deny' | 'once' | 'grant'
});
const server = await serveAgent({ socketPath: defaultSocketPath(), handle: (r) => broker.handle(r) });
```

## What protects what

- **Nothing is shared by default.** An item is reachable only after its owner opts it in
  (`vault.setAgentAccess`). The check is in SQL (`dcrypt_vault.agent_reveal_field`), so no caller
  can skip it, and items are looked up among shared ones only: a caller cannot learn whether an
  unshared item exists.
- **A person approves.** Every request is shown with the caller, its folder, the command and each
  secret it wants. "Allow once" releases the values for that request; "allow for an hour" remembers
  that caller, folder, item and field until it expires. Grants live in memory: locking the vault or
  quitting the app ends every one.
- **Only this user can connect.** The socket is `~/.dcrypt/run/agent.sock`, in a 0700 directory,
  chmod 0600. On Windows it is a named pipe scoped by user name (not yet tested there).
- **Every release is audited** with the caller's label.
- **The master password never crosses the socket**, and the protocol has no way to list, export or
  write anything.

## What it does not protect

- **The caller's name is self-reported.** dcrypt cannot tell which program is on the other end of the
  socket; any process running as you can connect and call itself anything. The approval prompt says so.
- **A command can print its own environment.** The values never reach the agent through dcrypt, but
  `env` or `echo $TOKEN` would show them, and anything an agent reads can end up in its transcript.
  Read the command before approving it, and prefer scoped, short-lived credentials for agents.
- **Allow for an hour is not tied to the command.** It covers any command from that caller and folder.

## Protocol

One request per connection, one newline-terminated JSON object each way:

```json
{"v":1,"op":"env","client":{"name":"Claude Code","cwd":"/work/app"},"command":["gh","pr","list"],"secrets":[{"env":"GITHUB_TOKEN","item":"GitHub"}]}
{"ok":true,"op":"env","env":{"GITHUB_TOKEN":"…"}}
```

`{"v":1,"op":"status"}` answers whether the vault is unlocked. Errors are
`{"ok":false,"code":"locked"|"denied"|"not_found"|"ambiguous"|"busy"|"bad_request"|"internal","message":"…"}`.

