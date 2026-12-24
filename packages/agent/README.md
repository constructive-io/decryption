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
socket; a caller asks for named secrets for one command; the values go into that command's
environment and nowhere else.

The owner sets, for each item, what agents may do with it:

| Level | What it means |
|-------|---------------|
| **Never** | Where every item starts. Agents cannot see it, or tell that it exists. |
| **Ask** | An agent may ask. The person approves each request in the app, once or for an hour. |
| **Allow** | Released without asking, whenever the app is unlocked and agent access is on. |

The same idea as `ssh-agent`: the key stays with its owner, and callers get a narrow, revocable use of it.

## Installation

```bash
npm install @decryption/agent
```

Most people want the command instead: `dcrypt agent` in `@decryption/cli`.

## Usage

```bash
dcrypt agent status
dcrypt agent list                       # what can be asked for: titles, levels, field names
dcrypt agent run --secret GITHUB_TOKEN=GitHub -- gh pr list
dcrypt agent run --secret PGPASSWORD="Staging DB#password" -- psql -h db.internal
```

Serving, from the process that holds the vault:

```ts
import { AgentBroker, brokerVault, defaultSocketPath, serveAgent } from '@decryption/agent';

const broker = new AgentBroker({
  vault: brokerVault(() => currentVaultOrNull()),
  // 'deny' | 'once' | 'grant'; context.signal aborts when the answer can no longer be used
  approve: async (request, context) => askThePerson(request, context.signal),
});
const server = await serveAgent({
  socketPath: defaultSocketPath(),
  handle: (request, context) => broker.handle(request, context),
});

// whenever the vault locks, and whenever agent access is turned off
broker.invalidate();
```

## What protects what

- **Nothing is shared by default.** An item is reachable only after its owner opts it in
  (`vault.setAgentAccess`). The check is in SQL (`dcrypt_vault.agent_reveal_field`), which also
  refuses an "ask" item nobody approved, so no caller can skip it, and items are looked up among opted-in ones only: a caller cannot learn whether any
  other item exists.
- **A person approves an "ask" item.** Every request is shown with the caller, its folder, the
  whole command and each secret it wants. "Allow once" releases the values for that request; "allow
  for an hour" remembers that caller, folder, item and field until it expires. Grants live in
  memory only.
- **A prompt shows everything or is not shown.** A command too long to draw in full is refused, not
  cut. Line breaks and characters that reorder text are drawn as escapes, so nothing a caller sends
  can pass for another line of the prompt.
- **Locking ends everything.** `invalidate()` drops every grant and fails every request still
  waiting, on its turn or at an open prompt. An answer given after a lock releases nothing and
  leaves no grant, even if the vault has been unlocked again by then. A caller that hangs up closes
  its prompt.
- **Only this user can connect.** The socket is `~/.dcrypt/run/agent.sock`, in a 0700 directory,
  chmod 0600. Windows is refused on both ends until its endpoint can be limited the same way.
- **Every release is recorded before it happens**, with the caller's label and whether the person
  was asked (`agent_reveal`) or not (`agent_reveal_allowed`).
- **The master password never crosses the socket**, and the protocol cannot export or write
  anything. `list` names the opted-in items and their fields, never a value.
- **Captured output is filtered.** `dcrypt agent run` replaces a value in the command's output with
  `[hidden:NAME]` whenever that output is not a terminal (see `createMasker`).

## What it does not protect

- **The caller's name is self-reported.** dcrypt cannot tell which program is on the other end of the
  socket; any process running as you can connect and call itself anything. The approval prompt says so.
- **An "allow" item is open to every program running as you**, with no prompt, while the app is
  unlocked and agent access is on. Use it for credentials you would otherwise leave in a `.env`
  file, and keep them narrow and short-lived.
- **The values are handed to the caller.** `dcrypt agent run` puts them into one command's
  environment and nowhere else, but the broker cannot check what a program does with what it is
  given.
- **A command can disclose its own environment.** The output filter catches a value printed as it
  is. It does not catch one a command encodes or sends elsewhere. Read the command before approving it.
- **Allow for an hour is not tied to the command.** It covers any command from that caller and folder.

## Protocol

One request per connection, one newline-terminated JSON object each way:

```json
{"v":1,"op":"env","client":{"name":"Claude Code","cwd":"/work/app"},"command":["gh","pr","list"],"secrets":[{"env":"GITHUB_TOKEN","item":"GitHub"}]}
{"ok":true,"op":"env","env":{"GITHUB_TOKEN":"…"}}
```

`{"v":1,"op":"status"}` answers whether the vault is unlocked. `{"v":1,"op":"list"}` answers
`{"ok":true,"op":"list","items":[{"id":"…","title":"GitHub","kind":"api_key","level":"ask","fields":[{"name":"token","concealed":true}]}]}`.
Errors are
`{"ok":false,"code":"locked"|"denied"|"not_found"|"ambiguous"|"busy"|"bad_request"|"internal","message":"…"}`.
