import { parseHeader } from '@decryption/core';
import { generateIdentity, recipientToString } from '@decryption/keys';
import { recoverIdentity, splitRecoveryIdentity } from '@decryption/secrets';
import { armorShare } from '@decryption/shamir';
import {
  createLock,
  FieldPurpose,
  findRecipient,
  generateVaultKey,
  ItemKind,
  parseLock,
  passphraseSlot,
  recipientSlot,
  rewrapLock,
  slotsOf,
  SlotType,
  unlockWithIdentity,
  Vault,
  VAULT_KEY_FIELD,
  VAULT_KEY_KDF,
  VaultItem,
  VaultLock,
  VaultLockError,
  vaultRefSlot,
  VaultSlot,
  withSlot,
} from '@decryption/vault';
import { copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'fs';
import { Inquirerer } from 'inquirerer';
import { ParsedArgs } from 'minimist';
import { dirname } from 'path';

import { runSubcommand, takeFirst } from '../utils/dispatch';
import { CliError, EXIT } from '../utils/errors';
import { emit, readInput, writeOutput } from '../utils/io';
import { resolvePassphrase } from '../utils/passphrase';
import { DEFAULT_VAULT, readStoredIdentity, vaultFile, vaultLockFile, vaultNames } from '../utils/stash';
import {
  assertVaultName,
  openUnlocked,
  openVaultNamed,
  readLock,
  requireVault,
  unlock,
  UNLOCK_NAMES,
  Unlocked,
  vaultName,
  writeLock,
} from '../utils/vaults';
import { resolveKdf } from './encrypt';

export const vaultUsage = `
Vault Command:

  dcrypt vault <subcommand> [OPTIONS]

  Encrypted vaults, shared with the dcrypt desktop app. Each vault is one
  encrypted file; every value inside is additionally encrypted. Commands work
  on the personal vault unless --vault names another.

  Each vault picks how it unlocks, and any one way opens it:
    passphrase   a passphrase of its own
    key          your personal key ("dcrypt keys generate"); share the vault by
                 adding a teammate's key, with no password passed around
    main         nothing to type: it opens whenever your personal vault does

Subcommands:
  status                  Show whether a vault exists, where it lives, how it unlocks
  list                    List the vaults on this computer
  create <name>           Create a vault ("--unlock passphrase|key|main")
  share list              Show whose keys open the vault
  share add <dcrypt1…>    Let a teammate's key open it ("--label <name>")
  share rm <label|key>    Take a key away; the vault is encrypted again under a new key
  recovery setup          Split a recovery key into shares for custodians
  recovery use            Regain access with enough shares, one per line on stdin or
                          in "--in <file>" ("--share" also works, but other
                          programs on the computer can see command arguments)
  backup --out <file>     Copy the vault, still encrypted, to send or keep
  restore <file>          Load a backup as a vault ("--as <name>", "--replace")
  item list               List items (titles and kinds, never values)
  item get <title>        Print an item's fields (values require --reveal)
  item add <title>        Add an item; value read from --in or prompted
  item rm <title>         Move an item to the trash
  totp <title>            Print the current one-time code for an item
  export                  Export items as JSON ("--format csv" for CSV)
  import                  Import items from a JSON export ("--from csv|bitwarden")

Options:
  --vault <name>          The vault to work on (default: personal, or DCRYPT_VAULT)
  --unlock <how>          How to open it when it opens more than one way
  --shares <n>            Recovery shares to produce       (default: 5)
  --threshold <n>         Shares needed to recover         (default: 3)
  --kind <kind>           login | note | card | identity | wallet | totp | ssh_key
  --field <name>          Field name for "item add" (default depends on kind)
  --reveal                Include secret values in "item get" output
  --format <fmt>          Export format: json (default) | csv
  --from <fmt>            Import format: json (default) | csv | bitwarden
  --in <file> / --out     Read/write files ("-" is stdin/stdout)
  --json                  Machine-readable output
  --passphrase-file <p>   Read the master password from a file
  --passphrase-stdin      Read the master password from stdin
  --help, -h              Show this help message

Examples:
  dcrypt vault item add github --kind login --field password
  dcrypt vault item get github --reveal
  dcrypt vault totp work-email
  dcrypt vault export --out backup.json
  dcrypt vault create work --unlock key
  dcrypt vault share add dcrypt1… --label ada --vault work
  dcrypt vault backup --vault work --out work.dcryptvault   # send this file to ada
  dcrypt vault restore work.dcryptvault                     # ada loads it
  dcrypt vault recovery setup --vault work --shares 5 --threshold 3
`;

const KINDS: ItemKind[] = ['login', 'note', 'card', 'identity', 'wallet', 'totp', 'ssh_key'];

export { vaultFile };

export const openVault = async (argv: ParsedArgs, prompter: Inquirerer): Promise<Vault> =>
  openVaultNamed(argv, prompter, vaultName(argv));

const findItem = async (vault: Vault, ref: string): Promise<VaultItem> => {
  const items = await vault.listItems();
  const item =
    items.find((candidate) => candidate.id === ref) ??
    items.find((candidate) => candidate.title === ref) ??
    items.find((candidate) => candidate.title.toLowerCase() === ref.toLowerCase());
  if (!item) throw new CliError(`no item named "${ref}"`, EXIT.notFound);
  return item;
};

const UNLOCK_LABEL: Record<SlotType, string> = {
  passphrase: 'its own passphrase',
  recipient: 'a personal key',
  vault: 'another vault',
};

const describe = (name: string) => {
  const lock = readLock(name);
  return {
    name,
    file: vaultFile(name),
    unlock: lock ? [...new Set(lock.slots.map((slot) => slot.type))] : ['master'],
    sharedWith: lock
      ? slotsOf(lock, 'recipient').map(({ recipient, label }) => ({ recipient, label: label ?? null }))
      : [],
    follows: lock ? slotsOf(lock, 'vault').map((slot) => slot.vault) : [],
  };
};

const describeLine = (vault: ReturnType<typeof describe>): string => {
  const ways = vault.unlock.map((type) =>
    type === 'master' ? 'master password' : UNLOCK_LABEL[type as SlotType]
  );
  const shared = vault.sharedWith.length > 1 ? `, shared with ${vault.sharedWith.length}` : '';
  return `${vault.name.padEnd(16)} opens with ${ways.join(' or ')}${shared}`;
};

const status = async (argv: ParsedArgs): Promise<void> => {
  const name = vaultName(argv);
  const file = vaultFile(name);
  emit(argv, { exists: existsSync(file), ...describe(name) }, () =>
    existsSync(file)
      ? `vault: ${file}\n${describeLine(describe(name))}`
      : `no vault yet (would be created at ${file})`
  );
};

const list = (argv: ParsedArgs): void => {
  const vaults = vaultNames().map(describe);
  emit(argv, vaults, () => vaults.map(describeLine).join('\n') || '(no vaults yet)');
};

/** argv for opening a second vault, where `--unlock` was said about the first. */
const withoutUnlock = (argv: ParsedArgs): ParsedArgs => ({ ...argv, unlock: undefined });

const storeKeyIn = async (
  argv: ParsedArgs,
  prompter: Inquirerer,
  holderName: string,
  write: (holder: Vault) => Promise<string>
): Promise<string> => {
  const holder = await openVaultNamed(withoutUnlock(argv), prompter, holderName);
  try {
    return await write(holder);
  } finally {
    await holder.lock();
  }
};

const create = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const { first, newArgv } = takeFirst(argv);
  if (!first) throw new CliError('a vault name is required');
  const name = assertVaultName(first);
  if (name === DEFAULT_VAULT) {
    throw new CliError('the personal vault is created the first time you use it');
  }
  if (existsSync(vaultFile(name))) throw new CliError(`vault "${name}" already exists`);
  const how = UNLOCK_NAMES[String(newArgv.unlock ?? 'passphrase')];
  if (!how) throw new CliError(`unknown --unlock "${newArgv.unlock}"; use passphrase, key or main`);

  const key = generateVaultKey();
  let slot: VaultSlot;
  if (how === 'passphrase') {
    const passphrase = await resolvePassphrase(newArgv, prompter, {
      message: `Passphrase for vault "${name}"`,
      confirm: true,
    });
    slot = passphraseSlot(key, passphrase, resolveKdf(newArgv.kdf));
  } else if (how === 'recipient') {
    slot = recipientSlot(key, readStoredIdentity().recipient, String(newArgv.label ?? 'me'));
  } else {
    const item = await storeKeyIn(newArgv, prompter, DEFAULT_VAULT, async (holder) => {
      const created = await holder.createItem('note', `Vault key: ${name}`);
      await holder.setField(created.id, VAULT_KEY_FIELD, 'token', key);
      return created.id;
    });
    slot = vaultRefSlot(DEFAULT_VAULT, item);
  }

  const lock = createLock(name, [slot]);
  const vault = await openUnlocked(name, { secret: key, kdf: VAULT_KEY_KDF, lock, via: slot.type });
  await vault.lock();
  writeLock(lock);
  emit(newArgv, describe(name), () => `created vault "${name}", which opens with ${UNLOCK_LABEL[slot.type]}`);
};

/** A vault that opens with a master password gets a lock, so more ways to open it can be added. */
const ensureLock = async (name: string, unlocked: Unlocked): Promise<Unlocked & { lock: VaultLock }> => {
  if (unlocked.lock) return { ...unlocked, lock: unlocked.lock };
  if (name === DEFAULT_VAULT) {
    throw new CliError(
      'the personal vault is yours alone; make one to share with "dcrypt vault create <name> --unlock key"'
    );
  }
  const key = generateVaultKey();
  const lock = createLock(name, [passphraseSlot(key, unlocked.secret, unlocked.kdf)]);
  const vault = await openUnlocked(name, unlocked);
  try {
    await vault.changePassphrase(key);
  } finally {
    await vault.lock();
  }
  writeLock(lock);
  return { secret: key, kdf: VAULT_KEY_KDF, lock, via: 'passphrase', passphrase: unlocked.secret };
};

/** Re-encrypts the vault under a new key, sealed only to the slots `lock` still has. */
const rotate = async (
  argv: ParsedArgs,
  prompter: Inquirerer,
  unlocked: Unlocked,
  lock: VaultLock
): Promise<void> => {
  const next = generateVaultKey();
  let rotated: VaultLock;
  try {
    rotated = rewrapLock(lock, next, {
      passphrase: unlocked.via === 'passphrase' ? unlocked.passphrase : undefined,
      kdf: resolveKdf(argv.kdf),
    });
  } catch (error) {
    if (error instanceof VaultLockError) {
      throw new CliError(`${error.message}; run this again with --unlock passphrase`);
    }
    throw error;
  }
  const vault = await openUnlocked(lock.name, unlocked);
  try {
    await vault.changePassphrase(next);
  } finally {
    await vault.lock();
  }
  writeLock(rotated);
  for (const slot of slotsOf(rotated, 'vault')) {
    await storeKeyIn(argv, prompter, slot.vault, async (holder) => {
      await holder.setField(slot.item, VAULT_KEY_FIELD, 'token', next);
      return slot.item;
    });
  }
};

const shareList = (argv: ParsedArgs): void => {
  const { name, sharedWith } = describe(vaultName(argv));
  requireVault(name);
  emit(argv, sharedWith, () =>
    sharedWith.map(({ recipient, label }) => `${(label ?? '').padEnd(14)} ${recipient}`).join('\n') ||
    `vault "${name}" is not shared with anyone`
  );
};

const shareAdd = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const { first, newArgv } = takeFirst(argv);
  const recipient = first ?? (typeof argv.recipient === 'string' ? argv.recipient : undefined);
  if (!recipient) throw new CliError('a recipient is required: the "dcrypt1…" key of the person to share with');
  const name = vaultName(newArgv);
  requireVault(name);
  const unlocked = await ensureLock(name, await unlock(newArgv, prompter, name));
  const label = typeof newArgv.label === 'string' ? newArgv.label : undefined;
  writeLock(withSlot(unlocked.lock, recipientSlot(unlocked.secret, recipient, label)));
  emit(newArgv, describe(name), () => `vault "${name}" now opens with ${label ?? recipient}'s key`);
};

const shareRm = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const { first, newArgv } = takeFirst(argv);
  if (!first) throw new CliError('say who to remove: a label or a "dcrypt1…" key');
  const name = vaultName(newArgv);
  requireVault(name);
  const unlocked = await unlock(newArgv, prompter, name);
  const slot = unlocked.lock && findRecipient(unlocked.lock, first);
  if (!unlocked.lock || !slot) throw new CliError(`vault "${name}" is not shared with "${first}"`, EXIT.notFound);
  const slots = unlocked.lock.slots.filter((existing) => existing !== slot);
  if (!slots.length) throw new CliError('that is the only way this vault opens; add another first');
  await rotate(newArgv, prompter, unlocked, { ...unlocked.lock, slots });
  emit(newArgv, describe(name), () => `removed "${first}"; vault "${name}" was encrypted again under a new key`);
};

const shareCommand = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> =>
  runSubcommand(argv, prompter, {
    name: 'vault share',
    usage: vaultUsage,
    handlers: { list: shareList, add: shareAdd, rm: shareRm },
  });

interface VaultBundle {
  dcrypt_vault: 1;
  name: string;
  lock: VaultLock;
  /** The encrypted vault file, base64. */
  data: string;
}

const backup = (argv: ParsedArgs): void => {
  const name = vaultName(argv);
  requireVault(name);
  if (typeof argv.out !== 'string' || !argv.out.length || argv.out === '-') {
    throw new CliError('say where the backup goes: --out <file>');
  }
  const lock = readLock(name);
  if (!lock) {
    copyFileSync(vaultFile(name), argv.out);
  } else {
    // a slot that points into another vault only means something on this computer
    const slots = lock.slots.filter((slot) => slot.type !== 'vault');
    if (!slots.length) {
      throw new CliError(
        `vault "${name}" only opens through another vault here; give it a key or passphrase of its own first, e.g. "dcrypt vault share add <your dcrypt1… key> --vault ${name}"`
      );
    }
    const bundle: VaultBundle = {
      dcrypt_vault: 1,
      name,
      lock: { ...lock, slots },
      data: readFileSync(vaultFile(name)).toString('base64'),
    };
    writeFileSync(argv.out, JSON.stringify(bundle) + '\n', { mode: 0o600 });
  }
  emit({ ...argv, out: undefined }, { name, out: argv.out }, () => `backed up vault "${name}" to ${argv.out}; it is still encrypted`);
};

const restore = (argv: ParsedArgs): void => {
  const { first, newArgv } = takeFirst(argv);
  const source = first ?? (typeof argv.in === 'string' ? argv.in : undefined);
  if (!source || !existsSync(source)) throw new CliError('a backup file is required', EXIT.notFound);
  const raw = readFileSync(source);

  let bundle: VaultBundle | null = null;
  if (raw[0] === 0x7b) {
    try {
      bundle = JSON.parse(raw.toString('utf8')) as VaultBundle;
    } catch {
      throw new CliError(`${source} is not a vault backup`, EXIT.corrupt);
    }
    if (bundle.dcrypt_vault !== 1 || typeof bundle.data !== 'string') {
      throw new CliError(`${source} is not a vault backup`, EXIT.corrupt);
    }
  }
  const data = bundle ? new Uint8Array(Buffer.from(bundle.data, 'base64')) : new Uint8Array(raw);
  parseHeader(data);

  const wanted = typeof newArgv.as === 'string' ? newArgv.as : bundle?.name;
  if (!wanted) throw new CliError('name the vault this backup becomes: --as <name>');
  const name = wanted === DEFAULT_VAULT ? wanted : assertVaultName(wanted);
  if (bundle && name === DEFAULT_VAULT) throw new CliError('that backup cannot become the personal vault; pick another --as <name>');
  const lock = bundle ? { ...parseLock(JSON.stringify(bundle.lock)), name } : null;
  const file = vaultFile(name);
  if (existsSync(file)) {
    if (!newArgv.replace) {
      throw new CliError(`vault "${name}" already exists; pass --as <name> for a new one, or --replace`);
    }
    // the vault being replaced stays openable: its file and its lock are kept side by side
    renameSync(file, `${file}.replaced`);
    rmSync(`${vaultLockFile(name)}.replaced`, { force: true });
    if (existsSync(vaultLockFile(name))) renameSync(vaultLockFile(name), `${vaultLockFile(name)}.replaced`);
  }
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, data, { mode: 0o600 });
  if (lock) writeLock(lock);
  else if (name !== DEFAULT_VAULT) rmSync(vaultLockFile(name), { force: true });
  emit(newArgv, describe(name), () => `restored vault "${name}"\n${describeLine(describe(name))}`);
};

const BREAK_GLASS = 'break-glass';

const sharesFrom = (argv: ParsedArgs): string[] => {
  const flags = argv.share;
  const shares = flags
    ? (Array.isArray(flags) ? flags : [flags]).map(String)
    : readInput(argv)
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean);
  if (shares.length < 2) throw new CliError('at least two shares are required, one per line on stdin or in --in <file>');
  return shares;
};

const recoverySetup = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const name = vaultName(argv);
  requireVault(name);
  const unlocked = await ensureLock(name, await unlock(argv, prompter, name));
  if (findRecipient(unlocked.lock, BREAK_GLASS)) {
    throw new CliError(
      `vault "${name}" already has recovery shares; retire them first with "dcrypt vault share rm ${BREAK_GLASS}"`
    );
  }
  const shares = Number(argv.shares ?? 5);
  const threshold = Number(argv.threshold ?? 3);
  const recovery = generateIdentity();
  try {
    const produced = splitRecoveryIdentity(recovery, { shares, threshold }).map(armorShare);
    writeLock(
      withSlot(
        unlocked.lock,
        recipientSlot(unlocked.secret, recipientToString(recovery.publicKey), BREAK_GLASS)
      )
    );
    emit(argv, { name, threshold, shares: produced }, () =>
      [
        `Any ${threshold} of these ${shares} shares open vault "${name}". Give one to each custodian; they are not stored anywhere.`,
        ...produced,
      ].join('\n')
    );
  } finally {
    recovery.privateKey.fill(0);
  }
};

const recoveryUse = (argv: ParsedArgs): void => {
  const name = vaultName(argv);
  requireVault(name);
  const lock = readLock(name);
  if (!lock || !findRecipient(lock, BREAK_GLASS)) {
    throw new CliError(`vault "${name}" has no recovery shares`, EXIT.notFound);
  }
  const recipient = typeof argv.recipient === 'string' ? argv.recipient : readStoredIdentity().recipient;
  const recovery = recoverIdentity(sharesFrom(argv));
  try {
    const label = typeof argv.label === 'string' ? argv.label : 'recovered';
    writeLock(withSlot(lock, recipientSlot(unlockWithIdentity(lock, recovery), recipient, label)));
  } finally {
    recovery.privateKey.fill(0);
  }
  emit(argv, describe(name), () => `vault "${name}" now opens with the key ${recipient}`);
};

const recoveryCommand = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> =>
  runSubcommand(argv, prompter, {
    name: 'vault recovery',
    usage: vaultUsage,
    handlers: { setup: recoverySetup, use: recoveryUse },
  });

const itemList = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const vault = await openVault(argv, prompter);
  try {
    const items = await vault.listItems(
      typeof argv.kind === 'string' ? { kind: argv.kind as ItemKind } : {}
    );
    emit(
      argv,
      items.map((item) => ({ id: item.id, kind: item.kind, title: item.title })),
      () => items.map((item) => `${item.kind.padEnd(9)} ${item.title}`).join('\n') || '(empty)'
    );
  } finally {
    await vault.lock();
  }
};

const itemGet = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const { first, newArgv } = takeFirst(argv);
  if (!first) throw new CliError('an item title is required');
  const vault = await openVault(newArgv, prompter);
  try {
    const item = await findItem(vault, first);
    const fields = await vault.listFields(item.id);
    const reveal = Boolean(newArgv.reveal);
    const values: Record<string, string> = {};
    for (const field of fields) {
      values[field.name] =
        reveal || !field.concealed ? await vault.revealField(item.id, field.name) : '(concealed)';
    }
    emit(
      newArgv,
      { id: item.id, kind: item.kind, title: item.title, fields: values },
      () =>
        [`${item.title} (${item.kind})`, ...Object.entries(values).map(([k, v]) => `  ${k}: ${v}`)].join('\n')
    );
  } finally {
    await vault.lock();
  }
};

const DEFAULT_FIELD: Partial<Record<ItemKind, { name: string; purpose: FieldPurpose }>> = {
  login: { name: 'password', purpose: 'password' },
  totp: { name: 'seed', purpose: 'totp_seed' },
  wallet: { name: 'mnemonic', purpose: 'mnemonic' },
  ssh_key: { name: 'private_key', purpose: 'private_key' },
};

const itemAdd = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const { first, newArgv } = takeFirst(argv);
  if (!first) throw new CliError('an item title is required');
  const kind = (typeof newArgv.kind === 'string' ? newArgv.kind : 'login') as ItemKind;
  if (!KINDS.includes(kind)) throw new CliError(`unknown kind "${kind}"`);

  const preset = DEFAULT_FIELD[kind] ?? { name: 'value', purpose: 'text' as FieldPurpose };
  const fieldName = typeof newArgv.field === 'string' ? newArgv.field : preset.name;
  const value = readInput(newArgv);

  const vault = await openVault(newArgv, prompter);
  try {
    const item = await vault.createItem(kind, first);
    await vault.setField(item.id, fieldName, preset.purpose, value.trim());
    emit(newArgv, { id: item.id, title: item.title }, () => `added "${item.title}" (${item.id})`);
  } finally {
    await vault.lock();
  }
};

const itemRm = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const { first, newArgv } = takeFirst(argv);
  if (!first) throw new CliError('an item title is required');
  const vault = await openVault(newArgv, prompter);
  try {
    const item = await findItem(vault, first);
    await vault.trashItem(item.id);
    emit(newArgv, { id: item.id }, () => `moved "${item.title}" to trash`);
  } finally {
    await vault.lock();
  }
};

const itemCommand = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> =>
  runSubcommand(argv, prompter, {
    name: 'vault item',
    usage: vaultUsage,
    handlers: { list: itemList, get: itemGet, add: itemAdd, rm: itemRm },
  });

const totp = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const { first, newArgv } = takeFirst(argv);
  if (!first) throw new CliError('an item title is required');
  const vault = await openVault(newArgv, prompter);
  try {
    const item = await findItem(vault, first);
    const fields = await vault.listFields(item.id);
    if (!fields.some((field) => field.purpose === 'totp_seed')) {
      throw new CliError(`"${item.title}" has no one-time-code secret`);
    }
    const numeric = async (name: string, fallback: number): Promise<number> => {
      if (!fields.some((field) => field.name === name)) return fallback;
      const value = Number(await vault.revealField(item.id, name));
      return Number.isInteger(value) && value > 0 ? value : fallback;
    };
    const code = await vault.totpCode(item.id, {
      period: await numeric('period', 30),
      digits: await numeric('digits', 6),
    });
    emit(newArgv, { code }, () => code);
  } finally {
    await vault.lock();
  }
};

interface ExportedItem {
  kind: ItemKind;
  title: string;
  favorite: boolean;
  fields: Record<string, string>;
  urls: string[];
  tags: string[];
}

const exportItems = async (vault: Vault): Promise<ExportedItem[]> => {
  const items = await vault.listItems();
  const result: ExportedItem[] = [];
  for (const item of items) {
    const fields: Record<string, string> = {};
    for (const field of await vault.listFields(item.id)) {
      fields[field.name] = await vault.revealField(item.id, field.name);
    }
    result.push({
      kind: item.kind,
      title: item.title,
      favorite: item.favorite,
      fields,
      urls: await vault.listUrls(item.id),
      tags: (await vault.listTags(item.id)).map((tag) => tag.name),
    });
  }
  return result;
};

const csvEscape = (value: string): string =>
  /[",\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;

const exportCommand = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const format = typeof argv.format === 'string' ? argv.format : 'json';
  const vault = await openVault(argv, prompter);
  try {
    const items = await exportItems(vault);
    let output: string;
    if (format === 'csv') {
      const rows = items.map((item) =>
        [
          item.title,
          item.kind,
          item.fields.username ?? '',
          item.fields.password ?? item.fields.value ?? '',
          item.urls[0] ?? '',
          item.tags.join(';'),
        ]
          .map(csvEscape)
          .join(',')
      );
      output = ['title,kind,username,password,url,tags', ...rows].join('\n') + '\n';
    } else if (format === 'json') {
      output = JSON.stringify({ version: 1, items }, null, 2) + '\n';
    } else {
      throw new CliError(`unknown export format "${format}"`);
    }
    writeOutput(argv, output);
    if (argv.out && argv.out !== '-') {
      process.stderr.write('warning: the export contains plaintext secrets — handle with care\n');
    }
  } finally {
    await vault.lock();
  }
};

const parseCsvLine = (line: string): string[] => {
  const cells: string[] = [];
  let current = '';
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const char = line[i];
    if (quoted) {
      if (char === '"' && line[i + 1] === '"') {
        current += '"';
        i++;
      } else if (char === '"') {
        quoted = false;
      } else {
        current += char;
      }
    } else if (char === '"') {
      quoted = true;
    } else if (char === ',') {
      cells.push(current);
      current = '';
    } else {
      current += char;
    }
  }
  cells.push(current);
  return cells;
};

interface ImportedItem {
  kind: ItemKind;
  title: string;
  fields: Record<string, string>;
  urls: string[];
  tags: string[];
}

const parseImport = (raw: string, from: string): ImportedItem[] => {
  if (from === 'json') {
    const parsed = JSON.parse(raw) as { items?: ExportedItem[] };
    if (!Array.isArray(parsed.items)) throw new CliError('not a dcrypt vault export');
    return parsed.items.map((item) => ({
      kind: KINDS.includes(item.kind) ? item.kind : 'note',
      title: item.title,
      fields: item.fields ?? {},
      urls: item.urls ?? [],
      tags: item.tags ?? [],
    }));
  }
  if (from === 'bitwarden') {
    const parsed = JSON.parse(raw) as {
      items?: { type: number; name: string; notes?: string; login?: { username?: string; password?: string; totp?: string; uris?: { uri: string }[] } }[];
    };
    if (!Array.isArray(parsed.items)) throw new CliError('not a bitwarden export');
    return parsed.items.map((entry) => {
      const fields: Record<string, string> = {};
      if (entry.login?.username) fields.username = entry.login.username;
      if (entry.login?.password) fields.password = entry.login.password;
      if (entry.login?.totp) fields.seed = entry.login.totp;
      if (entry.notes) fields.note = entry.notes;
      return {
        kind: entry.type === 1 ? ('login' as ItemKind) : ('note' as ItemKind),
        title: entry.name,
        fields,
        urls: entry.login?.uris?.map((u) => u.uri) ?? [],
        tags: [] as string[],
      };
    });
  }
  if (from === 'csv') {
    const [header, ...lines] = raw.trim().split(/\r?\n/);
    const columns = parseCsvLine(header).map((c) => c.trim().toLowerCase());
    return lines.filter(Boolean).map((line) => {
      const cells = parseCsvLine(line);
      const get = (...names: string[]): string => {
        for (const name of names) {
          const index = columns.indexOf(name);
          if (index >= 0 && cells[index]) return cells[index];
        }
        return '';
      };
      const fields: Record<string, string> = {};
      const username = get('username', 'login_username', 'user');
      const password = get('password', 'login_password');
      if (username) fields.username = username;
      if (password) fields.password = password;
      const url = get('url', 'login_uri', 'website');
      return {
        kind: 'login' as ItemKind,
        title: get('title', 'name', 'account') || url || 'imported',
        fields,
        urls: url ? [url] : [],
        tags: [] as string[],
      };
    });
  }
  throw new CliError(`unknown import format "${from}"`);
};

const FIELD_PURPOSE: Record<string, FieldPurpose> = {
  username: 'username',
  password: 'password',
  seed: 'totp_seed',
  mnemonic: 'mnemonic',
  private_key: 'private_key',
};

const importCommand = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const from = typeof argv.from === 'string' ? argv.from : 'json';
  const raw = readInput(argv);
  const imported = parseImport(raw, from);
  const vault = await openVault(argv, prompter);
  try {
    for (const entry of imported) {
      const item = await vault.createItem(entry.kind, entry.title);
      for (const [name, value] of Object.entries(entry.fields)) {
        await vault.setField(item.id, name, FIELD_PURPOSE[name] ?? 'text', value, name !== 'username');
      }
      for (const url of entry.urls) await vault.addUrl(item.id, url);
      for (const tag of entry.tags) await vault.tagItem(item.id, tag);
    }
    emit(argv, { imported: imported.length }, () => `imported ${imported.length} item(s)`);
  } finally {
    await vault.lock();
  }
};

export const vaultCommand = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> =>
  runSubcommand(argv, prompter, {
    name: 'vault',
    usage: vaultUsage,
    handlers: {
      status,
      list,
      create,
      share: shareCommand,
      recovery: recoveryCommand,
      backup,
      restore,
      item: itemCommand,
      totp,
      export: exportCommand,
      import: importCommand,
    },
  });
