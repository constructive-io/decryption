import {
  FieldPurpose,
  formatVaultTarget,
  formatWriterPublicKey,
  generateWriterKey,
  ItemKind,
  parseSealedEnvelopes,
  parseVaultTarget,
  parseWriterPrivateKey,
  SealedItemBatch,
  SealedItemEnvelope,
  SealedItemError,
  SealedItemField,
  SealedItemPayload,
  sealItem,
  serializeWriterKey,
  UnsignedDropPolicy,
  VaultPublicTarget,
} from '@decryption/vault';
import { existsSync, readFileSync, writeFileSync } from 'fs';
import { Inquirerer } from 'inquirerer';
import { ParsedArgs } from 'minimist';

import { runSubcommand, takeFirst } from '../utils/dispatch';
import { CliError, EXIT } from '../utils/errors';
import { emit, readInput, writeOutput } from '../utils/io';
import { inStore, openVaultNamed, vaultName, vaultStore } from '../utils/vaults';

export const sealUsage = `
Seal Command:

  dcrypt seal --to <target-or-file> [<title>] [OPTIONS]

  Encrypt one or more items to a vault's write-only public key, producing a
  portable sealed packet that can be piped over SSH or copied to another machine
  and dropped with "dcrypt vault ingest". Requires neither a local vault nor the
  master password.

Options:
  --to <target|file>      Vault target ("dcrypt-vault:v1:…") or a vault.pub.json file
  --from-file <file>      JSON file of one item or { "items": [...] } to seal
  --kind <kind>           login | note | card | identity | wallet | totp | ssh_key | api_key
  --field <name>          Field name for single-item mode (default depends on kind)
  --username <value>      Optional non-secret username field in single-item mode
  --url <url>             Optional URL (may be repeated)
  --tag <tag>             Optional tag (may be repeated)
  --folder <name>         Optional folder name
  --writer-key <file>     Sign the sealed packet with a registered Ed25519 writer key
  --in <file> / --out     Read secret value from file/stdin; write packet to file/stdout
  --json                  Machine-readable output
  --help, -h              Show this help message

Examples:
  dcrypt seal --to "$VAULT_TARGET" github --kind login --in secret.txt
  dcrypt seal --to vault.pub.json --from-file creds.json | ssh host dcrypt vault ingest
`;

const KINDS: ReadonlySet<string> = new Set<ItemKind>([
  'login',
  'note',
  'card',
  'identity',
  'wallet',
  'totp',
  'ssh_key',
  'account',
  'api_key',
  'passkey',
]);

const DEFAULT_FIELD: Partial<Record<ItemKind, { name: string; purpose: FieldPurpose }>> = {
  login: { name: 'password', purpose: 'password' },
  totp: { name: 'seed', purpose: 'totp_seed' },
  wallet: { name: 'mnemonic', purpose: 'mnemonic' },
  ssh_key: { name: 'private_key', purpose: 'private_key' },
  api_key: { name: 'token', purpose: 'token' },
};

const FIELD_PURPOSE: Record<string, FieldPurpose> = {
  username: 'username',
  password: 'password',
  seed: 'totp_seed',
  totp: 'totp_seed',
  mnemonic: 'mnemonic',
  private_key: 'private_key',
  token: 'token',
  api_key: 'token',
  url: 'url',
};

const toStringList = (value: unknown): string[] => {
  if (typeof value === 'string' && value.length) return [value];
  if (Array.isArray(value)) return value.filter((v): v is string => typeof v === 'string' && v.length > 0);
  return [];
};

interface RawItemInput {
  kind?: string;
  title?: string;
  fields?: Record<string, string> | SealedItemField[];
  urls?: string[];
  tags?: string[];
  folder?: string;
}

const VALID_PURPOSES = new Set<FieldPurpose>([
  'username',
  'password',
  'totp_seed',
  'mnemonic',
  'private_key',
  'text',
  'url',
  'token',
]);

const normalizePurpose = (purpose: string | undefined, fieldName: string): FieldPurpose => {
  if (purpose && VALID_PURPOSES.has(purpose as FieldPurpose)) return purpose as FieldPurpose;
  if (purpose && FIELD_PURPOSE[purpose.toLowerCase()]) return FIELD_PURPOSE[purpose.toLowerCase()];
  return FIELD_PURPOSE[fieldName.toLowerCase()] ?? 'text';
};

const normalizeRawItem = (entry: RawItemInput): SealedItemPayload => {
  if (!entry || typeof entry !== 'object') {
    throw new CliError('each item in --from-file must be a JSON object');
  }
  const title = typeof entry.title === 'string' ? entry.title.trim() : '';
  if (!title) throw new CliError('each item must have a non-empty "title"');
  const kindRaw = typeof entry.kind === 'string' ? entry.kind : 'login';
  if (!KINDS.has(kindRaw)) throw new CliError(`unknown item kind "${kindRaw}"`);
  const kind = kindRaw as ItemKind;

  let fields: SealedItemField[];
  if (Array.isArray(entry.fields)) {
    fields = entry.fields.map((f) => ({
      name: f.name,
      purpose: normalizePurpose(f.purpose, f.name),
      value: f.value,
      concealed: f.concealed ?? f.name.toLowerCase() !== 'username',
    }));
  } else if (entry.fields && typeof entry.fields === 'object') {
    fields = Object.entries(entry.fields).map(([name, value]) => ({
      name,
      purpose: FIELD_PURPOSE[name.toLowerCase()] ?? 'text',
      value: String(value),
      concealed: name.toLowerCase() !== 'username',
    }));
  } else {
    fields = [];
  }

  return {
    kind,
    title,
    fields,
    ...(Array.isArray(entry.urls) && entry.urls.length ? { urls: entry.urls } : {}),
    ...(Array.isArray(entry.tags) && entry.tags.length ? { tags: entry.tags } : {}),
    ...(typeof entry.folder === 'string' && entry.folder.trim() ? { folder: entry.folder.trim() } : {}),
  };
};

const parsePayloadsFromFile = (filePath: string): SealedItemPayload[] => {
  if (!existsSync(filePath)) {
    throw new CliError(`file not found: ${filePath}`, EXIT.notFound);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(filePath, 'utf8'));
  } catch {
    throw new CliError(`"${filePath}" is not valid JSON`, EXIT.corrupt);
  }
  if (Array.isArray(parsed)) {
    if (parsed.length === 0) throw new CliError('item list is empty');
    return parsed.map((item) => normalizeRawItem(item as RawItemInput));
  }
  if (parsed && typeof parsed === 'object' && Array.isArray((parsed as { items?: unknown }).items)) {
    const items = (parsed as { items: RawItemInput[] }).items;
    if (items.length === 0) throw new CliError('item list is empty');
    return items.map(normalizeRawItem);
  }
  return [normalizeRawItem(parsed as RawItemInput)];
};

const parsePayloadsFromArgs = (argv: ParsedArgs): SealedItemPayload[] => {
  const fromFile = typeof argv['from-file'] === 'string' ? argv['from-file'] : undefined;
  if (fromFile) {
    return parsePayloadsFromFile(fromFile);
  }
  const { first: title, newArgv } = takeFirst(argv);
  if (!title) {
    throw new CliError('an item title or --from-file <file> is required');
  }
  const kindRaw = typeof newArgv.kind === 'string' ? newArgv.kind : 'login';
  if (!KINDS.has(kindRaw)) throw new CliError(`unknown kind "${kindRaw}"`);
  const kind = kindRaw as ItemKind;

  const preset = DEFAULT_FIELD[kind] ?? { name: 'value', purpose: 'text' as FieldPurpose };
  const fieldName = typeof newArgv.field === 'string' ? newArgv.field : preset.name;
  const purpose = FIELD_PURPOSE[fieldName.toLowerCase()] ?? preset.purpose;
  const value = readInput(newArgv);

  const fields: SealedItemField[] = [];
  if (
    (typeof newArgv.username === 'string' && newArgv.username.length) ||
    typeof newArgv.username === 'number'
  ) {
    fields.push({ name: 'username', purpose: 'username', value: String(newArgv.username), concealed: false });
  }
  fields.push({
    name: fieldName,
    purpose,
    value,
    concealed: fieldName.toLowerCase() !== 'username',
  });

  const urls = toStringList(newArgv.url);
  const tags = toStringList(newArgv.tag);
  const folder = typeof newArgv.folder === 'string' && newArgv.folder.trim() ? newArgv.folder.trim() : undefined;

  return [
    {
      kind,
      title,
      fields,
      ...(urls.length ? { urls } : {}),
      ...(tags.length ? { tags } : {}),
      ...(folder ? { folder } : {}),
    },
  ];
};

const resolveWriterPrivateKey = (argv: ParsedArgs): Uint8Array | undefined => {
  const pathArg =
    typeof argv['writer-key'] === 'string' && argv['writer-key'].length
      ? argv['writer-key']
      : process.env.DCRYPT_WRITER_KEY_FILE;
  if (!pathArg) return undefined;
  if (!existsSync(pathArg)) {
    throw new CliError(`writer key file not found: ${pathArg}`, EXIT.notFound);
  }
  try {
    return parseWriterPrivateKey(readFileSync(pathArg, 'utf8')).privateKey;
  } catch (error) {
    if (error instanceof SealedItemError) throw new CliError(error.message, EXIT.corrupt);
    throw error;
  }
};

const resolveTarget = (toArg: string): VaultPublicTarget => {
  const source = existsSync(toArg) ? readFileSync(toArg, 'utf8') : toArg;
  try {
    return parseVaultTarget(source);
  } catch (error) {
    if (error instanceof SealedItemError) throw new CliError(error.message, EXIT.usage);
    throw error;
  }
};

const sealPayloads = (
  payloads: SealedItemPayload[],
  target: VaultPublicTarget,
  writerPrivateKey?: Uint8Array
): SealedItemEnvelope[] => {
  try {
    return payloads.map((payload) =>
      sealItem(payload, target, writerPrivateKey ? { writerPrivateKey } : {})
    );
  } finally {
    writerPrivateKey?.fill(0);
  }
};

/** Top-level `dcrypt seal --to <target-or-file>` command for portable cross-machine packets. */
export const sealCommand = async (argv: ParsedArgs): Promise<void> => {
  if (argv.help || argv.h) {
    process.stdout.write(sealUsage);
    return;
  }
  const to = typeof argv.to === 'string' ? argv.to : undefined;
  if (!to) throw new CliError('--to <vault-target-or-file> is required');
  const target = resolveTarget(to);
  const payloads = parsePayloadsFromArgs(argv);
  const writerKey = resolveWriterPrivateKey(argv);
  const envelopes = sealPayloads(payloads, target, writerKey);

  const outputObj: SealedItemEnvelope | SealedItemBatch =
    envelopes.length === 1
      ? envelopes[0]
      : { dcrypt_sealed_batch: 1, items: envelopes };

  writeOutput(argv, JSON.stringify(outputObj, null, 2) + '\n');
};

/** `dcrypt vault pubkey` — print or export the vault's write-only public target without unlocking when cached. */
export const pubkeyCommand = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const name = vaultName(argv);
  const store = vaultStore();
  let target = store.readPublicTarget(name);
  if (!target) {
    if (!store.exists(name)) {
      throw new CliError(`no vault named "${name}"`, EXIT.notFound);
    }
    const vault = await openVaultNamed(argv, prompter, name);
    try {
      target = await vault.getPublicTarget(name);
      store.writePublicTarget(name, target);
    } finally {
      await vault.lock();
    }
  }
  const compact = formatVaultTarget(target);
  if (typeof argv.out === 'string' && argv.out.length && argv.out !== '-') {
    writeFileSync(argv.out, JSON.stringify(target, null, 2) + '\n', { mode: 0o600 });
    emit(
      { ...argv, out: undefined },
      { ...target, target: compact, out: argv.out },
      () => `wrote public target for vault "${name}" to ${argv.out}`
    );
    return;
  }
  emit(argv, { ...target, target: compact }, () => compact);
};

/** `dcrypt vault drop` — seal and drop item(s) directly into a local vault queue with zero master password. */
export const dropCommand = async (argv: ParsedArgs): Promise<void> => {
  const name = vaultName(argv);
  const store = vaultStore();
  const target =
    typeof argv.to === 'string' && argv.to.length
      ? resolveTarget(argv.to)
      : store.readPublicTarget(name);
  if (!target) {
    throw new CliError(
      `no public key found for vault "${name}"; unlock the vault once or pass --to <target>`,
      EXIT.notFound
    );
  }
  const payloads = parsePayloadsFromArgs(argv);
  const writerKey = resolveWriterPrivateKey(argv);
  const envelopes = sealPayloads(payloads, target, writerKey);

  const dropped = await inStore((s) =>
    envelopes.map((envelope) => ({
      nonce: envelope.nonce,
      item_id: envelope.item_id,
      signed: Boolean(envelope.sender_sig),
      file: s.dropSealed(name, envelope),
    }))
  );

  emit(
    argv,
    { vault: name, dropped: dropped.length, items: dropped },
    () => `dropped ${dropped.length} sealed item(s) into vault "${name}"`
  );
};

/** `dcrypt vault ingest` — ingest portable sealed packet(s) into a local vault queue with zero master password. */
export const ingestCommand = async (argv: ParsedArgs): Promise<void> => {
  const { first, newArgv } = takeFirst(argv);
  const name = vaultName(newArgv);
  let raw: string;
  if (first) {
    if (!existsSync(first)) throw new CliError(`file not found: ${first}`, EXIT.notFound);
    raw = readFileSync(first, 'utf8');
  } else {
    raw = readInput(newArgv);
  }

  let envelopes: SealedItemEnvelope[];
  try {
    envelopes = parseSealedEnvelopes(raw);
  } catch (error) {
    if (error instanceof SealedItemError) throw new CliError(error.message, EXIT.corrupt);
    throw error;
  }

  const ingested = await inStore((s) =>
    envelopes.map((envelope) => ({
      nonce: envelope.nonce,
      item_id: envelope.item_id,
      signed: Boolean(envelope.sender_sig),
      file: s.dropSealed(name, envelope),
    }))
  );

  emit(
    newArgv,
    { vault: name, ingested: ingested.length, items: ingested },
    () => `ingested ${ingested.length} sealed item(s) into vault "${name}"`
  );
};

const writersKeygen = async (argv: ParsedArgs): Promise<void> => {
  const out = typeof argv.out === 'string' && argv.out.length && argv.out !== '-' ? argv.out : undefined;
  const label = typeof argv.label === 'string' ? argv.label : undefined;
  const pair = generateWriterKey();
  try {
    const serialized = serializeWriterKey(pair, label);
    const publicKey = formatWriterPublicKey(pair.publicKey);
    if (out) {
      writeFileSync(out, JSON.stringify(serialized, null, 2) + '\n', { mode: 0o600 });
      emit(
        { ...argv, out: undefined },
        { key_id: pair.keyId, public_key: publicKey, out },
        () => `generated writer key ${pair.keyId}\npublic key: ${publicKey}\nsaved private key to ${out}`
      );
      return;
    }
    emit(argv, serialized, () => JSON.stringify(serialized, null, 2));
  } finally {
    pair.privateKey.fill(0);
  }
};

const writersList = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const name = vaultName(argv);
  const vault = await openVaultNamed(argv, prompter, name);
  try {
    const writers = await vault.listTrustedWriters();
    emit(
      argv,
      writers,
      () =>
        writers
          .map((w) => `${w.keyId}  ${w.label.padEnd(18)} ${w.publicKey}`)
          .join('\n') || `(no trusted writers on vault "${name}")`
    );
  } finally {
    await vault.lock();
  }
};

const writersAdd = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const { first, newArgv } = takeFirst(argv);
  if (!first) throw new CliError('a writer public key (or path to a .pub file) is required');
  const rawKey = existsSync(first) ? readFileSync(first, 'utf8').trim() : first;
  const label = typeof newArgv.label === 'string' && newArgv.label.trim() ? newArgv.label.trim() : 'writer';
  const name = vaultName(newArgv);
  const vault = await openVaultNamed(newArgv, prompter, name, { drain: false });
  try {
    const writer = await vault.addTrustedWriter(rawKey, label);
    await vault.save();
    await vaultStore().drainDropbox(name, vault);
    emit(
      newArgv,
      writer,
      () => `added trusted writer "${writer.label}" (${writer.keyId}) to vault "${name}"`
    );
  } finally {
    await vault.lock();
  }
};

const writersRm = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const { first, newArgv } = takeFirst(argv);
  if (!first) throw new CliError('a writer key_id or label is required');
  const name = vaultName(newArgv);
  const vault = await openVaultNamed(newArgv, prompter, name);
  try {
    const removed = await vault.removeTrustedWriter(first);
    if (!removed) throw new CliError(`no trusted writer matching "${first}"`, EXIT.notFound);
    emit(newArgv, { removed: first }, () => `removed trusted writer "${first}" from vault "${name}"`);
  } finally {
    await vault.lock();
  }
};

export const writersCommand = async (argv: ParsedArgs, prompter: Inquirerer, usage: string): Promise<void> =>
  runSubcommand(argv, prompter, {
    name: 'vault writers',
    usage,
    handlers: {
      keygen: writersKeygen,
      list: writersList,
      add: writersAdd,
      rm: writersRm,
    },
  });

export const sealPolicyCommand = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const { first, newArgv } = takeFirst(argv);
  const name = vaultName(newArgv);
  if (first && first !== 'inbox' && first !== 'approve' && first !== 'reject') {
    throw new CliError(`invalid policy "${first}"; use inbox, approve, or reject`);
  }
  const vault = await openVaultNamed(newArgv, prompter, name, { drain: !first });
  try {
    if (!first) {
      const policy = await vault.getUnsignedDropPolicy();
      emit(newArgv, { vault: name, policy }, () => policy);
      return;
    }
    await vault.setUnsignedDropPolicy(first as UnsignedDropPolicy);
    await vault.save();
    await vaultStore().drainDropbox(name, vault);
    emit(newArgv, { vault: name, policy: first }, () => `set unsigned drop policy for "${name}" to ${first}`);
  } finally {
    await vault.lock();
  }
};

export const rotateSealKeyCommand = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const name = vaultName(argv);
  const store = vaultStore();
  const vault = await openVaultNamed(argv, prompter, name);
  try {
    const target = await vault.rotateSealKey(name);
    store.writePublicTarget(name, target);
    const compact = formatVaultTarget(target);
    emit(argv, { ...target, target: compact }, () => `rotated seal key for vault "${name}"\n${compact}`);
  } finally {
    await vault.lock();
  }
};

const sanitizeForTerminal = (value: string): string => {
  let out = '';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    // Skip ANSI CSI sequences (ESC [ ... final byte 0x40..0x7E)
    if (code === 0x1b && value.charCodeAt(i + 1) === 0x5b) {
      i += 2;
      while (i < value.length && (value.charCodeAt(i) < 0x40 || value.charCodeAt(i) > 0x7e)) {
        i += 1;
      }
      continue;
    }
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) continue;
    out += value[i];
  }
  return out;
};

const pendingList = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const name = vaultName(argv);
  const vault = await openVaultNamed(argv, prompter, name);
  try {
    const pending = await vault.listPendingSealedItems();
    emit(
      argv,
      pending,
      () =>
        pending
          .map(
            (item) =>
              `${item.id}  ${item.kind.padEnd(9)} ${sanitizeForTerminal(item.title)}  [${item.fieldNames.map(sanitizeForTerminal).join(', ')}]`
          )
          .join('\n') || `(no pending sealed items in vault "${name}")`
    );
  } finally {
    await vault.lock();
  }
};

const pendingApprove = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const { first, newArgv } = takeFirst(argv);
  if (!first) throw new CliError('a pending sealed item id or nonce is required');
  const name = vaultName(newArgv);
  const vault = await openVaultNamed(newArgv, prompter, name);
  try {
    const result = await vault.approvePendingSealedItem(first);
    emit(
      newArgv,
      result,
      () => `approved "${result.item.title}" (${result.item.id})`
    );
  } finally {
    await vault.lock();
  }
};

const pendingReject = async (argv: ParsedArgs, prompter: Inquirerer): Promise<void> => {
  const { first, newArgv } = takeFirst(argv);
  if (!first) throw new CliError('a pending sealed item id or nonce is required');
  const name = vaultName(newArgv);
  const vault = await openVaultNamed(newArgv, prompter, name);
  try {
    await vault.rejectPendingSealedItem(first);
    emit(newArgv, { rejected: first }, () => `rejected pending sealed item "${first}"`);
  } finally {
    await vault.lock();
  }
};

export const pendingCommand = async (argv: ParsedArgs, prompter: Inquirerer, usage: string): Promise<void> =>
  runSubcommand(argv, prompter, {
    name: 'vault pending',
    usage,
    handlers: {
      list: pendingList,
      approve: pendingApprove,
      reject: pendingReject,
    },
  });
