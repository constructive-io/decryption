import { parseHeader } from '@decryption/core';
import { BrowserWindow, dialog } from 'electron';
import * as fs from 'fs/promises';
import * as path from 'path';

import type { BackupResult } from '../shared/api';
import { forget as forgetUnlockKey } from './biometric';
import { vaultFilePath, VaultService } from './vault-service';

/** `dcrypt-vault-2026-08-07-1432.dcrypt` — sorts chronologically in a folder. */
export const backupName = (now = new Date()): string => {
  const pad = (value: number): string => String(value).padStart(2, '0');
  const stamp = [
    now.getFullYear(),
    pad(now.getMonth() + 1),
    pad(now.getDate()),
    `${pad(now.getHours())}${pad(now.getMinutes())}`,
  ].join('-');
  return `dcrypt-vault-${stamp}.dcrypt`;
};

/** Rejects anything that is not a dcrypt envelope before it can replace a vault. */
export const assertEnvelope = async (file: string): Promise<void> => {
  parseHeader(new Uint8Array(await fs.readFile(file)));
};

/**
 * Copies the encrypted vault file wherever the user points. The copy is the
 * same sealed envelope as the original: it carries no key material, and only
 * the master password opens it.
 */
export const backupVault = async (
  service: VaultService,
  window: BrowserWindow | null
): Promise<BackupResult> => {
  const source = vaultFilePath();
  // flush pending edits so the copy is not a moment behind the UI
  await service.flush();
  const options = {
    title: 'Back up personal vault',
    defaultPath: backupName(),
    filters: [{ name: 'Encrypted vault', extensions: ['dcrypt'] }],
    message:
      'Backs up the personal vault only, encrypted with your master password. Export other vaults separately.',
  };
  const { canceled, filePath } = window
    ? await dialog.showSaveDialog(window, options)
    : await dialog.showSaveDialog(options);
  if (canceled || !filePath) return { path: null };
  await fs.copyFile(source, filePath);
  return { path: filePath };
};

/**
 * Replaces the vault with a chosen backup. The vault is locked first and the
 * file it replaces is kept alongside it, so a mistaken restore is recoverable.
 */
export const restoreVault = async (
  service: VaultService,
  window: BrowserWindow | null
): Promise<BackupResult> => {
  const options: Electron.OpenDialogOptions = {
    title: 'Open a personal vault backup',
    properties: ['openFile'],
    filters: [{ name: 'Encrypted vault', extensions: ['dcrypt'] }],
    message:
      'Choose a personal-vault backup. Any current personal vault is kept as a copy; other vault files are not replaced.',
  };
  const { canceled, filePaths } = window
    ? await dialog.showOpenDialog(window, options)
    : await dialog.showOpenDialog(options);
  const chosen = filePaths[0];
  if (canceled || !chosen) return { path: null };
  await assertEnvelope(chosen);

  const target = vaultFilePath();
  await service.lock();
  await fs.mkdir(path.dirname(target), { recursive: true });
  const kept = path.join(path.dirname(target), `replaced-${backupName()}`);
  const replaced = await fs
    .rename(target, kept)
    .then(() => true)
    .catch(() => false);
  try {
    await fs.copyFile(chosen, target);
  } catch (err) {
    // put the original back rather than leaving no vault at all
    if (replaced) await fs.rename(kept, target).catch(() => undefined);
    throw err;
  }
  // the restored vault may well have a different password than the one this
  // machine remembers, and a remembered password that fails is a dead end
  await forgetUnlockKey();
  return { path: chosen, replaced: replaced ? kept : null };
};

const VAULT_FILE_FILTERS = [
  { name: 'dcrypt vault', extensions: ['dcryptvault', 'dcrypt'] },
];

/**
 * Writes one vault, still encrypted, wherever the user points: the file to
 * send a teammate it is shared with, or to keep as a backup.
 */
export const exportVault = async (
  service: VaultService,
  name: string,
  window: BrowserWindow | null
): Promise<BackupResult> => {
  await service.flush();
  const bytes = service.store.export(name);
  const options = {
    title: `Export vault "${name}"`,
    defaultPath: `${name}.dcryptvault`,
    filters: VAULT_FILE_FILTERS,
    message:
      'The file is encrypted. Only the keys and passphrase this vault opens with can read it.',
  };
  const { canceled, filePath } = window
    ? await dialog.showSaveDialog(window, options)
    : await dialog.showSaveDialog(options);
  if (canceled || !filePath) return { path: null };
  await fs.writeFile(filePath, bytes, { mode: 0o600 });
  return { path: filePath };
};

/** A name for an imported vault that does not collide with one already here. */
export const freeVaultName = (wanted: string, taken: string[]): string => {
  const base =
    wanted
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48) || 'imported';
  const start = base === 'vault' || base === 'personal' ? 'imported' : base;
  if (!taken.includes(start)) return start;
  for (let n = 2; ; n++) {
    if (!taken.includes(`${start}-${n}`)) return `${start}-${n}`;
  }
};

/**
 * Loads a vault file as a new vault next to the ones already here. Nothing is
 * replaced: a name that is taken gets a number.
 */
export const importVault = async (
  service: VaultService,
  window: BrowserWindow | null
): Promise<string | null> => {
  const options: Electron.OpenDialogOptions = {
    title: 'Import a vault',
    properties: ['openFile'],
    filters: VAULT_FILE_FILTERS,
    message: 'Choose a vault file someone shared with you, or a backup.',
  };
  const { canceled, filePaths } = window
    ? await dialog.showOpenDialog(window, options)
    : await dialog.showOpenDialog(options);
  const chosen = filePaths[0];
  if (canceled || !chosen) return null;
  const raw = new Uint8Array(await fs.readFile(chosen));
  let wanted = path.basename(chosen).replace(/\.[^.]+$/, '');
  if (raw[0] === 0x7b) {
    try {
      const named = (
        JSON.parse(Buffer.from(raw).toString('utf8')) as { name?: unknown }
      ).name;
      if (typeof named === 'string') wanted = named;
    } catch {
      // the store says what is wrong with the file
    }
  }
  return service.store.import(raw, {
    as: freeVaultName(wanted, service.store.names()),
  }).name;
};
