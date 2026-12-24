import type { Vault } from '@decryption/vault';
import { sealIdentity } from '@decryption/vault';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { identityFilePath, VaultService } from '../src/main/vault-service';

vi.mock('@decryption/vault', async (importOriginal) => ({
  ...await importOriginal<typeof import('@decryption/vault')>(),
  sealIdentity: vi.fn(),
}));

vi.mock('appstash', () => ({
  appstash: () => dir,
  resolve: (root: string) => root,
}));

const stored = { version: 1 as const, recipient: 'recipient', encrypted: 'encrypted' };
let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'dcrypt-identity-'));
  vi.mocked(sealIdentity).mockReset().mockResolvedValue(stored);
});

afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe('createIdentity', () => {
  const setup = () => {
    const vault = {
      listItems: vi.fn().mockResolvedValue([]),
      createItem: vi.fn().mockResolvedValue({ id: 'personal-key' }),
      setField: vi.fn().mockResolvedValue(undefined),
      save: vi.fn().mockResolvedValue(undefined),
    };
    const service = new VaultService();
    const personal = vi.spyOn(service, 'personal').mockReturnValue(vault as unknown as Vault);
    return { service, vault, personal };
  };

  it('keeps the key file after saving its passphrase', async () => {
    const { service, vault } = setup();
    await expect(service.createIdentity()).resolves.toBe(stored.recipient);
    expect(vault.save).toHaveBeenCalledOnce();
    expect(service.recipient()).toBe(stored.recipient);
  });

  it('does not write the key file if the vault locks while sealing', async () => {
    const { service, personal } = setup();
    vi.mocked(sealIdentity).mockImplementationOnce(async () => {
      personal.mockRestore();
      return stored;
    });
    await expect(service.createIdentity()).rejects.toThrow('vault is locked');
    expect(existsSync(identityFilePath())).toBe(false);
  });

  it('removes the new key file if saving its passphrase fails', async () => {
    const { service, vault } = setup();
    const error = new Error('could not save the personal vault');
    vault.save.mockImplementationOnce(async () => {
      expect(existsSync(identityFilePath())).toBe(true);
      throw error;
    });
    await expect(service.createIdentity()).rejects.toBe(error);
    expect(existsSync(identityFilePath())).toBe(false);
    await expect(service.createIdentity()).resolves.toBe(stored.recipient);
  });

  it('does not overwrite a key that appeared while sealing', async () => {
    const { service, vault } = setup();
    vi.mocked(sealIdentity).mockImplementationOnce(async () => {
      writeFileSync(identityFilePath(), JSON.stringify({ ...stored, recipient: 'existing' }));
      return stored;
    });
    await expect(service.createIdentity()).rejects.toMatchObject({ code: 'EEXIST' });
    expect(service.recipient()).toBe('existing');
    expect(vault.save).not.toHaveBeenCalled();
  });
});
