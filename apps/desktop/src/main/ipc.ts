import { AccountManager } from '@decryption/accounts';
import { decryptFromString, encryptToString } from '@decryption/core';
import { decrypt as legacyDecrypt } from '@decryption/cosmology-compat';
import { combineToString, splitToStrings } from '@decryption/shamir';
import { DEFAULT_VAULT, type Vault } from '@decryption/vault';
import { createWallet, deriveAccounts, WordCount } from '@decryption/wallet';
import { BrowserWindow, ipcMain, shell } from 'electron';
import { existsSync } from 'fs';
import * as path from 'path';

import {
  AgentAccess,
  CHANNELS,
  CreateKeyRequest,
  CreatePrincipalRequest,
  FieldPurpose,
  ItemKind,
  NewVaultUnlock,
  SignInRequest,
  StepUpProof,
  UnsignedDropPolicy,
} from '../shared/api';
import { parseOtpauthUri, parseTotpInput } from '../shared/otpauth';
import type { AgentService } from './agent-service';
import { backupVault, exportVault, importVault, restoreVault } from './backup';
import { biometricStatus, enrol, forget as forgetUnlockKey, unlockSecret } from './biometric';
import { lookupBrandIcons } from './brand-icons';
import { clearClipboardTimer, copyWithTimeout } from './clipboard';
import { vaultFilePath,VaultService } from './vault-service';

const WORD_COUNTS: WordCount[] = [12, 15, 18, 21, 24];

/**
 * Registers every IPC handler. Handlers validate their inputs; nothing here
 * trusts the renderer.
 */
export const registerIpc = (service: VaultService, agents: AgentService): void => {
  const handle = (
    channel: string,
    handler: (...args: never[]) => unknown
  ): void => {
    ipcMain.handle(channel, (_event, ...args) =>
      (handler as (...a: unknown[]) => unknown)(...args)
    );
  };

  // ─── vault lifecycle ───
  handle(CHANNELS.vaultStatus, () => service.status());
  handle(CHANNELS.vaultUnlock, (passphrase: string) => service.unlock(assertString(passphrase)));
  handle(CHANNELS.vaultLock, () => {
    clearClipboardTimer();
    return service.lock();
  });
  handle(CHANNELS.vaultSave, () => service.current().save());
  handle(CHANNELS.vaultChangePassphrase, async (next: string) => {
    await service.personal().changePassphrase(assertString(next));
    // a remembered password that no longer opens the vault is worse than none
    if (biometricStatus().enrolled) await enrol(next);
  });
  handle(CHANNELS.vaultRebuild, () => service.rebuild());
  handle(CHANNELS.vaultEraseAll, async () => {
    await agents.reset();
    await service.eraseAll();
  });

  // ─── more than one vault ───
  const optional = (value: unknown): string | undefined =>
    value === undefined || value === null ? undefined : assertString(value);
  handle(CHANNELS.vaultsList, () => service.list());
  handle(CHANNELS.vaultsSelect, (name: string, passphrase?: string) =>
    service.select(assertString(name), optional(passphrase))
  );
  handle(CHANNELS.vaultsCreate, async (name: string, unlock: NewVaultUnlock, passphrase?: string) => {
    service.personal();
    if (unlock === 'passphrase') {
      await service.store.create(assertString(name), { type: 'passphrase', passphrase: assertString(passphrase) });
    } else if (unlock === 'key') {
      const recipient = service.recipient() ?? (await service.createIdentity());
      await service.store.create(assertString(name), { type: 'recipient', recipient, label: 'me' });
    } else {
      await service.store.create(assertString(name), { type: 'vault' }, service.secrets());
    }
  });
  handle(CHANNELS.vaultsClose, (name: string) => service.close(assertString(name)));
  handle(CHANNELS.vaultsRemove, async (name: string) => {
    await service.close(assertString(name));
    service.store.remove(name);
  });
  handle(
    CHANNELS.vaultsShare,
    (name: string, recipient: string, label?: string, passphrase?: string) =>
      // a vault that still opens with a master password is given a key of its own first,
      // which cannot happen under an open copy of it
      service.whileClosed(assertString(name), optional(passphrase), async () => {
        await service.store.share(
          name,
          assertString(recipient).trim(),
          optional(label)?.trim() || undefined,
          service.secrets(optional(passphrase))
        );
      })
  );
  handle(CHANNELS.vaultsUnshare, (name: string, ref: string, passphrase?: string, sharedWith?: string[]) =>
    service.whileClosed(assertString(name), optional(passphrase), async () => {
      await service.store.unshare(name, assertString(ref), {
        ...service.secrets(optional(passphrase)),
        // the keys the person was looking at when they asked: nobody else is given the new key
        ...(sharedWith === undefined || sharedWith === null
          ? {}
          : { confirmedRecipients: assertStringArray(sharedWith) }),
      });
    })
  );
  handle(CHANNELS.vaultsExport, (name: string): unknown =>
    exportVault(service, assertString(name), BrowserWindow.getFocusedWindow())
  );
  handle(CHANNELS.vaultsImport, (): unknown =>
    importVault(service, BrowserWindow.getFocusedWindow())
  );
  handle(
    CHANNELS.vaultsRecoverySetup,
    (name: string, shares: number, threshold: number, passphrase?: string) =>
      service.whileClosed(assertString(name), optional(passphrase), () =>
        service.store.setupRecovery(
          name,
          { shares: assertInt(shares, 2, 255), threshold: assertInt(threshold, 2, 255) },
          service.secrets(optional(passphrase))
        )
      )
  );
  handle(CHANNELS.vaultsRecover, async (name: string, shares: string[]) => {
    const recipient = service.recipient() ?? (await service.createIdentity());
    service.store.recover(assertString(name), assertStringArray(shares), recipient, 'me');
  });
  handle(CHANNELS.identityStatus, async () => ({
    recipient: service.recipient(),
    ready: await service.identityReady(),
  }));
  handle(CHANNELS.identityCreate, () => service.createIdentity());
  handle(CHANNELS.identityAdopt, (passphrase: string) => service.adoptIdentity(assertString(passphrase)));

  /**
   * The showing vault, once it is known that deleting `itemId` strands nothing. The check takes
   * a moment, so it is made sure the same vault is still open and showing afterwards.
   */
  const vaultFreeOf = async (itemId: string, field?: string): Promise<Vault> => {
    const vault = service.current();
    const reason = await service.heldSecret(itemId, field);
    if (reason) throw new Error(reason);
    if (service.current() !== vault) throw new Error('the vault changed; try again');
    return vault;
  };

  // ─── items ───
  handle(CHANNELS.itemsList, (options?: { kind?: ItemKind; folderId?: string; trashed?: boolean }) =>
    service.current().listItems(options ?? {})
  );
  handle(CHANNELS.itemsGet, (id: string) => service.current().getItem(assertString(id)));
  handle(CHANNELS.itemsCreate, async (kind: ItemKind, title: string, folderId?: string) => {
    const item = await service.current().createItem(kind, assertString(title), folderId);
    service.scheduleSave();
    return item;
  });
  handle(CHANNELS.itemsRename, async (id: string, title: string) => {
    await service.current().renameItem(assertString(id), assertString(title));
    service.scheduleSave();
  });
  handle(CHANNELS.itemsFavorite, async (id: string, favorite: boolean) => {
    await service.current().setFavorite(assertString(id), Boolean(favorite));
    service.scheduleSave();
  });
  handle(CHANNELS.itemsMove, async (id: string, folderId: string | null) => {
    await service.current().moveToFolder(assertString(id), folderId);
    service.scheduleSave();
  });
  handle(CHANNELS.itemsTrash, async (id: string) => {
    await (await vaultFreeOf(assertString(id))).trashItem(id);
    service.scheduleSave();
  });
  handle(CHANNELS.itemsRestore, async (id: string) => {
    await service.current().restoreItem(assertString(id));
    service.scheduleSave();
  });
  handle(CHANNELS.itemsDestroy, async (id: string) => {
    await (await vaultFreeOf(assertString(id))).deleteItemForever(id, { onlyTrashed: true });
    service.scheduleSave();
  });
  handle(CHANNELS.itemsSearch, (query: string) => service.current().searchItems(assertString(query)));

  // ─── fields ───
  handle(CHANNELS.fieldsList, (itemId: string) => service.current().listFields(assertString(itemId)));
  handle(
    CHANNELS.fieldsSet,
    async (itemId: string, name: string, purpose: FieldPurpose, value: string, concealed?: boolean) => {
      const vault = await vaultFreeOf(assertString(itemId), assertString(name));
      await vault.setField(assertString(itemId), assertString(name), purpose, assertString(value), concealed ?? true);
      service.scheduleSave();
    }
  );
  handle(CHANNELS.fieldsReveal, (itemId: string, name: string) =>
    service.current().revealField(assertString(itemId), assertString(name))
  );
  handle(CHANNELS.fieldsRemove, async (itemId: string, name: string) => {
    const vault = await vaultFreeOf(assertString(itemId), assertString(name));
    await vault.deleteField(assertString(itemId), assertString(name));
    service.scheduleSave();
  });

  // ─── totp ───
  handle(CHANNELS.totpCode, (itemId: string) => service.totpEntry(assertString(itemId)));
  handle(CHANNELS.totpList, () => service.totpList());
  handle(CHANNELS.totpImportUri, async (uri: string) => {
    const parsed = parseOtpauthUri(assertString(uri));
    const title = parsed.issuer ? `${parsed.issuer} (${parsed.label})` : parsed.label;
    const vault = service.current();
    const item = await vault.createItem('totp', title);
    await vault.setField(item.id, 'seed', 'totp_seed', parsed.secret);
    if (parsed.period !== 30) {
      await vault.setField(item.id, 'period', 'text', String(parsed.period), false);
    }
    if (parsed.digits !== 6) {
      await vault.setField(item.id, 'digits', 'text', String(parsed.digits), false);
    }
    service.scheduleSave();
    return item;
  });

  handle(CHANNELS.totpAttach, async (itemId: string, secretOrUri: string) => {
    const vault = service.current();
    const id = assertString(itemId);
    const { secret, period, digits } = parseTotpInput(assertString(secretOrUri));
    if ((await vault.listFields(id)).some((field) => field.name === 'seed')) {
      throw new Error('this item already has a field named "seed"; rename or remove it first');
    }
    // `seed` is the field the vault database reads a code from
    await vault.setField(id, 'seed', 'totp_seed', secret);
    if (period !== 30) await vault.setField(id, 'period', 'text', String(period), false);
    if (digits !== 6) await vault.setField(id, 'digits', 'text', String(digits), false);
    service.scheduleSave();
  });

  // ─── folders / tags / urls ───
  handle(CHANNELS.foldersList, () => service.current().listFolders());
  handle(CHANNELS.foldersCreate, async (name: string, parentId?: string) => {
    const folder = await service.current().createFolder(assertString(name), parentId);
    service.scheduleSave();
    return folder;
  });
  handle(CHANNELS.foldersDelete, async (id: string) => {
    await service.current().deleteFolder(assertString(id));
    service.scheduleSave();
  });
  handle(CHANNELS.tagsList, (itemId?: string) => service.current().listTags(itemId));
  handle(CHANNELS.tagsAdd, async (itemId: string, name: string) => {
    await service.current().tagItem(assertString(itemId), assertString(name));
    service.scheduleSave();
  });
  handle(CHANNELS.tagsRemove, async (itemId: string, name: string) => {
    await service.current().untagItem(assertString(itemId), assertString(name));
    service.scheduleSave();
  });
  handle(CHANNELS.urlsList, (itemId: string) => service.current().listUrls(assertString(itemId)));
  handle(CHANNELS.urlsAdd, async (itemId: string, url: string) => {
    await service.current().addUrl(assertString(itemId), assertString(url));
    service.scheduleSave();
  });

  // ─── backup ───
  handle(CHANNELS.backupCreate, (): unknown =>
    backupVault(service, BrowserWindow.getFocusedWindow())
  );
  handle(CHANNELS.backupRestore, (): unknown =>
    restoreVault(service, BrowserWindow.getFocusedWindow())
  );
  handle(CHANNELS.backupRevealVault, async (): Promise<void> => {
    const file = vaultFilePath();
    // an absent vault has no item to select, so fall back to its folder
    if (existsSync(file)) shell.showItemInFolder(file);
    else await shell.openPath(path.dirname(file));
  });

  // ─── unlocking without the password ───
  handle(CHANNELS.unlockKeyStatus, () => biometricStatus());
  handle(CHANNELS.unlockKeyEnrol, async (passphrase: string) => {
    // prove it opens the vault before promising the user it will
    await service.unlock(assertString(passphrase));
    await enrol(passphrase);
  });
  handle(CHANNELS.unlockKeyForget, () => forgetUnlockKey());
  handle(CHANNELS.unlockKeyUnlock, async (): Promise<boolean> => {
    const passphrase = await unlockSecret('unlock your Decryption vault');
    if (!passphrase) return false;
    await service.unlock(passphrase);
    return true;
  });

  // ─── clipboard ───
  handle(CHANNELS.clipboardCopy, (value: string, seconds?: number) => {
    copyWithTimeout(assertString(value), seconds === undefined ? 30 : assertInt(seconds, 1, 3600));
  });

  // ─── brand icons (bundled, offline) ───
  handle(CHANNELS.iconsLookup, (names: string[]) => lookupBrandIcons(assertStringArray(names)));

  // ─── constructive accounts ───
  const accounts = (): AccountManager => new AccountManager(service.current());
  const credentials = (request: SignInRequest): SignInRequest => ({
    endpoint: assertString(request?.endpoint),
    email: assertString(request?.email),
    password: assertString(request?.password),
  });
  /** A step-up proof only exists on a retry, so every part of it is optional. */
  const proof = (stepUp?: StepUpProof): StepUpProof | undefined =>
    stepUp === undefined
      ? undefined
      : {
        password:
            stepUp.password === undefined ? undefined : assertString(stepUp.password),
        totpCode:
            stepUp.totpCode === undefined ? undefined : assertString(stepUp.totpCode),
      };

  handle(CHANNELS.accountsList, () => accounts().listAccounts());
  handle(CHANNELS.accountsSignIn, async (request: SignInRequest) => {
    const account = await accounts().signIn(credentials(request));
    service.scheduleSave();
    return account;
  });
  handle(CHANNELS.accountsSignUp, async (request: SignInRequest) => {
    const account = await accounts().signUp(credentials(request));
    service.scheduleSave();
    return account;
  });
  handle(CHANNELS.accountsSignOut, async (itemId: string) => {
    await accounts().signOut(assertString(itemId));
    service.scheduleSave();
  });
  handle(CHANNELS.accountsForget, async (itemId: string) => {
    await accounts().forget(assertString(itemId));
    service.scheduleSave();
  });
  handle(CHANNELS.accountsKeys, (accountItemId?: string) =>
    accounts().listApiKeys(accountItemId === undefined ? undefined : assertString(accountItemId))
  );
  handle(
    CHANNELS.accountsCreateKey,
    async (accountItemId: string, request: CreateKeyRequest, stepUp?: StepUpProof) => {
      const days = request?.expiresDays;
      const key = await accounts().createApiKey(
        assertString(accountItemId),
        {
          name: assertString(request?.name),
          expiresIn: days === undefined ? undefined : { days: assertInt(days, 1, 3650) },
          accessLevel:
            request?.accessLevel === undefined ? undefined : assertString(request.accessLevel),
          principalId:
            request?.principalId === undefined ? undefined : assertString(request.principalId),
          orgId: request?.orgId === undefined ? undefined : assertString(request.orgId),
          databaseId:
            request?.databaseId === undefined ? undefined : assertString(request.databaseId),
        },
        proof(stepUp)
      );
      service.scheduleSave();
      return key;
    }
  );
  handle(CHANNELS.accountsRevealKey, (itemId: string) =>
    accounts().revealApiKey(assertString(itemId))
  );
  handle(CHANNELS.accountsRevokeKey, async (itemId: string, stepUp?: StepUpProof) => {
    await accounts().revokeApiKey(assertString(itemId), proof(stepUp));
    service.scheduleSave();
  });
  handle(
    CHANNELS.accountsAssignKeyDatabase,
    async (itemId: string, databaseId: string) => {
      await accounts().assignKeyToDatabase(assertString(itemId), assertString(databaseId));
      service.scheduleSave();
    }
  );
  handle(CHANNELS.accountsPrincipals, (accountItemId: string) =>
    accounts().listPrincipals(assertString(accountItemId))
  );
  handle(
    CHANNELS.accountsCreatePrincipal,
    (accountItemId: string, request: CreatePrincipalRequest, stepUp?: StepUpProof) =>
      accounts().createPrincipal(
        assertString(accountItemId),
        {
          name: assertString(request?.name),
          orgId: request?.orgId === undefined ? undefined : assertString(request.orgId),
          isReadOnly: Boolean(request?.isReadOnly),
          bypassStepUp: Boolean(request?.bypassStepUp),
        },
        proof(stepUp)
      )
  );
  handle(
    CHANNELS.accountsDeletePrincipal,
    async (accountItemId: string, principalId: string, stepUp?: StepUpProof) => {
      await accounts().deletePrincipal(
        assertString(accountItemId),
        assertString(principalId),
        proof(stepUp)
      );
    }
  );
  handle(CHANNELS.accountsLinkTotp, async (accountItemId: string, totpItemId: string) => {
    await accounts().linkTotp(assertString(accountItemId), assertString(totpItemId));
    service.scheduleSave();
  });
  handle(CHANNELS.accountsUnlinkTotp, async (accountItemId: string) => {
    await accounts().unlinkTotp(assertString(accountItemId));
    service.scheduleSave();
  });

  // ─── audit ───
  handle(CHANNELS.auditLog, (itemId?: string) => service.current().auditLog(itemId));

  // ─── agents ───
  // The renderer manages sharing and grants; it can never answer a request or
  // read what was released. Approval happens in a native dialog in main.
  // Only the personal vault is lent from: what a shared vault holds travels to
  // everyone it is shared with, and this choice must stay on this computer.
  handle(CHANNELS.agentsStatus, () => agents.status());
  handle(CHANNELS.agentsSetEnabled, (enabled: boolean) => agents.setEnabled(enabled === true));
  handle(CHANNELS.agentsShared, () => agents.shared());
  handle(CHANNELS.agentsAccess, async (itemId: string) =>
    service.activeName() === DEFAULT_VAULT ? service.personal().agentAccessOf(assertString(itemId)) : null
  );
  // raising an item to "allow" is confirmed in main, in a native dialog: a
  // page that could be scripted must not be able to switch off the asking
  handle(CHANNELS.agentsSetAccess, (itemId: string, access: AgentAccess) =>
    agents.setAccess(assertString(itemId), assertString(access) as AgentAccess)
  );
  handle(CHANNELS.agentsGrants, () => agents.grants());
  handle(CHANNELS.agentsRevoke, (grantId: string) => agents.revoke(assertString(grantId)));
  handle(CHANNELS.agentsRevokeAll, () => agents.revokeAll());
  handle(CHANNELS.agentsActivity, () => agents.activity());

  // ─── sealed drop-in items ───
  handle(CHANNELS.sealedPubkey, (name?: string) => service.sealedPubkey(optional(name)));
  handle(CHANNELS.sealedPolicy, () => service.current().getUnsignedDropPolicy());
  handle(CHANNELS.sealedSetPolicy, async (policy: UnsignedDropPolicy) => {
    const clean = assertString(policy) as UnsignedDropPolicy;
    await service.current().setUnsignedDropPolicy(clean);
    service.scheduleSave();
  });
  handle(CHANNELS.sealedWriters, () => service.current().listTrustedWriters());
  handle(CHANNELS.sealedAddWriter, async (publicKey: string, label: string) => {
    const writer = await service.current().addTrustedWriter(assertString(publicKey), assertString(label));
    service.scheduleSave();
    return writer;
  });
  handle(CHANNELS.sealedRemoveWriter, async (ref: string) => {
    const removed = await service.current().removeTrustedWriter(assertString(ref));
    if (removed) service.scheduleSave();
    return removed;
  });
  handle(CHANNELS.sealedPending, () => service.current().listPendingSealedItems());
  handle(CHANNELS.sealedApprove, async (id: string) => {
    const result = await service.current().approvePendingSealedItem(assertString(id));
    service.scheduleSave();
    return result.item;
  });
  handle(CHANNELS.sealedReject, async (id: string) => {
    await service.current().rejectPendingSealedItem(assertString(id));
    service.scheduleSave();
  });
  handle(CHANNELS.sealedRotateKey, () => service.rotateSealKey());
  handle(CHANNELS.sealedDrain, async () => {
    const report = await service.drainSealed();
    return {
      absorbed: report.absorbed.length,
      pending: report.pending.length,
      rejected: report.rejected.length,
    };
  });

  // ─── crypto workbench (stateless, works while locked) ───
  handle(CHANNELS.wbCreateWallet, (networks: string[], words: number) => {
    const wordCount = WORD_COUNTS.includes(words as WordCount) ? (words as WordCount) : 24;
    return createWallet(assertStringArray(networks), wordCount);
  });
  handle(CHANNELS.wbDeriveAccounts, (mnemonic: string, networks: string[]) =>
    deriveAccounts(assertString(mnemonic), assertStringArray(networks))
  );
  handle(CHANNELS.wbEncryptText, (plaintext: string, passphrase: string) =>
    encryptToString(assertString(plaintext), assertString(passphrase))
  );
  handle(CHANNELS.wbDecryptText, (armored: string, passphrase: string) =>
    decryptFromString(assertString(armored), assertString(passphrase))
  );
  handle(CHANNELS.wbLegacyDecrypt, (ciphertext: string, salt: string) =>
    legacyDecrypt(assertString(salt), assertString(ciphertext))
  );
  handle(CHANNELS.wbShamirSplit, (secret: string, shares: number, threshold: number) =>
    splitToStrings(assertString(secret), {
      shares: assertInt(shares, 2, 255),
      threshold: assertInt(threshold, 2, 255),
    })
  );
  handle(CHANNELS.wbShamirCombine, (shares: string[]) =>
    combineToString(assertStringArray(shares))
  );
};

const assertString = (value: unknown): string => {
  if (typeof value !== 'string') throw new Error('expected a string');
  return value;
};

const assertStringArray = (value: unknown): string[] => {
  if (!Array.isArray(value) || value.some((v) => typeof v !== 'string')) {
    throw new Error('expected an array of strings');
  }
  return value as string[];
};

const assertInt = (value: unknown, min: number, max: number): number => {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new Error(`expected an integer between ${min} and ${max}`);
  }
  return value;
};
