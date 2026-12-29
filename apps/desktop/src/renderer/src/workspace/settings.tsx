import { Button } from '@constructive-io/ui/button';
import {
  Dialog,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle
} from '@constructive-io/ui/dialog';
import { Field, FieldGroup, FieldLabel } from '@constructive-io/ui/field';
import { Input } from '@constructive-io/ui/input';
import {
  SectionHeading,
  SettingsGroup,
  SettingsRow
} from '@constructive-workspace/chrome/settings';
import { useEffect, useState } from 'react';
import { toast } from 'sonner';

import type { BiometricStatus } from '../../../shared/api';
import { dcrypt } from '../lib/ipc';
import { errorText } from '../lib/passphrase-prompt';
import { useDecryptionApp } from './context';

const ERASE_PHRASE = 'ERASE';

const useVaultFile = () => {
  const [file, setFile] = useState('');
  useEffect(() => {
    void dcrypt.vault
      .status()
      .then((status) => setFile(status.file))
      .catch((err) => toast.error(errorText(err)));
  }, []);
  return file;
};

const useSettingsAction = () => {
  const [busy, setBusy] = useState(false);
  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    try {
      await action();
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy(false);
    }
  };
  return { busy, run };
};

export const VaultSettings = () => {
  const { onLocked } = useDecryptionApp();
  const file = useVaultFile();
  const { busy, run } = useSettingsAction();
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [unlockKey, setUnlockKey] = useState<BiometricStatus | null>(null);
  const [remember, setRemember] = useState('');

  useEffect(() => {
    void dcrypt.unlockKey
      .status()
      .then(setUnlockKey)
      .catch((err) => toast.error(errorText(err)));
  }, []);

  const enrol = () =>
    run(async () => {
      try {
        await dcrypt.unlockKey.enrol(remember);
      } catch (err) {
        if (/passphrase/i.test(errorText(err)))
          throw new Error('That is not your master password.', { cause: err });
        throw err;
      }
      setRemember('');
      setUnlockKey(await dcrypt.unlockKey.status());
      toast.success('This machine will remember your master password');
    });

  const forgetUnlockKey = () =>
    run(async () => {
      await dcrypt.unlockKey.forget();
      setUnlockKey(await dcrypt.unlockKey.status());
      toast.success('Forgotten — the master password is needed again');
    });

  const changePassphrase = () => {
    if (next.length < 8) {
      toast.error('Choose a master password of at least 8 characters.');
      return;
    }
    if (next !== confirm) {
      toast.error('The passwords do not match.');
      return;
    }
    void run(async () => {
      await dcrypt.vault.changePassphrase(next);
      toast.success('Master password changed. Unlock again with the new password.');
      setNext('');
      setConfirm('');
      await dcrypt.vault.lock();
      onLocked();
    });
  };

  const folderWord = navigator.userAgent.includes('Mac')
    ? 'Finder'
    : navigator.userAgent.includes('Windows')
      ? 'Explorer'
      : 'file manager';

  return (
    <div className="space-y-6">
      <SectionHeading
        title="Vault"
        description="Manage local storage and how this device unlocks your vault."
      />
      <SettingsGroup title="Personal vault storage">
        <SettingsRow
          title="Vault file"
          description={
            <>
              Your personal vault is encrypted on this device. Other vaults have their own files.
              There is no automatic cloud copy.
              {file && <code className="mt-1 block break-all">{file}</code>}
            </>
          }
        >
          <Button
            variant="outline"
            size="sm"
            disabled={!file}
            onClick={() =>
              void run(async () => {
                await dcrypt.backup.revealVault();
              })
            }
          >
            Show in {folderWord}
          </Button>
        </SettingsRow>
      </SettingsGroup>
      {unlockKey?.available && (
        <SettingsGroup title="Device unlock">
          <SettingsRow
            title={unlockKey.biometric ? 'Touch ID' : `Unlock with ${unlockKey.store}`}
            description={
              `Your master password is kept in ${unlockKey.store}${unlockKey.biometric ? ' and released by your fingerprint' : ''}. ` +
              'The vault file is unchanged: on another machine, or after forgetting it here, only the password opens it.'
            }
          >
            {unlockKey.enrolled && (
              <Button variant="outline" size="sm" onClick={forgetUnlockKey} disabled={busy}>
                Forget it on this machine
              </Button>
            )}
          </SettingsRow>
          {!unlockKey.enrolled && (
            <FieldGroup className="max-w-md items-start gap-3 py-2.5">
              <Field>
                <FieldLabel htmlFor="remember-pass">Confirm your master password</FieldLabel>
                <Input
                  id="remember-pass"
                  type="password"
                  autoComplete="current-password"
                  value={remember}
                  onChange={(event) => setRemember(event.target.value)}
                />
              </Field>
              <Button size="sm" onClick={enrol} disabled={busy || !remember}>
                {unlockKey.biometric ? 'Unlock with Touch ID' : 'Remember it'}
              </Button>
            </FieldGroup>
          )}
        </SettingsGroup>
      )}
      <SettingsGroup title="Master password">
        <SettingsRow
          title="Change master password"
          description="Changing it re-encrypts every stored value and the vault file itself."
        />
        <FieldGroup className="max-w-md items-start gap-3 py-2.5">
          <Field>
            <FieldLabel htmlFor="next-pass">New master password</FieldLabel>
            <Input
              id="next-pass"
              type="password"
              autoComplete="new-password"
              value={next}
              onChange={(event) => setNext(event.target.value)}
            />
          </Field>
          <Field>
            <FieldLabel htmlFor="confirm-pass">Confirm new master password</FieldLabel>
            <Input
              id="confirm-pass"
              type="password"
              autoComplete="new-password"
              value={confirm}
              onChange={(event) => setConfirm(event.target.value)}
            />
          </Field>
          <Button size="sm" onClick={changePassphrase} disabled={busy || !next || !confirm}>
            Change master password
          </Button>
        </FieldGroup>
      </SettingsGroup>
    </div>
  );
};

export const BackupSettings = () => {
  const { onLocked } = useDecryptionApp();
  const { busy, run } = useSettingsAction();

  const backUp = () =>
    run(async () => {
      const { path } = await dcrypt.backup.create();
      if (path) toast.success(`Encrypted backup saved to ${path}`);
    });

  const restore = () =>
    run(async () => {
      const { path } = await dcrypt.backup.restore();
      if (!path) return;
      toast.success('Vault restored. Unlock with that backup’s master password.');
      onLocked();
    });

  return (
    <div className="space-y-6">
      <SectionHeading
        title="Backup"
        description="Encrypted backups cover your personal vault only. For other vaults, use Export file in Vaults & sharing."
      />
      <SettingsGroup title="Personal vault backup" divided>
        <SettingsRow
          title="Create encrypted backup"
          description="Your backup stays sealed with your master password."
        >
          <Button size="sm" onClick={backUp} disabled={busy}>
            Back up personal vault…
          </Button>
        </SettingsRow>
        <SettingsRow
          title="Restore encrypted backup"
          description="Restoring locks Decryption and replaces only the personal vault. The file it replaces is kept alongside it. Unlock with the master password used to make the backup."
        >
          <Button variant="outline" size="sm" onClick={restore} disabled={busy}>
            Restore personal vault…
          </Button>
        </SettingsRow>
      </SettingsGroup>
    </div>
  );
};

export const DangerSettings = () => {
  const { onLocked } = useDecryptionApp();
  const file = useVaultFile();
  const { busy, run } = useSettingsAction();
  const [eraseOpen, setEraseOpen] = useState(false);
  const [erasePhrase, setErasePhrase] = useState('');

  const rebuild = () =>
    run(async () => {
      const report = await dcrypt.vault.rebuild();
      const rows = Object.values(report.copied).reduce((sum, count) => sum + count, 0);
      toast.success(
        `Database rebuilt: ${report.tables} tables deployed, ${rows} rows carried over ` +
          `(${report.copied.items ?? 0} items).`
      );
    });

  const changeEraseDialog = (open: boolean) => {
    setEraseOpen(open);
    if (!open) setErasePhrase('');
  };

  const eraseAll = () => {
    if (erasePhrase !== ERASE_PHRASE) return;
    void run(async () => {
      await dcrypt.vault.eraseAll();
      changeEraseDialog(false);
      onLocked();
    });
  };

  return (
    <div className="space-y-6">
      <SectionHeading
        title="Danger zone"
        description="Rebuild your vault database or erase local Decryption data."
      />
      <SettingsGroup title="Maintenance" divided>
        <SettingsRow
          title="Rebuild database"
          description="Deploys a fresh local database and moves your items, folders, tags and codes across without decrypting the stored values."
        >
          <Button variant="outline" size="sm" onClick={rebuild} disabled={busy}>
            Rebuild database
          </Button>
        </SettingsRow>
        <SettingsRow
          title="Erase all data"
          description="Permanently deletes your vaults, stored passwords and codes, keychain entry and identity file. Only a backup you already made can restore your data."
        >
          <Button
            variant="destructive"
            size="sm"
            onClick={() => setEraseOpen(true)}
            disabled={busy}
          >
            Erase all data…
          </Button>
        </SettingsRow>
      </SettingsGroup>
      <Dialog open={eraseOpen} onOpenChange={changeEraseDialog}>
        <DialogPopup className="max-w-md">
          <DialogHeader>
            <DialogTitle>Erase all data?</DialogTitle>
            <DialogDescription>
              This permanently deletes {file || 'your vault'} and every other Decryption file on
              this device. It cannot be undone.
            </DialogDescription>
          </DialogHeader>
          <DialogPanel className="flex flex-col gap-2">
            <FieldLabel htmlFor="erase-phrase">Type {ERASE_PHRASE} to confirm</FieldLabel>
            <Input
              id="erase-phrase"
              value={erasePhrase}
              onChange={(event) => setErasePhrase(event.target.value)}
              autoComplete="off"
            />
          </DialogPanel>
          <DialogFooter>
            <Button variant="outline" onClick={() => changeEraseDialog(false)} disabled={busy}>
              Cancel
            </Button>
            <Button
              variant="destructive"
              onClick={eraseAll}
              disabled={busy || erasePhrase !== ERASE_PHRASE}
            >
              {busy ? 'Erasing…' : 'Erase everything'}
            </Button>
          </DialogFooter>
        </DialogPopup>
      </Dialog>
    </div>
  );
};
