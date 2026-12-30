import { Alert, AlertDescription, AlertTitle } from '@constructive-io/ui/alert';
import { Button } from '@constructive-io/ui/button';
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@constructive-io/ui/field';
import { PasswordStrengthField } from '@constructive-io/ui/form-field-variants';
import { Input } from '@constructive-io/ui/input';
import { Spinner } from '@constructive-io/ui/spinner';
import { Fingerprint } from 'lucide-react';
import { FormEvent, useCallback, useEffect, useState } from 'react';

import type { BiometricStatus } from '../../../shared/api';
import { dcrypt } from '../lib/ipc';

const focusMasterPassword = (node: HTMLDivElement | null) =>
  node?.querySelector<HTMLInputElement>('#master')?.focus();

/**
 * The unlock controls that sit on the vault doors. The dcrypt mark behind them
 * belongs to the doors, and doubles as the loader while the key is derived.
 */
export const UnlockScreen = ({
  onUnlocked,
  onWorkingChange
}: {
  onUnlocked: () => void;
  /** Lets the doors animate their mark while we are busy. */
  onWorkingChange?: (working: boolean) => void;
}) => {
  const [passphrase, setPassphrase] = useState('');
  const [confirm, setConfirm] = useState('');
  const [exists, setExists] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [restoring, setRestoring] = useState(false);
  const [restored, setRestored] = useState(false);
  const [unlockKey, setUnlockKey] = useState<BiometricStatus | null>(null);

  useEffect(() => {
    void dcrypt.vault.status().then((status) => setExists(status.exists));
  }, []);

  const useRemembered = useCallback(async () => {
    setError('');
    setBusy(true);
    try {
      if (await dcrypt.unlockKey.unlock()) onUnlocked();
      else setBusy(false);
    } catch (err) {
      // a cancelled prompt is a choice, not a failure: fall back to the field
      const text = err instanceof Error ? err.message : String(err);
      if (!/cancel/i.test(text)) setError(text);
      setBusy(false);
    }
  }, [onUnlocked]);

  useEffect(() => {
    if (exists !== true || unlockKey !== null) return;
    void dcrypt.unlockKey.status().then((status) => {
      setUnlockKey(status);
      // offering the fingerprint the moment the doors appear is the whole point
      if (status.enrolled && status.biometric) void useRemembered();
    });
  }, [exists, unlockKey, useRemembered]);

  useEffect(() => onWorkingChange?.(busy), [busy, onWorkingChange]);

  const creating = exists === false;

  const openBackup = async () => {
    setRestoring(true);
    setError('');
    try {
      const result = await dcrypt.backup.restore();
      if (result.path) {
        setExists(true);
        setPassphrase('');
        setConfirm('');
        setRestored(true);
      }
    } catch {
      setError('Could not open this backup. Choose an encrypted Decryption personal-vault backup.');
    } finally {
      setRestoring(false);
    }
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError('');
    if (!passphrase) return;
    if (creating) {
      if (passphrase.length < 8) {
        setError('Choose a master password of at least 8 characters.');
        return;
      }
      if (passphrase !== confirm) {
        setError('The passwords do not match.');
        return;
      }
    }
    setBusy(true);
    try {
      await dcrypt.vault.unlock(passphrase);
      setPassphrase('');
      setConfirm('');
      onUnlocked();
    } catch (err) {
      setError(
        err instanceof Error && /passphrase/i.test(err.message)
          ? 'Wrong master password.'
          : `Could not unlock: ${err instanceof Error ? err.message : String(err)}`
      );
      setBusy(false);
    }
  };

  if (busy) {
    return (
      <div className="flex flex-col items-center gap-2 py-2 text-center" role="status">
        <Spinner className="size-5 text-primary" />
        <p className="font-semibold">
          {creating ? 'Preparing your vault…' : 'Unlocking your vault…'}
        </p>
        <p className="text-sm leading-relaxed text-muted-foreground">
          {creating
            ? 'Your passwords and codes will be encrypted on this device. First setup takes a moment.'
            : 'Opening your encrypted vault.'}
        </p>
      </div>
    );
  }

  return (
    <form className="flex w-full flex-col gap-3" onSubmit={submit}>
      <div className="space-y-1 text-center">
        <h1 className="font-semibold">{creating ? 'Create your vault' : 'Unlock Decryption'}</h1>
        <p className="text-sm text-muted-foreground">
          {creating
            ? 'Pick a master password. It never leaves this device and cannot be recovered.'
            : 'Everything stays on this device, sealed under your master password.'}
        </p>
        {creating && (
          <p className="text-xs text-muted-foreground">
            You start with a personal vault. Add more vaults any time.
          </p>
        )}
      </div>
      {restored && (
        <Alert role="status">
          <AlertDescription>
            Backup ready. Unlock with the master password used for that backup.
          </AlertDescription>
        </Alert>
      )}
      <FieldGroup className="gap-3">
        <Field ref={creating ? focusMasterPassword : undefined}>
          <FieldLabel htmlFor="master">Master password</FieldLabel>
          {creating ? (
            <PasswordStrengthField
              id="master"
              value={passphrase}
              onChange={setPassphrase}
              showRequirements={false}
              disabled={restoring}
            />
          ) : (
            <Input
              id="master"
              type="password"
              autoFocus
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              disabled={exists === null || restoring}
            />
          )}
          {creating && <FieldDescription>At least 8 characters.</FieldDescription>}
        </Field>
        {creating && (
          <Field>
            <FieldLabel htmlFor="confirm">Confirm password</FieldLabel>
            <Input
              id="confirm"
              type="password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
            />
          </Field>
        )}
      </FieldGroup>
      {error && (
        <Alert variant="destructive">
          <AlertTitle>{creating ? 'Cannot create vault' : 'Cannot unlock'}</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      <Button type="submit" disabled={!passphrase || exists === null || restoring}>
        {creating ? 'Create vault' : 'Unlock'}
      </Button>
      {creating && (
        <Button
          type="button"
          variant="outline"
          disabled={restoring}
          onClick={() => void openBackup()}
        >
          {restoring ? 'Opening backup…' : 'Open a Decryption backup…'}
        </Button>
      )}
      {unlockKey?.enrolled && (
        <Button type="button" variant="outline" onClick={() => void useRemembered()}>
          <Fingerprint className="size-4" />
          {unlockKey.biometric ? 'Unlock with Touch ID' : `Unlock with ${unlockKey.store}`}
        </Button>
      )}
    </form>
  );
};
