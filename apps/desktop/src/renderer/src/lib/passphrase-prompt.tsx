import { Button } from '@constructive-io/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogTitle,
} from '@constructive-io/ui/dialog';
import { Input } from '@constructive-io/ui/input';
import { FormEvent, ReactNode, useCallback, useState } from 'react';
import { toast } from 'sonner';

const NEEDS = /needs-passphrase:([a-z0-9-]+)/;

export const errorText = (err: unknown): string => {
  const text = err instanceof Error ? err.message : String(err);
  // Electron prefixes what the main process threw with the channel it came through
  return text.replace(/^Error invoking remote method '[^']+': (Error: )?/, '');
};

interface Pending {
  vault: string;
  run: (passphrase?: string) => Promise<void>;
}

/**
 * Runs something that may turn out to need a vault's own passphrase: it is
 * tried without one, and only if the main process asks is the user asked.
 */
export const usePassphrasePrompt = (): {
  attempt: (run: (passphrase?: string) => Promise<void>) => Promise<void>;
  prompt: ReactNode;
} => {
  const [pending, setPending] = useState<Pending | null>(null);
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);

  const attempt = useCallback(async (run: Pending['run']) => {
    try {
      await run();
    } catch (err) {
      const needs = NEEDS.exec(errorText(err));
      if (needs) setPending({ vault: needs[1], run });
      else toast.error(errorText(err));
    }
  }, []);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!pending || !value) return;
    setBusy(true);
    try {
      await pending.run(value);
      setPending(null);
      setValue('');
    } catch (err) {
      toast.error(/passphrase/i.test(errorText(err)) ? 'Wrong passphrase.' : errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const prompt = (
    <Dialog
      open={pending !== null}
      onOpenChange={(open) => {
        if (!open) {
          setPending(null);
          setValue('');
        }
      }}
    >
      <DialogContent>
        <form onSubmit={submit}>
          <DialogHeader>
            <DialogTitle>Passphrase for “{pending?.vault}”</DialogTitle>
            <DialogDescription>This vault has a passphrase of its own.</DialogDescription>
          </DialogHeader>
          <DialogPanel>
            <Input
              type="password"
              autoFocus
              placeholder="Passphrase"
              value={value}
              onChange={(e) => setValue(e.target.value)}
            />
          </DialogPanel>
          <DialogFooter>
            <Button type="submit" disabled={!value || busy}>
              Open
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );

  return { attempt, prompt };
};
