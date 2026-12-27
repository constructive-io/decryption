import { Badge } from '@constructive-io/ui/badge';
import { Button } from '@constructive-io/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle
} from '@constructive-io/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogTitle
} from '@constructive-io/ui/dialog';
import { Input } from '@constructive-io/ui/input';
import { Label } from '@constructive-io/ui/label';
import { Progress } from '@constructive-io/ui/progress';
import { ArrowRight, Copy, FileUp, Plus } from 'lucide-react';
import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { toast } from 'sonner';

import type { TotpEntry, VaultItem } from '../../../shared/api';
import { formatOtpauthUri } from '../../../shared/otpauth';
import { parseTotpJsonExport } from '../../../shared/totp-import';
import { BrandGlyph, useBrandIcons } from '../components/BrandGlyph';
import { copyWithTimeout, dcrypt } from '../lib/ipc';

export const TotpScreen = ({
  holdDialog,
  onOpenItem,
  onVaultChanged,
  onViewLogins,
  vaultRevision
}: {
  holdDialog?: () => () => void;
  onOpenItem: (item: VaultItem) => void;
  onVaultChanged: () => void;
  onViewLogins: () => void;
  vaultRevision: number;
}) => {
  const [entries, setEntries] = useState<TotpEntry[]>([]);
  const [showImport, setShowImport] = useState(false);
  const [uri, setUri] = useState('');
  const [busy, setBusy] = useState(false);
  const [importedCount, setImportedCount] = useState<number | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const [showAdd, setShowAdd] = useState(false);
  const [name, setName] = useState('');
  const [secret, setSecret] = useState('');
  const [digits, setDigits] = useState('6');
  const [period, setPeriod] = useState('30');
  const icons = useBrandIcons(entries.map((entry) => entry.item.title));
  const dialogOpen = showAdd || showImport;

  useLayoutEffect(() => {
    if (dialogOpen) return holdDialog?.();
  }, [dialogOpen, holdDialog]);

  useEffect(() => {
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      try {
        const next = await dcrypt.totp.list();
        if (!stopped) setEntries(next);
      } catch {
        // vault locked mid-refresh
      }
      if (!stopped) timer = setTimeout(() => void tick(), 1000);
    };
    void tick();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [vaultRevision]);

  const importUri = async () => {
    setBusy(true);
    try {
      const item = await dcrypt.totp.importUri(uri.trim());
      onVaultChanged();
      toast.success(`Imported "${item.title}"`);
      setImportedCount(1);
      setUri('');
      setShowImport(false);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const addCode = async () => {
    setBusy(true);
    try {
      await dcrypt.totp.importUri(
        formatOtpauthUri({
          label: name.trim(),
          secret: secret.toUpperCase().replace(/\s+/g, ''),
          digits: Number(digits),
          period: Number(period),
          algorithm: 'SHA1'
        })
      );
      onVaultChanged();
      toast.success(`Added "${name.trim()}"`);
      setName('');
      setSecret('');
      setDigits('6');
      setPeriod('30');
      setShowAdd(false);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const importJsonFile = async (file: File) => {
    setBusy(true);
    try {
      const parsed = parseTotpJsonExport(await file.text());
      let imported = 0;
      const failures: string[] = [];
      for (const entry of parsed) {
        try {
          await dcrypt.totp.importUri(entry.uri);
          imported += 1;
        } catch (err) {
          failures.push(`${entry.name}: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
      if (imported) {
        onVaultChanged();
        setImportedCount(imported);
        toast.success(
          `Imported ${imported} one-time code${imported === 1 ? '' : 's'}. No passwords were imported.`
        );
        setShowImport(false);
      } else if (!parsed.length) {
        toast.info('This file contains no one-time codes. Nothing was imported.');
      }
      for (const failure of failures) toast.error(failure);
    } catch {
      toast.error(
        'Could not import this authenticator file. Use a JSON array of code names and setup keys or otpauth links. Password-manager exports are not supported here.'
      );
    } finally {
      setBusy(false);
      if (fileInput.current) fileInput.current.value = '';
    }
  };

  return (
    <div className="flex h-full flex-col gap-4 overflow-y-auto p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">One-time codes</h2>
          <p className="text-sm text-muted-foreground">
            Codes for signing in. A standalone code does not contain a password.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            ref={fileInput}
            type="file"
            accept=".json,application/json"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) void importJsonFile(file);
            }}
          />
          <Button variant="outline" disabled={busy} onClick={() => setShowImport(true)}>
            <FileUp className="size-4" /> Import authenticator codes
          </Button>
          <Button onClick={() => setShowAdd(true)}>
            <Plus className="size-4" /> Add code
          </Button>
        </div>
      </div>

      {importedCount !== null && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/40 p-4 text-sm"
        >
          <p>
            {importedCount} one-time code{importedCount === 1 ? '' : 's'} imported. No passwords
            were imported.
          </p>
          <Button variant="outline" size="sm" onClick={onViewLogins}>
            Go to passwords <ArrowRight className="size-4" />
          </Button>
        </div>
      )}
      <Button variant="link" className="self-start p-0" onClick={onViewLogins}>
        Looking for a saved password? Go to Passwords &amp; logins
      </Button>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
        {entries.map((entry) => (
          <Card key={entry.item.id}>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-base">
                <BrandGlyph name={entry.item.title} icon={icons[entry.item.title]} />
                {entry.item.title}
              </CardTitle>
              <CardDescription className="flex flex-wrap items-center gap-2">
                <Badge variant="outline">
                  {entry.item.kind === 'login'
                    ? 'Part of a login'
                    : entry.item.kind === 'totp'
                      ? 'Code only'
                      : 'Part of an item'}
                </Badge>
                Refreshes every {entry.period}s
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              <div className="flex items-center justify-between">
                <span className="font-mono text-3xl tracking-widest">
                  {entry.code.slice(0, 3)} {entry.code.slice(3)}
                </span>
                <Button
                  variant="ghost"
                  size="icon"
                  onClick={() => {
                    copyWithTimeout(entry.code);
                    toast.success('Code copied — clipboard clears in 30s');
                  }}
                  aria-label={`Copy code for ${entry.item.title}`}
                >
                  <Copy className="size-4" />
                </Button>
              </div>
              <Progress value={(entry.remaining / entry.period) * 100} />
              <Button
                variant="outline"
                size="sm"
                className="mt-1 self-start"
                onClick={() => onOpenItem(entry.item)}
              >
                {entry.item.kind === 'login' ? 'Open login' : 'Open item'}{' '}
                <ArrowRight className="size-4" />
              </Button>
            </CardContent>
          </Card>
        ))}
        {!entries.length && (
          <Card className="border-dashed">
            <CardContent className="flex h-32 items-center justify-center text-sm text-muted-foreground">
              Add a code or import authenticator codes. Saved passwords are in Passwords &amp;
              logins.
            </CardContent>
          </Card>
        )}
      </div>

      <Dialog open={showAdd} onOpenChange={setShowAdd}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Add a one-time code</DialogTitle>
            <DialogDescription>
              Enter the base32 secret a site shows next to its QR code.
            </DialogDescription>
          </DialogHeader>
          <DialogPanel className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="totp-name">Name</Label>
              <Input
                id="totp-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="GitHub"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="totp-secret">Secret</Label>
              <Input
                id="totp-secret"
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="JBSWY3DPEHPK3PXP"
                className="font-mono"
              />
            </div>
            <div className="flex gap-3">
              <div className="flex flex-1 flex-col gap-1.5">
                <Label htmlFor="totp-digits">Digits</Label>
                <Input
                  id="totp-digits"
                  type="number"
                  min={6}
                  max={8}
                  value={digits}
                  onChange={(e) => setDigits(e.target.value)}
                />
              </div>
              <div className="flex flex-1 flex-col gap-1.5">
                <Label htmlFor="totp-period">Period (seconds)</Label>
                <Input
                  id="totp-period"
                  type="number"
                  min={1}
                  value={period}
                  onChange={(e) => setPeriod(e.target.value)}
                />
              </div>
            </div>
          </DialogPanel>
          <DialogFooter>
            <Button variant="outline" onClick={() => setShowAdd(false)} disabled={busy}>
              Cancel
            </Button>
            <Button onClick={addCode} disabled={busy || !name.trim() || !secret.trim()}>
              {busy ? 'Adding…' : 'Add'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={showImport} onOpenChange={setShowImport}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Import authenticator codes</DialogTitle>
            <DialogDescription>
              Imports one-time codes only, not passwords. For an encrypted Decryption vault, use Vaults
              &amp; sharing.
            </DialogDescription>
          </DialogHeader>
          <DialogPanel className="flex flex-col gap-3">
            <p className="text-sm text-muted-foreground">
              Choose a JSON array of entries with a name and secret (setup key), or an otpauth link.
              Password-manager exports are not supported here.
            </p>
            <Button variant="outline" disabled={busy} onClick={() => fileInput.current?.click()}>
              <FileUp className="size-4" />
              {busy ? 'Importing…' : 'Choose authenticator JSON file'}
            </Button>
            <Label htmlFor="otpauth-uri">Or paste a single setup link (otpauth://)</Label>
            <Input
              id="otpauth-uri"
              value={uri}
              onChange={(e) => setUri(e.target.value)}
              placeholder="otpauth://totp/Example:me?secret=..."
              className="font-mono"
            />
          </DialogPanel>
          <DialogFooter>
            <Button variant="outline" onClick={() => setShowImport(false)} disabled={busy}>
              Cancel
            </Button>
            <Button onClick={importUri} disabled={busy || !uri.trim()}>
              {busy ? 'Importing…' : 'Import'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
};
