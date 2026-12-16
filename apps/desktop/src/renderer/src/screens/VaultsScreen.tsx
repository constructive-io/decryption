import { Badge } from '@constructive-io/ui/badge';
import { Button } from '@constructive-io/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@constructive-io/ui/card';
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
import { Label } from '@constructive-io/ui/label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@constructive-io/ui/select';
import { Textarea } from '@constructive-io/ui/textarea';
import { Copy, Download, Trash2, Upload, UserPlus, X } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { toast } from 'sonner';

import type {
  IdentityStatus,
  NewVaultUnlock,
  VaultInfo,
} from '../../../shared/api';
import { copyWithTimeout, dcrypt } from '../lib/ipc';
import { errorText, usePassphrasePrompt } from '../lib/passphrase-prompt';

const UNLOCK_CHOICES: { value: NewVaultUnlock; label: string; hint: string }[] =
  [
    {
      value: 'main',
      label: 'Opens with dcrypt',
      hint: 'Nothing extra to type: it opens whenever your personal vault is open.',
    },
    {
      value: 'key',
      label: 'My key (shareable)',
      hint: 'Opens with your personal key. Add teammates’ keys to share it; nobody shares a password.',
    },
    {
      value: 'passphrase',
      label: 'Its own passphrase',
      hint: 'A separate passphrase you type when you open it.',
    },
  ];

const HOW: Record<VaultInfo['unlock'][number], string> = {
  master: 'your master password',
  vault: 'your personal vault',
  recipient: 'personal keys',
  passphrase: 'its own passphrase',
};

/** `Opens with your personal vault or personal keys`. */
export const describeUnlock = (vault: VaultInfo): string =>
  `Opens with ${vault.unlock.map((type) => HOW[type]).join(' or ')}`;

const BREAK_GLASS = 'break-glass';

export const VaultsScreen = ({ onChanged }: { onChanged: () => void }) => {
  const [vaults, setVaults] = useState<VaultInfo[]>([]);
  const [identity, setIdentity] = useState<IdentityStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [name, setName] = useState('');
  const [unlock, setUnlock] = useState<NewVaultUnlock>('main');
  const [passphrase, setPassphrase] = useState('');
  const [keyPassphrase, setKeyPassphrase] = useState('');
  const [shares, setShares] = useState<{
    vault: string;
    threshold: number;
    shares: string[];
  } | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const { attempt, prompt } = usePassphrasePrompt();
  const wantedName = name.trim().toLowerCase();
  const nameError = !wantedName
    ? ''
    : !/^[a-z0-9][a-z0-9-]{0,62}$/.test(wantedName)
      ? 'Use 1–63 letters, numbers or dashes; start with a letter or number.'
      : wantedName === 'vault' ||
          vaults.some((vault) => vault.name === wantedName)
        ? 'That vault name is already in use or reserved.'
        : '';

  const refresh = useCallback(async () => {
    setVaults(await dcrypt.vaults.list());
    setIdentity(await dcrypt.identity.status());
    onChanged();
  }, [onChanged]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  /** Runs one action with the buttons disabled, then shows what changed. */
  const act = async (
    run: (passphrase?: string) => Promise<void>,
    done?: string
  ) => {
    setBusy(true);
    await attempt(async (typed) => {
      await run(typed);
      if (done) toast.success(done);
      await refresh();
    });
    setBusy(false);
  };

  const create = () => {
    const wanted = name.trim().toLowerCase();
    if (!wanted || nameError) return;
    if (unlock === 'passphrase' && passphrase.length < 8) {
      toast.error('Choose a passphrase of at least 8 characters.');
      return;
    }
    void act(async () => {
      await dcrypt.vaults.create(
        wanted,
        unlock,
        unlock === 'passphrase' ? passphrase : undefined
      );
      await dcrypt.vaults.select(
        wanted,
        unlock === 'passphrase' ? passphrase : undefined
      );
      setName('');
      setPassphrase('');
    }, `Vault “${wanted}” created`);
  };

  const importFile = () =>
    act(async () => {
      const imported = await dcrypt.vaults.importFile();
      if (imported) toast.success(`Imported as “${imported}”`);
    });

  const exportFile = (vault: string) =>
    act(async () => {
      const { path } = await dcrypt.vaults.exportFile(vault);
      if (path) toast.success(`Saved to ${path}. It is still encrypted.`);
    });

  return (
    <div className="flex h-full flex-col gap-4 overflow-y-auto p-6">
      <div className="flex items-center justify-between">
        <h2 className="text-xl font-semibold">Vaults &amp; sharing</h2>
        <Button
          variant="outline"
          className="gap-2"
          disabled={busy}
          onClick={() => void importFile()}
        >
          <Upload className="size-4" />
          Import a vault file
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Your key</CardTitle>
          <CardDescription>
            Give this to a teammate so they can share a vault with you. It is
            safe to send: it can only lock things for you, never open them.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {identity?.recipient ? (
            <div className="flex items-center gap-2">
              <Input
                readOnly
                value={identity.recipient}
                className="font-mono text-xs"
              />
              <Button
                variant="outline"
                size="icon"
                aria-label="Copy your key"
                onClick={() => {
                  copyWithTimeout(identity.recipient ?? '', 300);
                  toast.success('Key copied');
                }}
              >
                <Copy className="size-4" />
              </Button>
            </div>
          ) : (
            <Button
              className="self-start"
              disabled={busy}
              onClick={() =>
                void act(
                  async () => void (await dcrypt.identity.create()),
                  'Your key is ready'
                )
              }
            >
              Create my key
            </Button>
          )}
          {identity?.recipient && !identity.ready && (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="key-passphrase">
                This key was made with the dcrypt command line. Type its
                passphrase once and dcrypt keeps it in your personal vault.
              </Label>
              <div className="flex gap-2">
                <Input
                  id="key-passphrase"
                  type="password"
                  placeholder="Key passphrase"
                  value={keyPassphrase}
                  onChange={(e) => setKeyPassphrase(e.target.value)}
                />
                <Button
                  disabled={busy || !keyPassphrase}
                  onClick={() =>
                    void act(async () => {
                      await dcrypt.identity.adopt(keyPassphrase);
                      setKeyPassphrase('');
                    }, 'Key unlocked')
                  }
                >
                  Unlock key
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {vaults.map((vault) => (
        <VaultCard
          key={vault.name}
          vault={vault}
          busy={busy}
          act={act}
          onExport={() => void exportFile(vault.name)}
          onRemove={() => setRemoving(vault.name)}
          onShares={(made, threshold) =>
            setShares({ vault: vault.name, threshold, shares: made })
          }
        />
      ))}

      <Card>
        <CardHeader>
          <CardTitle>New vault</CardTitle>
          <CardDescription>
            Each vault is its own encrypted file and picks how it opens.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex gap-3">
            <div className="flex flex-1 flex-col gap-1.5">
              <Label htmlFor="vault-name">Name</Label>
              <Input
                id="vault-name"
                placeholder="work"
                value={name}
                aria-invalid={!!nameError}
                aria-describedby="vault-name-hint"
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="flex flex-1 flex-col gap-1.5">
              <Label>How it opens</Label>
              <Select
                value={unlock}
                onValueChange={(value) => setUnlock(value as NewVaultUnlock)}
              >
                <SelectTrigger>
                  <SelectValue>
                    {
                      UNLOCK_CHOICES.find((choice) => choice.value === unlock)
                        ?.label
                    }
                  </SelectValue>
                </SelectTrigger>
                <SelectContent>
                  {UNLOCK_CHOICES.map((choice) => (
                    <SelectItem key={choice.value} value={choice.value}>
                      {choice.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          <p
            id="vault-name-hint"
            className={`text-sm ${nameError ? 'text-destructive' : 'text-muted-foreground'}`}
          >
            {nameError ||
              'Use a short name such as work or family. Spaces are not allowed; capitals become lowercase.'}
          </p>
          <p className="text-sm text-muted-foreground">
            {UNLOCK_CHOICES.find((choice) => choice.value === unlock)?.hint}
          </p>
          {unlock === 'passphrase' && (
            <Input
              type="password"
              placeholder="Passphrase for this vault"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
            />
          )}
          <Button
            className="self-start"
            disabled={busy || !name.trim() || !!nameError}
            onClick={create}
          >
            Create vault
          </Button>
        </CardContent>
      </Card>

      <Dialog
        open={shares !== null}
        onOpenChange={(open) => !open && setShares(null)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Recovery shares for “{shares?.vault}”</DialogTitle>
            <DialogDescription>
              Any {shares?.threshold} of these {shares?.shares.length} open the
              vault. Give one to each custodian now: they are not stored
              anywhere and will not be shown again.
            </DialogDescription>
          </DialogHeader>
          <DialogPanel className="flex flex-col gap-2">
            {shares?.shares.map((share, index) => (
              <div key={share} className="flex items-center gap-2">
                <Input readOnly value={share} className="font-mono text-xs" />
                <Button
                  variant="outline"
                  size="icon"
                  aria-label={`Copy share ${index + 1}`}
                  onClick={() => {
                    copyWithTimeout(share, 120);
                    toast.success(`Share ${index + 1} copied`);
                  }}
                >
                  <Copy className="size-4" />
                </Button>
              </div>
            ))}
          </DialogPanel>
          <DialogFooter>
            <Button onClick={() => setShares(null)}>
              I have handed them out
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={removing !== null}
        onOpenChange={(open) => !open && setRemoving(null)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Remove “{removing}” from this computer?</DialogTitle>
            <DialogDescription>
              Its file is deleted here. Copies you exported or shared are not
              touched.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setRemoving(null)}>
              Keep it
            </Button>
            <Button
              variant="destructive"
              onClick={() => {
                const vault = removing;
                setRemoving(null);
                if (vault)
                  void act(
                    () => dcrypt.vaults.remove(vault),
                    `Vault “${vault}” removed`
                  );
              }}
            >
              Remove
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {prompt}
    </div>
  );
};

const VaultCard = ({
  vault,
  busy,
  act,
  onExport,
  onRemove,
  onShares,
}: {
  vault: VaultInfo;
  busy: boolean;
  act: (
    run: (passphrase?: string) => Promise<void>,
    done?: string
  ) => Promise<void>;
  onExport: () => void;
  onRemove: () => void;
  onShares: (shares: string[], threshold: number) => void;
}) => {
  const [recipient, setRecipient] = useState('');
  const [label, setLabel] = useState('');
  const [pasted, setPasted] = useState('');
  const [recovering, setRecovering] = useState(false);
  const personal = vault.name === 'personal';
  const people = vault.sharedWith.filter(
    (person) => person.label !== BREAK_GLASS
  );

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          {vault.name}
          {vault.active && <Badge>Showing</Badge>}
          {!vault.active && vault.open && (
            <Badge variant="secondary">Open</Badge>
          )}
          {vault.recovery && <Badge variant="outline">Recovery shares</Badge>}
        </CardTitle>
        <CardDescription>
          {describeUnlock(vault)}
          {people.length > 1 ? `, shared with ${people.length} keys` : ''}.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex flex-wrap gap-2">
          {!vault.active && (
            <Button
              disabled={busy}
              onClick={() =>
                void act((typed) => dcrypt.vaults.select(vault.name, typed))
              }
            >
              {vault.open ? 'Show' : 'Open'}
            </Button>
          )}
          {!personal && vault.open && (
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => void act(() => dcrypt.vaults.close(vault.name))}
            >
              Close
            </Button>
          )}
          {!personal && (
            <Button
              variant="outline"
              className="gap-2"
              disabled={busy}
              onClick={onExport}
            >
              <Download className="size-4" />
              Export file
            </Button>
          )}
          {!personal && (
            <Button
              variant="outline"
              className="gap-2"
              disabled={busy}
              onClick={onRemove}
            >
              <Trash2 className="size-4" />
              Remove
            </Button>
          )}
        </div>

        {!personal && (
          <>
            <div className="flex flex-col gap-1.5">
              <Label>Shared with</Label>
              {people.length === 0 && (
                <p className="text-sm text-muted-foreground">
                  Nobody yet. Add a teammate’s key, then send them the exported
                  file.
                </p>
              )}
              {people.map((person) => (
                <div
                  key={person.recipient}
                  className="flex items-center gap-2 text-sm"
                >
                  <span className="w-28 shrink-0 truncate font-medium">
                    {person.label ?? 'unnamed'}
                  </span>
                  <span className="min-w-0 flex-1 truncate font-mono text-xs text-muted-foreground">
                    {person.recipient}
                  </span>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={`Stop sharing with ${person.label ?? person.recipient}`}
                    disabled={busy}
                    onClick={() =>
                      void act(
                        (typed) =>
                          dcrypt.vaults.unshare(
                            vault.name,
                            person.recipient,
                            typed
                          ),
                        'Removed. The vault was encrypted again under a new key; send the others a fresh export.'
                      )
                    }
                  >
                    <X className="size-4" />
                  </Button>
                </div>
              ))}
              <div className="flex gap-2">
                <Input
                  placeholder="Teammate’s key (dcrypt1…)"
                  className="font-mono text-xs"
                  value={recipient}
                  onChange={(e) => setRecipient(e.target.value)}
                />
                <Input
                  placeholder="Name"
                  className="w-36"
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                />
                <Button
                  variant="outline"
                  className="gap-2"
                  disabled={busy || !recipient.trim()}
                  onClick={() =>
                    void act(async (typed) => {
                      await dcrypt.vaults.share(
                        vault.name,
                        recipient,
                        label || undefined,
                        typed
                      );
                      setRecipient('');
                      setLabel('');
                    }, 'Shared. Export the vault and send them the file.')
                  }
                >
                  <UserPlus className="size-4" />
                  Share
                </Button>
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label>Recovery</Label>
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="outline"
                  disabled={busy}
                  onClick={() =>
                    void act(async (typed) => {
                      if (vault.recovery)
                        await dcrypt.vaults.unshare(
                          vault.name,
                          BREAK_GLASS,
                          typed
                        );
                      onShares(
                        await dcrypt.vaults.recoverySetup(
                          vault.name,
                          5,
                          3,
                          typed
                        ),
                        3
                      );
                    })
                  }
                >
                  {vault.recovery
                    ? 'Replace recovery shares'
                    : 'Create recovery shares (any 3 of 5)'}
                </Button>
                {vault.recovery && (
                  <Button
                    variant="outline"
                    disabled={busy}
                    onClick={() => setRecovering(!recovering)}
                  >
                    Recover with shares
                  </Button>
                )}
              </div>
              {recovering && (
                <div className="flex flex-col gap-2">
                  <Textarea
                    placeholder="Paste the shares, one per line"
                    className="font-mono text-xs"
                    value={pasted}
                    onChange={(e) => setPasted(e.target.value)}
                  />
                  <Button
                    className="self-start"
                    disabled={busy || !pasted.trim()}
                    onClick={() =>
                      void act(async () => {
                        const lines = pasted
                          .split('\n')
                          .map((line) => line.trim())
                          .filter(Boolean);
                        try {
                          await dcrypt.vaults.recover(vault.name, lines);
                        } catch (err) {
                          throw new Error(
                            `Those shares did not work: ${errorText(err)}`,
                            { cause: err }
                          );
                        }
                        setPasted('');
                        setRecovering(false);
                      }, 'Your key can open this vault again')
                    }
                  >
                    Recover
                  </Button>
                </div>
              )}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
};
