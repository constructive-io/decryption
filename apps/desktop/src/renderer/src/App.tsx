import { Button } from '@constructive-io/ui/button';
import { Separator } from '@constructive-io/ui/separator';
import { Toaster } from '@constructive-io/ui/sonner';
import {
  Bot,
  KeyRound,
  Layers,
  Lock,
  LockOpen,
  Settings,
  ShieldCheck,
  Timer,
  UserRound,
  Vault,
  Wrench
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';

import type { VaultInfo, VaultItem } from '../../shared/api';
import { DoorState, VaultDoors } from './components/VaultDoors';
import { dcrypt } from './lib/ipc';
import { usePassphrasePrompt } from './lib/passphrase-prompt';
import { ThemeProvider, useThemeMode } from './lib/theme-context';
import { AccountsScreen } from './screens/AccountsScreen';
import { AgentsScreen } from './screens/AgentsScreen';
import { SettingsScreen } from './screens/SettingsScreen';
import { ToolsScreen } from './screens/ToolsScreen';
import { TotpScreen } from './screens/TotpScreen';
import { UnlockScreen } from './screens/UnlockScreen';
import { VaultScreen } from './screens/VaultScreen';
import { VaultsScreen } from './screens/VaultsScreen';

type Tab = 'logins' | 'vault' | 'codes' | 'accounts' | 'vaults' | 'agents' | 'tools' | 'settings';

/** `opening`/`closing` are the door transitions; the vault is mounted for all but `locked`. */
type Phase = 'locked' | 'opening' | 'unlocked' | 'closing';

const NAV: { id: Tab; label: string; icon: typeof KeyRound }[] = [
  { id: 'logins', label: 'Passwords & logins', icon: KeyRound },
  { id: 'codes', label: 'One-time codes', icon: Timer },
  { id: 'vault', label: 'All items', icon: Layers },
  { id: 'vaults', label: 'Vaults & sharing', icon: Vault },
  { id: 'agents', label: 'Agents', icon: Bot }
];

const AppContent = () => {
  const { dark } = useThemeMode();
  const [phase, setPhase] = useState<Phase>('locked');
  const [working, setWorking] = useState(false);
  const [tab, setTab] = useState<Tab>('logins');
  const [openItem, setOpenItem] = useState<VaultItem | null>(null);
  const [vaults, setVaults] = useState<VaultInfo[]>([]);
  const { attempt, prompt } = usePassphrasePrompt();

  const refreshVaults = useCallback(() => {
    void dcrypt.vaults.list().then(setVaults);
  }, []);
  useEffect(() => {
    if (phase === 'unlocked' || phase === 'opening') refreshVaults();
  }, [phase, refreshVaults]);

  const active = vaults.find((vault) => vault.active)?.name ?? 'personal';
  const navigate = (next: Tab) => {
    setOpenItem(null);
    setTab(next);
  };
  const viewItem = (item: VaultItem) => {
    setOpenItem(item);
    setTab(item.kind === 'login' ? 'logins' : 'vault');
  };
  const showVault = (name: string) =>
    attempt(async (passphrase) => {
      await dcrypt.vaults.select(name, passphrase);
      setOpenItem(null);
      refreshVaults();
    });

  // the main process locks on its own for menu actions and after a restore
  useEffect(
    () =>
      dcrypt.onLocked(() => setPhase((current) => (current === 'unlocked' ? 'closing' : current))),
    []
  );

  useEffect(() => {
    void dcrypt.vault.status().then((s) => setPhase(s.unlocked ? 'unlocked' : 'locked'));
  }, []);

  // close the doors and lock at the same time: the flush behind `vault.lock()`
  // is fast, so the animation covers it entirely
  const lock = useCallback(() => {
    setPhase('closing');
    void dcrypt.vault.lock();
  }, []);

  const doorState: DoorState =
    phase === 'opening' ? 'opening' : phase === 'closing' ? 'closing' : 'closed';
  const settled = useCallback(() => {
    setWorking(false);
    setPhase((current) => (current === 'opening' ? 'unlocked' : 'locked'));
  }, []);

  return (
    <div className="relative h-screen overflow-hidden">
      {phase !== 'locked' && (
        <div className={`flex h-full ${phase === 'opening' ? 'dcrypt-vault-settle' : ''}`}>
          <aside className="flex w-56 shrink-0 flex-col overflow-y-auto border-r bg-muted/40 p-3">
            <div className="mb-4 flex items-center gap-2 px-2 pt-1">
              <ShieldCheck className="size-5 shrink-0 text-primary" />
              <div className="flex min-w-0 flex-col">
                <span className="text-lg font-semibold leading-tight">Decryption</span>
                <span className="text-xs leading-tight text-muted-foreground">by Constructive</span>
              </div>
            </div>
            <nav aria-label="Vault navigation" className="flex flex-col gap-1">
              {NAV.map(({ id, label, icon: Icon }) => (
                <Button
                  key={id}
                  variant={tab === id ? 'secondary' : 'ghost'}
                  className="justify-start gap-2"
                  aria-current={tab === id ? 'page' : undefined}
                  onClick={() => navigate(id)}
                >
                  <Icon className="size-4" />
                  {label}
                </Button>
              ))}
            </nav>
            <details className="mt-3">
              <summary className="cursor-pointer rounded-md px-2 py-2 text-sm text-muted-foreground focus-visible:outline-2 focus-visible:outline-ring">
                Developer tools
              </summary>
              <nav aria-label="Developer tools" className="flex flex-col gap-1">
                {(
                  [
                    {
                      id: 'accounts',
                      label: 'Constructive connections',
                      icon: UserRound
                    },
                    { id: 'tools', label: 'Crypto tools', icon: Wrench }
                  ] as const
                ).map(({ id, label, icon: Icon }) => (
                  <Button
                    key={id}
                    variant={tab === id ? 'secondary' : 'ghost'}
                    className="h-auto justify-start whitespace-normal py-2 text-left"
                    aria-current={tab === id ? 'page' : undefined}
                    onClick={() => navigate(id)}
                  >
                    <Icon className="size-4" />
                    {label}
                  </Button>
                ))}
              </nav>
            </details>
            {vaults.length > 1 && (
              <>
                <Separator className="my-3" />
                <p className="px-2 pb-1 text-xs font-medium text-muted-foreground">Showing</p>
                <nav aria-label="Choose vault" className="flex flex-col gap-1 overflow-y-auto">
                  {vaults.map((vault) => (
                    <Button
                      key={vault.name}
                      size="sm"
                      variant={vault.active ? 'secondary' : 'ghost'}
                      aria-current={vault.active ? 'true' : undefined}
                      className="justify-start gap-2"
                      onClick={() => void showVault(vault.name)}
                    >
                      {vault.open ? (
                        <LockOpen className="size-3.5" />
                      ) : (
                        <Lock className="size-3.5" />
                      )}
                      <span className="truncate">{vault.name}</span>
                    </Button>
                  ))}
                </nav>
              </>
            )}
            <div className="mt-auto">
              <Separator className="my-3" />
              <Button
                variant={tab === 'settings' ? 'secondary' : 'ghost'}
                className="mb-2 w-full justify-start"
                aria-current={tab === 'settings' ? 'page' : undefined}
                onClick={() => navigate('settings')}
              >
                <Settings className="size-4" />
                Settings
              </Button>
              <Button variant="outline" className="w-full justify-start gap-2" onClick={lock}>
                <Lock className="size-4" />
                Lock Decryption
              </Button>
            </div>
          </aside>
          <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
            <header className="flex shrink-0 items-center gap-2 border-b px-6 py-3 text-sm">
              <Vault className="size-4 text-muted-foreground" />
              <span className="text-muted-foreground">Current vault:</span>
              <strong className="truncate">{active}</strong>
            </header>
            <div className="min-h-0 flex-1">
              {/* keyed by vault: switching vaults starts each screen afresh */}
              {(tab === 'vault' || tab === 'logins') && (
                <VaultScreen
                  key={`${active}:${tab}:${openItem?.id ?? ''}`}
                  loginsOnly={tab === 'logins'}
                  vaultName={active}
                  initialItemId={openItem?.id}
                  onOpenItem={viewItem}
                  onViewCodes={() => navigate('codes')}
                />
              )}
              {tab === 'codes' && (
                <TotpScreen
                  key={active}
                  onOpenItem={viewItem}
                  onViewLogins={() => navigate('logins')}
                />
              )}
              {tab === 'accounts' && <AccountsScreen key={active} />}
              {tab === 'vaults' && <VaultsScreen onChanged={refreshVaults} />}
              {tab === 'agents' && <AgentsScreen />}
              {tab === 'tools' && <ToolsScreen />}
              {tab === 'settings' && <SettingsScreen onLocked={() => setPhase('closing')} />}
            </div>
          </main>
        </div>
      )}

      {phase !== 'unlocked' && (
        <VaultDoors state={doorState} working={working} onRest={settled}>
          <UnlockScreen
            onUnlocked={() => {
              navigate('logins');
              setWorking(false);
              setPhase('opening');
            }}
            onWorkingChange={setWorking}
          />
        </VaultDoors>
      )}

      {prompt}
      <Toaster theme={dark ? 'dark' : 'light'} position="bottom-right" />
    </div>
  );
};

export const App = () => (
  <ThemeProvider>
    <AppContent />
  </ThemeProvider>
);
